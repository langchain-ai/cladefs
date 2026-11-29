# Architecture from bugs, Wave 3 (2026-11-29)

Read-only design review of `main` at `99ee86f27`, synthesizing the **57 newly proven major bugs**
landed after `cb6d10bfc` (Wave 1: [2026-11-29-architecture-from-bugs.md](2026-11-29-architecture-from-bugs.md);
Wave 2: [2026-11-29-architecture-from-bugs-wave2.md](2026-11-29-architecture-from-bugs-wave2.md)).
Every symbol, invariant, and `file:line` reference below was verified directly against `99ee86f27`.
Terminology follows `CONTEXT.md`; format-compatibility rules follow `AGENTS.md` ("Frozen formats
and storage-version ratchets", `crates/formats/src/gates.rs:51-57`: currently `storage = 2`,
`fxfs = 66`).

Wave 1's six changes and Wave 2's six changes are **not repeated here**; the cross-reference table
below gives only the exact deltas for the **26 Wave 3 bugs** that broaden them. The seven ranked
sections below address the **31 bugs** that expose **new structural bug classes** in Wave 3.

---

## The Wave 3 diagnosis

Wave 1 found repeated fault/revocation checks drifting per call site; Wave 2 found opt-in security
and split durable authorities. Wave 3's 57 bugs expose the third structural fault line:

**Multi-step state transitions, teardowns, and cross-boundary contracts lack transactional ordering
and a single source of truth — mutating live state before fallible I/O succeeds, closing without
fencing new work, or letting writer/reader and host/second-stage authorities disagree.**

| New structural anti-pattern | Concrete manifestation on `99ee86f27` | Wave 3 bugs |
|---|---|---|
| Mutate-before-fallible-I/O & cancellation-unsafe transitions | `Vm::commit_image` mutates `region.mapped` before `blocks.flush()`; `CellMemory::write_diff` advances `diffs.digests` before writing/syncing; `Pages::discard` clears `dirty` before `tree.visit`; `fxfs` replay records `DeleteVolume` before `Commit`; `CachedExtent::place` leaks `placements` on cancel; `Node::write_slice` strips `S_ISUID`/caps on last chunk; `VirtioPci::restore` spawns workers before `device.restore`; `keep_private_pages_serving_faults` installs zeros into live VM RAM | 15173, 15105, 15128, 15145, 15135, 15162, 15101, 15170 |
| Mixed policy-denial & unbounded TX path in `libmachine::net` | `Phy::receive` returns unchecked `TxToken` ignoring `OUT_FRAMES`; `Stack::refuse` injects denied SYNs into `phy.rx` alongside wildcard `Listen` sockets; `in_network` doesn't canonicalize IPv4-mapped CIDR `net` and `is_global` omits 4 special IPv6 ranges | 15116, 15117, 15118 |
| Implicit "home bucket / current ratchet / reconciled shard" assumptions | `Registered::reach` hardcodes `Ratchet::current()` and `RoutedBucket::ratchet` returns `home.ratchet()`; `Collector::collect_cell` & `gc_wasm::collect_cell` delete live foreign-bucket mirrors while leaving `Kind::Mirror`; degraded JBOD `Shard::initialize` indexes `pending_forgets` and `probe` exposes `Returning` before reconciliation | 15151, 15134, 15150 |
| Split writer/reader framing, span-budget & sequence-floor formulas | `SuperBlockHeader` writes 4096 B vs single `fill_buf` 4072 B read; clean close allows `MAX_ROOT_SPANS` (64) while writable mount needs a 65th; `AsyncReceiver::receive` caps at `MAX_PAYLOAD + 72` vs `codec::most_payload`; `restore_window` chunks by `MAP_RANGES` instead of `ToVmm::MAX`/`MAX_FDS`; `open_ephemeral`/`open_ephemeral_delta` discard `replay.next_sequence` & `spent` | 15148, 15146, 15133, 15131, 15160 |
| Disconnected host `mmap`, file-length, and HVF stage-2 rights | `GuestRam::map(Backing::None)` maps `PROT_NONE` then `hv_vm_map(..., RWX)` and `Vcpu::exception` retries `ram.holds` forever; `PciHost::map_memory` hardcodes `HV_MEMORY_WRITE` on `PROT_READ` pmem; `BackendMemory::connect` ignores `MapRefused` before `Ready`; `apply` maps `Entry::File` past EOF (`SIGBUS`) | 15102, 15103, 15106, 15107 |
| Unfenced shutdown, claim-bypassing `Drop`, and dirty handle eviction | `LocalCell::close` drops `flushing` before `standing.close()` and `Drop`/`flush_locked` touches disk after releasing `Claim`; `Shared::closed` swallows `ENOSPC`/`EIO` on evicted unsynced handles and drops dirty pages; `Fxfs::close(self)` drops `Fxfs` while delayed-unlink workers hold `*const Self`; `Machines::close` leaves `entries` open; `Process::drop` blocks on stalled `Replay` before setting timeout | 15161, 15159, 15130, 15108, 15122 |
| Guest kernel DAX lock-context, cross-volume unmount, and freeze ordering | `cladefs_dax_zero_part` self-deadlocks 30 s (`-ENOSPC`) on `invalidate_lock` inside `cladefs_dax_reclaim_range`; `cladefs_dax_settle` & `reclaim_range` call `igrab()` during `kill_anon_super` (busy inodes / UAF); `Filesystem::freeze` pauses journal compactions before `graveyard().flush()` (permanent D-state deadlock) and `Filesystem::close` omits `resume_compactions()` | 15091, 15092, 15172 |

---

## How Wave 3 extends Wave 1 & Wave 2 (not repeated below)

These **26 bugs** directly strengthen four existing Wave 1/2 designs and should be folded straight
into those implementations:

| Earlier change | Wave 3 bugs | Exact delta to fold in |
|---|---|---|
| **Wave 1 #2 `Forgets` authority & FUSE slot leases** | **15152**, **15153**, **15154**, **15155**, **15156**, **15165**, **15166**, **15167** (8) | **15152**: `bucket::forget_on` (`crates/cladefs_core/src/bucket.rs:630-632`) skips `CachingKms::forget` when `state.pooled` is `None` before the first cell opens; owning `Forgets` directly on `Host` (always initialized before `CachingKms`) retains pre-init revocations automatically. **15153**: `OpenCell::assemble` (`crates/cladefs_core/src/open_cell/opening.rs:411`) registers `Halt::new_on` after `host_cell::open_on` without checking revocation; acquire `Forgets::hold(cell)` before opening and register `Halt` inside `Hold::publish`. **15154**: `OpenCell::{root, info, grant, extent_for_list}` (`crates/cladefs_core/src/open_cell.rs:985,995,1457,1577`) omit `self.halt.check()?` (and `grant` omits `admit(Changing::Contents)?`); put `self.local` behind a single `self.live()?` / `Published` accessor so no method can bypass `Halt`. **15155**: `Holders::forget` (`crates/cladefs_core/src/cache.rs:421-431`) strips closed (`strong_count() == 0`) holders of *unrelated* tenants, hiding closed cached plaintext from later `ShredTenant`/`ShredCell`; record immutable owning `CellId`s alongside weak `LocalCell` handles (or register cached extents directly with `Forgets`). **15156**: `shred_cell_on` (`crates/cladefs_core/src/bucket.rs:646-682`) short-circuits on `events::publish` failure before local `forget_on`; invoke `Forgets::forget` immediately once `bucket_cell::keys::shred` succeeds (matching `shred_tenant_on`). **15165**: extend Wave 2's 15090 `SlotLease(slot, generation)` from `OpenDir` to *every* entry-producing FUSE handler (`Server::entry`, `crates/cladefs_fuse/src/server.rs:1259-1281`) so an in-flight `LOOKUP`/`CREATE`/`MKDIR`/`READDIRPLUS` from a detached cell cannot poison a reused `u16` slot. **15166**: `Server::unmount` (`server.rs:864-876`) sets `cells.closed = true` without waking `self.forgotten` or clearing `nodes.looked`, deadlocking `Server::detach(name, false)` in `forgotten_all` (`server.rs:835-847`) and wedging `drain_daemon`; check `cells.closed` in `forgotten_all` and notify `self.forgotten` on unmount. **15167**: `Server::readdir_cells` (`server.rs:1851-1878`) propagates `lookup_in`'s `EACCES` on a single halted slot, hiding all healthy sibling cells under `READDIRPLUS`; emit `nodeid = 0` (`EntryOut::default()`) or skip halted slots in directory listings while keeping direct `LOOKUP` `EACCES`. |
| **Wave 1 #3 Untrusted input bounded by types** | **15099**, **15100**, **15104**, **15119**, **15120**, **15121**, **15143**, **15147**, **15157**, **15174** (10) | Extend Wave 1 #3's boundary types + `#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]` to **eight more seams**: (1) `libmachine/src/snapshot/mod.rs:187-207,433-480` — checked `u64` adds & `checked_next_multiple_of` in `ram_offsets`/`flat_offsets`/`open_parts` (**15099**) and a protocol max on `state_len` before allocating `vec![0; state_len]` (**15100**); (2) `libmachine/src/devices/rtc.rs:43,73` — wrapping `i64` offset arithmetic in `Rtc::count`/`write` (**15104**); (3) `libmachine/src/devices/virtio/balloon.rs:306-317` — check `from >= to` and `checked_next_multiple_of` in `discard()` (**15119**); (4) `libmachine/src/devices/virtio/vsock/state.rs:47,583-587` & `machined/src/checks.rs:100-108` — replace raw `u32` sentinel `PORT_ANY` (`u32::MAX`) in `State::listeners` with `enum ListenPort { Exact(NonMaxU32), Any }` and reject `u32::MAX` in `Vsock::listen` and `checks::vsock_ports` (**15120**); (5) `libmachine/src/devices/virtio/extent.rs:153-159`, `virtio_extent/src/config.rs:124-128`, `machined/src/checks.rs:198-206` — one upper bound on `dax_window_size` fitting the PCI 64-bit MMIO window + `checked_next_power_of_two` (**15121**); (6) `fxfs/src/lsm_tree/persistent_layer.rs:736-760` — reject `header.block_size > handle_block_size` with `FxfsError::Inconsistent` before slicing (**15143**); (7) `fxfs/src/object_store/journal.rs:1209-1211` — enforce `span_count <= MAX_ROOT_SPANS` inside `JournalReader::try_push_stream_span` (**15147**, paired with Wave 3 #4 below); (8) `cladefsd/src/control.rs:635-662` — require `embedded.open_cell().kind() == Some(Kind::Memory)` (or typed `embed_kind(Kind::Memory)`) before binding/serving `ServeMemory` (**15157**); and (9) `cladefs_core/src/ephemeral_host.rs:494-519` (`not_its_on`) — validate staged `local-checkpoint` exists, has length `<= local_cell::MAX_LOCAL_CHECKPOINT_BYTES`, decodes cleanly, and matches `entry.origin` before `target::take_over` accepts (**15174**). *Format note:* **15099/15100/15104/15143/15147/15174** tighten readers only (no encoder changes, no format bump); verify all `formats/` corpora decode and flag reader-side tightening per Wave 1 #3. |
| **Wave 2 #4 Quota conservation & bounded daemon admission** | **15123**, **15124**, **15125**, **15126**, **15132**, **15171** (6) | **15125 & 15126**: `host.footprints.allotments` (`crates/local_cell/src/footprint.rs:746,782`) holds strong `Arc<Allotment>` forever (starving live tenants in `disk::share()` at `crates/cladefsd/src/disk.rs:666-681` with `DiskFull::Share` and leaking memory), and `Group.members: Mutex<Vec<Arc<Allotment>>>` <-> `Allotment.group: Mutex<Option<Arc<Group>>>` (`footprint.rs:656,668,719`) creates a permanent strong `Arc` cycle for every multi-disk JBOD tenant. Hold `Weak<Allotment>` in `host.footprints.allotments` (pruning dead entries and skipping unattached allotments in `disk::share()`) and `Weak<Group>` in `Allotment.group` (with `cladefsd::disk::Disk` owning the strong `Arc<Group>`). **15124**: guest stream `write_replies` (`crates/cladefsd/src/server/stream.rs:195-199,264-273`) has neither `SO_SNDTIMEO` nor stall watchdog (`server.rs:4149-4186`), letting a stalled guest pin `64 MiB`/stream of global `total_in_flight` forever; register active guest streams with the daemon's `STALL` watchdog (or enforce `SO_SNDTIMEO` + shutdown). **15132**: `Window::prefault` (`crates/cladefsd/src/memory_backend/window.rs:74,120-128`) pushes into an unbounded `mpsc` channel drained to exhaustion by `Vm::run` (`handler.rs:915-917`) before checking `self.events` (`Persist`) or `draining`; replace with a bounded/coalesced hint slot (like `prefault_window` in `stream.rs:1372-1378`) and drain bounded hints strictly after `Persist`/`draining`/faults. **15171**: extend Wave 2 #4's `15085` (`Vm::connect`) to `Vm::answered` (`handler.rs:1308-1322`): track one monotonic `Instant::now() + ANSWER` deadline (never reset by `Event::Persist`, and reject/queue without overwriting prior `persist_due`) and poll at short intervals checking `drain::draining`. **15123**: cap `virtio_extent`'s `take_requests` (`crates/virtio_extent/src/workers.rs:416-460`) to at most `queue.size()` pops per batch and check `watch.stopped()` so a spinning guest cannot OOM the VM process or wedge `Workers::stop()`. |
| **Wave 2 #5 Fxfs extent-store invariants** | **15129**, **15144** (2) | **15129**: `Fxfs::link(..., unnamed = true)` (`crates/fxfs-posix/src/lib.rs:1210-1249`, line 1236) unconditionally calls `remove_from_graveyard` on an `O_TMPFILE` even when an incomplete multi-transaction truncate left untrimmed extents past EOF; fold into Wave 2 #5's pending-trim barrier (`15074`) by converting `ObjectValue::Some` -> `ObjectValue::Trim` (or finishing trim) whenever extents exist past EOF. **15144**: `DataObjectHandle::zero_tail` (`crates/fxfs/src/object_store/data_object_handle/tail.rs:117`) reads `self.get_size()` *before* acquiring transaction locks and silently wipes a concurrent extending write; fold into Wave 2 #5's locked size-mutation invariant (`15072`) by reading authoritative size strictly under the object's transaction lock. |

---

## Ranked Wave 3 structural changes

Ranked by **bug classes deleted per unit of cost** (covering the remaining **31 new-class bugs**):

| # | Change | Wave 3 bugs eliminated | Bug classes deleted | Cost | Format ratchet |
|---|---|---|---|---|---|
| 1 | Transactional prepare-then-commit & cancellation-safe state transitions | 15173, 15105, 15128, 15145, 15135, 15162, 15101, 15170 | Mutate-before-I/O silent corruption/resurrection, cancelled-future slab-home leaks, partial-write `S_ISUID` retention, live-VM zero-page injection, pre-validation worker activation | S–M | None |
| 2 | Isolated `libmachine::net` policy & backpressure authority | 15116, 15117, 15118 | Denied SYN hijacking allowed host connections, unbounded `Phy::receive` TX OOM, IPv4-mapped CIDR & non-global IPv6 egress bypasses | S | None |
| 3 | Multi-bucket ownership, per-target format ratchet & atomic JBOD shard reconciliation | 15151, 15134, 15150 | Cross-bucket format-ratchet violations (`v36` in `storage=1`), collector destroying live foreign-bucket mirrors, degraded JBOD boot serving stale superseded objects | S–M | None (enforces existing `storage` ratchet; optional registry-wide ratchet needs `storage` 2→3, flagged below) |
| 4 | Single-source-of-truth framing, span-budget & sequence-floor contracts | 15148, 15146 (with 15147), 15133, 15131, 15160 | Writer/reader framing asymmetry bricking mounts, `MAX_ROOT_SPANS` mount bricking, wire/memory-backend frame-size disconnects, ephemeral `next_sequence` regression into `spent` | S–M | None (`fxfs` v66 & `cell directory` v19 untouched) |
| 5 | macOS HVF unified `GuestMapping` authority & fail-closed coverage | 15102, 15103, 15106, 15107 | Stage-2 RWX over `PROT_NONE` & infinite vCPU retry spins, read-only pmem `HV_ERROR`, partially mapped boot after `MapRefused`, `Entry::File` past-EOF `SIGBUS` | S–M | None |
| 6 | Fence-before-drain lifecycle & ownership-bound shutdown gates | 15161, 15159, 15130, 15108, 15122 | Silent commit loss & claim-free `Drop` writes on `LocalCell::close`, evicted dirty-page writeback swallowing, safe-API UAF on `Fxfs::close`, post-shutdown VM spawning, `Process::drop` deadlock | M (load-bearing `local_cell`) | None |
| 7 | Guest kernel DAX lock-context, per-volume unmount quiescence & freeze compaction guard | 15091, 15092, 15172 | 30 s `invalidate_lock` self-deadlock (`-ENOSPC`) on truncate/zero, multi-volume unmount busy-inode UAF, permanent `FIFREEZE` D-state deadlock | M (load-bearing guest) | None |

---

## 1. Transactional prepare-then-commit & cancellation-safe state transitions

**What's wrong now.** Eight major bugs across seven crates share one broken control-flow shape:
mutating authoritative state (or irreversible side effects) *before* the paired fallible step
completes, or holding a manual refcount across `.await` without a `Drop` guard:

- `crates/cladefsd/src/memory_backend/handler.rs:1446-1464` (`Vm::commit_image`): mutates
  `self.regions[*index].mapped` in place to `Mapped::Image` (lines 1447-1451) *before*
  `Record::encode`, `blocks.resize`/`blocks.write`, and `blocks.flush()` (lines 1456-1463). When
  `blocks.flush()` fails (e.g., transient `ENOSPC`), `Vm::persist` (`handler.rs:1352-1358`)
  reopens `self.blocks` to discard uncommitted writes, but `region.mapped` stays `Mapped::Image` —
  silently zeroing restored memory on the next snapshot (**15173**).
- `crates/libmachine-firecracker/src/memory.rs:197-224,264-291` (`CellMemory::write_diff`,
  `Diffs::dirty`): `Diffs::dirty` overwrites `self.digests = digests` (line 289) *before*
  `File::create`, `set_len`, `write_all_at`, `punch_hole`, and `sync_all` (lines 206-223). Any
  I/O failure leaves `digests` advanced so a retry omits those dirty pages as holes (**15105**).
- `crates/block_device/src/pages.rs:836-857` (`Pages::discard`): deletes discarded chunks from
  `self.dirty` (lines 839-840) *before* awaiting fallible `self.tree.visit(...).await?` (lines
  843-853), silently resurrecting overwritten committed data (`0xAA`) on transient read errors
  (**15128**).
- `crates/fxfs/src/object_store/journal.rs:1139,1176-1182` (`Journal::read_transactions`): inserts
  `Mutation::DeleteVolume` into `stores_deleted` while streaming mutations (line 1139), never
  rolling it back when an uncommitted transaction is discarded on `ReadResult::Reset`, permanently
  bricking subsequent mounts (**15145**).
- `crates/cladefs_core/src/cache.rs:2221-2243` (`CachedExtent::place`): increments
  `table.placements[part] += 1` (line 2229) before awaiting `self.home_of(part).await` (line
  2234) and only calls `unplace_parts` in the `Err` arm (line 2237). Dropping/cancelling the
  future leaks `placements` and permanently pins slab homes in the arena (**15135**).
- `crates/cladefs_fs/src/filesystem.rs:1682-1706` (`Node::write_slice`): passes `is_last &&
  kill_priv` and `is_last && kill_cap` only on the *final* 1 MiB chunk (`index + 1 == chunks`).
  A partial multi-chunk write that fails on chunk `> 0` (e.g., `ENOSPC`) persists attacker data
  while leaving `S_ISUID`, `S_ISGID`, and `security.capability` intact (**15162**).
- `crates/libmachine/src/devices/virtio/pci.rs:910-955` (`VirtioPci::restore`): mutates device
  registers/queues in place and calls `self.start_device()` (line 948, spawning worker threads on
  unvalidated queues) *before* checking `q.is_valid(&self.mem)`, MSI-X vector bounds,
  `VIRTIO_F_VERSION_1`/`STATUS_FEATURES_OK`, and `self.device.restore(&state)?` (line 953)
  (**15101**).
- `crates/cladefsd/src/memory_backend/handler.rs:1389-1422` (`Vm::keep_private_pages_serving_faults`):
  unconditionally injects all-zero private pages via `self.uffd().copy(address, &zeros)` (line
  1408) on any UFFD fault during `persist()`, while `Vm::persist` (`handler.rs:1352-1361`) catches
  the `Err` and returns `Ok(())` — leaving the live VM running with silently zeroed guest RAM that
  the next persist commits permanently (**15170**).

**What changes (single invariant / pattern).**

1. **Pure `prepare()` -> fallible I/O -> infallible `apply()`:**
   - `Vm::commit_image`: compute candidate `next_mapped` clones, encode `Record`, write and
     `blocks.flush()`, and swap `region.mapped = next_mapped` **only** after `blocks.flush()` (and
     `self.version()`) succeeds (**15173**).
   - `Diffs::dirty`: take `&self`, return `(Vec<Range<u64>>, HashMap<u64, [u8; 16]>)`, and assign
     `self.diffs.digests = next_digests` only after `file.sync_all()` succeeds (**15105**).
   - `Pages::discard`: run `self.tree.visit(...).await?` first, then mutate `self.dirty` and
     `self.holes` together with zero fallible steps between them (**15128**).
   - `fxfs` journal replay: stage `volume_deleted` on `current_transaction` (which already holds
     `volume_deleted: Option<u64>` at `journal.rs:1130`) and insert into `stores_deleted` **only**
     inside `JournalRecord::Commit` (`journal.rs:1176-1182`), deleting the premature insert at
     line 1139 (**15145**).
   - `VirtioPci::restore`: decode and validate *all* fields (vectors `< self.msix.count()` or
     `NO_VECTOR`, `VIRTIO_F_VERSION_1` & `STATUS_FEATURES_OK` when `activated`,
     `q.is_valid(&self.mem)` on ready queues) into a staged `RestoredVirtioPci`, call
     `self.device.restore(&state)?` first, and call `self.start_device()` **last** (**15101**).
2. **RAII `PlaceGuard` for pre-await reservations (`15135`):** Wrap `table.placements[part] += 1`
   in a `struct PlaceGuard<'a> { extent: &'a CachedExtent, parts: Range<usize>, armed: bool }`
   whose `Drop` calls `self.extent.unplace_parts(self.parts.clone())` unless disarmed right before
   `Ok(placed)`.
3. **Fail-safe ordering for irreversible side effects (`15162`, `15170`):**
   - `Node::write_slice`: pass `index == 0 && kill_priv` and `index == 0 && kill_cap` (atomically
     stripping privileges on the *first* data-modifying chunk, and clearing `cap_gen` whenever chunk
     0 succeeded even if a later chunk fails) (**15162**).
   - `Vm::keep_private_pages_serving_faults` / `Vm::persist`: drain pending UFFD faults before
     entering `persist_due`, and if a fault still fires during `keep_private_pages`, either resolve
     it from the true backing page (never synthetic zeros) or treat an unresolvable fault as fatal
     (`Err` out of `Vm::persist`, terminating the VM process rather than returning `Ok(())` with
     zeroed live RAM) (**15170**).

**Affected files & rough scope.** Small–Medium (`S–M`):
`crates/cladefsd/src/memory_backend/handler.rs`, `crates/libmachine-firecracker/src/memory.rs`,
`crates/block_device/src/pages.rs`, `crates/fxfs/src/object_store/journal.rs`,
`crates/cladefs_core/src/cache.rs`, `crates/cladefs_fs/src/filesystem.rs`,
`crates/libmachine/src/devices/virtio/pci.rs`.

**Format ratchet check.** **None.** Zero on-disk, bucket, or VM-snapshot format changes.

**Proof.** All eight ignored reproducers pass: `failed_commit_image_must_not_corrupt_window_mapped_state`
(15173), `write_diff_failure_must_not_lose_dirty_pages_on_retry` (15105),
`discard_failure_must_not_resurrect_overwritten_committed_data` (15128),
`test_uncommitted_delete_volume_does_not_brick_subsequent_mount` (15145),
`cancelled_place_future_must_not_leak_placements_or_pin_homes` (15135),
`partial_multi_chunk_write_fuse_clears_setuid_and_capabilities` (15162),
`restore_refuses_invalid_queues_vectors_and_unnegotiated_activation` (15101), and
`persist_fault_must_not_corrupt_live_vm_ram_with_zeros` (15170).

---

## 2. Isolated `libmachine::net` policy & backpressure authority

**What's wrong now.** The userspace TCP/IP proxy (`crates/libmachine/src/net/`) delegates policy
enforcement and TX queueing to smoltcp in ways that break isolation and memory bounds:

- **Unbounded `Phy::receive` TX allocation (`15116`):** `Phy::transmit`
  (`crates/libmachine/src/net/stack.rs:277-279`) checks `self.tx.len() < OUT_FRAMES` (`256`), but
  `Phy::receive` (`stack.rs:272-275`) unconditionally returns `Some((RxToken(frame), TxToken(&mut
  self.tx)))` and `TxToken::consume` (`stack.rs:260-265`) pushes onto `self.tx` without checking
  `OUT_FRAMES`. Meanwhile `net/host.rs:416-428` drains `link.to_stack` into `phy.rx` even while
  `link.to_guest` is full. A guest that stops posting RX buffers and floods ICMP echoes, ARPs, or
  denied SYNs OOMs the VM process even under `EgressPolicy::deny_all()`.
- **Denied SYNs sharing `phy.rx` with wildcard listeners (`15117`):** `Stack::inspect`
  (`stack.rs:475-526`) classifies `Disposition::Syn` without checking `eth.dst_addr() ==
  GATEWAY_MAC`, `ip.verify_checksum()`, `!tcp.rst()`, or `tcp.src_port() != 0`. When an allowed
  malformed `SYN_1` finishes host connect, `Stack::host_event` (`stack.rs:750-767`) opens a
  smoltcp `tcp::Socket` listening on `IpListenEndpoint { addr: Some(*dst.ip()), port: dst.port() }`
  (matching *any* guest source port) and queues `SYN_1` at the front of `phy.rx`. Because
  `Stack::refuse` (`stack.rs:605-611`) queues a **denied** `SYN_2` onto `phy.rx.push_back(syn)`
  assuming no socket listens, smoltcp drops malformed `SYN_1` and hands the allowed host socket to
  denied `SYN_2` in the same `iface.poll()` pass — full policy bypass + bidirectional hijack.
- **Uncanonicalized CIDR rules & incomplete `is_global` (`15118`):** `in_network`
  (`crates/libmachine/src/net/policy.rs:451-459`) canonicalizes `addr` (`::ffff:10.0.0.1` ->
  `10.0.0.1`) but leaves `HostPattern::Cidr`'s `net` uncanonicalized (`IpAddr::V6`), so `deny
  ::ffff:10.0.0.0/104` never matches either form. And `is_global` (`policy.rs:489-506`) omits four
  non-global/SSRF-capable IPv6 prefixes (`64:ff9b::/96`, `::/96`, `::ffff:0:0:0/96`, `fec0::/10`).

**What changes (one proxy isolation contract).**

1. **Synthesize TCP RST directly on refusal; never feed denied packets into smoltcp (`15117`):**
   Delete `self.phy.rx.push_back(syn)` from `Stack::refuse`. Emit a minimal stateless TCP `RST`
   Ethernet/IPv4 frame directly into `self.phy.tx` (subject to `OUT_FRAMES`) — or reject silently
   when `phy.tx` is full — so a policy-denied SYN can *never* reach any smoltcp listener. In
   addition, tighten `Stack::inspect` to require `eth.dst_addr() == GATEWAY_MAC`, valid IPv4
   checksum, `!tcp.rst()`, and `tcp.src_port() != 0`, and replay a newly opened connection's SYN
   in isolation (immediately tearing down the listener if it stays `State::Listen`).
2. **One `OUT_FRAMES` backpressure gate across `Phy::receive` and `host.rs` (`15116`):** Return
   `None` from `Phy::receive` whenever `self.tx.len() >= OUT_FRAMES` (so smoltcp cannot generate
   replies without TX headroom), cap `phy.rx` to `OUT_FRAMES`, stop draining `link.to_stack` in
   `net/host.rs` while `to_guest` or `phy.tx` is at capacity, and assert `self.phy.tx.len() <=
   OUT_FRAMES` in `Stack::check_invariants()`.
3. **Canonical-by-construction `CanonicalIp` / `CanonicalCidr` in `EgressPolicy` (`15118`):**
   Canonicalize IPv4-mapped IPv6 CIDRs (`::ffff:0:0/96` with `prefix >= 96` -> IPv4 `prefix - 96`)
   at `HostPattern::Cidr` construction so `in_network` compares canonical values on both sides,
   and add `64:ff9b::/96`, `::/96`, `::ffff:0:0:0/96`, and `fec0::/10` to `policy::is_global()`.

**Affected files & rough scope.** Small (`S`): `crates/libmachine/src/net/{stack.rs, host.rs,
policy.rs}` (macOS-local tests per `AGENTS.md`'s `libmachine` exception).

**Format ratchet check.** **None.** Pure in-memory networking and policy evaluation.

**Proof.** Ignored reproducers `phy_tx_stays_bounded_when_guest_stops_draining_rx` (15116),
`denied_syn_cannot_hijack_listening_socket_of_malformed_allowed_syn` (15117), and
`ipv4_mapped_cidr_and_non_global_ipv6_are_enforced` (15118) pass, with `Stack::check_invariants`
enforcing `phy.tx.len() <= OUT_FRAMES` and `phy.rx.len() <= OUT_FRAMES`.

---

## 3. Multi-bucket ownership, per-target format ratchet & atomic JBOD shard reconciliation

**What's wrong now.** Multi-bucket and multi-shard JBOD code paths silently fall back to single-bucket
or already-reconciled defaults:

- **Member buckets bypass the storage format ratchet (`15151`):** `Registered::reach`
  (`crates/bucket_cell/src/object_bucket.rs:1084-1098`) calls `ObjectBucket::reached(reached)`
  (line 1095), which hardcodes `Ratchet::current()` (`storage = 2`, format 36) without ever
  calling `gates::load_for_host`. `RoutedBucket::retire` (`crates/bucket_cell/src/routed.rs:549-550`)
  therefore writes **v36** `Retired` marks into `storage = 1` member buckets (breaking v35 readers
  during rolling upgrades/rollbacks), and `Registered::reach` silently opens future-ratcheted
  (`storage = CURRENT_STORAGE + 1`) member buckets instead of returning `Error::Gates`.
  Additionally, `RoutedBucket::ratchet()` (`routed.rs:334-336`) always returns `self.home.ratchet()`,
  so cross-bucket writes routed through `RoutedBucket` (`lifecycle::refer`, `checkpoint_at`,
  `evidence::write`, `head::write`) encode with `home`'s ratchet instead of the destination member
  bucket's ratchet.
- **Collector destroys live foreign-bucket mirrored copies (`15134`):** `Collector::collect_cell`
  (`crates/bucket_cell/src/collector.rs:583-622`), `Pass::fates` (`collector.rs:1931-1985`), and
  `gc_wasm::{collect_cell, dry_run_cell}` (`crates/gc_wasm/src/lib.rs:473-505`) assume every cell
  prefix belongs to the local bucket. On a foreign-bucket mirrored copy in bucket B (no local
  `head`), `Pass::fates` deletes every `Kind::Checkpoint`, `Kind::Segment`, and `Kind::Extent`
  while leaving `Kind::Mirror` (line 1983) and `Kind::Pin` (line 1974) intact — poisoning the
  mirror marker and breaking every local fork/read.
- **Degraded JBOD recovery indexes & serves stale superseded cache objects (`15150`):** After
  degraded boot (`Cache::open_all_on`), Shard 1 starts `Offline` with `initialized == false`.
  While Shard 1 is offline, Shard 0 adopts `V2` at key `K`, queuing `K` into
  `shard1.pending_forgets` (`crates/bucket_cell/src/cache.rs:990-993`). When Shard 1 recovers:
  (a) `Shard::initialize` (`cache.rs:864-885`) walks disk and inserts stale `V1` into
  `kept.objects` without consulting `pending_forgets`; (b) `Shard::probe` (`cache.rs:956-965`)
  marks Shard 1 `Returning` *before* `Cache::on_shard_recovered` runs (opening a concurrent read
  window); (c) `drain_superseded` (`cache.rs:1030`) skips `K` precisely because `kept.objects` now
  contains `K`; and (d) `drop_superseded_found` (`cache.rs:1582`) checks `other.has_key(&key)`
  instead of `other.may_hold(&key)`, missing uninitialized shards at boot.

**What changes (explicit target authority & private reconciliation phase).**

1. **No default-`current` member `ObjectBucket`; explicit per-target ratchet (`15151`):**
   - Make `Registered::reach` (`object_bucket.rs:1084-1098`) call `gates::load_for_host(&bucket,
     bucket.ratchet()).await?` (defaulting to `Gates::oldest()` when pre-ratchet `formats` is
     absent, rejecting `storage > CURRENT_STORAGE` with `Error::Gates`) before returning `Ok(bucket)`.
     Restrict `ObjectBucket::reached`'s `Ratchet::current()` constructor to `#[cfg(any(test,
     feature = "testing"))]` per `AGENTS.md`.
   - Add `RoutedBucket::target_for(key) -> Result<Arc<B>, Error>` (or resolve the destination
     bucket at cross-bucket write entry points like `lifecycle::refer`, `head::write`,
     `checkpoint_at`, `evidence::write`) so every cross-bucket write encodes with the *destination*
     bucket's `&Ratchet`, never `self.home.ratchet()`.
2. **Ownership-checked collector entry (`15134`):**
   - Guard `gc_wasm::collect_cell` and `gc_wasm::dry_run_cell` with `is_foreign_bucket(own, cell)`
     (matching `gc_wasm::list_cells` at `crates/gc_wasm/src/lib.rs:452`).
   - Inside `Collector::collect_cell` and `Pass::fates`, check bucket identity (`own != cell's
     bucket number`) AND refuse/skip any prefix that has `record.is_none()` while containing
     `Kind::Mirror` or `Kind::Pin` objects — routing foreign copies solely through
     `Collector::collect_copy`.
3. **Private `Reconciling` phase for recovering JBOD shards (`15150`):**
   - Keep a recovering shard invisible to `ranked_shards` / `tail` / `part` (in `Offline` or a new
     `Reconciling` state) until *both* `Shard::initialize` and `Cache::on_shard_recovered` finish.
   - Pass `pending_forgets` (plus peer shards' superseding markers, collected using
     `other.may_hold(&key)` in `drop_superseded_found`) into `Shard::initialize`: any on-disk key
     in that set is unlinked (or placed in `removing`) and **never inserted** into `kept.objects`.
     Transition `health` to `Returning` only after reconciliation succeeds.

**Affected files & rough scope.** Small–Medium (`S–M`): `crates/bucket_cell/src/{object_bucket.rs,
routed.rs, collector.rs, cache.rs}`, `crates/gc_wasm/src/lib.rs`.

**Format ratchet check.**
- **Recommended design above: None.** All frozen formats stay at `storage = 2`, `fxfs = 66`; this
  change *enforces* the existing `storage` ratchet across member buckets.
- **Optional cluster-wide alternative — REQUIRES USER CONFIRMATION (`AGENTS.md`):** Storing one
  authoritative `formats` ratchet inside the root bucket's `registry` so all member buckets share
  a single cluster-wide ratchet (eliminating mixed-ratchet member buckets altogether) would require
  bumping `bucket layout` and the `storage` ratchet (`2 -> 3`). That is **not** needed to fix
  15151; if desired, confirm directly with the user before starting.

**Proof.** Ignored reproducers `routed_retire_and_reach_respect_member_bucket_storage_gate`
(15151), `collect_cell_must_not_delete_live_foreign_bucket_mirrored_copy` (15134), and
`jbod_degraded_boot_recovery_serves_stale_superseded_object` (15150) pass; add a test checking
cross-bucket `lifecycle::refer` into a `storage = 1` member bucket from a `storage = 2` home bucket.

---

## 4. Single-source-of-truth framing, span-budget & sequence-floor contracts

**What's wrong now.** Five bugs stem from two halves of one contract computing limits or recovery
invariants independently:

- **`SuperBlockHeader` write vs read limit (`15148`):** `SuperBlockHeader::write_to_extent`
  (`crates/fxfs/src/object_store/journal/super_block.rs`) commits any header up to
  `DEFAULT_MAX_SERIALIZED_RECORD_SIZE` (4096 bytes), but `read_header_from_extent`
  (`super_block.rs:851-884`) calls `reader.fill_buf().await?` only once (4088 bytes minus 16 bytes
  magic+version = 4072 bytes). Any committed 4073..=4096-byte header permanently bricks mount with
  `UnexpectedEof`.
- **Journal `MAX_ROOT_SPANS` close vs writable mount (`15146`, paired with `15147`):** Clean close
  allows `Root.journal_spans.len() == MAX_ROOT_SPANS` (64), while writable mount appends a 65th
  span before compaction can run (`crates/fxfs/src/object_store/journal.rs:1430`), permanently
  bricking mount. Meanwhile `JournalRecord::JournalSpan` replay (`journal.rs:1209-1211`) enforces
  no `MAX_ROOT_SPANS` bound at all (**15147**).
- **`cladefs_wire` `most_payload` vs `AsyncReceiver::receive` (`15133`):** `codec::most_payload`
  (`crates/cladefs_wire/src/codec.rs:751,762`) permits `MAX_PAYLOAD + MAX_ROOT (+ REQUEST_BYTES)`
  (`64 MiB + 4104` bytes) for inline `WRITE` + `WRITE_ROOT`, while `AsyncReceiver::receive`
  (`crates/cladefs_wire/src/wire.rs:1647`) rejects `header.len > MAX_PAYLOAD +
  size_of::<Header>()` (`64 MiB + 72`), disconnecting valid VM writes.
- **`memory_backend` `MAP_RANGES` vs `ToVmm::MAX` & `MAX_FDS` (`15131`):** `Vm::restore_window`
  (`crates/cladefsd/src/memory_backend/handler.rs:835-864`), `restore_windows` (`handler.rs:805-821`),
  and `map_window` chunk by `MAP_RANGES = 16384` `WindowEntry` items. Because `Vm::list_extent`
  (`handler.rs:1123-1153`) emits one `Entry::File` per 1 MiB part (up to 64 parts per 64 MiB
  extent), a single chunk expands to ~85.7 MiB (`> ToVmm::MAX = 64 MiB`) and can exceed `MAX_FDS`
  (64), hitting `assert!(fds.len() <= MAX_FDS)` in `cladefs_wire::memory_backend::protocol::send`.
- **Ephemeral `next_sequence` vs `LocalCheckpoint` & `spent` (`15160`):** Both
  `Recovering::open_ephemeral` (`crates/local_cell/src/cell/ephemeral.rs:612-620`) and
  `Recovering::open_ephemeral_delta` (`ephemeral.rs:757-767`) recompute `next_sequence` solely from
  `max(live_own.sequence + 1)`, discarding `replay.next_sequence` (loaded at line 593 from
  `LocalCheckpoint.next_sequence`) and ignoring `spent`. Freeing the highest own extent and
  reopening regresses `next_sequence` into `spent` (`SpentExtent` bricking writes and violating
  `next_sequence > max(spent)` on promotion).

**What changes (derive both sides from one helper/constant).**

1. **Multi-block `SuperBlockHeader` reader (`15148`):** Update `read_header_from_extent` to read
   across journal block boundaries (up to `DEFAULT_MAX_SERIALIZED_RECORD_SIZE` + magic/version
   header, reusing `JournalReader`'s multi-block read path) so every header `write_to_extent`
   accepts round-trips cleanly.
2. **One `SpanBudget` invariant (`15146`, `15147`):** Keep at least one span of headroom below
   `MAX_ROOT_SPANS` (64) across clean close or trigger synchronous compaction on writable mount
   when `root.journal_spans.len() == MAX_ROOT_SPANS` before allocating a new span, AND enforce
   `<= MAX_ROOT_SPANS` inside `JournalReader::try_push_stream_span`.
3. **One `codec::MAX_WIRE_PAYLOAD` constant (`15133`):** Derive `AsyncReceiver::receive`'s (and
   `Receiver::receive`'s) outer ceiling directly from `codec::MAX_WIRE_PAYLOAD = MAX_PAYLOAD +
   MAX_ROOT + REQUEST_BYTES`, leaving per-kind limits to `admit` / `codec::most_payload`.
4. **Streaming `MapFrameBuilder` in `memory_backend` (`15131`):** Delete `MAP_RANGES` chunking.
   Build `ToVmm::Map` frames through one `MapFrameBuilder` that tracks serialized JSON byte size
   (`<= ToVmm::MAX`) and attached fd count (`<= MAX_FDS`), flushing a frame right before adding an
   `Entry` or fd would cross either limit (used by `restore_window`, `restore_windows`,
   `map_window`, and `share_window_range`).
5. **One `next_sequence_after(replay_next, live_own, spent) -> Result<u64>` helper (`15160`):**
   Compute `max(replay_next, max(live_own) + 1, max(spent) + 1)` with `checked_add(1)` in one
   shared function called by both `open_ephemeral` and `open_ephemeral_delta`, and assert
   `next_sequence > max(spent)` in `local_cell`'s `State::audit`.

**Affected files & rough scope.** Small–Medium (`S–M`): `crates/fxfs/src/object_store/journal/{super_block.rs,
../journal.rs}`, `crates/cladefs_wire/src/{codec.rs, wire.rs}`,
`crates/cladefsd/src/memory_backend/handler.rs`, `crates/local_cell/src/cell/ephemeral.rs`.

**Format ratchet check.** **None.** `fxfs` v66 (`SuperBlockHeader` & `MAX_ROOT_SPANS = 64`),
`cell directory` v19 (`LocalCheckpoint` already persists `next_sequence` and `spent`), and
intra-build wire formats need no version bump. (Do *not* raise `MAX_ROOT_SPANS` or alter
`SuperBlockHeader` on-disk layout — either would require bumping `fxfs` `66 -> 67`.)

**Proof.** Ignored reproducers `test_super_block_header_near_block_size_round_trips` (15148),
`test_writable_mount_with_max_root_spans_succeeds` (15146),
`test_crafted_journal_stream_spans_are_bounded` (15147),
`async_receiver_accepts_max_payload_inline_write_with_root` (15133),
`restore_window_with_multipart_extents_must_not_exceed_to_vmm_max` (15131), and
`reopened_ephemeral_cell_does_not_regress_next_sequence_into_spent` (15160) pass.

---

## 5. macOS HVF unified `GuestMapping` authority & fail-closed coverage

**What's wrong now.** Four macOS Hypervisor.framework bugs (`libmachine` and `libmachine-firecracker`)
arise because host `mmap` protection, file-length validation, HVF stage-2 `hv_memory_flags_t`,
vCPU abort dispatch, and initial memory-backend coverage are managed by separate, uncoordinated
calls:

- **Stage-2 RWX over `PROT_NONE` + infinite retry loop (`15102`):** `GuestRam::map(...,
  Backing::None)` (`crates/libmachine/src/backend/hvf/ram.rs:148-174`) maps `PROT_NONE` in host VA
  and then calls `GuestRam::rebind` (`ram.rs:267-290`), which unconditionally calls `hv_vm_map(...,
  HV_MEMORY_READ | HV_MEMORY_WRITE | HV_MEMORY_EXEC)`. Guests read and write unmapped `Entry::None`
  ranges without faulting, and any host read (`virtio` / `private_runs` -> `write_private`) hits
  `SIGSEGV`. Merely skipping `hv_vm_map` would instead spin vCPUs forever because
  `Vcpu::exception` (`crates/libmachine/src/backend/hvf/mod.rs:954-959`) treats *any* abort inside
  `ram.holds(e.physical_address)` as `ExitKind::AccessRetried`.
- **Hardcoded RW in `PciHost::map_memory` (`15103`):** `PmemDevice::new`
  (`crates/libmachine/src/devices/virtio/pmem.rs:89-122`) opens `read_only: true` files with
  `PROT_READ`, then `hvf::Vm::map_memory` (`crates/libmachine/src/backend/hvf/mod.rs:510-519`)
  hardcodes `HV_MEMORY_READ | HV_MEMORY_WRITE`, failing every read-only `virtio-pmem` with
  `HV_ERROR (0xfae94001)`.
- **`Entry::File` mapped past EOF (`15107`):** `BackendMemory::apply`
  (`crates/libmachine-firecracker/src/backend.rs:259-271`) and `GuestRam::map` never verify
  `file_offset.checked_add(len) <= file.metadata()?.len()` before `mmap`, causing host `SIGBUS` on
  first touch of a truncated/0-byte file.
- **Partial guest RAM accepted on `MapRefused` before `Ready` (`15106`):** `BackendMemory::connect`
  (`crates/libmachine-firecracker/src/backend.rs:97-112`) sends `FromVmm::MapRefused` when `apply`
  fails and *keeps looping* until `ToVmm::Ready`, booting the VM with partially mapped guest RAM
  instead of failing hard like the post-ready reader thread (`backend.rs:146-162`).

**What changes (one `MappingRights` / `GuestRam` mapping table).**

1. **Derive HVF stage-2 flags from one `MappingRights` type (`15102`, `15103`):**
   - Replace raw `prot` + hardcoded `HV_MEMORY_*` flags with `enum MappingRights { None, ReadOnly,
     ReadWrite, ReadWriteExec }` that produces *both* host `mmap` `prot` and HVF `hv_memory_flags_t`
     (`None` -> `PROT_NONE` + `hv_vm_unmap` only, never `hv_vm_map`; `ReadOnly` -> `PROT_READ` +
     `HV_MEMORY_READ`; `ReadWriteExec` -> `PROT_READ | PROT_WRITE` + `HV_MEMORY_READ |
     HV_MEMORY_WRITE | HV_MEMORY_EXEC`). Pass `MappingRights` through `PciHost::map_memory` so
     read-only `virtio-pmem` maps `ReadOnly` cleanly (**15103**).
   - Track mapped vs `Backing::None` subranges inside `GuestRam`'s `bound` lock (`mapped: RangeSet`
     or `unmapped: BTreeSet<Range<u64>>`): `GuestRam::holds_mapped(pa)` returns `false` for
     `Backing::None` ranges so `Vcpu::exception` terminates cleanly with an unmapped-access fault
     instead of spinning in `AccessRetried`, and `GuestRam::private_runs()` skips `Backing::None`
     ranges so `mincore`/`persist` never touches `PROT_NONE` pages (**15102**).
2. **File-bounds check inside `GuestRam::map(Backing::File)` (`15107`):** Validate
   `file_offset.checked_add(len) <= fstat(fd).st_size` once inside `GuestRam::map` (and
   `BackendMemory::apply`) before calling `mmap`, returning `Err` (`FromVmm::MapRefused`) on
   overflow or short files.
3. **Fail-closed initial coverage in `BackendMemory::connect` (`15106`):** Immediately `return
   Err(...)` after sending `FromVmm::MapRefused` during connect, and track covered byte ranges so
   `ToVmm::Ready` is rejected unless `[0..size)` is completely covered.

**Affected files & rough scope.** Small–Medium (`S–M`): `crates/libmachine/src/backend/hvf/{ram.rs,
mod.rs}`, `crates/libmachine/src/devices/virtio/pmem.rs`,
`crates/libmachine-firecracker/src/backend.rs` (macOS-local tests per `AGENTS.md`'s `libmachine`
exception).

**Format ratchet check.** **None.** Pure runtime hypervisor mapping and memory-backend handshake
semantics.

**Proof.** Ignored reproducers `guest_ram_backing_none_must_not_panic_or_hang_vcpu` (15102),
`read_only_pmem_must_map_and_enforce_read_only` (15103),
`connect_must_fail_after_map_refused_before_ready` (15106), and
`apply_must_reject_entry_file_past_eof` (15107) pass on macOS HVF.

---

## 6. Fence-before-drain lifecycle & ownership-bound shutdown gates

**What's wrong now.** Five major bugs across `local_cell`, `fxfs-posix`, `machined`, and
`libmachine::agent` share one lifecycle violation: teardown either drains before fencing new work,
drops dirty owners before their sync barrier, or drops without stopping workers / bounding waits
(the same structural pattern echoed in `cladefs_fuse` **15165/15166** and guest unmount **15092**):

- **`LocalCell::close` race & claim-free post-close `Drop` writes (`15161`):** `LocalCell::close`
  (`crates/local_cell/src/cell.rs:1775-1854`) drops `self.flushing` at line 1793 while `standing`
  stays `Open` across `dir.settle()` (line 1797), `checkpoint(true)` (line 1815), and `wait_framed`
  (line 1826). Any concurrent `commit_ordered()` passes `Writable::check`, returns `Ok(())`, and
  is **silently lost** when `close()` releases `self.opened` (`Claim`). Worse, `flush_locked`
  (`cell.rs:3608`) checks `Readable::check` (which permits `Standing::Closed`) instead of
  `self.opened`: when a stale closed `Arc<LocalCell>` later drops (`cell.rs:4307-4323`), it runs
  `flush_locked()` and writes/removes files in a cell directory already reopened by a new
  `LocalCell` without holding `Claim`.
- **Evicting unsynced `Cached<F>` handles swallows writeback errors & drops dirty pages (`15159`):**
  `Segments::fill` (`crates/local_cell/src/segments.rs:1151-1160`, `FULL_OPEN_LIMIT = 2`) and
  `OwnFiles::sealed` (`crates/local_cell/src/state.rs:1186,1226-1230`, `Weak<F>` in `unsynced`)
  drop unsynced `Cached<F>` handles before `LocalCell::flush`. `Cached::drop` -> `Shared::closed`
  (`crates/local_cell/src/pages.rs:1419-1430`) logs and **swallows** `ENOSPC`/`EIO` writeback
  errors, `Shared::drop` (`pages.rs:1435-1452`) discards all dirty pages from RAM, and
  `Syncs::sync_files` (`durability.rs:415-431`) later opens and syncs a 0-byte file by path —
  committing corrupted ciphertext or truncated own-extent files with `Ok(())`.
- **Safe-API use-after-free on `Fxfs::close(self)` (`15130`):** `Fxfs::unlink_later`
  (`crates/fxfs-posix/src/lib.rs:1525-1642`) spawns up to 3 background worker tasks holding raw
  `FxfsRef(self as *const Self)`, dereferenced via `unsafe { &*fs.0 }`. Yet `Fxfs::close(self)`
  (`lib.rs:568-575`) calls only `self.drain_all().await` (omitting `self.stop_delayed().await`)
  and moves/drops `Fxfs` while all 3 workers remain alive with dangling pointers.
- **Post-shutdown VM creation in `machined::Machines::close` (`15108`):** `Machines::close`
  (`crates/machined/src/machines.rs:366-377`) calls `std::mem::take(&mut *lock(&self.entries))`
  without setting a `closed` state under the mutex, letting in-flight or open-stream `CreateMachine`
  / `StartMachine` RPCs insert and boot orphaned `machined-vm` helpers after shutdown starts.
- **Unbounded `Process::drop` deadlock on stalled `Replay` (`15122`):** `Process::release`
  (`crates/libmachine/src/agent.rs:1223-1251`) awaits `w.after_replay()` (line 1225) *before*
  setting the 1-second timeout (`link.set_timeout(Some(Duration::from_secs(1)))` at line 1231). A
  wedged guest with zero vsock credit blocks the `"libmachine-replay"` thread and permanently
  deadlocks `drop(process)`.

**What changes (Fence -> Drain -> Release Claim, and ownership-bound resources).**

1. **Claim-witnessed `LocalCell` close & flush (`15161`):**
   - Add `Standing::Closing` (refusing new `Writable` commits/writes immediately under
     `committing`/state lock) **before** the final `flush_locked` + `dir.settle()` +
     `checkpoint(true)` + `wait_framed`, then transition `Closing -> Closed` and drop `self.opened`
     (`Claim`) **last**.
   - Require a `&Claim` witness (borrowed from `self.opened`) for `flush_locked` and `remove_raw`,
     and make `Drop::drop` a strict no-op whenever `self.opened` is `None`. Post-close disk I/O
     without `Claim` becomes a compile error.
2. **Unsynced dirty files cannot drop their `Shared` pages (`15159`):**
   - Never drop the last strong handle to an unsynced dirty `Cached<F>` file silently: either hold
     a strong `Cached<F>` (or explicit `DirtyPin` in `Syncs`) until `Syncs::sync_files` finishes
     syncing, OR make handle eviction call an explicit fallible `file.flush_and_close()?` that
     records/propagates any backing `ENOSPC`/`EIO` into `Syncs` (and retains dirty pages in the
     cell page cache per Wave 1 #5's leased flush so a retry can rewrite them). Pair with Wave 1 #5
     so transient writeback errors fail the commit cleanly instead of committing zeros.
3. **Delete raw `*const Fxfs` workers in `fxfs-posix` (`15130`):**
   - Move the state shared with delayed-unlink workers into an `Arc<FxfsInner>` (deleting `FxfsRef`
     and its `unsafe` dereferences completely), and call `self.stop_delayed().await` inside
     `Fxfs::close(self)` so workers always drain and exit before `close` returns.
4. **Closed-state enum in `machined::Machines` (`15108`):**
   - Replace `entries: Mutex<HashMap<..>>` with `enum Registry { Open(HashMap<..>), Closed }`.
     `Machines::close` atomically swaps `Open(map) -> Closed` under the mutex; `insert`, `create`,
     and `start` return `Status::unavailable` when `Closed`.
5. **Bounded/cancellable `Replay` on `Process::release` (`15122`):**
   - Cancel or arm the 1-second link timeout on the active replay link *before* waiting in
     `w.after_replay()` (or skip replaying buffered stdin when releasing/dropping a `Process`), so
     `Drop` is always bounded to `<= 1 s` regardless of guest cooperation.

**Affected files & rough scope.** Medium (`M`; load-bearing `local_cell` close/writeback paths
require two reviews + Shuttle/crash verification): `crates/local_cell/src/{cell.rs, pages.rs,
segments.rs, state.rs, durability.rs}`, `crates/fxfs-posix/src/lib.rs`,
`crates/machined/src/machines.rs`, `crates/libmachine/src/agent.rs`.

**Format ratchet check.** **None.** Pure in-memory ownership, close ordering, and writeback error
propagation.

**Proof.** Ignored reproducers `close_does_not_lose_concurrent_commit_ordered` (15161),
`evicted_segment_writeback_failure_does_not_silently_corrupt_committed_extent` &
`evicted_own_extent_writeback_failure_does_not_silently_commit_empty_file` (15159),
`close_must_stop_delayed_unlink_workers_before_dropping_fxfs` (15130),
`close_rejects_subsequent_machine_insertion` (15108), and
`dropping_process_during_stalled_replay_does_not_deadlock` (15122) pass.

---

## 7. Guest kernel DAX lock-context, per-volume unmount quiescence & freeze compaction guard

**What's wrong now.** Three load-bearing guest bugs expose missing lock-hierarchy and volume-teardown
contracts across `guest/linux/fs/cladefs/` and `guest/rust/cladefs-linux/`:

- **`invalidate_lock` self-deadlock inside DAX reclaim (`15091`):** Every caller of
  `cladefs_dax_zero_part` (`guest/linux/fs/cladefs/dax.c:3792` — `ftruncate`, `fallocate`
  punch/zero, extending `pwrite`, growing `FICLONERANGE`) holds `inode->i_mapping->invalidate_lock`
  exclusively. When the target chunk is unmapped and the same inode's clean ranges fill `dax->pool`
  (or `vm.max_map_count` triggers `cladefs_dax_make_room` at `dax.c:1364,1626`),
  `cladefs_dax_reclaim_range` (`dax.c:894-922`) calls `down_write_trylock(&inode->i_mapping->invalidate_lock)`
  (line 908), which fails for `3000 * 10 ms = 30 s` and returns `-ENOSPC` even on a truncate shrink.
- **Cross-volume `igrab()` UAF during multi-volume unmount (`15092`):** `cladefs_dax_stop(dax)`
  (`guest/linux/fs/cladefs/super.c:3206-3220`, board 12453) stops only the budget worker
  `dax->work`. Two other cross-volume walkers — `cladefs_dax_settle` (`dax.c:3475-3497`, via
  `cladefs_dax_inode_of` at `dax.c:2274`) and `cladefs_dax_reclaim_range` (`dax.c:902-905`) —
  still call `igrab(file->inode)` on an unmounting volume's inodes while `kill_anon_super` ->
  `evict_inodes(sb)` runs. Because `igrab()` does not check `SB_ACTIVE`, `evict_inodes` emits
  `VFS: Busy inodes after unmount`, `cladefs_vfs_kill_sb` frees `cladefs_vfs_info` and `Fxfs`, and
  the surviving volume's writeback/reclaim dereferences freed memory (kernel UAF / oops).
- **`FIFREEZE` D-state deadlock on graveyard journal space (`15172`):** `Filesystem::freeze`
  (`guest/rust/cladefs-linux/src/fs.rs:280-285`) calls `journal.pause_compactions().await` *before*
  `self.filesystem.graveyard().flush().await`. Graveyard tombstone/trim transactions run with
  `skip_journal_checks: false` (`crates/fxfs/src/object_store/graveyard.rs:231,1096-1100`). When
  unlinked FDs closed concurrently (which bypass `SB_FREEZE_WRITE`) push tombstones past
  `reclaim_size` (8 MiB), `Journal::check_journal_space()` (`crates/fxfs/src/object_store/journal.rs:1790-1829`)
  blocks forever on `reclaim_event` because `inner.disable_compactions` is `false` while
  `inner.compactions_paused` stops `flush_task` (`journal.rs:2028`) from compacting — permanently
  wedging `FIFREEZE` in uninterruptible D-state. In the same file, `Filesystem::close`
  (`fs.rs:218-239`) drops `Frozen` guards without calling `journal.resume_compactions()` before
  `self.filesystem.close().await`.

**What changes (explicit lock context, single cross-volume grab gate, RAII freeze guard).**

1. **Thread `struct inode *locked_inode` into DAX reclaim (`15091`):** Pass the caller's already
   write-locked `inode` (or `NULL`) through `cladefs_dax_alloc_window` / `cladefs_dax_make_room` ->
   `cladefs_dax_reclaim` -> `cladefs_dax_reclaim_range`. When `inode == locked_inode`, skip
   `down_write_trylock` and `filemap_invalidate_unlock` (the caller already owns
   `invalidate_lock` exclusively), letting `ftruncate`, `fallocate`, `pwrite`, and `FICLONERANGE`
   reclaim the inode's own clean ranges immediately.
2. **One `cladefs_dax_try_grab_file(dax, file)` choke point + per-volume quiesce (`15092`):**
   - Give each `struct cladefs_dax_volume` a `bool unmounting` flag and an atomic `cross_users`
     count (with a waitqueue), protected by `dax->files_lock`.
   - Route **all** cross-volume inode grabs (`dax->work`, `cladefs_dax_settle`,
     `cladefs_dax_reclaim_range`) through one helper that refuses `vol->unmounting` and increments
     `vol->cross_users` before calling `igrab(file->inode)`, pairing every `iput(inode)` with a
     `cross_users` decrement + wake.
   - In `cladefs_vfs_kill_sb`, call `cladefs_dax_quiesce_volume(dax, vol)` (set `vol->unmounting =
     true` under `dax->files_lock` and wait for `vol->cross_users == 0`) **before**
     `kill_anon_super(sb)` enters `evict_inodes(sb)` — eliminating busy inodes and UAF across every
     cross-volume walker at once.
3. **Drain graveyard before pausing compactions + RAII `CompactionPauseGuard` (`15172`):**
   - Replace imperative `pause_compactions()` / `resume_compactions()` with an RAII
     `CompactionPauseGuard` held inside `Frozen` (and dropped before `self.filesystem.close().await`
     in `Filesystem::close()`), making leaked paused compactions unrepresentable.
   - Drain `graveyard().flush().await` *before* acquiring `CompactionPauseGuard` (and ensure any
     residual graveyard flush while compactions are paused cannot stall on `check_journal_space`,
     e.g., either checking `inner.compactions_paused` alongside `inner.disable_compactions` for
     freeze-scoped graveyard transactions or draining in a loop until empty before holding
     compactions/commits).

**Affected files & rough scope.** Medium (`M`; load-bearing guest kernel + Rust guest FS — requires
two reviews and guest kernel rebuild + `//guest/sim` + KVM e2e verification):
`guest/linux/fs/cladefs/{dax.c, super.c, data.c}`, `guest/rust/cladefs-linux/src/fs.rs`,
`crates/fxfs/src/object_store/journal.rs`.

**Format ratchet check.** **None.** Pure in-kernel locking, unmount quiescence, and freeze
orchestration.

**Proof.** `bazel test //guest/sim:zero_part_window_full_test` (15091),
`bazel test //guest/sim:unmount_igrab_race_test` (15092), and KVM guest check
`freeze_deadlocks_on_graveyard_journal_space` (15172) pass and graduate out of `known/` /
`Suites::Known`.

---

## Combined 3-Wave Roadmap

Unified execution order across **Wave 1 (~60 bugs)**, **Wave 2 (32 bugs)**, and **Wave 3 (57 bugs)**
— all **~149 proven bugs**, ordered by dependency, blast radius, and leverage per unit of cost:

| Phase | Items (Wave & #) | Primary crates / layers | Bugs covered (Wave 3 bold) | Cost | Load-bearing? | Format bump? |
|---|---|---|---|---|---|---|
| **Phase 1: Immediate `S` / `S–M` zero-risk wins (parallel)** | W1 #1 (fault classifier), W1 #4 (audits + 15069), W2 #1 (fail-closed auth/MAC), W2 #6 (`SingleFlight` + 1-shard cache), **W3 #2** (`libmachine::net` proxy) | `host_fs`, `cladefsd`, `extent_keys`, `extent_frame`, `bucket_cell`, `cladefs_core`, `libmachine/net` | ~15 + **15116–15118** | S each | No | None |
| **Phase 2: Untrusted boundary sweep (parallel)** | W1 #3 + W2 #3-delta + **W3 #3-delta** (all decoders, `DeviceQueue`, `Snapshot`, `Vsock` `ListenPort`, `dax_window_size`, `LayerData`, `JournalSpan`, `ServeMemory`, `ephemeral_host::not_its_on`) | `libmachine`, `machined`, `extent_frame`, `local_cell`, `block_device`, `fxfs`, `cladefsd`, `cladefs_core` | ~24 + **15099, 15100, 15104, 15119–15121, 15143, 15147, 15157, 15174** | S–M | No | None (reader-side tightening; verify `formats/` corpora) |
| **Phase 3: Transactional state, symmetry & multi-bucket/HVF authority** | **W3 #1** (prepare-then-commit + `PlaceGuard`), **W3 #3** (member ratchet, foreign-mirror GC, JBOD `Reconciling`), **W3 #4** (framing, `SpanBudget`, `MapFrameBuilder`, `next_sequence`), **W3 #5** (HVF `GuestMapping` + `connect` coverage) | `cladefsd/memory_backend`, `libmachine`, `libmachine-firecracker`, `block_device`, `fxfs`, `cladefs_core`, `cladefs_fs`, `bucket_cell`, `gc_wasm`, `cladefs_wire`, `local_cell` | **15101–15103, 15105–15107, 15128, 15131, 15133–15135, 15145–15146, 15148, 15150–15151, 15160, 15162, 15170, 15173** | S–M each | Mixed (`fxfs` replay) | None |
| **Phase 4: Security & durability core (`M`)** | W1 #2 (`Forgets` + `ForkableVersion` + FUSE `SlotLease`, incl. 15090, 15096, **15152–15156**, **15165–15167**), W2 #2 (punch-by-default slabs + RAII `WindowState` + 2-stage `BlockDevice`), W2 #3 (single-authority promotion/migration/checkpoints) | `bucket_cell`, `cladefs_core`, `cladefs_fuse`, `cladefsd`, `block_device` | ~18 + **15152–15156, 15165–15167** | M each | Yes (security/durability) | None |
| **Phase 5: Multi-tenant quotas & bounded admission (`M`)** | W2 #4 (conserving `Pledge` + bounded `Mirrors`/`FastWalSink`/`stream`/`Vm::connect`) + **W3 delta** (`Weak` `Allotment`/`Group`, stream `STALL` watchdog, bounded `prefault`, `Vm::answered` deadline, `virtio_extent` `take_requests` cap) | `local_cell`, `bucket_cell`, `cladefsd`, `virtio_extent` | 6 + **15123–15126, 15132, 15171** | M | Yes (`footprint`) | None |
| **Phase 6: Load-bearing storage & teardown (`M–L`, 2 reviews + Shuttle/crash)** | W1 #5 (leased flush in `local_cell`), **W3 #6** (fence-before-drain `LocalCell::close` + dirty-pin eviction + `Fxfs::close` `Arc` + `Machines::close` + `Process::drop`), W2 #5 (Fxfs atomic grow/trim + exact refcounts + `NoExtent` replay, incl. **15129**, **15144**) | `local_cell`, `fxfs`, `fxfs-posix`, `machined`, `libmachine/agent` | 7 + **15108, 15122, 15129–15130, 15144, 15159, 15161** | M–L | Yes (2 reviews) | None |
| **Phase 7: Load-bearing guest kernel (`M`, parallel with Phases 5–6)** | W1 #6 (guest DAX one dirty truth) + **W3 #7** (`locked_inode` reclaim, per-volume unmount quiescence, `FIFREEZE` `CompactionPauseGuard`) | `guest/linux/fs/cladefs`, `guest/rust/cladefs-linux`, `crates/fxfs/src/object_store/journal.rs` | 3 + **15091, 15092, 15172** | M | Yes (2 reviews) | None |

### Format-version summary across all 3 waves

- **Required format bumps: ZERO.** Every recommended structural change across Waves 1, 2, and 3
  eliminates all ~149 proven bugs with `storage = 2` and `fxfs = 66` untouched.
- **Reader-side decoder tightening (not a version bump; verify `formats/` corpora and notify user
  before landing):** Wave 1 #3 plus its Wave 2/3 extensions (`extent_frame`, `local_cell` WAL &
  `local-checkpoint`, `block_device` v2, `fxfs` `LayerData` & `JournalSpan`, `libmachine` snapshots).
- **Optional future cleanups that WOULD bump `storage` (`2 -> 3`) — require direct user
  confirmation in conversation (`AGENTS.md`):**
  1. *Wave 2 #3 optional alternative:* collapsing the four cell-directory marker files into a typed
     `phase` field in `cell directory` v20 (`storage` `2 -> 3`).
  2. *Wave 3 #3 optional alternative:* lifting per-bucket `formats` gates into one cluster-wide
     ratchet in the root bucket's `registry` (`bucket layout` bump, `storage` `2 -> 3`).
