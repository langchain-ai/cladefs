# Architecture from bugs, Wave 8 (2026-11-30)

Read-only design review of `main` at `df806a574`, synthesizing the **8 newly proven major bugs**
filed after Wave 7 (`64a3f4ec6`, [2026-11-30-architecture-from-bugs-wave7.md](2026-11-30-architecture-from-bugs-wave7.md)):
boards **15309–15312** and **15313–15316**.

Wave 1–7's structural designs are **not repeated here**; the cross-reference table below folds in
the exact deltas for the **4 Wave 8 bugs** that extend earlier counter-ceiling and pre-MAC framing
themes (**15309–15312**), while the ranked sections below focus on the **4 bugs** exposing **new
structural fault lines** in host daemon stream fencing, listener lifecycle management, and
memory-backend region typing (**15313–15316**), plus the single shared boundary in `extent_frame`
that closes both local-disk (**14728**) and bucket-object (**15312**) pre-MAC OOMs at once.

---

## The Wave 8 diagnosis

Wave 7 exposed unchecked monotonic counters and ordering errors in control-plane state machines.
Wave 8's bugs — spanning `cladefsd`, `libmachine`, `bucket_cell`, `local_cell`, `block_device`,
and `extent_frame` — reveal an eighth recurring fault line at the boundary between **OS-level
concurrency primitives, shared host-daemon state machines, and cross-crate untrusted decoders**:

**Host daemons and VMM helpers lean on OS socket side-effects (`shutdown(2)`, `unlink(2)`) as
synchronization fences, publish irreversible connection/listener state before fallible setup
completes, represent mutually exclusive window modes as optional product fields instead of sum
types, and omit decode-time ceilings in shared frame/counter parsers so every caller inherits the
same panic, wrap, or OOM.**

| Structural anti-pattern | Concrete manifestation on `df806a574` | Wave 8 bugs |
|---|---|---|
| Relying on `AF_UNIX` `shutdown(SHUT_RDWR)` + `in_flight == 0` as a stream-takeover fence | `Connection::begins` (`cladefsd/src/server/stream.rs:843-850`) calls `older.shutdown(Shutdown::Both)` and `wait_idle()`, assuming the old stream cannot admit further requests. On Linux `AF_UNIX SOCK_STREAM`, `shutdown(SHUT_RDWR)` does not discard bytes already queued in `sk_receive_queue`; `EPIPE` on `write_replies` drops queued replies, releasing both `credit` and `in_flight` to `0`, waking Stream 1's blocked `read_requests` to read its buffered `COMMIT` body and mutate the cell root **after** Stream 2 has taken over | 15315 |
| Publishing irreversible connection/listener state and spawning accept threads before fallible attach/restore | `Connection::serve_guest_stream` (`cladefsd/src/server/stream.rs:580-639`) writes `frozen`, permanently sets `stream_window: OnceLock`, sets `stream_disk = true`, spawns `"cladefsd stream accept"`, and installs `GuestStream::Listening` **before** awaiting `attach_disk()` or `restore_window()`. Any failure (`ENOSYS`, `EBUSY`, I/O error) leaks a live accept thread serving an unattached `capacity = 0` disk and permanently wedges retries with `EEXIST` | 15314 |
| Mutually exclusive memory-region modes modeled as product fields (`Option<Disk>` alongside `pieces`/`mapped`) with per-op ownership checks | `Region` (`cladefsd/src/memory_backend/handler.rs:349-367`) stores `pieces`/`mapped`/`pending` next to `disk: Option<Disk>`. `attach_disk` and `detach_disk` enforce mutual exclusion and `Arc::ptr_eq(&disk.cell, cell)`, while `map_window` (line 2031) never checks `region.disk.is_some()` (clobbering live `F_DISK` VMAs with `mmap(MAP_FIXED)`), and `resize_disk` (line 1269), `commit_disk` (line 1331), and `discard_disk` (line 1538) take only `device: &str` with no cell-ownership verification | 15316 |
| Uninterruptible blocking `UnixListener::incoming()` OS threads dropped via `remove_file` alone | `vsock_unix::Server::start` (`libmachine/src/vsock_unix.rs:59-98`) spawns a blocking `"vsock-accept"` thread; `Server::drop` (lines 101-106) sets `stopped` and unlinks `self.path`, which does not wake `accept(2)` on macOS or Linux — permanently leaking 1 OS thread, 1 listener FD, and 1 `Arc<Vsock>` on every VM teardown | 15313 |
| Unchecked `u64::MAX` monotonic counters outside `bucket_cell` control heads & unbounded `Frame::of_trailer` | `StartFile::read`/`write` (`local_cell/src/wal.rs:113-153`) panics or wraps `serial` to `0` (rolling WAL start back to slot 1 at `u64::MAX`); `identity::parse_registry`/`add`/`record_master_key` (`bucket_cell/src/identity.rs:142-159, 323, 393`) panics or wraps `version` to `0` (permanently splitting cluster registry replication via `spread`); `Root::decode`/`BlockDevice::flush` (`block_device/src/format.rs:320`, `block_device.rs:631`) panics or wraps `minted` to `0` (colliding with live extents); `extent_frame::Frame::of_trailer` (`extent_frame/src/lib.rs:1411-1447`) imposes no ceiling on `footer_len`/`parts()`, causing `bucket_cell::object::tail` (`object.rs:62-81`) to issue a multi-GiB pre-MAC `get_range` and OOM `cladefsd` | 15309, 15310, 15311, 15312 |

---

## How Wave 8 extends Waves 1–7 (not repeated below)

These **4 bugs** directly extend Wave 7 #1 and Wave 1 #3 across crates that were outside those
waves' immediate scope:

| Earlier change | Wave 8 bugs | Exact delta to fold in |
|---|---|---|
| **Wave 7 #1 Bounded monotonic counter newtypes & `#[deny(clippy::arithmetic_side_effects)]`** | **15309**, **15310**, **15311** (3) | Wave 7 #1 targeted unauthenticated bucket control objects (`Head`, `CollectorLease`, `Checkpoint`, `EventLog`, `Evidence`). Wave 8 proves the exact same defect exists in **every persisted monotonic sequence counter** across host WALs, cluster registries, and shared block devices: **(15309)** reject `Slot::serial == u64::MAX` in `StartFile::read` / `slots()` and use `checked_add(1)` in `StartFile::write` (`crates/local_cell/src/wal.rs:113-153`) so a crafted host-disk WAL file can never panic or wrap slot 0 past slot 1 to roll the WAL start backwards; **(15310)** reject `Registry::version == u64::MAX` in `identity::parse_registry` and use `checked_add(1)` in `identity::add` (`identity.rs:323`) and `identity::record_master_key` (`identity.rs:393`) so `identity::spread`'s `copy.version >= registry.version` can never permanently split cluster registries; **(15311)** reject `Root::minted == u64::MAX` in `Root::decode` (`crates/block_device/src/format.rs:320`) and use `checked_add(1)` in `BlockDevice::{stage, flush, commit_root}` (`crates/block_device/src/block_device.rs:542, 631, 687`) so a shared fork or crafted disk root can never panic or wrap extent sequences back to `0`. Add `#[deny(clippy::arithmetic_side_effects)]` to all three modules. |
| **Wave 1 #3 Untrusted input bounded by types & pre-MAC validation** | **15312** (1) | **15312** is the bucket-object twin of local-disk **14728** (`local_cell/src/framed.rs`): both callers trust `extent_frame::Frame::of_trailer` before CRC/MAC verification. Fix the shared contract once in `extent_frame` (detailed in §4 below) rather than patching `local_cell` and `bucket_cell` independently. |

---

## Ranked Wave 8 structural changes

Ranked by **bug classes deleted per unit of cost**:

| # | Change | Wave 8 bugs eliminated | Bug classes deleted | Cost | Format ratchet |
|---|---|---|---|---|---|
| 1 | Generation-fenced guest streams & prepare-before-publish `GuestStream` state machine (`cladefsd/src/server/stream.rs`) | 15314, 15315 | Post-takeover stale `COMMIT` execution & silent cell-root rollback/corruption from `sk_receive_queue` buffered requests; leaked accept threads serving unattached `capacity = 0` disks and permanent `EEXIST`/`OnceLock` retry wedging after failed `GUEST_STREAM` setup | M | None |
| 2 | Sum-typed `RegionKind` & single owner-checked `Vm::disk_mut` (`cladefsd/src/memory_backend/handler.rs`) | 15316 | Dual-mode `F_DISK` + extent-mapped VMA clobbering (`mmap(MAP_FIXED)` over a live disk region); cross-cell `commit_disk`/`discard_disk`/`resize_disk` corruption without ownership checks | M | None |
| 3 | Shared interruptible OS-thread `UnixListener` lifecycle (`libmachine/src/vsock_unix.rs`) | 15313 | Permanent OS thread, listening socket FD, and `Arc<Vsock>` leak on every VM teardown when `Drop` unlinks a socket without waking `accept(2)` | S | None |
| 4 | Shared `extent_frame::Frame::of_trailer` ceiling & workspace-wide persisted-counter ceiling contract | 15309, 15310, 15311, 15312 *(+ 14728)* | Pre-MAC multi-GiB OOMs across both `local_cell` and `bucket_cell` framed-object readers; debug panics and release silent-wrap rollbacks/splits/collisions across WAL slots, bucket registries, and block-device roots | S | None |

---

## 1. Generation-fenced guest streams & prepare-before-publish `GuestStream` state machine

**What's wrong now.** `crates/cladefsd/src/server/stream.rs` manages two transitions — starting a
guest stream listener (`serve_guest_stream`) and superseding an active guest stream on reconnect or
VM restore (`begins` / `read_requests`) — using scattered fields and OS socket side-effects instead
of a single atomic ownership model:

- **Socket `shutdown(Both)` + `wait_idle()` does not fence buffered requests (`15315`)**:
  `Connection::begins` (`stream.rs:834-851`) shuts down every older `UnixStream` with
  `Shutdown::Both`, appends the new stream to `open`, and waits for `self.streaming.wait_idle()`.
  Meanwhile `read_requests` (`stream.rs:869-917`) reads the 16-byte `StreamRequest` header, blocks
  in `replies.credit.take(held)` (line 898), reads the request body from `reading.read_exact`
  (line 900), and calls `self.admit(...)` (line 908) with **zero check** that its stream is still
  current. When Stream 1 has saturated `STREAM_BYTES` (64 MiB) with a 9th request (`COMMIT`)
  already queued in the kernel socket buffer:
  1. Stream 2 calls `older.shutdown(Shutdown::Both)` and blocks in `wait_idle()`.
  2. `shutdown` triggers `EPIPE` in Stream 1's `write_replies`, which drops all 8 queued replies,
     simultaneously returning `credit` **and** dropping `in_flight` to `0`.
  3. Stream 2 wakes from `wait_idle()` and starts serving, while Stream 1 simultaneously wakes from
     `credit.take(held)`, drains request 9's body from Linux's `sk_receive_queue` (which
     `shutdown(SHUT_RDWR)` preserves until read), and executes `self.admit(COMMIT)` — overwriting
     the cell's root with stale data after takeover.
- **State committed and thread spawned before fallible disk/window setup (`15314`)**:
  `Connection::serve_guest_stream` (`stream.rs:580-639`) writes `self.frozen`, irreversibly sets
  `self.stream_window: OnceLock`, sets `self.stream_disk = true`, spawns `"cladefsd stream accept"`,
  and transitions `self.guest_stream` to `GuestStream::Listening` **before** awaiting
  `self.attach_disk()` or `self.restore_window()` (lines 633-636). When `attach_disk()` or
  `restore_window()` fails (e.g., `ENOSYS` with no memory backend window, `EBUSY`, or I/O error),
  nothing rolls back: the accept thread stays alive accepting guest connections and serving `INFO`
  with `capacity = 0`, and every retry of `GUEST_STREAM` fails forever with `EEXIST` (and cannot
  clear the `OnceLock`).

**What changes.**
1. **Explicit monotonic stream generation as the sole fencing authority (`15315`)**:
   - Assign every accepted stream a monotonic `gen: u64` inside `Streaming` (or a `StreamRegistry`
     guarded by one mutex) with `active_gen: u64`, `active_readers: usize`, and `in_flight: usize`.
   - `begins()` advances `active_gen = gen`, marks all older stream `Credit` handles cancelled so
     `credit.take()` immediately returns `Err(Superseded)` instead of blocking for `EPIPE`, calls
     `older.shutdown(Shutdown::Both)` purely as a wakeup hint, and waits on the condvar until
     **both** `in_flight == 0` **and** no reader with `stream_gen < active_gen` can reach `admit()`.
   - `admit()` takes `stream_gen` and re-verifies `stream_gen == active_gen` atomically under the
     same gate that increments `in_flight` — making post-takeover execution structurally impossible
     regardless of kernel `sk_receive_queue` buffering or thread scheduling.
2. **Prepare-before-publish `GuestStream` state machine (`15314`)**:
   - Delete the scattered `stream_window: OnceLock`, `stream_disk: AtomicBool`, and `frozen`
     pre-writes; fold them into `GuestStream`:
     ```rust
     enum GuestStream {
         Unstarted,
         Starting,
         Listening(ActiveGuestStream), // owns window name, disk flag, frozen flag, listener, stop pipe, streams
         Stopped,
     }
     ```
   - `serve_guest_stream` validates inputs and transitions `Unstarted -> Starting` under a RAII
     rollback guard (which restores `Unstarted` on error or future cancellation), awaits
     `attach_disk()` / `restore_window()` **before** spawning `"cladefsd stream accept"` (detaching
     on spawn failure), and commits `Starting -> Listening(...)` only when all fallible setup has
     succeeded.

---

## 2. Sum-typed `RegionKind` & owner-checked `Vm::disk_mut`

**What's wrong now.** `Region` (`crates/cladefsd/src/memory_backend/handler.rs:349-367`) holds
fields for three mutually exclusive roles — guest RAM, extent-mapped DAX pmem window, and attached
`F_DISK` block-device window — side by side in one struct:

```rust
struct Region {
    described: GuestRegion,
    nodes: HashMap<u64, Placed>,
    pieces: BTreeMap<u64, Piece>,
    mapped: Ranges,
    pending: Ranges,
    layout: Layout,
    image_at: u64,
    disk: Option<Disk>,
}
```

Because nothing in the type system separates an extent-mapped window from an attached `F_DISK`
window, every handler must manually enforce both mutual exclusion and cell ownership. On
`df806a574` (**15316**):
- `attach_disk` (line 1177) checks `region.disk.is_some()` and emptiness of `mapped`/`pending`/
  `pieces`, and `detach_disk` (line 1596) checks `Arc::ptr_eq(&disk.cell, cell)`.
- **`map_window` (line 2031)** never checks `region.disk.is_some()`, so a second connection
  targeting the same pmem window issues `send_map` (`mmap(MAP_FIXED)`) straight over a live
  `F_DISK` window, clobbering its UFFD write-protection and VMA state while leaving `region.disk`
  populated in a corrupted dual disk+mapped state.
- **`resize_disk` (line 1269)**, **`commit_disk` (line 1331)**, and **`discard_disk` (line 1538)**
  do not even accept a `cell: &Arc<OpenCell>` argument, allowing any foreign connection/cell on the
  VM to flush, zero/punch holes in, or resize another cell's attached `F_DISK` window.

**What changes.**
1. **Replace `Region`'s overlapping fields with an exhaustive `RegionKind` enum (`15316`)**:
   ```rust
   enum RegionKind {
       GuestRam {
           nodes: HashMap<u64, Placed>,
           image_at: u64,
       },
       Window(MappedWindow), // owns pieces, mapped, pending; may transition to Disk only when empty
       Disk(Disk),           // owns cell: Arc<OpenCell>, blocks, dirty, private_nodes, discards
   }
   ```
   - `map_window` matches exclusively on `RegionKind::Window(w)` and returns `Err(Errno::EBUSY)` on
     `RegionKind::Disk(_)` — making it a compile-time impossibility to mutate `pieces`/`mapped` or
     issue `mmap(MAP_FIXED)` on an attached disk window.
   - `attach_disk` transitions `RegionKind::Window(w)` (verifying `w.is_empty()`) ->
     `RegionKind::Disk(disk)`; `detach_disk` transitions `RegionKind::Disk(disk)` ->
     `RegionKind::Window(MappedWindow::default())`.
2. **Route every disk mutation through one owner-verifying accessor (`15316`)**:
   - Add `cell: &Arc<OpenCell>` to the `MemoryBackend` request variants and `Vm` methods for
     `commit_disk`, `discard_disk`, and `resize_disk` (matching `attach_disk` and `detach_disk`).
   - Implement a single helper:
     ```rust
     fn disk_mut(&mut self, device: &str, cell: &Arc<OpenCell>) -> Result<(usize, &mut Disk), Errno>
     ```
     that looks up `window_of(device)`, requires `RegionKind::Disk(ref mut disk)`, and checks
     `Arc::ptr_eq(&disk.cell, cell)` (returning `Errno::EBUSY` on mismatch). Every disk operation
     calls `disk_mut`, deleting the entire class of omitted per-op ownership checks.

---

## 3. Shared interruptible OS-thread `UnixListener` lifecycle

**What's wrong now.** In `crates/libmachine/src/vsock_unix.rs:51-106`, `Server::start` spawns a
detached OS thread `"vsock-accept"` running a blocking `for stream in listener.incoming()` loop
holding a clone of `Arc<Vsock>`. `Server::drop` only flips `self.stopped` and calls
`std::fs::remove_file(&self.path)`. Unlinking a Unix socket path does **not** interrupt a thread
blocked in `accept(2)` on macOS or Linux, and `Server` discards the `JoinHandle`s of both
`"vsock-accept"` and `"vsock-listen"`. Every VM teardown therefore permanently leaks one OS thread,
one listening Unix socket FD, and one strong `Arc<Vsock>` reference (**15313**).

Notice the contrast with `cladefsd/src/server/stream.rs`, which already solved the exact same POSIX
problem with a non-blocking listener + `make_stop_pipe()` + `poll(2)` wakeup — yet `libmachine`
hand-rolled a naive `listener.incoming()` loop and dropped the `JoinHandle`.

**What changes.**
1. **Replace blocking `listener.incoming()` in `vsock_unix::Server` with a `poll(2)` + wakeup-pipe
   accept loop and stored `JoinHandle`s (`15313`)**:
   - Put `listener` in non-blocking mode and `poll(2)` on `[listener_fd, stop_pipe_read_fd]`.
   - Store `stop_write: OwnedFd` and `threads: Vec<JoinHandle<()>>` on `Server`.
   - In `Server::drop`, set `self.stopped = true`, close `stop_write` (immediately waking
     `"vsock-accept"` out of `poll(2)`), remove `self.path`, and join the `"vsock-accept"` (and
     `"vsock-listen"`) handles — or wake `"vsock-listen"` via a matching condvar/channel notification
     so teardown does not stall for `ACCEPT_POLL` (500 ms).
2. **Workspace hygiene rule**: prohibit spawning detached OS threads blocked in
   `UnixListener::incoming()` / `TcpListener::incoming()` without a wakeable stop mechanism and
   explicit teardown join, eliminating silent per-VM thread/FD/state leaks across both `libmachine`
   and host daemons.

---

## 4. Shared `extent_frame::Frame::of_trailer` ceiling & cross-crate counter contract

**What's wrong now.** Two separate pairs of bugs prove that trust-boundary limits enforced only in
one caller (or one crate) immediately resurface in sibling crates reading the same format or pattern:

- **Duplicate pre-MAC trailer OOMs (`14728` in `local_cell` and `15312` in `bucket_cell`)**:
  `extent_frame::Frame::of_trailer` (`crates/extent_frame/src/lib.rs:1411-1447`) checks only that
  `stored_len + footer_len + parts() * ENTRY + TRAILER` fits in `u64`, with **no upper bound** on
  `footer_len` or `parts()`. Both `local_cell::framed::read_frame` (**14728**) and
  `bucket_cell::object::tail` (`crates/bucket_cell/src/object.rs:62-81`, **15312**) parse an
  unauthenticated 64 KiB suffix and immediately allocate/read `frame.tail()` (up to gigabytes)
  **before** CRC or MAC verification, OOM-killing multi-tenant `cladefsd`.
- **Sibling `u64::MAX` counter overflows across 3 more storage crates (`15309`, `15310`, `15311`)**:
  Even after cataloging 6 bucket-control-object counter overflows in Wave 7, the exact same pattern
  survived in `local_cell::wal::StartFile` (**15309**), `bucket_cell::identity::Registry`
  (**15310**), and `block_device::format::Root` (**15311**).

**What changes.**
1. **Enforce semantic trailer ceilings once inside `extent_frame::Frame::of_trailer` (`15312`,
   `14728`)**:
   - Define explicit protocol bounds (`MAX_FOOTER_LEN`, `MAX_PARTS`, and/or `MAX_TAIL_LEN`) in
     `extent_frame` alongside `PART` and `TRAILER`, and reject any trailer exceeding them inside
     `Frame::of_trailer` before any caller computes `frame.tail()` or issues a second read/allocation.
   - Add an explicit optional caller cap (`Frame::of_trailer_bounded(&suffix, max_tail)`) for callers
     with tighter object-kind limits (e.g., segment footers vs checkpoints) while keeping the default
     bound safe against host OOM.
2. **Apply Wave 7 #1's monotonic-counter decode ceiling & `#[deny(clippy::arithmetic_side_effects)]`
   uniformly across every persistent decoder in the workspace** (`local_cell/src/wal.rs`,
   `bucket_cell/src/identity.rs`, `block_device/src/format.rs`, `block_device/src/block_device.rs`),
   so no untrusted counter can survive decode at `u64::MAX` and panic or silently wrap on its first
   increment (**15309, 15310, 15311**).

---

## Systemic audit watch-list (next wave)

Early audit leads queued for verification in Batch 21 follow directly from Wave 8's boundary theme:

1. **Unvalidated bucket identity numbers (`crates/bucket_cell/src/identity.rs:142-170` ->
   `crates/bucket_cell/src/objectid.rs:174`)**: `identity::parse` / `identity::get` decodes
   untrusted `Identity` objects without enforcing `identity::given(identity.number)` (`number != 0
   && number != u16::MAX`), allowing a crafted bucket identity object to reach
   `objectid::take_for_storage`'s `assert!(identity::given(number))` and panic the host process.
2. **Drop-order ownership across raw-mmap wrappers (`crates/libmachine/src/backend/hvf/mod.rs`)**:
   verify `Vm` field drop ordering between `shared` (`Arc<GuestRam>`, which calls `libc::munmap`)
   and `mem` (`vm_memory::GuestMemoryMmap` built via `MmapRegion::build_raw`) for double-`munmap`
   or use-after-unmap hazards.

---

## Format-version & migration impact

**None of the Wave 8 changes requires a `storage` or `fxfs` on-disk format version bump.** Every
proposal tightens in-memory daemon state machines, stream generation fencing, `RegionKind` typing,
OS thread teardown, decode-time counter ceilings, or pre-MAC trailer size caps while remaining 100%
compatible with all frozen `formats/` corpora.
