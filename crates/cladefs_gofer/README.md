# `cladefs-gofer`

Per-sandbox gVisor LISAFS/flipcall gofer attaching a CladeFS XFS cell to an unmodified gVisor (`runsc`) sandbox with zero changes to `cladefsd` or gVisor's Sentry.

## Architecture

1. **Tenant boundary & GPL-2.0 isolation (same as Firecracker):** `cladefs-gofer` runs as a BSD-3-Clause per-sandbox host process and spawns the standalone GPL-2.0 AOT `wasm2c` helper (`//gpl:cladefs-unkernel-dax`, built from `gpl/unkernel` and `gpl/wabt` with zero Node.js and zero V8). Inside `cladefs-unkernel-dax`, `ExternalDaxDisk` connects to `cladefsd`'s existing tenant VM socket (`cladefs_wire::CellClient` + `CustomStage`) and maps sealed tenant slab arenas zero-copy into `wasm2c`'s 1 TiB `WASM_RT_DAX` linear memory up to `cladefs_core::protocol::MAX_WINDOW` (512 GiB; board 17016).
2. **Self-contained minimal PID 1 `unkernel` guest:** `cladefs-gofer` synthesizes an in-memory `newc` CPIO initramfs containing only `/init` (`cladefs-lisafsd` static `musl-aarch64` binary), passes it via an anonymous memfd to `cladefs-unkernel-dax`, boots `unkernel` directly into `cladefs-lisafsd --init-xfs /dev/kwdax0`, mounts XFS `dax=always`, automatically grows the XFS to `/dev/kwdax0`'s capacity when mounted RW (matching Firecracker guests' `xfs_growfs` on `/dev/vext0`; board 17006), and serves LISAFS over `AF_VSOCK`. No `base.cpio`, BusyBox, Node.js, or V8 runtime is required.
3. **Host-side `FIEMAP` direct-read bypass:** `cladefs-gofer` caches verified `STATX_ATTR_DAX` physical extent maps (`FS_IOC_FIEMAP`) per inode (globally bounded to 131,072 extents / ~4 MiB) and satisfies regular-file `PRead`s directly from the helper's zero-copy DAX mapping (`--dax-read-fd`) without touching the guest kernel, while XFS inside `unkernel` remains the single source of truth for metadata, writes, and `fsync`.
4. **Single-commit atomic `fsync`:** `ExternalDaxDisk` advertises `DAX_F_ATOMIC_COMMIT` so `kwdax` coalesces XFS's `REQ_PREFLUSH | REQ_FUA` iclog writes into one atomic `cladefsd` commit per `fsync` (board 17008).

## Building

```sh
# 1. Static in-guest LISAFS server (runs inside unkernel's aarch64 Wasm64 guest)
bazel build --config=musl-aarch64 //crates/cladefs_lisafs_guest:cladefs-lisafsd

# 2. BSD-3-Clause host gofer binary (zero V8 / zero Node.js)
bazel build --config=release //crates/cladefs_gofer:cladefs-gofer

# 3. Standalone GPL-2.0 AOT wasm2c DAX helper
git submodule update --init gpl/unkernel gpl/wabt
bazel build //gpl:cladefs-unkernel-dax

# 4. End-to-end VM test (fails hard if cladefs-unkernel-dax, cladefs-lisafsd, or mkfs.xfs is missing)
bazel test --config=release //crates/cladefs_gofer:gofer_vm_e2e_test \
  --test_env=CLADEFS_LISAFSD_BIN="$PWD/bazel-bin/crates/cladefs_lisafs_guest/cladefs-lisafsd"
```

## Running

```sh
# Serve a CladeFS XFS cell over a LISAFS Unix socket (or pass --io-fd N for a pre-connected socketpair)
cladefs-gofer \
  --vm-socket /run/cladefsd/vm.sock \
  --cell 0000000000000000/cell-id \
  --kernel bazel-bin/gpl/cladefs-unkernel-dax \
  --lisafsd-bin bazel-bin/crates/cladefs_lisafs_guest/cladefs-lisafsd \
  --listen /run/sandbox/cladefs-data.sock
```

It confines itself once its endpoint is open and its helper is running (see "Confinement" below).

Attach the socket to unmodified `runsc` (`--platform=systrap --directfs=false`) by passing the connected client end of `/run/sandbox/cladefs-data.sock` in `sandbox.Args.IOFiles` alongside `lisafs:none` in `GoferMountConfs` (matching `runsc`'s standard gofer mount convention).

Set `CLADEFS_GOFER_STATS=1` to log cold-boot stage timings (`vm_init_ms`, `guest_ready_ms`) and `FIEMAP` bypass counters on exit.

## Confinement (board 17799)

The gofer parses what a tenant controls: LISAFS from its client (the sandbox's Sentry), LISAFS from `cladefs-lisafsd` in a guest that a crafted XFS can take over, and `FIEMAP` extent maps that drive its DAX reads. So it confines itself, as its helper does, and a compromised gofer reaches neither another tenant's sandbox nor the host:

1. **First, before it opens anything**, it closes every descriptor it was handed except `--io-fd`.
2. **Once its endpoint is open** (`--listen` bound, or `--io-fd` taken) **and its helper is spawned**, before the guest mounts the tenant's disk and speaks, every thread of it is held for good to a seccomp allowlist (`confine::Role::Gofer`, `crates/confine`), with `PR_SET_NO_NEW_PRIVS` set. The allowlist covers I/O on what it holds, sealed shared memory, its own threads, `accept` on its listener alone, signalling its helper through the pidfd it opened when it spawned it (never by pid, which a recycled pid would aim at another process), and reaping its own children. Everything else fails with `EPERM`:
   - opening or `stat`ing a path, `connect`, `bind`
   - any socket except an `AF_UNIX` stream or sequenced-packet pair (a datagram socket sends to whatever socket an address names)
   - `execve`, a process or a namespace
   - `ptrace` and `process_vm_readv`
   - signals to another process, `F_SETOWN`, `io_uring`, and any `ioctl` except asking a descriptor's terminal mode or size and making it non-blocking

   A call of another architecture kills it. A refused call is reported once on its standard error (`confine: refused system call N`): a call the allowlist misses on a rare path then fails there, not the whole sandbox, and is seen. Tests run it strict (`CLADEFS_CONFINE_STRICT=1`), so that such a call kills it.
3. **Its helper**, `cladefs-unkernel-dax`, is spawned with an environment of diagnostics alone, no descriptor except those its flags name, and no new privileges. It is killed when the gofer dies, and confines itself (`confine::Role::DaxHelper`) before its guest boots.

If confinement fails, the gofer stops its helper and exits 1. It never serves unconfined. Confinement needs no privilege: no capability, no user namespace. It works as the jailer's unprivileged user, so a host need not hand the gofer pre-made namespaces or descriptors. It only needs a Linux kernel with seccomp filters and `close_range` with `CLOSE_RANGE_CLOEXEC` (5.11 or later).

`--unconfined` skips the seccomp step for a test or a debugging session alone, and says so loudly on every start. `--root DIR` serves a host directory from the gofer itself, which it can't confine to that directory, so it needs `--unconfined`: it is for tests of gVisor interop, never for a tenant.

`--io-fd` must be a connected stream socket: the gofer refuses any other.

What a launcher still owes it: an environment without credentials. The gofer can't scrub what it was started with from its own memory. It hands its helper none of it.

## Memory bounds and cgroup `memory.max` (board 17007)

`cladefs-gofer` bounds every major per-sandbox memory consumer internally:

| Component | Default bound | Notes |
| --- | ---: | --- |
| Base process + V8 runtime + compiled `unkernel` Wasm + `WasmJitPool` | ~110–140 MiB | V8 JS heap capped at 64 MiB (`ConfigureDefaultsFromHeapSize`); Wasm code space ~50–80 MiB |
| Guest RAM (`--memory-mib`) | 256 MiB | Demand-paged lazily (~15–40 MiB typical; hard ceiling = `--memory-mib`) |
| Anonymous/private DAX pages (`--dax-private-mib`) | 64 MiB | Combined clean private COW/zero + uncommitted dirty DAX bytes are bounded to `--dax-private-mib`: clean pages are reclaimed back to `PROT_NONE` off the `fsync` path first (re-faulted zero-copy from `cladefsd`'s shared read-only arenas on read), and uncommitted dirty bursts past the cap flush and reclaim down to 75% (`0` disables reclaim) |
| DAX metadata (`state_table`, `dirty_list`, `commit_pfns`) | Lazy `alloc_zeroed` | Untouched disk capacity consumes 0 bytes RSS |
| Host transport & caches (`flipcall` 4×1 MiB, `FIEMAP` cache <= 4 MiB, `cladefs_wire` 32 MiB transfer budget) | <= 48 MiB | Shared `cladefsd` arena pages are read-only file-backed mappings charged to `cladefsd`'s cgroup, not the gofer's |

**Recommended host cgroup `memory.max`:**

```text
memory.max >= memory_mib + dax_private_mib + 320 MiB
```

The `320 MiB` overhead covers the ~140 MiB base V8/Wasm runtime, <= 48 MiB transport/FIEMAP caches, plus ~130 MiB of headroom for single-turn write bursts before reclaim runs, DAX metadata bookkeeping, and kernel page tables.

- Default flags (`--memory-mib 256 --dax-private-mib 64`): **`memory.max = 640 MiB`**.
- Compact sandboxes (`--memory-mib 128 --dax-private-mib 64`): **`memory.max = 512 MiB`**.
