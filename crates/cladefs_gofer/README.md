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

Attach the socket to unmodified `runsc` (`--platform=systrap --directfs=false`) by passing the connected client end of `/run/sandbox/cladefs-data.sock` in `sandbox.Args.IOFiles` alongside `lisafs:none` in `GoferMountConfs` (matching `runsc`'s standard gofer mount convention).

Set `CLADEFS_GOFER_STATS=1` to log cold-boot stage timings (`vm_init_ms`, `guest_ready_ms`) and `FIEMAP` bypass counters on exit.

## Shared `--wasm-cache` concurrency (board 17010)

Multiple concurrent `cladefs-gofer` processes — including per-sandbox gofers running in separate Linux PID namespaces — can safely share a single `--wasm-cache PATH` file:

- **Atomic publish:** writes go to a uniquely named sibling temp file created with OS random entropy (`getrandom(2)`) and `O_CREAT | O_EXCL` (`create_new(true)`, mode `0o644`), flushed via `sync_all()`, and atomically moved into place with POSIX `rename()`.
- **Tolerant readers:** concurrent readers see either the previous complete inode or the newly renamed complete inode (never a partial write). Every load validates the `CLDWASM1` header (`wire_sha256`, `wire_len`, `v8_version`) and the SHA-256 digest of the serialized native-code payload; any missing, truncated, corrupt, or mismatched cache file cleanly falls back to fresh V8 compilation.
- **Early background population:** the first cold gofer serializes the compiled module right after guest readiness and hashes/writes/fsyncs it on a background thread so subsequent sandboxes hit the cache immediately without stalling first-request latency on sandbox #1.
- **Trust boundary:** the cache contains executable V8 native machine code; the SHA-256 detects corruption, not malicious overwrites. Do **not** share a writable cache directory across mutually untrusted gofers. On multi-tenant hosts, pre-warm the cache file once from a trusted host process in a root-owned directory (`0644`) and mount it read-only (`ro`) into per-sandbox gofers, or isolate cache paths per trust domain.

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
