# `cladefs-gofer`

Per-sandbox gVisor LISAFS/flipcall gofer attaching a CladeFS XFS cell to an unmodified gVisor (`runsc`) sandbox with zero changes to `cladefsd` or gVisor's Sentry.

## Architecture

1. **Tenant boundary (same as Firecracker):** `cladefs-gofer` runs as a per-sandbox host process connecting to `cladefsd`'s existing tenant VM socket (`cladefs_wire::CellClient` + `CustomStage`), mapping sealed tenant slab arenas zero-copy into `v8_wasm`'s `memory64` DAX window (`ExternalDaxDisk`).
2. **Self-contained minimal PID 1 `unkernel` guest:** `cladefs-gofer` synthesizes an in-memory `newc` CPIO initramfs containing only `/init` (`cladefs-lisafsd` static `musl-aarch64` binary), boots `unkernel` directly into `cladefs-lisafsd --init-xfs /dev/kwdax0`, mounts XFS `dax=always`, and serves LISAFS over `AF_VSOCK`. No `base.cpio` or busybox image is required.
3. **Host-side `FIEMAP` direct-read bypass:** `cladefs-gofer` caches verified `STATX_ATTR_DAX` physical extent maps (`FS_IOC_FIEMAP`) per inode and satisfies regular-file `PRead`s directly from host DAX memory across all CPUs (~98.6% hit rate), while XFS inside `unkernel` remains the single source of truth for metadata, writes, and `fsync`.

## Building

```sh
# 1. Static in-guest LISAFS server (runs inside unkernel's aarch64 Wasm64 guest)
bazel build --config=musl-aarch64 //crates/cladefs_lisafs_guest:cladefs-lisafsd

# 2. Host gofer binary with in-process V8
bazel build --config=release --config=v8 //crates/cladefs_gofer:cladefs-gofer

# 3. unkernel DAX kernel (one-time build)
./gpl/unkernel/kernel/build.sh dax
```

## Running

```sh
# Serve a CladeFS XFS cell over a LISAFS Unix socket (or pass --io-fd N for a pre-connected socketpair)
cladefs-gofer \
  --vm-socket /run/cladefsd/vm.sock \
  --cell 0000000000000000/cell-id \
  --kernel gpl/unkernel/vendor/build/kernel-dax/vmlinux \
  --lisafsd-bin bazel-bin/crates/cladefs_lisafs_guest/cladefs-lisafsd \
  --wasm-cache /var/cache/cladefs-gofer/unkernel.v8cache \
  --listen /run/sandbox/cladefs-data.sock
```

Attach the socket to unmodified `runsc` (`--platform=systrap --directfs=false`) by passing the connected client end of `/run/sandbox/cladefs-data.sock` in `sandbox.Args.IOFiles` alongside `lisafs:none` in `GoferMountConfs` (matching `runsc`'s standard gofer mount convention).

Set `CLADEFS_GOFER_STATS=1` to log cold-boot stage timings (`vm_init_ms`, `guest_ready_ms`, `wasm_cache_hit`) and `FIEMAP` bypass counters on exit.
