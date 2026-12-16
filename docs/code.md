# Where the code lives

Start with [architecture](architecture.md) for the request flow and the
[operator manual](operating.md) for the VM configuration. Paths below are relative to the
repository root.

## Trace a disk flush

1. In [the guest driver](../guest/linux/drivers/virtio_extent), `driver.c` negotiates
   `VIRTIO_EXTENT_F_DISK` and registers the disks. In `disk.c`, `vext_disk_submit_bio` handles
   block reads, writes, flushes and discards. `vext_disk_mark_dirty` also receives filesystem
   DAX flushes through the hook added by [patch 0016](../guest/linux/patches/0016-dax-ops-flush-hook.patch).
   Follow `vext_disk_flush_locked` to `vext_disk_commit_runs` for the dirty ranges sent to the host.
2. In [virtio_extent](../crates/virtio_extent/src), `config.rs` defines the VMM's device settings.
   `device.rs` checks the window, opens the disk cell, starts the stream and handles snapshots.
   The VM process talks to the daemon through [cladefs_wire](../crates/cladefs_wire/src)
   (`CellClient`, codec, wire and memory backend protocols).
3. Follow the negotiated transport.
   - **Linux direct queue.** Firecracker's
     [extent adapter](../vendor/firecracker/src/vmm/src/devices/virtio/extent/device.rs)
     connects the optional `F_COMMIT_VQ` queue to the daemon. Start at `run_commit_vq_worker`
     in [memory_backend/handler/vq_worker.rs](../crates/cladefsd/src/memory_backend/handler/vq_worker.rs),
     which decodes the guest's chains in
     [vq_decode.rs](../crates/cladefsd/src/memory_backend/handler/vq_decode.rs).
     `commit_disk_at` in [disk.rs](../crates/cladefsd/src/memory_backend/handler/disk.rs)
     handles commits that need the main memory backend, including requests from the stream. Look for `disk_commit_can_async` and `waits_for_wal` at the reply boundary.
   - **Vsock stream.** [interpret.rs](../crates/cladefs_core/src/extent_requests/interpret.rs)
     decodes `COMMIT_DIRTY` and validates its flags and ranges. In
     [server/stream.rs](../crates/cladefsd/src/server/stream.rs), `commit_dirty` dispatches to
     `disk_commit_dirty`. Linux forwards the ranges to the memory backend. On macOS follow
     `disk_commit` through `pull_and_apply_dirty_disk` and `flush_dax_disk`.
4. [disk_image.rs](../crates/cladefsd/src/disk_image.rs) opens the same image type for both
   VMMs and for FUSE disk files. [BlockDevice](../crates/block_device/src/block_device.rs)
   maps logical blocks to extents and commits a new root on flush.
   [OpenCellDevice](../crates/cladefs_fs/src/storage/device.rs) connects it to
   [OpenCell](../crates/cladefs_core/src/open_cell.rs). Its
   [DAX mappings](../crates/cladefs_core/src/open_cell/window.rs),
   [forks](../crates/cladefs_core/src/open_cell/forks.rs) and
   [versions](../crates/cladefs_core/src/open_cell/versions.rs) each have their own module.
   For WAL policy, follow
   [`commit_ordered`](../crates/local_cell/src/cell/commit.rs) through
   [flush](../crates/local_cell/src/cell/flush.rs) and the
   [uploader](../crates/local_cell/src/upload.rs), including
   [gathering closed segments](../crates/local_cell/src/upload/gather.rs).
   The separate upload barrier is `SyncCell` in
   [cells/wal.rs](../crates/cladefsd/src/cells/wal.rs) (`sync`, `uploaded_and_detach`).

The guest runs Linux XFS or ext4. Its journal and filesystem root are part of the disk's
contents. File metadata operations stay inside that filesystem. For a runnable example see
[the guest cases](../guest/tests/test_cases/src/lib.rs) and [testing](testing.md).

## VMMs and guest kernel

- **Linux/KVM.** [The Firecracker submodule](../vendor/firecracker) tracks
  `cladefs-v1.18.0-r9` of [semistrict/firecracker](https://github.com/semistrict/firecracker).
  The `cladefs` feature adds the extent store device. Use virtio-PCI, a vsock stream and a
  same-ID backend-served pmem device (`F_PMEM_WINDOW`). See
  [the harness VM builder](../guest/tests/test_cases/src/vm.rs) for the pairing.
  `bazel build //:vmm_bins` builds Firecracker and its jailer on Linux.
  [The series record](../vendor/firecracker.rewrites) tracks earlier revisions.
- **Apple Silicon/HVF.** [libmachine's adapter](../crates/libmachine/src/devices/virtio/extent.rs)
  exposes the disk as the extent device's own DAX window (`F_DAX`).
  [hvf.rs](../crates/cladefs_core/src/dax/hvf.rs) implements the second stage.
  `crates/libmachine-firecracker` provides a Firecracker-compatible interface. `crates/machined`
  can use an embedded daemon or an external one via `--cladefs-socket` and `ServeVmCells`.
- **Guest build.** [guest/linux](../guest/linux) contains the C driver, headers, configurations
  and [kernel patches](../guest/linux/patches). [The release pin](../scripts/lib/guest-kernel-release.sh)
  identifies the Amazon Linux 6.18 sources. On Linux, build `//guest/linux:vmlinux` for x86-64
  or `//guest/linux:Image` for arm64 with Bazel. Both targets use
  [build-guest-kernel.sh](../scripts/build-guest-kernel.sh).

## Host code

| Under `crates/` | Where to look |
|---|---|
| [cladefs](../crates/cladefs/src) | Public re-exports and the `cladefsd` and `cladefsctl` entry points in `bin/`. The [control protocol](../crates/cladefs/proto/cladefs/cladefsd/v1/cladefsd.proto) is the source for RPCs. |
| [cladefsd](../crates/cladefsd/src) | `boot.rs`, `daemon.rs`, `control.rs` and `server.rs` run the daemon. `disks.rs` manages placement, `governor.rs` memory and `drain.rs` shutdown. |
| [cladefs_config](../crates/cladefs_config/src/lib.rs) | The TOML schema shared by the daemon, CLI and collector. |
| [cladefs_core](../crates/cladefs_core/src) | Cell directories and ownership, request handling, extent cache ([cache.rs](../crates/cladefs_core/src/cache.rs) and [cache/](../crates/cladefs_core/src/cache/)), shared memory arenas (`slabs.rs`) and DAX mappings (`dax/`). |
| [cladefs_fs](../crates/cladefs_fs/src) | `import/disk.rs` builds XFS or ext4 images from a tar or OCI layout and imports raw images. `storage/` provides the host storage API. |
| [local_cell](../crates/local_cell/src) | The extent store, segments, recovery, cell page cache and upload pipeline. [host_fs](../crates/host_fs) provides filesystem I/O and crash injection. |
| [bucket_cell](../crates/bucket_cell/src) | [Bucket layout](../crates/bucket_cell/src/layout/), [object storage](../crates/bucket_cell/src/object_bucket/), writer fencing, versions, forks, [fetches](../crates/bucket_cell/src/fetch/), [part cache](../crates/bucket_cell/src/cache/) and `cladefs-gc`. |
| [extent_frame](../crates/extent_frame), [extent_keys](../crates/extent_keys), [formats](../crates/formats) | Framing, encryption and KMS, frozen formats and storage ratchets. |
| [sqlite_cladefs](../crates/sqlite_cladefs), [sqlite_cladefs_ext](../crates/sqlite_cladefs_ext) | SQLite on a block device and the loadable SQLite extension. |

For **Linux host access**, start at [fuse.rs](../crates/cladefsd/src/fuse.rs). It exposes a
live disk cell as `volume.img` with a `cell.json` sidecar. [mounted.rs](../crates/cladefsd/src/mounted.rs)
and [ublk.rs](../crates/cladefsd/src/ublk.rs) serve read-only versions as block devices.
[export.rs](../crates/cladefsd/src/export.rs) handles 9P and NFS exports.

## Source history

The original guest port of Fuchsia's Fxfs, its POSIX layer and its host FUSE file-tree mount
were retired. No verbatim Fuchsia crates or build stand-ins remain. `extent_device`,
`formats::fingerprint` and `formats_macros` retain Fuchsia attribution for adapted code.
`extent_keys::xts` implements AES-256-XTS. Earlier design records retain the terminology and
paths of the implementations they describe.

## Formatting

Check Rust formatting with `bazel build --config=rustfmt //crates/...`.
