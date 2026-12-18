# Architecture

The guest owns the filesystem. The host owns the block device and its extents. See the
[glossary](../CONTEXT.md) for terminology, the [code guide](code.md) for source files and the
[operator manual](operating.md) for configuration.

## How it fits together

```text
Linux guest     XFS or ext4 on /dev/vextN
                virtio_extent driver, F_DISK
                       │
                disk bytes in a DAX window, requests over vsock
                optional direct virtqueue for dirty commits
                       │
VM process      Firecracker on Linux/KVM     libmachine on macOS/HVF
                F_PMEM_WINDOW                F_DAX
                       │
cladefsd        disk image (BlockDevice), open cell, shared extent cache
                       │
host disk       cell directory, POSIX WAL, part cache
                       │ asynchronous upload for bucket-backed cells
home bucket     segments, cell state, versions and writer fencing
```

A disk cell can hold a raw image or a filesystem. The first disk appears as `/dev/vext0`.
The guest's filesystem manages file names, inodes, allocation and journal replay. Its metadata
I/O goes to the same disk as file data. The host sees disk offsets and lengths. Only the host
needs to know which sealed extents hold those bytes.

## Following a disk write

1. **Access the window.** A disk byte has the same offset in the DAX window. The block driver
   copies ordinary block I/O to and from that memory. With filesystem DAX, the filesystem can
   access it directly. A read can share cached extent pages across forks or read zeros from a
   hole. A write makes the affected memory private to this VM.
2. **Track changes.** The driver marks pages dirty for block writes and through the kernel's DAX
   flush hook. Discard sends `UNMAP` for the whole mapping units covered. Discarded blocks read
   as zeros. A store to the window alone carries no persistence guarantee.
3. **Flush.** The driver coalesces flushers, holds off block copies while collecting dirty runs,
   and sends `COMMIT` with `VIRTIO_EXTENT_COMMIT_DIRTY`. Runs describe changed pages, so the
   guest sends neither file contents nor a filesystem root in this request. A large set can
   span requests. Concurrent direct DAX stores do not inherit the driver's block-copy exclusion.
4. **Commit the image.** The daemon captures the changes and applies them and pending discards
   to the disk's `BlockDevice`. Its flush commits the block mapping's new root through the open
   cell. The daemon can group writes and reclaim clean private pages separately. The point at
   which it replies depends on the cell's fsync policy.

## DAX on Linux

Firecracker attaches the extent store device over virtio-PCI. A **separate, same-ID**
backend-served virtio-pmem device supplies the disk window (`F_PMEM_WINDOW`). The
`Mappings` memory backend describes the region to the daemon. Firecracker rejects the extent
device's legacy `dax_window_size` setting. The image must fit the window, which also bounds
online growth.

The daemon uses the VM's userfaultfd to serve missing pages and maps clean data from shared
memory into the VM process. KVM follows those mappings. Private pages count against the VM
process's cgroup. The daemon can retain clean private pages after a commit and reclaim them
under pressure. See [limits and sizing](operating.md#limits-and-sizing).

Each device has a vsock stream to the daemon. If the guest negotiates `F_COMMIT_VQ`,
Firecracker connects queue 0 directly to the daemon's memory backend for dirty commits. The
driver uses the stream when that queue is absent or the request is too large for it. Other
requests, including `INFO` and `UNMAP`, still use the stream.

## DAX on macOS

On Apple Silicon, libmachine uses Hypervisor.framework (HVF). The extent device supplies its
own shared memory region (`F_DAX` with `F_DISK`), sized by `dax_window_size`. The VMM handles
guest faults through the HVF second stage. On a stream commit the daemon asks the VM process
for dirty data, applies it to the image and flushes the block device. This path uses neither
Linux userfaultfd nor Firecracker's pmem device. Both hosts run a Linux guest.

## What a flush guarantees

For bucket-backed cells, `CreateCell` and `ForkCell` select an fsync policy. Guest disk flushes
request ordering. They do not request upload, even when issued during guest `sync` or unmount.

- **Ordered** is the default. On Linux the daemon can reply once it has copied the dirty bytes
  into its ordered queue, before the block device flushes. A daemon or host crash can lose
  acknowledged writes. Background work can group commits into the POSIX WAL for same-host
  recovery without recording WAL ownership in the bucket.
- **Wal** waits for the POSIX WAL to sync and the bucket's taking record to identify the owning
  WAL while the tail depends on it. A replacement host needs that WAL to recover the tail.
  The WAL's storage determines which failures it survives. Upload proceeds in the background.

**Local** describes data synced on the host. **Uploaded** means the bucket acknowledged the
commit. To move a version to another host, make the version and wait for `SyncCell` on its
source cell. This covers cell commits as of the call. It cannot flush a guest's outstanding
writes. See [durability and WAL recovery](operating.md#posix-wal).

## The extent daemon

`cladefsd` owns the open cells, extent cache and shared memory arenas. Firecracker runs one VM
per process. On macOS a process can host several VMs, and machined can embed the daemon or
connect to an external one. An embedded daemon shares the process's trust boundary.

**A VM must use the exact extent daemon instance it started with for its entire lifetime.**
Its memory mappings and open cells belong to that instance. If the daemon exits, the VM
exits too. Even a replacement running the same build cannot take over a running VM.
See [why a host upgrade requires a drain](operating.md#why-a-drain).

- **Control plane.** The VM manager uses the [gRPC API](../crates/cladefs/proto/cladefs/cladefsd/v1/cladefsd.proto)
  on `[daemon].control_socket`. It grants tenants, creates and places cells and manages versions.
  The daemon places cells under `[[disks]]`. Clients identify cells by tenant and cell ID.
- **VM access.** Keep the control socket and default VM socket out of jails. Bind-mount the
  socket returned by `Grant` into that tenant's jails. It scopes opens to the tenant. The
  tenant's arena holds its cached data and the default arena can share public bases. Each
  arena uses a memfd on Linux or an unlinked temporary file on macOS.
- **Linux process lifetime.** The daemon uses `SO_PEERPIDFD` (Linux 6.5+) to identify the
  connected process and must be able to kill a stalled peer before recycling memory it may
  still map. The startup doctor warns below 55,296 open files (1,024 plus 212 for each of
  256 cells). See [host prerequisites](operating.md#host-prerequisites-and-cladefsd---doctor).
- **Host access.** Linux can expose the live image through a [FUSE disk file](operating.md#host-and-remote-storage-interfaces)
  at `MOUNTPOINT/TENANT/CELL/volume.img` beside `cell.json`. Its open takes the cell's writer
  slot, excluding a VM writer. Alternatively, `MountDisk` serves a read-only version through
  ublk. The former Fxfs file-tree mount is retired.

## Ephemeral cells

An ephemeral cell keeps its changes on one host. It can inherit a bucket version, held by a
reference naming the host's incarnation, or start without a parent. Its closed segments stay
local and it has no uploader or versions of its own. The daemon records its incarnation in
`[disk].ephemeral_journal`. `DecommissionHost` retires a lost host's references.

For a live hand-over of a fork, the target copies segments while the guest runs. The source
releases the cell before the target takes it. The [ephemeral model](../specs/ephemeral)
checks this ordering. A disk cell can also be promoted into its home bucket. See
[ephemeral migration and promotion](operating.md#ephemeral-cells-suspendresume-peer-migration-and-promotion)
and [bucket-backed migration](operating.md#live-migration-of-bucket-backed-cells).
