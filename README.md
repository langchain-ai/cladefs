# cladefs

cladefs is storage for fleets of virtual machines that start from the same few images, such as
agent sandboxes, CI jobs and development environments. Forks share immutable data in object
storage, in the host's part cache and in memory. Each VM writes to its own disk.

A clade is an ancestor and all its descendants. Here it is a base image and every fork grown from
it, at any depth.

- **In the guest**, Linux mounts XFS or ext4 on a DAX-capable disk (`/dev/vext0` for the
  first disk). The `virtio_extent` driver negotiates `VIRTIO_EXTENT_F_DISK`.
- **On the host**, the extent daemon (`cladefsd`) maps each disk's logical blocks to extents
  through `BlockDevice`. It serves Firecracker on Linux and libmachine on Apple Silicon.
- **In object storage**, buckets on S3, Google Cloud Storage or Azure Blob Storage hold
  uploaded commits. Ephemeral cells keep their changes on the host.

## Why

A host running hundreds of sandboxes from one image needs fast metadata operations, shared
file data and cheap forks.

- **A conventional buffered guest disk** is fast for metadata, but each guest caches the files
  it reads in its own RAM. A hundred VMs can hold a hundred copies of the same libraries.
- **virtio-fs with DAX** shares the host's page cache, but the filesystem is on the host, so every
  `stat`, `create` or `readdir` the guest has not cached is a round trip out of the VM. cladefs
  began this way, and measured creates, cold stats, readdirs and unlinks at 8 to 55 times ext4's
  cost under nested KVM.

XFS or ext4 handles metadata in the guest. With filesystem DAX, file data can be read directly
from the disk window, sharing clean pages across VMs. A write makes the affected pages private.
The host can share the data again after committing it to new extents.

The original port of Fuchsia's Fxfs and its host FUSE file-tree mount were retired. Linux still
supports [FUSE disk files](docs/operating.md#host-and-remote-storage-interfaces), which expose
a live disk image as `volume.img`.

## Explainer films

Short animated films, no voice:

- [How cladefs works](https://storage.googleapis.com/echophase-cladefs-explainers/cladefs-overview.mp4), 132 s
- [Encryption at rest and shredding](https://storage.googleapis.com/echophase-cladefs-explainers/cladefs-encryption.mp4), 62 s
- [Many regions: cells across buckets](https://storage.googleapis.com/echophase-cladefs-explainers/cladefs-regions.mp4), 72 s
- [Shared volumes (historical)](https://storage.googleapis.com/echophase-cladefs-explainers/cladefs-shared-volumes.mp4), 72 s
- [Container images as bases](https://storage.googleapis.com/echophase-cladefs-explainers/cladefs-images.mp4), 62 s

## Core model

Four abstractions carry the whole design ([docs/glossary.md](docs/glossary.md) defines every term):

- **Extent:** an immutable piece of data, written while open and never modified once a barrier or
  `COMMIT` seals it. Sealed extents are packed into compressed, encrypted segments for the bucket
  and mapped read-only into guests via DAX.
- **Cell:** a tenant's unit of storage, placement, fencing and encryption. Each cell has one
  writer at a time and holds a disk, a SQLite database or a VM memory image.
- **Version:** a named read-only state of a cell in its past, made by a single local commit on the
  cell's writer and uploaded in the background.
- **Fork:** a new cell that shares its parent's extents without copying them. Other hosts
  can fork the same version once it is uploaded. A fork can also be
  [ephemeral](docs/operating.md#ephemeral-cells-suspendresume-peer-migration-and-promotion).

## How it works

1. **Read.** Each byte of the disk has a fixed offset in the DAX window. Linux/KVM uses a
   backend-served virtio-pmem device. On macOS, libmachine maps the extent device's own
   window through Hypervisor.framework. The host resolves the blocks to shared data or zeros.
2. **Write and flush.** The guest modifies private pages and reports dirty runs with
   `COMMIT_DIRTY` over a negotiated commit queue or the device's vsock stream. The daemon
   captures those bytes and updates the block device. The guest manages its own journal.
3. **Recover.** The default **Ordered** policy allows the daemon to acknowledge writes in
   memory. A crash can lose those writes. **Wal** waits for a synced POSIX WAL with ownership
   recorded in the bucket while uploads lag. Recovery then depends on retaining that WAL.
4. **Move to another host.** Make a version and wait for `SyncCell` (`cladefsctl sync`) before
   using it elsewhere. This waits for bucket acknowledgement. Guest `sync` alone gives no
   upload guarantee.

See [architecture](docs/architecture.md) for the data path and
[POSIX WAL](docs/operating.md#posix-wal) for recovery and configuration.

## What it does

### Storage, branching and snapshots

- **Three cell kinds:** DAX block-device disks (`Kind::Disk`, formatted with XFS or ext4),
  SQLite databases (`crates/sqlite_cladefs`), and VM memory images (`Kind::Memory`), each kept as
  a block device on the cell's extents (`crates/block_device`).
- **Versions and forks:** a writer can make a local version and fork it in constant time.
- **VM snapshots:** pause a VM, capture its disk and memory cells, then
  [restore the snapshot](docs/operating.md#snapshotting-and-restoring-across-hosts).
- **Ephemeral cells:** host-local forks support live hand-over, and ephemeral disks can be
  promoted to bucket-backed cells.
- **Container images as bases:** `cladefsctl import` turns an OCI image layout or `docker export`
  tarball into a base cell for VMs to boot forks of.

### Durability, caching and multi-region

- **Writer fencing:** a new placement with a higher token can take a cell from its home
  bucket once any outstanding WAL ownership is resolved.
- **Multi-region buckets:** a shared bucket registry supports cross-bucket forks and
  mirroring between [buckets](docs/operating.md#buckets-and-their-numbers).
- **One memory budget and one disk governor:** every data file and cache bypasses the host OS page
  cache (`O_DIRECT` on Linux, `F_NOCACHE` on macOS). `cladefsd` manages its extent cache, cells'
  page cache, uploads and fetches under one memory governor, and bounds local cells and the part
  cache under one [disk governor](docs/operating.md#the-hosts-disk-and-jbod-pool).
- **Peer part caches:** daemons in the same cloud region serve cached 1 MiB bucket parts to each
  other over the peer network before going to object storage.

### Multi-tenancy and security

- **Per-tenant isolation:** each tenant gets its own Unix socket, its own shared-memory
  arena (plus read-only access to the default arena for public bases), memory and disk limits, and
  keys. A VM process reaches only its own tenant's data.
- **Encryption at rest, always:** envelope encryption with a tenant KEK in OpenBao, AWS KMS or
  Google Cloud KMS—or in the bucket under a master key (`CLADEFS_MASTER_KEY`). A daemon given
  neither refuses to start. Destroying a tenant's or cell's key cryptographically shreds its data
  everywhere ([doc-16](<docs/design/doc-16 - Per-tenant-encryption-at-rest-tenant-KEKs-cell-KEKs-vdisk-DEKs.md>)).

### Linux semantics and host tooling

- **Guest filesystems:** XFS and ext4 provide their own file semantics. After the host
  grows the disk within the DAX window, the guest can grow its filesystem online.
- **Host access and control API:** `cladefs` is a Rust library for creating, importing and
  managing cells; a gRPC control API on a Unix socket—with a Go client (`go/`) and the
  `cladefsctl` CLI—drives the daemon for a VM manager.

## Verification

Storage protocols fail on rare interleavings, crashes and degraded networks, so cladefs is tested
at several layers ([docs/testing.md](docs/testing.md)):

- **Formal specifications:** `bazel test //crates/spec_models:all_specs` checks Stateright protocol
  models, their rule-removal mutations, reachability witnesses, and liveness properties.
- **Deterministic simulation:** [madsim](<docs/design/doc-24 - Full-stack-deterministic-simulation-N-daemons-one-seed.md>)
  runs real daemons under one seed with crashes, partitions and bucket faults.
- **Concurrency and memory ordering:** `shuttle` explores thread schedules and `loom` verifies
  weak-ordering atomic protocols ([docs/memory-ordering.md](docs/memory-ordering.md)).
- **Mutation testing:** hand mutants (`crates/*/mutants`) put past bugs back to prove tests catch
  them.
- **Guest suites:** tests cover disk I/O, filesystem recovery, snapshots, resize and migration.
  [Testing](docs/testing.md) distinguishes Linux/KVM and Apple Silicon/HVF runs.

## Status

- **Linux hosts:** Linux 6.5 or later (`SO_PEERPIDFD`), with KVM for Firecracker guests on
  x86-64 or aarch64. See [host requirements](docs/operating.md#host-prerequisites-and-cladefsd---doctor).
- **Guests:** Amazon Linux's 6.18 kernel with cladefs's `virtio_extent` DAX block-device driver
  built in ([kernel targets](guest/linux/BUILD.bazel)).
- **VMM:** Firecracker 1.18.0 with cladefs's series of changes (`vendor/firecracker`, a
  submodule). `crates/virtio_extent` is the device without its transport, for another VMM to host.
- **macOS hosts:** libmachine runs arm64 Linux guests on Apple Silicon with Hypervisor.framework.
- **Compatibility:** readers retain support for all frozen storage formats (`oldest..=current`)
  and refuse buckets whose `storage_versions` names an unreadable version. Writers support
  `CURRENT_STORAGE - 1` and `CURRENT_STORAGE` (gated by the bucket ratchet) and refuse buckets
  ratcheted lower until raised with `cladefsctl ratchet`. Upgrade the VM process and daemon
  together for their exact-version wire protocol
  ([upgrade guide](docs/operating.md#upgrading-and-rolling-back-a-host)).
- **Development:** the standalone daemon requires a bucket and a nonzero fencing token.
  A local directory (`file:///DIR`) can serve as the bucket.
- **No live followers:** read-only mounts tailing a disk another VM writes were built, frozen and
  removed (2026-11-22, board 8237).
- **No shared volumes:** attaching a read-only base to a running VM's cell, as an Fxfs volume over a
  base, was removed (2026-11-27, board 14527):
  cells, versions and forks serve.

## Try it

From the repository root on Linux or an Apple Silicon Mac, build the host tools, check the
guest runner and list the end-to-end cases. These commands do not boot a VM.

```sh
git submodule update --init
bazel build //crates/cladefs:cladefsd //crates/cladefs:cladefsctl
bazel test //guest/tests/runner:runner_test //scripts/tests:test_guest_tags
bazel run //guest/tests/runner:runner -- list --tag e2e
```

To import and fork a base on Linux, first [configure and start the daemon](docs/operating.md#configuration-three-tier-model)
and install the [XFS import tools](docs/operating.md#disk-import-host-dependencies).
Use the same configuration file and put a container export at `/tmp/alpine.tar` on that host,
readable by the daemon.

```sh
export CLADEFS_CONFIG=/etc/cladefs/cladefs.toml
base=$(bazel run //crates/cladefs:cladefsctl -- import --fs xfs 1073741824 /tmp/alpine.tar)
fork=$(bazel run //crates/cladefs:cladefsctl -- fork "$base")
bazel run //crates/cladefs:cladefsctl -- stat "$fork"
```

See [testing](docs/testing.md) to run guest cases and [operating](docs/operating.md) to
integrate a VM manager.

## What is where

| Path | What |
|---|---|
| `crates/cladefs`, `crates/cladefs_proto` | Public library, daemon and CLI entry points, and the control/peer protobuf definitions. |
| `crates/cladefsd`, `crates/cladefs_core` | Daemon, open cells, extent cache and shared memory. |
| `crates/cladefs_fs`, `crates/cladefs_wire` | Image import, storage API, VM client and daemon wire protocol. |
| `crates/local_cell`, `crates/bucket_cell` | An extent store on local disk, and cells in the bucket (including `cladefs-gc`). |
| `crates/virtio_extent` | The extent store device, transport-independent, for a VMM to host. |
| `crates/sqlite_cladefs`, `crates/block_device` | SQLite over a block device kept on extents, and the block device itself (for disk, SQLite, and VM memory-image cells). |
| `crates/` (the rest) | Shared libraries (`extent_device`, `extent_frame`, `extent_keys`, `formats`, `formats_macros`, `libmachine`, etc.; [docs/code.md](docs/code.md)). |
| `guest/` | The guest kernel's `virtio_extent` driver, kernel patches, and the KVM guest tests. |
| `vendor/firecracker` | cladefs's Firecracker, a submodule. |
| `go/` | Go clients of the daemon's APIs. |
| `crates/spec_models` | Stateright models of the protocols whose bugs are rare interleavings. |
| `docs/design/`, `docs/decisions/` | Design docs and decisions. Tasks, what remains to do included, are on the team board. |
| `dead-ends/` | Approaches tried and given up on, each with why. |

## Documentation

- [docs/glossary.md](docs/glossary.md): the glossary. One word per concept.
- [docs/architecture.md](docs/architecture.md): requests, the DAX window, the extent daemon, ephemeral cells and whom it trusts.
- [docs/operating.md](docs/operating.md): operator and integrator manual — host setup, memory and disk governance, buckets, encryption and shredding, VM manager integration, storage interfaces, observability, and upgrades.
- [docs/code.md](docs/code.md) traces a disk flush through the driver, VMM and host crates.
- [docs/testing.md](docs/testing.md) covers the suites and measurement tools.
- [docs/memory-ordering.md](docs/memory-ordering.md) describes atomic protocols and `loom` models.
- [Design records](docs/design/) include the [device protocol](<docs/design/doc-4 - Virtio-extent-store-device-specification.md>),
  [bucket protocol](<docs/design/doc-7 - Object-storage-how-the-host-keeps-branches-in-S3-and-GCS.md>)
  and [frozen formats](<docs/design/doc-28 - Frozen-formats-every-later-build-reads-every-frozen-version.md>).
  Older sections describe earlier implementations.
- [AGENTS.md](AGENTS.md): how work on cladefs is done.

cladefs was fxdax (Fxfs plus DAX, the first prototype's name) until TASK-437. Records of what ran
before, such as `docs/measurements` and tasks closed before it, keep the old name.

## Licenses

- **The workspace:** BSD-3-Clause, as is Fuchsia (`LICENSE`, `PATENTS`,
  `AUTHORS`). What was copied or adapted from Fuchsia keeps The Fuchsia
  Authors' copyright; cladefs's own code, and its changes, are The cladefs
  Authors'.
- **`guest/linux`:** GPL-2.0 or BSD-3-Clause, built into the guest's Linux
  kernel (GPL-2.0), which `scripts/build-guest-kernel.sh` downloads; its
  patches to the kernel are GPL-2.0, as the kernel is.
- **Firecracker (`vendor/firecracker`):** Apache-2.0.
- **The guest tests' harness (`guest/tests`):** libkrun's test framework,
  Apache-2.0 (`guest/tests/LICENSE.libkrun`), its files keeping libkrun's
  license; the test cases cladefs wrote are its own, BSD-3-Clause.
- **Amazon Linux's kernel:** whose sources `scripts/build-guest-kernel.sh`
  builds the guest kernel from, GPL-2.0, with Firecracker's configuration of
  them (`guest/linux/configs`, from Firecracker's main branch: Apache-2.0).

Each source file's header says which license applies. [The license checker](scripts/license-headers.py)
checks headers against their origins.
