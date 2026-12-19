# cladefs

Linux XFS or ext4 on cladefs's custom DAX block device (`/dev/vext0`, `BlockDevice`), backed by immutable
extents its host keeps for it and maps straight from the host's memory (DAX), one copy shared by
every VM of a clade.
This is the project's glossary: the words to use, and the ones to avoid.

## Language

### The clade

**Clade**:
A base and every fork grown from it, at any depth.

**Guest**:
The VM's Linux kernel and what runs on it, including its `virtio_extent` driver and XFS/ext4 mounts.
_Avoid_: VM (when the kernel is meant), client

**Host**:
The machine that runs the VMs, their VM processes and one extent daemon.
_Avoid_: hypervisor; "host" for a test host (say **test host**)

**VM process**:
A process hosting a VM and its devices. Firecracker hosts one VM per process on Linux. A libmachine process on Apple Silicon can host several VMs.
_Avoid_: VMM (when the process is meant), jail

### Extents and the device

**Extent store device**:
The virtio device (`virtio_extent`) whose disk mode (`VIRTIO_EXTENT_F_DISK`) presents the cell's block device to Linux as `/dev/vextN`. The guest sees disk offsets. The host manages extent IDs.
_Avoid_: extent device (fine in passing)

**Extent**:
An immutable piece of data, written while open and never again once sealed.
_Avoid_: blob, object (an object is the bucket's)

**Extent ID**:
The name of an extent: the cell that wrote it and the sequence number it gave it.
_Avoid_: key, ref (a ref names blocks of an extent)

**Sequence number**:
The part of an extent ID the writer advances as it mints extents.
_Avoid_: seq

**Segment number**:
Which segment of a writer's epoch, in its key `<epoch>.<segment>`.
_Avoid_: seq, sequence

**Mint**:
To make a new extent ID locally, with no request.

**Sequence floor**:
The lowest sequence number a writer may mint from: the start of its epoch's range.

**Open extent**:
An extent from its first write until the barrier after that write seals it.

**Seal**:
What a barrier does to every extent open before it: makes it immutable, and mappable.
_Avoid_: seal for encryption (say **encrypted**), close, freeze

**Barrier**:
A request ordering every request completed before it ahead of every one submitted after; `COMMIT` is the usual one.

**Commit**:
A barrier that also records the cell's new root; the unit an open cell recovers to.
_Avoid_: flush, sync (a sync waits for a commit's level)

**Root**:
The one mutable record of a cell: where its metadata starts.

**Free**:
The writer's telling the extent store an extent is no longer referenced. The disk guest discards logical blocks instead.
_Avoid_: delete, trim, discard

**Orphan**:
A written extent left allocated without a reference after a crash.

### DAX

**DAX window**:
A range of guest physical addresses. With `F_DISK`, each offset names the same byte in the disk image. The window bounds online growth. Firecracker uses a same-ID backend-served pmem device (`F_PMEM_WINDOW`). On Apple Silicon, libmachine uses the extent device's own shared memory region (`F_DAX`).
_Avoid_: window alone where another window could be meant

**Map**:
To associate a range of a DAX window with data or zeros. The raw extent protocol's `MAP` names sealed extents. A disk guest accesses its window directly.

**Install**:
The first touch of a named page, which puts it into the VM process's memory.

**Prefault**:
Having KVM map installed pages ahead of the guest's accesses.
_Avoid_: map ahead, pre-fault, pre-faulting

**Private page**:
A window page the VM owns, copied on the guest's write or by `PRIVATE`, at the same address, named by no extent.
_Avoid_: dirty page (dirty is the guest's view), COW page

**private_max**:
The host-page limit on private memory for the extent device's own DAX window. On macOS it defaults to the full disk window. Linux's pmem-backed disk uses a separate reclaim target (`[memory].disk_private_bytes`).

**Rebind**:
Mapping a private page back to the sealed extent its writeback wrote, sharing it again.
_Avoid_: map back

**Dirty run**:
A contiguous span of pages the guest disk driver reports as modified in a `COMMIT_DIRTY` request. The request can travel over the device's vsock stream or a negotiated `F_COMMIT_VQ` virtqueue.

**Second stage**:
The translation from guest physical addresses to host memory. KVM follows mappings in the VM process on Linux. On macOS, libmachine installs mappings through Hypervisor.framework.
_Avoid_: stage alone

### The extent daemon

**Extent daemon**:
The service that owns the physical memory, extent cache and open cells. It can run as a standalone process or as an embedded daemon.
_Avoid_: server, remote; `cladefsd`, its name on the command line, in its module, protocol and files

**Embedded daemon**:
The extent daemon running inside another program's process, one per process, shared by that process's VMs (`libcladefs`, used by machined unless configured for an external daemon); `cladefsd` is a thin binary over it. Its devices connect to it in process, through a socket pair with no listener or path.
_Avoid_: in-memory daemon, local daemon

**Daemon client**:
A VM process's connection to the extent daemon, through which its extent device has an open cell.
_Avoid_: remote, remote store, store

**Tenant**:
An owner of cells, who is granted a VM socket, an arena, memory and disk limits, and keys of its own.
_Avoid_: customer, account, user

**Tenant ID**:
A tenant's one identifier, a 64-bit number, in the bucket and every API alike.
_Avoid_: tenant name

**Default tenant**:
The tenant whose ID is 0: the daemon's own socket's, and public bases'.
_Avoid_: tenant 0, common tenant, no tenant

**Grant**:
Giving a tenant its own VM socket, for the VM manager to put in the tenant's jails.

**Tenant scope**:
The path and access a VM socket may use while the daemon holds the cell for writing. An authorized cell is a name checked against that socket's grant.

**Confinement** (`crates/confine`, board 17799):
What a host process that parses a tenant's input does to itself once its files are open: every thread held for good to its role's seccomp allowlist (no path, no connection, no other process). Also what its spawner does to it: no environment but diagnostics, no descriptor not handed over, no new privileges, death with its parent. The gofer and the export helpers are confined. `--unconfined` is a test's opt-out. A helper's `SandboxMode` says whether it confines itself, or on macOS enters Seatbelt.
_Avoid_: jail (the VM manager's per-VM chroot and user)

**Physical memory**:
The daemon's memory, in arenas of shared memory, from which every cached and mapped page comes.
_Avoid_: PMM, page pool

**Arena**:
One shared memory object of physical memory, one per tenant plus the default one.

**Arena choice**:
Where an opening can cache pages of its own extents. It names the tenant's arena, allows only the default tenant and public cells, or bypasses the cache and forbids mappings.

**Slab**:
The 1 MiB unit of an arena, a part's size, at an offset of its memory object: a part in the extent cache holds a whole one, or a run of a small slab's pages (doc-26, `cladefs_core::slabs`). A whole slab freed may be kept as a **spare**, populated still, for the next whole part.
_Avoid_: chunk (the 2 MiB unit of physmem, which slabs replaced), frame

**Staged** (a slab, to a VM process):
Named to the VM process's window by a `STAGE_MAP` since the slab was filled: the VM processes its quarantine waits for (doc-26).

**Eviction token**:
What an evicted part's slot holds while one eviction, which alone holds the slab, takes it from the windows (doc-26, `cache::EvictionToken`).

**Relief**:
Eviction of cached pages for an arena starved at its cap.

**Quarantine**:
Where a freed page waits until no VM process may still map it: since doc-26, a slab, until each VM process it was staged to acknowledged what took it away, or died.

**Wedged** (a VM process):
One the daemon killed that has not exited `KILLED_EXITING` after, as in uninterruptible sleep or a frozen cgroup (board 8535): what the quarantine holds for it comes back only once it exits, if ever, so shrinks and relief count it held, not on its way.

**Governor**:
What bounds the daemon's one memory budget, which every cache of its holds under; and, the disk
governor, what bounds each host disk's: the open cells first, the part cache what they leave. A
daemon given its memory (`[memory].bytes`) is governed as within an allowance that never changes,
its work's bounds (uploads, dirty pages) scaled to it: its fixed budget (`FixedBudget`).

**Host disk**:
A filesystem the daemon keeps cell directories or the part cache on, one however many of its directories are
opened: what its cell directories and part cache hold, counted, and what the disk governor allows them.
_Avoid_: volume, device (but for its `MAJOR:MINOR` label)

**Footprint**:
What a cell directory's files take of its host disk, counted as the open cell writes them: each file's length in
4 KiB granules, once however many names it has.

**Allotment**:
A granted tenant directory's footprints summed, with the tenant's disk limit, weight and share.

**Reserve**:
What an open cell's own work may still add for what was written, never refused: its commits copying it,
its logs holding it, its framings copying it. Its rule is its cell's kind's: a cell kept in the bucket
frames in copies, an ephemeral cell in place, which reserves next to nothing (`footprint::Reserve`).
Admission weighs a write with it.

**Charge**:
What a footprint is weighed at against its host disk's allowance and its tenant's limit and share: what
it takes, its reserve, and its writes admitted not yet landed. What `StatCell` says a cell costs.
_Avoid_: committed (a commit's)

**Headroom**:
What a governor leaves free of the memory, or of a host disk: room for others between its looks.

**Spare**:
What a host disk's cell directories leave of its allowance, taken, reserved and admitted: what the part cache
keeps of it, and what new writes are admitted into.
_Avoid_: room (a segment's free space alone)

**Extent cache**:
The daemon's pages of sealed extents, in physical memory, shared by every window that maps them.
_Avoid_: cache alone, page cache

**Part cache**:
A host's disk copies of the bucket's objects' parts, no tenant's.
_Avoid_: cache alone, NVMe cache, object cache

**Cell page cache**:
The pages of a cell directory's data files cladefs holds itself, in place of the host's page cache.
_Avoid_: page cache alone (that is the kernel's)

### Cells, cell directories and the bucket

**Bucket**:
The object storage holding the uploaded state of bucket-backed cells.
_Avoid_: remote, object store, S3

**Bucket number**:
A bucket's 16-bit number, which the high bits of every cell ID it gives carry, so that no two buckets give one ID (doc-23). Sequential from the root bucket's, 1; neither 0, the cells tests name, nor 65535.
_Avoid_: bucket ID (the identity object's random ID), bucket index

**Root bucket**:
The bucket numbered 1, whose registry is the authority and whose conditional writes serialize additions.
_Avoid_: bucket 0, home bucket (a host's own)

**Registry** (of buckets):
The record of every bucket, its number and details, in the root of every bucket: the root bucket's, and copies of it.

**Cloud region**:
A cloud provider's geographic region, which has one bucket, its hosts' home bucket, and its own KMS (doc-23). Peers serve parts within one alone.
_Avoid_: region alone (ambiguous with a virtio shared memory region), zone

**Peer site**:
A locality, datacenter, or private network domain (`[peers].site`, e.g. `home-lan`, `vultr-cdg`) within which hosts sharing a bucket peer over mTLS TCP (`GetPart`, live migration; plain TCP with `[peers].insecure_disable_mtls`). Hosts in different peer sites sharing a bucket never peer over TCP; they share cells through the bucket alone. Empty/unset is the default unscoped site.

**Home bucket**:
The bucket a host keeps its own cells in (`[bucket].url`), its cloud region's; and, of a cell, the bucket its ID names. A host reaches other buckets through the registry.
_Avoid_: local bucket, own bucket for the root bucket

**Mirror**:
A copy of a version's objects in another bucket than its cell's home bucket, at the same keys, made when the version is first forked there (doc-23). Its **marker** says the copy is whole, from which on that bucket's hosts read it there; its **pin** keeps the copy from that bucket's collector while it is made; its **hold** keeps the version in its cell's home bucket while the copy stands.
_Avoid_: replica, cache, sync

**Formatting** (a bucket):
Making a bucket never formatted the root of buckets of its own, number 1 (`cladefsctl format-bucket`, or its first allocator), writing its identity, registry, and initial format gates.

**Format gate** / **Ratchet**:
The monotonic `storage` number in a bucket's `metadata.json` (`formats::Gates`, `formats::Ratchet`, doc-28; its `formats` object before board 17383). Operators advance it with `cladefsctl ratchet` once the fleet supports the new writes. A host configured with `[bucket] ratchet = "latest"` advances it to its build's latest at every boot instead. The retired `fxfs` field stays at 66 for compatibility.

**Bucket metadata** (`metadata.json`):
A bucket's JSON root object (`bucket_cell::metadata`, board 17383): its format gates and `storage_versions`, every storage version it may hold objects of. Readers keep fields they don't know, so a field is added with no version bump.

**Adding** (a bucket):
Giving a bucket never formatted the next number, by a conditional write of the root bucket's registry, then copying the registry to every bucket (`cladefsctl add-bucket`).

**Bucket's clock**:
The time by the bucket's backend, which dates its objects, as a host reads it: from the dates of the backend's responses, never the host's own clock (a bucket of files or memory dates by the host's, its own). Never ahead of the backend's, so that a window measured from an object's date closes late, never early; every collector lease and grace period is by it.
_Avoid_: now, wall clock, host time (the host's own)

**Cell**:
A tenant's unit of placement, fencing, encryption and collection, with one writer at a time. A cell has a root, a capacity and a bucket-assigned ID. Its kind is a disk (`Kind::Disk`), a database (`Kind::Sqlite`) or a VM memory image (`Kind::Memory`). `Kind::RemovedFxfs` preserves decoding of old metadata.
_Avoid_: volume, disk, store

**Cell directory**:
The directory holding a cell's description, checkpoint, segments and logs on a managed disk (`<disk>/cells/<TENANT>/<CELL>`). Control RPCs identify it by tenant and cell ID. On a **WAL volume**, the cell directory itself holds un-uploaded `Fsync::Wal` commits (there is no separate POSIX WAL ring).
_Avoid_: store, store directory

**Open cell**:
A cell opened from its cell directory in the extent daemon (`OpenCell`), which VMs' daemon clients read and write through; where the difference from the cell or its directory doesn't matter, just the cell.
_Avoid_: store

**Block device**:
A cell's contents as an array of logical blocks backed by extents (`block_device::BlockDevice`). A disk cell can hold XFS, ext4 or a raw image. SQLite and VM memory cells use the block device directly.
_Avoid_: file set (retired 2026-11-21, board 5790), volume

**Version**:
A read-only state of a bucket-backed cell, made by its writer with a local commit. Other hosts can fork it once it has been uploaded. Only the writer can make or drop versions.
_Avoid_: checkpoint (recovery's)

**Version reader** ([board 17046](docs/design/version-readers.md)):
An authorized handle to one named version. Readers on a host share immutable state by bucket, cell, version ID and exact origin. Each open must hold a reference and recheck the trusted name and permission, even on a cache hit. Dropping the name or withdrawing a share stops new grants. The reference lasts through outstanding reads, mapping teardown and handoff to a fork's own reference. Cached metadata alone grants no access and keeps no objects alive.
_Avoid_: reader pin (the expiring protection for latest uploaded state)

**Reader incarnation** (board 17046):
An identity for a group of version readers on one daemon, separate from its recoverable ephemeral cells. Each reference lifetime uses a fresh ID and survives a bucket outage. The daemon can retire the incarnation when all users and publishers are gone. After a crash, its replacement or an operator can retire it once the former owner has stopped.

**SQLite extension**:
`libsqlite_cladefs_ext.so` (`crates/sqlite_cladefs_ext`, board 16879): a SQLite loadable extension any program's SQLite loads, registering the VFS `cladefs`, whose databases are `Kind::Sqlite` cells of the host's running daemon, opened as a VM process opens a cell, their pages the daemon's cache's mapped into its memory. The program grants each cell through a C function (`sqlite_cladefs_grant` for the cell's writer; `sqlite_cladefs_grant_readonly` for a placement-free read-only snapshot of its latest uploaded bucket state without a fencing token or head write, board 16957) and opens it by the name the grant gives (`file:NAME?vfs=cladefs` or `file:NAME?vfs=cladefs&mode=ro`), a capability no SQL can make up (board 16904).
_Avoid_: plugin, driver (the program's SQLite binding's), embedded (the daemon in the caller's process, `create_embedded`)

**Reader pin**:
A disjoint, expiring per-reader GC pin (`<C>refs/<at>/reader-pins/<run>`, `Kind::ReaderPin`, storage ratchet v8 / bucket layout v41, board 16957) written by a read-only open of a cell's uploaded bucket state (`ReadOnlyCell`). Refreshed periodically by the reader daemon (~every 3m20s against a 10-minute bucket-clock TTL, `reader_pin::PIN_STALE`) and deleted on close; keeps the snapshot's state at `at` (and a deleted cell's head) alive across `cladefs-gc` sweeps without modifying the cell's head, and is reaped automatically by `cladefs-gc` after 10 minutes if a reader host crashes.
_Avoid_: lease (a collector lease), mirror pin (a cross-bucket mirror's pin under `refs/<at>/pins/`)

**FUSE disk file**:
On Linux, a `Kind::Disk` cell shown as a regular file on the daemon's FUSE mount, `MOUNTPOINT/TENANT/CELL/volume.img` (`[fuse].mountpoint`, `cladefsd::fuse`, board 16153): its disk image, read and written as the cell's head, beside `cell.json`, what the cell is. Opening it opens the cell in the daemon's process as its writer; its last file let go of closes it. A consumer can loop-mount the file. The old Fxfs file-tree mount is retired.
_Avoid_: FUSE mount alone, volume (Fxfs's), disk image alone (the cell's contents, whatever serves them)

**9P export**:
A `Kind::Disk` cell (live writable or read-only, or an immutable read-only version via a temporary ephemeral fork) the daemon exposes remotely over 9P2000.L (`Serve9p` / `Stop9p` / `List9pExports`, board 16073) through a sandboxed `cladefs-unkernel-dax` helper process, an `unkernel` Wasm/Linux VM (`wasm2c`, `unkernel_host::W2cProcessVm`, boards 16258, 17372: seccomp-confined, no inherited environment, killed with it) sharing the daemon's DAX page cache, mounted by remote Linux hosts or Firecracker guests (`mount -t 9p`). One that fails (its helper exits, its guest stops answering) is torn down at once (board 17375).

**NFS export**:
A `Kind::Disk` cell (live writable or read-only, or an immutable read-only version via a temporary ephemeral fork) the daemon exposes remotely over NFSv4 (`ServeNfs` / `StopNfs` / `ListNfsExports`, board 16074) through a sandboxed `cladefs-unkernel-dax` helper process, as a 9P export is, running Linux `knfsd` (`cladefs-nfsd`) and sharing the daemon's DAX page cache, mounted by remote Linux hosts (`mount -t nfs4`) or macOS hosts (`mount_nfs -o vers=4`).

**Fused guest**:
An `unkernel` helper's guest built the rekernel way: the Linux `arch/wasm` kernel in its unikernel mode (`CONFIG_KW_UNIKERNEL`) and the guest program it runs (`cladefs-guest`, whose subcommands `lisafsd`, `9pd` and `nfsd` are the servers), compiled to wasm64 against unkernel's musl and linked into one module, which `wasm2c` compiles ahead of time with ThinLTO and PGO. A guest program's system call is a call into the kernel, and no Arm code runs (board 18844; AGENTS.md bans the `kwemu` guests it replaces).
_Avoid_: unikernel alone (unkernel's word, which also names its Node runner), kwemu guest (what it replaces)

**Shared version**:
A version other tenants' cells may fork.
_Avoid_: public (public is a base's)

**Fork**:
A new cell made from a version of another, sharing its extents, in O(1). Local on the version's host; on another host it needs the version uploaded first.
_Avoid_: clone (git's alone), restore (a VM snapshot's alone)

**Parent** / **Child**:
The cell a fork came from, and the cell it made. Dropping a version that has children keeps its data until they go.

**Ephemeral cell**:
A host-local cell kept on one host's disk alone, never uploaded until promoted, with no versions of its own (doc-25): either forked from a parent version in a bucket (its parent's version its lower layer, held by a reference naming its host's incarnation) or standalone (parentless, e.g. a host-local ephemeral memory cell with no bucket reference). It survives what keeps the host's disk, supports host-local in-place suspend/resume, moves to another host (when forked) by hand-over, and (for disk cells) may be **promoted** into its home bucket (`PromoteEphemeralCell`, board 14975).
_Avoid_: local cell (`local_cell` is the extent store's crate, Local a level), scratch, overlay, upper

**Promote** (an ephemeral cell):
Migrating an ephemeral disk cell into its home bucket while preserving its cell ID and encryption keys (`PrepareEphemeralPromotion`, `PromoteEphemeralCell`, `AbortEphemeralPromotion`, board 14975): optionally pre-copying sealed live extents in the background while the VM runs, then at a paused/quiesced cutover uploading the delta, atomically swapping the cell's bucket head and initial checkpoint, flipping its cell directory to bucket-backed, and retiring its ephemeral reference.

**Hand over**:
Moving a cell's writing between hosts during live migration. An ephemeral cell's source gives the cell up and names the last commit from which the target opens it. A bucket-backed cell's **pending hand-over** reserves its taking for a peer at a higher token. The first cell in the group records one decision for all members (bucket layout 42, storage 10).
_Avoid_: take (a bucket cell's, by its head), failover

**Post-copy** (guest memory):
Resuming a VM on a peer before all its RAM arrives. The receiving memory backend reads faulting pages from the paused source and actively copies the remaining pages, including any that the guest never touches. The VM manager waits for completion before retiring the source.

**Host migration**:
Moving the running VMs off a source host. The manager fences scheduling and groups each source memory cell with that VM’s writable disk and SQLite cells. It limits concurrent moves. `FinishVmMigration` confirms one VM’s RAM and persistent cells on the destination so the manager can stop that source VM. Once all have exited, `FinishHostMigration` checks the completed tickets and closes the source daemon to new memory backends. Decommissioning the host is a separate step.

**Decommission** (a host):
The VM manager's saying a host is gone for good, which retires every reference naming its incarnation, in every bucket, and leaves its tombstone there, which refuses that incarnation's references from then on.
_Avoid_: forget (a shredded tenant's or cell's keys), evict

**Origin**:
The cell, closed segment number and writer epoch of a version's cut. A fork names this origin as its parent state. The collector groups references by cell and closed segment number. A version reader must also check the epoch against the trusted name.

**VM snapshot**:
A VM's saved state and the record needed to restore it. A persistent snapshot names versions of its disk and memory cells. Before a cross-host restore, wait for `SyncCell` on each. A host-local suspend of ephemeral cells records their identities and commit numbers for in-place resume.

**Base**:
A cell VMs boot forks of, such as an imported container image.
_Avoid_: template, golden image

**Public base**:
A base whose pages every tenant's forks share, in the default arena.

**Read evidence**:
What forks of a version read of it as they opened, each tenant's apart: a **recording** is one fork's, every MiB of the version's extents its guest read in its first 15 s and when it first did, an object beside the version, written again as it grows, every second, so that a fork whose host is gone seconds after it opened leaves what it read (TASK-702.2, board 16943). A VM's guest's reads count, and a host-mounted image's device reads (a FUSE disk file's), ephemeral forks' alike: every fork predicts from the forks of its version before it. The collector deletes it with the version, and past its tenant's newest 8. A persistent disk cell records its own boot beside it, in its image's 64 KiB chunks, as its extents change under them.
_Avoid_: working set, boot profile (TASK-38's per-host file, which it replaces)

**Prediction**:
What a version's next fork will read, as its tenant's newest recordings say: every unit any of them read, the earliest read first. A host fetches it into its part cache as the fork opens, behind the guest's reads, then reads it from there into the extent cache, as the guest's page-ins would (board 6225); but for a host-mounted image (an embedded cell, a FUSE disk file's), whose device reads around the extent cache, its opening says so, and the host fetches it into the part cache alone (board 16958). The host counts how well each boot was predicted as it goes, every second (TASK-702.3, board 16958). One read of no recordings is not kept: the next fork reads it again (board 5337).

**Head**:
A reader's view of a cell (`layout::Head`): its **taking record** joined with its newest **state** — what made the cell, its keys, who writes it, the commit it ends at, its checkpoint, and its versions (doc-33). Taking the record is taking the cell. From bucket layout 40 (storage 7, board 16717) the record also carries `wal` (`Option<[u8; 16]>`), the RFC 9562 UUIDv7 of the **WAL volume** holding un-uploaded `Fsync::Wal` commits.

**WAL loss declaration**:
An immutable root bucket object at `lost-wal-volumes/<uuid>` authorizing
all cells attached to that WAL volume to recover from their uploaded state. The operator
must fence the old writer and volume first.

**WAL volume**:
A managed disk explicitly configured as durable (`local_cell::wal_volume::WalVolume`) carrying an exclusive `volume.lock` and persistent RFC 9562 UUIDv7 in `volume.sb` (auto-upgraded on startup from a legacy `<disk>/wal/wal.sb` superblock) whose **cell directories** hold un-uploaded `Fsync::Wal` commits until acknowledged in the bucket (boards 17271, 17308). Setting `[disk].shared_volume_dir` shares one WAL volume identity across disks. Legacy frozen `local wal` v1 (`local_cell::posix_wal`) is read-only for backward compatibility. See [WAL volumes](docs/operating.md#posix-wal).
_Avoid_: Fast WAL (removed object-storage WAL, board 16674), POSIX WAL (retired live ring buffer), durable volume, local log (a cell directory's per-cell commit log)

**Taking record**:
A cell's one mutable head object (`<C>head`, `layout::Record`, doc-33): what made it, its keys, its epoch, holder and token, and the epoch its first claim opened; updated conditionally on the version last seen only on a take (the claim), deletion, or attaching/detaching a WAL volume.
_Avoid_: head (for the object alone), lease

**State** (of an epoch):
What a writer acknowledged, as of one moment: its end, the runs of the epochs closed before it, its checkpoint, versions and versions dropped (`layout::EpochState`, `<C>e/<epoch>/state/<n>`, doc-33); written once, one at a time, by its epoch's writer alone, and counted once a GET of the taking record after it finds that writer's taking. A reader acts on states only when the record's epoch is the newest state's (**trusted**).
_Avoid_: snapshot, checkpoint (recovery's)

**Epoch path**:
`<C>e/<E>/`, where a cell's objects of an epoch at or past its taking record's **paths from** live: its segments, checkpoints, extents stored on their own, and states (`layout::Paths`, doc-33 Keys), so that a bucket of such cells lists only by prefixes ending in `/`, as directory buckets (S3 Express One Zone, GCS Rapid) do. Any epoch before **paths from** uses flat keys (`layout::flat`). **Paths from** is 1 for every newly created cell; a child's record names its origin's (**origin paths**), so that its recovery reads nothing of its parent's but the version's checkpoint.
_Avoid_: directory (for an epoch path), folder

**Writer**:
The one holder of a cell's taking record, which alone commits to it and makes and drops its versions.
_Avoid_: owner, leader, primary

**Take**:
To become a cell's writer by swapping its taking record to the next epoch (the **claim**, doc-33); the take then freezes where the epoch it goes on from ends, recovers, writes its first state and reads the taking record (the open), acknowledging nothing before. That claim is the writer's **taking**.
_Avoid_: lease, acquire

**Unborn cell**:
A cell made on its host (CreateCell's, a VM's new cell, ForkCell's **local fork**) whose head its **making** creates in the background, in its final form, claimed by its first writer (doc-33 "Cells made off the bucket path"); for a local fork the making is the fork's protocol, its child opened at once on the version's state as the host holds it. Nothing of it is uploaded before its head is made. Closed before then, it stays on its host, its commits in its local log, and its next opening there **adopts** it, waiting for nothing (`local_cell`'s takings, board 16305). Its making is kept in its cell's directory too, its **making record**, from before it is told made until its making ends: a daemon that stops first, drained, killed or crashed, resumes it as it boots, its next opening waiting for it, so that a cell told made is lost with its host's disk alone (board 18522). A drain waits for makings, but one waiting on another host's take of its parent stops at once, **left to the next boot**. A local fork whose head was created being made, its making record gone (a build before 18522's, or a host that lost it), is finished by its child's next opening there, from its head and its version (`lifecycle::resume_claimed`, board 17659).
_Avoid_: pending cell, draft; created (say made: its head is created by its making)

**Making record**:
The file `making` in an unborn cell's directory (`local_cell::making_record`, family `unborn making`): its head as planned, its keys wrapped in it, and of a local fork the version it forks. Written durably before the cell is told made, removed once its making ends (its head landed, given up, or found another's); a boot resumes the making of every one it finds (board 18522). Never in the cache directory.
_Avoid_: making file, intent, journal

**Epoch**:
The number of a taking: a writer's of a cell, a placement's, a pass's of its collector lease.
_Avoid_: epoch for a commit's number, generation

**Commit number**:
Which commit of a cell, as an open cell's stats name it.
_Avoid_: epoch

**Placement**:
A host's holding of a cell, under a fencing token.
_Avoid_: copy (a version's), holder; placement for where an open extent goes or which arena pages are in

**Halted**:
Of an open cell: stopped for good after a panic went through it (`EIO`) or its tenant or cell was shredded (`EACCES`).
_Avoid_: fenced

**Fencing token**:
The number a placement holds, greater than every earlier placement's, so a host cut off cannot take its cells back.

**Segment**:
Sealed extents packed in commit order, with a footer saying what each commit did; an object in the bucket.

**Open segment**:
The segment an open cell is writing, raw, with its log of commits.

**Write-ahead log**:
In the cell directory, the closed segments awaiting bucket acknowledgement (which on a **WAL volume** directly back `Fsync::Wal`, with pre-upload coalescing and `storage >= 9` local hole-punching).
_Avoid_: log (the log is an open segment's)

**Own extent**:
An extent large enough to be an object of its own rather than part of a segment.
_Avoid_: large extent

**Framing**:
Turning a closed segment into the bucket's object format: parts, footer, table and trailer.
_Avoid_: packing, sealing

**Part**:
A 1 MiB unit of an object, compressed, encrypted and fetched on its own.

**Upload**:
Putting a write-ahead log's segment into the bucket.

**Acknowledged**:
Of a segment: counted by a GET of the taking record, sent after the segment and every one before it returned, finding the writer's taking still, so the bucket has it and it may leave the cell directory (doc-33).
_Avoid_: acknowledged for a VM process's taking in window changes (say **confirmed**)

**Lag bound**:
How far a cell's uploads may fall behind its commits before commits stall.

**Checkpoint**:
A cell's state as of a segment, so recovery reads from it rather than from the beginning. An
ephemeral cell's is a **local checkpoint**, in its directory.
_Avoid_: checkpoint for Fxfs's (say **journal checkpoint**)

**Relocation**:
A writer's commit copying live extents of its own cell's sparse segments into its open segment, acknowledged like any other commit: compaction, done by writers alone (doc-27; `local_cell::relocations`).
_Avoid_: moves (the collector's, which relocations replace), cleaning

**Inline cleanup**:
A layout-39+ writer deleting its own cell's dead data objects (segments, own extents, checkpoints, and superseded per-epoch states) during its uploader's checkpoint round, and clearing predecessor-epoch leftovers its take's freeze already listed once its first state counts (`bucket_cell::cleanup`, `[bucket].inline_cleanup`, board 18874). Uses the collector's shared `CellData` decision against a counted state and a post-count delimiter listing of `<C>refs/`; never runs on a commit's reply path and never touches keepers, taking records, evidence, or other cells.

**Collector**:
The asynchronous backstop that deletes from the bucket across all cells, and the only thing that removes dead cells, retires references, reaps stale reader pins, trims read evidence, or cleans objects dead before a cell's current take; it copies nothing and holds no key (doc-27, board 18874). **gc** is its short name, in its binary (`cladefs-gc`), keys and metrics.
_Avoid_: cleaner

**Pass**:
One run of the collector over one cell, under its collector lease.

**Retaining path**:
What keeps a bucket object through a pass, from a head, named version or standing reference to the data or recovery metadata it needs. Several paths can keep the same object.

**Sweep**:
A pass over every cell of a bucket.

**Collector lease**:
What fences one cell's passes from each other.
_Avoid_: lease alone (cells' writers have no lease), gc lease

### Durability

**Ordered**:
The daemon has captured the changes in order. The default guest flush policy (`FSYNC_LEVEL_ORDERED`) allows a reply before local sync or upload.

**Wal**:
The guest flush policy (`FSYNC_LEVEL_WAL`) that waits for synced cell-directory segments on the **WAL volume** and bucket-recorded ownership (`Record::wal`) while the volume holds un-uploaded commits. Recovery requires the owning WAL volume until the bucket catches up.
_Avoid_: replicated (the WAL volume determines what failures it survives)

**Local**:
A commit synced to host storage. The default FUSE disk file fsync setting. The deprecated guest RPC value `FSYNC_LEVEL_LOCAL` maps to Ordered.
_Avoid_: durable, durable locally

**Uploaded**:
A commit acknowledged by the home bucket. `SyncCell` waits for the cell's commits as of the call. Guest disk flushes, including those from `sync`, carry no upload request.
_Avoid_: durable

**Incarnation**:
A random number an ephemeral host's directory is made with, new when its disk is lost: ephemeral cells' references name it so a host that lost its disk retires its old references (doc-25). Erlang's node creation; BookKeeper's cookie.
_Avoid_: cookie (Erlang's is a shared secret for authentication), generation

**Crash bound**:
The suffix of changes recovery can lose. Ordered alone gives no fixed time guarantee if flushing stalls or fails.

**Drain**:
The daemon's bounded shutdown on SIGTERM. It stops new work, closes open cells and waits for bucket-backed uploads. It reports failure on timeout. Ephemeral changes stay local.

**Format**:
The version an on-disk, bucket or wire format names. A **frozen** family's (doc-28) every later build reads from its oldest on, converting on read; one not frozen yet, its reader refuses every other.

**Frozen** (a format family):
One whose golden corpus is under `formats/` (doc-28): every later build reads every version of it from its oldest on, and a change is a new version, never an edit of an old one.

### Encryption

**Tenant KEK**:
A tenant's key in the KMS, which never leaves it and wraps its cells' KEKs.

**Cell KEK**:
A cell's key, wrapped by its tenant's KEK, wrapping its DEK.

**Cell DEK**:
A cell's data key, under whose subkeys its objects are encrypted.

**Encrypted**:
Of a cell or object: held under its tenant's keys.
_Avoid_: sealed (sealing is extents'); its opposite is **unencrypted**, or in the clear

**Shred**:
Making data unreadable by destroying the key that wraps it: a tenant's KEK, or a cell's wrapped KEKs.

**Forget**:
A host's dropping the keys of a shredded tenant or cell, fencing its open cells.

### Testing and measurement

**Test host**:
A Linux machine used for tests or measurements through hotbed.
_Avoid_: host alone

**Job**:
One hotbed command on the test host: **work** (builds, tests) or a **measurement** (`hotbed run --bench`, alone on its cores).

**Run**:
One job on the test host, in a worktree of its own, numbered like `r1040`.
_Avoid_: run for a case's repeats or a GitHub run, unqualified

**Case**:
One guest test, which boots VMs and checks what they did.
_Avoid_: test alone

**Suite**:
The cases a tag selects.

**LangSmith's pin**:
The commit LangSmith runs.
_Avoid_: pin for a toolchain, Firecracker release or tool version (say **pinned version**)

**Candidate**:
A commit offered to become the next pin.

**Qualification**:
A candidate measured against the pin on the test host, with each daemon held to its budgets.

**A/B**:
Two commits measured in interleaved rounds, each a **side**.

**Round**:
Each side of an A/B once, interleaved.

**Repeat**:
One of a case's runs when a soak runs it many times (`repeat-K.json`).
_Avoid_: round

**Control**:
A case with no cladefs in it, whose movement shows the test host drifted.

**Contaminated**:
Of a round: others wrote to its disk past the bound as it ran, so its timings are left out.

**No result**:
A metric, or a night, with no round kept on a side.

**Count**:
A metric a load beside a round cannot move, compared exactly.

**Budget**:
What a daemon's design bounds a cost to (memory, disk written, CPU per MiB), which a case fails past.

**Soak**:
A long case under faults, such as the bucket soak's slow, full and failing bucket.

**Fault window**:
A bounded stretch in which a test fails a host's system calls (descriptors out, a disk full,
failing or stalled) or its bucket's link (black-holed, reset, answering 5xx or 429, stalled), then
lets them answer, and checks that every path works again with no restart (`fault_injection`,
`bucket_cell::fault_proxy`, board 15000).
_Avoid_: window alone, which is a **DAX window**

**Nightly**:
In historical measurements, the test host's A/B of main against the night before. The current **nightly suite** selects guest cases tagged `nightly` in [the registry](guest/tests/test_cases/src/lib.rs).

**Perf nightly**:
The bench host's measurement of main's DAX paths each night, on CI's nightly build, compared with
the night before's, a metric worse past its **gate** filed as a task ([profiles/NIGHTLY.md](profiles/NIGHTLY.md),
`scripts/perf_nightly.py`, hotbed schedule `perf-nightly`). Its records are **nights** in R2, not
the repository.
_Avoid_: nightly alone

**Gate**:
How much worse than the night before a perf nightly metric may get before it is a regression:
twice the spread its **noise records** showed, 3% at least.

**Noise record**:
One of several records of one build measured back to back, from whose spread **gates** are set.
_Avoid_: round, which is an A/B's

**Cells per host** (a cell a host holds):
The number of concurrent VMs on forks of a base that a single host can sustain within its resource and latency budgets. For current density cases, see [measurements](docs/testing.md#measurements).

**Hunt**:
The nightly CI workflow hunting bugs with seeds and faults the push CI doesn't reach.

**State tuple**:
An abstract state a fuzz target reports it reached (an operation, its outcome, a cell's abstract
state before and after, the failures in force), whose novelty keeps an input in the fuzzer's
corpus as a new edge does, and whose rarity steers which input is mutated next
(`fuzz_engine::state`, board 18362).
_Avoid_: phase (a segment's life)

**Mutant**:
A deliberate change that a test must catch. A **hand mutant** is a patch paired with named tests that must fail when it is applied.

**Spec mutation**:
A Stateright model (`crates/spec_models/`) with one rule removed, whose invariant violation the model checker must find.

**Dead end**:
An approach tried and given up on, kept with why.

**Wrong theory**:
A dead end that was a diagnosis, not an approach.

## Ambiguities

Words that meant several things. Say the qualified form. These choices bind code
identifiers too (types, protos, env vars, binaries), not prose alone; the names below that the
code does not have yet are said so.

- **seal**: extents' alone; encryption is **encrypted**, in code too.
- **remote**: retired, in code too; say **bucket** or **daemon client** (`[bucket].url`).
- **store**: retired for a cell on a host, in code too (2026-11-21, board 5622): its directory is the **cell directory** (`cell_dir`), the cell opened from it an **open cell** (`OpenCell`), and else just the **cell**. Left to the **extent store**, the component (`local_cell`, the daemon's storage), and to **object stores** in historical Fxfs records. A CPU's is a **write** (a **store instruction** where a syscall's write could be meant); the object-storage backend's calls are `object_*`, its `ObjectStore` implementations `...Backend`. The cell directory's files (`store`, `store.deleted`), metric names, proto fields and CLI flags keep the word until their own rename.
- **volume**: qualify a **WAL volume** or a historical **Fxfs volume**. A cell's array of blocks on an extent device, with no filesystem, is
  its **block device** (`block_device::BlockDevice`).
- **snapshot**: say **VM snapshot** for a saved VM. A cell's named state is a **version**; the daemon's counters are **stats** (no `GetSnapshot`).
- **version**: a cell's past state alone; a format's is its **format**, a tool's a **pinned version**.
- **epoch**: a taking's number alone. A commit's number is a **commit number**, in StatCell's
  `committed`, `LocalCell::last_commit_held` and the trace's `cladefs.commit`.
- **fence**: being cut off by a later taking alone (a writer, a placement, a collector pass). An open cell stopped after a panic or a shred is **halted** (`cladefs_core::halt`).
- **lease**: only the collector's; writers have none since TASK-407.
- **durable**: names no level; name the guarantee (**Ordered**, **Wal**, **Local** or **Uploaded**), in code too (`COMMIT_UPLOADED`,
  the `local_lag` stats, the trace's `cladefs.level`).
- **blob**: retired; an extent is never a blob, nor a bucket's object.
- **cache**: the extent cache, the part cache, the cell page cache, the host's page cache. Name it,
  including in configuration (`[disk].part_cache`, `[disk].cache_cap`).
- **region**: qualify **cloud region** and **shared memory region**.
- **format**: a format's version alone (**Format**). Making a bucket a root is **formatting** it. Name the filesystem when creating one.
- **base**: a cell VMs fork. The WAL's is its **start**. **Generation** is keys' alone.
- **super-block**: historical Fxfs record. **Superblock** is the kernel's.
- **Fxfs** / **cladefs** in the guest: Fxfs is Fuchsia's filesystem, used by the retired guest port. The current guest driver is `virtio_extent`. Name the filesystem mounted on `/dev/vextN` (XFS or ext4).
- **mutation**: in testing, say **mutant** or **spec mutation**.
- **stage**: the second stage alone. A segment's life is its **phase**; a commit's durability, its **level**.
- **pin**: LangSmith's commit is **LangSmith's pin**, never the candidate; a toolchain's or tool's is a **pinned version** (`pinned_version`).
- **round**, **run**, **job**, **repeat**: as defined above, not interchangeably, in code too
  (`CLADEFS_E2E_REPEATS`, `repeat-K.json`).
- **room**: a segment's free space alone. A tenant's is its **in-flight** budget (`SetTenantInFlight`); a peer stream's, its **credit**.
- **type names**: two types of one name are one concept; unrelated ones get names of their own (`RingView`, `TableFooter`, `TABLE_BLOCK`).
- **nightly**: the test host's A/B (**the nightly**); GitHub's is the **nightly suite**; Rust's, **Rust nightly**. Prose only: names stay.
