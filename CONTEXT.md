# cladefs

Linux XFS on cladefs's custom DAX block device (`/dev/vext0`, `BlockDevice`), backed by immutable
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
The Firecracker process of one VM, which holds its extent device and its DAX window's host memory.
_Avoid_: VMM (when the process is meant), jail

### Extents and the device

**Extent store device**:
The virtio device (`virtio_extent`) through which the guest accesses its custom DAX block device (`/dev/vext0`, `VIRTIO_EXTENT_F_DISK`) or raw extent operations.
_Avoid_: extent device (fine in passing)

**Extent**:
An immutable piece of data, written while open and never again once sealed.
_Avoid_: blob, object (an object is the bucket's)

**Extent ID**:
The name of an extent: the cell that wrote it and the sequence number it gave it.
_Avoid_: key, ref (a ref names blocks of an extent)

**Sequence number**:
The half of an extent ID the guest advances as it mints.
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
The guest's telling the extent store an extent is no longer referenced.
_Avoid_: delete, trim, discard

**Orphan**:
An extent written whose references the guest's journal lost in a crash.

### DAX

**DAX window**:
A range of guest physical memory into which the host maps sealed extents' pages, read-only.
_Avoid_: window alone where another window could be meant, region (a virtio shared memory region is the device's)

**Map**:
The `MAP` request: names the pages of a sealed extent at a window's address.

**Install**:
The first touch of a named page, which puts it into the VM process's memory.

**Prefault**:
Having KVM map installed pages ahead of the guest's accesses.
_Avoid_: map ahead, pre-fault, pre-faulting

**Private page**:
A window page the VM owns, copied on the guest's write or by `PRIVATE`, at the same address, named by no extent.
_Avoid_: dirty page (dirty is the guest's view), COW page

**private_max**:
The most private pages a window holds at once; a write past it stops the VM.

**Rebind**:
Mapping a private page back to the sealed extent its writeback wrote, sharing it again.
_Avoid_: map back

**Dirty set**:
A file's private pages not yet written back.

**Writeback set**:
The dirty set a writeback swapped out and is writing.

**Second stage**:
The translation of a window outside the daemon that follows its mappings: in the VM process, userfaultfd over the host memory KVM follows.
_Avoid_: stage alone, uffd stage

**Range**:
A unit of the guest's window, mapping one chunk of a file.

**Slice**:
A small file's chunk that is part of one sealed extent's region, shared with other files.

**Region**:
The guest's mapping of a whole sealed extent in its window, of which small files' slices are parts.
_Avoid_: region for virtio's (say **shared memory region**)

**Staging extent**:
An extent the guest's allocator packs small files' blocks into at writeback.

**Page-cache inode**:
A file created in this mount, served from the guest's page cache until it is next read in.

### The extent daemon

**Extent daemon**:
The one process on a host that owns the physical memory, the extent cache and the open cells, and serves them to VM processes.
_Avoid_: server, remote; `cladefsd`, its name on the command line, in its module, protocol and files

**Embedded daemon**:
The extent daemon running inside another program's process, one per process, shared by that process's VMs (`libcladefs`, as machined and libmachine run it); `cladefsd` is a thin binary over it. Its devices connect to it in process, through a socket pair with no listener or path.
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

**Physical memory**:
The daemon's memory, in arenas of shared memory, from which every cached and mapped page comes.
_Avoid_: PMM, page pool

**Arena**:
One shared memory object of physical memory, one per tenant plus the default one.

**Slab**:
The 1 MiB unit of an arena, a part's size, at an offset of its memory object: a part in the extent cache holds a whole one, or a run of a small slab's pages (doc-26, `cladefs::slabs`). A whole slab freed may be kept as a **spare**, populated still, for the next whole part.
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
governor, what bounds each host disk's: the open cells first, the part cache what they leave.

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
The object storage holding every cell's durable copy.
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
_Avoid_: region alone (that is the guest's mapping of a sealed extent), zone

**Peer site**:
A locality, datacenter, or private network domain (`[peers].site`, e.g. `home-lan`, `vultr-cdg`) within which hosts sharing a bucket peer over mTLS TCP (`GetPart`, CAS peer RPCs, live migration; plain TCP with `[peers].insecure_disable_mtls`). Hosts in different peer sites sharing a bucket never peer over TCP; they share cells and CAS blobs through the bucket alone. Empty/unset is the default unscoped site.

**Home bucket**:
The bucket a host keeps its own cells in (`CLADEFSD_BUCKET`), its cloud region's; and, of a cell, the bucket its ID names. A host reaches other buckets through the registry.
_Avoid_: local bucket, own bucket for the root bucket

**Mirror**:
A copy of a version's objects in another bucket than its cell's home bucket, at the same keys, made when the version is first forked there (doc-23). Its **marker** says the copy is whole, from which on that bucket's hosts read it there; its **pin** keeps the copy from that bucket's collector while it is made; its **hold** keeps the version in its cell's home bucket while the copy stands.
_Avoid_: replica, cache, sync

**Formatting** (a bucket):
Making a bucket never formatted the root of buckets of its own, number 1 (`cladefsctl format-bucket`, or its first allocator), writing its identity, registry, and initial format gates.

**Format gate** / **Ratchet**:
The two monotonic write-version numbers (`storage` for the host binary release train, and `fxfs` for guest Linux kernels) stored in a bucket's `formats` object at format time (`formats::Gates`, `formats::Ratchet`, doc-28). Writers never emit a version above the home bucket's gate; operators advance it monotonically (`cladefsctl ratchet`) once all nodes run the new build, keeping partial upgrades and rollbacks safe.

**Adding** (a bucket):
Giving a bucket never formatted the next number, by a conditional write of the root bucket's registry, then copying the registry to every bucket (`cladefsctl add-bucket`).

**Bucket's clock**:
The time by the bucket's backend, which dates its objects, as a host reads it: from the dates of the backend's responses, never the host's own clock (a bucket of files or memory dates by the host's, its own). Never ahead of the backend's, so that a window measured from an object's date closes late, never early; every collector lease and grace period is by it.
_Avoid_: now, wall clock, host time (the host's own)

**Cell**:
A tenant's data of one kind (a DAX block-device disk `Kind::Disk`, SQLite `Kind::Sqlite`, or a VM's memory image `Kind::Memory`; legacy `Kind::Fxfs` metadata remains readable on decode only), with a root and a capacity, one writer at a time, its head, its key and its versions. A tenant's unit of concurrency, placement, fencing, encryption and collection; a host holds it whole. Its ID is unique across buckets, given by its bucket and carrying its bucket number; no caller names a new one. On a host, a cell is kept in its cell directory: its open segment, its write-ahead log and the extents not yet uploaded, a write-back cache of the bucket's copy.
_Avoid_: volume, disk, store

**Cell directory**:
The directory on a host's disk a cell is kept in, named by its path: its description, its local checkpoint, its segments and their logs, its write-ahead log. Control calls name a cell on a host by it (`path`). An ephemeral cell's is its only copy.
_Avoid_: store, store directory

**Open cell**:
A cell opened from its cell directory in the extent daemon (`OpenCell`), which VMs' daemon clients read and write through; where the difference from the cell or its directory doesn't matter, just the cell.
_Avoid_: store

**Block device**:
A cell's contents as one array of blocks, read and written at offsets, discarded, resized and flushed, each flush one commit, kept straight on its extent store with no filesystem between: what a disk cell (`Kind::Disk`, formatted with XFS or ext4 in the guest), a SQLite cell (its one database) and a memory cell (a VM's memory) hold (`block_device::BlockDevice`).
_Avoid_: file set (retired 2026-11-21, board 5790), volume

**Version**:
A read-only state of a cell in its past, kept inside the cell. Only the cell's writer makes or drops one. Making one is local: one commit in the cell's local log that closes its segment, nothing touching the bucket; uploading it and naming it in the head come later, in the background.
_Avoid_: checkpoint (recovery's)

**SQLite extension**:
`libsqlite_cladefs_ext.so` (`crates/sqlite_cladefs_ext`, board 16879): a SQLite loadable extension any program's SQLite loads, registering the VFS `cladefs`, whose databases are `Kind::Sqlite` cells of the host's running daemon, opened as a VM process opens a cell, their pages the daemon's cache's mapped into its memory. The program grants each cell through a C function (`sqlite_cladefs_grant` for the cell's writer; `sqlite_cladefs_grant_readonly` for a placement-free read-only snapshot of its latest uploaded bucket state without a fencing token or head write, board 16957) and opens it by the name the grant gives (`file:NAME?vfs=cladefs` or `file:NAME?vfs=cladefs&mode=ro`), a capability no SQL can make up (board 16904).
_Avoid_: plugin, driver (the program's SQLite binding's), embedded (the daemon in the caller's process, `create_embedded`)

**Reader pin**:
A disjoint, expiring per-reader GC pin (`<C>refs/<at>/reader-pins/<run>`, `Kind::ReaderPin`, storage ratchet v8 / bucket layout v41, board 16957) written by a read-only open of a cell's uploaded bucket state (`ReadOnlyCell`). Refreshed periodically by the reader daemon (~every 3m20s against a 10-minute bucket-clock TTL, `reader_pin::PIN_STALE`) and deleted on close; keeps the snapshot's state at `at` (and a deleted cell's head) alive across `cladefs-gc` sweeps without modifying the cell's head, and is reaped automatically by `cladefs-gc` after 10 minutes if a reader host crashes.
_Avoid_: lease (a collector lease), mirror pin (a cross-bucket mirror's pin under `refs/<at>/pins/`)

**Mounted disk**:
A version of a `Kind::Disk` cell the daemon serves on its host as a read-only kernel block device (`/dev/ublkbN`, through Linux's ublk; MountDisk, board 15893), for the host to mount the filesystem on it read-only where it wants: a build worker's toolchain images, say. Its reads are the version's, fetched as they are first read.
_Avoid_: FUSE mount (retired with Fxfs; a disk cell's file is a **FUSE disk file**), host mount alone (that is the filesystem the host mounts on it)

**FUSE disk file**:
A `Kind::Disk` cell kept on the daemon's disks, shown as one regular file of its FUSE mount, `MOUNTPOINT/TENANT/CELL/volume.img` (`[fuse].mountpoint`, `cladefsd::fuse`, board 16153): its disk image, read and written as the cell's head, beside `cell.json`, what the cell is. Opening it opens the cell in the daemon's process as its writer; its last file let go of closes it. For a host with FUSE and no kernel block devices, whose consumer loop-mounts the file.
_Avoid_: FUSE mount alone, volume (Fxfs's), disk image alone (the cell's contents, whatever serves them)

**9P export**:
A `Kind::Disk` cell (live writable or read-only, or an immutable read-only version via a temporary ephemeral fork) the daemon exposes remotely over 9P2000.L (`Serve9p` / `Stop9p` / `List9pExports`, board 16073) through a sandboxed in-process `unkernel` Wasm/Linux VM (`v8_wasm` + `unkernel_host`, board 16258) sharing the daemon's DAX page cache, mounted by remote Linux hosts or Firecracker guests (`mount -t 9p`).

**NFS export**:
A `Kind::Disk` cell (live writable or read-only, or an immutable read-only version via a temporary ephemeral fork) the daemon exposes remotely over NFSv4 (`ServeNfs` / `StopNfs` / `ListNfsExports`, board 16074) through a sandboxed in-process `unkernel` Wasm/Linux VM (`v8_wasm` + `unkernel_host`, board 16258) running Linux `knfsd` (`cladefs-nfsd`) and sharing the daemon's DAX page cache, mounted by remote Linux hosts (`mount -t nfs4`) or macOS hosts (`mount_nfs -o vers=4`).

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
Moving an ephemeral cell's writing from one host to another in a live migration: the source gives the cell up, then names its last commit, from which alone the target opens it.
_Avoid_: take (a bucket cell's, by its head), failover

**Decommission** (a host):
The VM manager's saying a host is gone for good, which retires every reference naming its incarnation, in every bucket, and leaves its tombstone there, which refuses that incarnation's references from then on.
_Avoid_: forget (a shredded tenant's or cell's keys), evict

**Origin**:
Where a child was forked from: its parent and the segment its version closed. The collector keeps an origin's state while children of other cells live on it.

**VM snapshot**:
A VM's saved state: a version of each of the VM's cells (its disk and its memory) plus the record naming them. Host-local: it pauses the VM, makes a version in each cell, and writes the record last; no bucket round trip, no cross-host coordination.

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
A cell's one record that changes: what made it, its keys, who writes it, the commit it ends at, and its versions, one object swapped in place, conditional on the version its writer last saw (doc-27). Taking it is taking the cell. From bucket layout 39 (storage 6, doc-33) the object is the cell's **taking record** alone, and "head" in code (`layout::Head`) is a reader's view of it: the record joined with its newest **state**. From bucket layout 40 (storage 7, board 16717) the record also carries `wal` (`Option<[u8; 16]>`), the RFC 9562 UUIDv7 of the **POSIX WAL** holding un-uploaded `Fsync::Wal` commits.

**POSIX WAL**:
The host-shared, `flock`-exclusive, sector-aligned (`O_DIRECT` + `fdatasync` / `F_NOCACHE` + `F_FULLFSYNC`) write-ahead log (`[wal].dir`, `local_cell::posix_wal`, frozen format `local wal` v1, board 16717) backing **`Fsync::Wal`** (`FSYNC_LEVEL_WAL`) cells. Mountable on local NVMe or an attached zonal/replicated block volume (EBS, Hyperdisk, Kubernetes StatefulSet PVC, LINSTOR/DRBD, Mayastor). Each volume carries a persistent RFC 9562 UUIDv7 in `wal.sb` (`wal_id`), recorded via CAS into `<C>head.wal` before acknowledging `fsync` and cleared back to `None` as soon as background cold uploads catch up, on clean close, or after startup/reattach drain.
_Avoid_: Fast WAL (removed object-storage WAL, board 16674), local log (a cell directory's per-cell commit log)

**Taking record**:
A cell's head object from bucket layout 39 on (`layout::Record`, doc-33): what made it, its keys, its epoch, holder and token, and the epoch its first claim opened; written only by a take's claim, a deletion, a shred, a key rotation and a promotion's cutover, conditional on the version last seen.
_Avoid_: head (for the object alone, from 39 on), lease

**State** (of an epoch):
What a writer acknowledged, as of one moment: its end, the runs of the epochs closed before it, its checkpoint, versions and versions dropped (`layout::EpochState`, `<C>e/<epoch>/state/<n>`, doc-33); written once, one at a time, by its epoch's writer alone, and counted once a GET of the taking record after it finds that writer's taking. A reader acts on states only when the record's epoch is the newest state's (**trusted**).
_Avoid_: snapshot, checkpoint (recovery's)

**Epoch path**:
`<C>e/<E>/`, where a cell's objects of an epoch at or past its taking record's **paths from** live: its segments, checkpoints, extents stored on their own, and states (`layout::Paths`, doc-33 Keys), so that a bucket of such cells lists only by prefixes ending in `/`, as directory buckets (S3 Express One Zone, GCS Rapid) do. An epoch before it keeps format 38's flat keys (`layout::flat`). **Paths from** is 1 for a cell made of 39, and the epoch of the take that converted a cell of 38; a child's record names its origin's (**origin paths**), so that its recovery reads nothing of its parent's but the version's checkpoint.
_Avoid_: directory (for an epoch path), folder

**Writer**:
The one holder of a cell's head, which alone commits to it and makes and drops its versions.
_Avoid_: owner, leader, primary

**Take**:
To become a cell's writer by swapping its head to the next epoch; that swap is the writer's **taking**. From layout 39 (doc-33), the swap is the **claim**; the take then freezes where the epoch it goes on from ends, recovers, writes its first state and reads the record (the open), acknowledging nothing before.
_Avoid_: lease, acquire

**Unborn cell**:
A cell made on its host (CreateCell's, a VM's new cell, ForkCell's **local fork**) whose head its **making** creates in the background, in its final form, claimed by its first writer (doc-33 "Cells made off the bucket path"); for a local fork the making is the fork's protocol, its child opened at once on the version's state as the host holds it. Nothing of it is uploaded before its head is made. Closed before then, it stays on its host, its commits in its local log, and its next opening there **adopts** it, waiting for nothing (`local_cell`'s takings, board 16305).
_Avoid_: pending cell, draft; created (say made: its head is created by its making)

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
A cell's closed segments not yet acknowledged by the bucket, each byte for byte the object it will be.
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
Of a segment: named by the head's swap, so the bucket has it and it may leave the cell directory. From layout 39 (doc-33): counted by a GET of the taking record, sent after the segment and every one before it returned, finding the writer's taking still.
_Avoid_: acknowledged for a VM process's taking in window changes (say **confirmed**)

**Lag bound**:
How far a cell's uploads may fall behind its commits before commits stall.

**Checkpoint**:
A cell's state as of a segment, so recovery reads from it rather than from the beginning. An
ephemeral cell's is a **local checkpoint**, in its directory.
_Avoid_: checkpoint for Fxfs's (say **journal checkpoint**)

**Relocation**:
A writer's commit copying live extents of its own cell's sparse segments into its open segment, which the head names as any: compaction, done by writers alone (doc-27; `local_cell::relocations`).
_Avoid_: moves (the collector's, which relocations replace), cleaning

**Collector**:
The only thing that deletes from the bucket; it copies nothing and holds no key (doc-27). **gc** is its short name, in its binary (`cladefs-gc`), keys and metrics.
_Avoid_: cleaner

**Pass**:
One run of the collector over one cell, under its collector lease.

**Sweep**:
A pass over every cell of a bucket.

**Collector lease**:
What fences one cell's passes from each other.
_Avoid_: lease alone (cells' writers have no lease), gc lease

### The CAS

**CAS**:
The extent daemon's content-addressed blob store and action cache for build farms
(`cladefs.cas.v1`, board 15894), kept under its own prefix of the home bucket (`[cas].prefix`,
`_cas/`), apart from every cell, tenant, key and collector pass.
_Avoid_: object store, cache alone

**Blob** (the CAS's):
Bytes named by their SHA-256 and length, as remote execution names them: never an extent.

**Pack**:
Blobs in one object of the CAS's prefix, each stored alone (zstd or raw), its table at its end; on
the host's disk as it fills, then uploaded byte for byte.
_Avoid_: segment (a cell's)

**Blob's owner**:
The host of those sharing the bucket a blob's SHA-256 ranks first by rendezvous hashing, which the
host given it tells where it is, and which others ask.
_Avoid_: owner alone (no cell has one; a cell has a writer)

**Action result**:
What remote execution caches for an action, kept by the action's owner at once and in the bucket
once every output it names is there.

### Durability

A commit's **levels**, each including the one before:

**Ordered**:
A commit the daemon has, in order, not yet on disk.

**Local**:
A commit synced to the host's disk.
_Avoid_: durable, durable locally

**Uploaded**:
A commit whose segments the bucket has acknowledged.
_Avoid_: durable

**Incarnation**:
A random number an ephemeral host's directory is made with, new when its disk is lost: ephemeral cells' references name it so a host that lost its disk retires its old references (doc-25). Erlang's node creation; BookKeeper's cookie.
_Avoid_: cookie (Erlang's is a shared secret for authentication), generation

**Crash bound**:
How much of what was ordered a crash may lose: at most a second's worth.

**Drain**:
What a daemon does on SIGTERM: every open cell closed and its commits uploaded before it exits.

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
A Linux machine of one's own that runs cladefs's Linux tests through hotbed, named by `CLADEFS_TEST_HOST`. Its drivers keep the `-host.sh` suffix, short for "on the test host"; its env vars say `TEST_HOST` (`CLADEFS_TEST_HOST*`).
_Avoid_: host alone

**Driver**:
A `scripts/*-host.sh` script that runs a job on the test host and copies its results back.

**Job**:
One hotbed command on the test host: **work** (builds, tests) or a **measurement** (`hotbed run --bench`, alone on its cores).

**Run**:
One driver's job on the test host, in a worktree of its own, numbered like `r1040`.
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
A candidate measured against the pin on the test host: the sandboxes' long mode and the bucket soak, every daemon held to its budgets.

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
The test host's nightly A/B of main's head against the night before.
_Avoid_: nightly for GitHub's nightly suite (say **nightly suite**), or Rust's toolchain

**Cells per host** (a cell a host holds):
How many concurrent microVMs on XFS-DAX (`F_DISK`) forks of one Alpine base a single host with one governed extent daemon holds before hitting a limit (`guest/tests/test_cases/src/test_cells_per_host.rs`, `scripts/cells-per-host-host.sh`, `scripts/cells-per-host.py`, board 5581). Each cell is a Firecracker VM (`CLADEFS_CELLS_VCPUS`, default 1 vCPU; `CLADEFS_CELLS_VM_MIB`, default 256 MiB RAM; `CLADEFS_CELLS_WINDOW_MIB`, default 1024 MiB XFS-DAX root on `/dev/vext0`; `virtio-balloon` free-page reporting enabled; per-VM cgroup v2 leaf), either cold-booted (`cells-per-host-dax`) or restored from a paused snapshot with a forked `Mappings` memory cell (`cells-per-host-dax-zygote`). Every second each guest runs four probes (`tick`, `echo`, `cat /etc/os-release`, and a 4 KiB `fsync` on its fork). VMs are added in steps up to half the remaining governor room (`memory`, `full` on `ENOMEM`, `latency:<probe|boot>` after two consecutive 10 s windows past budget — 100 ms p99 for `tick`/`echo`/`cat`, 250 ms for `fsync`, 10 s for `boot` — or `max`); any VM exit, guest hang, or daemon let-go is a bug, never a limit.

**Hunt**:
The nightly CI workflow hunting bugs with seeds and faults the push CI doesn't reach.

**Mutant**:
A past bug put back, as a patch, which named tests must fail; a **hand mutant**, as against cargo-mutants' generated ones.

**Spec mutation**:
A TLA+ spec with one rule removed, whose violation TLC must find.

**Dead end**:
An approach tried and given up on, kept with why.

**Wrong theory**:
A dead end that was a diagnosis, not an approach.

## Ambiguities

Words that meant several things. Say the qualified form. These choices bind code
identifiers too (types, protos, env vars, binaries), not prose alone; the names below that the
code does not have yet are said so.

- **seal**: extents' alone; encryption is **encrypted**, in code too.
- **remote**: retired, in code too; say **bucket** or **daemon client** (`CLADEFSD_BUCKET`).
- **store**: retired for a cell on a host, in code too (2026-11-21, board 5622): its directory is the **cell directory** (`cell_dir`), the cell opened from it an **open cell** (`OpenCell`), and else just the **cell**. Left to the **extent store**, the component (`local_cell`, the daemon's storage), and to Fxfs's **object stores**. A CPU's is a **write** (a **store instruction** where a syscall's write could be meant); the object-storage backend's calls are `object_*`, its `ObjectStore` implementations `...Backend`. The cell directory's files (`store`, `store.deleted`), metric names, proto fields and CLI flags keep the word until their own rename.
- **volume**: Fxfs's alone. A cell's array of blocks on an extent device, with no filesystem, is
  its **block device** (`block_device::BlockDevice`).
- **snapshot**: VMs' (Firecracker's) and Fxfs's alone. A cell's named state is a **version**; the daemon's counters are **stats** (no `GetSnapshot`).
- **version**: a cell's past state alone; a format's is its **format**, a tool's a **pinned version**.
- **epoch**: a taking's number alone. A commit's number is a **commit number**, in StatCell's
  `committed`, `LocalCell::last_commit_held` and the trace's `cladefs.commit`.
- **fence**: being cut off by a later taking alone (a writer, a placement, a collector pass). An open cell stopped after a panic or a shred is **halted** (`cladefs::halt`).
- **lease**: only the collector's; writers have none since TASK-407.
- **durable**: names no level; say **local** or **uploaded**, in code too (`COMMIT_UPLOADED`,
  the `local_lag` stats, the trace's `cladefs.level`).
- **blob**: the CAS's alone (bytes named by their SHA-256); an extent is never a blob, nor a
  bucket's object.
- **cache**: the extent cache, the part cache, the cell page cache, the host's page cache. Name it,
  env vars too (`CLADEFSD_PART_CACHE`, `CLADEFSD_PART_CACHE_BYTES`).
- **region**: the guest's; virtio's is a **shared memory region**.
- **format**: a format's version alone (**Format**); making a bucket a root is **formatting** it, and making a filesystem is Fxfs's mkfs.
- **base**: a cell VMs fork. The WAL's is its **start**; **generation** is keys' alone.
- **super-block**: Fxfs's on-disk record; **superblock** is the kernel's.
- **Fxfs** / **cladefs** in the guest: Fxfs is Fuchsia's filesystem, its crates and its format; the guest
  kernel's module that runs it is `cladefs` (`fs/cladefs`, `mount -t cladefs`, `cladefs.*` parameters,
  the `cladefs` tracepoints); cases keep `fxfs-guest-*`, named for what they test.
- **mutation**: Fxfs's journal mutation; testing's are **mutants** and **spec mutations**.
- **stage**: the second stage alone. A segment's life is its **phase**; a commit's durability, its **level**.
- **pin**: LangSmith's commit is **LangSmith's pin**, never the candidate; a toolchain's or tool's is a **pinned version** (`pinned_version`).
- **round**, **run**, **job**, **repeat**: as defined above, not interchangeably, in code too
  (`CLADEFS_E2E_REPEATS`, `repeat-K.json`).
- **room**: a segment's free space alone. A tenant's is its **in-flight** budget (`SetTenantInFlight`); a peer stream's, its **credit**.
- **type names**: two types of one name are one concept; unrelated ones get names of their own (`RingView`, `TableFooter`, `TABLE_BLOCK`).
- **nightly**: the test host's A/B (**the nightly**); GitHub's is the **nightly suite**; Rust's, **Rust nightly**. Prose only: names stay.
