# Integrator guide: running tenants' VMs on cladefsd

For whoever writes the VM manager, the trusted service on each host that talks to the cladefsd
daemon and starts Firecracker. `crates/cladefs/proto/cladefs/cladefsd/v1/cladefsd.proto` is the reference
for every call named here.

A VM manager in Go uses the Go package cladefs generates from it, `go/cladefsd/v1` (TASK-219): its
messages and stubs, and `NewClient`, which connects to the control socket and has a failed call's
error carry the daemon's errno (`errors.Is(err, syscall.ENOENT)`). Take it from the commit the
daemon is built from, so that the two agree:

```sh
go get github.com/semistrict/cladefs/go@<cladefs commit>
```

The VM manager is trusted. VM processes are not: treat one as compromised, and everything here
follows from that.

## Per-host setup

1. Start `cladefsd --config /etc/cladefs/cladefs.toml` (see `docs/cladefs.example.toml`) with one
   or more `[[disks]]` entries and `[daemon].control_socket` naming its control socket. Keep the
   control socket away from jails. It can do everything, so it is mode 0600, the daemon's user's,
   whatever the umask (TASK-159): run the VM manager as that user, or as root.
2. For each tenant, call `Grant(tenant, uid, gid)` — no host directories are specified; `cladefsd`
   automatically scopes the tenant across its managed `[[disks]]` pool. It returns the path of a
   socket.
3. Bind-mount **that socket alone** into the tenant's jails. Never mount the daemon's default VM
   socket into a jail: it can take any cell by its ID.
4. Run jails with Firecracker's jailer, as a uid other than the daemon's. The default VM socket is
   mode `0600`, owned by the daemon, so that a mistake in step 3 still can't connect.
5. Start Firecracker with `--enable-pci`, on x86-64 and aarch64 alike: the extent device attaches
   over virtio-PCI alone, its DAX window a BAR of its own, and a VM with it on MMIO does not start
   (TASK-273).

Callers never choose host directories or paths. Every control RPC (`CreateCell`, `ForkCell`,
`ServeMemory`, `ImportImage`, `ImportMemory`, `StatCell`, `SyncCell`, `ResizeCell`, `DeleteCell`,
`DropCell`, `PlaceCell`, `MakePublic`, `MakeVersion`, `ListVersions`, `DropVersions`, `ShareVersion`,
`MigrateEphemeralCell`, `HandOverEphemeralCell`, `AbortEphemeralMigration`) addresses cells by `(tenant, cell)`
alone. On the VM socket (`OPEN`), Firecracker passes `"TENANT/CELL"` (in Crockford base 32) to open
an existing cell, or `"TENANT/0"` / `"0/0"` to let the daemon create or fork a new cell on the best
managed disk. On a granted tenant's socket, `"0/0"` is a new cell of that tenant's, and any other
tenant's cell is refused with `EACCES`. Raw host paths are refused with `EINVAL`. `StatCell`'s
`placement_token` says which placement of a cell this host holds, open or not
(`docs/operating-a-host.md`).

Use `ListDisks` and `SetDiskGovernance` (or `cladefsctl disks` / `cladefsctl set-disk`) to inspect
disk health/capacities and adjust per-disk caps, headroom, dirty budgets, or placement modes
(`read_write`, `drain`, `read_only`) at runtime.

Grants don't survive a restart of the daemon. After one, call `Grant` again, and bind-mount the new
socket.

### Disk cells as files (FUSE)

On a host with FUSE and no kernel block devices (a container: no ublk, nbd), the daemon shows every
disk cell kept on its disks as a file, for a process there to loop-mount and mount the filesystem on
(board 16153, `crates/cladefsd/src/fuse.rs`). Name a mountpoint, an existing directory, in
`cladefs.toml` (Linux only; a daemon elsewhere refuses to start with it):

```toml
[fuse]
mountpoint = "/run/cladefs/disks"
fsync = "local"     # what fsync(2) waits for: "local" (the host's disk) or "uploaded" (the bucket)
```

```text
/run/cladefs/disks/TENANT/CELL/volume.img   the cell's disk image, its capacity's bytes
/run/cladefs/disks/TENANT/CELL/cell.json    tenant, cell, kind, capacity, committed, uploaded,
                                            placement_token, ephemeral, writer, writable
```

`TENANT` and `CELL` are written as the VM socket's `"TENANT/CELL"` writes them. Make the cell as for
a VM (`CreateCell`, kind disk), then `mount -o loop /run/cladefs/disks/TENANT/CELL/volume.img /mnt`
(`mkfs.xfs` it first if new). Opening `volume.img` opens the cell in the daemon as its writer:
`EBUSY` while a VM process has it, and a VM process's opening is refused while a file has it; one
file writes it at a time, others may read it beside. `fsync(2)` commits what was written at the
level `fsync` names; the cell closes once its last file is let go of (the loop device detached), and
its commits upload as any closed cell's do. The image's size is the cell's: `ResizeCell` of a cell
whose file is open is refused (`EBUSY`). A punched hole (a loop device's discard, `fstrim`) frees
its blocks.

Callers name no host path: the mount is one, the daemon's. Tenants are logical here, not users:
everything in the mount has one owner and mode, and only the user that mounted it reaches it, as
with any FUSE mount by default (no `allow_other`). Loop-mount the files as that user, normally root.
To let another user open them, as other FUSE filesystems without owners of their own do (`uid=`,
`gid=`, `umask=`):

```toml
[fuse]
uid = 1000           # every node's owner (default: the daemon's)
gid = 1000
mode = "0600"        # volume.img's bits (default "0644"); directories add x where r, cell.json r alone
allow_other = true   # every user reaches the mount, the kernel holding each to uid/gid/mode
```

A daemon not running as root needs `user_allow_other` in `/etc/fuse.conf` for `allow_other`.
Loop devices and `mount` need root whoever owns the file.

### SQLite cells from any program (loadable extension)

A program on the host keeps a SQLite database in a SQLite cell (`CELL_KIND_SQLITE`) through the
**SQLite extension**, `libsqlite_cladefs_ext.so` (`bazel build //crates/sqlite_cladefs_ext`, board
16879): its SQLite loads it, and it registers the VFS `cladefs`, whose databases are SQLite cells
of the host's running daemon. The program connects to the daemon's socket as a VM process does, and
maps the cell's DAX window in its own memory: SQLite reads the daemon's cache's pages there, one
copy for the host's VMs and programs, under the daemon's memory budget; each transaction is one
commit of the cell, made local on the host's disk within 50 ms, uploaded behind, as a VM's are
(`FSYNC_LEVEL_WAL` cells' commits wait for the host's WAL instead).

**A cell is granted, then opened by the name the grant gives** (board 16904). The program grants
each cell through a C function, `sqlite_cladefs_grant(socket, cell, name, len)`
(`crates/sqlite_cladefs_ext/include/sqlite_cladefs.h`): the cell as the VM socket writes it
(`TENANT/CELL`, base 32), and the socket of its tenant's VM processes (`[daemon].vm_socket` for
the default tenant, `Grant`'s for another). It writes a name, 128 random bits as 26 digits of base 32 (Crockford's, lower case), which
the database opens by, and nothing else does:

```text
file:NAME?vfs=cladefs
```

Names are capabilities. SQL cannot call the grant, nor make up a name, so SQL run on a connection,
hostile or not, reaches no cell but those whose names it is given: `ATTACH` or `VACUUM INTO` of
another cell, by its ID or a name made up, opens nothing. Give a name to no SQL but the
connections that are to reach its cell, and keep it out of what that SQL can read.
`sqlite_cladefs_revoke(name)` takes a name back: it opens nothing from then on, while the
connections that have it open keep it. The daemon opens only SQLite cells for the VFS: a VM's disk
or memory cell granted by mistake is refused.

- Make the cell with `CreateCell` (`kind: CELL_KIND_SQLITE`). A cell kept on another host is taken
  here (`PlaceCell`, then `CreateCell` with its `cell`) only once that host has closed it and
  `SyncCell` there has returned (below).
- The program is the cell's writer while it has the database open: another program, a VM, or
  another host's opening is refused (`EBUSY`). Reads from elsewhere go to that program. Its
  connections share one opening of the cell; the last to close lets the cell go on this host, as a
  VM process does as it goes, at once, waiting for no bucket: its commits are durable on the
  host's disk, uploaded behind. **Closing is not enough to move the cell to another host:** call
  `SyncCell` after the last close, and take the cell elsewhere once it returns. A host that takes
  it sooner fences this one and reads the bucket as it is, without the commits not uploaded yet,
  which are lost though they were acknowledged. After the daemon restarts, new connections open
  the cell again; those of before fail.
- The process needs read and write access to `/dev/userfaultfd`, as a VM process does (the window's
  faults), and the library must be the build of the host's `cladefsd`: the wire between them is not
  frozen, and a mismatch is refused (`EPROTONOSUPPORT`).
- WAL journal mode is refused (its log would live in memory); SQLite keeps the rollback journal,
  which is memory too, as a commit is whole. Linux only; SQLite 3.21 or newer.
- What goes wrong is said on the program's standard error, beside SQLite's codes.

From Go, with `github.com/mattn/go-sqlite3` (cgo): link the library, for its grant, and have SQLite
load the same file, for its VFS. SQLite needs the VFS before a database is opened on it, and the
driver loads extensions only after opening, so load it once on a database of its own. It stays
registered for the process:

```go
// #cgo LDFLAGS: -L/usr/lib/cladefs -lsqlite_cladefs_ext
// #include <stdlib.h>
// #include "sqlite_cladefs.h"
import "C"

sql.Register("sqlite3_cladefs", &sqlite3.SQLiteDriver{
	Extensions: []string{"/usr/lib/cladefs/libsqlite_cladefs_ext.so"},
})
loader, _ := sql.Open("sqlite3_cladefs", ":memory:")
if err := loader.Ping(); err != nil { // registers the VFS `cladefs`
	return err
}

socket, cell := C.CString("/run/cladefsd/vm.sock"), C.CString("0/1k")
defer C.free(unsafe.Pointer(socket))
defer C.free(unsafe.Pointer(cell))
var name [C.SQLITE_CLADEFS_NAME_BYTES]C.char
if errno := C.sqlite_cladefs_grant(socket, cell, &name[0], C.size_t(len(name))); errno != 0 {
	return syscall.Errno(errno)
}
db, err := sql.Open("sqlite3", "file:"+C.GoString(&name[0])+"?vfs=cladefs&_txlock=immediate&_busy_timeout=5000")
db.SetConnMaxIdleTime(0) // keep the cell open between queries: a reopening maps its window again
```

#### Read-only opens from any host

A program on any host sharing the bucket can read a SQLite cell's latest uploaded state without
placing it, holding a fencing token, or touching its head (board 16957):

- Call `sqlite_cladefs_grant_readonly(socket, cell, name, len)` instead of `sqlite_cladefs_grant`
  and open `file:NAME?vfs=cladefs&mode=ro`. Read-only and read-write grants for the same cell carry
  distinct capability names and are revoked independently with `sqlite_cladefs_revoke`.
- **No placement, no fencing, no head write.** The host never needs `CreateCell` or `PlaceCell`,
  creates no local cell directory, and never writes the cell's bucket head. An active writer on the
  same host or another host keeps writing undisturbed, and any number of hosts can read
  concurrently; later writer takes at any token `>=` the last writer's continue to succeed.
- **Writes are refused.** Any write statement (`INSERT`, `UPDATE`, `DELETE`, DDL) fails with
  `SQLITE_READONLY` and leaves the cell unchanged — even if `mode=ro` is omitted from the URI.
- **Consistency and freshness.** Each open captures an immutable point-in-time snapshot of the
  cell's latest **uploaded** bucket state as of open time. Because every SQLite transaction commits
  atomically as one extent-store flush and rollback journals live only in memory, every uploaded
  state is a valid, consistent SQLite database. Beyond point-in-time snapshot consistency, no
  cross-host linearizability or read-your-writes guarantee is provided:
  - Commits still buffered only on a writer host are not visible until uploaded; call `SyncCell` on
    the writer host if a reader must observe a particular commit.
  - All SQLite connections in a process sharing the same read-only grant share one open snapshot.
    Close the last connection for that grant and reopen to pick up newer uploaded commits.
- **Expiring GC pin (storage ratchet v8 / bucket layout v41).** While open, the daemon maintains a
  disjoint expiring GC pin (`<C>refs/<at>/reader-pins/<run>`) that prevents `cladefs-gc` from
  reclaiming segments needed by the snapshot even as a writer overwrites and checkpoints ahead of
  it. The daemon refreshes the pin automatically every ~3 min 20 s (10-minute bucket-clock TTL) and
  deletes it on close. If a reader host crashes, `cladefs-gc` reaps the expired pin after 10
  minutes. If a reader host cannot confirm a refresh within its 9-minute local lease deadline (a
  1-minute safety margin before the 10-minute collector TTL) or observes its pin reaped, the daemon
  halts that open (`ESTALE`) and stops refreshing rather than serving reclaimed data; close and
  reopen once connectivity returns. Buckets not yet ratcheted to storage version 8 refuse read-only
  opens with `ENOTSUP`.

## Upgrading the daemon

Upgrade a host's daemon and Firecracker by draining the host: move its VMs off, then SIGTERM the
daemon, which closes every cell before it exits. `docs/upgrading-a-host.md` is the runbook, and
says what a format change refuses.

## Restoring a snapshot, on any number of hosts at once

A VM snapshot makes a version of each of the VM's cells, and its file names each by tenant, cell
and version. A version is immutable: any number of hosts fork it, and none writes it, so a restore
on one host changes nothing another host sees. Each restore is a fork of the version into a new
cell of the restoring VM's tenant's.

A tenant's VM processes restore versions of their own tenant's cells, and versions of other
tenants' cells only while those are shared (`ShareVersion`); any other restore fails with
`PERMISSION_DENIED` (`EACCES`), making nothing.

### 1. Before restoring on another host than the snapshot's

```
SyncCell(<the snapshotted VM's cell>)
```

A version is made locally and uploaded behind. Once `SyncCell` returns, it is in the bucket for
every host.

### 2. Load the snapshot

In `cladefs_overrides`:

| Field | Value |
|---|---|
| `id` | The extent-store device ID |
| `path_on_host` | Optional: `"<TENANT>/0"` (or `"0/0"` on a granted tenant's socket) to fork into a new daemon-placed cell, or `"<TENANT>/<CELL>"` to reopen an existing cell; omit to reopen the snapshotted VM's own cell |
| `cladefsd_socket` | Optional: the tenant's socket, as the jail sees it |
| `stream` | `{ "port": <u32>, "listener": "<vsock_uds>_<port>" }` for this restored VM's vsock device (`vsock_override.uds_path`); snapshots hold no stream path, as each VM's vsock UDS is its own |

Do this as often as you like, on any host, at the same time. Each restore makes a new cell for the
VM on a managed disk chosen by the daemon; the daemon opens the version once on a host for all the
restores of it there.

Without `path_on_host` in `cladefs_overrides`, the device reopens the snapshotted VM's own
`"TENANT/CELL"` ID in place (failing with `EEXIST` if the cell diverged after the snapshot).

A VM's memory restored from a memory cell is forked and served by `cladefsd` before
`PUT /snapshot/load` (`ForkCell` + `ServeMemory`), and passed to Firecracker as
`mem_backend: { "backend_type": "Mappings", "backend_path": "<memory_socket>" }` (below).

## Booting a VM: memory cell, extent-device streams, and DAX pmem windows

Every VM's guest memory is served by `cladefsd` as a **memory cell** (`CELL_KIND_MEMORY`) through
Firecracker's generic `Mappings` memory backend (board 14698, board 14631): the daemon's cached
pages are mapped private and shared across every VM restored from the same snapshot on the host,
with copy-on-write on first guest store. Pages are 4 KiB (`machine-config`'s `huge_pages` other
than `None` is refused).

### 1. Memory cell (`Mappings` memory backend)

Before `InstanceStart` (or via a config file):

1. Create a new memory cell of the VM's RAM size (`mem_size_mib << 20` bytes):
   ```
   CreateCell(tenant, capacity = mem_size_mib << 20, kind = CELL_KIND_MEMORY, ephemeral = false)
   ```
   Set `ephemeral = true` for a standalone host-local ephemeral memory cell (below). The memory
   cell outlives the VM: call `DeleteCell` once the VM is gone and nothing restores from it.
2. Ask `cladefsd` to listen on a per-VM Unix socket reachable from the jail:
   ```
   ServeMemory(tenant, cell, socket = "<vm-mem.sock>", uid = <jail_uid>, gid = <jail_gid>)
   ```
   `socket` must not already exist (`EEXIST`); `cladefsd` unlinks it once the VM process connects
   (or once `connect_deadline_ms` elapses). Non-default tenants must have an active `Grant`.
3. Configure Firecracker's memory backend via `PUT /memory-backend` (or `"memory-backend"` in the
   configuration file):
   ```json
   { "backend_type": "Mappings", "backend_path": "<vm-mem.sock>" }
   ```

### 2. Extent devices: vsock `stream` per device

Extent-store devices have no virtio request queues (board 15014): guest data and metadata requests
go directly from the guest driver to `cladefsd` over a virtio-vsock stream (board 14663). Give the
VM a `vsock` device (`PUT /vsock`, `{ "guest_cid": 3, "uds_path": "<vm.vsock>" }`), and give each
`PUT /cladefs/{id}` device its own vsock port and matching host listener path `<uds_path>_<port>`
(which Firecracker binds and passes to `cladefsd` so the daemon accepts the guest's stream):

```json
{
  "id": "rootfs",
  "tag": "rootfs",
  "path_on_host": "0/0",
  "capacity": 10737418240,
  "cladefsd_socket": "<tenant.sock>",
  "stream": { "port": 1180172288, "listener": "<vm.vsock>_1180172288" }
}
```

Use a distinct port per extent device (the guest tests start at `0x4658_0000`). On snapshot
restore (`PUT /snapshot/load`), set `vsock_override.uds_path` to the restored VM's vsock UDS and
pass each device's matching `stream` in `cladefs_overrides`.

### 3. DAX windows via backend-served `pmem` (`F_DISK` and `F_PMEM_WINDOW`)

For a block-device cell (`CELL_KIND_DISK`, `VIRTIO_EXTENT_F_DISK`, e.g. an XFS or ext4 disk
imported with `ImportImage(..., IMPORT_FILESYSTEM_RAW)`), expose the cell as `/dev/vextN` in the
guest by pairing the extent device with a backend-served `virtio-pmem` device of the **same `id`**:

1. Configure `PUT /cladefs/{id}` with `"disk": true` and **no `dax_window_size`** (alongside
   `stream` above):
   ```json
   {
     "id": "disk",
     "tag": "disk",
     "path_on_host": "<TENANT>/<CELL>",
     "capacity": 10737418240,
     "cladefsd_socket": "<tenant.sock>",
     "disk": true,
     "stream": { "port": 1180172288, "listener": "<vm.vsock>_1180172288" }
   }
   ```
2. Configure `PUT /pmem/{id}` with the **same `id`**, `"size_mib"` (positive multiple of 2 MiB),
   and **no `path_on_host`** (`read_only` and `root_device` must be `false` / omitted):
   ```json
   { "id": "disk", "size_mib": 1024 }
   ```

Firecracker allocates the pmem region in guest physical memory and hands it to the VM's `Mappings`
memory backend (`cladefsd`'s `ServeMemory` session) tagged with `pmem_id = "disk"`, and `cladefsd`
maps the disk cell's extents into that window directly. An Fxfs extent device (`"disk": false`)
can likewise use a matching backend-served pmem device (`size_mib`, no `dax_window_size`) in place
of a PCI-BAR DAX window.

> **Snapshot version note:** snapshots containing a backend-served pmem device (`size_mib`) or an
> extent device are written in Firecracker snapshot format `13.0.0`, and restoring a snapshot with
> a backend-served pmem device requires `mem_backend.backend_type` of `"Mappings"` or `"Uffd"`.
> Snapshots of VMs with only file-backed pmem devices (and no extent devices) are written in format
> `12.0.0`, and Firecracker loads both `12.x` (`12.0`, `12.1`, ...) and `13.0.0` snapshots.

### 4. Snapshotting and restoring guest memory

There are two ways to create a snapshot's memory cell version:

1. **Directly from Firecracker (`PUT /snapshot/create`, preferred):** pause the VM and omit
   `mem_file_path` (with `"snapshot_type": "Full"`):
   ```json
   {
     "snapshot_type": "Full",
     "snapshot_path": "<dir>/vm.state"
   }
   ```
   Firecracker saves device state and asks the `Mappings` backend (`cladefsd`) to persist guest
   memory (and any backend-served pmem windows' private pages): `cladefsd` writes only private
   pages into the VM's memory cell, commits, reclaims them back to shared extents, and makes a
   version (or checkpoints an ephemeral memory cell in place).
   - On completion, `PUT /snapshot/create` returns `200 OK` with `cladefsd`'s JSON answer:
     - Persistent memory cell: `{"tenant": <u64>, "cell": <u64>, "version": <u64>, "ephemeral": false}`.
       Call `SyncCell(tenant, cell)` before restoring on another host.
     - Ephemeral memory cell: `{"tenant": <u64>, "cell": <u64>, "version": 0, "committed": <u64>, "ephemeral": true}`.
     - Persist error inside `cladefsd`: `200 OK` with `{"error": "<message>"}`. **Always check for
       the `"error"` key** before treating the snapshot as persisted.
   - To take a sparse `Diff` memory file (for example, during live migration pre-copy) from a
     `Mappings` VM, pass `"snapshot_type": "Diff"` together with `"mem_file_path": "<diff.mem>"`.
2. **Importing an existing Firecracker memory file (`ImportMemory` / `cladefsctl import-memory`):**
   call `ImportMemory(file, tenant, make_version=true)` over the control API (or
   `cladefsctl import-memory --version FILE`). Zero pages are discarded as holes; call
   `SyncCell(tenant, cell)` before cross-host restore.

**Restoring a persistent memory snapshot:**

1. Fork the snapshot's memory cell version on the target host:
   ```
   fork = ForkCell(tenant, cell, version)
   ```
2. Serve the fork via `ServeMemory(fork.tenant, fork.cell, socket = "<restore-mem.sock>", uid, gid)`.
   For live migration on top of a base memory version plus sparse Firecracker diff files
   (`snapshot_type: "Diff"`), pass `diff_files = ["<diff0>", "<diff1>", ...]` (ordered oldest to
   newest) in `ServeMemoryRequest`: `cladefsd` overlays only allocated ranges from the diff files
   onto the forked memory cell (later files win; dirty zero pages become holes shadowing base
   pages; unallocated holes stay shared from the base version) and commits once before listening.
3. Call `PUT /snapshot/load` with `mem_backend: { "backend_type": "Mappings", "backend_path": "<restore-mem.sock>" }`,
   `vsock_override`, and `cladefs_overrides` (including each device's `stream`). Pass
   `"track_dirty_pages": true` to enable KVM dirty-page tracking on the restored VM (unmodified
   shared pages remain read-only and clean; first-time COW and subsequent writes to private pages
   are tracked).

### Host-local suspend/resume of ephemeral VMs (zero bucket uploads)

VMs running on ephemeral cells (`ForkCell(..., persistent: false)`, doc-25) can be parked to
local SSD and resumed on the **same host** using standalone ephemeral memory cells without
uploading anything to object storage:

1. **Freeze, pause, and suspend (`PUT /snapshot/create`):**
   - Freeze the guest's filesystem and pause the VM (`PATCH /vm` with `{"state": "Paused"}`).
   - **First suspend:** boot the VM with a standalone ephemeral memory cell created via
     `CreateCell(tenant, capacity = mem_size_mib << 20, kind = CELL_KIND_MEMORY, ephemeral = true)`,
     served with `ServeMemory`, and configured via `PUT /memory-backend`
     `{ "backend_type": "Mappings", "backend_path": "<vm-mem.sock>" }` (encrypted under the
     tenant's KMS key, zero bucket uploads or references). Suspend by omitting `mem_file_path`:
     ```json
     {
       "snapshot_type": "Full",
       "snapshot_path": "<dir>/vm.state"
     }
     ```
     `cladefsd` writes the VM's private pages into the ephemeral memory cell, commits, and
     checkpoints it locally. For each ephemeral extent device, `cladefsd` quiesces and checkpoints
     the ephemeral cell in place instead of creating a bucket version, recording
     `(tenant, cell, committed)` in the snapshot state (`snapshot-extent-state` v3).
     `PUT /snapshot/create` returns `200 OK` with
     `{"tenant": <u64>, "cell": <u64>, "version": 0, "committed": <u64>, "ephemeral": true}`
     (or `{"error": "..."}` on failure).
   - **Subsequent re-suspends (VM already resumed from an ephemeral memory cell):** issue the same
     `PUT /snapshot/create` omitting `mem_file_path`. `cladefsd` flushes only dirty private pages
     into the existing ephemeral memory cell, reclaims them back to shared extents, and checkpoints
     (punching freed runs in place).
   - Stop the Firecracker process to release 100% of host RAM and swap. Do **not** call `SyncCell`
     (ephemeral cells have no uploader and never upload to the bucket).
2. **Resume on the same host (`PUT /snapshot/load`):**
   - Serve the existing ephemeral memory cell in place with
     `ServeMemory(tenant, cell, socket = "<resume-mem.sock>", uid, gid)` (retry `EBUSY` briefly
     while the previous Firecracker process finishes closing).
   - Call `PUT /snapshot/load` with `mem_backend` pointing at `<resume-mem.sock>`,
     `vsock_override`, and `cladefs_overrides` naming the same ephemeral rootfs cell and this VM's
     vsock `stream`:
     ```json
     {
       "snapshot_path": "<dir>/vm.state",
       "mem_backend": { "backend_type": "Mappings", "backend_path": "<resume-mem.sock>" },
       "resume_vm": true,
       "vsock_override": { "uds_path": "<resume.vsock>" },
       "cladefs_overrides": [{
         "id": "extents",
         "path_on_host": "<TENANT>/<CELL>",
         "cladefsd_socket": "<tenant.sock>",
         "stream": { "port": 1180172288, "listener": "<resume.vsock>_1180172288" }
       }]
     }
     ```
   - `cladefsd` reopens the ephemeral rootfs cell in place only if its `(tenant, cell)` and latest
     `committed` epoch still match the snapshot; restoring a stale snapshot after the VM resumed
     and wrote more fails with `EEXIST`. Guest RAM pages fault back lazily via userfaultfd on
     demand and copy-on-write on first guest store.
3. **Discard / cleanup:** once the Firecracker process is stopped, call `DeleteCell` on both the
   ephemeral rootfs cell (which retires its parent version reference) and the ephemeral memory cell
   (standalone — holds no bucket reference and needs no `CLADEFSD_EPHEMERAL`), and remove the
   Firecracker snapshot state file. Standalone ephemeral cells can also be created or imported via
   `CreateCellRequest.ephemeral = true` or `ImportMemoryRequest.ephemeral = true` (with
   `make_version = false`); `StatCellResponse.ephemeral` reports whether a cell is ephemeral.

## Live migration of bucket-backed cells

Bucket-backed cells move between hosts sharing a bucket through the bucket itself using the
existing control RPCs (`SyncCell`, `CreateCell`, `PlaceCell`, `DropCell`) — no peer mTLS hand-over
is needed. Peer live
migration (`MigrateEphemeralCell`, `HandOverEphemeralCell`, `WaitEphemeralHandOver`,
`AbortEphemeralMigration`) serves **ephemeral
cells only** and refuses bucket-backed cells with `FAILED_PRECONDITION` (`ENOTSUP`).

1. **Pause, migration snapshot, and release the cell on the source VM:**
   - Quiesce dirty guest data (`syncfs` and rebind clean DAX private pages via
     `/sys/module/cladefs/parameters/dax_rebind_now`, without needing `fsfreeze`) and pause the
     source VM (`PATCH /vm` with `{"state": "Paused"}`).
   - Capture the migration snapshot with `PUT /snapshot/create` and `"for_migration": true`: this
     records each extent device's DAX window mappings without requiring a guest `fsfreeze` and
     without creating a cell version (still verifying that the device has no uncommitted private
     pages or open extents). Guest memory diffs go into `diff_files` overlays, keeping guest memory
     out of the bucket.
   - Release each extent device's cell on the paused source VM via `PATCH /cladefs/{id}` with
     `{"state": "Released"}` (the VM process stays alive, and `Resume` / `CreateSnapshot` are
     refused while any cell is released).
2. **Upload remaining commits on the source daemon:**
   - Call `SyncCell(tenant, cell)` on the source daemon, which returns once every commit is
     uploaded to the bucket.
3. **Take the cell and load the VM on the target daemon:**
   - Call `CreateCell(tenant, cell, capacity)` on the target daemon (which creates the local cell
     directory for the cell kept in the bucket; pass `token` directly if advancing the fencing
     token in one call) and `PlaceCell(tenant, cell, token=<new_fencing_token>)`.
   - Load and resume the VM on the target with `PUT /snapshot/load` (`cladefs_overrides`
     referencing `"TENANT/CELL"`, which opens the cell directly with `version == 0`, taking its
     head at the new fencing token and fencing the source).
4. **Clean up on the source daemon (or abort before step 3):**
   - Call `DropCell(tenant, cell)` on the source daemon to remove its local cell directory (leaving
     the bucket cell intact) and stop the paused source VM process.
   - To **abort** before step 3 (nothing was given up in the bucket), reopen the cell on the
     paused source VM with `PATCH /cladefs/{id}` `{"state": "Open"}` (which restores DAX window
     mappings) and resume it (`PATCH /vm` `{"state": "Resumed"}`).

### 3. When the snapshot is finished with, everywhere

```
DropVersions(<the snapshotted VM's cell>, [version])
```

**This drops the snapshot's version on every host.** VMs already restored from it keep running and
keep their data. New restores fail with `NOT_FOUND` (`ENOENT`), on every host. A restore racing
the drop either fails or succeeds whole: one that succeeded keeps everything it inherited.

### Guests' vsock connections across a restore

A restored VM has none of the snapshotted VM's vsock connections: Firecracker resets them all, and
the guest's kernel takes the resets once the restored VM runs. That includes a connection the guest
was making while the snapshot was taken. Its `connect` may then succeed, and the connection is reset
right after (TASK-277). So in every agent of yours that connects from the guest to the host:

- **Make a new connection for each exchange.** Never keep one open across a point where the VM may
  be snapshotted, and expect it gone after a restore.
- **Treat a reset as "connect again", not as an answer.** Any of these ends the exchange: a
  `connect` that fails with `ECONNRESET`; a write that fails with `EPIPE`, `ENOTCONN`,
  `ECONNRESET` or `ECONNABORTED`; or a read that ends (EOF, 0 bytes) or fails with `ECONNRESET`
  before the whole answer is in. Make the exchange again on a new connection, a few milliseconds
  later, up to about a second's worth of tries.
- **Only resend what the host can safely see twice.** The host may have read the ask before the
  reset. Make the host's side idempotent, or give each ask an ID the host deduplicates on.

`guest/tests/test_cases/src/reconnect.rs` does this for cladefs's own guest tests, whose asks to the
host are idempotent. Copy its rules, or call it from Rust.

This needs cladefs's Firecracker series `fxdax-v1.16.1-r3` or later (from r8 on, `cladefs-v1.16.1-rN`). When it takes a snapshot, it
queues an RST behind any response still in the guest's receive queue. On older series, the guest
can take such a response after the reset: its connection then connects to nothing, and its reads
hang forever.

## Forking a base on any number of hosts at once

A fork of a cell with a writer, such as a base from `ImportImage`, is a commit on it, so only its
writer makes it, one host at a time. To fork a base on many hosts, make a version of it once,
then fork the version, as a snapshot's is restored:

```
# On the base's host, once nothing has it open:
version = MakeVersion(tenant, cell).version
SyncCell(tenant, cell)
# Then, as often as you like, on every host at the same time:
ForkCell(from_tenant=tenant, from_cell=cell, version=version)
```

The base stays writable on its host. What it writes after reaches no fork of the version: make a new
version to pass that on. `DropVersions` drops it everywhere, and the forks keep what they inherited.
`cladefsctl version TENANT/CELL` and `cladefsctl fork-version TENANT/CELL VERSION` do the same from a
shell.

## Limits

**Forks of a cell with a writer.** A fork of anything but a version, a VM's cell or a base, is a
commit on that cell, so its host needs to be its writer. Fork those on one host
at a time, or make a version first (above).

**Memory.** The pages a guest writes through its DAX window are its own, private copies, in its VM
process's memory (backlog doc-13), until the guest writes them back to the cell, as a page cache
writes back dirty pages, and the window shares them again. They are charged to the VM process, as
its guest memory is, not to the daemon or the cell's tenant: the daemon reserves none of it, so its
memory sizes its cache alone (TASK-501). Bound the VM process's memory, its cgroup, for guest memory
and private pages together; leave `memory.swap.max` non-zero (e.g. `max`) so `cladefsd`'s unified
memory governor can proactively swap cold anonymous guest RAM under host pressure, and enable
Firecracker's virtio-balloon `free_page_reporting` so guests return freed pages to the host.
Run `cladefsd --doctor --vm <firecracker-pid|cgroup-path>` as `cladefsd`'s service user (or root)
to verify end-to-end that a live VM's cgroup v2 leaf has `+memory`, observable PSI, non-zero
`memory.swap.max` across all ancestors, and writable `memory.reclaim`.
Everything else the window maps is sealed extents' pages, shared and evictable.

**Sizing a VM's private pages.** The extent device's `dax_private_max_bytes` caps how many bytes of
them a VM holds at once (`PUT /cladefs/{id}`, in Firecracker's swagger spec): a multiple of the page
size, a page at least, the window's size at most; 1 GiB unless set, or the window's size if less.
The guest keeps under it, writing back as it nears it, so a smaller cap means earlier writeback.
The host refuses what would go past it: a `write(2)` fails `EIO`, and a write through a mapping
stops that VM (exit 159). The VM manager sizes it per VM (TASK-502): the cap bounds a burst of
writes between writebacks, which grows with how fast the guest writes (its vCPUs) and is memory the
VM process holds (weigh it against its guest memory). Forked pgbench at 2 vCPUs needed 1 GiB
(TASK-227); measure your workloads. The cap was a page count, `dax_private_max`, before TASK-502: a
device naming that field is refused.

**Extents.** The daemon holds a few hundred bytes of memory for each extent of every open cell, its
own and those it inherited: each fork of a base of _n_ extents holds about 220-470 bytes times _n_,
whichever VM has it open (measured on macOS, TASK-443.2; TASK-453 is to share it). StatCell says
how many a cell holds, `own_extents` and `inherited_extents` (TASK-454); `cladefsctl stat TENANT/CELL`
prints them. Read a base's before choosing how many forks of it a host serves. Of a cell a VM has
open, StatCell reads the count kept as it changes, at no cost; of one none has, it opens the cell
as a VM's would (its state read, its cell's head taken, the map of its extents built: time and,
until it closes it again, memory as its extents), as for every other field.
