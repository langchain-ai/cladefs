# cladefs Operator and Integrator Manual

This manual covers running, configuring, observing, and upgrading `cladefsd` hosts, and integrating
a VM manager or host storage consumer with `cladefsd`. The systemd, cgroup, KVM and Firecracker
instructions apply to Linux. On Apple Silicon, see [DAX on macOS](architecture.md#dax-on-macos)
for the libmachine path.

- Control API reference (every RPC, field, and errno):
  [`crates/cladefs_proto/proto/cladefs/cladefsd/v1/cladefsd.proto`](../crates/cladefs_proto/proto/cladefs/cladefsd/v1/cladefsd.proto)
  (Go package: `go/cladefsd/v1`).
- Example unified configuration: [`docs/cladefs.example.toml`](cladefs.example.toml).
- Reference systemd unit and Prometheus alerts:
  [`docs/examples/cladefsd.service`](examples/cladefsd.service) and
  [`docs/examples/cladefsd-alerts.yml`](examples/cladefsd-alerts.yml).
- Internals, testing, and tracing: [`docs/architecture.md`](architecture.md),
  [`docs/testing.md`](testing.md), [`docs/tracing.md`](tracing.md), and [`docs/glossary.md`](glossary.md).

---

## Contents

- [Part I: Host Setup & Configuration](#part-i-host-setup--configuration)
  - [Configuration (three-tier model)](#configuration-three-tier-model)
  - [Building and installing release binaries](#building-and-installing-release-binaries)
  - [Host prerequisites and `cladefsd --doctor`](#host-prerequisites-and-cladefsd---doctor)
  - [Disk import host dependencies](#disk-import-host-dependencies)
  - [Access to `/dev/userfaultfd`](#access-to-devuserfaultfd)
  - [Running under systemd](#running-under-systemd)
- [Part II: Resource Governance, Storage & Security](#part-ii-resource-governance-storage--security)
  - [The daemon's memory](#the-daemons-memory)
  - [The host's disk and JBOD pool](#the-hosts-disk-and-jbod-pool)
  - [Multi-node buckets, placements, and fencing tokens](#multi-node-buckets-placements-and-fencing-tokens)
  - [POSIX WAL](#posix-wal)
  - [Encryption, KMS backends, and shredding](#encryption-kms-backends-and-shredding)
  - [Peer networking and sites](#peer-networking-and-sites)
- [Part III: Integrator Guide](#part-iii-integrator-guide)
  - [LangSmith sandbox persistence](#langsmith-sandbox-persistence)
  - [Per-host VM manager setup and isolation](#per-host-vm-manager-setup-and-isolation)
  - [Booting a VM: memory cell, extent-device streams, and DAX pmem windows](#booting-a-vm-memory-cell-extent-device-streams-and-dax-pmem-windows)
  - [Snapshotting and restoring across hosts](#snapshotting-and-restoring-across-hosts)
  - [Forking a base on any number of hosts at once](#forking-a-base-on-any-number-of-hosts-at-once)
  - [Ephemeral cells: suspend/resume, peer migration, and promotion](#ephemeral-cells-suspendresume-peer-migration-and-promotion)
  - [Live migration of bucket-backed cells](#live-migration-of-bucket-backed-cells)
  - [Host and remote storage interfaces](#host-and-remote-storage-interfaces)
  - [Limits and sizing](#limits-and-sizing)
  - [How a VM process exits](#how-a-vm-process-exits)
- [Part IV: Operations, Observability & Upgrades](#part-iv-operations-observability--upgrades)
  - [Observing the daemon](#observing-the-daemon)
  - [Prometheus alerts](#prometheus-alerts)
  - [`cladefsctl`: the control API from a shell](#cladefsctl-the-control-api-from-a-shell)
  - [Explaining collection](#explaining-collection)
  - [Upgrading and rolling back a host](#upgrading-and-rolling-back-a-host)

---

# Part I: Host Setup & Configuration

## Configuration (three-tier model)

Configuration is strictly separated into three tiers (`crates/cladefs_config/src/lib.rs`):

1. **Bucket (at format/add time):** cluster-wide invariants whose accidental mismatch across nodes
   could corrupt data or render keys unreadable live in the bucket itself (`identity`, the
   `buckets` registry including each bucket's pinned `kms` or `master_key_id`, and the `formats`
   storage-version ratchet). `cladefsctl format-bucket` / `add-bucket` record them, and `cladefsd`
   enforces the home bucket's pinned KMS and format gates at boot.
2. **TOML (`cladefs.toml`):** all host-local daemon, CLI, and GC settings live in a single TOML
   file passed via `--config PATH` / `-c PATH` or `CLADEFS_CONFIG=PATH` (strictly validated with
   `#[serde(deny_unknown_fields)]` so typos fail hard on boot). See
   [`docs/cladefs.example.toml`](cladefs.example.toml) for every section and option.
3. **Environment variables:** strictly reserved for external ecosystem standards (`AWS_*`,
   `GOOGLE_*`, `AZURE_*`, `OTEL_*`, `SSL_CERT_FILE`, HTTP proxies), secret/credential injection
   (`CLADEFS_MASTER_KEY`, `CLADEFS_MASTER_KEY_FILE`, `CLADEFS_KMS_OPENBAO_TOKEN`,
   `CLADEFS_KMS_OPENBAO_TOKEN_FILE`, `CLADEFS_KMS_GCP_TOKEN`, `CLADEFS_KMS_AZURE_TOKEN`,
   `CLADEFSD_BUCKET_<N>_*`), bootstrap (`CLADEFS_CONFIG`, `CLADEFSD_TOKEN`, and for `cladefsctl`,
   `CLADEFSD_GRPC` / `CLADEFSCTL_TIMEOUT`), and test/chaos hooks (`FAILPOINTS`,
   `CLADEFS_FAULT_SEED`, `CLADEFS_BUCKET_LATENCY_MS`, `CLADEFS_BUCKET_FAULTS`).

```sh
cladefsd --config /etc/cladefs/cladefs.toml
cladefsctl --config /etc/cladefs/cladefs.toml disks
cladefs-gc --config /etc/cladefs/cladefs.toml
```

In `cladefs.toml`, `[[disks]]` declares the host's managed disk pool:

```toml
[[disks]]
id = "nvme0"
path = "/mnt/nvme0/cladefs"
cap = "1TiB"                 # optional hard byte cap on this disk
headroom = "5%"              # bytes or percentage kept free (overrides [disk].headroom)
cache_cap = "512GiB"         # optional cap on this disk's part-cache shard
dirty_budget = "256MiB"      # optional per-disk cell page-cache dirty budget
placement = "read_write"     # read_write | drain | read_only
```

`cladefsd` owns the on-disk layout under each disk root (`<path>/volume.sb`, `<path>/volume.lock`,
`<path>/cells/<TENANT>/<CELL>`, and `<path>/part-cache/` unless `[disk].part_cache_dirs` places
the part-cache on separate ephemeral NVMe volumes) and chooses which disk holds each new cell based
on placement mode, health state, and remaining spare capacity. On startup, `cladefsd` automatically
upgrades legacy `<path>/wal/wal.sb` volumes to `<path>/volume.sb` (inheriting the exact UUIDv7) and
upgrades local cell `store` descriptions to the bucket's ratcheted storage version (e.g. v20 -> v21
for local EBS hole-punching at `storage >= 9`). Control RPCs identify cells by `(tenant, cell)`.
Paths for other resources, such as an import's source image or a VM's memory socket, must be
accessible on the daemon's host.

## Building and installing release binaries

A Linux host runs a static `musl` release build of one commit, built with the Rust toolchain pinned
in `rust-toolchain.toml`. Linux release builds of `cladefsd`, `cladefsctl`, and `cladefs-gc` are
`musl`-only (non-`musl` Linux release builds fail at compile time) so one static binary per
architecture runs across Ubuntu, Debian, Fedora Asahi (16 KiB pages), etc. with zero glibc version
coupling:

```sh
git submodule update --init

# Preferred (Bazel hermetic static musl release bundle: cladefsd, cladefsctl, cladefs-gc, machined):
bazel build --config=musl-x86_64 //:release_bins
bazel build --config=musl-aarch64 //:release_bins

# To verify the static binaries and copy them to a staging directory, choose one target.
scripts/build-musl.sh                  # native $(uname -m)-unknown-linux-musl
scripts/build-musl.sh --target x86_64-unknown-linux-musl --out dist/x86_64
scripts/build-musl.sh --target aarch64-unknown-linux-musl --out dist/aarch64
```

Key release build properties:

- **Allocator (`mimalloc`):** `musl`'s default `mallocng` allocator contends heavily under
  multi-threaded allocation; `musl` builds use `mimalloc` as `#[global_allocator]` with runtime
  OS page-size detection (one `aarch64-unknown-linux-musl` binary runs on both 4 KiB and 16 KiB
  kernels). At startup, `cladefsd::memory::return_large_allocations()` tunes `mimalloc` so freed
  segment buffers and 1 MiB parts return to the OS promptly (`RssAnon` stays within its budget).
- **Static ELF + `.debug_line`:** Release builds keep line-table debuginfo (`-Cdebuginfo=1`,
  unstripped, zlib-compressed debug sections via `crates/cladefs/build.rs` and `crates/bucket_cell/build.rs`), panic
  unwinding (so a cell panic halts that cell cleanly), overflow checks, and frame pointers
  (`-Cforce-frame-pointers=yes` for `perf` and `/z/pprof`; `crates/cladefs_core/build/stamp.rs`
  refuses a release build without frame pointers or with test features such as `testing` or
  `tests-kms`). `scripts/build-musl.sh` verifies with `readelf` that each binary has no
  `PT_INTERP` or `DT_NEEDED` and retains `.debug_line`.
- **Verification:** `cladefsctl --version` and `cladefsd_build_info{commit}` report the commit
  with no `-dirty` suffix; `readelf -S` lists `.debug_line`; `ldd` reports `not a dynamic
  executable` (or `statically linked`).

## Host prerequisites and `cladefsd --doctor`

The daemon checks host limits and kernel features in one place at every boot
(`crates/cladefsd/src/doctor.rs`), logging every finding before refusing startup so one run reports
everything the host lacks. Run it standalone without starting the daemon:

```sh
cladefsd --doctor [--config PATH | MEMORY_BYTES]
cladefsd --doctor --vm <firecracker-pid|cgroup-path>
```

Passing `MEMORY_BYTES` (or a config with `[memory].bytes` set) skips the memory governor's
prerequisites. Example output:

```text
ok       page size: 4096 bytes
ok       open files: 1048576 (room for 4941 cells' files at their most)
ok       SO_PEERPIDFD: supported
warning  vm.max_map_count: 65530, under the 262144 a host of many VMs' windows wants: ...
ok       cachestat: cachestat(2) works
...
```

**Warnings** (the daemon starts, with reduced capacity or degraded telemetry):

- **Open files (`RLIMIT_NOFILE`)** under its own 1,024 plus room for 256 cells' files at their most
  (212 each, 55,296 total): the daemon serves fewer connections at once. Raise via systemd's
  `LimitNOFILE=` (or `ulimit -Hn`).
- **`vm.max_map_count`** under 262,144: VM processes' windows map fewer runs of pages at once
  (recommended: `sysctl vm.max_map_count=1048576`).
- **Memory pressure stall information (PSI)** missing (`/proc/pressure/memory`) in governed mode:
  the governor falls back to watermarks alone and does not proactively reclaim VM memory.
- **Swap sizing** in governed mode: warns if `SwapTotal` is under 50% of `MemTotal` (high-density
  TMO compresses ~30–40 MiB/VM into zram; `cladefsd --setup-host` sizes zstd zram to `MemTotal`).

**Linux host requirements** (the daemon refuses to start if any fails):

- **Linux 6.5 or later (`SO_PEERPIDFD`):** the daemon identifies the process at the far end of a VM
  socket by its pidfd so it can kill a stalled VM process without PID-reuse races.
- **Page size from 4 KiB to 1 MiB:** required for 1 MiB part slabs.
- **In governed mode (`[memory].bytes` unset):** Linux 6.5+ `cachestat(2)`, MGLRU enabled
  (`/sys/kernel/mm/lru_gen/enabled != 0`), `SwapTotal >= floor`, writable `/sys/fs/cgroup` (cgroup
  v2), and `CAP_DAC_OVERRIDE` (or `[memory].vm_cgroup_delegated = true` when VM cgroups are
  delegated to `cladefsd`'s user). Run `cladefsd --config /etc/cladefs/cladefs.toml --setup-host`
  as root (`ExecStartPre=+`) to enable MGLRU, set `lru_gen/min_ttl_ms=1000`, and provision zstd
  zram swap automatically.
- **Configuration checks at boot:**
  - At least one disk in `[[disks]]`, each locked exclusively at startup (refusing a second daemon
    or duplicate path), pointing to an existing directory.
  - A working part cache when `[disk].part_cache = true`: `<disk>/part-cache` on a filesystem that
    supports bypassing the OS page cache (`O_DIRECT` on Linux, `F_NOCACHE` on macOS).
  - Non-zero placement fencing token (`[daemon].token`, `--token`, or `CLADEFSD_TOKEN`) and
    `[daemon].vm_socket`.
  - Valid bucket URL, KMS configuration matching the home bucket's pinned KMS, and compatible
    bucket `formats` ratchet.

Run `cladefsd --doctor --vm <firecracker-pid|cgroup-path>` as `cladefsd`'s service user (or root)
to verify end-to-end that a live VM lives in its own cgroup v2 leaf (not `/` or `cladefsd`'s
cgroup) with `+memory`, observable `memory.pressure` (PSI), non-zero effective `memory.swap.max`,
and writable `memory.reclaim`.

## Disk import host dependencies

- **ext4 (`ImportImage` with `IMPORT_FILESYSTEM_EXT4` / `cladefsctl import --fs ext4`):** builds
  the filesystem by streaming the image's tree as a tar into `mke2fs -d -`. Requires **e2fsprogs
  1.47.1 or later** and **libarchive** (`libarchive.so.13`, Debian/Ubuntu `libarchive13t64`, which
  `e2fsprogs` only suggests). Ubuntu 24.04 ships 1.47.0 (too old); Debian 13 ships 1.47.2. Before an
  ext4 import, `cladefsd` checks `mke2fs` on `PATH` (then `/usr/sbin` and `/sbin`) and refuses with
  `ENOTSUP` naming what is missing.
- **XFS (`IMPORT_FILESYSTEM_XFS` / `--fs xfs`):** requires `xfsprogs` (`mkfs.xfs`, `xfs_db`);
  minimum capacity 300 MiB.
- **Raw sparse disk image (`IMPORT_FILESYSTEM_RAW` / `--fs raw`):** requires no host `mkfs` tools;
  streams allocated extents directly via `SEEK_DATA`/`SEEK_HOLE` (regular file, non-zero page
  multiple `<= capacity`, `reference` empty).

## Access to `/dev/userfaultfd`

On Linux, DAX windows and `Mappings` memory backends handle KVM faults through `/dev/userfaultfd`
(`vm.unprivileged_userfaultfd=1` does not suffice: only the device is used). Grant access to the
`kvm` group:

```sh
echo 'KERNEL=="userfaultfd", GROUP="kvm", MODE="0660"' |
    sudo tee /etc/udev/rules.d/99-userfaultfd.rules
sudo udevadm control --reload && sudo udevadm trigger --name-match=userfaultfd
```

Both `cladefsd` and any host process loading `libsqlite_cladefs_ext.so` need read/write access to
`/dev/userfaultfd`.

## Running under systemd

`cladefsd` expects a supervisor because a panic under a lock shared beyond one cell aborts the
daemon. When systemd restarts `cladefsd`, the VM manager must start new VMs to reopen their
cells. The [reference unit](examples/cladefsd.service) configures the following settings.

- **`Restart=always`, `RestartSec=2`:** a restart (crash or clean exit) disconnects every VM on the
  host, causing them to exit 158 (`CladefsdLost`) or 160 (`MemoryBackendLost`).
- **`RuntimeDirectory=cladefsd`:** holds the VM, control, and tenant sockets, removed automatically
  when the daemon stops so a restarted daemon never collides with stale sockets.
- **`LimitNOFILE=1048576`:** `cladefsd` raises its soft limit to this hard limit and serves at most
  three-quarters of it divided by a cell's worst-case open files (212 by default: its segments,
  sealed and open extents, open/full segments, flushes, sockets, and VM pidfd) — 3,709 connections
  at 1,048,576, 195 at the floor; under 55,296 `--doctor` warns.
- **`KillSignal=SIGTERM`, `TimeoutStopSec=90`:** kept above `[daemon].drain_secs = 60` so systemd
  never sends `SIGKILL` before a clean drain finishes uploading cells.
- **`MemoryLow` and `MemoryMax`:** set `MemoryLow` to at least the shared DAX cache floor (default
  `1/8` of host/cgroup memory, or `[memory].floor`) on both the service and its ancestor slice
  (e.g. a dedicated top-level `Slice=cladefs.slice`, since Linux cgroup v2 caps effective
  `memory.low` by every ancestor). In fixed-cache mode (`[memory].bytes` set), set `MemoryMax`
  above `[memory].bytes` by the daemon's own heap (`cladefsd_process_anon_budget_bytes`).
- **`OOMScoreAdjust=-900`:** instructs the kernel OOM killer to take individual VMs before the
  daemon.
- **Capabilities (`CAP_CHOWN`, `CAP_FOWNER`, `CAP_KILL`, `CAP_DAC_OVERRIDE` — and no others):**
  `CAP_CHOWN` + `CAP_FOWNER` let `Grant` give a tenant's socket to its jails' uid/gid; `CAP_KILL`
  lets the daemon verify it can signal jailed VM processes (`Peer::connected`); `CAP_DAC_OVERRIDE`
  lets the memory governor write `memory.reclaim` to connected VM cgroups (drop `CAP_DAC_OVERRIDE`
  and set `[memory].vm_cgroup_delegated = true` if VM cgroups are delegated to `User=cladefsd`).
- **`SupplementaryGroups=kvm`, `LoadCredential`, `EnvironmentFile`:** `kvm` grants
  `/dev/userfaultfd`; pass the bucket KMS master key via `LoadCredential=master-key:...` +
  `CLADEFS_MASTER_KEY_FILE=%d/master-key`; keep cloud credentials and optional `CLADEFSD_TOKEN` in
  a root-owned `0600` `EnvironmentFile`.
- **Sandboxing:** `NoNewPrivileges=yes`, `ProtectSystem=strict` (with `ReadWritePaths` covering
  disk roots, state, runtime, and `/sys/fs/cgroup`), `ProtectHome=yes`, `PrivateTmp=yes`,
  `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK`. Do **not** attach a seccomp
  filter or AppArmor profile: blocking an infrequent syscall kills the daemon and every VM on the
  host. On hosts enabling `[fuse].mountpoint` as a non-root user, drop `NoNewPrivileges` so
  `fusermount3`'s setuid works.

---

# Part II: Resource Governance, Storage & Security

## The daemon's memory

DAX moves guests' file pages out of guest RAM into `cladefsd`'s shared physical memory arenas (1
MiB part slabs, one shared memory arena per tenant plus the default arena for public bases).

### Governed mode (recommended on VM hosts)

Omit `[memory].bytes` in `cladefs.toml` to run the unified memory governor:

- **Headroom and floor:** the governor uses available host/cgroup memory minus `[memory].headroom`
  (default `max(limit / 16, 1 GiB)`, capped at `limit / 2`), and never shrinks below the shared
  working-set floor `[memory].floor` (default `limit / 8`, e.g. 8 GiB on a 64 GiB host).
- **Pressure response:** on a soft `MemAvailable` dip without kernel PSI pressure, the governor
  sheds derived caches, spare slabs, and idle (unmapped) extents and stops growing without evicting
  actively mapped DAX extents. It shrinks mapped extents gradually only under own-cgroup limits,
  real Linux PSI pressure, or emergency shortage (`< headroom / 4`), backing off above emergency if
  refault thrashing is detected.
- **Cold-slab harvesting:** a budgeted background worker polls `cachestat(2)` outside extent locks
  and harvests individual parts MGLRU has completely paged out to swap on two consecutive scans
  (never during thrashing).
- **Proactive VM reclaim (TMO):** when raw host `MemAvailable < headroom` and host swap has room
  above reserve (`max(SwapTotal / 8, 256 MiB)`), the governor discovers connected VM cgroups
  race-free via `SO_PEERPIDFD` and writes deficit-budgeted `memory.reclaim` (`swappiness=max`) only
  to VMs with low PSI (`some avg10 < 1%`, `full avg10 == 0`), holding cache growth for 5 s after
  progress.
- **Linux private DAX reclaim target:** `[memory].disk_private_bytes` (default `2 GiB`; `0` reclaims
  eagerly after every commit) sets a target for clean private pages under host or VM-cgroup
  memory pressure. Private memory can exceed it.

### Fixed mode and runtime tenant controls

Setting `[memory].bytes` fixes the daemon's caches' memory (useful for tests or dedicated sizing):
the governor holds the extent cache, the cells' page cache and every other cache it trims within
it, as within an allowance that never changes, and its tenants' bytes in flight within a quarter of
it (a 64 MiB payload at least). Past it, a page-in fails (`ENOMEM`) once nothing can be evicted, as
past a control API limit: a fixed budget never grows, so nothing would come to wait for. The bounds
of its work that a governed daemon takes from the host's memory are scaled to it
(`cladefsd::governor::FixedBudget`, board 17698): its uploads to `[bucket].upload_memory`, by
default `[memory].bytes` itself (64 MiB at least, 512 MiB at most), and its cells' dirty pages to a
fifth of it (8 MiB at least). In either mode:

- `SetMemoryLimit` / `SetMemoryWeight` bound and weight each tenant's arena and the total cache at
  runtime. Past a tenant's limit, the daemon evicts that tenant's least-recently-used clean pages;
  past the total limit, any tenant's. If nothing can be evicted, allocations fail with `ENOMEM`
  (an I/O error in the guest) and the daemon continues running.
- `ShrinkMemory` evicts pages down to a target immediately.
- Under cgroup v2, arena `memfd`s are shmem charged to the cgroup of the process that first faults
  each page — `cladefsd`. Give `cladefsd` its own cgroup whose `memory.max` accommodates the extent
  cache plus its heap (`cladefsd_process_anon_budget_bytes`: its uploads' memory, framings,
  fetches, open-cell metadata and connection buffers), and limit individual tenants through the
  control API rather than cgroups.

## The host's disk and JBOD pool

Every filesystem holding cell directories or part-cache shards is governed (never relying on the OS
page cache — data files use `O_DIRECT` on Linux / `F_NOCACHE` on macOS, buffered through
`local_cell::pages` under the daemon's memory budget).

### Disk governor and JBOD (`[[disks]]`)

Declare each independent NVMe filesystem as a `[[disks]]` entry (no RAID0 required). The disk
governor samples each filesystem every 100 ms (`fstatvfs`) and immediately on any refused write:

- **Allowance:** `cells + cache + free - headroom - unlanded`, bounded by any configured `cap`.
- **Headroom:** `[disk].headroom` or per-disk `[[disks]].headroom` (bytes or `"N%"`; default on
  Linux is `max(5%, 4 GiB)` capped at 50%; on macOS `min(8 GiB, 50%)`).
- **Caps:** `[[disks]].cap` caps total cladefs footprint + part cache on that disk. If only global
  `[disk].cap` is set, it is apportioned across disks proportionally to each disk's effective
  capacity.
- **Part-cache shards (`[disk].part_cache = true`):** keeps one `<path>/part-cache/` shard per
  managed disk, capped by `[disk].cache_cap` / `[[disks]].cache_cap`. Cells always take priority:
  the part cache uses spare allowance and evicts LRU immediately when cells need space. Having a
  part-cache shard on every JBOD disk lets the daemon move acknowledged cell segments into the part cache by
  zero-copy `rename(2)` without `EXDEV`. Bucket fetches distribute across healthy shards by
  weighted rendezvous hashing proportional to effective capacity (`min(fs_size, cap)`).
- **Per-disk dirty budget:** `[[disks]].dirty_budget` (or `[disk].dirty_budget`) caps dirty
  `PageCache` pages on that disk's dedicated flusher thread.
- **Placement modes and health:** `placement` is `read_write` (new cells + writes + part-cache
  fills), `drain` (no new cells; existing cells and fills continue), or `read_only` (writes and
  fills refused with `ENOSPC`; reads continue). Runtime health (`online` / `suspect` / `offline` /
  `returning`) tracks consecutive I/O failures and automatically isolates failing drives without
  stalling healthy ones.
- **Runtime control:** inspect with `cladefsctl disks` (`ListDisks`) and adjust caps, headroom,
  dirty budget, or placement live with `cladefsctl set-disk ID ...` (`SetDiskGovernance`).
- **Ephemeral journal:** `[disk].ephemeral_journal` names a small metadata journal directory (tens
  of KiB) required when ephemeral cells are used on the host.

### Footprint accounting, write admission, and tenant limits

- **Accounting:** each file in a cell directory is counted by its length rounded up to 4 KiB (once,
  regardless of hard links; punched holes on ephemeral cells use allocated blocks), counted as the
  cell page cache accepts writes. No periodic directory walk is done.
- **Reserves & admission:** before accepting a write, a cell admits both the write and the reserve
  its own background work (commits, logs, framing copies) may still add so commits and framing
  never fail with `ENOSPC`. For a bucket-backed cell, reserve is 3× unframed bytes plus open extents
  and 64 KiB per open cell — so uncommitted data weighs 7× until committed, 4× until framed, and 1×
  until uploaded (ephemeral cells frame in place and reserve next to nothing). Commits and frees
  proceed even when a disk is full so data can finish uploading and free space.
- **Pressure and tenant bounds:** within `headroom` of the allowance, the disk enters pressure:
  uploaders close and upload open segments immediately, and each tenant's writes are bounded to its
  weighted share (`SetDiskWeight`, default 1). Past the allowance (or past a tenant's hard
  `SetDiskLimit`), writes fail with `ENOSPC` (seen by the guest as a full disk) while the daemon
  and all cells continue running. Size tenant disk limits above the upload lag bound (~1 GiB per
  active cell) plus its open segment and reserve. Do **not** use filesystem directory quotas: they
  refuse background framing/flush writes rather than admitting guest writes up front.

## Multi-node buckets, placements, and fencing tokens

A bucket-backed cell keeps its uploaded state in an object-storage bucket (`[bucket].url`).
The standalone daemon requires a bucket URL and a non-zero placement
fencing token (`[daemon].token`, `--token`, or `CLADEFSD_TOKEN`). For local development or tests,
use `file:///DIR` (persists across restarts and is shared with `cladefsctl` / `cladefs-gc`) or
`memory:///NAME` (process-local; acknowledged segments leave the cell directory and disappear when
the process exits).

### Placement fencing tokens

A bucket-backed cell has **one writer at a time**, enforced by conditional writes on `<C>head`
(its **taking record**):

- Every placement of a cell on a host carries a monotonic non-zero `u64` **fencing token** from the
  control plane (either the daemon's configured `[daemon].token`, or a per-cell token set via
  `PlaceCell` / `CreateCell.token` / `ForkCell.token` / `PromoteEphemeralCell.token`).
- When a host takes `<C>head` to write, the bucket check requires `token >= head.token`
  (`bucket_cell::head::check_takeable_for`):
  - If `token < head.token`, the take fails with `ESTALE` (`Error::Stale`).
  - If `token >= head.token`, the host advances `head.epoch` and writes its `token` into the head,
    fencing any earlier placement with a lower token so a partitioned host can never reclaim or
    delete the cell.
  - Because `>=` is allowed, the same placement can reopen its cell after a VM or daemon restart
    using the same token; moving a cell to another host requires a strictly greater token.
- `StatCell` reports `placement_token` (this host's placement token for the cell, whether open or
  closed) and `taken_token` (the token currently held by an active uploader).

### Buckets and their numbers

Every bucket carries a unique 16-bit **bucket number** encoded in the high bits of every cell ID it
allocates, enabling cross-region forks and mirrors. Bucket `1` is the **root bucket**, whose
registry is authoritative and replicated to every member bucket's root:

```sh
cladefsctl format-bucket s3://ROOT --region us-east-1 --kms aws-kms://us-east-1   # prints 1
cladefsctl add-bucket s3://ROOT gs://OTHER --region europe-west1                  # prints 2
cladefsctl buckets gs://OTHER      # prints registry version and all bucket entries
```

- `format-bucket` initializes an unformatted bucket as root bucket `1` (recording identity,
  registry, KMS/master-key pin, and current format gates).
- `add-bucket` assigns the next number to an unformatted bucket via conditional write on root
  bucket `1`, copies the registry and format gates to all buckets, and refuses already-formatted
  buckets (`EEXIST`) or a non-root first argument (`EINVAL`). Once added, the root bucket's region
  being unavailable blocks only new `add-bucket` calls.
- Per-bucket non-secret options (e.g., `AWS_REGION`, `CLADEFS_KMS`, `CLADEFS_MASTER_KEY_FILE`) go
  in `[buckets.<N>]` in `cladefs.toml`; per-bucket secret credentials go in
  `CLADEFSD_BUCKET_<N>_<NAME>` environment variables (raw secrets in TOML are rejected at load
  time). `add-bucket` reads `CLADEFSD_BUCKET_1_*` for the root and `CLADEFSD_BUCKET_<next>_*` for
  the bucket being added (retrying with the next number on `EAGAIN` if another addition raced it).
- Non-retryable bucket errors (rejected credentials, invalid key) fail immediately with `EACCES` or
  `EIO`.

### GCS buckets (gRPC)

`gs://` buckets use Cloud Storage's gRPC API for both regional and zonal buckets:

- Credentials follow `object_store` conventions (`GOOGLE_APPLICATION_CREDENTIALS`,
  `GOOGLE_SERVICE_ACCOUNT`, GCE metadata server; scope `devstorage.read_write`).
- The daemon queries `storage.buckets.get` once to detect zonal buckets; if the credential only has
  object permissions, set `GOOGLE_ZONAL=true` or `false` (or `CLADEFSD_BUCKET_<N>_GOOGLE_ZONAL`).
- On zonal buckets, objects are staged under `.cladefs-staging/` at the bucket root and moved into
  place (`storage.objects.move`). Configure a bucket lifecycle rule deleting `.cladefs-staging/`
  objects older than 1 day to clean up objects left behind by crashed hosts.
- `GOOGLE_BASE_URL` overrides the API endpoint (default `https://storage.googleapis.com`; supports
  `http://HOST:PORT` for emulators).

## POSIX WAL

### Choosing what a guest flush waits for

Set `fsync` on `CreateCell` or `ForkCell`. The CLI accepts `--fsync ordered` or `--fsync wal`
on `create` and `take`. Check the effective policy in `cladefsctl stat --json TENANT/CELL`.
An existing Wal cell retains its recorded policy when reopened.

| Policy | When the daemon can reply | Recovery |
|---|---|---|
| `FSYNC_LEVEL_ORDERED` (default) | Once the daemon has captured the changes in order. On Linux the block device flush can still be queued. | A crash can lose acknowledged changes. On eligible buckets (`storage >= 7`), background WAL writes support same-host recovery for the matching epoch. They do not attach the WAL to the cell's head. |
| `FSYNC_LEVEL_WAL` | Once the WAL records are synced and the taking record identifies the WAL for any tail still awaiting upload. | Keep the WAL volume until upload catches up. To survive loss of the host, use storage that survives it and can be reattached. |

The deprecated RPC value `FSYNC_LEVEL_LOCAL` maps to Ordered with a warning. Ephemeral cells
accept only Ordered and never upload their changes while ephemeral. **Local** describes a
commit synced on host storage. A [FUSE disk file](#host-and-remote-storage-interfaces) has
its own fsync setting.

**Uploaded** means the bucket has acknowledged the commit. The `F_DISK` driver sends dirty
runs without the upload flag. Guest `fsync`, `sync`, `syncfs` and unmount cannot substitute for
`SyncCell` (`cladefsctl sync TENANT/CELL`). That RPC waits for existing cell commits. Before
moving a snapshot, pause and capture the VM, then sync each persistent cell as described
[below](#snapshotting-and-restoring-across-hosts).

### Durable volume (`WalVolume`) placement and recovery

Declare a managed directory durable only if its contents survive host loss and can be
reattached. Set `durable = true` on each such `[[disks]]` entry **before upgrading**
hosts that already have WAL cells, or set `[disk].shared_volume_dir` to share one durable
volume across all managed disks on that filesystem. A directory without either setting accepts
only Ordered cells, even if it contains an old `volume.sb`. WAL cells on it cannot reopen until
the configuration is corrected. A disk with a legacy `wal/wal.sb`, durable or not, serves only
once the ring passes the upgrade check described below. A disk that isn't durable still accepts
only Ordered cells afterwards. Never remove the old ring to bypass that check.

The caller still chooses the cell's level. New WAL cells and forks require a writable
durable disk with spare space. Without a durable volume the daemon returns `ENOTSUP`.
When the durable disks are full or draining it returns `ENOSPC`, even with spare scratch
space. Ordered cells can use either kind. Cache directories never confer durability.

By default each eligible disk has its own volume identity (`volume.sb` + `volume.lock`).
Managed disks store unuploaded commits directly inside `<disk.path>/cells/`,
eliminating the legacy host-shared POSIX WAL ring buffer, preserving per-disk JBOD fault isolation,
and enabling pre-upload extent coalescing and v21 whole-part local hole-punching during object
storage outages. Optional ephemeral NVMe read caches can be placed off the durable PVC/EBS volume
via `[disk].part_cache_dirs`.

`Fsync::Wal` requires a home bucket gated at `storage >= 7` (and v21 local hole-punching activates
once the owning bucket is ratcheted to `storage >= 9`). Follow the
[upgrade procedure](#upgrading-and-rolling-back-a-host) before advancing an older bucket. Mount
each durable EBS/PVC volume at `[[disks]].path`:

```toml
[[disks]]
id = "ebs0"
durable = true
path = "/var/lib/cladefsd/ebs0"   # durable EBS/PVC mount holding volume.sb, volume.lock, and cells/
cap = "200GiB"                    # optional per-disk capacity cap enforced by the disk governor
headroom = "16GiB"                # free-space headroom reserved by the disk governor

[disk]
part_cache_dirs = ["/mnt/nvme0/part-cache"] # optional local NVMe part-cache off the durable EBS/PVC
# detach_idle_secs = 2            # optional idle detach grace window (unset: keep head.wal attached while open and writable)
```

- **Removed legacy `[wal]` config:** the `[wal]` section (`dir`, `loss_key_file`,
  `detach_idle_secs`, and the retired POSIX WAL ring controls `segment_bytes`,
  `preallocate_segments`, `max_bytes`, `reserve_bytes`) and `[[disks]].wal_dir` were removed and
  fail immediately at startup; govern durable volume space via `[[disks]].cap` and
  `[[disks]].headroom`, and configure shared durable roots or idle detach under `[disk]`
  (`shared_volume_dir`, `detach_idle_secs`). Separate `[disk].shared_volume_dir` mounts outside
  `[[disks]].path` are rejected at startup because durable payloads live directly in each disk's
  `cells/` directory.
- **Persistent identity (`wal_id`) & legacy upgrade:** on first boot, `cladefsd` writes a
  persistent RFC 9562 UUIDv7 into `<disk>/volume.sb` and holds an exclusive `flock` on
  `<disk>/volume.lock` (plus `<disk>/wal/wal.lock` whenever a legacy `wal.sb` is present so older
  binaries cannot open the volume concurrently). The upgrade inherits the exact legacy UUIDv7
  from `wal.sb`. Advertised via `ListDisks` (`DiskInfo.wal_id`, `cladefsctl
  disks`), `GetStatsResponse.wal_ids` / `wal_id` (`cladefsctl stats`), and
  `cladefsd_wal_info{disk="...",wal_id="..."} 1`.
- **Upgrading a host that wrote a POSIX WAL.** A clean shutdown can leave uploaded commits in
  the active segment. On startup, including after rollback, `cladefsd` checks the entire ring
  under both locks. It authenticates each entry with the cell's keys and checks the commit
  against the recovered bucket state. The bucket and KMS must be available for this check.
  A cell lookup that takes over 30 seconds stops startup with the ring intact. A later
  writer may have superseded an earlier Ordered branch, so retirement does not prove
  every historical write was uploaded. If the bucket covers the commit sequences and
  the cells have no WAL attachment, the daemon moves the
  segments into a new `retired-<uuid>/` directory beside `wal.sb`, oldest first. This keeps
  the original files on the same disk without copying them. They still occupy disk space.
  An interrupted move leaves a suffix that the next startup checks again.
- **If verification fails**, preserve the entire disk, including the cell directories, `wal.sb`
  and all segments. Check bucket and KMS access first. This upgrade does not replay pending
  commits. For a ring that still needs recovery, exclude other writers, snapshot the disk
  and confirm the previous release supports the bucket's current storage version. Start that
  release alone with all original mounts and its original configuration. Let its startup
  recovery finish before shutdown. For each affected cell still owned here, use
  `cladefsctl --socket "$CONTROL_SOCKET" sync TENANT/CELL` to wait for upload. This command
  covers one cell and does not rotate the ring. Check the recovery logs for errors, then
  stop cleanly and retry the upgrade. Never delete live segments or force-drop WAL ownership
  to bypass verification.
- **Migrating durable volume layout:** because active `FSYNC_LEVEL_WAL` cells record their owning
  volume's `wal_id` in `<C>head.wal`, changing a disk's volume identity while cells still reference
  the old volume will safely refuse takes with `WalHeld` until the old volume is mounted again to
  drain (or explicitly dropped via `--force-drop-wal`). Before changing layout, stop writers and
  run `cladefsctl sync TENANT/CELL` for each affected cell, checking `cladefsctl stat --json
  TENANT/CELL` for a null `wal_id`.
- **Ownership and automatic O(cells) reattach drain:** while a cell has un-uploaded
  `FSYNC_LEVEL_WAL` commits, `<C>head.wal` records `Some(wal_id)`. A host without that volume
  cannot take the cell (`FAILED_PRECONDITION` naming the owning `wal_id`). When the pod restarts
  or the PVC reattaches to a replacement node, `cladefsd`'s startup scanner discovers un-uploaded
  cells in O(cells) under `<disk>/cells/`, resumes background coalesced uploads to cold storage,
  clears `<C>head.wal = None`, and lets foreground VM opens adopt any draining cell in place.
#### Permanent loss of a WAL volume

**Irreversible across all tenants.** Fence the old instance and prevent its volume,
snapshots and clones from ever being mounted by a writer again. Confirm the UUID against
the volume inventory. A declaration cannot stop a running writer. Upgrade every host
before declaring loss: older builds either ignore declarations or cannot decode v2 JSON
declarations and must stay fenced. Restrict writes and deletes under `lost-wal-volumes/`
to the recovery operator via bucket IAM and exclude it from lifecycle expiry.

```sh
cladefsctl declare-wal-lost "$ROOT_BUCKET_URL" "$WAL_UUID" "PVC destroyed"
```

The command creates one immutable JSON object at `lost-wal-volumes/<uuid>` in the
formatted root bucket. Its first timestamp and optional reason (up to 512 bytes)
survive retries. No cell scan is needed. A host refuses to start with a declared-lost
WAL volume. When another host takes an affected cell, the daemon warns, clears
the matching attachment in the conditional head write and recovers the uploaded
state. All later local-only commits may be lost. Placement tokens, storage gates
and WAL eligibility still apply. An unreadable or malformed declaration
never authorizes takeover. This does not change the storage ratchet.

- **Disaster recovery (`--force-drop-wal`):** if a durable volume is permanently destroyed before
  its tail uploaded, check the reported WAL ID against `cladefsd_wal_info` and the volume
  inventory. Only after confirming the loss, take the cell on another host with a higher fencing
  token. For a disk cell, use this command.
  ```sh
  cladefsctl take --force-drop-wal CAPACITY TENANT/CELL TOKEN
  ```
  This explicitly drops the unrecoverable local tail and resumes from the latest cold-uploaded state.

## Encryption, KMS backends, and shredding

Every cell is always encrypted at rest (in the bucket, cell directories, and part cache) under a
cell DEK wrapped by its cell KEK, wrapped by its tenant KEK. `cladefsd` refuses to start unless
`[kms].url` or a bucket KMS master key (`[kms].master_key_file`, `CLADEFS_MASTER_KEY`, or
`CLADEFS_MASTER_KEY_FILE`) is configured, and refuses to start if the configuration contradicts the
home bucket's pinned `kms` / `master_key_id` recorded at `format-bucket` / `add-bucket` time. A
tenant with no KEK in the KMS gets no cell (`EACCES`).

### KMS backends

- **Bucket KMS (default when `[kms].url` is unset):** supply a 32-byte master key via
  `[kms].master_key_file` / `CLADEFS_MASTER_KEY_FILE` (32 raw bytes or 64 hex chars, e.g. from
  `openssl rand -hex 32`) or `CLADEFS_MASTER_KEY`. Each tenant's KEK is created on first use and
  stored wrapped in the bucket at `tenants/<tenant>/kek`. Every process opening cells (`cladefsd`,
  and `cladefs-gc --rotate-master-key`) must share the master key. Not BYOK — tenants holding their
  own keys use an external KMS below.
  - **Rotating the master key:** supply `NEW,OLD` (comma- or newline-separated, newest first: first
    wraps, any unwraps) to every host, run `cladefs-gc URL --rotate-master-key` (rewraps every
    tenant KEK under `NEW` and updates `master_key_id` across all registry copies; rerun until no
    copy fails), then drop `OLD` from every host (including `CLADEFSD_BUCKET_<N>_CLADEFS_MASTER_KEY`).
- **OpenBao Transit:** `[kms].url = "openbao://HOST[:PORT]/MOUNT?key=cladefs-tenant-{tenant}"`
  (`openbaos://` for TLS; `&ca=FILE`, `&namespace=NS`, `&keys=FILE`). `{tenant}` expands to the
  tenant ID in Crockford base 32. Token comes from `CLADEFS_KMS_OPENBAO_TOKEN`,
  `CLADEFS_KMS_OPENBAO_TOKEN_FILE`, or `[kms].openbao_token_file` (re-read automatically on auth
  refusal when OpenBao Agent renews it). Grant `update` on `MOUNT/encrypt/*` and `MOUNT/decrypt/*`
  and `read` on `MOUNT/keys/*` — never `create`.
- **AWS KMS:** `[kms].url = "aws-kms://REGION?key=alias/cladefs-tenant-{tenant}"` (`&keys=FILE`
  with `TENANT KEY_ARN` lines for BYOK; `&endpoint=URL` for VPC endpoints or `local-kms`). Uses the
  standard AWS credential chain; requires `kms:Encrypt` and `kms:Decrypt` only. Every call carries
  encryption context `cladefs-tenant=<tenant base32>` for key-policy binding. Key rotation is
  transparent.
- **Google Cloud KMS:**
  `[kms].url = "gcp-kms://projects/P/locations/L/keyRings/R?key=cladefs-tenant-{tenant}"`
  (symmetric `ENCRYPT_DECRYPT`, tenant bound as AAD; `&keys=FILE` for BYOK). Uses Application
  Default Credentials (`CLADEFS_KMS_GCP_TOKEN` for development); grant
  `roles/cloudkms.cryptoKeyEncrypterDecrypter` per tenant key. Keep old key versions enabled across
  rotations so existing cells continue to unwrap.
- **Azure Key Vault:**
  `[kms].url = "azure-kv://myvault.vault.azure.net?key=cladefs-tenant-{tenant}"` (`RSA-OAEP-256` by
  default; `&alg=A256KW` for Managed HSM AES keys; `&keys=FILE`; `&endpoint=` for emulators). Vault
  hosts must be `*.vault.azure.net` / `*.managedhsm.azure.net` (including sovereign clouds). Uses
  workload identity (`AZURE_FEDERATED_TOKEN_FILE`), service principal, or managed identity
  (`CLADEFS_KMS_AZURE_TOKEN` for development); grant `wrapKey` and `unwrapKey` (`Key Vault Crypto
  Service Encryption User`).
- **Local fake KMS (dev/test only):** `local:///DIR`.

### Cross-bucket KMS routing and trust allowlists

Cells in another bucket use that bucket's recorded `--kms`, else its `[buckets.<N>]` /
`CLADEFSD_BUCKET_<N>_*` KMS override (setting any per-bucket KMS or master key suppresses fallback
to the host's own KMS), else the host's KMS. If `--master-key-id` is recorded on a bucket, that key
ID must be present or reads fail (`EACCES`).

Because KMS URLs read from the bucket registry are treated as untrusted (`Origin::Recorded`), they
cannot name host files (`keys=FILE`, `ca=FILE`), and are restricted by `[kms]` allowlists:
`allowed_hosts` (OpenBao / Azure Key Vault / custom AWS endpoints; cleartext OpenBao loopback
only), `allowed_gcp_projects`, `allowed_aws_accounts`, and `allow_local` (default `false`).

### Live KMS reload and shredding

- **Live reload (`cladefsctl kms reload` / `ReloadKms`):** reloads `&keys=FILE` overrides and
  `[kms].master_key_file` / `CLADEFS_MASTER_KEY_FILE` atomically with no restart. Fails cleanly on
  syntax errors (`EINVAL`) or if renaming an active tenant's key or dropping a master key still
  referenced by a KEK object or registry (`EBUSY`). Changing `[kms].url` or `CLADEFS_MASTER_KEY`
  requires a restart.
- **Shredding a cell (`cladefsctl shred-cell TENANT/CELL` / `ShredCell`):** removes all wrapped
  KEK generations from `<C>head` and marks it shredded, then tells hosts to forget the cell's keys.
  Run against every host's daemon (or once with `--bucket URL` plus `ForgetTenantKeys` / cell
  forgetting on hosts).
- **Shredding a tenant:**
  - *External KMS:* destroy/schedule-delete the tenant's KEK in the KMS, then run
    `cladefsctl forget-tenant-keys TENANT` (`ForgetTenantKeys`) on every host.
  - *Bucket KMS:* run `cladefsctl shred-tenant TENANT` (`ShredTenant`) against every host's daemon.
    This replaces `tenants/<tenant>/kek` with a tombstone across all bucket-KMS buckets (within 30 s
    per bucket; retry if a bucket was unreachable) and forgets keys locally (other hosts stop
    unwrapping within a minute).
- **Effect on open cells:** forgetting or shredding halts open cells (`EACCES`) and drops their
  keys and cached pages (halted cells release their in-memory keys once their VM process closes).
- **Bucket versioning note:** shredding a cell (`<C>head`) or bucket-KMS tenant
  (`tenants/<tenant>/kek`) is only final once non-current object versions are gone. On versioned S3
  buckets configure `NoncurrentVersionExpiration`; on GCS either disable versioning or expire
  non-current versions (`isLive: false` / `daysSinceNoncurrentTime`).

## Peer networking and sites

Hosts sharing a bucket can serve cached parts to one another (`GetPart`) and
live-migrate ephemeral cells over `[peers]`:

- **`[peers].address`:** this host's `HOST:PORT` bind/advertised address. Omit on standalone hosts
  for zero listening socket / zero ingress.
- **Mutual TLS (`[peers].tls_dir`):** directory containing `ca.crt`, `peer.crt`, and `peer.key`.
  Every peer certificate must be signed by the cluster CA for SAN `cladefs-peer`. On a fully
  trusted private network, `[peers].insecure_disable_mtls = true` disables mTLS (must be set
  consistently on every host sharing the bucket).
- **Peer sites (`[peers].site`):** optional locality label (1–64 ASCII chars `[A-Za-z0-9._-]`, e.g.
  `"vultr-cdg"`, `"home-lan"`; empty = default unscoped site). Direct TCP peering is strictly
  intra-site; hosts in different sites sharing a bucket exchange data through the bucket alone.
  Update peer lists dynamically with `SetPeers` (`cladefsctl set-peers`) or `SetScopedPeers`
  (which includes each peer's `site`).
- **`[peers].migration_idle_secs`:** seconds before an idle incoming ephemeral migration is timed
  out and cleaned up (default 300 in the example config).

---

# Part III: Integrator Guide

This part is for whoever writes the VM manager or host service talking to `cladefsd`. The VM
manager is trusted; VM processes are untrusted (treat any VM process as potentially compromised).

Go clients use `go/cladefsd/v1` from the same commit as `cladefsd`, whose `NewClient` attaches the
daemon's errno to returned errors (`errors.Is(err, syscall.ENOENT)`):

```sh
go get "github.com/semistrict/cladefs/go@${CLADEFS_COMMIT:?set the daemon commit}"
```

## LangSmith sandbox persistence

For a normal LangSmith sandbox, **the disk persists across stops. Saving RAM is opt-in.**
`sandbox-host` chooses whether to save memory when it stops the VM. It can use a
bucket-backed memory cell with `ServeMemory` in either case.

| Operation | What happens to the disk and RAM |
| --- | --- |
| Run | Disk writes follow the cell's configured durability and upload in the background. Guest writes to RAM stay private to the VM process. Serving memory does not stream those writes to the bucket. |
| Stop (default) | Keep the disk. Skip the memory snapshot and discard the VM's RAM. The next start boots from the disk with fresh RAM. |
| Stop and save memory | Pause the VM, [take a persistent snapshot](#snapshotting-and-restoring-across-hosts) and keep the Firecracker state file. Wait for `SyncCell` on both disk and memory before relying on the bucket for restore. |
| Live migration (required behavior) | Resume the same running VM on a peer. Transfer live RAM directly between hosts. Migration alone must never cause a RAM upload, even after resume. Disk uploads can continue in the background. |

**Current limitation.** [Bucket-backed migration](#live-migration-of-bucket-backed-cells)
can upload a memory version and waits for outstanding disk uploads. It does not yet meet
the LangSmith live migration contract.

The `cladefsd` memory governor budgets the shared pages that back guest mappings. Private
pages count against the VM process. Allow for both when sizing a host.

With LangSmith `persistent=false`, both the sandbox's disk changes and its RAM stay local.
The `ephemeral` flag on `CreateCell` applies to one cell. For example, an
[ephemeral memory cell](#host-local-suspendresume-zero-bucket-uploads) can checkpoint RAM
on the host's disk without uploading it.

## Per-host VM manager setup and isolation

1. Start `cladefsd --config /etc/cladefs/cladefs.toml` with `[[disks]]` and `[daemon].control_socket`.
   Keep the control socket out of all jails — it is mode `0600`, owned by `cladefsd`'s user (run
   the VM manager as that user or root).
2. For each tenant, call `Grant(tenant, uid, gid)`. `cladefsd` automatically scopes the tenant
   across its managed `[[disks]]` pool and returns a per-tenant VM socket path.
3. Bind-mount **only that tenant's socket** into the tenant's jails. Never mount
   `[daemon].vm_socket` (the default VM socket) into a jail: it can open any cell by ID.
4. Run jails with Firecracker's `jailer` under a uid other than `cladefsd`'s. The default VM socket
   is mode `0600` owned by `cladefsd`, providing defense in depth against misconfigured bind-mounts.
5. Start Firecracker with `--enable-pci` on both x86-64 and aarch64: extent devices attach over
   virtio-PCI alone (MMIO is refused).

**Addressing cells:** callers never pass host paths. Control RPCs take `(tenant, cell)`. On the VM
socket (`OPEN`), Firecracker passes `"TENANT/CELL"` in Crockford base 32 to open an existing cell,
or `"TENANT/0"` / `"0/0"` to let the daemon create/fork a new cell on the best managed disk. On a
granted tenant's socket, `"0/0"` belongs to that tenant and any other tenant's cell is refused with
`EACCES`. Raw host paths are refused with `EINVAL`.

**Restarts:** grants do not survive a `cladefsd` restart. After any restart, call `Grant` again for
each tenant and bind-mount the new socket.

## Booting a VM: memory cell, extent-device streams, and DAX pmem windows

For this Linux Firecracker configuration, serve guest RAM as a **memory cell** (`CELL_KIND_MEMORY`) through
Firecracker's `Mappings` memory backend: cached pages are mapped private and shared across every VM
restored from the same snapshot on the host, with copy-on-write on first guest store. Pages are 4
KiB (`machine-config`'s `huge_pages` other than `None` is refused).

### 1. Memory cell (`Mappings` memory backend)

Before `InstanceStart`:

1. Create a memory cell sized to the VM's RAM (`mem_size_mib << 20` bytes):
   ```text
   CreateCell(tenant, capacity = mem_size_mib << 20, kind = CELL_KIND_MEMORY, ephemeral = false)
   ```
   Set `ephemeral = true` for a standalone host-local ephemeral memory cell (see below). Memory
   cells outlive VMs: call `DeleteCell` once the VM is gone and nothing restores from it.
2. Serve the memory cell on a per-VM Unix socket reachable from the jail:
   ```text
   ServeMemory(tenant, cell, socket = "<vm-mem.sock>", uid = <jail_uid>, gid = <jail_gid>)
   ```
   `socket` must not already exist (`EEXIST`); `cladefsd` unlinks it once Firecracker connects (or
   when `connect_deadline_ms` elapses). Non-default tenants require an active `Grant`.
3. Configure Firecracker's memory backend via `PUT /memory-backend`:
   ```json
   { "backend_type": "Mappings", "backend_path": "<vm-mem.sock>" }
   ```

### 2. Extent devices: vsock `stream` per device

The guest driver uses a virtio-vsock stream for requests such as `INFO`, discard (`UNMAP`)
and dirty commits. When the driver negotiates `F_COMMIT_VQ`, Firecracker attaches queue 0
directly to the daemon's memory backend for dirty commits that fit. The stream is still
required. Disk reads and writes access the window itself. Attach a `vsock`
device (`PUT /vsock`, `{ "guest_cid": 3, "uds_path": "<vm.vsock>" }`), and give each
`PUT /cladefs/{id}` device its own vsock port and matching host listener path `<uds_path>_<port>`:

```json
{
  "id": "disk",
  "tag": "disk",
  "path_on_host": "<TENANT>/<CELL>",
  "capacity": 1073741824,
  "cladefsd_socket": "<tenant.sock>",
  "disk": true,
  "stream": { "port": 1180172288, "listener": "<vm.vsock>_1180172288" }
}
```

Use a distinct port per extent device (the test suite starts at `0x4658_0000`). On snapshot restore
(`PUT /snapshot/load`), set `vsock_override.uds_path` to the restored VM's vsock UDS and pass each
device's matching `stream` in `cladefs_overrides`.

### 3. DAX windows via backend-served `pmem` (`F_DISK` and `F_PMEM_WINDOW`)

To expose a `CELL_KIND_DISK` cell (XFS, ext4, or raw image) as `/dev/vextN` with DAX in the guest,
pair `PUT /cladefs/{id}` (`"disk": true`, **no `dax_window_size`** — legacy PCI-BAR
`dax_window_size` is refused by Firecracker) with a backend-served `virtio-pmem` device of the
**same `id`**. Send `PUT /pmem/disk` with this body.

```json
{ "id": "disk", "size_mib": 1024 }
```

- Use a positive even `size_mib` large enough for the disk and any planned growth. The
  example pairs a 1 GiB disk with a 1 GiB window. Omit `path_on_host`, `read_only` and
  `root_device` on the pmem device.
- Firecracker allocates the pmem region in guest physical memory and passes it to `cladefsd`'s
  `Mappings` backend tagged with `pmem_id = "disk"`, and `cladefsd` maps sealed extents into that
  window directly.

#### Attach an uploaded disk version read-only

Use `"path_on_host": "<TENANT>/<CELL>@<VERSION>"` on the extent device. Keep
the usual base32 tenant and cell IDs and append the decimal ID returned by
`MakeVersion`. Call `SyncCell` on the writer before attaching from another host.
Keep `disk` true and supply the matching pmem device as above. The version
determines the disk size. Firecracker marks the pmem slots read-only and the
guest registers a read-only disk. Mount a clean filesystem read-only.

On a `ServeVmCells` socket, set `version_cell` to the source cell ID, leave
`cell` zero and send `read_only: true` with the same nonzero `version`. Older
daemons reject the zero live cell ID. This grant allows only that version. Omitting `version` grants
the live cell, whose bytes can change. VMs on the host share the version reader.
Dropping the version prevents new opens while existing readers keep their bytes
until disconnect. No fork or cleanup RPC is needed. VM snapshot and migration
are unavailable while a version disk is attached.

> **Firecracker snapshot format versions:** snapshots containing a backend-served pmem device
> (`size_mib`) or any extent device are written in Firecracker snapshot format `13.0.0`, and
> restoring one with a backend-served pmem device requires `mem_backend.backend_type` of
> `"Mappings"` or `"Uffd"`. Snapshots with only file-backed pmem devices (and no extent devices)
> are written in format `12.0.0`. Firecracker loads both `12.x` and `13.0.0`.

## Snapshotting and restoring across hosts

A persistent, versioned VM snapshot makes an immutable **version** of each of the VM's persistent cells (disk and memory)
plus the Firecracker state file. Any number of hosts can restore from those versions concurrently:
each restore forks the version into a new cell for the restoring VM's tenant. A tenant can restore
versions of its own cells, or another tenant's cell only while shared (`ShareVersion`); otherwise
restore fails with `PERMISSION_DENIED` (`EACCES`).

### 1. Creating a persistent snapshot

There are two ways to capture the memory cell version:

1. **Directly from Firecracker (`PUT /snapshot/create`, preferred):** pause the VM (`PATCH /vm`
   `{"state": "Paused"}`) and omit `mem_file_path` with `"snapshot_type": "Full"`:
   ```json
   {
     "snapshot_type": "Full",
     "snapshot_path": "<dir>/vm.state"
   }
   ```
   For `F_DISK`, pausing suffices. The daemon commits dirty pages and pending discards
   to the disk cell and records its version. The memory backend persists private RAM pages
   to the memory cell. For a full versioned snapshot with backend-served pmem, Firecracker
   rejects `mem_file_path`.
   - `PUT /snapshot/create` returns `200 OK` with `cladefsd`'s JSON reply:
     - Persistent memory cell: `{"tenant": <u64>, "cell": <u64>, "version": <u64>, "ephemeral": false}`.
     - Ephemeral memory cell: `{"tenant": <u64>, "cell": <u64>, "version": 0, "committed": <u64>, "ephemeral": true}`.
     - Persist error inside `cladefsd`: `200 OK` with `{"error": "<message>"}`. **Always check for
       the `"error"` key** before treating the snapshot as persisted.
   - To take a sparse `Diff` memory file from a `Mappings` VM, pass `"snapshot_type": "Diff"` with
     `"mem_file_path": "<diff.mem>"`.
2. **Importing an existing Firecracker memory file (`ImportMemory` / `cladefsctl import-memory`):**
   call `ImportMemory(file, tenant, make_version=true)` (zero pages are discarded as holes).

### 2. Before restoring on another host

Versions are created locally and uploaded in the background. Before restoring on any other host,
call `SyncCell` on each snapshotted cell (both disk and memory):

```text
SyncCell(tenant, cell)
```

Once `SyncCell` returns, the version is durable in the bucket for all hosts.

### 3. Restoring (`PUT /snapshot/load`)

1. Fork the snapshot's memory cell version on the target host and serve it:
   ```text
   fork = ForkCell(tenant, cell, version)
   ServeMemory(fork.tenant, fork.cell, socket = "<restore-mem.sock>", uid, gid)
   ```
   If overlaying sparse `Diff` memory files (`snapshot_type: "Diff"`), pass
   `diff_files = ["<diff0>", "<diff1>", ...]` (oldest to newest) in `ServeMemoryRequest`: `cladefsd`
   overlays only allocated ranges onto the forked memory cell (later files win; dirty zero pages
   shadow base pages as holes; unallocated holes stay shared) and commits once before listening.
2. Call `PUT /snapshot/load` with `mem_backend: { "backend_type": "Mappings", "backend_path":
   "<restore-mem.sock>" }`, `vsock_override`, and `cladefs_overrides`:

| `cladefs_overrides` field | Value |
|---|---|
| `id` | Extent-store device ID |
| `path_on_host` | Optional: `"<TENANT>/0"` (or `"0/0"` on a granted tenant's socket) to fork into a new daemon-placed cell, or `"<TENANT>/<CELL>"` to reopen an existing cell; omit to reopen the snapshotted VM's own cell in place (fails `EEXIST` if it diverged) |
| `cladefsd_socket` | Optional: tenant VM socket path as the jail sees it |
| `stream` | `{ "port": <u32>, "listener": "<vsock_uds>_<port>" }` for this restored VM's vsock device |

Pass `"track_dirty_pages": true` to enable KVM dirty-page tracking on the restored VM (unmodified
shared pages stay read-only and clean; COW and subsequent private-page writes are tracked).

### 4. Retiring a snapshot (`DropVersions`)

When a snapshot is no longer needed anywhere, call `DropVersions(tenant, cell, [version])`. Already
restored VMs keep running and retain all inherited data; new restores fail with `NOT_FOUND`
(`ENOENT`).

### 5. Guest vsock connections across a restore

A restored VM inherits none of the snapshotted VM's vsock connections: Firecracker resets them all
(requiring cladefs's Firecracker series `cladefs-v1.18.0-r1+`, which queues an RST behind in-flight
RX responses). Every guest agent talking over vsock must:

- Make a new connection per exchange (never hold a persistent vsock connection across a snapshot).
- Treat `ECONNRESET`, `EPIPE`, `ENOTCONN`, `ESHUTDOWN`, or premature EOF as "reconnect", and retry
  only idempotent requests.

## Forking a base on any number of hosts at once

Forking a live cell (rather than a version) is a commit on that cell, so only its single writer can
do it. To fork a base image concurrently on many hosts, make a version once and fork the version:

```text
# On the base's host, once nothing has it open:
version = MakeVersion(tenant, cell).version
SyncCell(tenant, cell)

# Then, concurrently on any number of hosts:
ForkCell(tenant=tenant, cell=cell, version=version)
```

Or from a shell: `cladefsctl version TENANT/CELL` + `cladefsctl sync TENANT/CELL`, then
`cladefsctl fork-version TENANT/CELL VERSION`. `WarmVersion` can pre-warm a version's read
prediction on a host ahead of forks.

## Ephemeral cells: suspend/resume, peer migration, and promotion

Ephemeral cells (`ForkCell(..., persistent: false)` or standalone `CreateCell(..., ephemeral: true)`
/ `ImportMemory(..., ephemeral: true)`) live only on one host's local disk with zero bucket uploads
until promoted.

### Host-local suspend/resume (zero bucket uploads)

1. **Suspend (`PUT /snapshot/create`):**
   - Boot the VM with a standalone ephemeral memory cell (`CreateCell(..., kind = CELL_KIND_MEMORY,
     ephemeral = true)` + `ServeMemory`) and ephemeral disk cell(s).
   - Pause the VM (`PATCH /vm` `{"state": "Paused"}`) and call
     `PUT /snapshot/create` with `"snapshot_type": "Full"` omitting `mem_file_path`.
   - `cladefsd` flushes only dirty private pages into the ephemeral memory cell, reclaims them back
     to shared extents, checkpoints it locally (punching freed runs on re-suspends), and records
     `(tenant, cell, committed)` in `snapshot-extent-state` v3. Check for `"error"` in the JSON
     reply; do **not** call `SyncCell`.
   - Stop the Firecracker process to release 100% of host RAM and swap.
2. **Resume on the same host (`PUT /snapshot/load`):**
   - Serve the existing ephemeral memory cell in place with `ServeMemory(tenant, cell, ...)` (retry
     `EBUSY` briefly while the prior Firecracker process finishes closing).
   - Call `PUT /snapshot/load` with `mem_backend`, `vsock_override`, and `cladefs_overrides` naming
     the same ephemeral disk cell (`<TENANT>/<CELL>`). `cladefsd` reopens it only if `(tenant,
     cell, committed)` still matches (failing `EEXIST` if a stale snapshot is loaded after the VM
     wrote more).
3. **Cleanup:** once stopped, call `DeleteCell` on both the ephemeral disk cell (retiring its parent
   version reference) and the ephemeral memory cell, and remove the snapshot state file.

### Peer live migration of ephemeral cells

Ephemeral disk cells forked from a parent version can migrate directly between same-site peers
sharing a bucket via:

- `MigrateEphemeralCell` → pre-copies to the peer over mTLS (`[peers]`).
- `HandOverEphemeralCell` (source) / `WaitEphemeralHandOver` (target) → hands over ownership at
  cutover.
- `AbortEphemeralMigration` → cancels an in-progress migration so the cell remains on the source.

Peer live migration serves **ephemeral cells only** and refuses bucket-backed cells with
`FAILED_PRECONDITION` (`ENOTSUP`). If a host holding ephemeral cells is lost permanently, call
`DecommissionHost(incarnation)` (discoverable via `ListEphemeralHosts`) to retire its references in
all buckets and leave a tombstone refusing that incarnation.

### Promoting an ephemeral cell to bucket-backed

An ephemeral disk cell (or memory cell) can be promoted into its home bucket while preserving its
cell ID and encryption keys (requires `storage >= 2`):

- `PrepareEphemeralPromotion(tenant, cell, [token])` — optionally pre-copies sealed live extents
  into the bucket while the VM continues running.
- `PromoteEphemeralCell(tenant, cell, [token])` — at a paused/quiesced cutover (with the extent
  device `Released`), uploads the delta, atomically swaps the bucket head and initial checkpoint,
  converts the local cell directory to bucket-backed, and retires the ephemeral reference.
- `AbortEphemeralPromotion(tenant, cell)` — cancels a prepared promotion cleanly.

## Live migration of bucket-backed cells

The bucket path works without peer networking. For a host drain with direct transfer,
see [Retiring a source host](#retiring-a-source-host) below.

### Moving through the bucket

1. **Optional pre-copy (memory):** while the VM is running, you may pause briefly, run
   `PUT /snapshot/create` with `"snapshot_type": "Full"` and `"for_migration": true` (persisting
   memory to a new version `v1`), resume the VM, and `SyncCell` the memory cell in the background.
2. **Pause, cutover snapshot, and release on the source:**
   - Flush guest data (`syncfs`) and pause the source VM (`PATCH /vm` `{"state": "Paused"}`).
   - Capture the cutover snapshot with `PUT /snapshot/create` and `"for_migration": true`.
     For `F_DISK`, the daemon commits outstanding disk changes and checks quiescence while the
     VM is paused. The snapshot names the existing cell with `version = 0` and an empty
     mapping list. No disk version or guest `fsfreeze` is required. Persist the memory cell
     or capture a diff for the target.
   - Release each extent device's cell on the paused source VM via `PATCH /cladefs/{id}` with
     `{"state": "Released"}` (the VM stays alive; `Resume` and `CreateSnapshot` are refused while
     any cell is released).
3. **Upload remaining commits on the source:**
   - Call `SyncCell(tenant, cell)` on the source daemon for each released disk cell (and the memory
     cell if migrated via a memory version).
4. **Take the cell at a higher fencing token and load on the target:**
   - On the target daemon, call `CreateCell(tenant, cell, capacity, token=<new_fencing_token>)` (or
     `CreateCell` followed by `PlaceCell(tenant, cell, token=<new_fencing_token>)`), where
     `<new_fencing_token>` is strictly greater than the source's placement token.
   - Fork and `ServeMemory` the memory cell (with `diff_files` if using diff overlays).
   - Call `PUT /snapshot/load` with `cladefs_overrides` referencing `"TENANT/CELL"` (opening with
     `version == 0`, taking `<C>head` at the new fencing token and fencing the source),
     `vsock_override`, and `mem_backend`.
5. **Clean up (or abort before step 4):**
   - Call `DropCell(tenant, cell)` on the source daemon to remove its local cell directory (leaving
     the bucket cell intact) and stop the paused source VM process.
   - To **abort** before step 4, reopen the released cell on the paused source VM with
     `PATCH /cladefs/{id}` `{"state": "Open"}` and resume (`PATCH /vm` `{"state": "Resumed"}`).

Storage version 10 adds the taking record for a pending group hand-over. Upgrade all
readers and writers before advancing a bucket to 10. Each member's home bucket must
be at 10 before preparation. The reservation preserves the current holder and WAL
while blocking ordinary takes, including a forced WAL takeover. The first member's
record carries the group decision until all other placements have been published.
While the decision is pending, keep the source paused. A timeout leaves the
outcome unknown. The direct path below uses the same bucket record to choose
between acceptance and abort.

### Transferring live RAM directly between Linux hosts

With the post-copy Firecracker build and two Linux daemons in the same
[peer site](#peer-networking-and-sites), you can replace the memory steps above.
To move only RAM directly, keep steps 3 and 4 for disk and SQLite cells.
Use mTLS for guest data. Anyone able to observe an insecure peer connection
can read RAM and the transfer ticket.

1. Prepare a fresh, empty memory cell for the same tenant on the destination.
   Skip the optional memory snapshot. Keep the source `ServeMemory` session open.
2. Pause the source and send `PUT /snapshot/create` with
   `{"snapshot_type":"Full","snapshot_path":"vm.state","for_migration":true,"post_copy":true}`.
   Omit `mem_file_path`. This captures CPU and device state and leaves RAM in the
   paused VM. Call `StartMemoryPostCopy(tenant, cell)` on its daemon. Treat the
   returned ticket as a secret. Release the disks as above.
3. Call `ServePostCopyMemory` on the destination with the new cell's
   `ServeMemoryRequest`, the source peer address and the ticket. Omit diff files.
   After taking the disks, load the state file with the new Mappings socket,
   disk overrides and vsock override. Resume the destination. Leave the source paused.
4. Call `WaitMemoryPostCopy` on the destination with its cell and the ticket.
   The destination actively copies every region while serving faults, including
   pages the guest never touches. The source checks every RAM block and omits
   zero blocks from the payload. The fresh receiver reconstructs those locally.
   Nonzero pages still travel over the peer connection even if a saved memory
   version contains the same bytes. Block host termination on this wait for every
   VM and on completion of every disk and SQLite hand-over. Do this before
   sending SIGTERM to the source daemon. Resume alone is insufficient.
   Until the wait succeeds, missing pages depend on the paused source. A lost source or
   prolonged peer outage can lose the running VM. A failed wait never authorizes
   resuming the old VM after cutover. Once the wait succeeds, call
   `EndMemoryPostCopy` on the source with its cell and the ticket, then stop it.
   The transferred pages remain volatile. Only an explicit memory save persists them.

To abort **before taking any disk and before starting the destination**, discard
the destination listener and cell, revoke the ticket with `EndMemoryPostCopy`,
reopen the released disks and resume the source. Retry a busy revoke while the
source remains paused. A new attempt needs a new ticket and a fresh target cell.

### Retiring a source host

The VM manager fences scheduling on the source first. Keep that fence across
daemon restarts. Inventory every running VM, its writable disks and its SQLite
cell. The daemon knows which memory backends are live. Only the manager knows
which disks belong to each VM. Drain any independent workloads and finish any
ephemeral hand-overs separately. Keep each destination stable until its
own VM finishes. Use peers in the same site and bucket with mTLS. Setting
`insecure_disable_mtls` exposes live data and capabilities to the network.

The manager limits how many VMs migrate at once. For example, on a host with
1,000 VMs and four slots, start four moves. Whenever one finishes, stop its
source VM and start the next move immediately. A stalled VM occupies only
its own slot. Keep queued VMs running. Each slot covers pre-copy through
RAM completion, so the limit also bounds the number of paused sources.
Choose the limit for the available network, disk and memory capacity.

For **each VM**, use the following sequence with storage 10 on all home buckets.

1. Record one `CellHandover` plan in the manager's durable inventory. Set
   `source_memory_cell` to the ID of this VM's memory cell. Include only
   this VM's writable disks and SQLite cells. No two plans may claim the
   same cell. Use a fresh secret of 32 random bytes, one tenant, and 1–64
   disk and SQLite cells in increasing ID order. Include each current
   placement token and a strictly higher target token. For WAL cells
   supply the destination disk's WAL UUID from `ListDisks`
   as 16 bytes. Leave it empty for Ordered. Keep secrets, tickets, and receipts
   out of logs. Give the plan to exactly one destination.
2. **While the VM is running**, call `AllowCellPreCopy` on the source with
   that plan. Leave `committed` and `writer_epoch` zero for now. Call
   `PreCopyCellHandover` on the destination with the same plan, the source
   peer address, `max_rounds` (1–16) and `stop_below_bytes`. Each round makes
   ordered commits local, then copies new or changed 1 MiB chunks directly
   from the source. The VM and SQLite can keep writing. The source remains
   the sole writer and its normal uploads continue.

   A round stops the loop if its new payload is at most the threshold.
   `transferred_bytes` counts all payload sent in the call. Compare
   `last_round_bytes` and `reused_bytes` to decide whether to pause, run more
   rounds or defer the move. Wait for the call to finish before pausing.
   Pre-copy is optional. Skipping it means sending the full local tail during
   the pause.
3. Prepare fresh memory, pause, capture state with `post_copy` and start the
   RAM export as above. Stop writes to SQLite. **Before releasing each open
   cell**, call `QuiesceCellHandover` on the source with its tenant, ID and
   current token. Put both `committed` and `writer_epoch` in its plan
   entry. Use zeros only for a cell that was already closed. If the writer
   has yet to acquire the cell, retry `EAGAIN` before release. The barrier
   makes the last commit local and lets close skip waiting for upload.
   Release disks with `PATCH /cladefs/{id}` and close SQLite. Even on
   cancellation, close and reopen quiesced cells before allowing writes again.
4. Save the final plan durably, then pass the RAM ticket and plan to
   `StartCellHandover` on the source. It checks that the ticket belongs to
   the plan's memory cell before reserving the group, then returns
   file digests in plan order. The closed log must reach at least the
   quiesced commit. A change of writer invalidates the plan even if the
   placement token stayed the same and all commits uploaded. Save the
   digests with the plan. Keep the source paused and its memory export live.
5. Send that plan, the digests and the source peer address to
   `ReceiveCellHandover` on the destination. The receiver asks for chunks it lacks or whose
   contents changed, including writes captured at the pause. It removes
   files that disappeared during upload, verifies the entire reconstructed
   directory against each closed source digest and syncs it to disk. It publishes
   acceptance once for the group, installs all directories, then settles the
   placements and WAL identities. The source WAL remains authoritative until
   acceptance. The destination holds a durable copy by then. No `SyncCell` or
   `CreateCell` is needed for those disks. Existing bucket data stays in the
   bucket. The hosts skip spare logs and temporary frames. A segment
   still needed by local recovery can overlap data already uploaded.
   The receive response reports transferred and reused payload for this
   attempt. An already completed retry returns the receipt and zero bytes.
6. Save the receipt from `ReceiveCellHandover`. Set up `ServePostCopyMemory`,
   load the captured state and resume on the destination as above. Wait
   for `WaitMemoryPostCopy` and retain its receiver ID.
7. Save a `FinishVmMigrationRequest` with the plan, RAM ticket, receiver ID,
   installation receipt and destination peer.
   Call **`FinishVmMigration` on the source**. It checks the live receiver,
   installed cells and settled placements, then revokes only this VM's export.
   Skip `EndMemoryPostCopy` on this path. Retry the same request on reply
   loss or while a read is in flight. After success, record completion and
   stop this paused source VM. Other VMs can still be running or copying.

After all source VMs have exited, call **`FinishHostMigration`** on the
source with the RAM tickets from the entire inventory, once each in any
order. The daemon checks the tickets against its completed moves, requires
no live memory backends or active exports and closes admission under the
same lock as registration. It does no peer or bucket I/O. Only success
permits shutting down the source daemon. Retry while the last backend
unregisters. Keep the manager's inventory across restarts. A source daemon
restart loses volatile RAM, tickets and completion records. A fresh daemon
cannot certify a previous drain, even if it has no live VMs.

**To cancel while the VM is still running**, stop scheduling rounds and call
`CancelCellPreCopy` on the source and then the destination with the original
plan. This revokes the grant and discards staging without changing the bucket
head. Live grants and temporary files expire after `[peers].migration_idle_secs`
of inactivity (five minutes by default) or a daemon restart. Repeat pre-copy
with a fresh grant before pausing if staging was lost. Use the same secret,
cell list, tokens and target WALs when filling in the writer barriers.

If a receive times out or the destination restarts, retry the same receive
with the original plan and digests before opening any cells. After acceptance
the destination can finish installation from its own disk. To cancel before
acceptance, stop the destination attempt, call `AbortCellHandover` on the
source and retry a lost reply with the same plan. Once that succeeds, call
`AbortCellHandover` on the destination to remove staged files. Revoke the RAM
export, reopen the source cells and resume. Use a fresh plan for another move.
An accepted group cannot roll back. If the outcome is ambiguous, leave the
source paused. Never force-drop the WAL to unblock migration.

The bucket must be reachable for metadata operations. The pause includes
reading and hashing the local files, sending changed chunks, checking and
syncing the destination and switching ownership. A large final write burst,
dirty guest pages first committed at pause, or lost staging can make this
expensive. The previous round's byte count is only an estimate.
RAM transfer continues after resume, so losing the source before the last
page arrives can lose the running VM. No bound on either interval has been
established. A normal stop discards live RAM unless you explicitly save it.
With `persistent=false`, both disk and memory are local. Use the existing
ephemeral hand-over for supported forks.

## Host and remote storage interfaces

These interfaces serve different kinds of data. The former Fxfs file-tree mount and its
Mount service are retired. The Linux FUSE disk files below remain available.

### 1. Disk cells as files (FUSE, `[fuse]`)

On Linux hosts (including containers without kernel block devices), set
`[fuse].mountpoint` in `cladefs.toml` to expose every local `CELL_KIND_DISK` cell as:

```text
<mountpoint>/<TENANT>/<CELL>/volume.img   the cell's disk image (its capacity in bytes)
<mountpoint>/<TENANT>/<CELL>/cell.json    tenant, cell, kind, capacity, committed, uploaded,
                                          placement_token, ephemeral, writer, writable
```

- Opening `volume.img` opens the cell as its writer (`EBUSY` while a VM or another writer holds it;
  additional read-only opens share it). `fsync(2)` waits for `[fuse].fsync` (`"local"` default, or
  `"uploaded"` to wait for bucket acknowledgement on bucket-backed cells). Ephemeral cells
  have no uploader. Use `"local"` for them. Hole punching (`fstrim` / loop discard) frees blocks.
  Closing the last open fd (detaching the loop device) closes the cell and uploads behind.
  `ResizeCell` fails with `EBUSY` while open.
- Ownership and mode are set uniformly via `[fuse].uid`, `gid`, `mode` (octal, default `"0644"`),
  and `allow_other` (requires `user_allow_other` in `/etc/fuse.conf` if non-root, and dropping
  `NoNewPrivileges` in systemd).

### 2. Remote 9P2000.L and NFSv4 exports (`[serve_9p]`, `[serve_nfs]`)

Expose a `CELL_KIND_DISK` cell (live writable, live read-only, or an immutable version)
over 9P2000.L (`Serve9p` / `Stop9p` / `List9pExports`) or NFSv4
(`ServeNfs` / `StopNfs` / `ListNfsExports`) through sandboxed in-process `unkernel` Wasm/Linux
workers sharing the daemon's DAX page cache. Configure `[serve_9p]` / `[serve_nfs]` (`enabled =
true`, `listen`, optional mTLS `tls_dir`, guest binary, `kernel`/`initrd`, `max_connections`,
`threads`). Helper CLI commands: `cladefsctl serve-9p|stop-9p|list-9p|mount-9p` and
`serve-nfs|stop-nfs|list-nfs|mount-nfs`.

A named version is always read-only (requires bucket ratchet `storage >= 8`,
else `ENOTSUP`). Mounts, 9P and NFS exports share one
[version reader](design/version-readers.md) per host backed by an expiring
`ReaderPin` refreshed in the background. Dropping the name prevents new
opens; existing readers can still fetch untouched blocks while their pin
lease remains live, and halt with `ESTALE` if the bucket is unreachable past
the 9-minute local lease deadline. Closing the last reader deletes the pin,
and `cladefs-gc` automatically reaps orphaned pins after 10 minutes on crash
(no reader journal or `DecommissionHost` is required).

### 4. SQLite loadable extension (`libsqlite_cladefs_ext.so`)

Build with `bazel build //crates/sqlite_cladefs_ext`. Any host program can load it into SQLite
(Linux, SQLite >= 3.21; requires `/dev/userfaultfd` access and same build as `cladefsd`, as the
intra-build wire is unfrozen and mismatches fail with `EPROTONOSUPPORT`):

- **Capability grants:** call `sqlite_cladefs_grant(socket, "TENANT/CELL", name, len)`
  (`crates/sqlite_cladefs_ext/include/sqlite_cladefs.h`) to mint a random 128-bit (26 base-32
  char) capability name, then open `file:NAME?vfs=cladefs`. SQL cannot guess or forge names
  (`ATTACH` / `VACUUM INTO` to arbitrary cells opens nothing); `sqlite_cladefs_revoke(name)`
  prevents future opens. Only `CELL_KIND_SQLITE` cells are permitted; SQLite WAL journal mode is
  refused (rollback journals live in memory because every transaction commits atomically as one
  extent-store flush).
- **Writer opens:** while open, the process is the cell's writer (`EBUSY` to other writers);
  connections in the same process share one open cell (set `SetConnMaxIdleTime(0)` to avoid
  remapping the window). Closing is local — always call `SyncCell` after the last close before
  moving the cell to another host.
- **Placement-free read-only opens (requires bucket ratchet `storage >= 8`, else `ENOTSUP`):**
  call `sqlite_cladefs_grant_readonly(socket, cell, name, len)` and open
  `file:NAME?vfs=cladefs&mode=ro`. Requires no `CreateCell`, no `PlaceCell`, no fencing token, no
  local cell directory, and no write to `<C>head`; any number of hosts can read concurrently while
  a writer keeps writing. Any write statement fails with `SQLITE_READONLY`. Each open snapshots the
  latest **uploaded** bucket state (reopen after closing the last connection to see newer commits;
  call `SyncCell` on the writer if you need to observe a specific commit). While open, `cladefsd`
  maintains an expiring GC pin (`<C>refs/<at>/reader-pins/<run>`, 10-minute bucket-clock TTL,
  refreshed every ~3m20s, deleted on close). If refresh cannot be confirmed within the 9-minute
  safety deadline or the pin is reaped, the daemon halts that open (`ESTALE`); close and reopen.

## Limits and sizing

- **Forks of a live cell:** forking a cell without a `version` commits on that cell, so only its
  writer host can do it. To fork concurrently across hosts, make a version first.
- **Linux VM memory and cgroups.** The VM process's cgroup accounts for private DAX pages
  until reclaimed, including clean private pages retained across flushes.
  Size each VM's cgroup for guest RAM + private pages together, leave `memory.swap.max` non-zero
  (e.g. `max`) so `cladefsd`'s memory governor can proactively swap cold anonymous RAM into zram
  under pressure.
- **Free page reporting: not always on.** With Firecracker's virtio-balloon
  `free_page_reporting`, the guest reports the memory it frees about 2 s later and Firecracker
  discards it, so the guest's next touch of each page faults on the host (about 22 µs, against
  about 2 µs for a fault the guest takes alone). A guest that frees and reuses memory, such as
  one running builds, pays that on every reuse: one deployment measured 38–40 s, against 4–7 s
  with reporting off, to touch 6 GiB on a 16 GiB guest. It is untested in cladefs (no
  measurement in `profiles/`, board 18689), and a DAX guest keeps file data out of its page cache,
  so what it could give back is mostly memory its workload allocates and frees. Leave reporting
  off, or keep it paused while the VM works: cladefs's guest kernel (its patch 0021) pauses it
  when booted with `page_reporting.page_reporting_order=11`, and writing `9` to
  `/sys/module/page_reporting/parameters/page_reporting_order` in the guest when the VM goes
  idle reports its free 2 MiB blocks at once (`11` again before work resumes). A kernel without
  the patch refuses `11` and keeps reporting on. machined's `balloon` still turns reporting on
  for good. Never use `free_page_hinting`: a hinting round can lose a guest's write (Firecracker's
  `docs/ballooning.md`).
- **Linux disk windows.** The memory backend uses `[memory].disk_private_bytes` for reclaim.
  The extent device's `dax_private_max_bytes` field does not set this target.
- **Apple Silicon disk windows.** libmachine uses the extent device's own `dax_window_size`
  and `F_DAX`. For a disk, `dax_private_max_bytes` defaults to the whole window. An explicit
  limit must cover at least one host page, be page-aligned and fit the window.
- **Per-extent daemon memory:** `cladefsd` holds ~220–470 bytes of heap per extent (own + inherited)
  for each open cell. Check `StatCell`'s `own_extents` and `inherited_extents` (`cladefsctl stat`)
  before sizing high-density fork hosts. Note that `StatCell` on a closed cell opens it to read its
  metadata.
- **gRPC answer size limit (64 MiB):** `control::MAX_MESSAGE_BYTES` caps control responses at 64
  MiB (`RESOURCE_EXHAUSTED` / `EMSGSIZE`). For large hosts, pass `--leave-out histograms|guests|vms`
  to `GetStats`, call `StatCell` individually instead of `ListCells`, drop old versions
  (`ListVersions`), or decommission dead ephemeral hosts (`ListEphemeralHosts`).

## How a VM process exits

Firecracker exit statuses (`vendor/firecracker/src/vmm/src/lib.rs`, `FcExitCode`):

| Status | Name | Whose it is |
|---|---|---|
| 0 | `Ok` | Guest shut down or reset. |
| 1 | `GenericError` | VMM failure not listed below. |
| 2 | `UnexpectedError` | VMM bug (unreachable if logic is sound). |
| 148 | `BadSyscall` | VMM bug or compromised VMM: seccomp stopped a syscall. |
| 149–151, 154–156 | `SIGBUS`, `SIGSEGV`, `SIGXFSZ`, `SIGXCPU`, `SIGPIPE`, `SIGHUP` | Caught fatal signal (bug or host resource limit). |
| 152, 153 | `BadConfiguration`, `ArgParsing` | Invalid VM configuration or CLI arguments. |
| 157 | `SIGILL` | VMM bug or CPU feature mismatch. |
| 158 | `CladefsdLost` | Storage: `cladefsd` disconnected or exited; committed data stands per the cell's fsync level. |
| 160 | `MemoryBackendLost` | Storage/memory: the `Mappings` memory backend disconnected or failed a mapping; guest memory faults can no longer be served. |
| Killed by `SIGABRT` | Panic | VMM bug (Firecracker panics abort). |

*(In `libmachine` / macOS HVF VMs, an unrecoverable DAX window fault or write past `private_max`
surfaces as `libmachine::Error::AccessRefused`.)*

---

# Part IV: Operations, Observability & Upgrades

## Observing the daemon

### Metrics and z-pages

`[telemetry].metrics = "HOST:PORT"` serves Prometheus metrics at `/metrics` and, unless separated
by `[telemetry].zpages`, operator z-pages under `/z/` (`/z/pprof/profile?seconds=N`,
`/z/pprof/flamegraph?seconds=N`, `/z/log`). Separate them so scrapers cannot profile the daemon or
change its log level:

| `[telemetry].zpages` | `/metrics` | `/z/` |
|---|---|---|
| unset | on `[telemetry].metrics` | on `[telemetry].metrics` too |
| `"off"` | on `[telemetry].metrics` | disabled |
| `"HOST:PORT"` | on `[telemetry].metrics` alone | on `[telemetry].zpages` alone |

Bind both to localhost or an operator-only network. Only one CPU profile runs at a time (`409
Conflict` while one is active); hanging up cancels the profile.

**Metric conventions (`crates/cladefsd/src/metrics.rs`):**

- Per-cell families (`cladefsd_vm_*`, `cladefsd_vm_build_info`, `cladefsd_upload_*`,
  `cladefsd_cell_disk_*`) label cells uniformly as `cell="TENANT/CELL"` in Crockford base 32 so
  they join cleanly. Because forks come and go, aggregate them with `sum without (cell)` or
  recording rules rather than retaining high-cardinality series. No family is per connection, and
  unknown gRPC methods collapse to `method="unknown"`.
- `cladefsd_process_*` gauges are sampled on every scrape from boot; object-storage and part-cache
  families report 0 until a cell opens them.

Key metric families present from boot:

| Family | What |
|---|---|
| `cladefsd_grpc_server_calls_total`, `_errors_total`, `_duration_seconds` | Control (`cladefs.cladefsd.v1.Cladefsd`) and peer (`cladefs.peer.v1.Peer`) gRPC calls, errors (including drain `UNAVAILABLE`), and full-lifecycle durations by `service` and `method`. |
| `cladefsd_grpc_client_calls_total`, `_errors_total`, `_duration_seconds` | Outbound peer gRPC calls (parts, migrations). |
| `cladefsd_migrations{state}`, `cladefsd_migrations_total{outcome}`, `cladefsd_migration_rounds_total`, `cladefsd_migration_sent_bytes_total`, `cladefsd_migration_taken_bytes_total`, `cladefsd_migrations_taken_given_up_total` | In-flight ephemeral migrations (`preparing`, `moving`, `taking`), outcomes (`prepared`, `aborted`, `accepted`, `refused`, `given_up`), rounds, bytes transferred, and timed-out/aborted incoming migrations (`[peers].migration_idle_secs`). |
| `cladefsd_page_cache_bytes`, `_dirty_bytes`, `_writeback_bytes`, `_stuck_bytes`, `_limit_bytes`, `_dirty_limit_bytes`, `_flush_stalls_total`, `_flush_stalled_seconds_total`, `_flusher_died` | Cell page cache residency, dirty/writeback/stuck bytes, limits, writer stalls, and flusher health. |
| `cladefsd_memory_full`, `_pressure`, `_thrashing`, `_full_entered_total`, `_refaults_total`, `_refaults_per_second`, `_floor_bytes`, `_target_bytes`, `_psi_some_avg10_bps`, `_psi_full_avg10_bps`, `_kernel_cold_harvested_bytes_total`, `cladefsd_vm_reclaim_bytes_total`, `_attempts_total`, `_errors_total` | Memory governor state, floor/target, PSI (basis points), refaults, `cachestat(2)` cold-slab harvests, and proactive VM `memory.reclaim` activity (also returned by `GetStats`). |
| `cladefsd_host_disk_*_bytes{device}`, `cladefsd_host_disk_pressure`, `_cap_bytes`, `_cache_cap_bytes`, `_state`, `_placement`, `cladefsd_part_cache_shard_state` | Per-disk (`MAJOR:MINOR`) size, free, headroom, allowance, cells/unframed/reserved/pledged/cache/spare/other bytes, pressure, caps, health state, placement mode, and part-cache shard health. |
| `cladefsd_wal_info`, `cladefsd_wal_used_bytes`, `_max_bytes`, `cladefsd_wal_device_size_bytes`, `_free_bytes` | POSIX WAL identity (`wal_id`), live usage, configured soft cap, and backing volume size/free space. |
| `cladefsd_otel_spans_exported_total`, `_dropped_total`, `_failed_total` | OTLP span export counters (enable via `[telemetry].otlp = true`; see [`docs/tracing.md`](tracing.md)). |

### Logging and signals

Logs go to stderr, configured via `[telemetry].log_format` (`"text"` default, or `"json"`) and
`[telemetry].log_level` (default `"info"`). Text records start with RFC 3339 UTC timestamps, escape
control characters, and include `trace_id`/`span_id` inside spans. Change log levels live without
restarting:

```sh
curl -X POST 'http://ZPAGES/z/log?level=info,bucket_cell::object_bucket=debug'
curl http://ZPAGES/z/log            # inspect current filter
curl -X POST http://ZPAGES/z/log    # reset to startup filter
```

**Signals:**

- `SIGTERM`, `SIGINT`, `SIGHUP`: initiate a clean drain within `[daemon].drain_secs` (default 60 s)
  and exit. A second signal during drain is ignored.
- `SIGQUIT` (Linux): dumps every thread's stack to the log via `eu-stack` (bounded to 30 s).
- `SIGKILL`: terminates immediately (unclean; VMs exit 158/160).

## Prometheus alerts

[`docs/examples/cladefsd-alerts.yml`](examples/cladefsd-alerts.yml) provides ready-to-use rules for
the `cladefsd` scrape job, validated in CI by `scripts/check-alerts.sh` (`promtool`) and
`scripts/tests/test_ops_examples.py`:

| Alert | Severity | When |
|---|---|---|
| `CladefsdDown` | critical | Scrape fails for 1m: the host's VMs have exited 158. |
| `CladefsdRestarted` | warning | `cladefsd_process_cpu_seconds_total` reset in 15m: daemon restarted and VMs exited 158. |
| `CladefsdCommitsStalled` | critical | `cladefsd_upload_stalls_total` increased in 5m: guest syncs are stalling at the upload lag bound. |
| `CladefsdUploadsBehind` | warning | `cladefsd_upload_oldest_pending_seconds > 60` for 5m. |
| `CladefsdBucketFailing` | warning | `cladefsd_object_storage_failures_total` rising for 10m. |
| `CladefsdMemoryExhausted` | critical | `cladefsd_memory_exhausted_arenas > 0` for 5m: reads failing with `ENOMEM`. |
| `CladefsdMemoryLeaked` | warning | `cladefsd_memory_leaked_bytes > 0`: daemon bug. |
| `CladefsdMemoryThrashing` | warning | `cladefsd_memory_thrashing == 1` for 5m: DAX extent cache refault-thrashing under pressure. |
| `CladefsdVmReclaimFailing` | warning | `cladefsd_vm_reclaim_errors_total` rising for 10m: proactive VM `memory.reclaim` failing. |
| `CladefsdHeapOverBudget` | warning | `cladefsd_process_anon_over_budget_total` increased in 15m: heap exceeded budget. |
| `CladefsdVmProcessesWedged` | warning | `cladefsd_vm_processes_wedged > 0` for 15m: killed VM processes have not exited. |
| `CladefsdDiskPressure` | warning | `cladefsd_host_disk_pressure == 1` for 10m: uploads urged, tenants held to weighted shares. |
| `CladefsdDiskFull` | critical | `cladefsd_host_disk_free_bytes < cladefsd_host_disk_headroom_bytes` for 5m: writes risk `ENOSPC`. |
| `CladefsdWalSpaceLow` | warning | POSIX WAL volume under 20% free for 5m. |
| `CladefsdWalSpaceCritical` | critical | POSIX WAL volume under 10% free for 2m: `FSYNC_LEVEL_WAL` commits risk `ENOSPC`. |
| `CladefsdUnqualifiedBuild` | warning | `cladefsd_build_info` reports a `-dirty` or `unknown` commit. |
| `CladefsdBuildsDiffer` | warning | Hosts run more than one `cladefsd_build_info{commit}` for 24h (incomplete rollout). |

## `cladefsctl`: the control API from a shell

`cladefsctl` connects to `cladefsd` via `--socket PATH`, `--config PATH` (or `CLADEFS_CONFIG`), or
`CLADEFSD_GRPC`. Prefix any daemon command with `--timeout SECONDS` (or `[ctl].timeout_secs` /
`CLADEFSCTL_TIMEOUT`) to bound connection + RPC latency (fails with `ETIMEDOUT`; the daemon still
finishes the operation in the background). No default timeout is applied because `sync`, `import`,
and `fork` can take minutes.

Every tenant and cell ID is in Crockford base 32 (`TENANT/CELL`). Commands that accept `--json`
emit a single JSON object; otherwise `name value` lines.

| Category | Commands |
|---|---|
| Cell lifecycle | `create [--tenant T] [--kind disk\|sqlite\|memory] [--fsync ordered\|wal] CAP`, `take [--kind ...] [--fsync ordered\|wal] [--force-drop-wal] CAP T/C [TOKEN]`, `place T/C TOKEN`, `sync T/C`, `resize T/C CAP`, `delete T/C`, `drop T/C`, `public T/C`, `stat [--json] T/C` |
| Images & versions | `import [--fs xfs\|ext4\|raw] [--version] [--ephemeral] [--tenant T] CAP IMAGE [REF]`, `import-memory [--version] [--tenant T] FILE`, `fork [--tenant T] T/C`, `fork-version [--ephemeral] [--tenant T] T/C VER`, `version T/C`, `versions T/C`, `drop-versions T/C VER...`, `share T/C VER`, `unshare T/C VER` |
| Host & tenant inspection/limits | `stats [--json] [--wait S] [--leave-out histograms\|guests\|vms]...`, `cells [--json]`, `counters [--json]`, `disks [--json]`, `set-disk ID [--cap ...] [--cache-cap ...] [--headroom ...] [--dirty-budget ...] [--placement read_write\|drain\|read_only]`, `memory-limit [--tenant T] BYTES\|none`, `memory-weight T WEIGHT`, `in-flight [--tenant T] BYTES\|default`, `shrink-memory [--tenant T] TARGET`, `disk-limit [--tenant T] BYTES\|none`, `disk-weight T WEIGHT`, `tenant-disk [--tenant T] [--json]` |
| Tenants, peers & KMS | `grant T [UID [GID]]`, `revoke T`, `set-peers [--bucket URL] [ADDR...]`, `kms reload`, `shred-cell [--bucket URL] T/C`, `forget-tenant-keys T`, `shred-tenant [--bucket URL] T` |
| Ephemeral cells | `migrate-ephemeral T/C PEER`, `hand-over-ephemeral T/C`, `wait-ephemeral-hand-over [--migration ID] T/C`, `abort-ephemeral-migration T/C`, `prepare-promote-ephemeral [--token N] T/C`, `promote-ephemeral [--token N] T/C`, `abort-promote-ephemeral T/C`, `ephemeral-hosts`, `decommission-host [--none-ok] INCARNATION` |
| Mounts & exports | `serve-9p [--ro] [--listen ADDR] T/C [VER]`, `stop-9p [--force] T/C [VER]`, `list-9p [--json]`, `mount-9p ...`, `serve-nfs [--ro] [--listen ADDR] T/C [VER]`, `stop-nfs [--force] T/C [VER]`, `list-nfs [--json]`, `mount-nfs ...` |
| Bucket admin (no daemon required) | `format-bucket URL [DETAILS]`, `add-bucket ROOT URL [DETAILS]`, `buckets URL`, `formats URL`, `ratchet URL [--storage N]` |

## Explaining collection

Live cell writers delete their own dead data objects (segments, own extents, checkpoints, and
superseded per-epoch states) inline during checkpoint rounds and clear predecessor leftovers after
a take by default (`[bucket].inline_cleanup = true`; set `inline_cleanup = false` under `[bucket]`
to defer all deletion to the collector). `cladefs-gc` sweeps continue on their 6-hour cadence as a
backstop for deleted cells, unmounted bases, expired reader pins, retired references, and any
dead candidates exceeding a writer's in-memory tracking cap.

Run against the cell's home bucket with bucket operator read credentials. Cell IDs use
Crockford base 32. Copy the hexadecimal ID of an uploaded version from `cladefsctl versions`.

```sh
cladefs-gc URL --explain 1/2f
cladefs-gc URL --explain 1/2f --drop-version a
```

Both commands are read-only. The second models removing just the name `a`. Neither command
contacts the writer, takes a collector lease, writes a probe or reader pin, starts a mirror, or sweeps.
Each prints one JSON object. To find what keeps a segment, look up its key under `objects`.

- `data` names the states with live extents there. `recovery` shows which states need the object
  for recovery. `evidence_for` identifies a boot recording’s head or named origin. A writer may still publish an object marked `in_flight`.
- Match a source such as `{"origin":7}` to `states` for all version names at that segment and to
  `references` with the selected cell as `parent` and `at` equal to 7. Follow `child` to its
  references for nested forks. Even a deleted child can retain its parent through a grandchild.
  A standing reference keeps the whole origin regardless of what its child has since freed.
- An expired reader pin no longer counts. A decommissioned host's reference or a reference
  marked retired still keeps the origin during the pass that retires it. A mirror hold keeps
  the original until the copy's collector releases it. Another tenant's child is shown as
  `other tenant` and its descendants are omitted. Another tenant's recording has a null key.
- `capacity_bytes` is the configured limit when recorded. `logical_bytes` sums live extent lengths,
  including `inherited_logical_bytes`, without charging sparse holes. The physical totals cover
  this cell's own objects once each. Inherited objects belong to their ancestors' passes and
  mirror copies to their own buckets.

In `drop`, `reclaimable_bytes` sums the stored sizes of objects newly marked `reclaimable`,
including checkpoints and read evidence. `already_collectible` objects would go anyway.
Publishing a drop can supersede a writer state (`replaced_state`), whose replacement also
costs space. Neither contributes to the savings. `shared_physical_bytes` counts objects
that still contain live extents. `recovery_only_physical_bytes` counts the version’s data
objects kept solely for replay. Another name for the same origin can keep all the data
(`origin_kept` is true).

A segment with even one surviving extent stays whole. `compaction_logical_bytes` is the
newly dead payload in those segments. Only a writer relocating the surviving extents can
make that space collectible while they live. `recovery_only_logical_bytes` needs a later
checkpoint instead. These logical counts cannot predict compressed sizes or be added to
physical savings.

The estimate assumes one unrestricted pass at the observed roots. There is no atomic snapshot
across listings or buckets. Concurrent uploads, expiry, subsequent retirements and local changes
can alter the result. The command fails without an estimate on a detected change to the
cell's listing, an unsettled take, a missing version, a required read failure, more than 4096
cells in the visible fork traversal, or a read phase exceeding two minutes. Retry at a quiet
cut. Detailed recovery reads more checkpoint data than a normal dry run.

## Upgrading and rolling back a host

### Why a drain

**Each VM must stay connected to the same `cladefsd` process it started with.** That process
owns the VM's shared memory, open cells and connections. The VM cannot reconnect after a
restart, even if the new process uses the same binary and socket path.

Migrate or stop every VM before restarting or upgrading `cladefsd`. If the daemon exits
unexpectedly, connected Firecracker processes exit with `158` (`CladefsdLost`) or `160`
(`MemoryBackendLost`). Start new VM processes from their cells or snapshots after recovery.

### Frozen formats and storage-version ratchets

Every persistent on-disk and bucket format family is **frozen** under `formats/<family>/`:

- **Old versions stay readable indefinitely, and `storage_versions` is checked at open:** every
  later build reads every version from each family's frozen `oldest` through `current`
  (`oldest..=current`, with `storage` `6..=11`), converting on read without in-place rewrites. When
  opening a bucket for cells (readers and writers alike), every build also checks `metadata.json`'s
  `storage_versions` against `OLDEST_STORAGE..=CURRENT_STORAGE` and refuses hard
  (`UnreadableStorageVersions`) if any listed version is outside its readable range.
  `cladefsctl formats`, `cladefsctl buckets`, and `cladefsctl ratchet` keep working so operators
  can inspect why a bucket was refused.
- **New versions wait for the ratchet, with a two-version write floor (`CURRENT_STORAGE - 1..=CURRENT_STORAGE`):**
  each bucket stores a monotonic ratchet in its `metadata.json` (`storage` version `6..=11`, the
  frozen retired `fxfs` 66, and `storage_versions`: every storage version the bucket may hold
  objects of, shown by `cladefsctl formats`). Buckets gated below `storage` 6 or lacking gates
  while non-empty are refused hard (`IncompatibleGate`). A build writes only `CURRENT_STORAGE` and
  `CURRENT_STORAGE - 1` (`10..=11` in this build), which supports rolling upgrades and one-step
  rollbacks while mixed old and new hosts interoperate. Any writer (`cladefsd` boot for its home
  and registry buckets, `cladefs-gc` write commands, `cladefsctl` writing commands, mirrors)
  refuses hard to write to a readable bucket ratcheted below the floor (`6..=9`):
  ```text
  bucket storage version 9 is below this build's write floor (10..=11); run `cladefsctl ratchet` to raise it
  ```
  Read-only paths (`cladefs-gc --dry-run` / `--explain` / `--cells` / `--usage`, version readers)
  and `cladefsctl ratchet` still work on buckets in `6..=9`. Upgrading a bucket across more than
  one storage version takes a two-step path: either step through the last build that writes each
  version in turn, or stop older writers and run `cladefsctl ratchet` first (or boot with
  `[bucket] ratchet = "latest"`).
- **Ratcheting forward:** once **all** hosts and `cladefs-gc` run the new build and you no longer
  need to roll back past the format boundary, advance the bucket's ratchet explicitly:
  ```sh
  cladefsctl formats s3://ROOT             # inspect current gated version vs build read/write ranges
  cladefsctl ratchet s3://ROOT             # advance storage to this build's latest (or --storage N)
  ```
  Ratchets are strictly monotonic (cannot be lowered). Requesting a feature gated on a higher
  storage version before ratcheting fails hard with `ENOTSUP` / format-gated error.
- **`metadata.json` replaces `formats` (one-way):** the bucket's gates used to live in a text
  `formats` object that refused any field it didn't know. The first daemon, `format-bucket`,
  `add-bucket`, or `cladefsctl ratchet` of a build with `metadata.json` to touch a bucket moves it:
  `formats` is rewritten as format gates v2, which every older build refuses by name, then
  `metadata.json` is written and read alone from then on. **Upgrade every host and `cladefs-gc`
  before the first new build touches a bucket**: older builds no longer open it afterwards.
- **Ratcheting at every boot (`[bucket] ratchet = "latest"`):** for environments that should
  always run the newest writers (staging, or before cladefs is in production), set
  ```toml
  [bucket]
  ratchet = "latest"   # default "manual": only `cladefsctl ratchet` advances the gates
  ```
  Each `cladefsd` then ratchets its home bucket to its build's latest `storage` at boot before
  checking the write floor or writing anything (raising a readable older bucket instead of refusing
  it), and logs the old and new `storage` when it
  does. It then spreads the gates to every other bucket of its registry, each checked to be the
  bucket recorded, as `cladefsctl ratchet` does, in the background: a member out of reach delays
  no boot and is retried until reached. Concurrent boots and `cladefsctl ratchet` race safely
  (compare-and-swap, never lowered). **Rollback is one-way:** once a bucket is ratcheted, hosts and
  `cladefs-gc` on an older build fail hard on it, so a rollback must stay on a build that reads the
  new version. Leave it unset in production until every host runs the new build.

**Current storage ratchet milestones (`crates/formats/src/gates.rs`):**

| `storage` | Bucket layout | Features ungated |
|---|---|---|
| 6 | 39 | Baseline supported profile: taking record + per-epoch states (`<C>e/<E>/state/<n>`), GET-acknowledged commits |
| 7 | 40 (+ local wal v1) | `FSYNC_LEVEL_WAL` (`[wal]` host-shared POSIX WAL, `Record::wal`) |
| 8 | 41 | `Kind::ReaderPin` expiring GC pins for placement-free read-only opens |
| 9 | 41 (+ cell dir v21) | In-place `Encryption::Sectors` local segments, authenticated local punch-tail journals |

**Format compatibility table (frozen vs. unfrozen):**

| Format | Versions (this build) | Compatibility & refusal behavior |
|---|---|---|
| VM process ↔ daemon wire (`cladefs_wire::VERSION`) | `42` (unfrozen, exact) | Upgrade `cladefsd`, Firecracker, and `libsqlite_cladefs_ext.so` together. A version mismatch fails `OPEN` with `EPROTONOSUPPORT`. |
| Virtio device protocol (`VIRTIO_EXTENT_VERSION`) | `10` (unfrozen, exact) | Guest `virtio_extent` driver and Firecracker must match, and restored snapshots must match the VMM's protocol version. |
| Bucket layout (`bucket_cell::layout::FORMAT`) | Frozen `39..=42` | Reads 39–42; writes version gated by `storage` ratchet (`39`–`42`, `storage` `6..=10`). Refuses `< 39` or `> 42` with `ENOTSUP`. |
| Format gates (`formats::gates::FORMAT`) | Frozen `1..=2` | Bucket `formats` object: v1 held the gates before `metadata.json`; v2 marks a bucket moved to it, refused by builds before the move. |
| Bucket metadata (`bucket_cell::metadata::FORMAT`) | Frozen `1..=1` | `metadata.json`: gates and `storage_versions`. Unknown fields are read past and kept; a field is added with no version bump. |
| Bucket events (`bucket_cell::events::FORMAT`) | Frozen `1..=1` | Global control-plane bucket events. |
| Cell directories (`local_cell::layout::FORMAT`) | Frozen `18..=21` | `store`, WAL slots, segment logs, local checkpoints (`18`–`21`). Refused with `ENOTSUP` outside range. |
| Cell records (`cladefs_core::cell_dir::FORMAT`) | Frozen `1..=1` | `ancestry` and migration markers in cell directories. |
| Local POSIX WAL (`local_cell::posix_wal::FORMAT`) | Frozen `1..=1` | Per-disk or shared WAL superblock and segments. Cell use requires `storage >= 7`. |
| Extent frames (`extent_frame::FORMAT`) | Frozen `3..=3` | Framed object trailers (`cladefs3`). |
| Block devices (`block_device::format::FORMAT`) | Frozen `2..=3` | Disk, SQLite, and memory cell B-trees (v3 journal ungated at `storage >= 4`). |
| KMS objects & wrapped keys (`extent_keys::kms`) | Frozen (`bucket` 1, `bucket wrapped` 2, `local`/`real`/`aws`/`openbao` 1) | Refused as unauthentic before calling external KMS if out of range. |
| Ephemeral host journal (`cladefs_core::ephemeral_host::FORMAT`) | Frozen `2..=2` | `[disk].ephemeral_journal` (`incarnation`, `cells/`, `accepted/`). Daemon refuses boot if out of range without deleting data. |
| Firecracker snapshot extent state (`virtio_extent::persist::FORMAT`) | Frozen `2..=3` | Snapshot extent device state (`2`–`3`; v3 adds ephemeral `CellSnapshot`). |
| Peer service (`peer.proto`, `cladefsd::peers`) | Advertises `oldest..=current` per family | `GetPart` is format-independent (raw bucket bytes verified against object tail). Ephemeral live migration (`MigrateEphemeralCell`) verifies the target reads the source's advertised `cell_directory`, `cell_records`, `extent_frame`, and `bucket_layout` versions (honoring the loaded storage ratchet), refusing with `ENOTSUP` before staging if incompatible. |

### Running two builds side by side

During a rolling upgrade, old and new hosts interoperate over `[peers]` (ensure matching mTLS CA or
matching `insecure_disable_mtls` on all hosts):

- `GetPart` works across builds transparently.
- Bucket-backed cells move freely between old and new hosts **as long as the bucket has not been
  ratcheted past what the old build supports** (and VMs restoring snapshots require matching
  `VIRTIO_EXTENT_VERSION`).
- Ephemeral live migration checks format compatibility automatically; if a migration is refused due
  to an incompatible format, either migrate ephemeral cells to a host of the same build or
  promote/stop them before draining.
- **Removed `[cas]` configuration and leftover `_cas/` objects:** the daemon's content-addressed
  blob store and action cache (`cladefs.cas.v1`) has been removed. Because `cladefsd` rejects
  unknown configuration sections at startup, remove any `[cas]` section from host TOML configs
  before upgrading (otherwise `cladefsd` fails at boot with `unknown field \`cas\``). Existing
  objects written under `_cas/` (or a custom configured prefix) are left untouched by `cladefsd`
  and `cladefs-gc` (the collector only visits `tenants/` and ephemeral host prefixes). To reclaim
  bucket storage once no host uses that prefix, delete it directly with your object-storage CLI or
  a bucket lifecycle expiration rule (e.g. `aws s3 rm --recursive s3://<bucket>/_cas/`,
  `gcloud storage rm --recursive gs://<bucket>/_cas/`, or `rclone purge`).

### Step-by-step host upgrade

1. **Cordon the host:** stop the scheduler from placing new VMs on it.
2. **Evacuate or stop VMs:** move VMs to another host (via live migration or snapshot/restore
   through the bucket) or stop them. Confirm `/metrics` reports `cladefsd_connections 0`.
3. **Stop `cladefsd` with `SIGTERM`:** the daemon executes its clean drain (`crates/cladefsd/src/drain.rs`)
   within `[daemon].drain_secs` (default 60 s):
   - health service reports `NOT_SERVING` (bounded to 1 s);
   - VM sockets, control API (`UNAVAILABLE`), remote exports (`Serve9p`/`ServeNfs`),
     and FUSE disk files stop accepting new work and flush/close;
   - any remaining VM connections are closed (VMs exit 158/160), in-flight requests and control
     calls finish, and open fork versions close.
   - under the default `[daemon].drain_mode = "bucket"` (ephemeral local NVMe hosts), every cell's
     uploader finishes uploading local commits to object storage, checkpoints if due, clears
     `Record::wal = None`, and stops.
   - under `[daemon].drain_mode = "wal"` (hosts with durable, reattachable EBS/PVC WAL volumes),
     `FSYNC_LEVEL_WAL` cells' accepted commits are synced to the POSIX WAL / local storage, their
     uploaders stop cleanly without waiting for object storage, `Record::wal` stays attached
     (fencing another host's take), remaining un-uploaded cells/bytes are logged, and each WAL
     closes cleanly releasing `wal.lock`. On restart, foreground opens adopt recovered cells
     cleanly without waiting for background cold uploads to finish. `FSYNC_LEVEL_ORDERED` cells
     have no `Record::wal` to fence another host's take, so they drain as under `"bucket"`:
     their uploaders finish uploading before the drain completes, and a bucket outage that
     outlasts `drain_secs` fails the drain (exit `1`).
     After a failed upload, keep the data directories and reopen the cell on the restarted
     daemon before allowing another host to take it. Once the bucket is reachable, opening
     the cell replays its locally flushed commits and resumes uploads. The startup drainer
     cannot claim an unfenced cell on its own. A different host taking the cell first can
     lose the unuploaded tail. An ordinary `Ordered` acknowledgement still does not guarantee
     that the commit reached local storage before a crash.
   - Clean completion logs `"drained in ...: every store closed"` and exits `0`. Timeout logs what
     remained and exits `1`.
4. **Install the new binaries in lockstep:** upgrade `cladefsd`, `cladefsctl`, `cladefs-gc`,
   `libsqlite_cladefs_ext.so` (if used), and Firecracker together from the same build commit
   using your deployment system. Boot new VMs with a matching guest driver.
5. **Start `cladefsd` and verify:** check health (`SERVING`) and `cladefsd_build_info{commit="..."} 1`
   on `/metrics`. Re-issue `Grant` for every tenant (grants do not persist across restarts).
6. **Uncordon the host** and migrate/schedule VMs back (`cladefsd_vm_build_info` confirms VMs are
   running on the new Firecracker build).
7. **Ratchet (cluster-wide, optional):** once **every** host and `cladefs-gc` runs the new build
   and `CladefsdBuildsDiffer` is clear, run `cladefsctl ratchet <BUCKET_URL>` to ungate new storage
   versions.

### Rolling back

- **Before ratcheting the bucket:** a rollback is the exact same drain procedure back to the
  previous build. Because new builds continue writing the bucket's gated `storage` version until
  ratcheted, the previous build reads everything cleanly.
- **After ratcheting the bucket:** rolling back to a build whose `CURRENT_STORAGE` is below the
  bucket's ratcheted `storage` version is refused at boot (`IncompatibleGate`). Only ratchet once
  the rollout is verified across the fleet.
