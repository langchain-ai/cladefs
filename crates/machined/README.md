# machined

The multi-VM server for CladeFS (board 13467): one process running many microVMs — **Firecracker**
on Linux (KVM) or **libmachine** (`crates/libmachine`, doc-30) on arm64 macOS (Hypervisor.framework)
— managed over `machined.v1.Machined` ([`proto/machined/v1/machined.proto`](proto/machined/v1/machined.proto)).
It embeds cladefs's extent daemon, one per process, shared by its machines (`libcladefs`, board
13471), and serves that daemon's `cladefs.cladefsd.v1.Cladefsd` (and its health service) on the
same endpoint, so that one endpoint manages both cells and machines. Every machine boots from a
`Kind::Disk` cell (board 13992): its `root`, XFS-DAX on `/dev/vext0` (`root=/dev/vext0
rootfstype=xfs rootflags=dax=always rw rootwait`); `CreateCell`, `ImportImage` and `ForkCell` of
the Cladefsd service make one, and a cell is one machine's at a time.

## Linux Firecracker density & lifecycle features

On Linux, `machined` spawns each Firecracker process (`--api-sock`, `--enable-pci`) inside an
isolated per-VM protection domain with zero wrapper helper processes per VM and enables the full
CladeFS high-density stack out of the box:

- **Per-VM process isolation (`--vm-uid-base`, default `100000`):** every Firecracker process runs
  under its own unique unprivileged `(uid, gid)` pair (distinct from `machined` and every sibling
  VM), `CLONE_NEWNS` + `pivot_root` + `umount2(MNT_DETACH)` root containing only its own staged
  sockets/devices/artifacts, `CLONE_NEWPID`, `CLONE_NEWIPC`, `CLONE_NEWUTS`, and `CLONE_NEWNET`,
  `PR_SET_NO_NEW_PRIVS`, `RLIMIT_CORE=0`, `PR_SET_PDEATHSIG(SIGKILL)`, cleared environment,
  and a cell-scoped `cladefsd` Unix socket (`0600`, owned by the VM's UID/GID). Fails hard if
  `machined` lacks root privileges rather than silently running unisolated.
- **Per-VM cgroup v2 leaf (`--cgroup-base`, default `/sys/fs/cgroup/machined-vms`):** places every
  Firecracker child into its own leaf cgroup v2 outside `machined`'s own cgroup with `+memory`
  enabled before `InstanceStart` / `/snapshot/load`, so `machined`'s embedded `cladefsd` TMO+zram
  governor automatically observes each VM's PSI and proactively compresses cold pages into zram.
- **XFS-DAX `F_DISK` + `Mappings` memory backend:** attaches the root cell via `PUT /cladefs/root`
  (`disk: true`, vsock `stream` on port `0x4658_0000`) paired with a backend-served `PUT /pmem/root`
  sized to the disk cell (or `root_dax_window_bytes`), backed by either a caller-supplied
  `memory_backend_socket` or an automatically managed host-local ephemeral `Kind::Memory` cell.
  The guest's RAM must hold what its `virtio_extent` driver pins for the windows at probe (about
  35 MiB a TiB) twice over (board 17376); a host whose KVM has no TDP MMU (`kvm.tdp_mmu`,
  `kvm_intel.ept`, `kvm_amd.npt`) takes at most 512 GiB of windows a VM, as does any guest
  that can see VMX or SVM, including on restore. The snapshot sidecar
  records the windows so a restore checks them before Firecracker loads it (board 17371).
- **Virtio-balloon (`balloon: true`):** configures `free_page_reporting: true`, `deflate_on_oom:
  true`, `stats_polling_interval_s: 0` (zero idle polling wakeups).
- **Zero-thread userspace networking (`Network`):** creates a point-to-point TAP interface per
  networked VM (no host bridge, no IP allocation, no nftables/iptables mutation) pumped by a single
  Tokio `AsyncFd` + `epoll` task running `machine_net` (`10.0.2.2/30`, gateway/DNS/loopback
  `10.0.2.1`, ordered `EgressRule` enforcement) — identical semantics to macOS and safe for
  restoring many VMs from a single snapshot without IP/MAC collisions.
- **Pause, snapshot, cold-park, live migration, and restore:** full support for `PauseMachine`,
  `ResumeMachine`, `SnapshotMachine` (persisting guest RAM directly into a `ServeMemory` memory
  cell or split flat file), `ReleaseMachineCells` / `ReopenMachineCells` (`PATCH /cladefs/root`),
  and `RestoreMachine`.
- **Nested KVM (Linux x86_64)** requires `nested_virtualization: true`, an empty `cpu_template`,
  and host KVM support. Root and extra DAX windows together may total at most 512 GiB,
  including windows inferred from cell capacities. Firecracker cannot save nested vCPU
  state, so machined refuses snapshots of these guests. Restores retain the recorded exposure.
- **Portable CPU templates (`MachineSpec.cpu_template`):** optional portable baselines (`"auto"`,
  `"x86-64-v3"`, `"x86-64-v2"`, `"armv8.0"`, plus Firecracker static templates `T2A`/`T2CL`/
  `T2S`/`T2`/`C3`/`V1N1`) applied via Firecracker `PUT /cpu-config` (or `PUT /machine-config`
  for static templates). When unset (`""`), host passthrough binds snapshots strictly to the
  source host's exact `vendor_id:cpu_family:model:stepping`. When set (e.g. `"auto"` ->
  `"x86-64-v3"` on x86_64), `cpu_fingerprint` records
  `linux-x86_64:vendor_id=<vendor>:template=<canonical_name>` (or
  `linux-aarch64:template=<canonical_name>`), enabling live migration across heterogeneous CPU
  generations of the same vendor (e.g. AMD Zen+ family 23 ↔ Zen 4 family 25 ↔ Zen 5 family 26).

## Running it

```sh
# Linux (Bazel)
bazel build //crates/machined:machined //vendor:firecracker
machined --images /var/lib/machined/images --state /run/machined \
    --firecracker bazel-bin/vendor/firecracker \
    --socket /run/machined.sock

# macOS (Cargo)
cargo build --release -p machined
machined --images /var/lib/machined/images --state /var/lib/machined/state \
    --socket /run/machined.sock
```

- `--images DIR`: where kernels and initramfses are. A machine's `Boot` names them relative to
  it; nothing outside it boots (no `..`, no absolute path, no symbolic link out of it).
- `--state DIR`: machined's own directory, made mode 0700: its machines' vsock sockets (and
  Firecracker API sockets/logs on Linux). Short: the vsock sockets' paths under it must fit a Unix
  socket's (about 100 bytes); machined refuses to start otherwise. What an earlier machined left
  there goes as it starts.
- `--helper PATH` (alias `--firecracker`): the VMM binary (`firecracker` on Linux, defaulting to
  beside `machined`, `PATH`, or `/usr/local/bin/firecracker`; `machined-vm` beside `machined` on
  macOS).
- `--cgroup-base PATH` (Linux only): base directory under `/sys/fs/cgroup` for per-VM cgroup v2
  leaves (defaults to `/sys/fs/cgroup/machined-vms`). Placement fails hard by default so VMs never
  silently run outside `cladefsd`'s TMO+zram governor; pass `--allow-ungoverned-cgroup` to opt out
  in unprivileged dev/test environments.
- `--vm-uid-base UID` (Linux only): base unprivileged UID/GID for per-VM isolated Firecracker
  processes (defaults to `100000`, allocating a unique `(uid, gid)` per live VM).
- Linux snapshots with backend-served `pmem` DAX require a caller-owned `memory_backend_socket`
  (`ServeMemory`); `SnapshotMachine` writes `<snapshot_path>.machined-meta.json` beside
  `snapshot_path` so `RestoreMachine` enforces matching `cpu_fingerprint` and network contracts
  before resuming any vCPU.
- **Portable CPU templates (`MachineSpec.cpu_template`, Linux Firecracker):** leave empty (`""`)
  for raw host-passthrough (strict `vendor_id:cpu_family:model:stepping` match on restore; on
  x86_64 by default a `PUT /cpu-config` clears only VMX and SVM, as a nested guest would make KVM allocate
  ~10 bytes of host memory a page of every DAX window outside every budget, board 17371), or set
  `"auto"` (`"x86-64-v3"` on x86_64, `"armv8.0"` on aarch64), `"x86-64-v3"`, `"x86-64-v2"`,
  `"armv8.0"`, or a Firecracker static template (`"T2A"`, `"T2CL"`, `"T2S"`, `"T2"`, `"C3"`,
  `"V1N1"`). Custom portable baselines apply via Firecracker's `PUT /cpu-config` (masking
  generation-specific CPUID leaves/features such as AVX-512, PCID, LA57, RDSEED, XSAVES/CET, and
  clamping address widths to 42-bit phys / 48-bit virt) and emit a template-scoped fingerprint
  (`linux-x86_64:vendor_id=<vendor>:template=<name>` or `linux-aarch64:template=<name>`). On
  `RestoreMachine`, `machined` verifies the target host's KVM supports that template and preserves
  the template fingerprint across multi-hop migrations; `vendor/firecracker` also skips unsupported
  zero-valued MSRs (e.g. `MSR_IA32_SPEC_CTRL` `0x48` and `MSR_IA32_XSS` `0xda0` saved as `0` on
  Zen 4/5 when restoring onto Zen+) while still failing hard on any non-zero unsupported MSR.
- `--cladefs-config FILE`: the daemon's configuration, cladefsd's TOML (`cladefsd --config`):
  its disks, bucket, KMS and memory budget. Unless given (or `--cladefs-socket` is given), one
  local disk in `<state>/cladefs` with a bucket of files there and a master key of its own
  (`<state>/cladefs/master.key`, made once): a developer's machine's. `<state>/cladefs` outlives
  machined's restarts, as cells do. Mutually exclusive with `--cladefs-socket`.
- `--cladefs-socket PATH`: connect as a secondary client to an already-running external `cladefsd`
  control gRPC Unix socket (such as `CladeFS.app`'s `~/.cladefs/cladefsd.sock`) instead of
  embedding `cladefsd`. Mutually exclusive with `--cladefs-config`. In this mode `machined.sock`
  serves `machined.v1.Machined` and its own `grpc.health.v1.Health` (callers dial `--cladefs-socket`
  directly for `Cladefsd` RPCs), attaches per-VM cell-scoped sockets via `Cladefsd.ServeVmCells`,
  refuses to start unless `--cladefs-socket` reports `SERVING`, and watches `Health/Watch` so that
  as soon as the external daemon begins draining or exits, machined stops every running VM and
  exits cleanly.
- `--socket PATH`: serve on a Unix socket, and/or
- `--tcp ADDR --tls-cert PEM --tls-key PEM --tls-client-ca PEM`: serve on TCP with mutual TLS.

SIGTERM or SIGINT stops it: it stops serving, stops every machine, and exits. Machines are its
process's: they outlive their callers' connections (a VM manager that restarts lists what runs
and takes it up), not machined (board 13492).

Each machine's VM runs in a helper process of its own, `machined-vm` (board 13460): machined, the
long-lived daemon with the API, starts one per machine start, from beside its own binary
(`--helper` names another), and speaks to it over the helper's standard input
(`src/helper/wire.rs`, this build's alone). machined keeps no VM itself: as many machines run as
the host takes, on Hypervisor.framework too (one VM per process); a helper that dies ends its
machine (FAILED, saying how its process ended) while machined and the others run on; and helpers
end with machined. `Machine.pid` is a running machine's helper.

`machined-vm` must be signed with the hypervisor entitlement, as every macOS executable of this
workspace is as it links (`scripts/macos-link.sh`).

## Who may call it

- **The Unix socket** is served as cladefsd's control API is: mode 0600 from the moment it
  exists, whatever the umask, so only machined's user can connect; and each caller's peer
  credentials are checked as it connects (`getpeereid`): a
  caller that is neither machined's user nor root is disconnected at once. A path already there
  fails the start.
- **TCP** is served with mutual TLS only: callers present a certificate of the client CA given
  (`--tls-client-ca`), or the handshake fails. There is no TCP in the clear.
- Every caller may do everything: the API is for the host's VM manager. What a request asks is
  checked once, as it enters (`src/checks.rs`): names, paths, sizes, counts and limits, refused
  with INVALID_ARGUMENT.

## The API

| Call | What |
|---|---|
| `CreateMachine` | A machine from a spec: vCPUs, memory, kernel, initramfs and command line, its network's egress rules, its root's cell, vsock ports the guest may connect out to, labels. CREATED. |
| `StartMachine` | Boots it; RUNNING once its vCPUs run. A stopped machine boots afresh. |
| `DeleteMachine` | Deletes a stopped machine, or any with `force`. |
| `GetMachine`, `ListMachines` | Its spec, state, last exit, vsock socket. |
| `StreamConsole` | Its console from an offset (the last 1 MiB is kept, across starts), and, with `follow`, what comes after. |

A guest's agent (a VM manager's, as hotbed's guestd) is reached through the machine's **vsock socket**
(`Machine.vsock_socket`), which speaks Firecracker's vsock protocol, so that a client written for
Firecracker's works unchanged: connect, send `CONNECT <port>\n`, read `OK <port>\n`, and the stream
is the guest's port's; the guest's connections to a port of the spec's `vsock_listen_ports` go to
the Unix socket `<vsock_socket>_<port>`, if one listens there. A Unix socket, not a gRPC stream:
the clients VM managers have for Firecracker work as they are, nothing frames each byte, a
connection lives apart from any call, and its access is the API socket's (mode 0600 in a mode-0700
directory, peer credentials checked).

Errors are gRPC statuses (the .proto's header says which); the API only grows (`go/compat.sh`
holds it to the last build's with `buf breaking`), but for the calls the user dropped on
2026-11-27 (board 14519, hotbed question 599): stopping, watching, execing, files, snapshots,
suspensions and balloon targets, which hotbed never called.

## Clients

- **Go:** `github.com/semistrict/cladefs/go/machined/v1` (`go/machined/v1`), generated by buf
  (`go/generate.sh`, which lints the .proto first with `crates/machined/proto/buf.yaml`).
- **Rust:** `machined::client` (`connect_unix`, or `MachinedClient` over any tonic channel).

## Layout

| File | What |
|---|---|
| `src/listen.rs` | The Unix socket and TCP with mutual TLS; the server's start and shutdown |
| `src/checks.rs` | Every request's checks, once, where it enters |
| `src/service.rs` | The gRPC service |
| `src/machines.rs` | Machines by name: their lifecycle, state and console |
| `src/vmm/` | The one seam over a machine's VM: Linux Firecracker (`firecracker.rs`, `cpu_template.rs`, `fc_http.rs`, `cgroup.rs`, `net_linux.rs`) and macOS `machined-vm` helper (`hvf.rs`) |
| `src/helper/` | The helper process (`src/bin/machined-vm.rs`): a machine's VM, its run thread, its vsock socket |
| `src/vsock.rs` | The vsock socket, Firecracker's protocol |
| `src/console.rs` | The console kept with offsets |
| `tests/machined.rs` | End to end over gRPC, on Hypervisor.framework (`scripts/test.sh`'s hvf part) |

## What a hotbed node on a Mac still needs

hotbed's Mac worker runs each workspace as a machine of machined's, calling `CreateMachine`,
`StartMachine`, `GetMachine`, `ListMachines`, `DeleteMachine` and `StreamConsole`. Beyond what
machined offers: port forwards into the guest (board 13486), and machines that outlive a machined
restart (board 13492). hotbed's guestd comes in the initramfs (`Boot.initramfs`).
