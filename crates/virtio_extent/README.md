# virtio_extent

cladefs's virtio extent-store device (backlog doc-4, device type `0x4658`) but its virtio
transport: one copy of it, which every VMM hosting the device serves, so that its protocol,
which is versioned and never migrates, can't drift between them. Its VMMs are cladefs's
Firecracker fork (`vendor/firecracker`, `src/vmm/src/devices/virtio/extent`, the reference
adapter) and libmachine (`crates/libmachine`, board 13067).

## What the crate does

- **Protocol** (`protocol`): the requests, flags and features, the structures the driver and the
  device exchange, the configuration space, and `VIRTIO_EXTENT_VERSION`, with the checks of a
  driver's features (`check_acked`) and of a snapshot's version (`check_version`).
- **Configuration** (`Config`): a device's, as a VMM's user gives it, serializable, with its
  validation and the features it makes.
- **The device** (`Device`, Linux and macOS): opens its cell in cladefs's extent daemon (at its
  configuration's socket, `Device::new`, or over a connection the VMM made, `Device::connected`:
  libmachine's, in memory, to the daemon of its own process, libcladefs, board 13553), binds the
  vsock stream listener through which the daemon serves every guest request (board 15014), builds
  and reads its configuration space, hears the daemon's notices (capacity, asks for the guest's
  stats) and has the VMM raise a configuration change interrupt for them, makes and creates the DAX
  window (on macOS the VMM maps its pages into the guest as cladefs's stage says,
  `cladefs::HvfSecondStage`, and hands it the guest's faults through `window_fault`, board
  13069), and takes snapshots of the store and restores from them.
- **vCPUs** (`vcpu`, Linux; `kvm`, x86-64 Linux): a vCPU's retries of a guest's accesses that fail
  as cladefs changes the window's memory, and what it tells of one that keeps failing
  (`FailingAccesses`); KVM's `KVM_PRE_FAULT_MEMORY` on a vCPU descriptor the VMM made
  (`KvmPrefault`).
- **Snapshots** (`persist`): the device's state as plain serializable values, and doc-4's
  freeze, version and fork protocol (`Device::take_snapshot`, `Device::restore`).

Nothing in its public API is Firecracker's, and nothing KVM's but `vcpu`'s and `kvm`'s, which
every VMM on KVM needs alike; it depends on no VMM's crates, nor on vm-memory.

## What a VMM's adapter does

Its transport:

- Offers the device as a virtio-PCI device of type `0x4658` (MMIO can't describe the window),
  with **zero request queues** (one MSI-X vector for configuration-change interrupts) and features
  `VIRTIO_F_VERSION_1` and `Device::features`. Every request travels over the device's vsock
  stream directly to `cladefsd` (board 15014). A driver must take every feature offered:
  `check_acked` refuses its activation otherwise.
- Reads the configuration space with `Device::read_config`; ignores the driver's writes to it.
- As the driver activates the device: checks the features and calls `Device::activate` with a
  `ConfigInterrupt` that raises the transport's configuration change interrupt.
- On a reset: calls `Device::reset`.
- Sets `cladefs::thread`'s spawner, which starts the daemon's client threads and those serving the
  window's faults, if they are to run confined (Firecracker's start under its VMM thread's seccomp
  filter); and does the activation and the reset on such a thread, not a vCPU's.

The DAX window:

- Implements `WindowVm`: reserves the window's guest physical range (a 64-bit BAR of the
  device's own, sized and aligned as BARs are, and at a given address on a restore), and adds
  and removes a KVM memory slot for its host memory while the VM runs.
- Describes the window to the driver as shared memory region `DAX_WINDOW_SHM_ID` with
  `VIRTIO_PCI_CAP_SHARED_MEMORY_CFG` capabilities on that BAR (`Device::shm_region`).
- Gives the device a `PrefaultGuestMemory` if it can (`Device::set_prefault`): KVM's
  `KVM_PRE_FAULT_MEMORY`, on a vCPU of its own that never runs (`kvm::KvmPrefault`, over the
  descriptor of a vCPU the VMM creates with its guest's CPUID).

Its vCPUs:

- Call `cladefs::guest_thread_started` on each vCPU thread before it first runs, and
  `cladefs::guest_thread_ended` as it exits if the process outlives the VM (libmachine's runs
  many), whose thread IDs the kernel reuses.
- Retry `KVM_RUN` when it fails with `EFAULT` (or `KVM_EXIT_MEMORY_FAULT`) while cladefs remaps
  the window, and stop the VM when the failures persist, telling what it can of them:
  `vcpu::FailingAccesses`, a vCPU's (`dax_window_at` in what it tells assumes one VM per process,
  as Firecracker's are). Firecracker exits with status 159; libmachine's run ends with
  `Error::ExtentStore`.
- Stop the VM when a cell's private pages pass `private_max` (the guest's write is refused),
  and when the extent daemon goes (`OnLost`, which `Device::new` takes; Firecracker exits with
  status 158, libmachine's machine stops with `Error::ExtentStore`).

Snapshots:

- To snapshot, with the VM paused and the guest's filesystem frozen: `Device::take_snapshot`,
  then saves `VIRTIO_EXTENT_VERSION`, its transport's state and `Device::state` in its own format.
- To restore: refuses a snapshot whose version `check_version` refuses, restores its transport's
  state, and makes the device with `Device::restore`, whose window is where the snapshot had it.

## Tests

`cargo nextest run -p virtio_extent`: the protocol, configuration and notices everywhere; on Linux,
`tests/daemon.rs` serves requests over the stream from a daemon of the test's, and makes,
activates, snapshots and restores devices over one.
