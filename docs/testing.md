# Testing and measurement

Initialize the pinned submodules with `git submodule update --init`. Run Bazel commands from
the repository root. [scripts/test.sh](../scripts/test.sh) groups the checks used by CI and
selects platform-specific parts. Set `CLADEFS_TEST_PARTS` to run just the parts you need.

## Pick a check

| Question | Command |
|---|---|
| Does the guest harness select and run cases correctly? | `bazel test //guest/tests/runner:runner_test //guest/tests/test_cases:test_cases_host_test` |
| Do script and workflow tags match the guest registry? | `bazel test //scripts/tests:test_guest_tags` |
| Do the operator examples agree with the daemon? | `bazel test //scripts/tests:test_ops_examples` |
| Do real daemons recover under simulated faults? | `bazel test --config=madsim //crates/cladefs:madsim_test` |
| Do the concurrency and memory-ordering models hold? | `bazel test //:shuttle_loom_unit_tests` |
| Do the protocol models and their mutations behave as expected? | `bazel test //specs:all_tla` |

The [madsim world](../crates/cladefs/tests/madsim.rs) runs multiple daemons under one seed.
Add new simulation workloads there. For example, [the WAL workload](../crates/cladefs/tests/madsim/wal.rs)
checks recovery across crashes and volume reattachment. [The TLA+ suite](../specs/BUILD.bazel)
uses `tlx` and includes the [WAL](../specs/wal) and [ephemeral hand-over](../specs/ephemeral)
models. See also [memory ordering](memory-ordering.md).

## Guest cases

The harness tests above exercise the test code itself. To see which cases boot guests, list
the suites from [the case registry](../guest/tests/test_cases/src/lib.rs).

```sh
bazel run //guest/tests/runner:runner -- list --tag e2e
bazel run //guest/tests/runner:runner -- list --tag nightly
bazel run //guest/tests/runner:runner -- list --tag manual
```

The runner accepts case names, tags and `--shard K/N` (one-based). The end-to-end script
defaults to `e2e`. The runner, agent and harness originated in libkrun
([license](../guest/tests/LICENSE.libkrun)).

| Cases | What they exercise |
|---|---|
| [dax-disk](../guest/tests/test_cases/src/test_dax_disk.rs) | ext4 on `/dev/vext0`, DAX writes and mmap, reset, journal replay, e2fsck and readback. |
| `dax-disk-import-xfs`, `dax-disk-import-ext4` | Mount and check host-imported disk images. |
| `dax-disk-resize`, `dax-disk-snapshot`, `dax-disk-live-migration` | Online growth, snapshot/restore and migration. |
| `extent-guest-other-version` and the `extent-guest-bad-*` cases | Driver refusal of incompatible versions and malformed configuration. |
| `pgbench-xfs-dax-disk` | PostgreSQL on XFS with DAX. |
| `live-migration-ephemeral-multi-hop`, `live-migration-oversized-ram` | Additional migration cases in `nightly`. |
| `ext4-loop-persists` | Nightly virtio-blk baseline on a loop device, checking readback after a guest reset. |

### Linux and KVM

Use a dedicated KVM host with [the daemon prerequisites](operating.md#host-prerequisites-and-cladefsd---doctor),
[image import tools](operating.md#disk-import-host-dependencies) and a container engine.
The harness sets up host memory management and VM cgroups and needs root or noninteractive
sudo. The guest uses the [Firecracker disk configuration](operating.md#booting-a-vm-memory-cell-extent-device-streams-and-dax-pmem-windows).

For an x86-64 host with an unpacked guest artifact bundle from the
[nightly workflow](../.github/workflows/nightly.yml), run a single case as follows.
Set `GUEST` to the absolute directory containing `vmlinux` and `artifacts/`.

```sh
CLADEFS_GUEST_KERNEL="${GUEST:?}/vmlinux" CLADEFS_E2E_PREBUILT="$GUEST/artifacts" \
  scripts/test-e2e.sh dax-disk
```

The prebuilt directory must include `artifacts.txt`, the runner, guest agent, Firecracker,
daemon, CLI and collector. A jailed run also needs the jailer. Use matching artifacts and
kernel. The [nightly workflow](../.github/workflows/nightly.yml) runs shards with
[scripts/test-e2e-rustfs.sh](../scripts/test-e2e-rustfs.sh) against S3 on RustFS.
For kernel-only builds on Linux, use `bazel build //guest/linux:vmlinux` (x86-64) or
`bazel build //guest/linux:Image` (arm64).

### Apple Silicon and Hypervisor.framework

The HVF part of [scripts/test.sh](../scripts/test.sh) runs libmachine, its Firecracker-compatible
VMM and machined tests. It expects arm64 Linux guest artifacts in `target/arm64-guest/`
(`Image`, `initramfs.cpio` and the XFS `rootfs.img` for machined). The script checks for skipped
tests. With these artifacts in place, run `CLADEFS_TEST_PARTS=hvf scripts/test.sh`.
The Mac disk uses [the HVF second stage](architecture.md#dax-on-macos).

## Linux FUSE disk files

On a dedicated Linux host with root access, `/dev/fuse`, loop devices, xfsprogs and util-linux,
run `scripts/test-fuse-disks.sh` as root. It runs the [mount tests](../crates/cladefs/tests/fuse.rs)
that the ordinary workspace run skips. They exercise disk image I/O, writer exclusion and
loop-mounted XFS through `volume.img`.

## Measurements

The `manual` tag lists additional cases, including benchmarks. Select a benchmark by name in
the prebuilt Linux invocation above. Compare `pgbench-xfs-dax-disk` with
`pgbench-ext4-dax-disk` for two filesystems on `F_DISK`. The `pgbench-ext4-dax-pmem` and
virtio-blk cases use different devices. The XFS forked, density, profile, locks and no-fsync
variants are separate cases in [test_pgbench.rs](../guest/tests/test_cases/src/test_pgbench.rs).

Set `CLADEFS_E2E_REPEATS` to a positive count for repeated runs.
[guest_results.py](../scripts/guest_results.py) records each repeat in `CASE/repeat-K.json`
and the run in `summary.json`. [budgets.py](../scripts/budgets.py) checks daemon memory and
write budgets. [Earlier measurements](measurements/) document the workloads and drivers used
at the time.
