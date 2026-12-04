#!/usr/bin/env bash
# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

# Run machined's live Linux Firecracker E2E test (`machined_linux_e2e_test`) on a KVM host:
# builds Firecracker and the test binary with Bazel, provisions the repo's guest kernel if
# CLADEFS_GUEST_KERNEL is unset, verifies /dev/kvm and CLADEFS_LINUX_ROOTFS, and runs the
# ignored E2E test (never silently skipping).
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"

if [[ "$(uname -s)" != "Linux" ]]; then
    echo "scripts/test-machined-e2e.sh requires Linux with /dev/kvm" >&2
    exit 2
fi
if [[ ! -e /dev/kvm ]]; then
    echo "/dev/kvm not found; machined Linux Firecracker E2E requires KVM" >&2
    exit 2
fi

bazel build //vendor:firecracker //crates/machined:machined_unit_test //crates/machined:machined_linux_e2e_test

unit_bin="$root/bazel-bin/crates/machined/machined_unit_test"
if [[ ! -x "$unit_bin" ]]; then
    echo "Unit test binary not found at $unit_bin" >&2
    exit 2
fi
# Run the root adversarial jail-breakout unit test inside a real pivot_root + CLONE_NEWPID jail.
if [[ $(id -u) -eq 0 ]]; then
    "$unit_bin" --exact vmm::jail::tests::jail_blocks_breakout_and_allows_own_resources --nocapture
else
    sudo "$unit_bin" --exact vmm::jail::tests::jail_blocks_breakout_and_allows_own_resources --nocapture
fi

firecracker=${CLADEFS_FIRECRACKER:-$root/bazel-bin/vendor/firecracker}
if [[ ! -f "$firecracker" ]]; then
    echo "Firecracker binary not found at $firecracker" >&2
    exit 2
fi

if [[ -n "${CLADEFS_GUEST_KERNEL:-}" ]]; then
    kernel=$CLADEFS_GUEST_KERNEL
else
    kernel=$("$root/scripts/guest-kernel.sh" release)
fi
if [[ ! -f "$kernel" ]]; then
    echo "Guest kernel not found at $kernel" >&2
    exit 2
fi

rootfs=${CLADEFS_LINUX_ROOTFS:-}
if [[ -z "$rootfs" && -d /work/density_opts/rootfs-dir ]]; then
    rootfs=/work/density_opts/rootfs-dir
fi
if [[ -z "$rootfs" || ! -e "$rootfs" ]]; then
    echo "Set CLADEFS_LINUX_ROOTFS to a Linux rootfs directory or tar archive with /bin/sh and python3" >&2
    exit 2
fi

test_bin="$root/bazel-bin/crates/machined/machined_linux_e2e_test"
if [[ ! -x "$test_bin" ]]; then
    echo "Test binary not found at $test_bin" >&2
    exit 2
fi

env_args=(
    "CLADEFS_FIRECRACKER=$firecracker"
    "CLADEFS_GUEST_KERNEL=$kernel"
    "CLADEFS_LINUX_ROOTFS=$rootfs"
)
if [[ -n "${CLADEFS_LINUX_INITRAMFS:-}" ]]; then
    env_args+=("CLADEFS_LINUX_INITRAMFS=$CLADEFS_LINUX_INITRAMFS")
fi

if [[ $(id -u) -eq 0 ]]; then
    exec env "${env_args[@]}" "$test_bin" --ignored --nocapture "$@"
else
    exec sudo env "${env_args[@]}" "$test_bin" --ignored --nocapture "$@"
fi
