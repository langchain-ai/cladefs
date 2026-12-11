#!/usr/bin/env bash
# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

# Run the FUSE disk files' tests (board 16153, crates/cladefs/tests/fuse.rs), ignored in the
# workspace's run: a daemon's disk cells mounted as files through /dev/fuse, a pattern and an XFS
# loop-mounted on one read back by the next daemon of the host's disks. They need root (a mount
# every user reaches, loop devices), /dev/fuse (`modprobe fuse`, which this loads if it can),
# loop devices, and mkfs.xfs, xfs_repair and fstrim (xfsprogs, util-linux;
# scripts/host-packages.txt): run as root, or through sudo. Optional first argument is a test-name
# regex (default: `.`).
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
source "$root/scripts/lib/bazel-test.sh"
(( EUID == 0 )) || { echo "$0: the FUSE disk files' tests need root: run it as root, or through sudo" >&2; exit 1; }
[[ -e /dev/fuse ]] || modprobe fuse
[[ -e /dev/fuse ]] || { echo "$0: no /dev/fuse: the kernel has no FUSE" >&2; exit 1; }
[[ -e /dev/loop-control ]] || modprobe loop
[[ -e /dev/loop-control ]] || { echo "$0: no /dev/loop-control: the kernel has no loop devices" >&2; exit 1; }
for tool in mkfs.xfs xfs_repair fstrim losetup; do
    command -v "$tool" > /dev/null || { echo "$0: no $tool: install xfsprogs and util-linux" >&2; exit 1; }
done
regex="${1:-.}"
if (( $# > 1 )); then
    echo "$0: expected at most one regex argument, got $*" >&2
    exit 2
fi
(cd "$root" && bazel_run_filtered_tests --ignored-only "$regex" //crates/cladefs:fuse_test)
