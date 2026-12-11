#!/usr/bin/env bash
# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

# Run the mounted disks' tests (board 15893, crates/cladefs/tests/mounted.rs), ignored in the
# workspace's run: a version of a disk cell served as a read-only block device through Linux's
# ublk, an EROFS image on it mounted and read back. They need root (ublk's devices, the mount),
# ublk (`modprobe ublk_drv`, which this loads if it can), and mkfs.erofs (erofs-utils,
# scripts/host-packages.txt): run as root, or through sudo. Optional first argument is a test-name
# regex (default: `.`).
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
source "$root/scripts/lib/bazel-test.sh"
(( EUID == 0 )) || { echo "$0: the mounted disks' tests need root: run it as root, or through sudo" >&2; exit 1; }
[[ -e /dev/ublk-control ]] || modprobe ublk_drv
[[ -e /dev/ublk-control ]] || { echo "$0: no /dev/ublk-control: the kernel has no ublk" >&2; exit 1; }
command -v mkfs.erofs > /dev/null || { echo "$0: no mkfs.erofs: install erofs-utils" >&2; exit 1; }
regex="${1:-.}"
if (( $# > 1 )); then
    echo "$0: expected at most one regex argument, got $*" >&2
    exit 2
fi
(cd "$root" && bazel_run_filtered_tests --ignored-only "$regex" //crates/cladefs:mounted_test_bin)
