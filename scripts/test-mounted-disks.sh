#!/usr/bin/env bash
# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

# Run the mounted disks' tests (board 15893, crates/cladefs/tests/mounted.rs), ignored in the
# workspace's run: a version of a disk cell served as a read-only block device through Linux's
# ublk, an EROFS image on it mounted and read back. They need root (ublk's devices, the mount),
# ublk (`modprobe ublk_drv`, which this loads if it can), and mkfs.erofs (erofs-utils,
# scripts/host-packages.txt): run as root, or through sudo. Arguments are passed to cargo nextest.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
(( EUID == 0 )) || { echo "$0: the mounted disks' tests need root: run it as root, or through sudo" >&2; exit 1; }
[[ -e /dev/ublk-control ]] || modprobe ublk_drv
[[ -e /dev/ublk-control ]] || { echo "$0: no /dev/ublk-control: the kernel has no ublk" >&2; exit 1; }
command -v mkfs.erofs > /dev/null || { echo "$0: no mkfs.erofs: install erofs-utils" >&2; exit 1; }
cargo nextest run --manifest-path "$root/Cargo.toml" -p cladefs --test mounted \
    --run-ignored only "$@"
