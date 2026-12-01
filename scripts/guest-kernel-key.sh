#!/usr/bin/env bash
# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

# Print a key of what scripts/build-guest-kernel.sh builds the guest kernel from, as the tree ROOT
# (default: this script's) has it: guest/linux (the series and the files it adds) and the build's
# scripts, each file by its content. A kernel built from one tree serves another of the same key:
# CI's sandboxes job keeps one so (TASK-330.1), and a host's runs (host_kernel).
#
#   guest-kernel-key.sh [ROOT]
set -euo pipefail

root=$(cd "${1:-$(dirname "$0")/..}" && pwd)
cd "$root"
find guest/linux scripts/build-guest-kernel.sh scripts/lib/guest-kernel-release.sh \
    \( -name '*.o' -o -name '.*.cmd' -o -name '*.a' \) -prune -o \
    -type f -print0 | LC_ALL=C sort -zu | xargs -0 sha256sum | sha256sum | cut -c1-32
