#!/usr/bin/env bash
# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

# Run the tests of OpenBao's Transit engine as cladefs's KMS (TASK-411.16) with OpenBao's release
# binary, as scripts/lib/openbao.sh fetches it: each test starts a `bao server -dev` of its own.
# CLADEFS_REQUIRE_OPENBAO has them fail rather than skip if they find no bao. The workspace's run
# has them too, skipping without bao; CI can run this script to be sure they ran. The daemon's
# among them (cladefs's control tests: the key overrides' reload, board 8487).
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
source "$root/scripts/lib/bazel-test.sh"
bazel_check_test_args "$0" "$@"
source "$root/scripts/lib/openbao.sh"
CLADEFS_BAO="$(openbao_binary)"
export CLADEFS_BAO CLADEFS_REQUIRE_OPENBAO=1
"$CLADEFS_BAO" version
(
    cd "$root"
    bazel_run_filtered_tests 'openbao' \
        //crates/extent_keys:extent_keys_test \
        //crates/local_cell:local_cell_test_bin \
        //crates/bucket_cell:bucket_cell_test_bin \
        //crates/cladefs:control_test_bin
)
