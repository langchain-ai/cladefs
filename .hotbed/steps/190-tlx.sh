# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.
# hotbed: every-pull
# Pre-build the Bazel-native optimized TLA+ model checker (//vendor:tlx_opt from vendor/tlx) and
# verify the smallest model passes through Bazel.
set -euo pipefail
git submodule update --init vendor/tlx
bazel test //specs:placed_parts_tla_test
