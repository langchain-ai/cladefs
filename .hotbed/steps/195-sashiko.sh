# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.
# hotbed: every-pull
# Pre-build the Bazel-native optimized Sashiko code reviewer (//vendor:sashiko_opt from
# vendor/sashiko) with the customized --project cladefs profile.
set -euo pipefail
git submodule update --init vendor/sashiko
bazel build //vendor:sashiko_opt
