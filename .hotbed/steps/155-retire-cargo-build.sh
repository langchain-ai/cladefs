# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.
set -euo pipefail
# Reclaim stale Cargo target/debug artifacts left by the retired 050-build.sh step.
rm -rf target/debug target/.build-config-*
