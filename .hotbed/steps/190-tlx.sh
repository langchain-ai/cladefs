# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.
# hotbed: every-pull
# The TLA+ model checker (vendor/tlx), built into the cache scripts/check-tla.sh uses: its release
# build (one codegen unit, thin LTO) took 35 minutes in a workspace without it (2026-12-06), before
# the first model ran. The smallest model shows the binary built runs.
git submodule update --init vendor/tlx
scripts/check-tla.sh placed-parts/PlacedParts
