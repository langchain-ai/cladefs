#!/usr/bin/env bash
# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

# Print the path of this checkout's patched Node.js binary (`target/node-wasm-dax/out/node`),
# cloning, patching, and building it via `scripts/build-node-wasm-dax.sh` if missing or stale for
# the current `crates/cladefs_node_dax/patches/node/` series.
#
#   scripts/node-wasm-dax.sh [build-node-wasm-dax.sh options...]
set -euo pipefail

repo=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
exec "$repo/scripts/build-node-wasm-dax.sh" "$@"
