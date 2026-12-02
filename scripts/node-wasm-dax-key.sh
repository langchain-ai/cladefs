#!/usr/bin/env bash
# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

# Print a 32-hex-character content key for the patched Node.js / V8 memory64 DAX binary built by
# scripts/build-node-wasm-dax.sh from ROOT (default: this repo): upstream BASE SHA, every patch
# under crates/cladefs_node_dax/patches/node/, the build script itself, and host OS/arch.
#
#   scripts/node-wasm-dax-key.sh [ROOT]
set -euo pipefail

root=$(cd "${1:-$(dirname "${BASH_SOURCE[0]}")/..}" && pwd)
cd "$root"

hash_cmd() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$@"
    else
        shasum -a 256 "$@"
    fi
}

configure_args=()
if command -v ninja >/dev/null 2>&1; then
    configure_args+=(--ninja)
fi
if [[ -n ${CLADEFS_NODE_CONFIGURE:-} ]]; then
    # shellcheck disable=SC2206
    extra_args=($CLADEFS_NODE_CONFIGURE)
    configure_args+=("${extra_args[@]}")
fi
configure_sig="${configure_args[*]:-default}"

{
    printf '%s %s\n' "$(uname -s)" "$(uname -m)"
    printf 'configure=%s\n' "$configure_sig"
    find crates/cladefs_node_dax/patches/node scripts/build-node-wasm-dax.sh \
        -type f \( -name 'BASE' -o -name '*.patch' -o -name 'build-node-wasm-dax.sh' \) \
        | LC_ALL=C sort \
        | while IFS= read -r file; do
            hash_cmd "$file"
        done
} | hash_cmd | cut -c1-32
