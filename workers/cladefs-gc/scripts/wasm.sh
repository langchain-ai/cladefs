#!/usr/bin/env bash
# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.
#
# Builds `crates/gc_wasm` for `wasm32-unknown-unknown` (optimized) via Bazel and copies its
# hermetic `wasm-bindgen` (`--target web`) output into OUT (default: workers/cladefs-gc/src/wasm).
#
#   wasm.sh [OUT]
set -euo pipefail

worker_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
repo_root="$(cd "$worker_dir/../.." && pwd)"
out=${1:-$worker_dir/src/wasm}

mkdir -p "$out"
(
    cd "$repo_root"
    bazel build //workers/cladefs-gc:wasm
    files=()
    while IFS= read -r f; do
        [[ -n $f ]] && files+=("$f")
    done < <(bazel cquery --output=files //workers/cladefs-gc:wasm 2>/dev/null)
    if (( ${#files[@]} == 0 )); then
        echo "wasm.sh: bazel cquery returned no outputs for //workers/cladefs-gc:wasm" >&2
        exit 1
    fi
    cp -f "${files[@]}" "$out/"
)
