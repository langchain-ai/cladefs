#!/usr/bin/env bash
# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.
#
# Rebuilds `crates/cladefs_wasm` for `wasm32-unknown-unknown` via `hotbed` (scripts/wasm.sh, with
# wasm-bindgen of Cargo.lock's version, fetched from its release if the workspace has none) and
# copies the output into `workers/cladefs-gateway/src/wasm/` (optimized with `wasm-opt` if present).

set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
worker_dir="$(cd "$script_dir/.." && pwd)"
repo_root="$(cd "$worker_dir/../.." && pwd)"
wbg_version=$(awk '/^name = "wasm-bindgen"$/ { getline; gsub(/version = |"/, ""); print; exit }' \
  "$repo_root/Cargo.lock")

cd "$repo_root"
hotbed run --kind build --wait 30m -- sh -c "set -euo pipefail
if [ ! -x /tmp/wbg-${wbg_version}/wasm-bindgen ]; then
  mkdir -p /tmp/wbg-${wbg_version}
  arch=\$(uname -m)
  case \"\$arch\" in
    x86_64) target=x86_64-unknown-linux-musl ;;
    aarch64) target=aarch64-unknown-linux-gnu ;;
    *) echo \"unsupported arch: \$arch\" >&2; exit 1 ;;
  esac
  curl -fsSL \"https://github.com/wasm-bindgen/wasm-bindgen/releases/download/${wbg_version}/wasm-bindgen-${wbg_version}-\${target}.tar.gz\" | tar -xz --strip-components=1 -C /tmp/wbg-${wbg_version}
fi
rm -rf target/cladefs_wasm_pkg
PATH=/tmp/wbg-${wbg_version}:\$PATH workers/cladefs-gateway/scripts/wasm.sh target/cladefs_wasm_pkg
"

mkdir -p "$worker_dir/src/wasm"
if ! hotbed run --no-sync --wait 10m --max-output 0 -- sh -c 'tar czf - -C target/cladefs_wasm_pkg . | base64' |
  base64 -d | tar xzf - -C "$worker_dir/src/wasm"; then
  echo "build-wasm.sh: the module fetched from hotbed is cut short or corrupt" >&2
  exit 1
fi

if command -v wasm-opt >/dev/null 2>&1; then
  wasm-opt -Os --enable-bulk-memory --enable-sign-ext --enable-mutable-globals --enable-nontrapping-float-to-int \
    "$worker_dir/src/wasm/cladefs_wasm_bg.wasm" -o "$worker_dir/src/wasm/cladefs_wasm_bg.wasm"
fi

ls -lh "$worker_dir/src/wasm"
