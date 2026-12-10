#!/usr/bin/env bash
# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

# Bazel runner for scripts/check-tla.sh using Bazel-built //vendor:tlx_bin (or explicit $TLX).
set -euo pipefail

# Prefer the Bazel-built //vendor:tlx_bin binary passed via TLX_BIN unless the caller pinned TLX.
if [[ -z ${TLX:-} && -n ${TLX_BIN:-} && -x $TLX_BIN ]]; then
    export TLX=$(python3 -c 'import os, sys; print(os.path.realpath(sys.argv[1]))' "$TLX_BIN")
fi

# Fallback: locate vendor/tlx in the real workspace when neither TLX nor TLX_BIN is set.
if [[ -z ${TLX:-} && -z ${TLX_SRC:-} ]]; then
    real_script=$(python3 -c 'import os, sys; print(os.path.realpath(sys.argv[1]))' scripts/check-tla.sh)
    ws_root=$(cd "$(dirname "$real_script")/.." && pwd)
    if [[ -d "$ws_root/vendor/tlx" ]]; then
        export TLX_SRC="$ws_root/vendor/tlx"
    fi
fi

# Keep tlx's per-run C-codegen cache isolated inside TEST_TMPDIR if TLX_CACHE is unset.
if [[ -n ${TEST_TMPDIR:-} && -z ${TLX_CACHE:-} ]]; then
    export TLX_CACHE="${TEST_TMPDIR}/tlx-cache"
fi

exec bash scripts/check-tla.sh "$@"
