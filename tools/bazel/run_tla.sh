#!/usr/bin/env bash
# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

# Bazel runner for scripts/check-tla.sh using tlx (built from vendor/tlx, or $TLX).
set -euo pipefail

# Locate vendor/tlx in the real workspace (scripts/check-tla.sh in Bazel runfiles is a symlink to
# the source checkout) when TLX and TLX_SRC are not explicitly set.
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
