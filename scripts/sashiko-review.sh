#!/usr/bin/env bash
# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

# Run a CladeFS code review with Sashiko (`--project cladefs`) using the
# Bazel-built binary from the `vendor/sashiko` submodule.
#
# Usage:
#   scripts/sashiko-review.sh [GIT_REV_OR_RANGE] [sashiko review options...]
#   scripts/sashiko-review.sh --base origin/main [--full] [--agent] [--resume]
#   scripts/sashiko-review.sh --commit HEAD [--model gemini-4-neon]
#
# Defaults:
#   - Mode:     --cheap (single-pass exploratory analysis; pass --full for full multi-stage review)
#   - Settings: tools/sashiko/Settings.toml (agy-cli / gemini-4-neon, dynamic effort, response cache)
#   - Target:   origin/main..HEAD when commits exist ahead of origin/main, else HEAD
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
settings="$root/tools/sashiko/Settings.toml"

target=""
cheap=1
sashiko_args=()

while (($#)); do
    case $1 in
        --commit)
            target="$2"
            shift 2
            ;;
        --base)
            target="$2..HEAD"
            shift 2
            ;;
        --settings)
            settings="$2"
            shift 2
            ;;
        --cheap)
            cheap=1
            shift
            ;;
        --full)
            cheap=0
            shift
            ;;
        -h|--help)
            sed -n '6,17p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
            exit 0
            ;;
        -*)
            # Forward flag (and its value if it takes one) directly to `sashiko review`.
            sashiko_args+=("$1")
            shift
            ;;
        *)
            if [[ -z $target ]]; then
                target="$1"
            else
                sashiko_args+=("$1")
            fi
            shift
            ;;
    esac
done

cd "$root"

if [[ -z $target ]]; then
    if git rev-parse --verify origin/main >/dev/null 2>&1 \
        && [[ "$(git rev-list --count origin/main..HEAD)" -gt 0 ]]; then
        target="origin/main..HEAD"
    else
        target="HEAD"
    fi
fi

if ((cheap)); then
    sashiko_args=(--cheap ${sashiko_args[@]+"${sashiko_args[@]}"})
fi

bazel build //vendor:sashiko_opt
sashiko_bin="$root/bazel-bin/vendor/sashiko_opt"
if [[ ! -x "$sashiko_bin" ]]; then
    echo "sashiko-review.sh: expected Bazel binary at $sashiko_bin" >&2
    exit 1
fi

exec "$sashiko_bin" review \
    --project cladefs \
    --settings "$settings" \
    ${sashiko_args[@]+"${sashiko_args[@]}"} \
    "$target"
