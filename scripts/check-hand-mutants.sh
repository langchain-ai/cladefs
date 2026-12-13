#!/usr/bin/env bash
# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

# A small nightly sample. Run libtest directly via its Bazel target so a missing test,
# a broken build and an unrelated failing case can never count as a kill.
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/lib/patches.sh
patch_recover
logs=$(mktemp -d)
trap 'rm -rf "$logs"' EXIT

check_killer() {
    local patch=$1 target=$2 killer status=0
    killer=$(sed -n 's/^# Killer: //p' "$patch")
    if [[ $killer == *" "* ]]; then
        [[ $target == "//crates/${killer%% *}:"* ]] || return 1
        killer=${killer#* }
    fi
    [[ $killer =~ ^[a-zA-Z_][a-zA-Z_0-9:]+$ ]] || return 1
    patch_round_trip "$patch"
    local -a test=(bazel test --test_output=all --test_arg=--exact --test_arg="$killer" "$target")
    echo "$patch -> $target $killer"
    "${test[@]}" >"$logs/base" 2>&1 && grep -Fqx "test $killer ... ok" "$logs/base" || {
        cat "$logs/base" >&2
        echo "$killer did not pass on the original tree" >&2
        return 1
    }
    patch_run "$patch" "$logs/changed" "${test[@]}" || status=$?
    if [[ $status != 3 ]] || ! grep -Fqx "test $killer ... FAILED" "$logs/changed"; then
        cat "$logs/changed" >&2
        echo "$killer did not kill $patch (Bazel exit $status)" >&2
        return 1
    fi
}
check_killer crates/extent_frame/mutants/table-block-searches-branch-first.patch //crates/extent_frame:extent_frame_test_bin
check_killer crates/virtio_extent/loom-mutants/answers-release-no-capacity.patch //crates/virtio_extent:virtio_extent_loom_test
