#!/usr/bin/env bash
# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

# Full CI exercises the same build and smoke tests as release. Only release
# supplies a fourth argument (the architecture suffix for staged assets).
set -euo pipefail
source scripts/lib/musl.sh
cfg=$1
machine=$2
runner=$3

bazel build --config="$cfg" //:release_bins //:vmm_bins
output() {
    bazel cquery --config="$cfg" --output=files "$1"
}
daemon=$(output //crates/cladefs:cladefsd)
ctl=$(output //crates/cladefs:cladefsctl)
machined=$(output //crates/machined:machined)
gc=$(output //crates/bucket_cell:cladefs-gc)
fc_bin=$(output //vendor:firecracker)
musl_verify_static --require-debug-line "$daemon" "$ctl" "$machined" "$gc"
musl_verify_static "$fc_bin"
for bin in "$daemon" "$ctl" "$machined" "$gc" "$fc_bin"; do
    readelf -h "$bin" | grep "Machine:.*$machine" >/dev/null || {
        echo "unexpected ELF machine for $bin (expected $machine)" >&2
        readelf -h "$bin" >&2
        exit 1
    }
done

smoke() {
    if [[ -n $runner ]]; then
        "$runner" "$@"
    else
        "$@"
    fi
}
smoke "$ctl" --version
smoke "$fc_bin" --version

if [[ -n ${4:-} ]]; then
    mkdir -p release-out
    cp "$daemon" "release-out/cladefsd-linux-$4"
    cp "$ctl" "release-out/cladefsctl-linux-$4"
    cp "$machined" "release-out/machined-linux-$4"
    cp "$fc_bin" "release-out/firecracker-linux-$4"
fi
