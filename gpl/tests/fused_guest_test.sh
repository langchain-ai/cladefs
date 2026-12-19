#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
# Copyright 2026 The cladefs Authors. All rights reserved.
#
# Boots a fused test guest (a program linked into the unkernel kernel, compiled by wasm2c, run by
# gpl/host) on one CPU and on four, confined (--sandbox unless --no-sandbox is passed for a
# sanitizer build whose runtime needs /proc), and checks each run printed MARKER-OK and powered off
# with 0. The guest takes the CPU count as its argument.
#
#   fused_guest_test.sh BIN MARKER [--no-sandbox]
set -uo pipefail
bin="$1"
marker="$2"
sandbox_flag=(--sandbox)
if [[ "${3:-}" == "--no-sandbox" ]]; then
    sandbox_flag=()
fi
for cpus in 1 4; do
    out="$(timeout 120 "$bin" --cpus "$cpus" --watchdog 90 "${sandbox_flag[@]}" -- "$cpus" 2>&1)"
    rc=$?
    printf '%s\n' "$out" | tail -40
    if ! grep -q "$marker-OK" <<<"$out" || [[ $rc -ne 0 ]]; then
        echo "fused guest on $cpus CPUs did not finish (exit $rc)" >&2
        exit 1
    fi
done
