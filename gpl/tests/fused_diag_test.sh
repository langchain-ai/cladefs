#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
# Copyright 2026 The cladefs Authors. All rights reserved.
#
# Verifies gpl/host's built-in diagnostics under --sandbox:
#   1. A Wasm trap prints a symbolized call stack (including the guest function name) and exits 254.
#   2. A hung guest hits --watchdog, dumps every vCPU's state and symbolized stack, and exits 124.
#
#   fused_diag_test.sh BIN [--no-sandbox]
set -uo pipefail
bin="$1"
sandbox_flag=(--sandbox)
if [[ "${2:-}" == "--no-sandbox" ]]; then
    sandbox_flag=()
fi

trap_out="$("$bin" --cpus 2 --watchdog 30 "${sandbox_flag[@]}" -- --trap 2>&1)"
trap_rc=$?
if [[ $trap_rc -ne 254 ]]; then
    echo "expected trap exit 254, got $trap_rc" >&2
    printf '%s\n' "$trap_out" >&2
    exit 1
fi
if ! grep -q "uk wasm trap: unreachable" <<<"$trap_out" ||
   ! grep -q "uk_run_main" <<<"$trap_out" ||
   ! grep -q "main + 0x" <<<"$trap_out"; then
    echo "trap output lacked symbolized stack trace:" >&2
    printf '%s\n' "$trap_out" >&2
    exit 1
fi

hang_out="$(timeout 30 "$bin" --cpus 2 --watchdog 2 "${sandbox_flag[@]}" -- --hang 2>&1)"
hang_rc=$?
if [[ $hang_rc -ne 124 ]]; then
    echo "expected watchdog exit 124, got $hang_rc" >&2
    printf '%s\n' "$hang_out" >&2
    exit 1
fi
if ! grep -q "uk diag (watchdog timeout)" <<<"$hang_out" ||
   ! grep -q "CPU 0 \[running\]" <<<"$hang_out" ||
   ! grep -q "CPU 1 \[running\]" <<<"$hang_out" ||
   ! grep -q "uk_run_main" <<<"$hang_out"; then
    echo "watchdog output lacked per-vCPU symbolized stack trace:" >&2
    printf '%s\n' "$hang_out" >&2
    exit 1
fi

echo "FUSED-DIAG-OK"
