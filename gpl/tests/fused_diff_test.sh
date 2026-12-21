#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
# Copyright 2026 The cladefs Authors. All rights reserved.
#
# Differential verification: native Linux vs. fused SMP unikernel across 1, 2, and 4 CPUs.
#
#   1. Runs diff-guest-native (--abi) on real Linux as the ground-truth oracle.
#   2. Boots diff-guest-fused (--abi) on 1, 2, and 4 CPUs and requires byte-for-byte identical
#      output against real Linux.
#   3. Creates a fresh XFS image, runs diff-guest-fused (--xfs /dev/wda) across seeds & CPU counts
#      (exercising reflink FICLONE, writable MAP_SHARED over reflinked blocks, punch-hole,
#      zero-range, copy_file_range, clean unmount), checks metadata with `xfs_repair -n`, and
#      reboots read-only with `norecovery` (--xfs-verify) to prove clean unmount & persistence.
#
#   fused_diff_test.sh NATIVE_BIN FUSED_BIN [--no-sandbox]
set -euo pipefail

native_bin="$1"
fused_bin="$2"
sandbox_flag=(--sandbox)
if [[ "${3:-}" == "--no-sandbox" ]]; then
    sandbox_flag=()
fi

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

seeds="${CLADEFS_DIFF_SEEDS:-1 2 3}"
ops="${CLADEFS_DIFF_OPS:-400}"

# ---- Part 1: Native Linux vs. Fused Unikernel ABI + tmpfs fsx diff ----
for seed in $seeds; do
    native_dir="$work/native-$seed"
    mkdir -p "$native_dir"
    native_out="$work/native-$seed.out"
    "$native_bin" --abi --dir "$native_dir" --seed "$seed" --ops "$ops" >"$native_out"
    grep -q "^DIFF-ABI-OK$" "$native_out" || { cat "$native_out" >&2; exit 1; }

    for cpus in 1 2 4; do
        fused_out="$work/fused-$seed-c$cpus.out"
        fused_err="$work/fused-$seed-c$cpus.err"
        if ! timeout 120 "$fused_bin" --mem 256 --cpus "$cpus" --watchdog 90 "${sandbox_flag[@]}" \
            -- --abi --seed "$seed" --ops "$ops" >"$fused_out" 2>"$fused_err"; then
            echo "FAILED: diff-guest-fused --abi seed=$seed cpus=$cpus" >&2
            cat "$fused_err" >&2
            tail -60 "$fused_out" >&2
            exit 1
        fi
        # Keep only diff_guest's canonical lines (hvc0 emits CRLF; strip CR and skip kernel printk).
        tr -d '\r' <"$fused_out" | grep -E '^(mmap |vma_fuzz |fd |conc |futex |ipc |fs |fsx |DIFF-ABI-OK$)' >"$fused_out.canon"
        if ! diff -u "$native_out" "$fused_out.canon"; then
            echo "DIVERGENCE: native Linux vs. fused unikernel (seed=$seed cpus=$cpus)" >&2
            cat "$fused_err" >&2
            exit 1
        fi
    done
done

# ---- Part 2: XFS + reflink + MAP_SHARED + clean umount + xfs_repair + ro,norecovery ----
mkfs_xfs="$(command -v mkfs.xfs || true)"
xfs_repair="$(command -v xfs_repair || true)"
for d in /usr/sbin /sbin; do
    [[ -n "$mkfs_xfs" ]] || [[ ! -x "$d/mkfs.xfs" ]] || mkfs_xfs="$d/mkfs.xfs"
    [[ -n "$xfs_repair" ]] || [[ ! -x "$d/xfs_repair" ]] || xfs_repair="$d/xfs_repair"
done
if [[ -z "$mkfs_xfs" || -z "$xfs_repair" ]]; then
    echo "missing mkfs.xfs or xfs_repair (xfsprogs)" >&2
    exit 1
fi

for cpus in 1 2 4; do
    for seed in $seeds; do
        img="$work/xfs-c$cpus-s$seed.img"
        truncate -s 320M "$img"
        "$mkfs_xfs" -q -f -m reflink=1 "$img"

        rw_out="$work/xfs-rw-c$cpus-s$seed.out"
        rw_err="$work/xfs-rw-c$cpus-s$seed.err"
        if ! timeout 180 "$fused_bin" --mem 256 --cpus "$cpus" --watchdog 120 "${sandbox_flag[@]}" \
            --disk "$img" -- --xfs /dev/wda --seed "$seed" --ops "$ops" >"$rw_out" 2>"$rw_err"; then
            echo "FAILED: diff-guest-fused --xfs seed=$seed cpus=$cpus" >&2
            cat "$rw_err" >&2
            tail -60 "$rw_out" >&2
            exit 1
        fi
        tr -d '\r' <"$rw_out" | grep -q "^DIFF-XFS-OK$" || {
            echo "MISSING DIFF-XFS-OK (seed=$seed cpus=$cpus)" >&2
            cat "$rw_err" >&2
            tail -60 "$rw_out" >&2
            exit 1
        }

        if ! "$xfs_repair" -n "$img" >"$work/repair.out" 2>&1; then
            echo "FAILED: xfs_repair -n on XFS image after seed=$seed cpus=$cpus" >&2
            cat "$work/repair.out" >&2
            exit 1
        fi

        ro_out="$work/xfs-ro-c$cpus-s$seed.out"
        ro_err="$work/xfs-ro-c$cpus-s$seed.err"
        if ! timeout 120 "$fused_bin" --mem 256 --cpus "$cpus" --watchdog 90 "${sandbox_flag[@]}" \
            --disk "$img:ro" -- --xfs-verify /dev/wda --seed "$seed" --ops "$ops" >"$ro_out" 2>"$ro_err"; then
            echo "FAILED: diff-guest-fused --xfs-verify seed=$seed cpus=$cpus" >&2
            cat "$ro_err" >&2
            tail -60 "$ro_out" >&2
            exit 1
        fi
        tr -d '\r' <"$ro_out" | grep -q "^DIFF-XFS-VERIFY-OK$" || {
            echo "MISSING DIFF-XFS-VERIFY-OK (seed=$seed cpus=$cpus)" >&2
            cat "$ro_err" >&2
            tail -60 "$ro_out" >&2
            exit 1
        }
        rm -f "$img"
    done
done

echo "FUSED-DIFF-OK (seeds=[$seeds], ops=$ops, cpus=[1 2 4])"
