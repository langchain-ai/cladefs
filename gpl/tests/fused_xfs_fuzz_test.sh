#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
# Copyright 2026 The cladefs Authors. All rights reserved.
#
# Fuzzing suite for the fused wasm64 SMP unikernel:
#   1. Hostile guest-syscall fuzzer (--hostile-syscalls) on 1 and 4 CPUs under --sandbox.
#   2. Multi-CPU (4 threads / 4 CPUs) concurrent XFS + reflink CoW snapshot workload fuzzer
#      with clean unmount, host `xfs_repair -n`, and `ro,norecovery` byte-for-byte verification.
#   3. Random SIGKILL crash-point fuzzing on clean XFS: kill mid-workload -> journal replay ->
#      `xfs_repair -n` -> `ro,norecovery` verify of every fsynced CoW snapshot + seed file.
#   4. Corrupted / hostile XFS image fuzzing: mutate superblock, AG headers, btrees, refcountbt,
#      log, and extent blocks; boot under --sandbox --watchdog 15 and assert bounded failure
#      (zero hangs, zero host ASan/SIGSEGV/SIGABRT).
#
#   fused_xfs_fuzz_test.sh FUSED_BIN [--no-sandbox]
set -euo pipefail

fused_bin="$1"
sandbox_flag=(--sandbox)
if [[ "${2:-}" == "--no-sandbox" ]]; then
    sandbox_flag=()
fi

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

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

base_seed="${CLADEFS_TORTURE_SEED:-0}"
hostile_ops="${CLADEFS_HOSTILE_OPS:-2000}"
abi_torture_secs="${CLADEFS_ABI_TORTURE_SECS:-3}"
fuzz_seeds="${CLADEFS_XFS_FUZZ_SEEDS:-1 2}"
fuzz_ops="${CLADEFS_XFS_FUZZ_OPS:-150}"
crash_rounds="${CLADEFS_XFS_CRASH_ROUNDS:-3}"
corrupt_cases="${CLADEFS_XFS_CORRUPT_CASES:-16}"

# ---- Part 1: Hostile guest-syscall fuzzer (1 and 4 CPUs) ----
if [[ "$hostile_ops" -gt 0 ]]; then
    for cpus in 1 4; do
        out="$work/hostile-c$cpus.out"
        err="$work/hostile-c$cpus.err"
        if ! timeout 60 "$fused_bin" --mem 256 --cpus "$cpus" --watchdog 45 "${sandbox_flag[@]}" \
            -- --hostile-syscalls --seed "$((base_seed + 100 + cpus))" --ops "$hostile_ops" >"$out" 2>"$err"; then
            echo "FAILED: hostile-syscalls cpus=$cpus" >&2
            cat "$err" >&2
            tail -40 "$out" >&2
            exit 1
        fi
        tr -d '\r' <"$out" | grep -q "^HOSTILE-SYSCALLS-OK " || {
            echo "MISSING HOSTILE-SYSCALLS-OK (cpus=$cpus)" >&2
            cat "$err" >&2
            tail -40 "$out" >&2
            exit 1
        }
    done
fi

# ---- Part 1b: Oversubscribed multi-CPU ABI/futex/mmap/pthread/signal torture ----
if [[ "$abi_torture_secs" -gt 0 ]]; then
    out="$work/abi-torture.out"
    err="$work/abi-torture.err"
    t_watchdog=$((abi_torture_secs + 60))
    t_timeout=$((abi_torture_secs + 90))
    if ! timeout "$t_timeout" "$fused_bin" --mem 256 --cpus 4 --watchdog "$t_watchdog" "${sandbox_flag[@]}" \
        -- --abi-torture --seed "$((base_seed + 200))" --secs "$abi_torture_secs" --threads 6 \
        >"$out" 2>"$err"; then
        echo "FAILED: abi-torture secs=$abi_torture_secs" >&2
        cat "$err" >&2
        tail -40 "$out" >&2
        exit 1
    fi
    tr -d '\r' <"$out" | grep -q "^ABI-TORTURE-OK " || {
        echo "MISSING ABI-TORTURE-OK" >&2
        cat "$err" >&2
        tail -40 "$out" >&2
        exit 1
    }
    if command -v taskset >/dev/null 2>&1; then
        # Force heavy host-level preemption across 4 vCPUs (exposes SMP wake/clone races).
        p_secs=$(( abi_torture_secs < 4 ? abi_torture_secs : 4 ))
        p_out="$work/abi-torture-preempt.out"
        p_err="$work/abi-torture-preempt.err"
        if ! timeout "$((p_secs + 60))" taskset -c 0 "$fused_bin" --mem 256 --cpus 4 \
            --watchdog "$((p_secs + 40))" "${sandbox_flag[@]}" \
            -- --abi-torture --seed "$((base_seed + 201))" --secs "$p_secs" --threads 6 \
            >"$p_out" 2>"$p_err"; then
            echo "FAILED: abi-torture (taskset -c 0 preempted) secs=$p_secs" >&2
            cat "$p_err" >&2
            tail -40 "$p_out" >&2
            exit 1
        fi
        tr -d '\r' <"$p_out" | grep -q "^ABI-TORTURE-OK " || {
            echo "MISSING ABI-TORTURE-OK (preempted)" >&2
            cat "$p_err" >&2
            tail -40 "$p_out" >&2
            exit 1
        }
    fi
fi

# ---- Part 1c: Un-munmap'd writable MAP_SHARED persistence across PID 1 exit ----
ef_img="$work/exit-flush.img"
truncate -s 320M "$ef_img"
"$mkfs_xfs" -q -f -m reflink=1 "$ef_img"
if ! timeout 45 "$fused_bin" --mem 256 --cpus 2 --watchdog 30 "${sandbox_flag[@]}" \
    --disk "$ef_img" -- --xfs-exit-flush /dev/wda >"$work/ef1.out" 2>"$work/ef1.err"; then
    echo "FAILED: xfs-exit-flush write" >&2
    cat "$work/ef1.err" >&2
    tail -40 "$work/ef1.out" >&2
    exit 1
fi
if ! timeout 45 "$fused_bin" --mem 256 --cpus 2 --watchdog 30 "${sandbox_flag[@]}" \
    --disk "$ef_img" -- --xfs-exit-flush-verify /dev/wda >"$work/ef2.out" 2>"$work/ef2.err"; then
    echo "FAILED: xfs-exit-flush verify" >&2
    cat "$work/ef2.err" >&2
    tail -40 "$work/ef2.out" >&2
    exit 1
fi
tr -d '\r' <"$work/ef2.out" | grep -q "^XFS-EXIT-FLUSH-OK" || {
    echo "MISSING XFS-EXIT-FLUSH-OK" >&2
    cat "$work/ef2.err" >&2
    tail -40 "$work/ef2.out" >&2
    exit 1
}
"$xfs_repair" -n "$ef_img" >"$work/ef-repair.out" 2>&1 || {
    echo "FAILED: xfs_repair -n after exit-flush" >&2
    cat "$work/ef-repair.out" >&2
    exit 1
}
rm -f "$ef_img"

# ---- Part 2: Multi-CPU (4 threads / 4 CPUs) concurrent XFS + CoW snapshot fuzzer ----
base_img="$work/base-populated.img"
for seed in $fuzz_seeds; do
    img="$work/fuzz-s$seed.img"
    truncate -s 320M "$img"
    "$mkfs_xfs" -q -f -m reflink=1 "$img"

    out="$work/fuzz-rw-s$seed.out"
    err="$work/fuzz-rw-s$seed.err"
    if ! timeout 120 "$fused_bin" --mem 256 --cpus 4 --watchdog 90 "${sandbox_flag[@]}" \
        --disk "$img" -- --xfs-fuzz /dev/wda --seed "$seed" --ops "$fuzz_ops" --threads 4 \
        >"$out" 2>"$err"; then
        echo "FAILED: xfs-fuzz clean seed=$seed" >&2
        cat "$err" >&2
        tail -60 "$out" >&2
        exit 1
    fi
    tr -d '\r' <"$out" | grep -q "^XFS-FUZZ-OK " || {
        echo "MISSING XFS-FUZZ-OK seed=$seed" >&2
        cat "$err" >&2
        tail -60 "$out" >&2
        exit 1
    }

    if ! "$xfs_repair" -n "$img" >"$work/repair.out" 2>&1; then
        echo "FAILED: xfs_repair -n after clean xfs-fuzz seed=$seed" >&2
        cat "$work/repair.out" >&2
        exit 1
    fi

    vout="$work/fuzz-ro-s$seed.out"
    verr="$work/fuzz-ro-s$seed.err"
    if ! timeout 90 "$fused_bin" --mem 256 --cpus 4 --watchdog 60 "${sandbox_flag[@]}" \
        --disk "$img:ro" -- --xfs-fuzz-verify /dev/wda --seed "$seed" --ops "$fuzz_ops" --threads 4 \
        >"$vout" 2>"$verr"; then
        echo "FAILED: xfs-fuzz-verify clean seed=$seed" >&2
        cat "$verr" >&2
        tail -60 "$vout" >&2
        exit 1
    fi
    tr -d '\r' <"$vout" | grep -q "^XFS-FUZZ-VERIFY-OK " || {
        echo "MISSING XFS-FUZZ-VERIFY-OK seed=$seed" >&2
        cat "$verr" >&2
        tail -60 "$vout" >&2
        exit 1
    }

    if [[ ! -f "$base_img" ]]; then
        mv "$img" "$base_img"
    else
        rm -f "$img"
    fi
done

# ---- Part 3: Random SIGKILL crash-point fuzzing on clean XFS ----
for r in $(seq 1 "$crash_rounds"); do
    cseed=$((1000 + r))
    cimg="$work/crash-$r.img"
    truncate -s 320M "$cimg"
    "$mkfs_xfs" -q -f -m reflink=1 "$cimg"

    cout="$work/crash-$r.out"
    cerr="$work/crash-$r.err"
    "$fused_bin" --mem 256 --cpus 4 --watchdog 60 "${sandbox_flag[@]}" \
        --disk "$cimg" -- --xfs-fuzz /dev/wda --seed "$cseed" --ops 300 --threads 4 \
        >"$cout" 2>"$cerr" &
    pid=$!
    # Stagger kill delays (120ms, 220ms, 350ms, ...) to hit mid-commit / mid-CoW states.
    delay_ms=$((120 + (r - 1) * 110))
    python3 -c "import time; time.sleep($delay_ms / 1000.0)"
    kill -9 "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true

    # Replay XFS journal via RW mount + clean unmount.
    rout="$work/replay-$r.out"
    rerr="$work/replay-$r.err"
    if ! timeout 60 "$fused_bin" --mem 256 --cpus 2 --watchdog 45 "${sandbox_flag[@]}" \
        --disk "$cimg" -- --xfs-replay /dev/wda >"$rout" 2>"$rerr"; then
        echo "FAILED: xfs-replay after SIGKILL round=$r" >&2
        cat "$rerr" >&2
        tail -60 "$rout" >&2
        exit 1
    fi
    tr -d '\r' <"$rout" | grep -q "^XFS-REPLAY-OK$" || {
        echo "MISSING XFS-REPLAY-OK round=$r" >&2
        cat "$rerr" >&2
        tail -60 "$rout" >&2
        exit 1
    }

    if ! "$xfs_repair" -n "$cimg" >"$work/crepair.out" 2>&1; then
        echo "FAILED: xfs_repair -n after SIGKILL replay round=$r" >&2
        cat "$work/crepair.out" >&2
        exit 1
    fi

    vout="$work/cverify-$r.out"
    verr="$work/cverify-$r.err"
    if ! timeout 60 "$fused_bin" --mem 256 --cpus 4 --watchdog 45 "${sandbox_flag[@]}" \
        --disk "$cimg:ro" -- --xfs-fuzz-verify /dev/wda --seed "$cseed" --ops 300 --threads 4 \
        >"$vout" 2>"$verr"; then
        echo "FAILED: xfs-fuzz-verify after SIGKILL round=$r" >&2
        cat "$verr" >&2
        tail -60 "$vout" >&2
        exit 1
    fi
    tr -d '\r' <"$vout" | grep -q "^XFS-FUZZ-VERIFY-OK " || {
        echo "MISSING XFS-FUZZ-VERIFY-OK after SIGKILL round=$r" >&2
        cat "$verr" >&2
        tail -60 "$vout" >&2
        exit 1
    }
    rm -f "$cimg"
done

# ---- Part 4: Corrupted / hostile XFS image fuzzing (host safety & bounded failure) ----
rejected=0
survived=0
trapped=0
for idx in $(seq 1 "$corrupt_cases"); do
    bad="$work/corrupt-$idx.img"
    cp --sparse=auto "$base_img" "$bad"
    python3 - "$bad" "$idx" <<'PY'
import os, random, sys

path = sys.argv[1]
case_id = int(sys.argv[2])
rng = random.Random(0x58465300 + case_id)
size = os.path.getsize(path)

# Target XFS metadata regions (superblock, AGF/AGI/AGFL, root/btree/refcountbt blocks, AG1+,
# and internal log area around mid-image) plus random sparse offsets.
hot_offsets = [
    0, 512, 1024, 1536, 4096, 8192, 12288, 16384, 32768, 65536,
    size // 4, (size // 4) + 512, (size // 4) + 4096,
    size // 2, (size // 2) + 4096, (size // 2) + 65536,
]

with open(path, "r+b") as f:
    mode = case_id % 4
    if mode == 0:
        # Bit-flips inside metadata header / btree blocks.
        off = hot_offsets[case_id % len(hot_offsets)]
        f.seek(off)
        b = bytearray(f.read(4096))
        for _ in range(rng.randint(1, 24)):
            pos = rng.randrange(len(b))
            b[pos] ^= 1 << rng.randrange(8)
        f.seek(off)
        f.write(b)
    elif mode == 1:
        # Overwrite a metadata block with extreme values (0xff / 0x00 / random).
        off = hot_offsets[(case_id * 3) % len(hot_offsets)]
        fill = bytes([0xff] * 4096) if (case_id & 4) else os.urandom(4096)
        f.seek(off)
        f.write(fill)
    elif mode == 2:
        # Spray small corruptions across multiple AGs and btree/log regions.
        for _ in range(16):
            off = rng.choice(hot_offsets) + rng.randrange(0, 4096)
            if off < size:
                f.seek(off)
                f.write(bytes([rng.randrange(256) for _ in range(rng.randint(1, 64))]))
    else:
        # Zero a 4 KiB metadata block (e.g. root inode / btree / AGF / log header).
        off = hot_offsets[(case_id * 5) % len(hot_offsets)]
        f.seek(off)
        f.write(b"\x00" * 4096)
PY

    mout="$work/corrupt-$idx.out"
    merr="$work/corrupt-$idx.err"
    set +e
    timeout 25 "$fused_bin" --mem 256 --cpus 2 --watchdog 15 "${sandbox_flag[@]}" \
        --disk "$bad:ro" -- --xfs-corrupt /dev/wda >"$mout" 2>"$merr"
    rc=$?
    set -e
    rm -f "$bad"

    # Host safety invariants:
    # - Never timeout (rc == 124).
    # - Never die from a host fatal signal (128+SIGSEGV/SIGABRT/SIGBUS/SIGILL/SIGFPE) or sanitizer.
    if [[ "$rc" -eq 124 ]]; then
        echo "FAILED: corrupt XFS case=$idx hung past watchdog!" >&2
        cat "$merr" >&2
        tail -40 "$mout" >&2
        exit 1
    fi
    if grep -qE "ERROR: (Address|Thread|UndefinedBehavior)Sanitizer" "$merr"; then
        echo "FAILED: corrupt XFS case=$idx triggered host sanitizer!" >&2
        cat "$merr" >&2
        exit 1
    fi
    if [[ "$rc" -gt 128 && "$rc" -ne 254 ]]; then
        echo "FAILED: corrupt XFS case=$idx killed host with signal $((rc - 128)) (rc=$rc)!" >&2
        cat "$merr" >&2
        tail -40 "$mout" >&2
        exit 1
    fi
    if [[ "$rc" -eq 254 ]]; then
        trapped=$((trapped + 1))
    elif tr -d '\r' <"$mout" | grep -q "^XFS-CORRUPT-REJECTED "; then
        rejected=$((rejected + 1))
    elif tr -d '\r' <"$mout" | grep -q "^XFS-CORRUPT-SURVIVED "; then
        survived=$((survived + 1))
    fi
done

echo "FUSED-XFS-FUZZ-OK (hostile_ops=$hostile_ops, seeds=[$fuzz_seeds], crash_rounds=$crash_rounds, corrupt=$corrupt_cases [rejected=$rejected survived=$survived trapped=$trapped])"
