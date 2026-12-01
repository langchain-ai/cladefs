#!/usr/bin/env bash
# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

# Qualify cladefs's XFS DAX-disk stack before a release candidate is handed out (TASK-330):
# 1. `sandboxes` (`pgbench-xfs-dax-disk`): single-VM XFS DAX-disk pgbench sized by
#    CLADEFS_QUALIFY_SANDBOXES (`long`: 5 x 60s runs, default; `short`: 2 x 30s runs).
# 2. `soak` (`pgbench-xfs-dax-disk-forked` against RustFS): sustained forked XFS DAX-disk pgbench
#    sized to CLADEFS_QUALIFY_SOAK_SECS seconds (default 1800, at least 1200, or 0 to skip; runs
#    ceil(soak_secs / 60) x 60s iterations via CLADEFS_PGBENCH_RUNS / CLADEFS_PGBENCH_RUN_SECS).
#    Note: the retired Fxfs `sandboxes.sh` and degrading-proxy `fxfs-guest-bucket-soak` workloads
#    were removed with Fxfs; bucket-fault degradation is not injected by this script.
# 3. Every extent daemon of both parts is held to its design's budgets (scripts/budgets.py,
#    scripts/qualify-budgets.py, TASK-330.2). On Linux with KVM, as root, as scripts/test-e2e.sh
#    runs guests; what that takes from the environment passes through, such as CLADEFS_GUEST_KERNEL,
#    and CLADEFS_E2E_PREBUILT with CLADEFS_E2E_HARNESS. CLADEFS_SANDBOX_DISK is the working disk
#    (default: RESULTS's).
#
#   qualify.sh RESULTS
#
# RESULTS gets each part's results (sandboxes/, soak/) and what was measured, as the fs bench's
# results are (bench-*.json): the cases' measurements and the checks they failed, and the
# daemons' budgets' (bench-budgets.json, scripts/qualify-budgets.py), which scripts/bench-ab.py
# compares (scripts/bench-ab-host.sh's CLADEFS_AB_SUITE=qualify, TASK-330.4). Not the cells,
# images and caches a failed case leaves, gigabytes of them. What others wrote to its disk
# meanwhile is its caller's to record, the A/B's each round (scripts/contamination.py, TASK-375);
# by hand: `contamination.py run RESULTS -- qualify.sh RESULTS`.
#
# A part that leaves no result of its own (its bench-*.json) didn't run, whatever it said: that is
# a failed check of its own (PART.not-run, in the part's place), said loudly, never a metric left
# out. Exits 0 if every part passed, 1 if a check failed, 3 if a part didn't run, 2 if it couldn't
# start.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
results=${1:?usage: qualify.sh RESULTS}
mode=${CLADEFS_QUALIFY_SANDBOXES:-long}
soak_secs=${CLADEFS_QUALIFY_SOAK_SECS:-1800}
[[ $mode == short || $mode == long ]] ||
    { echo "CLADEFS_QUALIFY_SANDBOXES is short or long" >&2; exit 2; }
[[ $soak_secs =~ ^[0-9]+$ ]] || { echo "CLADEFS_QUALIFY_SOAK_SECS is a count of seconds" >&2; exit 2; }
(( soak_secs == 0 || soak_secs >= 1200 )) ||
    { echo "CLADEFS_QUALIFY_SOAK_SECS is 0 or 1200 at least" >&2; exit 2; }
mkdir -p "$results"
results=$(cd "$results" && pwd)
# What it measured is every bench-*.json there: an earlier run's would be this one's.
if compgen -G "$results/bench-*.json" > /dev/null; then
    echo "$results holds an earlier run's results: name a new directory." >&2
    exit 2
fi
export CLADEFS_BENCH_RESULTS=$results
export CLADEFS_SANDBOX_DISK=${CLADEFS_SANDBOX_DISK:-$results}

# not_run PART FILE: unless the part PART left its result, RESULTS/FILE, writes one in its place
# whose one check, PART.not-run, failed, and says so.
not_run=0
not_run() {
    local part=$1 file=$results/$2
    [[ ! -f $file ]] || return 0
    echo "qualify: NOT RUN: $part left no result ($2): see its log, $results/$part" >&2
    printf '{"case": "%s", "backend": "%s", "host_os": "linux", "vmm": "firecracker", "iterations": 0, "results": [], "failures": {"%s.not-run": 1}, "failed": ["%s: not run: it left no result; see %s/"]}\n' \
        "$part" "$part" "$part" "$part" "$part" > "$file"
    not_run=1
}

if [[ $mode == short ]]; then
    sandbox_runs=2
    sandbox_run_secs=30
else
    sandbox_runs=5
    sandbox_run_secs=60
fi

status=0 parts=(sandboxes)
echo "== xfs dax-disk pgbench ($mode: ${sandbox_runs}x${sandbox_run_secs}s)" >&2
CLADEFS_PGBENCH_RUNS=$sandbox_runs CLADEFS_PGBENCH_RUN_SECS=$sandbox_run_secs \
    CLADEFS_E2E_RESULTS="$results/sandboxes" \
    "$root/scripts/test-e2e.sh" pgbench-xfs-dax-disk || status=1
not_run sandboxes bench-pgbench-xfs-dax-disk.json
if (( soak_secs > 0 )); then
    parts+=(soak)
    soak_runs=$(( (soak_secs + 59) / 60 ))
    echo "== xfs dax-disk forked RustFS soak (${soak_secs} s: ${soak_runs}x60s)" >&2
    soak_bucket=$(mktemp -d "$results/soak-bucket.XXXXXX")
    CLADEFS_PGBENCH_RUNS=$soak_runs CLADEFS_PGBENCH_RUN_SECS=60 \
        CLADEFS_E2E_RESULTS="$results/soak" \
        CLADEFS_RUSTFS_DATA="$soak_bucket" CLADEFS_RUSTFS_LOG="$results/soak-rustfs.log" \
        "$root/scripts/test-e2e-rustfs.sh" pgbench-xfs-dax-disk-forked || status=1
    rm -r "$soak_bucket"
    not_run soak bench-pgbench-xfs-dax-disk-forked.json
fi
"$root/scripts/qualify-budgets.py" "$results" "${parts[@]}" || status=1
not_run budgets bench-budgets.json
# What a failed case leaves of its cells, buckets, caches, images and roots: not results.
find "$results" -mindepth 2 -type d \( -name '*.root' -o -name '*.data' -o -name '*.base' \
    -o -name '*-cache' -o -name '.cladefsd-cache.*' -o -name '*.bucket' -o -name 'store-*' \
    -o -name sandbox-image -o -name rootfs -o -name extents -o -name '*-disk[0-9]*' \
    -o -name '.cladefsd-disk*' \) -prune -exec rm -rf {} +
find "$results" -type f \( -name '*.ext4' -o -name '*.img' \) -delete
if (( not_run )); then status=3; fi
echo "qualify: exit $status, results in $results" >&2
exit "$status"
