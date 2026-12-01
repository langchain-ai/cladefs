#!/usr/bin/env bash
# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

# The performance gate on the test host (TASK-131.5, TASK-164.5), each run of scripts/test-host.sh
# a measurement there, alone and on CPUs of its own (CLADEFS_TEST_HOST_BENCH=1). One VM a case
# (RESULTS/single, `--tag perf-single`): pgbench on XFS and ext4 over cladefs DAX-backed virtual
# disks (fresh and forked from a base), ext4 with DAX on virtio-pmem (a static DAX baseline), and
# ext4 on virtio-blk with unsafe and writeback caching (TASK-91.8). Then the density run
# (RESULTS/density, `--tag perf-density`): CLADEFS_PERF_GATE_VMS VMs (default 3) on forks of a base
# holding the database, all served by one daemon, each making CLADEFS_PERF_GATE_DENSITY_RUNS runs
# (default 2) and kept running until the last's are done, the host's memory measured as each is
# added. Then scripts/pgbench-gate.py over both, which writes RESULTS/gate.json, and
# scripts/pgbench-steps.py, each case's runs step by step in RESULTS/steps.md (and steps.json). It
# fails if a run, a required case/gate, or a threshold fails.
#
# Usage: perf-gate-host.sh [--nested] RESULTS [PHASE...]
#
# The test host (CLADEFS_TEST_HOST, scripts/lib/host.sh) is of the kind the numbers are reported as:
# bare metal, as the test host is, by default; with --nested, a VM whose guests are nested. Numbers
# of the two kinds are not compared. The PHASEs, in order, of `single`, `density` and `gate`, all
# three by default: each a run of its own, `gate` reading both runs' results in RESULTS. A release
# guest kernel unless CLADEFS_GUEST_KERNEL_BUILD says otherwise; each Firecracker in its jailer's
# jail, as production runs it, unless CLADEFS_FIRECRACKER_JAIL is set empty (TASK-172: a jailed VM
# process's DAX window budgets its mappings as the host allows, as an unjailed one's does);
# CLADEFS_GATE_* are the gates' thresholds (pgbench-gate.py), and every other CLADEFS_* and
# CLADEFSD_* reaches the test host (test-host.sh), CLADEFS_GUEST_CMDLINE among them.
set -euo pipefail
repo=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
usage() { echo "Usage: $0 [--nested] RESULTS [single|density|gate]..." >&2; exit 2; }
kind=bare-metal
if [[ ${1:-} == --nested ]]; then
    kind=nested
    shift
fi
(( $# >= 1 )) || usage
results=$1
shift
phases=("$@")
(( ${#phases[@]} > 0 )) || phases=(single density gate)
for phase in "${phases[@]}"; do
    [[ $phase =~ ^(single|density|gate)$ ]] || usage
done
# The suites (`runner list --tag perf-single`, `--tag perf-density`).
single="--tag perf-single"
density="--tag perf-density"
export CLADEFS_WORKSPACE_TESTS=0 CLADEFS_E2E_REPEATS=1 CLADEFS_TEST_HOST_BENCH=1
export CLADEFS_GUEST_KERNEL_BUILD=${CLADEFS_GUEST_KERNEL_BUILD:-release}
export CLADEFS_FIRECRACKER_JAIL=${CLADEFS_FIRECRACKER_JAIL-1}
status=0
for phase in "${phases[@]}"; do
    case $phase in
        single)
            CLADEFS_E2E_TEST=$single "$repo/scripts/test-host.sh" "$results/single" || status=$?
            ;;
        density)
            CLADEFS_PGBENCH_VMS=${CLADEFS_PERF_GATE_VMS:-3} \
                CLADEFS_PGBENCH_RUNS=${CLADEFS_PERF_GATE_DENSITY_RUNS:-2} CLADEFS_E2E_TEST=$density \
                "$repo/scripts/test-host.sh" "$results/density" || status=$?
            ;;
        gate)
            density_vms=${CLADEFS_PERF_GATE_VMS:-3}
            "$repo/scripts/pgbench-gate.py" --host "$kind" --json "$results/gate.json" \
                --require xfs-dax-disk --require xfs-dax-disk-forked \
                --require xfs-dax-disk-density --require ext4-dax-pmem \
                --require ext4-blk-unsafe --require ext4-blk-writeback \
                --require-vms "xfs-dax-disk-density:$density_vms" \
                --require-gate xfs-dax-disk:xfs-static-dax \
                --require-gate xfs-dax-disk:xfs-unsafe-dax \
                --require-gate xfs-dax-disk:xfs-writeback-dax \
                --require-gate xfs-dax-disk-density:density \
                --require-gate xfs-dax-disk-density:density-memory-mib \
                "$results/single" "$results/density" || status=$?
            # Each case's runs step by step, as the sandbox team's harness reports them (TASK-91.8).
            "$repo/scripts/pgbench-steps.py" --json "$results/steps.json" "$results/single" \
                "$results/density" > "$results/steps.md" || status=$?
            ;;
    esac
done
exit "$status"
