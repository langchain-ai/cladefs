#!/usr/bin/env bash
# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

# cladefs: board 16307: makes cells and boots VMs against a real GCS bucket, and fails on a missed
# latency budget. Every other run of ours uses a file bucket (spaced as GCS is since board 16307,
# CLADEFS_BUCKET_REWRITE_EVERY); this one pays GCS itself: its per-object write spacing, its
# latency, its errors, which no run paid before a client found a VM's boot spending 6.6 s of 8.4 s
# in control RPCs on GCS (board 16305). It runs as hotbed's schedule `gcs-budgets` (below), in an
# amd64 workspace with KVM, at the head of main.
#
# Two parts, each under a prefix of the run's own in the bucket:
#
# 1. The control RPCs of a VM's boot, each under 100 ms at Ordered
#    (crates/cladefs/tests/latency_budget.rs, CLADEFS_BUDGET_BUCKET): ForkCell, ResizeCell,
#    PlaceCell, StatCell, CreateCell, ServeMemory, DeleteCell. A real bucket's world lists no RPC as
#    known over (tests/budget-known): every miss fails.
# 2. VMs booted on XFS-DAX forks of one base (the guest case cells-per-host-dax), a few, each
#    boot's cell work under 100 ms (CELL_BUDGET_MS, guest/tests/test_cases/src/test_cells_per_host.rs):
#    a boot whose cell work misses it, two windows in a row, stops the ramp short of its floor,
#    which fails the case.
#
#   scripts/gcs-budgets.sh [RESULTS]
#
# RESULTS (default: a new temporary directory) gets the guest case's logs and the summary,
# cells.md. Needs CLADEFS_GCS_BUDGET_BUCKET, `gs://BUCKET`, a bucket of project
# echophase-connectome-test the credentials may write and list, with a lifecycle rule deleting
# objects a day old (each run leaves its prefix); and GCS credentials as object_store reads them:
# GOOGLE_SERVICE_ACCOUNT_KEY (a service account's key, its JSON), or GOOGLE_APPLICATION_CREDENTIALS
# or GOOGLE_SERVICE_ACCOUNT (a key file's path, outside /tmp: part 1's test runs in Bazel's
# sandbox, whose /tmp is a fresh one of its own). GOOGLE_ZONAL says whether the bucket is zonal
# (default false: a regional bucket, as gs://echophase-cladefs-gcs-budgets is), in place of asking
# Cloud Storage, which needs storage.buckets.get, a right the key's objects-only account lacks
# (docs/operating.md). CLADEFS_GCS_BUDGET_VMS is how many VMs part 2 boots (default 8).
#
# The schedule (hotbed skills get hotbed-schedules), the key passed as the run's environment, which
# `hotbed schedule show` prints as it is (hotbed has no secret store for schedules): so the key is
# of a service account of the bucket's alone, granted nothing beyond it.
#
#   hotbed schedule add gcs-budgets -r cladefs --cron '30 4 * * *' --arch amd64 --kind test \
#       --hard-limit 3h -d "control RPC and VM boot budgets against real GCS (board 16307)" \
#       --env CLADEFS_GCS_BUDGET_BUCKET=gs://BUCKET --env GOOGLE_SERVICE_ACCOUNT_KEY="$(cat KEY.json)" \
#       -- scripts/gcs-budgets.sh
#
# A missed budget is a bug: each gets a board task (type=bug, tag.nightly=yes), as the nightly's
# failures do.
set -euo pipefail
repo=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
bucket=${CLADEFS_GCS_BUDGET_BUCKET:-}
[[ $bucket =~ ^gs://[a-z0-9][a-z0-9._-]*[a-z0-9]$ ]] ||
    { echo "CLADEFS_GCS_BUDGET_BUCKET names no GCS bucket (gs://BUCKET): ${bucket:-unset}" >&2; exit 2; }
credentials=(GOOGLE_SERVICE_ACCOUNT_KEY GOOGLE_APPLICATION_CREDENTIALS GOOGLE_SERVICE_ACCOUNT)
given=()
for name in "${credentials[@]}"; do
    if [[ -n ${!name:-} ]]; then given+=("$name"); fi
done
(( ${#given[@]} > 0 )) ||
    { echo "no GCS credentials: set one of ${credentials[*]}" >&2; exit 2; }
export GOOGLE_ZONAL=${GOOGLE_ZONAL:-false}
[[ $GOOGLE_ZONAL == true || $GOOGLE_ZONAL == false ]] ||
    { echo "GOOGLE_ZONAL is true or false: $GOOGLE_ZONAL" >&2; exit 2; }
vms=${CLADEFS_GCS_BUDGET_VMS:-8}
[[ $vms =~ ^[1-9][0-9]*$ ]] || { echo "CLADEFS_GCS_BUDGET_VMS is a count" >&2; exit 2; }
results=${1:-$(mktemp -d)}
mkdir -p "$results"
results=$(cd "$results" && pwd)
# The run's own prefix, so that runs never meet, and each leaves what the lifecycle rule deletes.
run=$(date -u +%Y%m%d-%H%M%S)-$$
prefix="$bucket/budgets/$run"
echo "gcs-budgets: run $run, in $prefix; results in $results" >&2
status=0

# 1. The control RPCs' budgets, a daemon of the test's process on the bucket.
test_env=(--test_env=CLADEFS_BUDGET_BUCKET="$prefix/rpcs" --test_env=GOOGLE_ZONAL)
for name in "${given[@]}"; do test_env+=("--test_env=$name"); done
(cd "$repo" && CLADEFS_BUDGET_BUCKET="$prefix/rpcs" bazel test //crates/cladefs:latency_budget_test \
    "${test_env[@]}" --test_output=all --cache_test_results=no) || status=1

# 2. VMs booted on forks of one base, each boot's cell work within its budget. Spacing is GCS's
# own: no file bucket's to add.
CLADEFSD_BUCKET="$prefix/boots" CLADEFS_BUCKET_REWRITE_EVERY=0 CLADEFS_E2E_RESULTS="$results/e2e" \
    CLADEFS_CELLS_MAX="$vms" CLADEFS_CELLS_FLOOR="$vms" CLADEFS_CELLS_STEP=4 \
    CLADEFS_E2E_REPEATS=1 "$repo/scripts/test-e2e.sh" cells-per-host-dax || status=1
# Its summary, judged of the one case run here, held to the VMs it was told to boot.
"$repo/scripts/cells-per-host.py" --case cells-per-host-dax --floor "cells-per-host-dax=$vms" \
    --json "$results/cells.json" "$results" > "$results/cells.md" || status=1
cat "$results/cells.md" >&2
exit "$status"
