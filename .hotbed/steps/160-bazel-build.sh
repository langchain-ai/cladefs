# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.
# hotbed: every-pull
set -euo pipefail
if [ ! -f MODULE.bazel ]; then exit 0; fi
git submodule update --init vendor/firecracker vendor/tlx vendor/sashiko
source .hotbed/build-resources.sh
heap_gib=2
if (( mem_bytes >= 32 * gib )); then heap_gib=4; fi
# -Xmx covers only the Java heap. Leave another 2 GiB for native JVM
# memory, the guest kernel and filesystem cache. At 8 GiB this leaves
# room for two concurrent Rust compiles or links (board 17822).
jobs=$(build_jobs "$((heap_gib + 2))")
# --jobs limits actions, but a single optimized rustc can use every
# vCPU for LLVM and exhaust an 8 GiB VM (board 17822). Constrain this
# step before starting the server so its descendants inherit the same
# budget. Select from the allowed CPUs, which need not start at zero.
if [[ $OSTYPE == linux* ]] && (( jobs < ncpu )); then
  python3 - "$BASHPID" "$jobs" <<'PYTHON'
import os
import sys

pid, jobs = map(int, sys.argv[1:])
os.sched_setaffinity(pid, sorted(os.sched_getaffinity(pid))[:jobs])
PYTHON
fi
echo "bazel-build: mem_bytes=$mem_bytes nproc=$ncpu --jobs=$jobs -Xmx${heap_gib}g"
export CARGO_BAZEL_ISOLATED="${CARGO_BAZEL_ISOLATED:-false}"
export CARGO_BAZEL_TIMEOUT="${CARGO_BAZEL_TIMEOUT:-1800}"

# Start once, even on a cold VM where the first JVM can take over 120s.
# Keep the wrapper's persistent output root and let Bazel validate every
# pull, including the commit embedded in cladefs_core.
bazel_cmd=(bazel --local_startup_timeout_secs=300 "--host_jvm_args=-Xmx${heap_gib}g")
trap '"${bazel_cmd[@]}" shutdown' EXIT

# Gazelle runs the Go compiler during repository setup, outside --jobs.
# Finish that cold bootstrap before the Rust repositories compete for I/O
# (board 17781). Analyze only the client since daemon_test builds cladefsd.
"${bazel_cmd[@]}" build --jobs="$jobs" --nobuild //go/cladefsd/v1:cladefsdv1
"${bazel_cmd[@]}" build --jobs="$jobs" \
  //vendor:sashiko_opt \
  //:release_bins \
  //crates/... \
  //go/... \
  //guest/tests/... \
  //scripts/tests:all
# Exercise the optimized tlx checker on the smallest model.
"${bazel_cmd[@]}" test --jobs="$jobs" //specs:placed_parts_tla_test
"${bazel_cmd[@]}" build --jobs="$jobs" --config=madsim //:madsim_tests
"${bazel_cmd[@]}" build --jobs="$jobs" --config=sim \
  //crates/local_cell:shuttle_test \
  //crates/local_cell:local_cell_sim_test
