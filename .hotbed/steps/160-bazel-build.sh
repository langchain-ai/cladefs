# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.
# hotbed: every-pull
set -euo pipefail
if [ ! -f MODULE.bazel ]; then exit 0; fi
git submodule update --init vendor/firecracker vendor/tlx
# Reclaim stale Cargo target/debug artifacts left by the retired 050-build.sh step.
rm -rf target/debug target/.build-config-*
# Scale --jobs from HOTBED_MEMORY_BYTES (2 GiB/job) capped by nproc (and 32 max) so smaller VMs
# (e.g. asahimbp at 8 GiB -> 4 jobs) stay within RAM while large build nodes (e.g. 48-CPU
# vultr-ams-b0c0) do not crawl at 4 jobs and hit the 2h freshen timeout compiling V8.
mem_bytes="${HOTBED_MEMORY_BYTES:-}"
if [ -z "$mem_bytes" ]; then
  cg_max=$(cat /sys/fs/cgroup/memory.max 2>/dev/null || echo max)
  if [ "$cg_max" != "max" ] && [ -n "$cg_max" ]; then
    mem_bytes="$cg_max"
  else
    mem_kb=$(awk '/^MemTotal:/{print $2}' /proc/meminfo 2>/dev/null || echo 0)
    mem_bytes=$((mem_kb * 1024))
  fi
fi
ncpu=$(nproc 2>/dev/null || echo 4)
max_jobs=$ncpu
if [ "$max_jobs" -gt 32 ]; then max_jobs=32; fi
jobs=$(( mem_bytes / (2 * 1024 * 1024 * 1024) ))
if [ "$jobs" -lt 1 ]; then jobs=1; fi
if [ "$jobs" -gt "$max_jobs" ]; then jobs="$max_jobs"; fi
jvm_xmx=2g
if [ "$mem_bytes" -ge $((32 * 1024 * 1024 * 1024)) ]; then jvm_xmx=4g; fi
echo "bazel-build: HOTBED_MEMORY_BYTES=${HOTBED_MEMORY_BYTES:-unset} mem_bytes=$mem_bytes nproc=$ncpu -> --jobs=$jobs -Xmx$jvm_xmx"
export CARGO_BAZEL_ISOLATED="${CARGO_BAZEL_ISOLATED:-false}"
export CARGO_BAZEL_TIMEOUT="${CARGO_BAZEL_TIMEOUT:-1800}"
trap 'bazel "--host_jvm_args=-Xmx${jvm_xmx}" shutdown >/dev/null 2>&1 || true' EXIT
bazel "--host_jvm_args=-Xmx${jvm_xmx}" build --jobs="$jobs" \
  //:release_bins \
  //crates/... \
  //go/... \
  //guest/tests/... \
  //scripts/tests:all
bazel "--host_jvm_args=-Xmx${jvm_xmx}" build --jobs="$jobs" --config=madsim //:madsim_tests
bazel "--host_jvm_args=-Xmx${jvm_xmx}" build --jobs="$jobs" --config=sim \
  //crates/local_cell:shuttle_test \
  //crates/local_cell:local_cell_sim_test
bazel "--host_jvm_args=-Xmx${jvm_xmx}" shutdown
