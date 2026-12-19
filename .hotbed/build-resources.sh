# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

# The kernel and Bazel run in succession. Each gets the VM's CPUs (at most
# 32) and one job per 2 GiB, after the caller's memory reservation.
gib=$((1024 * 1024 * 1024))
mem_bytes=${HOTBED_MEMORY_BYTES:-}
if [[ -z $mem_bytes ]]; then
  mem_kb=$(awk '/^MemTotal:/{print $2}' /proc/meminfo)
  mem_bytes=$((mem_kb * 1024))
fi
if [[ -r /sys/fs/cgroup/memory.max ]]; then
  read -r limit < /sys/fs/cgroup/memory.max
  if [[ $limit != max ]] && (( limit < mem_bytes )); then mem_bytes=$limit; fi
fi
ncpu=$(nproc)
build_jobs() {
  local reserved_gib=$1 max_jobs=${2:-32} jobs
  jobs=$(( (mem_bytes / gib - reserved_gib) / 2 ))
  if (( jobs < 1 )); then jobs=1; fi
  if (( jobs > ncpu )); then jobs=$ncpu; fi
  if (( jobs > max_jobs )); then jobs=$max_jobs; fi
  echo "$jobs"
}

# A shared workspace may see the entire worker. Keep its heap at 2 GiB.
# Setup and CI retain their existing heap thresholds.
bazel_resources() {
  heap_gib=2
  if [[ ${2:-} != workspace ]] && (( mem_bytes >= 32 * gib )); then heap_gib=4; fi
  # -Xmx covers only the Java heap. Leave another 2 GiB for native JVM
  # memory, the guest kernel and filesystem cache. At 8 GiB this leaves
  # room for two concurrent Rust compiles or links (board 17822).
  jobs=$(build_jobs "$((heap_gib + 2))" "${1:-}")
  # --jobs limits actions, but a single optimized rustc can use every
  # vCPU for LLVM and exhaust an 8 GiB VM (board 17822). Constrain this
  # shell before starting the server so its descendants inherit the same
  # budget. Select from the allowed CPUs, which need not start at zero.
  if [[ $OSTYPE == linux* ]] && (( jobs < ncpu )); then
    python3 - "$BASHPID" "$jobs" <<'PYTHON'
import os
import sys

pid, jobs = map(int, sys.argv[1:])
os.sched_setaffinity(pid, sorted(os.sched_getaffinity(pid))[:jobs])
PYTHON
  fi
  # Setup already owns the budget, including for its final shutdown.
  export CLADEFS_BAZEL_RESOURCES_SET=1
  echo "bazel-build: mem_bytes=$mem_bytes nproc=$ncpu --jobs=$jobs -Xmx${heap_gib}g"
}
