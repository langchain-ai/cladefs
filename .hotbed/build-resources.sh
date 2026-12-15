# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

# The kernel and Bazel run in succession. Each gets the VM's CPUs (at most
# 32) and one job per 2 GiB, after reserving Bazel's heap where applicable.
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
  local reserved_gib=$1 jobs
  jobs=$(( (mem_bytes / gib - reserved_gib) / 2 ))
  if (( jobs < 1 )); then jobs=1; fi
  if (( jobs > ncpu )); then jobs=$ncpu; fi
  if (( jobs > 32 )); then jobs=32; fi
  echo "$jobs"
}
