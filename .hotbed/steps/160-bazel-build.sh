# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.
# hotbed: every-pull
set -euo pipefail
if [ ! -f MODULE.bazel ]; then exit 0; fi
git submodule update --init vendor/firecracker
# Scale --jobs from HOTBED_MEMORY_BYTES (2 GiB/job, clamped to 1..4) and cap Bazel's JVM heap
# so base freshening fits comfortably in smaller VMs (e.g. asahimbp).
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
jobs=$(( mem_bytes / (2 * 1024 * 1024 * 1024) ))
if [ "$jobs" -lt 1 ]; then jobs=1; fi
if [ "$jobs" -gt 4 ]; then jobs=4; fi
echo "bazel-build: HOTBED_MEMORY_BYTES=${HOTBED_MEMORY_BYTES:-unset} mem_bytes=$mem_bytes -> --jobs=$jobs"
trap 'bazel --host_jvm_args=-Xmx2g shutdown >/dev/null 2>&1 || true' EXIT
bazel --host_jvm_args=-Xmx2g build --jobs="$jobs" \
  //:release_bins \
  //crates/cladefs_core:cladefs_core_for_test \
  //crates/cladefs_wire:cladefs_wire_test \
  //crates/virtio_extent:virtio_extent \
  //crates/sqlite_cladefs:sqlite_cladefs \
  //go/... \
  //guest/sim:all
bazel --host_jvm_args=-Xmx2g shutdown
