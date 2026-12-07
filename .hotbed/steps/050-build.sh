# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.
# hotbed: every-pull
set -euo pipefail
git submodule update --init vendor/firecracker
cargo fetch --locked
# Clean stale target/debug artifacts when .cargo/config.toml, rust-toolchain.toml, Cargo.toml
# profiles, or this step change so incremental base freshens do not keep two full copies of
# target/debug and hit ENOSPC.
cfg_stamp="target/.build-config-$((cat .cargo/config.toml rust-toolchain.toml .hotbed/steps/050-build.sh; awk '/^\[profile\./,0' Cargo.toml) | sha256sum | cut -c1-16)"
if [ ! -f "$cfg_stamp" ]; then
  rm -rf target/debug target/.build-config-*
  mkdir -p target
fi
# Both x86_64 (rustc bundled rust-lld) and aarch64 (.cargo/config.toml -fuse-ld=lld) link with lld
# (~0.5-0.7 GiB private RssAnon per debug link; file-backed mmap is shared/reclaimable).
# Scale CARGO_BUILD_JOBS from HOTBED_MEMORY_BYTES (2 GiB/job) capped by nproc (and 32 max) so
# smaller VMs (e.g. asahimbp at 8 GiB -> 4 jobs) stay within RAM while large build nodes use
# their cores instead of crawling at 4 jobs.
mem_bytes="${HOTBED_MEMORY_BYTES:-}"
if [ -z "$mem_bytes" ]; then
  cg_max=$(cat /sys/fs/cgroup/memory.max 2>/dev/null || echo max)
  if [ "$cg_max" != "max" ] && [ -n "$cg_max" ]; then
    mem_bytes="$cg_max"
  else
    mem_kb=$(awk "/^MemTotal:/{print \$2}" /proc/meminfo 2>/dev/null || echo 0)
    mem_bytes=$((mem_kb * 1024))
  fi
fi
ncpu=$(nproc 2>/dev/null || echo 4)
max_jobs=$ncpu
if [ "$max_jobs" -gt 32 ]; then max_jobs=32; fi
jobs=$(( mem_bytes / (2 * 1024 * 1024 * 1024) ))
if [ "$jobs" -lt 1 ]; then jobs=1; fi
if [ "$jobs" -gt "$max_jobs" ]; then jobs="$max_jobs"; fi
echo "build: HOTBED_MEMORY_BYTES=${HOTBED_MEMORY_BYTES:-unset} mem_bytes=$mem_bytes nproc=$ncpu -> CARGO_BUILD_JOBS=$jobs"
# Disable incremental caches during base builds (saves ~6 GiB peak/stored footprint without
# invalidating crate .rlib reuse in forked workspaces).
UCD_ZIP=$PWD/target/UCD-12.1.0.zip CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS="$jobs" \
  cargo build --workspace --tests --locked
# Drop any leftover incremental dir from earlier builds.
rm -rf target/debug/incremental
touch "$cfg_stamp"
