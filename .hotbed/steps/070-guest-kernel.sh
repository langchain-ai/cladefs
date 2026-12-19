# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.
# hotbed: every-pull
# The guest kernel is x86-64's: other nodes build none (scripts/guest-kernel.sh, board 7427).
# Its build's log goes to a file, which the base keeps; a failed build's is printed, as a failed
# base is thrown away with it.
if [ "$(uname -m)" = x86_64 ]; then
  log=target/guest-kernel-step.log
  source .hotbed/build-resources.sh
  jobs=$(build_jobs 0)
  echo "guest-kernel: mem_bytes=$mem_bytes nproc=$ncpu jobs=$jobs"
  CLADEFS_GUEST_KERNEL_JOBS=$jobs CLADEFS_GUEST_KERNEL_LOG=$log scripts/guest-kernel.sh || {
    status=$?
    echo "scripts/guest-kernel.sh failed ($status); its build's log, $log:" >&2
    cat "$log" >&2
    exit "$status"
  }
fi
