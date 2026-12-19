#!/usr/bin/env bash
# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

# Both Linux matrices run one part per job.
set -euo pipefail
case ${CLADEFS_TEST_PARTS:?} in
    workspace|unit|firecracker)
        # DAX faults through /dev/userfaultfd, root-only on the runner.
        sudo setfacl -m "u:$USER:rw" /dev/userfaultfd
        ;;
esac
case $CLADEFS_TEST_PARTS in
    scripts|clippy) ;;
    *)
        # Three daemon tests ran out of space in /tmp. Use the root disk.
        sudo mkdir -p /mnt/tmp
        sudo chown "$USER" /mnt/tmp
        export TMPDIR=/mnt/tmp
        df -h /tmp /mnt
        ;;
esac
# shellcheck disable=SC2086 # EXTRA_ARGS holds optional passthrough flags
exec scripts/test.sh --no-fail-fast $EXTRA_ARGS
