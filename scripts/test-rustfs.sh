#!/usr/bin/env bash
# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

# Run the cells' tests against RustFS, an S3 server (github.com/rustfs/rustfs, Apache-2.0), on
# this machine, as scripts/lib/rustfs.sh starts it, a process, its bucket made: run the S3
# tests (ignored in the workspace's run), collect what they left, and stop it. CI's object-stores
# job runs it (TASK-149.20).
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
source "$root/scripts/lib/rustfs.sh"
source "$root/scripts/lib/bazel-test.sh"
bazel_check_test_args "$0" "$@"
# The prefixes of their own that tests made under the bucket's (crates/cladefs/tests/cells.rs's
# s3_url), one URL a line: each a bucket the collector visits too (board 16092).
urls=$(mktemp)
rustfs_start
trap 'rustfs_stop; rm -f "$urls"' EXIT
(
    cd "$root"
    CLADEFS_S3_URL=s3://cladefs/test CLADEFS_S3_URLS=$urls \
        bazel_run_filtered_tests --ignored-only --sequential 'rustfs' \
        //crates/bucket_cell:bucket_cell_test_bin \
        //crates/cladefs:cells_test_bin
    # The collector, over what the tests left: it holds no key (doc-27).
    bazel build //crates/bucket_cell:cladefs-gc
    gc_bin="$(bazel cquery --output=files //crates/bucket_cell:cladefs-gc 2>/dev/null | head -n 1)"
    mapfile -t logged < "$urls"
    for url in s3://cladefs/test "${logged[@]}"; do
        "$gc_bin" "$url"
    done
)
