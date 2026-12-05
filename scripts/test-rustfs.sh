#!/usr/bin/env bash
# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

# Run the cells' tests against RustFS, an S3 server (github.com/rustfs/rustfs, Apache-2.0), on
# this machine, as scripts/lib/rustfs.sh starts it, a process, its bucket made: run the S3
# tests (ignored in the workspace's run), collect what they left, and stop it. CI's object-stores
# job runs it (TASK-149.20). Arguments are passed to cargo nextest.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
source "$root/scripts/lib/rustfs.sh"
# The prefixes of their own that tests made under the bucket's (crates/cladefs/tests/cells.rs's
# s3_url), one URL a line: each a bucket the collector visits too (board 16092).
urls=$(mktemp)
rustfs_start
trap 'rustfs_stop; rm -f "$urls"' EXIT
CLADEFS_S3_URL=s3://cladefs/test CLADEFS_S3_URLS=$urls cargo nextest run \
    --manifest-path "$root/Cargo.toml" -p bucket_cell -p cladefs --run-ignored only \
    -E 'test(/rustfs/)' "$@"
# The collector, over what the tests left: it holds no key (doc-27).
mapfile -t logged < "$urls"
for url in s3://cladefs/test "${logged[@]}"; do
    cargo run --quiet --manifest-path "$root/Cargo.toml" -p bucket_cell --bin cladefs-gc -- "$url"
done
