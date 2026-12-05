#!/usr/bin/env bash
# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.
#
# True cross-backend interop test (review 514 #3290):
# Runs TWO separately compiled binaries against the exact same on-disk bucket directory:
#   - pure_interop_bin:   pure-Rust crypto + bucket_cell/wasm-client (NO aws-lc-rs, NO full)
#   - native_interop_bin: real aws-lc-rs + bucket_cell/full Writer + BucketKms

set -euo pipefail

PURE_BIN="$1"
NATIVE_BIN="$2"
BUCKET_DIR="${TEST_TMPDIR:-$(mktemp -d)}/cross_backend_bucket"
mkdir -p "$BUCKET_DIR"

echo "[1/4] pure-crypto + wasm-client: create base cell, write, version, checkpoint"
"$PURE_BIN" step1 "$BUCKET_DIR"

echo "[2/4] native aws-lc-rs + bucket_cell/full: verify base + checkpoint, fork, write"
"$NATIVE_BIN" step2 "$BUCKET_DIR"

echo "[3/4] pure-crypto + wasm-client: take over native fork, verify aws-lc-rs bytes, write & version"
"$PURE_BIN" step3 "$BUCKET_DIR"

echo "[4/4] native aws-lc-rs + bucket_cell/full: verify pure takeover, commit tag epoch, checkpoint & bytes"
"$NATIVE_BIN" step4 "$BUCKET_DIR"

echo "PASS: true cross-backend interop (pure-crypto/wasm-client <-> aws-lc-rs/full)"
