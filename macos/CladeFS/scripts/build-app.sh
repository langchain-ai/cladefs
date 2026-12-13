#!/usr/bin/env bash
# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.
#
# Builds the standalone CladeFS.app macOS FSKit bundle (zero V8, zero Node.js):
#   1. Stages or builds `unkernel-fs-hardened` (hardened AOT `wasm2c` Linux ext4/XFS kernel).
#   2. Builds `libcladefs_fskit.dylib` and `cladefs-setup` via Bazel.
#   3. Cross-builds `cladefs-lisafsd` (static musl aarch64) via Bazel (`--config=musl-aarch64`).
#   4. Builds & signs `CladeFS.app` (embedding `CladeFSExtension.appex`) with `xcodebuild`.

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/../../.." && pwd)"
APP_DIR="$REPO_ROOT/macos/CladeFS"
STAGED_DIR="$APP_DIR/staged"
BUILD_DIR="$APP_DIR/build"

UNKERNEL_W2C_BIN="${UNKERNEL_W2C_BIN:-$STAGED_DIR/unkernel-fs-hardened}"
BAZEL_OPT_CONFIG="${BAZEL_OPT_CONFIG:---config=release}"

mkdir -p "$STAGED_DIR"
rm -f "$STAGED_DIR/unkernel.wasm"

if [[ -s "$UNKERNEL_W2C_BIN" ]]; then
    echo "==> [0/4] Using hardened wasm2c binary $UNKERNEL_W2C_BIN"
    if [[ "$UNKERNEL_W2C_BIN" != "$STAGED_DIR/unkernel-fs-hardened" ]]; then
        cp -fL "$UNKERNEL_W2C_BIN" "$STAGED_DIR/unkernel-fs-hardened"
        chmod 755 "$STAGED_DIR/unkernel-fs-hardened"
    fi
else
    echo "error: unkernel-fs-hardened not found at $UNKERNEL_W2C_BIN" >&2
    echo "       Pass UNKERNEL_W2C_BIN=/path/to/unkernel-fs-hardened (built from gpl/rekernel with zero Node.js)" >&2
    exit 1
fi

echo "==> [1/4] Building libcladefs_fskit.dylib (Bazel $BAZEL_OPT_CONFIG)"
(cd "$REPO_ROOT" && bazel build $BAZEL_OPT_CONFIG //crates/cladefs_fskit:cladefs_fskit_cdylib)
DYLIB_SRC="$REPO_ROOT/bazel-bin/crates/cladefs_fskit/libcladefs_fskit.dylib"
cp -f "$DYLIB_SRC" "$STAGED_DIR/libcladefs_fskit.dylib"
chmod 755 "$STAGED_DIR/libcladefs_fskit.dylib"
strip -x "$STAGED_DIR/libcladefs_fskit.dylib" || true
install_name_tool -id "@rpath/libcladefs_fskit.dylib" "$STAGED_DIR/libcladefs_fskit.dylib"

echo "==> [2/4] Building the bucket setup helper"
(cd "$REPO_ROOT" && bazel build $BAZEL_OPT_CONFIG //crates/cladefs_fskit:cladefs-setup)
install -m 755 "$REPO_ROOT/bazel-bin/crates/cladefs_fskit/cladefs-setup" "$STAGED_DIR/cladefs-setup"

echo "==> [3/4] Building static aarch64 cladefs-lisafsd (Bazel --config=musl-aarch64)"
(cd "$REPO_ROOT" && bazel build $BAZEL_OPT_CONFIG --config=musl-aarch64 //crates/cladefs_lisafs_guest:cladefs-lisafsd)
cp -f "$REPO_ROOT/bazel-bin/crates/cladefs_lisafs_guest/cladefs-lisafsd" "$STAGED_DIR/cladefs-lisafsd"
chmod 755 "$STAGED_DIR/cladefs-lisafsd"

echo "==> [4/4] Building CladeFS.app with xcodebuild"
SIGN_ARGS=()
if [[ "${SIGN:-1}" == "0" ]]; then
    SIGN_ARGS=(CODE_SIGNING_ALLOWED=NO)
elif [[ "${ALLOW_PROVISIONING_UPDATES:-0}" == "1" ]]; then
    SIGN_ARGS=(-allowProvisioningUpdates)
fi
xcodebuild \
    -project "$APP_DIR/CladeFS.xcodeproj" \
    -target CladeFS \
    -configuration Release \
    ${SIGN_ARGS[@]+"${SIGN_ARGS[@]}"} \
    CONFIGURATION_BUILD_DIR="$BUILD_DIR" \
    build

echo "==> Built: $BUILD_DIR/CladeFS.app"
