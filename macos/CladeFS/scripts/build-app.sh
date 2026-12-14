#!/usr/bin/env bash
# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.
#
# Builds the standalone CladeFS.app macOS FSKit bundle:
#   1. Builds `libcladefs_fskit.dylib` with in-process V8 via Bazel (`--config=v8`).
#   2. Cross-builds `cladefs-lisafsd` (static musl aarch64) via Bazel (`--config=musl-aarch64`).
#   3. Stages `cladefs-setup`, `libcladefs_fskit.dylib`, `cladefs-lisafsd`, and `unkernel.wasm` into `staged/`.
#   4. Builds & signs `CladeFS.app` (embedding `CladeFSExtension.appex`) with `xcodebuild`.

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/../../.." && pwd)"
APP_DIR="$REPO_ROOT/macos/CladeFS"
STAGED_DIR="$APP_DIR/staged"
BUILD_DIR="$APP_DIR/build"

UNKERNEL_WASM="${UNKERNEL_WASM:-$STAGED_DIR/unkernel.wasm}"
UNKERNEL_RELEASE_TAG="${UNKERNEL_RELEASE_TAG:-v0.3.0-261211-8c60aa6}"
BAZEL_OPT_CONFIG="${BAZEL_OPT_CONFIG:---config=release}"

mkdir -p "$STAGED_DIR"

if [[ ! -s "$UNKERNEL_WASM" ]]; then
    echo "==> [0/4] Downloading unkernel.wasm ($UNKERNEL_RELEASE_TAG) from pithings/unkernel"
    gh release download "$UNKERNEL_RELEASE_TAG" -R pithings/unkernel -p unkernel.wasm -O "$STAGED_DIR/unkernel.wasm" --clobber
    UNKERNEL_WASM="$STAGED_DIR/unkernel.wasm"
fi

echo "==> [1/4] Building libcladefs_fskit.dylib (Bazel --config=v8)"
(cd "$REPO_ROOT" && bazel build $BAZEL_OPT_CONFIG --config=v8 //crates/cladefs_fskit:cladefs_fskit_cdylib)
DYLIB_SRC="$REPO_ROOT/bazel-bin/crates/cladefs_fskit/libcladefs_fskit.dylib"
cp -f "$DYLIB_SRC" "$STAGED_DIR/libcladefs_fskit.dylib"
chmod 755 "$STAGED_DIR/libcladefs_fskit.dylib"
strip -x "$STAGED_DIR/libcladefs_fskit.dylib" || true
install_name_tool -id "@rpath/libcladefs_fskit.dylib" "$STAGED_DIR/libcladefs_fskit.dylib"

echo "==> Building the bucket setup helper"
(cd "$REPO_ROOT" && bazel build $BAZEL_OPT_CONFIG //crates/cladefs_fskit:cladefs-setup)
install -m 755 "$REPO_ROOT/bazel-bin/crates/cladefs_fskit/cladefs-setup" "$STAGED_DIR/cladefs-setup"

echo "==> [2/4] Building static aarch64 cladefs-lisafsd (Bazel --config=musl-aarch64)"
(cd "$REPO_ROOT" && bazel build $BAZEL_OPT_CONFIG --config=musl-aarch64 //crates/cladefs_lisafs_guest:cladefs-lisafsd)
cp -f "$REPO_ROOT/bazel-bin/crates/cladefs_lisafs_guest/cladefs-lisafsd" "$STAGED_DIR/cladefs-lisafsd"
chmod 755 "$STAGED_DIR/cladefs-lisafsd"

echo "==> [3/4] Staging unkernel.wasm from $UNKERNEL_WASM"
if [[ "$UNKERNEL_WASM" != "$STAGED_DIR/unkernel.wasm" ]]; then
    cp -fL "$UNKERNEL_WASM" "$STAGED_DIR/unkernel.wasm"
fi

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
