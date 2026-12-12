#!/usr/bin/env bash
# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.
set -euo pipefail

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export ZIG="$PWD/$1" ZIG_GLOBAL_CACHE_DIR="$work/global" ZIG_LOCAL_CACHE_DIR="$work/local"
export KW_BASE_OUT="$work/out" KW_VK=0 KW_VA=0 KW_RELEASE=1

# Bazel presents source files as symlinks. Materialize them to let
# install_tree distinguish real files from the base image's shim links.
mkdir -p "$work/kernel/tools" "$work/gl/bridge" "$work/vendor/downloads"
cp -RL gpl/unkernel/guest "$work/"
cp gpl/unkernel/kernel/tools/env.sh "$work/kernel/tools/"
cp gpl/unkernel/gl/bridge/vtest-bridge.c "$work/gl/bridge/"
for shim in "$work"/guest/base/rootfs/usr/lib/kw/bin/*; do
    if cmp -s "$shim" "$work/guest/base/rootfs/usr/lib/kw/shim"; then
        ln -sf ../shim "$shim"
    fi
done
# Feed the Bazel-verified package to the upstream builder in this scratch
# tree only. It checks this file before considering a network fetch.
cp "$2" "$work/vendor/downloads/busybox.apk"
cat > "$work/guest/base/pins.sh" <<PINS
BUSYBOX_STATIC_APK=busybox.apk
BUSYBOX_STATIC_URL=file://$work/vendor/downloads/busybox.apk
BUSYBOX_STATIC_SHA256=$(sha256sum "$2" | cut -d' ' -f1)
PINS
bash "$work/guest/base/build.sh"
cp "$KW_BASE_OUT/base.cpio" "$3"
