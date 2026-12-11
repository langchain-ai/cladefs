#!/usr/bin/env bash
# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.
#
# Materializes the complete GPL-2.0 Corresponding Source bundle for the
# `unkernel` guest artifacts (`vmlinux` + `base.cpio`) into a single directory
# suitable for shipping or hosting alongside distributed guest binaries.
#
# Reads the exact pinned Linux commit and BusyBox version directly from
# `gpl/unkernel/kernel/build.sh` and `gpl/unkernel/guest/base/pins.sh` so the
# bundle can never drift from the sources that built the binaries.
#
# Usage:
#   ./gpl/bundle-source.sh <output-dir>
set -euo pipefail

if [[ $# -ne 1 ]]; then
    echo "usage: $0 <output-dir>" >&2
    exit 2
fi

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
UNKERNEL_DIR="$SCRIPT_DIR/unkernel"
OUT_DIR="$1"

if [[ ! -f "$UNKERNEL_DIR/kernel/build.sh" || ! -f "$UNKERNEL_DIR/guest/base/pins.sh" ]]; then
    echo "error: gpl/unkernel submodule is not initialized (run: git submodule update --init gpl/unkernel)" >&2
    exit 1
fi

LINUX_REPO=$(sed -n 's/^LINUX_REPO="\${LINUX_REPO:-\([^}]*\)}"$/\1/p' "$UNKERNEL_DIR/kernel/build.sh" | head -n 1)
LINUX_BASE=$(sed -n 's/^LINUX_BASE=\([0-9a-f]\{40\}\)$/\1/p' "$UNKERNEL_DIR/kernel/build.sh" | head -n 1)
if [[ -z "$LINUX_REPO" || -z "$LINUX_BASE" ]]; then
    echo "error: failed to parse LINUX_REPO/LINUX_BASE from gpl/unkernel/kernel/build.sh" >&2
    exit 1
fi

# shellcheck source=unkernel/guest/base/pins.sh
source "$UNKERNEL_DIR/guest/base/pins.sh"
BUSYBOX_VER=$(printf '%s\n' "$BUSYBOX_STATIC_APK" | sed -n 's/^busybox-static-\([0-9][0-9.]*\)-r[0-9]*\.apk$/\1/p')
if [[ -z "$BUSYBOX_VER" ]]; then
    echo "error: failed to parse BusyBox version from BUSYBOX_STATIC_APK=$BUSYBOX_STATIC_APK" >&2
    exit 1
fi

mkdir -p "$OUT_DIR"
OUT_DIR=$(cd "$OUT_DIR" && pwd)

echo "==> Copying gpl/README.md, gpl/LICENSE, and gpl/patches"
cp "$SCRIPT_DIR/README.md" "$OUT_DIR/README.md"
cp "$SCRIPT_DIR/LICENSE" "$OUT_DIR/LICENSE"
if [[ -d "$SCRIPT_DIR/patches" ]]; then
    tar -czf "$OUT_DIR/cladefs-unkernel-patches.tar.gz" -C "$SCRIPT_DIR" patches
fi

echo "==> Archiving gpl/unkernel source (commit $(git -C "$UNKERNEL_DIR" rev-parse HEAD))"
git -C "$UNKERNEL_DIR" archive --format=tar.gz --prefix=unkernel/ HEAD -o "$OUT_DIR/unkernel-src.tar.gz"

echo "==> Fetching upstream Linux source at $LINUX_BASE ($LINUX_REPO)"
LINUX_TMP=$(mktemp -d)
trap 'rm -rf "$LINUX_TMP"' EXIT
git init -q "$LINUX_TMP/linux"
git -C "$LINUX_TMP/linux" remote add origin "$LINUX_REPO"
git -C "$LINUX_TMP/linux" fetch --depth 1 origin "$LINUX_BASE"
git -C "$LINUX_TMP/linux" archive --format=tar.gz --prefix="linux-${LINUX_BASE:0:12}/" "$LINUX_BASE" \
    -o "$OUT_DIR/linux-${LINUX_BASE:0:12}.tar.gz"

echo "==> Fetching upstream BusyBox $BUSYBOX_VER source tarball"
BUSYBOX_TAR="busybox-${BUSYBOX_VER}.tar.bz2"
curl -fsSL "https://busybox.net/downloads/${BUSYBOX_TAR}" -o "$OUT_DIR/${BUSYBOX_TAR}"

echo "==> Fetching Alpine $BUSYBOX_ALPINE aports main/busybox packaging & patches"
git clone --quiet --depth 1 --filter=blob:none --sparse \
    --branch "${BUSYBOX_ALPINE}-stable" \
    https://gitlab.alpinelinux.org/alpine/aports.git "$LINUX_TMP/aports"
git -C "$LINUX_TMP/aports" sparse-checkout set main/busybox
tar -czf "$OUT_DIR/alpine-${BUSYBOX_ALPINE}-aports-busybox.tar.gz" -C "$LINUX_TMP/aports" main/busybox

echo "==> Writing MANIFEST.txt"
(
    cd "$OUT_DIR"
    {
        echo "# GPL-2.0 Corresponding Source Manifest"
        echo "unkernel_commit=$(git -C "$UNKERNEL_DIR" rev-parse HEAD)"
        echo "linux_repo=$LINUX_REPO"
        echo "linux_commit=$LINUX_BASE"
        echo "busybox_alpine=$BUSYBOX_ALPINE"
        echo "busybox_apk=$BUSYBOX_STATIC_APK"
        echo "busybox_apk_sha256=$BUSYBOX_STATIC_SHA256"
        echo ""
        echo "# SHA-256 checksums"
        EXTRA_ARCHIVES=()
        if [[ -f cladefs-unkernel-patches.tar.gz ]]; then
            EXTRA_ARCHIVES+=(cladefs-unkernel-patches.tar.gz)
        fi
        if command -v sha256sum >/dev/null 2>&1; then
            sha256sum README.md LICENSE unkernel-src.tar.gz "${EXTRA_ARCHIVES[@]}" "linux-${LINUX_BASE:0:12}.tar.gz" \
                "$BUSYBOX_TAR" "alpine-${BUSYBOX_ALPINE}-aports-busybox.tar.gz"
        else
            shasum -a 256 README.md LICENSE unkernel-src.tar.gz "${EXTRA_ARCHIVES[@]}" "linux-${LINUX_BASE:0:12}.tar.gz" \
                "$BUSYBOX_TAR" "alpine-${BUSYBOX_ALPINE}-aports-busybox.tar.gz"
        fi
    } > MANIFEST.txt
)

echo "Done: GPL-2.0 Corresponding Source bundle written to $OUT_DIR"
