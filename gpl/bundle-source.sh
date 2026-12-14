#!/usr/bin/env bash
# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.
#
# Materializes the complete GPL-2.0 Corresponding Source bundle for the
# standalone GPL-2.0 AOT `wasm2c` subprocess binaries (`cladefs-unkernel-dax`
# and `unkernel-fs-hardened`) into a single directory suitable for shipping or
# hosting alongside distributed binaries.
#
# Reads the exact pinned Linux commit directly from
# `gpl/rekernel/unkernel/kernel/build.sh` so the bundle can never drift from
# the sources that built the binaries.
#
# Usage:
#   ./gpl/bundle-source.sh <output-dir>
set -euo pipefail

if [[ $# -ne 1 ]]; then
    echo "usage: $0 <output-dir>" >&2
    exit 2
fi

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
REKERNEL_DIR="$SCRIPT_DIR/rekernel"
UNKERNEL_DIR="$REKERNEL_DIR/unkernel"
WABT_DIR="$REKERNEL_DIR/wabt"
OUT_DIR="$1"

if [[ ! -f "$UNKERNEL_DIR/kernel/build.sh" || ! -f "$WABT_DIR/CMakeLists.txt" ]]; then
    echo "error: gpl/rekernel submodule is not initialized (run: git submodule update --init --recursive gpl/rekernel)" >&2
    exit 1
fi

LINUX_REPO=$(sed -n 's/^LINUX_REPO="\${LINUX_REPO:-\([^}]*\)}"$/\1/p' "$UNKERNEL_DIR/kernel/build.sh" | head -n 1)
LINUX_BASE=$(sed -n 's/^LINUX_BASE=\([0-9a-f]\{40\}\)$/\1/p' "$UNKERNEL_DIR/kernel/build.sh" | head -n 1)
if [[ -z "$LINUX_REPO" || -z "$LINUX_BASE" ]]; then
    echo "error: failed to parse LINUX_REPO/LINUX_BASE from gpl/rekernel/unkernel/kernel/build.sh" >&2
    exit 1
fi

mkdir -p "$OUT_DIR"
OUT_DIR=$(cd "$OUT_DIR" && pwd)

echo "==> Copying gpl/README.md, gpl/LICENSE, gpl/patches, and gpl/cladefs_unkernel_dax"
cp "$SCRIPT_DIR/README.md" "$OUT_DIR/README.md"
cp "$SCRIPT_DIR/LICENSE" "$OUT_DIR/LICENSE"
if [[ -d "$SCRIPT_DIR/patches" ]]; then
    tar -czf "$OUT_DIR/cladefs-unkernel-patches.tar.gz" -C "$SCRIPT_DIR" patches
fi
if [[ -d "$SCRIPT_DIR/cladefs_unkernel_dax" ]]; then
    tar -czf "$OUT_DIR/cladefs-unkernel-dax-src.tar.gz" -C "$SCRIPT_DIR" cladefs_unkernel_dax
fi

echo "==> Archiving gpl/rekernel source (commit $(git -C "$REKERNEL_DIR" rev-parse HEAD))"
git -C "$REKERNEL_DIR" archive --format=tar.gz --prefix=rekernel/ HEAD -o "$OUT_DIR/rekernel-src.tar.gz"

echo "==> Archiving gpl/rekernel/unkernel source (commit $(git -C "$UNKERNEL_DIR" rev-parse HEAD))"
git -C "$UNKERNEL_DIR" archive --format=tar.gz --prefix=unkernel/ HEAD -o "$OUT_DIR/unkernel-src.tar.gz"

echo "==> Archiving gpl/rekernel/wabt source (commit $(git -C "$WABT_DIR" rev-parse HEAD))"
git -C "$WABT_DIR" archive --format=tar.gz --prefix=wabt/ HEAD -o "$OUT_DIR/wabt-src.tar.gz"

echo "==> Fetching upstream Linux source at $LINUX_BASE ($LINUX_REPO)"
LINUX_TMP=$(mktemp -d)
trap 'rm -rf "$LINUX_TMP"' EXIT
git init -q "$LINUX_TMP/linux"
git -C "$LINUX_TMP/linux" remote add origin "$LINUX_REPO"
git -C "$LINUX_TMP/linux" fetch --depth 1 origin "$LINUX_BASE"
git -C "$LINUX_TMP/linux" archive --format=tar.gz --prefix="linux-${LINUX_BASE:0:12}/" "$LINUX_BASE" \
    -o "$OUT_DIR/linux-${LINUX_BASE:0:12}.tar.gz"

echo "==> Writing MANIFEST.txt"
(
    cd "$OUT_DIR"
    {
        echo "# GPL-2.0 Corresponding Source Manifest"
        echo "rekernel_commit=$(git -C "$REKERNEL_DIR" rev-parse HEAD)"
        echo "unkernel_commit=$(git -C "$UNKERNEL_DIR" rev-parse HEAD)"
        echo "wabt_commit=$(git -C "$WABT_DIR" rev-parse HEAD)"
        echo "linux_repo=$LINUX_REPO"
        echo "linux_commit=$LINUX_BASE"
        echo ""
        echo "# SHA-256 checksums"
        ARCHIVES=(
            README.md
            LICENSE
            rekernel-src.tar.gz
            unkernel-src.tar.gz
            wabt-src.tar.gz
            "linux-${LINUX_BASE:0:12}.tar.gz"
        )
        if [[ -f cladefs-unkernel-patches.tar.gz ]]; then
            ARCHIVES+=(cladefs-unkernel-patches.tar.gz)
        fi
        if [[ -f cladefs-unkernel-dax-src.tar.gz ]]; then
            ARCHIVES+=(cladefs-unkernel-dax-src.tar.gz)
        fi
        if command -v sha256sum >/dev/null 2>&1; then
            sha256sum "${ARCHIVES[@]}"
        else
            shasum -a 256 "${ARCHIVES[@]}"
        fi
    } > MANIFEST.txt
)

echo "Done: GPL-2.0 Corresponding Source bundle written to $OUT_DIR"
