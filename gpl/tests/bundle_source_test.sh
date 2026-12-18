#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
# Copyright 2026 The cladefs Authors. All rights reserved.

# Exercise the real archiver with small local repositories and no network.
set -euo pipefail
root="$TEST_TMPDIR/cladefs"
mkdir -p "$root/gpl/patches" "$root/gpl/cladefs_unkernel_dax" "$root/tools/bazel" "$root/crates"
cp gpl/bundle-source.sh "$root/gpl/"
cd "$root"

commit_tree() {
    local dir=$1
    shift
    git -C "$dir" init -q
    git -C "$dir" -c advice.addEmbeddedRepo=false add -- "$@"
    git -C "$dir" -c user.name=Test -c user.email=test@example.org commit -qm source
}

mkdir -p ../linux gpl/unkernel/kernel gpl/wabt
echo kernel > ../linux/Makefile
commit_tree ../linux Makefile
cat > gpl/unkernel/kernel/build.sh <<BUILD
LINUX_REPO="\${LINUX_REPO:-$TEST_TMPDIR/linux}"
LINUX_BASE=$(git -C ../linux rev-parse HEAD)
BUILD
commit_tree gpl/unkernel kernel
echo wasm2c > gpl/wabt/CMakeLists.txt
commit_tree gpl/wabt CMakeLists.txt
touch gpl/README.md gpl/LICENSE gpl/patches/overlay.patch gpl/cladefs_unkernel_dax/main.rs
echo rules > tools/bazel/unkernel_kernel.bzl
echo library > crates/lib.rs
commit_tree . gpl tools crates

out="$TEST_TMPDIR/bundle"
mkdir "$out"
# A checkout left behind by a branch switch must not override either gitlink.
for dep in gpl/unkernel gpl/wabt; do
    pin=$(git rev-parse "HEAD:$dep")
    echo changed > "$dep/other-source"
    commit_tree "$dep" other-source
    if ./gpl/bundle-source.sh "$out"; then
        echo "accepted a different commit for $dep" >&2
        exit 1
    fi
    test -z "$(ls -A "$out")"
    git -C "$dep" checkout -q --detach "$pin"
done

echo stale > "$out/obsolete.tar.gz"
if ./gpl/bundle-source.sh "$out"; then
    echo "accepted a directory with an unlisted archive" >&2
    exit 1
fi
test "$(cat "$out/obsolete.tar.gz")" = stale
rm "$out/obsolete.tar.gz"
./gpl/bundle-source.sh "$out"
for repo in cladefs unkernel wabt; do
    dir=gpl/$repo
    if [[ $repo == cladefs ]]; then dir=.; fi
    grep -Fx "${repo}_commit=$(git -C "$dir" rev-parse HEAD)" "$out/MANIFEST.txt"
done
cd "$out"
if command -v sha256sum >/dev/null; then
    sha256sum -c MANIFEST.txt
else
    shasum -a 256 -c MANIFEST.txt
fi
# Check every distributed archive is covered, including the standalone overlays.
for archive in *.tar.gz; do
    grep -F "  $archive" MANIFEST.txt
done
tar -tzf cladefs-unkernel-patches.tar.gz patches/overlay.patch
tar -tzf cladefs-unkernel-dax-src.tar.gz cladefs_unkernel_dax/main.rs
tar -xzf cladefs-src.tar.gz
tar -xzf unkernel-src.tar.gz -C cladefs/gpl
tar -xzf wabt-src.tar.gz -C cladefs/gpl
for file in tools/bazel/unkernel_kernel.bzl crates/lib.rs gpl/patches/overlay.patch \
    gpl/cladefs_unkernel_dax/main.rs gpl/unkernel/kernel/build.sh gpl/wabt/CMakeLists.txt; do
    cmp "$root/$file" "cladefs/$file"
done
