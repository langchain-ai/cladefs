#!/usr/bin/env bash
# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

# Builds e2fsprogs (GPL-2.0 and LGPL-2.0), the release pinned below from kernel.org, checked by
# its SHA-256 (the release's sha256sums.asc), and installs it into the argument, a directory:
# .github/actions/e2fsprogs, whose action.yml says why. Its mke2fs loads libarchive as it runs
# (dlopen), which it finds at build time by libarchive-dev's pkg-config file.
#
# Usage: build.sh PREFIX
set -euo pipefail

version=1.47.4
sha256=fd5bf388cbdbe006a3d3b318d983b2948382440acc85a87f1e7d108653e8db0b

prefix=${1:?usage: build.sh PREFIX}
work=$(mktemp -d)
trap 'rm -r -- "$work"' EXIT

curl -fsSL --retry 7 --retry-all-errors --retry-max-time 180 --connect-timeout 15 --max-time 120 \
    -o "$work/e2fsprogs.tar.xz" \
    "https://mirrors.edge.kernel.org/pub/linux/kernel/people/tytso/e2fsprogs/v$version/e2fsprogs-$version.tar.xz"
echo "$sha256  $work/e2fsprogs.tar.xz" | sha256sum -c -
tar -xJf "$work/e2fsprogs.tar.xz" -C "$work"

cd "$work/e2fsprogs-$version"
# Nothing outside PREFIX: no udev rule, crontab or systemd unit, which install under /etc and /usr.
./configure --prefix="$prefix" --disable-nls --disable-fuse2fs --disable-uuidd \
    --without-udev-rules-dir --without-crond-dir --without-systemd-unit-dir
grep -q '^#define CONFIG_DLOPEN_LIBARCHIVE 1' lib/config.h ||
    { echo "e2fsprogs $version configured without libarchive: install libarchive-dev" >&2; exit 1; }
make -j"$(nproc)"
make install
