#!/usr/bin/env bash
# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

# Builds the test initramfs the integration tests boot: guest/init.c, libmachine's guest agent
# (crates/libmachine_agent, static for musl) at /sbin/libmachine-agent, and a static busybox with
# all its applets in /bin for the commands the tests run. /etc/resolv.conf links to /proc/net/pnp,
# where the kernel writes the DNS server of its ip= setting. The guest's kernel is cladefs's
# (scripts/build-guest-kernel.sh arm64), which crates/libmachine/scripts/arm64-guest.sh builds
# with this.
#
#   crates/libmachine/scripts/build-test-guest.sh
#
# Output in the workspace's target/guest (override with LIBMACHINE_GUEST_DIR): initramfs.cpio. Needs
# a C compiler, musl-gcc, bazel, and a static busybox (BUSYBOX, or busybox on the PATH, e.g.
# Debian's busybox-static). An arm64 Linux host's.
set -euo pipefail

crate=$(cd "$(dirname "$0")/.." && pwd)
root=$(cd "$crate/../.." && pwd)
out=${LIBMACHINE_GUEST_DIR:-$root/target/guest}
source "$root/scripts/lib/guest-kernel-release.sh"

arch=$(uname -m)
[[ $arch == aarch64 ]] || { echo "the test guest is arm64's: this host is $arch" >&2; exit 2; }

# The pinned guest kernel's source gives the initramfs its gen_init_cpio, and nothing more.
mkdir -p "$out"
kernel_work=${CLADEFS_GUEST_KERNEL_WORK:-$HOME/cladefs-guest-kernel}
if [[ -f $kernel_work/$kernel_tag-arm64/usr/gen_init_cpio.c ]]; then
    src=$kernel_work/$kernel_tag-arm64
else
    src=$out/$kernel_tag
    if [[ ! -d $src ]]; then
        git clone -q --depth 1 --branch "$kernel_tag" https://github.com/amazonlinux/linux "$src"
    fi
fi
kernel_release_check "$src"

# The initramfs: a static init, the agent (built hermetically via Bazel musl-aarch64) and busybox,
# packed by the kernel's own gen_init_cpio so that /dev/console needs no root to create.
musl-gcc -static -Os -Wall -Werror -o "$out/init" "$crate/guest/init.c"
(cd "$root" && bazel build --config=musl-aarch64 //crates/libmachine_agent:libmachine-agent)
agent_bin=$(cd "$root" && bazel cquery --config=musl-aarch64 --output=files //crates/libmachine_agent:libmachine-agent 2>/dev/null | head -n 1)
[[ -n $agent_bin ]] || { echo "build-test-guest.sh: bazel cquery returned no output for libmachine-agent" >&2; exit 1; }
[[ $agent_bin == /* ]] || agent_bin="$root/$agent_bin"
cp -f "$agent_bin" "$out/libmachine-agent"
chmod 0755 "$out/libmachine-agent"
busybox=${BUSYBOX:-$(command -v busybox || true)}
if [[ -z $busybox ]] || ldd "$busybox" >/dev/null 2>&1; then
    echo "need a static busybox (set BUSYBOX, or install busybox-static)" >&2
    exit 1
fi
cp "$busybox" "$out/busybox"
cc -O2 -o "$out/gen_init_cpio" "$src/usr/gen_init_cpio.c"
{
    cat <<LIST
dir /dev 0755 0 0
nod /dev/console 0600 0 0 c 5 1
dir /proc 0555 0 0
dir /sys 0555 0 0
dir /tmp 01777 0 0
dir /etc 0755 0 0
slink /etc/resolv.conf /proc/net/pnp 0777 0 0
dir /bin 0755 0 0
dir /sbin 0755 0 0
file /init $out/init 0755 0 0
file /sbin/libmachine-agent $out/libmachine-agent 0755 0 0
file /bin/busybox $out/busybox 0755 0 0
LIST
    "$out/busybox" --list | grep -vx busybox | sort -u | while read -r applet; do
        echo "slink /bin/$applet busybox 0777 0 0"
    done
} > "$out/initramfs.list"
"$out/gen_init_cpio" "$out/initramfs.list" > "$out/initramfs.cpio"

ls -l "$out/initramfs.cpio"
