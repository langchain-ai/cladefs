#!/usr/bin/env bash
# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.
#
# Builds the EROFS rootfs RewindVM exploration's guests boot (tools/rewind/explore.py): what
# //:rewind_bins holds, static (musl) with RewindVM's probes, BUGGIFY and failpoints
# (--config=rewind-x86_64; --config=rewind-sancov-x86_64 with SANCOV=1), a static busybox, and
# e2fsprogs + xfsprogs with their shared libraries. Linux x86_64 only; run_kvm_explore.sh runs it.
#
# Environment:
#   SANCOV         1 for LLVM SanCov edge counters on top of the probes (default 0)
#   REWIND_INITRD  RewindVM's guest initrd, whose static busybox the rootfs takes when it has one
#                  (default: busybox-static from apt)
#   OUT_DIR        where the image goes (default <repo>/target/rewind-artifacts)
#   CACHE_DIR      where the collected fs tools are kept between runs (default /work/.hotbed when
#                  writable, else <repo>/target/rewind-cache)
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$REPO_ROOT"
export PATH="$PATH:/usr/sbin:/sbin"

if [ "$(uname -s)" != "Linux" ] || [ "$(uname -m)" != "x86_64" ]; then
    echo "error: build_rootfs.sh builds on Linux x86_64 (found $(uname -s) $(uname -m))" >&2
    exit 1
fi

SANCOV="${SANCOV:-0}"
REWIND_INITRD="${REWIND_INITRD:-}"
OUT_DIR="${OUT_DIR:-$REPO_ROOT/target/rewind-artifacts}"
if [ -z "${CACHE_DIR:-}" ]; then
    if mkdir -p /work/.hotbed 2>/dev/null && [ -w /work/.hotbed ]; then
        CACHE_DIR=/work/.hotbed
    else
        CACHE_DIR="$REPO_ROOT/target/rewind-cache"
    fi
fi
if [ "$SANCOV" = "1" ]; then
    BAZEL_CFG=rewind-sancov-x86_64
    EROFS="$OUT_DIR/cladefs-rootfs-sancov-x86_64.erofs"
else
    BAZEL_CFG=rewind-x86_64
    EROFS="$OUT_DIR/cladefs-rootfs-rewind-x86_64.erofs"
fi
STAGE="$OUT_DIR/.stage-rootfs"
mkdir -p "$OUT_DIR" "$CACHE_DIR"

SUDO=""
if [ "$(id -u)" -ne 0 ]; then
    SUDO=sudo
fi
apt_install() {
    $SUDO apt-get update -qq
    $SUDO apt-get install -y -qq --no-install-recommends "$@" >/dev/null
}

echo "=== Building //:rewind_bins (--config=$BAZEL_CFG) ==="
bazel build --config="$BAZEL_CFG" //:rewind_bins
mapfile -t BINS < <(bazel cquery --config="$BAZEL_CFG" --output=files //:rewind_bins 2>/dev/null)
if [ "${#BINS[@]}" -eq 0 ]; then
    echo "error: bazel cquery listed no files for //:rewind_bins" >&2
    exit 1
fi
if [ "$SANCOV" = "1" ]; then
    for bin in "${BINS[@]}"; do
        if [ "$(basename "$bin")" = cladefsd ]; then
            echo "=== SanCov sections in cladefsd ==="
            readelf -S "$bin" | grep -E 'sancov|rewind' || { echo "error: cladefsd has no SanCov sections" >&2; exit 1; }
        fi
    done
fi

command -v mkfs.erofs >/dev/null 2>&1 || apt_install erofs-utils

# e2fsprogs (a libarchive-capable mke2fs, debugfs) and xfsprogs (mkfs.xfs, xfs_db), dynamically
# linked: collect each with its shared library closure, ld.so included.
FS_TOOLS="$CACHE_DIR/x86_64-fs-tools-v2"
FS_TOOL_NAMES=(mke2fs debugfs mkfs.xfs xfs_db)
fs_tools_ready() {
    local tool
    for tool in "${FS_TOOL_NAMES[@]}"; do
        [ -x "$FS_TOOLS/bin/$tool" ] || return 1
    done
    [ -f "$FS_TOOLS/lib/ld-linux-x86-64.so.2" ]
}
if ! fs_tools_ready; then
    echo "=== Collecting e2fsprogs + xfsprogs and their shared libraries ==="
    apt_install e2fsprogs xfsprogs
    apt_install libarchive13t64 2>/dev/null || apt_install libarchive13
    rm -rf "$FS_TOOLS"
    mkdir -p "$FS_TOOLS/bin" "$FS_TOOLS/lib"
    for tool in "${FS_TOOL_NAMES[@]}"; do
        found="$(command -v "$tool")" || { echo "error: no $tool after installing it" >&2; exit 1; }
        cp -L "$found" "$FS_TOOLS/bin/$tool"
    done
    python3 - "$FS_TOOLS" <<'PYEOF'
import os, shutil, subprocess, sys

cache = sys.argv[1]
bin_dir = os.path.join(cache, "bin")
lib_dir = os.path.join(cache, "lib")
ldconfig = {}
for line in subprocess.check_output(["ldconfig", "-p"], text=True).splitlines():
    if "=>" in line and "x86-64" in line:
        lhs, rhs = line.split("=>", 1)
        ldconfig.setdefault(lhs.strip().split()[0], rhs.strip())

def find_lib(soname):
    for d in ("/usr/lib/x86_64-linux-gnu", "/lib/x86_64-linux-gnu", "/lib64", "/usr/lib64"):
        cand = os.path.join(d, soname)
        if os.path.exists(cand):
            return cand
    return ldconfig.get(soname)

# libarchive is dlopen()ed by mke2fs -d, so no NEEDED entry names it.
queue = [os.path.join(bin_dir, t) for t in os.listdir(bin_dir)]
missing = []
for extra in ("libarchive.so.13", "ld-linux-x86-64.so.2"):
    src = find_lib(extra)
    if src is None:
        missing.append(extra)
        continue
    shutil.copy2(src, os.path.join(lib_dir, extra))
    queue.append(os.path.join(lib_dir, extra))
seen = set()
while queue:
    path = queue.pop()
    if path in seen:
        continue
    seen.add(path)
    out = subprocess.check_output(["readelf", "-d", path], text=True)
    for line in out.splitlines():
        if "(NEEDED)" not in line:
            continue
        so = line.split("[", 1)[1].split("]", 1)[0]
        dst = os.path.join(lib_dir, so)
        if not os.path.exists(dst):
            src = find_lib(so)
            if src is None:
                missing.append(f"{os.path.basename(path)} -> {so}")
                continue
            shutil.copy2(src, dst)
        queue.append(dst)
if missing:
    sys.exit(f"missing shared libraries: {sorted(set(missing))}")
print(f"fs tools closure OK ({len(seen)} ELFs, {len(os.listdir(lib_dir))} libraries)")
PYEOF
fi

rm -rf "$STAGE" "$EROFS.tmp"
mkdir -p "$STAGE"/{bin,dev,proc,sys,tmp,run,data,etc,lib,lib64,usr/lib/x86_64-linux-gnu}
printf '127.0.0.1 localhost\n10.0.0.1 bucket\n10.0.0.2 host-a\n10.0.0.3 host-b\n10.0.0.10 driver\n' > "$STAGE/etc/hosts"
printf 'hosts: files\n' > "$STAGE/etc/nsswitch.conf"
if [ -f /etc/ssl/certs/ca-certificates.crt ]; then
    mkdir -p "$STAGE/etc/ssl/certs"
    cp /etc/ssl/certs/ca-certificates.crt "$STAGE/etc/ssl/certs/ca-certificates.crt"
fi

# busybox: RewindVM's own when its initrd holds an x86-64 one, else Debian's static build.
if [ -n "$REWIND_INITRD" ] && [ -f "$REWIND_INITRD" ]; then
    BB_TMP="$(mktemp -d)"
    trap 'rm -rf "$BB_TMP"' EXIT
    if gzip -t "$REWIND_INITRD" 2>/dev/null; then
        (cd "$BB_TMP" && gzip -dc "$REWIND_INITRD" | cpio -id --quiet "rewind/tools/busybox" "./rewind/tools/busybox" 2>/dev/null) || true
    else
        (cd "$BB_TMP" && cpio -id --quiet "rewind/tools/busybox" "./rewind/tools/busybox" < "$REWIND_INITRD" 2>/dev/null) || true
    fi
    if [ -f "$BB_TMP/rewind/tools/busybox" ] && readelf -h "$BB_TMP/rewind/tools/busybox" | grep -q 'X86-64'; then
        cp "$BB_TMP/rewind/tools/busybox" "$STAGE/bin/busybox"
    fi
fi
if [ ! -f "$STAGE/bin/busybox" ]; then
    # A dynamically linked busybox (one with an interpreter) can't run in the guest.
    if [ ! -x /bin/busybox ] || readelf -l /bin/busybox | grep -q INTERP; then
        apt_install busybox-static
    fi
    cp -L /bin/busybox "$STAGE/bin/busybox"
fi
for cmd in sh ash awk basename cat chmod cp cut dd dirname echo env false grep head id kill ln ls mkdir mkfifo mv nc od printf pwd rm rmdir sed seq sleep sort stat sync tail tee test touch tr true uname uniq wc which xargs; do
    ln -sf busybox "$STAGE/bin/$cmd"
done

cp -a "$FS_TOOLS/lib/"* "$STAGE/usr/lib/x86_64-linux-gnu/"
ln -sf /usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2 "$STAGE/lib64/ld-linux-x86-64.so.2"
ln -sf /usr/lib/x86_64-linux-gnu "$STAGE/lib/x86_64-linux-gnu"
for tool in "${FS_TOOL_NAMES[@]}"; do
    cp "$FS_TOOLS/bin/$tool" "$STAGE/bin/$tool"
done
ln -sf mke2fs "$STAGE/bin/mkfs.ext4"

for bin in "${BINS[@]}"; do
    cp "$bin" "$STAGE/bin/$(basename "$bin")"
done
chmod 755 "$STAGE"/bin/*
# Debug info off the rootfs's copies keeps the image small and the VMs' boots and rewinds fast;
# the probes and SanCov sections stay.
STRIP="$(command -v llvm-strip || command -v strip)"
for bin in "${BINS[@]}"; do
    "$STRIP" --strip-debug "$STAGE/bin/$(basename "$bin")"
done

mkfs.erofs -zlz4hc "$EROFS.tmp" "$STAGE"
mv -f "$EROFS.tmp" "$EROFS"
rm -rf "$STAGE"
ls -lh "$EROFS"
