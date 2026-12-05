#!/usr/bin/env bash
# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.
#
# Builds static Linux musl binaries for cladefsd, cladefsctl, cladefs-gc,
# cladefs-memory-driver, cladefs-chaos-client, cladefs-cas-driver,
# cladefs-cluster-audit, cladefs-rewind-s3, and cladefs-rewind-driver via Bazel,
# optionally fetches pinned RustFS 1.0.4, bundles busybox + e2fsprogs/xfsprogs,
# and builds an EROFS rootfs image under target/rewind-artifacts/.
#
# Usage:
#   ./tools/rewind/build_rootfs.sh
#   TARGET_ARCH=x86_64 LOCAL_BUILD=1 SKIP_RUSTFS=1 ./tools/rewind/build_rootfs.sh
#   SANCOV=1 SKIP_RUSTFS=1 ./tools/rewind/build_rootfs.sh
#
# Environment overrides:
#   TARGET_ARCH    Target guest architecture: aarch64 (default) or x86_64
#   LOCAL_BUILD    1 to build directly on the current Linux host; 0 (default) via hotbed
#   REWIND_PROBES  1 (default) for probe + BUGGIFY + failpoints build (--config=rewind);
#                  0 for plain release musl build
#   SANCOV         1 for opt-in LLVM SanCov basic-block instrumentation (--config=rewind-sancov);
#                  0 (default)
#   SKIP_RUSTFS    1 to omit RustFS from the rootfs (for FAST_S3=1 / cladefs-rewind-s3 runs)
#   REWIND_INITRD  Path to RewindVM initrd (to extract static busybox when present)
#   OUT_DIR        Output directory (default: <repo>/target/rewind-artifacts)
#   HOTBED_ARCH    Hotbed arch to run Bazel build on when LOCAL_BUILD=0 (default: amd64)
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$REPO_ROOT"

TARGET_ARCH="${TARGET_ARCH:-aarch64}"
LOCAL_BUILD="${LOCAL_BUILD:-0}"
REWIND_PROBES="${REWIND_PROBES:-1}"
SANCOV="${SANCOV:-0}"
SKIP_RUSTFS="${SKIP_RUSTFS:-0}"
OUT_DIR="${OUT_DIR:-$REPO_ROOT/target/rewind-artifacts}"
HOTBED_ARCH="${HOTBED_ARCH:-amd64}"
mkdir -p "$OUT_DIR"

RUSTFS_VERSION="1.0.4"
case "$TARGET_ARCH" in
    aarch64)
        REWIND_INITRD="${REWIND_INITRD:-/Users/ramon/.t3/worktrees/rewindvm/t3-20624bcf-e9d25a5933b75efa/target/hvf-test-artifacts/initrd}"
        if [ "$SANCOV" = "1" ]; then
            BAZEL_CFG="rewind-sancov"
            EROFS_NAME="cladefs-rootfs-sancov.erofs"
            STRIP_FLAGS="--strip-debug"
        elif [ "$REWIND_PROBES" = "1" ]; then
            BAZEL_CFG="rewind"
            EROFS_NAME="cladefs-rootfs-rewind.erofs"
            STRIP_FLAGS="--strip-debug"
        else
            BAZEL_CFG="musl-aarch64"
            EROFS_NAME="cladefs-rootfs.erofs"
            STRIP_FLAGS=""
        fi
        RUSTFS_SHA256="${RUSTFS_SHA256:-81414fd0e41969f4f5c2e0555951cee76d3f224c112c269c80f52b31276f187a}"
        RUSTFS_URL="https://github.com/rustfs/rustfs/releases/download/${RUSTFS_VERSION}/rustfs-linux-aarch64-musl-v${RUSTFS_VERSION}.zip"
        BB_SYNC_BASENAME=".rewind-busybox-arm64.tmp"
        MKE2FS_SYNC_BASENAME=".rewind-mke2fs-arm64.tmp"
        ;;
    x86_64)
        REWIND_INITRD="${REWIND_INITRD:-}"
        if [ "$SANCOV" = "1" ]; then
            BAZEL_CFG="rewind-sancov-x86_64"
            EROFS_NAME="cladefs-rootfs-sancov-x86_64.erofs"
            STRIP_FLAGS="--strip-debug"
        elif [ "$REWIND_PROBES" = "1" ]; then
            BAZEL_CFG="rewind-x86_64"
            EROFS_NAME="cladefs-rootfs-rewind-x86_64.erofs"
            STRIP_FLAGS="--strip-debug"
        else
            BAZEL_CFG="musl-x86_64"
            EROFS_NAME="cladefs-rootfs-x86_64.erofs"
            STRIP_FLAGS=""
        fi
        RUSTFS_SHA256="${RUSTFS_SHA256:-}"
        RUSTFS_URL="https://github.com/rustfs/rustfs/releases/download/${RUSTFS_VERSION}/rustfs-linux-x86_64-musl-v${RUSTFS_VERSION}.zip"
        BB_SYNC_BASENAME=".rewind-busybox-x86_64.tmp"
        MKE2FS_SYNC_BASENAME=".rewind-mke2fs-x86_64.tmp"
        ;;
    *)
        echo "error: unsupported TARGET_ARCH=${TARGET_ARCH} (expected aarch64 or x86_64)" >&2
        exit 1
        ;;
esac

# Extract static busybox from RewindVM's initrd into a temporary repo path so hotbed sync
# (or local build) can consume it cleanly (cleaned up on exit).
TMP_BB_DIR="$(mktemp -d)"
BB_SYNC_FILE="$REPO_ROOT/$BB_SYNC_BASENAME"
MKE2FS_SYNC_FILE="$REPO_ROOT/$MKE2FS_SYNC_BASENAME"
BUILD_LOG=""
cleanup() {
    rm -rf "$TMP_BB_DIR" "$BB_SYNC_FILE" "$MKE2FS_SYNC_FILE"
    if [ -n "$BUILD_LOG" ]; then
        rm -f "$BUILD_LOG"
    fi
}
trap cleanup EXIT

extract_from_initrd() {
    local initrd="$1"
    local dst="$2"
    (cd "$dst" && cpio -id --quiet < "$initrd" "rewind/tools/busybox" "./rewind/tools/busybox" "rewind/tools/mke2fs" "./rewind/tools/mke2fs" 2>/dev/null || true)
    if [ ! -f "$dst/rewind/tools/busybox" ] && gzip -t "$initrd" 2>/dev/null; then
        (cd "$dst" && gzip -dc "$initrd" | cpio -id --quiet "rewind/tools/busybox" "./rewind/tools/busybox" "rewind/tools/mke2fs" "./rewind/tools/mke2fs" 2>/dev/null || true)
    fi
}

if [ "$TARGET_ARCH" = "aarch64" ]; then
    extract_from_initrd "$REWIND_INITRD" "$TMP_BB_DIR"
    if [ ! -f "$TMP_BB_DIR/rewind/tools/busybox" ]; then
        echo "error: failed to extract rewind/tools/busybox from $REWIND_INITRD" >&2
        exit 1
    fi
    cp "$TMP_BB_DIR/rewind/tools/busybox" "$BB_SYNC_FILE"
    chmod 755 "$BB_SYNC_FILE"
    if [ -f "$TMP_BB_DIR/rewind/tools/mke2fs" ]; then
        cp "$TMP_BB_DIR/rewind/tools/mke2fs" "$MKE2FS_SYNC_FILE"
        chmod 755 "$MKE2FS_SYNC_FILE"
    fi
elif [ -n "$REWIND_INITRD" ] && [ -f "$REWIND_INITRD" ]; then
    extract_from_initrd "$REWIND_INITRD" "$TMP_BB_DIR"
    if [ -f "$TMP_BB_DIR/rewind/tools/busybox" ]; then
        BB_ARCH_OK=1
        if command -v file >/dev/null 2>&1; then
            if ! file "$TMP_BB_DIR/rewind/tools/busybox" | grep -qiE 'x86-64|x86_64'; then
                BB_ARCH_OK=0
            fi
        fi
        if [ "$BB_ARCH_OK" = "1" ]; then
            cp "$TMP_BB_DIR/rewind/tools/busybox" "$BB_SYNC_FILE"
            chmod 755 "$BB_SYNC_FILE"
        fi
    fi
fi

run_build() {
    set -euo pipefail
    local SUDO=""
    if [ "$(id -u)" -ne 0 ]; then
        SUDO="sudo"
    fi

    bazel build --config="${BAZEL_CFG}" \
        //:release_bins \
        //crates/cladefs:cladefs-memory-driver \
        //crates/cladefs:cladefs-chaos-client \
        //crates/cladefs:cladefs-cas-driver \
        //crates/cladefs:cladefs-cluster-audit \
        //crates/cladefs:cladefs-rewind-s3 \
        //crates/sqlite_cladefs:cladefs-rewind-driver

    if [ "${SANCOV}" = "1" ]; then
        echo '=== SanCov sections in cladefsd ==='
        readelf -S bazel-bin/crates/cladefs/cladefsd | grep -E 'sancov|rewind' || true
        echo '=== SanCov sections in cladefs-rewind-driver ==='
        readelf -S bazel-bin/crates/sqlite_cladefs/cladefs-rewind-driver | grep -E 'sancov|rewind' || true
    fi

    if ! command -v mkfs.erofs >/dev/null 2>&1; then
        $SUDO apt-get update -qq && $SUDO apt-get install -y -qq erofs-utils >/dev/null
    fi

    local CACHE_DIR
    if [ -d /work/.hotbed ] || mkdir -p /work/.hotbed 2>/dev/null; then
        CACHE_DIR="/work/.hotbed"
    else
        CACHE_DIR="$PWD/target/rewind-cache"
        mkdir -p "$CACHE_DIR"
    fi

    local RUSTFS_CACHE="${CACHE_DIR}/rustfs-linux-${TARGET_ARCH}-musl-v${RUSTFS_VERSION}"
    if [ "${SKIP_RUSTFS}" != "1" ]; then
        if [ ! -x "$RUSTFS_CACHE/rustfs" ]; then
            mkdir -p "$RUSTFS_CACHE"
            curl -fsSL --retry 3 -o "$RUSTFS_CACHE.zip" "${RUSTFS_URL}"
            if [ -n "${RUSTFS_SHA256}" ]; then
                echo "${RUSTFS_SHA256}  ${RUSTFS_CACHE}.zip" | sha256sum --check --quiet
            fi
            python3 -m zipfile -e "$RUSTFS_CACHE.zip" "$RUSTFS_CACHE"
            chmod +x "$RUSTFS_CACHE/rustfs"
            rm -f "$RUSTFS_CACHE.zip"
        fi
    fi

    local FS_TOOLS_CACHE
    if [ "${TARGET_ARCH}" = "aarch64" ]; then
        # Fetch & cache Debian trixie arm64 e2fsprogs (libarchive-capable mke2fs + debugfs)
        # and xfsprogs (mkfs.xfs + xfs_db) plus their exact shared libraries.
        FS_TOOLS_CACHE="${CACHE_DIR}/arm64-fs-tools-v1"
        if [ ! -x "$FS_TOOLS_CACHE/bin/mke2fs" ] || [ ! -x "$FS_TOOLS_CACHE/bin/mkfs.xfs" ]; then
            echo '=== Fetching Debian trixie arm64 e2fsprogs + xfsprogs + libarchive ==='
            if ! dpkg --print-foreign-architectures | grep -qx arm64; then
                $SUDO dpkg --add-architecture arm64
            fi
            $SUDO apt-get update -qq
            local DEBS_TMP
            DEBS_TMP="$(mktemp -d)"
            (
                cd "$DEBS_TMP"
                local PKGS="e2fsprogs:arm64 xfsprogs:arm64 libarchive13t64:arm64 libext2fs2t64:arm64 libcom-err2:arm64 libss2:arm64 libblkid1:arm64 libuuid1:arm64 libinih1:arm64 liburcu8t64:arm64 libedit2:arm64 libtinfo6:arm64 libbsd0:arm64 libmd0:arm64 libc6:arm64 libnettle8t64:arm64 libacl1:arm64 libattr1:arm64 liblzma5:arm64 libzstd1:arm64 liblz4-1:arm64 libbz2-1.0:arm64 zlib1g:arm64 libxml2:arm64 libxxhash0:arm64 libicu76:arm64 libgcc-s1:arm64 libstdc++6:arm64"
                # shellcheck disable=SC2086
                apt-get download $PKGS >/dev/null
                rm -rf "$FS_TOOLS_CACHE"
                mkdir -p "$FS_TOOLS_CACHE/extract" "$FS_TOOLS_CACHE/bin" "$FS_TOOLS_CACHE/lib"
                for deb in *.deb; do
                    dpkg-deb -x "$deb" "$FS_TOOLS_CACHE/extract"
                done
                for tool in mke2fs debugfs mkfs.xfs xfs_db; do
                    for cand in "$FS_TOOLS_CACHE/extract/usr/sbin/$tool" "$FS_TOOLS_CACHE/extract/sbin/$tool" "$FS_TOOLS_CACHE/extract/usr/bin/$tool"; do
                        if [ -f "$cand" ]; then
                            cp -L "$cand" "$FS_TOOLS_CACHE/bin/$tool"
                            break
                        fi
                    done
                done
                cp -a "$FS_TOOLS_CACHE/extract/usr/lib/aarch64-linux-gnu/"*.so* "$FS_TOOLS_CACHE/lib/" 2>/dev/null || true
                cp -a "$FS_TOOLS_CACHE/extract/lib/aarch64-linux-gnu/"*.so* "$FS_TOOLS_CACHE/lib/" 2>/dev/null || true
                rm -rf "$FS_TOOLS_CACHE/extract"
            )
            rm -rf "$DEBS_TMP"
            echo '=== Verifying arm64 fs-tools shared library closure ==='
            python3 - "$FS_TOOLS_CACHE" <<'PYEOF'
import os, subprocess, sys
cache = sys.argv[1]
lib_dir = os.path.join(cache, 'lib')
avail = set(os.listdir(lib_dir))
queue = [os.path.join(cache, 'bin', t) for t in ('mke2fs', 'debugfs', 'mkfs.xfs', 'xfs_db')]
queue.append(os.path.join(lib_dir, 'libarchive.so.13'))
seen = set()
missing = set()
while queue:
    path = queue.pop()
    if path in seen or not os.path.exists(path):
        continue
    seen.add(path)
    out = subprocess.check_output(['readelf', '-d', path], text=True, stderr=subprocess.DEVNULL)
    for line in out.splitlines():
        if '(NEEDED)' in line and '[' in line and ']' in line:
            so = line.split('[', 1)[1].split(']', 1)[0]
            if so in avail:
                queue.append(os.path.join(lib_dir, so))
            else:
                missing.add((os.path.basename(path), so))
if missing:
    print('MISSING ARM64 SHARED LIBS:', sorted(missing), file=sys.stderr)
    sys.exit(1)
print(f'arm64 fs-tools closure OK ({len(seen)} ELFs verified, {len(avail)} libs)')
PYEOF
        fi
    else
        # Collect & cache x86_64 e2fsprogs (libarchive-capable mke2fs + debugfs)
        # and xfsprogs (mkfs.xfs + xfs_db) plus their exact shared library closure.
        FS_TOOLS_CACHE="${CACHE_DIR}/x86_64-fs-tools-v1"
        if [ ! -x "$FS_TOOLS_CACHE/bin/mke2fs" ] \
            || [ ! -x "$FS_TOOLS_CACHE/bin/debugfs" ] \
            || [ ! -x "$FS_TOOLS_CACHE/bin/mkfs.xfs" ] \
            || [ ! -x "$FS_TOOLS_CACHE/bin/xfs_db" ] \
            || [ ! -f "$FS_TOOLS_CACHE/lib/ld-linux-x86-64.so.2" ]; then
            echo '=== Preparing x86_64 e2fsprogs + xfsprogs + libarchive ==='
            if [ "$(uname -m)" = "x86_64" ]; then
                local NEED_APT=0
                for tool in mke2fs debugfs mkfs.xfs xfs_db; do
                    if [ ! -x "/usr/sbin/$tool" ] && [ ! -x "/sbin/$tool" ] && [ ! -x "/usr/bin/$tool" ] && ! command -v "$tool" >/dev/null 2>&1; then
                        NEED_APT=1
                        break
                    fi
                done
                if [ ! -e /usr/lib/x86_64-linux-gnu/libarchive.so.13 ] && [ ! -e /lib/x86_64-linux-gnu/libarchive.so.13 ]; then
                    NEED_APT=1
                fi
                if [ "$NEED_APT" = "1" ]; then
                    $SUDO apt-get update -qq
                    $SUDO apt-get install -y -qq e2fsprogs xfsprogs >/dev/null
                    $SUDO apt-get install -y -qq libarchive13t64 >/dev/null 2>&1 || $SUDO apt-get install -y -qq libarchive13 >/dev/null
                fi
                rm -rf "$FS_TOOLS_CACHE"
                mkdir -p "$FS_TOOLS_CACHE/bin" "$FS_TOOLS_CACHE/lib"
                for tool in mke2fs debugfs mkfs.xfs xfs_db; do
                    local FOUND=""
                    for cand in "/usr/sbin/$tool" "/sbin/$tool" "/usr/bin/$tool" "$(command -v "$tool" 2>/dev/null || true)"; do
                        if [ -n "$cand" ] && [ -f "$cand" ]; then
                            FOUND="$cand"
                            break
                        fi
                    done
                    if [ -z "$FOUND" ]; then
                        echo "error: failed to locate x86_64 binary $tool" >&2
                        exit 1
                    fi
                    cp -L "$FOUND" "$FS_TOOLS_CACHE/bin/$tool"
                done
                echo '=== Collecting & verifying x86_64 fs-tools shared library closure ==='
                python3 - "$FS_TOOLS_CACHE" <<'PYEOF'
import os, shutil, subprocess, sys
cache = sys.argv[1]
bin_dir = os.path.join(cache, 'bin')
lib_dir = os.path.join(cache, 'lib')
search_dirs = [
    '/usr/lib/x86_64-linux-gnu',
    '/lib/x86_64-linux-gnu',
    '/lib64',
    '/usr/lib64',
    '/usr/lib',
    '/lib',
]
ldconfig_map = {}
try:
    out = subprocess.check_output(['ldconfig', '-p'], text=True, stderr=subprocess.DEVNULL)
    for line in out.splitlines():
        if '=>' in line and 'x86-64' in line:
            lhs, rhs = line.split('=>', 1)
            soname = lhs.strip().split()[0]
            path = rhs.strip()
            if soname not in ldconfig_map and os.path.exists(path):
                ldconfig_map[soname] = path
except Exception:
    pass

def find_lib(soname):
    for d in search_dirs:
        cand = os.path.join(d, soname)
        if os.path.exists(cand):
            return cand
    return ldconfig_map.get(soname)

queue = [os.path.join(bin_dir, t) for t in ('mke2fs', 'debugfs', 'mkfs.xfs', 'xfs_db')]
for extra in ('libarchive.so.13', 'ld-linux-x86-64.so.2', 'libgcc_s.so.1'):
    src = find_lib(extra)
    if src:
        dst = os.path.join(lib_dir, extra)
        if not os.path.exists(dst):
            shutil.copy2(src, dst)
        queue.append(dst)

seen = set()
missing = set()
while queue:
    path = queue.pop()
    if path in seen or not os.path.exists(path):
        continue
    seen.add(path)
    out = subprocess.check_output(['readelf', '-d', path], text=True, stderr=subprocess.DEVNULL)
    for line in out.splitlines():
        if '(NEEDED)' in line and '[' in line and ']' in line:
            so = line.split('[', 1)[1].split(']', 1)[0]
            dst = os.path.join(lib_dir, so)
            if not os.path.exists(dst):
                src = find_lib(so)
                if src:
                    shutil.copy2(src, dst)
                else:
                    missing.add((os.path.basename(path), so))
                    continue
            queue.append(dst)

for req in ('libarchive.so.13', 'ld-linux-x86-64.so.2'):
    if not os.path.exists(os.path.join(lib_dir, req)):
        missing.add(('required', req))
if missing:
    print('MISSING X86_64 SHARED LIBS:', sorted(missing), file=sys.stderr)
    sys.exit(1)
print(f'x86_64 fs-tools closure OK ({len(seen)} ELFs verified, {len(os.listdir(lib_dir))} libs)')
PYEOF
            else
                if ! dpkg --print-foreign-architectures | grep -qx amd64; then
                    $SUDO dpkg --add-architecture amd64
                fi
                $SUDO apt-get update -qq
                local DEBS_TMP
                DEBS_TMP="$(mktemp -d)"
                (
                    cd "$DEBS_TMP"
                    local PKGS="e2fsprogs:amd64 xfsprogs:amd64 libarchive13t64:amd64 libext2fs2t64:amd64 libcom-err2:amd64 libss2:amd64 libblkid1:amd64 libuuid1:amd64 libinih1:amd64 liburcu8t64:amd64 libedit2:amd64 libtinfo6:amd64 libbsd0:amd64 libmd0:amd64 libc6:amd64 libnettle8t64:amd64 libacl1:amd64 libattr1:amd64 liblzma5:amd64 libzstd1:amd64 liblz4-1:amd64 libbz2-1.0:amd64 zlib1g:amd64 libxml2:amd64 libxxhash0:amd64 libicu76:amd64 libgcc-s1:amd64 libstdc++6:amd64"
                    # shellcheck disable=SC2086
                    apt-get download $PKGS >/dev/null
                    rm -rf "$FS_TOOLS_CACHE"
                    mkdir -p "$FS_TOOLS_CACHE/extract" "$FS_TOOLS_CACHE/bin" "$FS_TOOLS_CACHE/lib"
                    for deb in *.deb; do
                        dpkg-deb -x "$deb" "$FS_TOOLS_CACHE/extract"
                    done
                    for tool in mke2fs debugfs mkfs.xfs xfs_db; do
                        for cand in "$FS_TOOLS_CACHE/extract/usr/sbin/$tool" "$FS_TOOLS_CACHE/extract/sbin/$tool" "$FS_TOOLS_CACHE/extract/usr/bin/$tool"; do
                            if [ -f "$cand" ]; then
                                cp -L "$cand" "$FS_TOOLS_CACHE/bin/$tool"
                                break
                            fi
                        done
                    done
                    cp -a "$FS_TOOLS_CACHE/extract/usr/lib/x86_64-linux-gnu/"*.so* "$FS_TOOLS_CACHE/lib/" 2>/dev/null || true
                    cp -a "$FS_TOOLS_CACHE/extract/lib/x86_64-linux-gnu/"*.so* "$FS_TOOLS_CACHE/lib/" 2>/dev/null || true
                    if [ ! -e "$FS_TOOLS_CACHE/lib/ld-linux-x86-64.so.2" ]; then
                        local LD_CAND
                        LD_CAND="$(find "$FS_TOOLS_CACHE/extract" -type f -name 'ld-linux-x86-64.so.2' | head -n 1)"
                        if [ -n "$LD_CAND" ]; then
                            cp "$LD_CAND" "$FS_TOOLS_CACHE/lib/ld-linux-x86-64.so.2"
                        fi
                    fi
                    rm -rf "$FS_TOOLS_CACHE/extract"
                )
                rm -rf "$DEBS_TMP"
                echo '=== Verifying x86_64 fs-tools shared library closure ==='
                python3 - "$FS_TOOLS_CACHE" <<'PYEOF'
import os, subprocess, sys
cache = sys.argv[1]
lib_dir = os.path.join(cache, 'lib')
avail = set(os.listdir(lib_dir))
queue = [os.path.join(cache, 'bin', t) for t in ('mke2fs', 'debugfs', 'mkfs.xfs', 'xfs_db')]
queue.append(os.path.join(lib_dir, 'libarchive.so.13'))
seen = set()
missing = set()
while queue:
    path = queue.pop()
    if path in seen or not os.path.exists(path):
        continue
    seen.add(path)
    out = subprocess.check_output(['readelf', '-d', path], text=True, stderr=subprocess.DEVNULL)
    for line in out.splitlines():
        if '(NEEDED)' in line and '[' in line and ']' in line:
            so = line.split('[', 1)[1].split(']', 1)[0]
            if so in avail:
                queue.append(os.path.join(lib_dir, so))
            else:
                missing.add((os.path.basename(path), so))
if 'ld-linux-x86-64.so.2' not in avail:
    missing.add(('required', 'ld-linux-x86-64.so.2'))
if missing:
    print('MISSING X86_64 SHARED LIBS:', sorted(missing), file=sys.stderr)
    sys.exit(1)
print(f'x86_64 fs-tools closure OK ({len(seen)} ELFs verified, {len(avail)} libs)')
PYEOF
            fi
        fi
    fi

    local STAGE
    if [ "${LOCAL_BUILD}" = "0" ] || [ -w /work ]; then
        STAGE="/work/cladefs-rewind-rootfs"
    else
        STAGE="$(dirname "${OUT_EROFS}")/.stage-cladefs-rewind-rootfs"
    fi
    rm -rf "$STAGE" "${OUT_EROFS}" "${OUT_EROFS}.tmp"
    mkdir -p "$(dirname "${OUT_EROFS}")"

    if [ "${TARGET_ARCH}" = "aarch64" ]; then
        mkdir -p "$STAGE"/{bin,dev,proc,sys,tmp,run,data,etc,lib,usr/lib/aarch64-linux-gnu}
    else
        mkdir -p "$STAGE"/{bin,dev,proc,sys,tmp,run,data,etc,lib,lib64,usr/lib/x86_64-linux-gnu}
    fi

    printf '127.0.0.1 localhost\n10.0.0.1 bucket\n10.0.0.2 host-a\n10.0.0.3 host-b\n10.0.0.10 driver\n' > "$STAGE/etc/hosts"
    printf 'hosts: files\n' > "$STAGE/etc/nsswitch.conf"
    if [ -f /etc/ssl/certs/ca-certificates.crt ]; then
        mkdir -p "$STAGE/etc/ssl/certs"
        cp /etc/ssl/certs/ca-certificates.crt "$STAGE/etc/ssl/certs/ca-certificates.crt"
    fi

    if [ "${TARGET_ARCH}" = "aarch64" ]; then
        cp "${BB_SYNC_BASENAME}" "$STAGE/bin/busybox"
        cp -a "$FS_TOOLS_CACHE/lib/"* "$STAGE/usr/lib/aarch64-linux-gnu/"
        ln -sf /usr/lib/aarch64-linux-gnu/ld-linux-aarch64.so.1 "$STAGE/lib/ld-linux-aarch64.so.1"
        ln -sf /usr/lib/aarch64-linux-gnu "$STAGE/lib/aarch64-linux-gnu"
    else
        if [ -f "${BB_SYNC_BASENAME}" ]; then
            cp "${BB_SYNC_BASENAME}" "$STAGE/bin/busybox"
        else
            local HOST_BB
            HOST_BB="$(command -v busybox 2>/dev/null || true)"
            if [ -z "$HOST_BB" ] || readelf -l "$HOST_BB" 2>/dev/null | grep -q INTERP; then
                $SUDO apt-get update -qq && $SUDO apt-get install -y -qq busybox-static >/dev/null
                HOST_BB="$(command -v busybox 2>/dev/null || echo /bin/busybox)"
            fi
            if [ ! -x "$HOST_BB" ]; then
                echo "error: failed to locate static x86_64 busybox" >&2
                exit 1
            fi
            cp -L "$HOST_BB" "$STAGE/bin/busybox"
        fi
        cp -a "$FS_TOOLS_CACHE/lib/"* "$STAGE/usr/lib/x86_64-linux-gnu/"
        ln -sf /usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2 "$STAGE/lib64/ld-linux-x86-64.so.2"
        ln -sf /usr/lib/x86_64-linux-gnu "$STAGE/lib/x86_64-linux-gnu"
    fi

    for tool in mke2fs debugfs mkfs.xfs xfs_db; do
        cp "$FS_TOOLS_CACHE/bin/$tool" "$STAGE/bin/$tool"
    done
    ln -sf mke2fs "$STAGE/bin/mkfs.ext4"
    cp bazel-bin/crates/cladefs/cladefsd "$STAGE/bin/cladefsd"
    cp bazel-bin/crates/cladefs/cladefsctl "$STAGE/bin/cladefsctl"
    cp bazel-bin/crates/cladefs/cladefs-memory-driver "$STAGE/bin/cladefs-memory-driver"
    cp bazel-bin/crates/cladefs/cladefs-chaos-client "$STAGE/bin/cladefs-chaos-client"
    cp bazel-bin/crates/cladefs/cladefs-cas-driver "$STAGE/bin/cladefs-cas-driver"
    cp bazel-bin/crates/cladefs/cladefs-cluster-audit "$STAGE/bin/cladefs-cluster-audit"
    cp bazel-bin/crates/cladefs/cladefs-rewind-s3 "$STAGE/bin/cladefs-rewind-s3"
    cp bazel-bin/crates/bucket_cell/cladefs-gc "$STAGE/bin/cladefs-gc"
    cp bazel-bin/crates/sqlite_cladefs/cladefs-rewind-driver "$STAGE/bin/cladefs-rewind-driver"
    if [ "${SKIP_RUSTFS}" != "1" ]; then
        cp "$RUSTFS_CACHE/rustfs" "$STAGE/bin/rustfs"
    fi
    chmod 755 "$STAGE"/bin/*

    # Strip debuginfo from the rootfs copies (keeps erofs small and VM boot/snapshots fast).
    local STRIP_BIN=""
    if [ "${TARGET_ARCH}" = "aarch64" ]; then
        if command -v aarch64-linux-gnu-strip >/dev/null 2>&1; then
            STRIP_BIN="aarch64-linux-gnu-strip"
        elif command -v llvm-strip >/dev/null 2>&1; then
            STRIP_BIN="llvm-strip"
        fi
    else
        if command -v llvm-strip >/dev/null 2>&1; then
            STRIP_BIN="llvm-strip"
        elif command -v strip >/dev/null 2>&1; then
            STRIP_BIN="strip"
        fi
    fi
    if [ -n "$STRIP_BIN" ]; then
        local STRIP_ARGS=()
        if [ -n "${STRIP_FLAGS}" ]; then
            read -r -a STRIP_ARGS <<< "${STRIP_FLAGS}"
        fi
        "$STRIP_BIN" ${STRIP_ARGS[@]+"${STRIP_ARGS[@]}"} \
            "$STAGE/bin/cladefsd" \
            "$STAGE/bin/cladefsctl" \
            "$STAGE/bin/cladefs-memory-driver" \
            "$STAGE/bin/cladefs-chaos-client" \
            "$STAGE/bin/cladefs-cas-driver" \
            "$STAGE/bin/cladefs-cluster-audit" \
            "$STAGE/bin/cladefs-rewind-s3" \
            "$STAGE/bin/cladefs-gc" \
            "$STAGE/bin/cladefs-rewind-driver" || true
    fi

    for cmd in sh ash awk basename cat chmod cp cut dd dirname echo env false grep head id kill ln ls mkdir mkfifo mv nc od printf pwd rm rmdir sed seq sleep sort stat sync tail tee test touch tr true uname uniq wc which xargs; do
        ln -sf busybox "$STAGE/bin/$cmd"
    done

    if command -v file >/dev/null 2>&1; then
        local CHECK_BINS=(busybox cladefsd cladefsctl cladefs-memory-driver cladefs-chaos-client cladefs-cas-driver cladefs-cluster-audit cladefs-rewind-s3 cladefs-gc cladefs-rewind-driver)
        if [ "${SKIP_RUSTFS}" != "1" ]; then
            CHECK_BINS+=(rustfs)
        fi
        for b in "${CHECK_BINS[@]}"; do
            file "$STAGE/bin/$b"
        done
    fi

    mkfs.erofs -zlz4hc "${OUT_EROFS}.tmp" "$STAGE"
    mv -f "${OUT_EROFS}.tmp" "${OUT_EROFS}"
    ls -lh "${OUT_EROFS}"
}

if [ "$LOCAL_BUILD" = "1" ]; then
    OUT_EROFS="$OUT_DIR/$EROFS_NAME"
    echo "=== Building static Linux ${TARGET_ARCH} cladefs binaries + ${EROFS_NAME} locally ==="
    run_build
    echo "=== Built ${OUT_EROFS} ==="
    exit 0
fi

OUT_EROFS="/work/${EROFS_NAME}"
echo "=== Building static Linux ${TARGET_ARCH} cladefs binaries + ${EROFS_NAME} on hotbed (${HOTBED_ARCH}) ==="
BUILD_LOG="$(mktemp)"

HOTBED_WS_ARGS=()
if [ -n "${HOTBED_WORKSPACE:-}" ]; then
    HOTBED_WS_ARGS=(-w "$HOTBED_WORKSPACE")
else
    HOTBED_WS_ARGS=(--arch "$HOTBED_ARCH")
fi

REMOTE_ENV="TARGET_ARCH=$(printf '%q' "$TARGET_ARCH") LOCAL_BUILD=$(printf '%q' "$LOCAL_BUILD") SANCOV=$(printf '%q' "$SANCOV") SKIP_RUSTFS=$(printf '%q' "$SKIP_RUSTFS") BAZEL_CFG=$(printf '%q' "$BAZEL_CFG") EROFS_NAME=$(printf '%q' "$EROFS_NAME") STRIP_FLAGS=$(printf '%q' "$STRIP_FLAGS") RUSTFS_VERSION=$(printf '%q' "$RUSTFS_VERSION") RUSTFS_SHA256=$(printf '%q' "$RUSTFS_SHA256") RUSTFS_URL=$(printf '%q' "$RUSTFS_URL") BB_SYNC_BASENAME=$(printf '%q' "$BB_SYNC_BASENAME") OUT_EROFS=$(printf '%q' "$OUT_EROFS")"

hotbed run "${HOTBED_WS_ARGS[@]}" --wait 0 -- bash -c "set -euo pipefail"$'\n'"$(declare -f run_build)"$'\n'"${REMOTE_ENV} run_build" 2>&1 | tee "$BUILD_LOG"

WS_ID="$(sed -n 's/.*running in \([a-z0-9]\{8\}\) on .*/\1/p' "$BUILD_LOG" | tail -n 1)"
if [ -z "$WS_ID" ]; then
    echo "error: could not parse hotbed workspace ID from build output" >&2
    exit 1
fi
echo "=== Fetching /work/${EROFS_NAME} from hotbed workspace ${WS_ID} (gzip + sha256 verified) ==="
REMOTE_SHA="$(hotbed run --no-sync -w "$WS_ID" -- sha256sum "/work/${EROFS_NAME}" | awk '{print $1}' | tail -n 1)"
hotbed run --no-sync -w "$WS_ID" -- gzip -1 -c "/work/${EROFS_NAME}" | gunzip > "$OUT_DIR/${EROFS_NAME}.tmp"
LOCAL_SHA="$(shasum -a 256 "$OUT_DIR/${EROFS_NAME}.tmp" | awk '{print $1}')"
if [ "$REMOTE_SHA" != "$LOCAL_SHA" ]; then
    echo "error: sha256 mismatch fetching ${EROFS_NAME}: remote=${REMOTE_SHA} local=${LOCAL_SHA}" >&2
    rm -f "$OUT_DIR/${EROFS_NAME}.tmp"
    exit 1
fi
mv -f "$OUT_DIR/${EROFS_NAME}.tmp" "$OUT_DIR/${EROFS_NAME}"
ls -lh "$OUT_DIR/${EROFS_NAME}"
echo "=== Built $OUT_DIR/${EROFS_NAME} ==="
