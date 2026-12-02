#!/usr/bin/env bash
# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.
#
# Builds static Linux aarch64 musl binaries for cladefsd, cladefsctl, cladefs-gc, and
# cladefs-rewind-driver via Bazel on Hotbed, fetches pinned RustFS 1.0.4 (linux-aarch64-musl),
# extracts busybox from RewindVM's initrd, and builds target/rewind-artifacts/cladefs-rootfs.erofs.
#
# Usage:
#   ./tools/rewind/build_rootfs.sh
#
# Environment overrides:
#   REWIND_INITRD  Path to RewindVM ARM64 initrd (to extract static busybox)
#   OUT_DIR        Output directory (default: <repo>/target/rewind-artifacts)
#   HOTBED_ARCH    Hotbed arch to run Bazel build on (default: amd64; cross-compiles musl-aarch64)
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$REPO_ROOT"

OUT_DIR="${OUT_DIR:-$REPO_ROOT/target/rewind-artifacts}"
REWIND_INITRD="${REWIND_INITRD:-/Users/ramon/.t3/worktrees/rewindvm/t3-20624bcf-e9d25a5933b75efa/target/hvf-test-artifacts/initrd}"
HOTBED_ARCH="${HOTBED_ARCH:-amd64}"
SANCOV="${SANCOV:-0}"
mkdir -p "$OUT_DIR"

if [ "$SANCOV" = "1" ]; then
    BAZEL_CFG="rewind-sancov"
    EROFS_NAME="cladefs-rootfs-sancov.erofs"
    STRIP_FLAGS="--strip-debug"
else
    BAZEL_CFG="musl-aarch64"
    EROFS_NAME="cladefs-rootfs.erofs"
    STRIP_FLAGS=""
fi

RUSTFS_VERSION="1.0.4"
RUSTFS_SHA256="81414fd0e41969f4f5c2e0555951cee76d3f224c112c269c80f52b31276f187a"
RUSTFS_URL="https://github.com/rustfs/rustfs/releases/download/${RUSTFS_VERSION}/rustfs-linux-aarch64-musl-v${RUSTFS_VERSION}.zip"

# Extract static ARM64 busybox from RewindVM's initrd into a temporary repo path so hotbed sync
# delivers it directly into the build workspace (cleaned up on exit).
TMP_BB_DIR="$(mktemp -d)"
BB_SYNC_FILE="$REPO_ROOT/.rewind-busybox-arm64.tmp"
MKE2FS_SYNC_FILE="$REPO_ROOT/.rewind-mke2fs-arm64.tmp"
cleanup() {
    rm -rf "$TMP_BB_DIR" "$BB_SYNC_FILE" "$MKE2FS_SYNC_FILE"
}
trap cleanup EXIT

(cd "$TMP_BB_DIR" && cpio -id --quiet < "$REWIND_INITRD" "rewind/tools/busybox" "./rewind/tools/busybox" "rewind/tools/mke2fs" "./rewind/tools/mke2fs" 2>/dev/null || true)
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

echo "=== Building static Linux aarch64 cladefs binaries + cladefs-rootfs.erofs on hotbed (${HOTBED_ARCH}) ==="
BUILD_LOG="$(mktemp)"
trap 'rm -f "$BUILD_LOG"; cleanup' EXIT

HOTBED_WS_ARGS=()
if [ -n "${HOTBED_WORKSPACE:-}" ]; then
    HOTBED_WS_ARGS=(-w "$HOTBED_WORKSPACE")
else
    HOTBED_WS_ARGS=(--arch "$HOTBED_ARCH")
fi

hotbed run "${HOTBED_WS_ARGS[@]}" --wait 0 -- bash -c "
set -euo pipefail
bazel build --config=${BAZEL_CFG} \
    //:release_bins \
    //crates/cladefs:cladefs-memory-driver \
    //crates/cladefs:cladefs-chaos-client \
    //crates/cladefs:cladefs-cluster-audit \
    //crates/cladefs:cladefs-rewind-s3 \
    //crates/sqlite_cladefs:cladefs-rewind-driver

if [ '${SANCOV}' = '1' ]; then
    echo '=== SanCov sections in cladefsd ==='
    readelf -S bazel-bin/crates/cladefs/cladefsd | grep -E 'sancov|rewind' || true
    echo '=== SanCov sections in cladefs-rewind-driver ==='
    readelf -S bazel-bin/crates/sqlite_cladefs/cladefs-rewind-driver | grep -E 'sancov|rewind' || true
fi

if ! command -v mkfs.erofs >/dev/null 2>&1; then
    sudo apt-get update -qq && sudo apt-get install -y -qq erofs-utils >/dev/null
fi

RUSTFS_CACHE=/work/.hotbed/rustfs-linux-aarch64-musl-v${RUSTFS_VERSION}
if [ ! -x \"\$RUSTFS_CACHE/rustfs\" ]; then
    mkdir -p \"\$RUSTFS_CACHE\"
    curl -fsSL --retry 3 -o \"\$RUSTFS_CACHE.zip\" '${RUSTFS_URL}'
    echo '${RUSTFS_SHA256}  '\"\$RUSTFS_CACHE.zip\" | sha256sum --check --quiet
    python3 -m zipfile -e \"\$RUSTFS_CACHE.zip\" \"\$RUSTFS_CACHE\"
    chmod +x \"\$RUSTFS_CACHE/rustfs\"
    rm -f \"\$RUSTFS_CACHE.zip\"
fi

# Fetch & cache Debian trixie arm64 e2fsprogs (libarchive-capable mke2fs + debugfs)
# and xfsprogs (mkfs.xfs + xfs_db) plus their exact shared libraries.
FS_TOOLS_CACHE=/work/.hotbed/arm64-fs-tools-v1
if [ ! -x \"\$FS_TOOLS_CACHE/bin/mke2fs\" ] || [ ! -x \"\$FS_TOOLS_CACHE/bin/mkfs.xfs\" ]; then
    echo '=== Fetching Debian trixie arm64 e2fsprogs + xfsprogs + libarchive ==='
    if ! dpkg --print-foreign-architectures | grep -qx arm64; then
        sudo dpkg --add-architecture arm64
    fi
    sudo apt-get update -qq
    DEBS_TMP=\$(mktemp -d)
    (
        cd \"\$DEBS_TMP\"
        PKGS=\"e2fsprogs:arm64 xfsprogs:arm64 libarchive13t64:arm64 libext2fs2t64:arm64 libcom-err2:arm64 libss2:arm64 libblkid1:arm64 libuuid1:arm64 libinih1:arm64 liburcu8t64:arm64 libedit2:arm64 libtinfo6:arm64 libbsd0:arm64 libmd0:arm64 libc6:arm64 libnettle8t64:arm64 libacl1:arm64 libattr1:arm64 liblzma5:arm64 libzstd1:arm64 liblz4-1:arm64 libbz2-1.0:arm64 zlib1g:arm64 libxml2:arm64 libxxhash0:arm64 libicu76:arm64 libgcc-s1:arm64 libstdc++6:arm64\"
        apt-get download \$PKGS >/dev/null
        rm -rf \"\$FS_TOOLS_CACHE\"
        mkdir -p \"\$FS_TOOLS_CACHE/extract\" \"\$FS_TOOLS_CACHE/bin\" \"\$FS_TOOLS_CACHE/lib\"
        for deb in *.deb; do
            dpkg-deb -x \"\$deb\" \"\$FS_TOOLS_CACHE/extract\"
        done
        for tool in mke2fs debugfs mkfs.xfs xfs_db; do
            for cand in \"\$FS_TOOLS_CACHE/extract/usr/sbin/\$tool\" \"\$FS_TOOLS_CACHE/extract/sbin/\$tool\" \"\$FS_TOOLS_CACHE/extract/usr/bin/\$tool\"; do
                if [ -f \"\$cand\" ]; then
                    cp -L \"\$cand\" \"\$FS_TOOLS_CACHE/bin/\$tool\"
                    break
                fi
            done
        done
        cp -a \"\$FS_TOOLS_CACHE/extract/usr/lib/aarch64-linux-gnu/\"*.so* \"\$FS_TOOLS_CACHE/lib/\" 2>/dev/null || true
        cp -a \"\$FS_TOOLS_CACHE/extract/lib/aarch64-linux-gnu/\"*.so* \"\$FS_TOOLS_CACHE/lib/\" 2>/dev/null || true
        rm -rf \"\$FS_TOOLS_CACHE/extract\"
    )
    rm -rf \"\$DEBS_TMP\"
    echo '=== Verifying arm64 fs-tools shared library closure ==='
    python3 - \"\$FS_TOOLS_CACHE\" <<'PYEOF'
import os, re, subprocess, sys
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

STAGE=/work/cladefs-rewind-rootfs
rm -rf \"\$STAGE\" \"/work/${EROFS_NAME}\"
mkdir -p \"\$STAGE\"/{bin,dev,proc,sys,tmp,run,data,etc,lib,usr/lib/aarch64-linux-gnu}

printf '127.0.0.1 localhost\n10.0.0.1 bucket\n10.0.0.2 host-a\n10.0.0.3 host-b\n10.0.0.10 driver\n' > \"\$STAGE/etc/hosts\"
printf 'hosts: files\n' > \"\$STAGE/etc/nsswitch.conf\"
if [ -f /etc/ssl/certs/ca-certificates.crt ]; then
    mkdir -p \"\$STAGE/etc/ssl/certs\"
    cp /etc/ssl/certs/ca-certificates.crt \"\$STAGE/etc/ssl/certs/ca-certificates.crt\"
fi

cp .rewind-busybox-arm64.tmp \"\$STAGE/bin/busybox\"
cp -a \"\$FS_TOOLS_CACHE/lib/\"* \"\$STAGE/usr/lib/aarch64-linux-gnu/\"
ln -sf /usr/lib/aarch64-linux-gnu/ld-linux-aarch64.so.1 \"\$STAGE/lib/ld-linux-aarch64.so.1\"
ln -sf /usr/lib/aarch64-linux-gnu \"\$STAGE/lib/aarch64-linux-gnu\"
for tool in mke2fs debugfs mkfs.xfs xfs_db; do
    cp \"\$FS_TOOLS_CACHE/bin/\$tool\" \"\$STAGE/bin/\$tool\"
done
ln -sf mke2fs \"\$STAGE/bin/mkfs.ext4\"
cp bazel-bin/crates/cladefs/cladefsd \"\$STAGE/bin/cladefsd\"
cp bazel-bin/crates/cladefs/cladefsctl \"\$STAGE/bin/cladefsctl\"
cp bazel-bin/crates/cladefs/cladefs-memory-driver \"\$STAGE/bin/cladefs-memory-driver\"
cp bazel-bin/crates/cladefs/cladefs-chaos-client \"\$STAGE/bin/cladefs-chaos-client\"
cp bazel-bin/crates/cladefs/cladefs-cluster-audit \"\$STAGE/bin/cladefs-cluster-audit\"
cp bazel-bin/crates/cladefs/cladefs-rewind-s3 \"\$STAGE/bin/cladefs-rewind-s3\"
cp bazel-bin/crates/bucket_cell/cladefs-gc \"\$STAGE/bin/cladefs-gc\"
cp bazel-bin/crates/sqlite_cladefs/cladefs-rewind-driver \"\$STAGE/bin/cladefs-rewind-driver\"
cp \"\$RUSTFS_CACHE/rustfs\" \"\$STAGE/bin/rustfs\"
chmod 755 \"\$STAGE\"/bin/*

# Strip debuginfo from the rootfs copies (keeps erofs small and VM boot/snapshots fast).
if command -v aarch64-linux-gnu-strip >/dev/null 2>&1; then
    aarch64-linux-gnu-strip ${STRIP_FLAGS} \"\$STAGE/bin/cladefsd\" \"\$STAGE/bin/cladefsctl\" \"\$STAGE/bin/cladefs-memory-driver\" \"\$STAGE/bin/cladefs-chaos-client\" \"\$STAGE/bin/cladefs-cluster-audit\" \"\$STAGE/bin/cladefs-rewind-s3\" \"\$STAGE/bin/cladefs-gc\" \"\$STAGE/bin/cladefs-rewind-driver\" || true
elif command -v llvm-strip >/dev/null 2>&1; then
    llvm-strip ${STRIP_FLAGS} \"\$STAGE/bin/cladefsd\" \"\$STAGE/bin/cladefsctl\" \"\$STAGE/bin/cladefs-memory-driver\" \"\$STAGE/bin/cladefs-chaos-client\" \"\$STAGE/bin/cladefs-cluster-audit\" \"\$STAGE/bin/cladefs-rewind-s3\" \"\$STAGE/bin/cladefs-gc\" \"\$STAGE/bin/cladefs-rewind-driver\" || true
fi

for cmd in sh ash awk basename cat chmod cp cut dd dirname echo env false grep head id kill ln ls mkdir mkfifo mv nc od printf pwd rm rmdir sed seq sleep sort stat sync tail tee test touch tr true uname uniq wc which xargs; do
    ln -sf busybox \"\$STAGE/bin/\$cmd\"
done

for b in busybox cladefsd cladefsctl cladefs-memory-driver cladefs-chaos-client cladefs-cluster-audit cladefs-rewind-s3 cladefs-gc cladefs-rewind-driver rustfs; do
    file \"\$STAGE/bin/\$b\"
done

mkfs.erofs -zlz4hc \"/work/${EROFS_NAME}\" \"\$STAGE\"
ls -lh \"/work/${EROFS_NAME}\"
" 2>&1 | tee "$BUILD_LOG"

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
