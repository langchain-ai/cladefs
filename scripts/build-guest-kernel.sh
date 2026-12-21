#!/usr/bin/env bash
# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

# Build the guest kernel with `virtio_extent` (`F_DISK` DAX block device) and XFS: Amazon Linux's
# 6.18 kernel, the release scripts/lib/guest-kernel-release.sh names by its tag and the commit the
# tag must name, configured as Firecracker's CI configures the 6.18 guests it supports (its
# configurations, in guest/linux/configs, and its docs/kernel-policy.md), with cladefs's series of
# patches (guest/linux/patches) adding drivers/virtio_extent from guest/linux.
#
#   build-guest-kernel.sh [arm64|x86_64]
#
# builds for this machine's architecture by default. It runs on Linux, natively (on a test host:
# scripts/guest-kernel.sh). The sources and the build live under
# $CLADEFS_GUEST_KERNEL_WORK (default: ~/cladefs-guest-kernel), and its out/<arch> gets the kernel
# (Image for arm64, vmlinux for x86-64, as Firecracker loads them) and what builds it elsewhere, on
# the same release: patches/, the series (git am); and cladefs.config, cladefs's options over the
# configuration. CLADEFS_GUEST_KERNEL_PROFILE (below) builds one for profiling,
# CLADEFS_GUEST_KERNEL_LOCK_STAT one counting locks' contention, CLADEFS_GUEST_KERNEL_DEBUG one
# checking its locking and races, CLADEFS_GUEST_KERNEL_KASAN one checking its memory accesses and
# undefined behaviour.
# CLADEFS_GUEST_KERNEL_JOBS is make's jobs (default: the CPUs), fewer on a host others share.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
work=${CLADEFS_GUEST_KERNEL_WORK:-$HOME/cladefs-guest-kernel}
# The release, its tag and the commit it must name, and the date the build is stamped with.
source "$root/scripts/lib/guest-kernel-release.sh"
configs="$root/guest/linux/configs"

arch=${1:-$(uname -m)}
case "$arch" in
    arm64 | aarch64)
        arch=arm64 guestarch=aarch64 image=arch/arm64/boot/Image make_target=Image
        ;;
    x86_64)
        arch=x86_64 guestarch=x86_64 image=vmlinux make_target=vmlinux
        ;;
    *) echo "Unsupported architecture: $arch" >&2; exit 2 ;;
esac
# Use the same linker for Kconfig probes and the build, including cross builds.
make_args=(LD=ld.lld ARCH="$arch")
strip_bin=strip
if [[ $guestarch != $(uname -m) ]]; then
    make_args+=(CROSS_COMPILE="$guestarch-linux-gnu-")
    strip_bin="$guestarch-linux-gnu-strip"
fi

# The kernel's sources, once, and the release's commit, whether cloned now or before: a tag that
# moved, or a tree left otherwise, is refused (board 8601).
src="$work/$kernel_tag-$arch"
if [[ ! -d $src ]]; then
    git clone -q --depth 1 --branch "$kernel_tag" https://github.com/amazonlinux/linux "$src"
fi
kernel_release_check "$src"
out="$work/out/$arch"
mkdir -p "$out"

# cladefs's changes to the kernel, a commit each on its release: the series of guest/linux/patches,
# each with the files of guest/linux it adds. The tree checks out the series' last commit, which
# rewrites only the files that differ from what the tree has, so that a build after the first
# rebuilds only what changed; and the series, as patches, goes to out/<arch>/patches, which a
# kernel built elsewhere applies (git am) on the same release.
kgit() { git -C "$src" "$@"; }
export GIT_AUTHOR_NAME="The cladefs Authors" GIT_AUTHOR_EMAIL="cladefs@echophase.com"
export GIT_COMMITTER_NAME=$GIT_AUTHOR_NAME GIT_COMMITTER_EMAIL=$GIT_AUTHOR_EMAIL
# The same series, the same commits.
export GIT_AUTHOR_DATE=$kernel_build_date GIT_COMMITTER_DATE=$kernel_build_date
index="$work/series-index-$arch"
series=$kernel_commit
GIT_INDEX_FILE=$index kgit read-tree "$series"
# commit PATCH [PATH...]: the next commit of the series, PATCH's change and guest/linux's PATHs
# (files, or directories, without what builds leave there), its message PATCH's header.
commit() {
    local patch="$root/guest/linux/patches/$1" path file blob tree
    shift
    GIT_INDEX_FILE=$index kgit apply --cached "$patch"
    for path in "$@"; do
        (cd "$root/guest/linux" && find "$path" -type f ! -name '*.o' ! -name '.*.cmd' \
            ! -name '*.a' | sort) | while read -r file; do
            blob=$(kgit hash-object -w "$root/guest/linux/$file")
            GIT_INDEX_FILE=$index kgit update-index --add --cacheinfo "100644,$blob,$file"
        done
    done
    tree=$(GIT_INDEX_FILE=$index kgit write-tree)
    # The header, but for its license lines, up to the diff.
    series=$(sed -n '/^diff --git /q; /^# /d; p' "$patch" | kgit commit-tree "$tree" -p "$series")
}
commit 0003-virtio-extent.patch drivers/virtio_extent include/linux/virtio_extent.h
commit 0011-dax-a-folio-put-for-good-keeps-no-share-count.patch
commit 0014-fs-rotate-inodes-whose-page-cache-could-not-be-dropped.patch
commit 0015-fs-dont-lose-inodes-another-lru-walker-is-isolating.patch
commit 0016-dax-ops-flush-hook.patch
commit 0017-dax-flush-dirty-entries-before-layout-break-delete.patch
commit 0018-dax-downgrade-pmd-entry-on-pte-cow-write-fault.patch
commit 0019-dax-revert-cow-entry-on-fault-failure.patch
commit 0020-dax-do-not-replace-existing-shared-entry-on-read-faults.patch
commit 0021-mm-page-reporting-let-nr-page-orders-pause-reporting.patch
commit 0022-dax-wait-for-folio-idle-before-disassociating.patch
rm -f "$index"
kgit reset -q --hard "$series"
rm -f "$out"/patches/*.patch
kgit format-patch -q --zero-commit --no-signature -o "$out/patches" "$kernel_commit..$series"

# Firecracker's configuration of its 6.18 guests, its guests' and its CI's, as its
# resources/rebuild.sh has them, and cladefs's options, the later overriding the earlier. cladefs.config
# goes to out/<arch> too.
awk 1 "$configs/microvm-kernel-ci-$guestarch-$kernel_series.config" "$configs/ci.config" \
    "$configs/cladefs.config" > "$src/.config"
cp "$configs/cladefs.config" "$out/"
# With CLADEFS_GUEST_KERNEL_PROFILE=1, an x86-64 kernel unwinds its stacks by frame pointers.
if [[ $arch == x86_64 && ${CLADEFS_GUEST_KERNEL_PROFILE:-} == 1 ]]; then
    "$src/scripts/config" --file "$src/.config" --disable UNWINDER_GUESS \
        --enable UNWINDER_FRAME_POINTER
fi
# cladefs: with CLADEFS_GUEST_KERNEL_DEBUG=1, a kernel that checks its locking (lockdep, sleeping in
# atomic context) and, with KCSAN, its data races, and supports fault injection through debugfs,
# and XFS's own checks and debug knobs (XFS_DEBUG: always_cow, which dax-disk-xfs-cow sets).
if [[ ${CLADEFS_GUEST_KERNEL_DEBUG:-} == 1 ]]; then
    "$src/scripts/config" --file "$src/.config" --enable DEBUG_KERNEL --enable PROVE_LOCKING \
        --enable DEBUG_ATOMIC_SLEEP --enable DEBUG_LIST --enable KCSAN --enable DEBUG_FS \
        --enable FAULT_INJECTION --enable FAILSLAB --enable FAIL_PAGE_ALLOC \
        --enable FAULT_INJECTION_DEBUG_FS --enable FAULT_INJECTION_STACKTRACE_FILTER \
        --enable XFS_DEBUG
fi
# cladefs: with CLADEFS_GUEST_KERNEL_KASAN=1, a kernel that checks its memory accesses (KASAN, and
# KFENCE's sampled checks), its undefined behaviour (UBSAN: out-of-bounds indices, shifts, bools
# and enums, reported, not trapped, board 17469) and its locking, which KCSAN's can't be built with
# (TASK-44.8).
if [[ ${CLADEFS_GUEST_KERNEL_KASAN:-} == 1 ]]; then
    "$src/scripts/config" --file "$src/.config" --enable DEBUG_KERNEL --enable KASAN \
        --enable KASAN_GENERIC --enable KFENCE --enable UBSAN --enable UBSAN_BOUNDS \
        --enable UBSAN_SHIFT --disable UBSAN_TRAP --enable PROVE_LOCKING \
        --enable DEBUG_ATOMIC_SLEEP --enable DEBUG_LIST --disable KCSAN --disable PVH
fi
# cladefs: with CLADEFS_GUEST_KERNEL_LOCK_STAT=1, a kernel that counts each lock's contention in
# /proc/lock_stat.
if [[ ${CLADEFS_GUEST_KERNEL_LOCK_STAT:-} == 1 ]]; then
    "$src/scripts/config" --file "$src/.config" --enable DEBUG_KERNEL --enable LOCK_STAT
fi
if [[ ${CLADEFS_GUEST_KERNEL_COVERAGE:-} == 1 ]]; then
    "$src/scripts/config" --file "$src/.config" --enable DEBUG_FS --enable GCOV_KERNEL
fi
make -C "$src" "${make_args[@]}" olddefconfig
bash "$configs/check-podman.sh" "$src/.config"
if [[ ${CLADEFS_GUEST_KERNEL_LOCK_STAT:-} == 1 ]]; then
    grep -q '^CONFIG_LOCK_STAT=y' "$src/.config" ||
        { echo "the lock_stat kernel has no CONFIG_LOCK_STAT" >&2; exit 1; }
fi
if [[ ${CLADEFS_GUEST_KERNEL_DEBUG:-} == 1 ]]; then
    for option in PROVE_LOCKING DEBUG_ATOMIC_SLEEP KCSAN FAILSLAB FAIL_PAGE_ALLOC \
        FAULT_INJECTION_DEBUG_FS FAULT_INJECTION_STACKTRACE_FILTER XFS_DEBUG; do
        grep -q "^CONFIG_$option=y" "$src/.config" ||
            { echo "the debug kernel has no CONFIG_$option" >&2; exit 1; }
    done
fi
if [[ ${CLADEFS_GUEST_KERNEL_KASAN:-} == 1 ]]; then
    for option in KASAN KFENCE UBSAN UBSAN_BOUNDS UBSAN_SHIFT PROVE_LOCKING; do
        grep -q "^CONFIG_$option=y" "$src/.config" ||
            { echo "the KASAN kernel has no CONFIG_$option" >&2; exit 1; }
    done
fi
if [[ ${CLADEFS_GUEST_KERNEL_COVERAGE:-} == 1 ]]; then
    grep -q '^CONFIG_GCOV_KERNEL=y' "$src/.config" ||
        { echo "the coverage kernel has no CONFIG_GCOV_KERNEL" >&2; exit 1; }
fi
grep -q '^CONFIG_VIRTIO_EXTENT=y' "$src/.config"
grep -q '^CONFIG_VIRTIO_PMEM=y' "$src/.config"
grep -q '^CONFIG_XFS_FS=y' "$src/.config"
grep -q '^CONFIG_SERIAL_8250_CONSOLE=y' "$src/.config"
grep -q '^CONFIG_FTRACE=y' "$src/.config"
grep -q '^CONFIG_BPF_EVENTS=y' "$src/.config"
grep -q '^CONFIG_IP_NF_RAW=y' "$src/.config"
grep -q '^CONFIG_IP6_NF_RAW=y' "$src/.config"
grep -q '^CONFIG_BPF_JIT=y' "$src/.config"
grep -q '^CONFIG_KPROBES=y' "$src/.config"
grep -q '^CONFIG_KPROBE_EVENTS=y' "$src/.config"
grep -q '^CONFIG_DYNAMIC_FTRACE=y' "$src/.config"
grep -q '^CONFIG_FTRACE_SYSCALLS=y' "$src/.config"
grep -q '^CONFIG_DEBUG_INFO_BTF=y' "$src/.config"
grep -q '^CONFIG_SCHEDSTATS=y' "$src/.config"
grep -q '^CONFIG_PANIC_ON_OOPS=y' "$src/.config"
grep -q '^CONFIG_PANIC_TIMEOUT=-1' "$src/.config"
grep -q '^CONFIG_VIRTUALIZATION=y' "$src/.config"
grep -q '^CONFIG_KVM=y' "$src/.config"
if [[ $arch == x86_64 ]]; then
    grep -q '^CONFIG_KVM_AMD=y' "$src/.config"
    grep -q '^CONFIG_KVM_INTEL=y' "$src/.config"
fi
grep -q '^CONFIG_ZRAM=y' "$src/.config"
grep -q '^CONFIG_ZRAM_BACKEND_ZSTD=y' "$src/.config"
grep -q '^CONFIG_ZRAM_BACKEND_LZ4=y' "$src/.config"
for option in NFS_FS NFS_V4 NFS_V4_1 SUNRPC; do
    grep -qx "CONFIG_$option=y" "$src/.config" ||
        { echo "missing CONFIG_$option=y" >&2; exit 1; }
done
grep -qxF '# CONFIG_ROOT_NFS is not set' "$src/.config" ||
    { echo 'expected CONFIG_ROOT_NFS to be disabled' >&2; exit 1; }

commit=$("$root/scripts/build-commit.sh")
make -C "$src" "${make_args[@]}" -j"${CLADEFS_GUEST_KERNEL_JOBS:-$(nproc)}" KBUILD_BUILD_USER=root KBUILD_BUILD_HOST=cladefs \
    KBUILD_BUILD_TIMESTAMP="$kernel_build_date" CLADEFS_BUILD_COMMIT="$commit" "$make_target"
cp "$src/$image" "$out/"
# Strip non-allocatable DWARF .debug_* sections from x86_64 vmlinux while keeping .BTF (SHF_ALLOC
# inside .rodata), kallsyms, and PT_LOAD/PT_NOTE segments so the cached kernel stays ~40 MB.
if [[ $arch == x86_64 && -s "$out/vmlinux" ]]; then
    "$strip_bin" --strip-debug "$out/vmlinux"
fi
echo "$out/$(basename "$image")"
