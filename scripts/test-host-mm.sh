#!/usr/bin/env bash
# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

# Host Linux `kselftests/mm` smoke suite for the kernel MM primitives `cladefsd` and Firecracker
# depend on (`UFFD_FEATURE_EVENT_REMAP`, `UFFD_FEATURE_WP_UNPOPULATED`,
# `UFFD_FEATURE_WP_HUGETLBFS_SHMEM`, `PAGEMAP_SCAN`, `MADV_HUGEPAGE`, atomic
# `mremap(MREMAP_FIXED)`):
#
#   1. `uffd-unit-tests`  — userfaultfd anon/shmem missing, minor, WP, WP_UNPOPULATED, and remap
#   2. `uffd-stress`      — concurrent multi-threaded userfaultfd anon & shmem bounce stress
#   3. `pagemap_ioctl`    — `PAGEMAP_SCAN` ioctl present/written/swapped/uffd-wp marker semantics
#   4. `mremap_test`      — atomic `mremap(MREMAP_FIXED | MREMAP_MAYMOVE)` across 4 KiB/2 MiB/1 GiB
#
# Gate every host kernel upgrade (6.18.x -> 6.19 -> 7.x) by running this script directly on the
# target Linux host or via `bazel test //scripts:host_mm_kselftests`.
#
# Sources are pinned to `scripts/lib/guest-kernel-release.sh` (`kernel_tag`/`kernel_commit`),
# reusing a warm kernel checkout (`CLADEFS_KERNEL_SRC` or `$CLADEFS_TEST_HOST_KERNELS/work/...`)
# when present, or fetching a minimal sparse checkout into the user cache (`user_cache`).
#
# Usage:
#   scripts/test-host-mm.sh [--list] [--dry-run] [--build-only] [--skip-pin-check] [--only NAME]...
set -euo pipefail

usage() {
    cat <<'EOF'
Usage: scripts/test-host-mm.sh [OPTIONS]

Run upstream Linux kselftests/mm smoke tests for cladefsd's host MM primitives:
  uffd-unit-tests, uffd-stress, pagemap_ioctl, mremap_test

Options:
  --list            Print the test suite names and exit
  --dry-run         Print resolved source/build paths and commands without executing
  --build-only      Fetch/verify sources and build kselftests/mm binaries without running them
  --skip-pin-check  Allow an unpinned CLADEFS_KERNEL_SRC tree (e.g. testing 6.19 / 7.x locally)
  --only NAME       Run only NAME (repeatable; one of uffd-unit-tests, uffd-stress,
                    pagemap_ioctl, mremap_test)
  -h, --help        Show this help

Environment:
  CLADEFS_KERNEL_SRC       Path to an existing Linux source tree containing tools/testing/selftests/mm
  CLADEFS_HOST_MM_WORK     Override build/output cache directory
  CLADEFS_UFFD_STRESS_MIB  Per-run memory in MiB for uffd-stress (default: 64)
  CLADEFS_UFFD_BOUNCES     Bounce count for uffd-stress (default: 16)
EOF
}

ALL_TESTS=(uffd-unit-tests uffd-stress pagemap_ioctl mremap_test)
SELECTED=()
LIST_ONLY=0
DRY_RUN=0
BUILD_ONLY=0
SKIP_PIN_CHECK=0

while (( $# > 0 )); do
    case "$1" in
        --list)
            LIST_ONLY=1
            shift
            ;;
        --dry-run)
            DRY_RUN=1
            shift
            ;;
        --build-only)
            BUILD_ONLY=1
            shift
            ;;
        --skip-pin-check)
            SKIP_PIN_CHECK=1
            shift
            ;;
        --only)
            (( $# >= 2 )) || { echo "scripts/test-host-mm.sh: --only requires a test name" >&2; exit 2; }
            valid=0
            for candidate in "${ALL_TESTS[@]}"; do
                if [[ $2 == "$candidate" ]]; then
                    valid=1
                    break
                fi
            done
            if (( ! valid )); then
                echo "scripts/test-host-mm.sh: unknown test '$2' (expected one of: ${ALL_TESTS[*]})" >&2
                exit 2
            fi
            SELECTED+=("$2")
            shift 2
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "scripts/test-host-mm.sh: unknown argument '$1'" >&2
            usage >&2
            exit 2
            ;;
    esac
done

if (( LIST_ONLY )); then
    printf '%s\n' "${ALL_TESTS[@]}"
    exit 0
fi

if (( ${#SELECTED[@]} == 0 )); then
    SELECTED=("${ALL_TESTS[@]}")
fi

# Locate sibling helper scripts whether invoked from the checkout or Bazel runfiles.
script_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
root=$(cd "$script_dir/.." && pwd)
source "$script_dir/lib/guest-kernel-release.sh"
source "$script_dir/lib/user-cache.sh"

if [[ $(uname -s) != Linux ]] && (( ! DRY_RUN )); then
    echo "scripts/test-host-mm.sh: Linux host required (got $(uname -s))" >&2
    exit 2
fi

host_arch=$(uname -m)
case "$host_arch" in
    x86_64)  karch=x86_64 ;;
    aarch64|arm64) karch=arm64 ;;
    *)       karch=$host_arch ;;
esac

stress_mib=${CLADEFS_UFFD_STRESS_MIB:-64}
stress_bounces=${CLADEFS_UFFD_BOUNCES:-16}
[[ $stress_mib =~ ^[1-9][0-9]*$ ]] || { echo "CLADEFS_UFFD_STRESS_MIB must be positive integer" >&2; exit 2; }
[[ $stress_bounces =~ ^[1-9][0-9]*$ ]] || { echo "CLADEFS_UFFD_BOUNCES must be positive integer" >&2; exit 2; }

resolve_kernel_src() {
    if [[ -n ${CLADEFS_KERNEL_SRC:-} ]]; then
        echo "$CLADEFS_KERNEL_SRC"
        return 0
    fi
    # Reuse the warm guest-kernel tree if already present on this host.
    local warm="${CLADEFS_TEST_HOST_KERNELS:-$root/target/guest-kernels}/work/$kernel_tag-$karch"
    if [[ -d $warm/tools/testing/selftests/mm ]]; then
        echo "$warm"
        return 0
    fi
    echo "$(user_cache "linux-kselftests-mm-$kernel_commit")/src"
}

src=$(resolve_kernel_src)
work=${CLADEFS_HOST_MM_WORK:-$(user_cache "linux-kselftests-mm-$kernel_commit")/build-$host_arch}
hdr_dir="$work/hdr"
out_dir="$work/bin"

if (( DRY_RUN )); then
    echo "kernel_tag=$kernel_tag"
    echo "kernel_commit=$kernel_commit"
    echo "src=$src"
    echo "work=$work"
    echo "tests=${SELECTED[*]}"
    echo "uffd_stress=${stress_mib}MiB x ${stress_bounces} bounces"
    exit 0
fi

echo "=== cladefs host MM kselftests smoke suite ==="
echo "host kernel: $(uname -r) ($host_arch)"
if [[ -e /dev/userfaultfd ]]; then
    ls -l /dev/userfaultfd
else
    echo "WARNING: /dev/userfaultfd is absent"
fi
echo "vm.unprivileged_userfaultfd: $(cat /proc/sys/vm/unprivileged_userfaultfd 2>/dev/null || echo unknown)"
echo "transparent_hugepage: $(cat /sys/kernel/mm/transparent_hugepage/enabled 2>/dev/null || echo unknown)"
echo "selected tests: ${SELECTED[*]}"

# Fetch a minimal sparse checkout pinned to `kernel_commit` if `src` is missing or incomplete.
if [[ ! -d $src/tools/testing/selftests/mm || ! -f $src/arch/x86/Makefile \
    || ! -f $src/tools/testing/selftests/x86/check_cc.sh || ! -f $src/mm/gup_test.h ]]; then
    if [[ -n ${CLADEFS_KERNEL_SRC:-} ]]; then
        echo "CLADEFS_KERNEL_SRC=$src is missing tools/testing/selftests/mm, arch/x86/Makefile, or mm/gup_test.h" >&2
        exit 1
    fi
    rm -rf "$src"
    mkdir -p "$(dirname "$src")"
    tmp_src="${src}.tmp.$$"
    rm -rf "$tmp_src"
    echo "Fetching sparse Linux $kernel_tag ($kernel_commit) kselftests/mm into $src..."
    git clone -q --depth 1 --filter=blob:none --sparse --branch "$kernel_tag" \
        https://github.com/amazonlinux/linux "$tmp_src"
    git -C "$tmp_src" sparse-checkout set --no-cone \
        /Makefile \
        /Kbuild \
        /Kconfig \
        /scripts \
        /include \
        /usr \
        /mm/gup_test.h \
        /arch/Kconfig \
        /arch/x86/Makefile \
        /arch/x86/Makefile.um \
        /arch/x86/include \
        /arch/x86/entry/syscalls \
        /arch/x86/tools \
        /arch/arm64/Makefile \
        /arch/arm64/include \
        /arch/arm64/tools \
        /tools/include \
        /tools/arch \
        /tools/scripts \
        /tools/testing/selftests/kselftest.h \
        /tools/testing/selftests/kselftest_harness.h \
        /tools/testing/selftests/lib.mk \
        /tools/testing/selftests/x86/check_cc.sh \
        /tools/testing/selftests/mm
    mv "$tmp_src" "$src"
fi

if (( ! SKIP_PIN_CHECK )); then
    kernel_release_check "$src"
fi

mkdir -p "$hdr_dir" "$out_dir"

# Install UAPI headers once per commit+arch so kselftests/mm compiles against Linux 6.18 UAPI
# (`PAGEMAP_SCAN`, `UFFD_FEATURE_WP_UNPOPULATED`, `UFFD_FEATURE_EVENT_REMAP`, etc.) even on
# distros with older `/usr/include/linux` headers.
if [[ ! -f $hdr_dir/usr/include/linux/userfaultfd.h ]]; then
    echo "Installing UAPI headers into $hdr_dir/usr/include..."
    make -s -C "$src" ARCH="$karch" O="$hdr_dir" headers
fi

# Build only the 4 requested binaries (fast incremental rebuilds when already cached).
# In Linux's `selftests/lib.mk`, setting `OUTPUT=...` prefixes build targets with `$(OUTPUT)/`.
echo "Building kselftests/mm binaries into $out_dir..."
make -s -C "$src/tools/testing/selftests/mm" \
    ARCH="$karch" \
    KHDR_INCLUDES="-isystem $hdr_dir/usr/include" \
    OUTPUT="$out_dir" \
    -j"$(nproc)" \
    "$out_dir/uffd-unit-tests" \
    "$out_dir/uffd-stress" \
    "$out_dir/pagemap_ioctl" \
    "$out_dir/mremap_test"

for bin in "${ALL_TESTS[@]}"; do
    [[ -x $out_dir/$bin ]] || { echo "Expected built binary missing: $out_dir/$bin" >&2; exit 1; }
done

if (( BUILD_ONLY )); then
    echo "Built kselftests/mm binaries in $out_dir:"
    ls -lh "$out_dir"/{uffd-unit-tests,uffd-stress,pagemap_ioctl,mremap_test}
    exit 0
fi

# `uffd-unit-tests` (events/events-wp/wp-fork-with-event) and `mremap_test` (test 26) invoke the
# `userfaultfd` syscall directly for kernel/event features, which requires root when
# `vm.unprivileged_userfaultfd=0`. Keep source fetching and compilation unprivileged so caches stay
# user-owned, and elevate only test execution via non-interactive `sudo -n` when available.
priv=()
if (( EUID != 0 )); then
    if command -v sudo >/dev/null 2>&1 && sudo -n true 2>/dev/null; then
        priv=(sudo -n)
    elif [[ $(cat /proc/sys/vm/unprivileged_userfaultfd 2>/dev/null || echo 0) == 0 ]]; then
        echo "ERROR: vm.unprivileged_userfaultfd=0 and neither root nor passwordless sudo is available; uffd-unit-tests event/remap tests require privilege" >&2
        exit 1
    fi
fi

# Helper: run one test binary, capture output, check exit code (0 = pass).
failures=0
passed=0

run_case() {
    local label=$1
    shift
    echo "--- RUN: $label ---"
    local rc=0
    ${priv[@]+"${priv[@]}"} "$@" || rc=$?
    if (( rc == 0 )); then
        echo "--- PASS: $label ---"
        passed=$((passed + 1))
    else
        echo "--- FAIL ($rc): $label ---" >&2
        failures=$((failures + 1))
    fi
}

# Exercises `UFFDIO_API` (both syscall and `/dev/userfaultfd`), `UFFD_FEATURE_EVENT_REMAP`
# (`events`, `events-wp`), `UFFD_FEATURE_WP_UNPOPULATED` (`wp-unpopulated`),
# `UFFD_FEATURE_WP_HUGETLBFS_SHMEM` (`minor`, `minor-wp`), `zeropage`, `sigbus`, and
# `mmap-changing` across anon and shmem (hugetlb subtests skip cleanly when no hugepool is sized).
run_uffd_unit_tests() {
    run_case "uffd-unit-tests (anon + shmem, UFFD_FEATURE_EVENT_REMAP + WP_UNPOPULATED)" \
        "$out_dir/uffd-unit-tests"
}

run_uffd_stress() {
    local bin="$out_dir/uffd-stress"
    run_case "uffd-stress (anon ${stress_mib}MiB x ${stress_bounces})" \
        "$bin" anon "$stress_mib" "$stress_bounces"
    run_case "uffd-stress (shmem ${stress_mib}MiB x ${stress_bounces})" \
        "$bin" shmem "$stress_mib" "$stress_bounces"
}

run_pagemap_ioctl() {
    run_case "pagemap_ioctl (PAGEMAP_SCAN)" "$out_dir/pagemap_ioctl"
}

run_mremap_test() {
    run_case "mremap_test (atomic MREMAP_FIXED + THP)" "$out_dir/mremap_test"
}

for t in "${SELECTED[@]}"; do
    case "$t" in
        uffd-unit-tests) run_uffd_unit_tests ;;
        uffd-stress)     run_uffd_stress ;;
        pagemap_ioctl)   run_pagemap_ioctl ;;
        mremap_test)     run_mremap_test ;;
    esac
done

echo "=== host MM kselftests summary: passed=$passed failed=$failures ==="
(( failures == 0 ))
