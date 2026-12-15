#!/usr/bin/env bash
# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.
#
# RewindVM coverage-guided exploration of cladefs on a Linux x86_64 KVM host: the nightly hotbed
# schedule `rewind-explore-nightly` runs it, and so can `hotbed run --arch amd64`. Builds (or
# reuses) RewindVM and its guest kernel and initrd, builds the cladefs rootfs
# (tools/rewind/build_rootfs.sh), runs tools/rewind/explore.py once a suite, prints a summary, and
# exits non-zero when any suite failed, found a failure, or passed no branch.
#
# Usage:
#   tools/rewind/run_kvm_explore.sh
#   EXPLORE_SUITES="full_chaos same_path_crash" EXPLORE_BUDGET_S=60 tools/rewind/run_kvm_explore.sh
#
# Environment:
#   REWIND_CACHE_DIR   RewindVM checkout, with its binary and guest cached in it
#                      (default /work/.hotbed/rewindvm)
#   REWIND_GIT_URL     RewindVM's remote (default https://github.com/semistrict/rewindvm.git)
#   REWIND_REV         RewindVM commit to build (default: the pinned one below; `main` follows it)
#   REWIND_REBUILD     1 to rebuild RewindVM and its guest even when cached (default 0)
#   REWIND_KERNEL      a guest kernel to use instead of building one (with REWIND_INITRD)
#   REWIND_INITRD      a guest initrd to use instead of building one (with REWIND_KERNEL)
#   SKIP_ROOTFS_BUILD  1 to reuse an existing rootfs image (default 0)
#   SANCOV             1 for the SanCov rootfs (--config=rewind-sancov-x86_64; default 0)
#   EXPLORE_SUITES     suites to run, space or comma separated (default: the chaos client's six)
#   EXPLORE_BUDGET_S   each suite's --time-budget-s: when it stops starting branches (default 600)
#   EXPLORE_BRANCHES   each suite's --branches (default 2000)
#   EXPLORE_JOBS       each suite's --jobs, a cluster of 4 VMs (~1.4 GiB) each
#                      (default nproc/4, 1..12)
#   EXPLORE_WALL_TIMEOUT_S  each branch's --wall-timeout-s (default 300: a branch of today's
#                      cladefs takes 30-100 s of wall time, more with many beside it)
#   EXPLORE_EXTRA_ARGS more arguments for explore.py
set -euo pipefail

export PATH="$HOME/.cargo/bin:$HOME/.local/bin:$PATH"

REPO_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$REPO_ROOT"

if [ "$(uname -s)" != "Linux" ] || [ "$(uname -m)" != "x86_64" ]; then
    echo "error: run_kvm_explore.sh requires Linux x86_64 (found $(uname -s) $(uname -m))" >&2
    exit 1
fi
if [ ! -r /dev/kvm ] || [ ! -w /dev/kvm ]; then
    echo "error: /dev/kvm is missing or not read-writable by $(id -un)" >&2
    exit 1
fi

# semistrict/rewindvm main as of 2026-12-12 (#30), the RewindVM this exploration last ran against.
PINNED_REWIND_REV=54596b0f4a4b0e306da925b55c139469123104ac
REWIND_CACHE_DIR="${REWIND_CACHE_DIR:-/work/.hotbed/rewindvm}"
REWIND_REPO="$REWIND_CACHE_DIR"
REWIND_GIT_URL="${REWIND_GIT_URL:-https://github.com/semistrict/rewindvm.git}"
REWIND_REV="${REWIND_REV:-$PINNED_REWIND_REV}"
REWIND_REBUILD="${REWIND_REBUILD:-0}"
SKIP_ROOTFS_BUILD="${SKIP_ROOTFS_BUILD:-0}"
SANCOV="${SANCOV:-0}"

EXPLORE_SUITES="${EXPLORE_SUITES:-full_chaos multi_vm_density concurrent_control same_path_crash discard_resize uffd_commit_vq}"
EXPLORE_BUDGET_S="${EXPLORE_BUDGET_S:-600}"
EXPLORE_BRANCHES="${EXPLORE_BRANCHES:-2000}"
EXPLORE_WALL_TIMEOUT_S="${EXPLORE_WALL_TIMEOUT_S:-300}"
EXPLORE_EXTRA_ARGS="${EXPLORE_EXTRA_ARGS:-}"
if [ -z "${EXPLORE_JOBS:-}" ]; then
    EXPLORE_JOBS=$(( $(nproc) / 4 ))
    [ "$EXPLORE_JOBS" -lt 1 ] && EXPLORE_JOBS=1
    [ "$EXPLORE_JOBS" -gt 12 ] && EXPLORE_JOBS=12
fi

# 1. RewindVM at REWIND_REV: checkout and release binary, cached by commit.
if [ ! -d "$REWIND_REPO/.git" ]; then
    echo "=== Cloning RewindVM into $REWIND_REPO ==="
    rm -rf "$REWIND_REPO"
    mkdir -p "$(dirname "$REWIND_REPO")"
    git clone --quiet "$REWIND_GIT_URL" "$REWIND_REPO"
fi
if [ "$REWIND_REV" = main ] || ! git -C "$REWIND_REPO" cat-file -e "$REWIND_REV^{commit}" 2>/dev/null; then
    git -C "$REWIND_REPO" fetch --quiet origin
fi
if [ "$REWIND_REV" = main ]; then
    git -C "$REWIND_REPO" checkout --quiet --detach origin/main
else
    git -C "$REWIND_REPO" checkout --quiet --detach "$REWIND_REV"
fi
CUR_REV="$(git -C "$REWIND_REPO" rev-parse HEAD)"

REWIND_BIN="$REWIND_REPO/target/release/rewind"
BUILT_REV_FILE="$REWIND_REPO/target/release/.rewind-built-rev"
if [ ! -x "$REWIND_BIN" ] || [ "$CUR_REV" != "$(cat "$BUILT_REV_FILE" 2>/dev/null)" ] || [ "$REWIND_REBUILD" = 1 ]; then
    if ! command -v protoc >/dev/null 2>&1; then
        sudo apt-get update -qq
        sudo apt-get install -y -qq --no-install-recommends protobuf-compiler >/dev/null
    fi
    # RewindVM is its own project, built its own way (cladefs's Bazel-only rule is for cladefs).
    echo "=== Building RewindVM ${CUR_REV:0:12} ==="
    (cd "$REWIND_REPO" && cargo build --release --bin rewind)
    printf '%s\n' "$CUR_REV" > "$BUILT_REV_FILE"
else
    echo "=== Reusing RewindVM ${CUR_REV:0:12} ($REWIND_BIN) ==="
fi

# 2. RewindVM's x86_64 guest kernel and initrd, built by its flake at the same commit.
if [ -n "${REWIND_KERNEL:-}" ] && [ -n "${REWIND_INITRD:-}" ]; then
    echo "=== Using the given REWIND_KERNEL and REWIND_INITRD ==="
else
    GUEST_DIR="$REWIND_CACHE_DIR/guest-x86_64"
    GUEST_REV_FILE="$GUEST_DIR/.guest-built-rev"
    REWIND_KERNEL="$GUEST_DIR/vmlinux"
    REWIND_INITRD="$GUEST_DIR/initrd"
    if [ ! -f "$REWIND_KERNEL" ] || [ ! -f "$REWIND_INITRD" ] \
        || [ "$CUR_REV" != "$(cat "$GUEST_REV_FILE" 2>/dev/null)" ] || [ "$REWIND_REBUILD" = 1 ]; then
        if ! command -v nix >/dev/null 2>&1; then
            sudo apt-get update -qq
            sudo apt-get install -y -qq --no-install-recommends nix-bin ca-certificates xz-utils >/dev/null
        fi
        sudo mkdir -p /nix/var/nix /nix/store /etc/nix
        sudo chown -R "$(id -u):$(id -g)" /nix
        if ! grep -q rewindvm.cachix.org /etc/nix/nix.conf 2>/dev/null; then
            sudo tee /etc/nix/nix.conf >/dev/null <<'NIXEOF'
experimental-features = nix-command flakes
sandbox = false
substituters = https://cache.nixos.org https://rewindvm.cachix.org
trusted-public-keys = cache.nixos.org-1:6NCHdD59X431o0gWypbMrAURkbJ16ZPMQFGspcDShjY= rewindvm.cachix.org-1:N5gL5fQTxBxim2HQNlYVWNYLK1ttOmMU1GP43eo4V5g=
NIXEOF
        fi
        echo "=== Building RewindVM's x86_64 guest kernel and initrd (${CUR_REV:0:12}) ==="
        mkdir -p "$GUEST_DIR"
        (
            cd "$REWIND_REPO"
            nix build .#kernel -o "$GUEST_DIR/kernel-out"
            nix build .#initrd -o "$GUEST_DIR/initrd-out"
        )
        first_file() {
            local dir="$1" pat
            shift
            for pat in "$@"; do
                find -L "$dir" -maxdepth 4 -type f -name "$pat" 2>/dev/null | sort | head -n 1
            done | head -n 1
        }
        BUILT_K="$(first_file "$GUEST_DIR/kernel-out" vmlinux bzImage 'vmlinuz*')"
        BUILT_I="$(first_file "$GUEST_DIR/initrd-out" initrd initrd.img 'initrd.*' 'initramfs*')"
        if [ -z "$BUILT_K" ] || [ -z "$BUILT_I" ]; then
            echo "error: RewindVM's nix build gave no kernel or initrd under $GUEST_DIR" >&2
            ls -la "$GUEST_DIR/kernel-out" "$GUEST_DIR/initrd-out" >&2 || true
            exit 1
        fi
        cp -fL "$BUILT_K" "$REWIND_KERNEL"
        cp -fL "$BUILT_I" "$REWIND_INITRD"
        printf '%s\n' "$CUR_REV" > "$GUEST_REV_FILE"
    else
        echo "=== Reusing RewindVM's guest kernel and initrd (${CUR_REV:0:12}) ==="
    fi
fi
for f in "$REWIND_KERNEL" "$REWIND_INITRD"; do
    [ -f "$f" ] || { echo "error: $f does not exist" >&2; exit 1; }
done
echo "=== Guest kernel: $REWIND_KERNEL | initrd: $REWIND_INITRD ==="

# 3. The RewindVM Python SDK's environment: uv's, or python3's when it already has the SDK.
SDK="$REWIND_REPO/sdk/python"
export PYTHONPATH="$SDK:$SDK/src${PYTHONPATH:+:$PYTHONPATH}"
if command -v uv >/dev/null 2>&1; then
    PYTHON=(uv run --directory "$SDK" python)
elif python3 -c "import grpc, google.protobuf, rewind" >/dev/null 2>&1; then
    PYTHON=(python3)
else
    echo "=== Installing uv into $HOME/.local/bin ==="
    mkdir -p "$HOME/.local/bin"
    curl -LsSf https://astral.sh/uv/install.sh | env UV_INSTALL_DIR="$HOME/.local/bin" sh
    command -v uv >/dev/null 2>&1 || { echo "error: uv is not on PATH after installing it" >&2; exit 1; }
    PYTHON=(uv run --directory "$SDK" python)
fi

# 4. The cladefs rootfs.
ARTIFACTS_DIR="$REPO_ROOT/target/rewind-artifacts"
if [ "$SANCOV" = 1 ]; then
    ROOTFS="$ARTIFACTS_DIR/cladefs-rootfs-sancov-x86_64.erofs"
else
    ROOTFS="$ARTIFACTS_DIR/cladefs-rootfs-rewind-x86_64.erofs"
fi
if [ "$SKIP_ROOTFS_BUILD" != 1 ] || [ ! -f "$ROOTFS" ]; then
    SANCOV="$SANCOV" REWIND_INITRD="$REWIND_INITRD" OUT_DIR="$ARTIFACTS_DIR" \
        "$REPO_ROOT/tools/rewind/build_rootfs.sh"
else
    echo "=== Reusing $ROOTFS (SKIP_ROOTFS_BUILD=1) ==="
fi

# 5. Each suite, its report kept. RewindVM's explore sometimes never returns (board 17626): a
# suite gets its budget, one branch's wall timeout beyond it, and a margin, then its whole process
# group (the SDK, its server, the workers) is killed and the suite counted HUNG.
SUITE_LIMIT_S=$(( EXPLORE_BUDGET_S + EXPLORE_WALL_TIMEOUT_S + 180 ))
# setsid takes a suite out of this script's process group, so an interrupt (a terminal's Ctrl-C)
# would not reach it: whatever ends this script ends the running suite and its watchdog too.
BOUNDED_GROUPS=""
kill_bounded() {
    local g
    for g in $BOUNDED_GROUPS; do
        kill -KILL -- "-$g" 2>/dev/null || true
    done
}
trap kill_bounded EXIT
trap 'kill_bounded; exit 130' INT TERM
bounded() {
    local limit="$1" pid watchdog rc fired
    shift
    fired="$(mktemp -u)"
    setsid "$@" &
    pid=$!
    # The watchdog has a process group of its own, so that it goes whole when the suite ends first.
    setsid bash -c 'sleep "$1"; touch "$2"; kill -TERM -- "-$3"; sleep 30; kill -KILL -- "-$3"' \
        watchdog "$limit" "$fired" "$pid" </dev/null >/dev/null 2>&1 &
    watchdog=$!
    BOUNDED_GROUPS="$pid $watchdog"
    wait "$pid"
    rc=$?
    kill -KILL -- "-$watchdog" 2>/dev/null || true
    wait "$watchdog" 2>/dev/null || true
    # Whatever the suite left in its group (a server, a worker) goes with it, so nothing outlives it.
    kill -KILL -- "-$pid" 2>/dev/null || true
    BOUNDED_GROUPS=""
    if [ -e "$fired" ]; then
        rm -f "$fired"
        echo "=== HUNG: still running after ${limit}s; killed its process group ===" >&2
        rc=124
    fi
    return "$rc"
}
read -r -a SUITES <<< "${EXPLORE_SUITES//,/ }"
EXTRA_ARGS=()
[ -n "$EXPLORE_EXTRA_ARGS" ] && read -r -a EXTRA_ARGS <<< "$EXPLORE_EXTRA_ARGS"

SUITE_RESULTS=()
for suite in "${SUITES[@]}"; do
    REPORT_PATH="$ARTIFACTS_DIR/kvm-${suite}-report.json"
    rm -f "$REPORT_PATH"
    echo ""
    echo "=== Suite ${suite} (budget=${EXPLORE_BUDGET_S}s, branches=${EXPLORE_BRANCHES}, jobs=${EXPLORE_JOBS}, limit=${SUITE_LIMIT_S}s) ==="
    set +e
    bounded "$SUITE_LIMIT_S" "${PYTHON[@]}" -u "$REPO_ROOT/tools/rewind/explore.py" \
        --suite "$suite" \
        --rewind-bin "$REWIND_BIN" \
        --kernel "$REWIND_KERNEL" \
        --initrd "$REWIND_INITRD" \
        --rootfs "$ROOTFS" \
        --time-budget-s "$EXPLORE_BUDGET_S" \
        --branches "$EXPLORE_BRANCHES" \
        --jobs "$EXPLORE_JOBS" \
        --wall-timeout-s "$EXPLORE_WALL_TIMEOUT_S" \
        --report-out "$REPORT_PATH" \
        ${EXTRA_ARGS[@]+"${EXTRA_ARGS[@]}"}
    RC=$?
    set -e
    SUITE_RESULTS+=("${suite}:${RC}:${REPORT_PATH}")
done

# 6. The summary; non-zero when a suite failed to run or found a failure.
echo ""
echo "=== KVM exploration summary ==="
python3 - "${SUITE_RESULTS[@]}" <<'PYEOF'
import json
import os
import sys

headers = ("suite", "branches", "passed", "real_failures", "max_depth", "bps",
           "features", "sys_feat", "sys_drop", "probes")
rows = []
any_failure = False
for item in sys.argv[1:]:
    suite, rc_str, report_path = item.split(":", 2)
    rc = int(rc_str)
    if not os.path.exists(report_path):
        any_failure = True
        rows.append((suite, "-", "-", "HUNG" if rc == 124 else f"ERR(rc={rc})") + ("-",) * 6)
        continue
    with open(report_path, encoding="utf-8") as f:
        report = json.load(f)
    outcomes = report.get("outcomes", [])
    real_failures = sum(
        1 for o in outcomes if not o.get("passed", True) and o.get("stop") != "max_virtual_time"
    )
    # No branch passed: the suite explored nothing, whatever its branches reported.
    if real_failures or rc != 0 or not report.get("passed"):
        any_failure = True
    rows.append((
        suite,
        str(report.get("total_branches", 0)),
        str(report.get("passed", 0)),
        str(real_failures),
        str(max((o.get("depth", 0) for o in outcomes), default=0)),
        f"{report.get('branches_per_sec', 0.0):.2f}",
        str(report.get("features", 0)),
        str(report.get("syscall_features", 0)),
        str(report.get("syscalls_dropped", 0)),
        str(len(report.get("probes", []))),
    ))

widths = [max(len(headers[i]), *(len(r[i]) for r in rows)) for i in range(len(headers))]
def fmt(cols):
    return "  ".join([cols[0].ljust(widths[0])] + [c.rjust(w) for c, w in zip(cols[1:], widths[1:])])
print(fmt(headers))
print("  ".join("-" * w for w in widths))
for r in rows:
    print(fmt(r))
sys.exit(1 if any_failure else 0)
PYEOF
