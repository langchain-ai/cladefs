#!/usr/bin/env bash
# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.
#
# Idempotent x86_64 Linux KVM runner for Tier 9 RewindVM coverage-guided exploration.
# Intended for Hotbed amd64 workspaces (ad-hoc `hotbed run --arch amd64` and `hotbed schedule`).
#
# Usage:
#   ./tools/rewind/run_kvm_explore.sh
#   EXPLORE_SUITES="full_chaos same_path_crash" EXPLORE_BUDGET_S=60 ./tools/rewind/run_kvm_explore.sh
#
# Environment overrides:
#   REWIND_CACHE_DIR   Cache directory for rewindvm checkout & x86_64 guest artifacts
#                      (default: /work/.hotbed/rewindvm)
#   REWIND_GIT_URL     RewindVM git remote (default: https://github.com/semistrict/rewindvm.git)
#   REWIND_UPDATE      1 to pull latest rewindvm main before building (default: 0)
#   REWIND_REBUILD     1 to force rebuilding target/release/rewind (default: 0)
#   REWIND_GUEST_URL   Tarball URL for x86_64 Linux guest kernel + initrd
#                      (default: v0.19.0 rewind-x86_64-linux.tar.gz)
#   REWIND_KERNEL      Explicit x86_64 guest kernel path (skips guest download if paired with REWIND_INITRD)
#   REWIND_INITRD      Explicit x86_64 guest initrd path
#   SKIP_ROOTFS_BUILD  1 to reuse an existing cladefs-rootfs-sancov-x86_64.erofs (default: 0)
#   EXPLORE_SUITES     Space- or comma-separated suites to run
#                      (default: "full_chaos multi_vm_density concurrent_control same_path_crash discard_resize uffd_commit_vq")
#   EXPLORE_BUDGET_S   Per-suite --time-budget-s (default: 180)
#   EXPLORE_BRANCHES   Per-suite --branches (default: 2000)
#   EXPLORE_JOBS       Per-suite --jobs (default: min(8, nproc/2))
#   EXPLORE_EXTRA_ARGS Additional arguments forwarded to tools/rewind/tier9_guided_explore.py
set -euo pipefail

export PATH="$HOME/.cargo/bin:$HOME/.local/bin:$PATH"

REPO_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$REPO_ROOT"

if [ "$(uname -s)" != "Linux" ] || [ "$(uname -m)" != "x86_64" ]; then
    echo "error: run_kvm_explore.sh requires Linux x86_64 (found $(uname -s) $(uname -m))" >&2
    exit 1
fi

if [ ! -e /dev/kvm ]; then
    echo "error: /dev/kvm is not present (KVM host required)" >&2
    exit 1
fi
if [ ! -r /dev/kvm ] || [ ! -w /dev/kvm ]; then
    echo "error: /dev/kvm is not readable/writable by $(id -un): $(ls -l /dev/kvm)" >&2
    exit 1
fi

REWIND_CACHE_DIR="${REWIND_CACHE_DIR:-/work/.hotbed/rewindvm}"
REWIND_REPO="$REWIND_CACHE_DIR"
REWIND_GIT_URL="${REWIND_GIT_URL:-https://github.com/semistrict/rewindvm.git}"
REWIND_UPDATE="${REWIND_UPDATE:-0}"
REWIND_REBUILD="${REWIND_REBUILD:-0}"
REWIND_GUEST_URL="${REWIND_GUEST_URL:-https://github.com/fzakaria/rewindvm/releases/download/v0.19.0/rewind-x86_64-linux.tar.gz}"
SKIP_ROOTFS_BUILD="${SKIP_ROOTFS_BUILD:-0}"

EXPLORE_SUITES="${EXPLORE_SUITES:-full_chaos multi_vm_density concurrent_control same_path_crash discard_resize uffd_commit_vq}"
EXPLORE_BUDGET_S="${EXPLORE_BUDGET_S:-180}"
EXPLORE_BRANCHES="${EXPLORE_BRANCHES:-2000}"
EXPLORE_WALL_TIMEOUT_S="${EXPLORE_WALL_TIMEOUT_S:-90}"
EXPLORE_EXTRA_ARGS="${EXPLORE_EXTRA_ARGS:-}"

if [ -z "${EXPLORE_JOBS:-}" ]; then
    NPROC="$(nproc 2>/dev/null || echo 8)"
    HALF_NPROC=$((NPROC / 2))
    if [ "$HALF_NPROC" -lt 1 ]; then
        HALF_NPROC=1
    elif [ "$HALF_NPROC" -gt 4 ]; then
        HALF_NPROC=4
    fi
    EXPLORE_JOBS="$HALF_NPROC"
fi

TMP_CLEANUP=()
cleanup() {
    local p
    for p in ${TMP_CLEANUP[@]+"${TMP_CLEANUP[@]}"}; do
        rm -rf "$p"
    done
}
trap cleanup EXIT

# 1. Bootstrap or update cached semistrict/rewindvm checkout + release binary.
if [ ! -d "$REWIND_REPO/.git" ]; then
    echo "=== Cloning semistrict/rewindvm (main) into $REWIND_REPO ==="
    mkdir -p "$(dirname "$REWIND_REPO")"
    if [ -d "$REWIND_REPO" ] && [ -n "$(ls -A "$REWIND_REPO" 2>/dev/null)" ]; then
        TMP_CLONE="$(mktemp -d "$(dirname "$REWIND_REPO")/.rewindvm-clone.XXXXXX")"
        TMP_CLEANUP+=("$TMP_CLONE")
        git clone --branch main "$REWIND_GIT_URL" "$TMP_CLONE"
        cp -a "$TMP_CLONE/." "$REWIND_REPO/"
        rm -rf "$TMP_CLONE"
    else
        git clone --branch main "$REWIND_GIT_URL" "$REWIND_REPO"
    fi
elif [ "$REWIND_UPDATE" = "1" ]; then
    echo "=== Updating rewindvm checkout in $REWIND_REPO ==="
    git -C "$REWIND_REPO" fetch origin main
    git -C "$REWIND_REPO" checkout main
    git -C "$REWIND_REPO" pull --ff-only origin main
fi

REWIND_BIN="$REWIND_REPO/target/release/rewind"
BUILT_REV_FILE="$REWIND_REPO/target/release/.rewind-built-rev"
CUR_REV="$(git -C "$REWIND_REPO" rev-parse HEAD)"
BUILT_REV="$(cat "$BUILT_REV_FILE" 2>/dev/null || true)"

if [ ! -x "$REWIND_BIN" ] || [ "$CUR_REV" != "$BUILT_REV" ] || [ "$REWIND_REBUILD" = "1" ]; then
    if ! command -v protoc >/dev/null 2>&1; then
        echo "=== Installing protobuf-compiler (protoc) for rewind build ==="
        sudo apt-get update -qq && sudo apt-get install -y -qq --no-install-recommends protobuf-compiler >/dev/null
    fi
    echo "=== Building rewind release binary (${CUR_REV:0:12}) ==="
    (cd "$REWIND_REPO" && cargo build --release --bin rewind)
    printf '%s\n' "$CUR_REV" > "$BUILT_REV_FILE"
else
    echo "=== Reusing cached rewind binary ($REWIND_BIN @ ${CUR_REV:0:12}) ==="
fi

# 2. Build & cache matching x86_64 Linux guest kernel and initrd via Nix unless explicitly set.
GUEST_DIR="$REWIND_CACHE_DIR/guest-x86_64"
GUEST_REV_FILE="$GUEST_DIR/.guest-built-rev"

find_guest_kernel() {
    local dir="$1"
    local found=""
    local pat
    for pat in 'vmlinux' 'bzImage' 'vmlinuz' 'vmlinuz-*'; do
        found="$(find -L "$dir" -maxdepth 4 -type f -name "$pat" 2>/dev/null | sort | head -n 1)"
        if [ -n "$found" ]; then
            printf '%s\n' "$found"
            return 0
        fi
    done
    return 0
}

find_guest_initrd() {
    local dir="$1"
    local found=""
    local pat
    for pat in 'initrd' 'initrd.img' 'initrd.*' 'initramfs*'; do
        found="$(find -L "$dir" -maxdepth 4 -type f -name "$pat" 2>/dev/null | sort | head -n 1)"
        if [ -n "$found" ]; then
            printf '%s\n' "$found"
            return 0
        fi
    done
    return 0
}

ensure_nix() {
    if ! command -v nix >/dev/null 2>&1; then
        echo "=== Installing nix-bin for rewindvm guest kernel/initrd build ==="
        sudo apt-get update -qq
        sudo apt-get install -y -qq --no-install-recommends nix-bin ca-certificates xz-utils >/dev/null
    fi
    sudo mkdir -p /nix/var/nix /nix/store /etc/nix
    sudo chown -R "$(id -u):$(id -g)" /nix
    if ! grep -q "rewindvm.cachix.org" /etc/nix/nix.conf 2>/dev/null; then
        sudo tee /etc/nix/nix.conf >/dev/null <<'NIXEOF'
experimental-features = nix-command flakes
sandbox = false
substituters = https://cache.nixos.org https://rewindvm.cachix.org
trusted-public-keys = cache.nixos.org-1:6NCHdD59X431o0gWypbMrAURkbJ16ZPMQFGspcDShjY= rewindvm.cachix.org-1:N5gL5fQTxBxim2HQNlYVWNYLK1ttOmMU1GP43eo4V5g=
NIXEOF
    fi
}

if [ -n "${REWIND_KERNEL:-}" ] && [ -f "$REWIND_KERNEL" ] && [ -n "${REWIND_INITRD:-}" ] && [ -f "$REWIND_INITRD" ]; then
    echo "=== Using provided REWIND_KERNEL and REWIND_INITRD ==="
else
    mkdir -p "$GUEST_DIR"
    GUEST_BUILT_REV="$(cat "$GUEST_REV_FILE" 2>/dev/null || true)"
    DETECTED_KERNEL="$GUEST_DIR/vmlinux"
    DETECTED_INITRD="$GUEST_DIR/initrd"
    if [ ! -f "$DETECTED_KERNEL" ] || [ ! -f "$DETECTED_INITRD" ] || [ "$GUEST_BUILT_REV" != "$CUR_REV" ] || [ "$REWIND_REBUILD" = "1" ]; then
        ensure_nix
        echo "=== Building matching x86_64 guest kernel & initrd (${CUR_REV:0:12}) via Nix ==="
        (
            cd "$REWIND_REPO"
            nix build .#kernel -o "$GUEST_DIR/kernel-out"
            nix build .#initrd -o "$GUEST_DIR/initrd-out"
        )
        BUILT_K="$(find_guest_kernel "$GUEST_DIR/kernel-out")"
        BUILT_I="$(find_guest_initrd "$GUEST_DIR/initrd-out")"
        if [ -z "$BUILT_K" ] || [ -z "$BUILT_I" ]; then
            echo "error: nix build did not produce kernel/initrd under $GUEST_DIR" >&2
            ls -la "$GUEST_DIR/kernel-out" "$GUEST_DIR/initrd-out" >&2 || true
            exit 1
        fi
        cp -fL "$BUILT_K" "$DETECTED_KERNEL"
        cp -fL "$BUILT_I" "$DETECTED_INITRD"
        printf '%s\n' "$CUR_REV" > "$GUEST_REV_FILE"
    else
        echo "=== Reusing cached x86_64 guest kernel & initrd (${GUEST_BUILT_REV:0:12}) ==="
    fi
    REWIND_KERNEL="${REWIND_KERNEL:-$DETECTED_KERNEL}"
    REWIND_INITRD="${REWIND_INITRD:-$DETECTED_INITRD}"
fi

if [ -z "${REWIND_KERNEL:-}" ] || [ ! -f "$REWIND_KERNEL" ] || [ -z "${REWIND_INITRD:-}" ] || [ ! -f "$REWIND_INITRD" ]; then
    echo "error: failed to locate x86_64 guest kernel or initrd in $GUEST_DIR" >&2
    find "$GUEST_DIR" -maxdepth 4 -ls >&2 || true
    exit 1
fi
echo "=== Guest kernel: $REWIND_KERNEL | initrd: $REWIND_INITRD ==="

# 3. Ensure Python SDK runtime (uv preferred, else python3 with grpcio/protobuf, else install uv).
USE_UV=0
if command -v uv >/dev/null 2>&1; then
    USE_UV=1
elif PYTHONPATH="$REWIND_REPO/sdk/python:$REWIND_REPO/sdk/python/src${PYTHONPATH:+:$PYTHONPATH}" \
    python3 -c "import grpc, google.protobuf, rewind" >/dev/null 2>&1; then
    USE_UV=0
else
    echo "=== Installing uv into $HOME/.local/bin ==="
    mkdir -p "$HOME/.local/bin"
    curl -LsSf https://astral.sh/uv/install.sh | env UV_INSTALL_DIR="$HOME/.local/bin" sh
    if ! command -v uv >/dev/null 2>&1; then
        echo "error: uv installation completed but uv is not on PATH ($PATH)" >&2
        exit 1
    fi
    USE_UV=1
fi

# 4. Build x86_64 RewindVM EROFS rootfs locally (skipping RustFS; suites use FAST_S3=1).
SANCOV="${SANCOV:-0}"
ARTIFACTS_DIR="$REPO_ROOT/target/rewind-artifacts"
if [ "$SANCOV" = "1" ]; then
    ROOTFS="$ARTIFACTS_DIR/cladefs-rootfs-sancov-x86_64.erofs"
else
    ROOTFS="$ARTIFACTS_DIR/cladefs-rootfs-rewind-x86_64.erofs"
fi
mkdir -p "$ARTIFACTS_DIR"

if [ "$SKIP_ROOTFS_BUILD" != "1" ] || [ ! -f "$ROOTFS" ]; then
    TARGET_ARCH=x86_64 \
    LOCAL_BUILD=1 \
    SANCOV="$SANCOV" \
    SKIP_RUSTFS=1 \
    REWIND_INITRD="$REWIND_INITRD" \
    OUT_DIR="$ARTIFACTS_DIR" \
        "$REPO_ROOT/tools/rewind/build_rootfs.sh"
else
    echo "=== Reusing existing rootfs $ROOTFS (SKIP_ROOTFS_BUILD=1) ==="
fi

export REWIND_REPO
export REWIND_BIN
export REWIND_KERNEL
export REWIND_INITRD
export REWIND_ROOTFS="$ROOTFS"

# 5. Run configured suite matrix, collecting per-suite reports.
SUITES_NORMALIZED="${EXPLORE_SUITES//,/ }"
read -r -a SUITES <<< "$SUITES_NORMALIZED"

EXTRA_ARGS=()
if [ -n "$EXPLORE_EXTRA_ARGS" ]; then
    read -r -a EXTRA_ARGS <<< "$EXPLORE_EXTRA_ARGS"
fi

SUITE_RESULTS=()
for suite in "${SUITES[@]}"; do
    [ -z "$suite" ] && continue
    REPORT_PATH="$ARTIFACTS_DIR/kvm-${suite}-report.json"
    rm -f "$REPORT_PATH"
    echo ""
    echo "=== Running KVM suite: ${suite} (budget=${EXPLORE_BUDGET_S}s, branches=${EXPLORE_BRANCHES}, jobs=${EXPLORE_JOBS}) ==="

    set +e
    if [ "$USE_UV" = "1" ]; then
        PYTHONPATH="$REWIND_REPO/sdk/python:$REWIND_REPO/sdk/python/src${PYTHONPATH:+:$PYTHONPATH}" \
            uv run --directory "$REWIND_REPO/sdk/python" \
            python -u "$REPO_ROOT/tools/rewind/tier9_guided_explore.py" \
            --suite "$suite" \
            --rootfs "$ROOTFS" \
            --time-budget-s "$EXPLORE_BUDGET_S" \
            --branches "$EXPLORE_BRANCHES" \
            --jobs "$EXPLORE_JOBS" \
            --wall-timeout-s "$EXPLORE_WALL_TIMEOUT_S" \
            --report-out "$REPORT_PATH" \
            ${EXTRA_ARGS[@]+"${EXTRA_ARGS[@]}"}
        RC=$?
    else
        PYTHONPATH="$REWIND_REPO/sdk/python:$REWIND_REPO/sdk/python/src${PYTHONPATH:+:$PYTHONPATH}" \
            python3 -u "$REPO_ROOT/tools/rewind/tier9_guided_explore.py" \
            --suite "$suite" \
            --rootfs "$ROOTFS" \
            --time-budget-s "$EXPLORE_BUDGET_S" \
            --branches "$EXPLORE_BRANCHES" \
            --jobs "$EXPLORE_JOBS" \
            --wall-timeout-s "$EXPLORE_WALL_TIMEOUT_S" \
            --report-out "$REPORT_PATH" \
            ${EXTRA_ARGS[@]+"${EXTRA_ARGS[@]}"}
        RC=$?
    fi
    set -e
    SUITE_RESULTS+=("${suite}:${RC}:${REPORT_PATH}")
done

# 6. Print concise summary table and exit non-zero if any suite failed or had real failures.
echo ""
echo "=== KVM Exploration Summary ==="
python3 - "${SUITE_RESULTS[@]}" <<'PYEOF'
import json
import os
import sys

rows = []
any_failure = False

for item in sys.argv[1:]:
    suite, rc_str, report_path = item.split(":", 2)
    rc = int(rc_str)
    if not os.path.exists(report_path):
        any_failure = True
        rows.append((suite, "-", "-", f"ERR(rc={rc})", "-", "-", "-", "-", "-", "-"))
        continue

    with open(report_path, "r", encoding="utf-8") as f:
        report = json.load(f)

    outcomes = report.get("outcomes", [])
    real_failures = report.get("real_failures_count")
    if real_failures is None:
        real_failures = sum(
            1
            for o in outcomes
            if not o.get("passed", True) and o.get("stop") != "max_virtual_time"
        )
    max_depth = report.get("max_depth")
    if max_depth is None:
        max_depth = max((o.get("depth", 0) for o in outcomes), default=0)

    branches = report.get("total_branches", 0)
    passed = report.get("passed", 0)
    bps = report.get("branches_per_sec", 0.0)
    features = report.get("features", 0)
    sys_features = report.get("syscall_features", 0)
    sys_dropped = report.get("syscalls_dropped", 0)
    probes = report.get("probes_reached")
    if probes is None:
        probes = len(report.get("probes", []))

    if real_failures > 0 or rc != 0:
        any_failure = True

    rows.append((
        suite,
        str(branches),
        str(passed),
        str(real_failures),
        str(max_depth),
        f"{bps:.2f}",
        str(features),
        str(sys_features),
        str(sys_dropped),
        str(probes),
    ))

headers = (
    "suite",
    "branches",
    "passed",
    "real_failures",
    "max_depth",
    "bps",
    "features",
    "sys_feat",
    "sys_drop",
    "probes",
)
widths = [
    max(len(headers[i]), *(len(r[i]) for r in rows)) if rows else len(headers[i])
    for i in range(len(headers))
]

def fmt_row(cols):
    parts = [cols[0].ljust(widths[0])]
    for i in range(1, len(cols)):
        parts.append(cols[i].rjust(widths[i]))
    return "  ".join(parts)

print(fmt_row(headers))
print("  ".join("-" * w for w in widths))
for r in rows:
    print(fmt_row(r))

sys.exit(1 if any_failure else 0)
PYEOF
