#!/usr/bin/env bash
# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

# Clone, patch, and build Node.js with V8 `memory64` DAX bounds-check instrumentation inside this
# repository's gitignored `target/node-wasm-dax/` directory, and print the path to the built `node`
# binary on stdout (all build output goes to stderr).
#
# Upstream base commit and patch series live in `crates/cladefs_node_dax/patches/node/`.
# Applying patches via an in-index git tree keeps unchanged source timestamps intact so re-running
# after editing a patch performs an incremental Ninja rebuild rather than recompiling V8 from
# scratch.
#
# Usage:
#   scripts/build-node-wasm-dax.sh [options]
#
# Options:
#   --jobs N        Parallel compile jobs (or set CLADEFS_NODE_JOBS)
#   --test          Run Node's `test/wasm-dax/test-wasm-dax.mjs` (default + stress flags) after build
#   --patch-only    Clone/fetch BASE and apply patches into target/node-wasm-dax/src without building
#   --reconfigure   Re-run `./configure` even if `out/Release` already exists
#   --force         Rebuild even if `target/node-wasm-dax/out/node` matches the current patch key
#   --clean         Remove `target/node-wasm-dax` and exit
#   -h, --help      Show this help
#
# Environment:
#   CLADEFS_NODE_WORK       Build directory (default: <repo>/target/node-wasm-dax)
#   CLADEFS_NODE_REPO       Upstream Node git URL or local path (default: https://github.com/nodejs/node.git)
#   CLADEFS_NODE_JOBS       Parallel build jobs (default: host CPU count)
#   CLADEFS_NODE_CONFIGURE  Extra flags passed to `./configure`
set -euo pipefail

repo=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
patch_dir="$repo/crates/cladefs_node_dax/patches/node"
work=${CLADEFS_NODE_WORK:-$repo/target/node-wasm-dax}
upstream_repo=${CLADEFS_NODE_REPO:-https://github.com/nodejs/node.git}

jobs=${CLADEFS_NODE_JOBS:-}
run_tests=0
patch_only=0
reconfigure=0
force=0
clean=0

usage() {
    sed -n '/^# Usage:/,/^set -euo/ { /^set -euo/d; s/^# \{0,1\}//; p; }' "${BASH_SOURCE[0]}" >&2
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --jobs)
            [[ $# -ge 2 ]] || { echo "error: --jobs requires a value" >&2; exit 2; }
            jobs=$2
            shift 2
            ;;
        --jobs=*)
            jobs=${1#--jobs=}
            shift
            ;;
        --test)
            run_tests=1
            shift
            ;;
        --patch-only)
            patch_only=1
            shift
            ;;
        --reconfigure)
            reconfigure=1
            shift
            ;;
        --force)
            force=1
            shift
            ;;
        --clean)
            clean=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "error: unknown option: $1" >&2
            usage
            exit 2
            ;;
    esac
done

if [[ $clean -eq 1 ]]; then
    echo "Removing $work" >&2
    rm -rf "$work"
    exit 0
fi

if [[ -z $jobs ]]; then
    if command -v nproc >/dev/null 2>&1; then
        jobs=$(nproc)
    elif command -v sysctl >/dev/null 2>&1; then
        jobs=$(sysctl -n hw.ncpu)
    else
        jobs=4
    fi
fi

base_file="$patch_dir/BASE"
[[ -f $base_file ]] || { echo "error: missing $base_file" >&2; exit 1; }
base_sha=$(tr -d '[:space:]' < "$base_file")
[[ $base_sha =~ ^[0-9a-f]{40}$ ]] || { echo "error: invalid BASE SHA in $base_file: $base_sha" >&2; exit 1; }

patches=()
while IFS= read -r p; do
    patches+=("$p")
done < <(find "$patch_dir" -maxdepth 1 -type f -name '*.patch' | LC_ALL=C sort)
[[ ${#patches[@]} -gt 0 ]] || { echo "error: no *.patch files found in $patch_dir" >&2; exit 1; }

key=$("$repo/scripts/node-wasm-dax-key.sh" "$repo")
src="$work/src"
out_dir="$work/out"
out_bin="$out_dir/node"
key_file="$out_dir/.key"

# Fast path: already built for this exact BASE + patch series + host OS/arch.
if [[ $patch_only -eq 0 && $force -eq 0 && $reconfigure -eq 0 && -x $out_bin && -f $key_file ]]; then
    if [[ $(cat "$key_file") == "$key" ]]; then
        if [[ $run_tests -eq 1 ]]; then
            echo "[node-wasm-dax] Using cached build ($key); running V8 DAX tests..." >&2
            "$out_bin" "$src/test/wasm-dax/test-wasm-dax.mjs" >&2
            "$out_bin" --no-liftoff --expose-gc --verify-heap --stress-compaction \
                "$src/test/wasm-dax/test-wasm-dax.mjs" >&2
        fi
        echo "$out_bin"
        exit 0
    fi
fi

mkdir -p "$work"

ngit() { git -C "$src" "$@"; }

# 1. Clone/fetch exact upstream BASE commit into target/node-wasm-dax/src.
if [[ ! -d $src/.git ]]; then
    echo "[node-wasm-dax] Initializing $src and fetching upstream $base_sha from $upstream_repo..." >&2
    mkdir -p "$src"
    ngit init -q
    ngit remote add origin "$upstream_repo"
fi

if ! ngit cat-file -e "${base_sha}^{commit}" 2>/dev/null; then
    ngit remote set-url origin "$upstream_repo"
    echo "[node-wasm-dax] Fetching shallow commit $base_sha from $upstream_repo..." >&2
    ngit fetch --depth 1 origin "$base_sha" >&2
fi

# 2. Deterministically build the patched series commit in a temporary git index, then check it out
#    so unchanged files keep their mtime and Ninja builds incrementally.
echo "[node-wasm-dax] Applying ${#patches[@]} patch(es) onto $base_sha..." >&2
export GIT_AUTHOR_NAME="The cladefs Authors"
export GIT_AUTHOR_EMAIL="cladefs@echophase.com"
export GIT_COMMITTER_NAME=$GIT_AUTHOR_NAME
export GIT_COMMITTER_EMAIL=$GIT_AUTHOR_EMAIL
export GIT_AUTHOR_DATE="2026-01-01T00:00:00Z"
export GIT_COMMITTER_DATE="2026-01-01T00:00:00Z"

index="$work/series-index.$$"
trap 'rm -f "$index"' EXIT
series=$base_sha
GIT_INDEX_FILE=$index ngit read-tree "$series"

for patch in "${patches[@]}"; do
    echo "  + $(basename "$patch")" >&2
    GIT_INDEX_FILE=$index ngit apply --cached "$patch"
    tree=$(GIT_INDEX_FILE=$index ngit write-tree)
    subject=$(sed -n 's/^Subject: \(\[PATCH[^]]*\] \)\{0,1\}//p' "$patch" | head -n 1)
    [[ -n $subject ]] || subject="Apply $(basename "$patch")"
    series=$(printf '%s\n' "$subject" | ngit commit-tree "$tree" -p "$series")
done
rm -f "$index"

# Switch HEAD to the deterministic patched tree without clobbering `out/` build artifacts.
current_head=$(ngit rev-parse HEAD 2>/dev/null || true)
if [[ $current_head != "$series" ]]; then
    ngit checkout -q -f -B feat/v8-wasm-dax-bounds-check "$series"
fi
echo "[node-wasm-dax] Patched tree ready at $src (HEAD=$(ngit rev-parse --short HEAD))" >&2

if [[ $patch_only -eq 1 ]]; then
    echo "$src"
    exit 0
fi

# 3. Configure and build Node.js (preferring Ninja for fast incremental rebuilds).
use_ninja=0
if command -v ninja >/dev/null 2>&1; then
    use_ninja=1
fi

config_stamp="$src/out/.cladefs-configure-args"
configure_args=()
if [[ $use_ninja -eq 1 ]]; then
    configure_args+=(--ninja)
fi
if [[ -n ${CLADEFS_NODE_CONFIGURE:-} ]]; then
    # shellcheck disable=SC2206
    extra_args=($CLADEFS_NODE_CONFIGURE)
    configure_args+=("${extra_args[@]}")
fi
configure_sig="${configure_args[*]:-default}"

need_configure=0
if [[ $reconfigure -eq 1 ]]; then
    need_configure=1
elif [[ $use_ninja -eq 1 && ! -f $src/out/Release/build.ninja ]]; then
    need_configure=1
elif [[ $use_ninja -eq 0 && ! -f $src/out/Makefile ]]; then
    need_configure=1
elif [[ ! -f $config_stamp || $(cat "$config_stamp") != "$configure_sig" ]]; then
    need_configure=1
fi

if [[ $need_configure -eq 1 ]]; then
    echo "[node-wasm-dax] Configuring Node.js (${configure_sig})..." >&2
    (cd "$src" && ./configure "${configure_args[@]}") >&2
    mkdir -p "$src/out"
    printf '%s\n' "$configure_sig" > "$config_stamp"
fi

if [[ $use_ninja -eq 1 ]]; then
    echo "[node-wasm-dax] Building out/Release/node with ninja -j $jobs..." >&2
    ninja -C "$src/out/Release" -j "$jobs" node >&2
else
    echo "[node-wasm-dax] Building out/Release/node with make -j $jobs..." >&2
    make -C "$src" -j "$jobs" node >&2
fi

built_bin="$src/out/Release/node"
[[ -x $built_bin ]] || { echo "error: expected built binary at $built_bin" >&2; exit 1; }

mkdir -p "$out_dir"
# Hard-link when possible (instant, zero extra disk), falling back to atomic copy.
tmp_out="$out_bin.tmp.$$"
rm -f "$tmp_out"
ln "$built_bin" "$tmp_out" 2>/dev/null || cp "$built_bin" "$tmp_out"
mv -f "$tmp_out" "$out_bin"
printf '%s\n' "$key" > "$key_file"

if [[ $run_tests -eq 1 ]]; then
    echo "[node-wasm-dax] Running V8 memory64 DAX test suite..." >&2
    "$out_bin" "$src/test/wasm-dax/test-wasm-dax.mjs" >&2
    "$out_bin" --no-liftoff --expose-gc --verify-heap --stress-compaction \
        "$src/test/wasm-dax/test-wasm-dax.mjs" >&2
fi

echo "$out_bin"
