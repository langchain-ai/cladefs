#!/usr/bin/env bash
# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

# Build fully static Linux musl release binaries for cladefsd, cladefsctl, cladefs-gc, and machined
# hermetically via Bazel (`--config=musl-*` + `toolchains_musl` + LLD), using mimalloc as the global
# allocator on musl so one binary per architecture runs across Ubuntu, Debian, Fedora Asahi (16 KiB
# pages), etc. with zero glibc coupling and no host musl-tools needed.
#
#   scripts/build-musl.sh [--target TARGET] [--out DIR]
#
# TARGET defaults to `$(uname -m)-unknown-linux-musl` and must be `x86_64-unknown-linux-musl` or
# `aarch64-unknown-linux-musl`.
#
# Copies the four verified binaries into DIR (default: `${CARGO_TARGET_DIR:-target}/$TARGET/release`).
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
source "$root/scripts/lib/musl.sh"

usage() {
    echo "Usage: $0 [--target x86_64-unknown-linux-musl|aarch64-unknown-linux-musl] [--out DIR]" >&2
    exit 2
}

target=""
out_dir=""
while [[ $# -gt 0 ]]; do
    case "$1" in
        --target)
            [[ $# -ge 2 ]] || usage
            target="$2"
            shift 2
            ;;
        --out)
            [[ $# -ge 2 ]] || usage
            out_dir="$2"
            shift 2
            ;;
        -h|--help)
            usage
            ;;
        *)
            usage
            ;;
    esac
done

if [[ -z $target ]]; then
    target="$(uname -m)-unknown-linux-musl"
fi
case "$target" in
    x86_64-unknown-linux-musl) bazel_config="musl-x86_64" ;;
    aarch64-unknown-linux-musl) bazel_config="musl-aarch64" ;;
    *)
        echo "musl: unsupported target '$target' (expected x86_64-unknown-linux-musl or aarch64-unknown-linux-musl)" >&2
        exit 2
        ;;
esac

if [[ -z $out_dir ]]; then
    out_dir="${CARGO_TARGET_DIR:-$root/target}/${target}/release"
fi

targets=(
    //crates/cladefs:cladefsd
    //crates/cladefs:cladefsctl
    //crates/bucket_cell:cladefs-gc
    //crates/machined:machined
)
bins=(cladefsd cladefsctl cladefs-gc machined)

(cd "$root" && bazel build --config="$bazel_config" //:release_bins)

paths=()
for label in "${targets[@]}"; do
    bin="$(cd "$root" && bazel cquery --config="$bazel_config" --output=files "$label" 2>/dev/null | head -n 1)"
    [[ -n $bin ]] || { echo "scripts/build-musl.sh: bazel cquery returned no output for $label" >&2; exit 1; }
    [[ $bin == /* ]] || bin="$root/$bin"
    paths+=("$bin")
done
musl_verify_static --require-debug-line "${paths[@]}"

mkdir -p "$out_dir"
for i in "${!bins[@]}"; do
    cp -f "${paths[$i]}" "$out_dir/${bins[$i]}"
    chmod 0755 "$out_dir/${bins[$i]}"
done
echo "scripts/build-musl.sh: verified static $target binaries in $out_dir" >&2
