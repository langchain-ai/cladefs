#!/bin/bash
# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.
#
# rustc's "linker" for a fused Rust program (rust_wasm64_program): no link, but an archive of
# everything the binary would be linked from, at the path -o names: its own objects, and every
# member of the rlibs and archives it is handed. unkernel_fused_guest's one link (wasm-ld -r, with
# musl's crt0, whose entry calls the program's main) takes what the program uses from it. Linking
# here too, a second -r over the first's output, made objects wasm-ld's own tools refuse.
set -euo pipefail

: "${CLADEFS_LLVM_AR:?CLADEFS_LLVM_AR names the llvm-ar to archive with}"
# Absolute, as members are extracted from inside a directory of their own.
abs() { echo "$(cd "$(dirname "$1")" && pwd)/$(basename "$1")"; }
ar="$(abs "$CLADEFS_LLVM_AR")"
# The toolchain's own shared libraries, beside its bin/.
export LD_LIBRARY_PATH="$(dirname "$ar")/../lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"

# rustc passes a response file (@path) when the command line is long.
args=()
for a in "$@"; do
    if [[ "$a" == @* ]]; then
        while IFS= read -r line; do
            args+=("$line")
        done <"${a#@}"
    else
        args+=("$a")
    fi
done

out=""
objects=()
archives=()
for ((i = 0; i < ${#args[@]}; i++)); do
    a="${args[$i]}"
    case "$a" in
    -o)
        i=$((i + 1))
        out="${args[$i]}"
        ;;
    *.o) objects+=("$a") ;;
    *.rlib | *.a) archives+=("$(abs "$a")") ;;
    esac
done
if [[ -z "$out" || ${#objects[@]} -eq 0 ]]; then
    echo "partial_link: no -o or no objects in: $*" >&2
    exit 1
fi

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
members=()
n=0
for o in "${objects[@]}"; do
    n=$((n + 1))
    cp "$o" "$work/$n-$(basename "$o")"
    members+=("$work/$n-$(basename "$o")")
done
# Each archive's members, in a directory of their own: two crates' members may share a name.
# Not compiler_builtins': its weak copies of what musl and compiler-rt define (memcpy, ...),
# merged with theirs, make wasm-ld's relocatable output refer to a function it dropped; musl and
# compiler-rt, which the fuse step links, define all a program calls of it.
for a in "${archives[@]}"; do
    [[ "$(basename "$a")" == libcompiler_builtins-* ]] && continue
    n=$((n + 1))
    mkdir "$work/$n"
    (cd "$work/$n" && "$ar" x "$a")
    for m in "$work/$n"/*; do
        # An rlib's metadata is rustc's, not an object.
        [[ "$(basename "$m")" == lib.rmeta ]] && continue
        mv "$m" "$work/$n-$(basename "$m")"
        members+=("$work/$n-$(basename "$m")")
    done
done
rm -f "$out"
"$ar" rcs "$out" "${members[@]}"
