#!/usr/bin/env bash
# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.
#
# Runs `cf workers types && vp check` in a writable temp copy of a Cloudflare Worker package so
# oxfmt sees regular files (instead of Bazel runfiles symlinks) and `@cloudflare/vite-plugin` can
# write `.cloudflare/types`.
#
# Usage: run_worker_check.sh <worker-dir> <cf-bin> <vp-bin>
set -euo pipefail

worker_dir="$1"
cf_bin="$(cd "$(dirname "$2")" && pwd)/$(basename "$2")"
vp_bin="$(cd "$(dirname "$3")" && pwd)/$(basename "$3")"

src_dir="$(cd "$worker_dir" && pwd)"
work="${TEST_TMPDIR:-$(mktemp -d)}/worker-check"
rm -rf "$work"
mkdir -p "$work"

for entry in "$src_dir"/* "$src_dir"/.[!.]*; do
    [[ -e $entry || -L $entry ]] || continue
    name="$(basename "$entry")"
    case "$name" in
        node_modules)
            ln -s "$entry" "$work/node_modules"
            ;;
        .cloudflare|.wrangler|dist)
            ;;
        *)
            cp -RL "$entry" "$work/$name"
            chmod -R u+w "$work/$name"
            ;;
    esac
done

cd "$work"
BAZEL_BINDIR=. JS_BINARY__CHDIR="$work" "$cf_bin" workers types
BAZEL_BINDIR=. JS_BINARY__CHDIR="$work" "$vp_bin" check
