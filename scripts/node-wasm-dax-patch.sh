#!/usr/bin/env bash
# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

# Manage the Node.js / V8 memory64 DAX patch series in `crates/cladefs_node_dax/patches/node/`
# through a normal git checkout inside gitignored `target/node-wasm-dax/src` so you never have to
# edit `.patch` files by hand.
#
# Usage:
#   scripts/node-wasm-dax-patch.sh init [--reset]
#       Populate `target/node-wasm-dax/src` at BASE + current `*.patch` commits (refusing to
#       overwrite uncommitted/unexported edits unless `--reset` is passed).
#
#   scripts/node-wasm-dax-patch.sh build [--test] [--jobs N] [--reconfigure]
#       Incrementally build whatever is currently in `target/node-wasm-dax/src` (with Ninja)
#       without touching git HEAD, staging `target/node-wasm-dax/out/node`.
#
#   scripts/node-wasm-dax-patch.sh export [--check]
#       Format `BASE..HEAD` in `target/node-wasm-dax/src` back into
#       `crates/cladefs_node_dax/patches/node/*.patch` with BSD license headers, verifying that
#       re-applying the exported series onto BASE reproduces `HEAD^{tree}` identically.
#       With `--check`, verify the exported patches are up to date without writing.
#
#   scripts/node-wasm-dax-patch.sh status
#       Show BASE, commits in `BASE..HEAD`, working-tree edits, and patch sync status.
set -euo pipefail

repo=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
patch_dir="$repo/crates/cladefs_node_dax/patches/node"
work=${CLADEFS_NODE_WORK:-$repo/target/node-wasm-dax}
src="$work/src"
out_dir="$work/out"

usage() {
    sed -n '/^# Usage:/,/^set -euo/ { /^set -euo/d; s/^# \{0,1\}//; p; }' "${BASH_SOURCE[0]}" >&2
}

[[ $# -ge 1 ]] || { usage; exit 2; }
cmd=$1
shift

base_file="$patch_dir/BASE"
[[ -f $base_file ]] || { echo "error: missing $base_file" >&2; exit 1; }
base_sha=$(tr -d '[:space:]' < "$base_file")
[[ $base_sha =~ ^[0-9a-f]{40}$ ]] || { echo "error: invalid BASE SHA in $base_file: $base_sha" >&2; exit 1; }

ngit() { git -C "$src" "$@"; }

add_license_header() {
    local file=$1 tmp="${1}.hdr.$$"
    {
        echo "# Copyright 2026 The cladefs Authors. All rights reserved."
        echo "# Use of this source code is governed by a BSD-style license that can be"
        echo "# found in the LICENSE file."
        cat "$file"
    } > "$tmp"
    mv -f "$tmp" "$file"
}

export_to_dir() {
    local dest=$1
    mkdir -p "$dest"
    ngit format-patch -q --zero-commit --no-signature -N -o "$dest" "${base_sha}..HEAD"
    local count=0 p
    while IFS= read -r p; do
        add_license_header "$p"
        count=$((count + 1))
    done < <(find "$dest" -maxdepth 1 -type f -name '*.patch' | LC_ALL=C sort)
    [[ $count -gt 0 ]] || { echo "error: no commits found in ${base_sha}..HEAD" >&2; exit 1; }
}

verify_series_matches_head() {
    local dir=$1
    local tmp_index="$work/verify-index.$$"
    trap 'rm -f "$tmp_index"' RETURN
    GIT_INDEX_FILE=$tmp_index ngit read-tree "$base_sha"
    local p
    while IFS= read -r p; do
        GIT_INDEX_FILE=$tmp_index ngit apply --cached "$p"
    done < <(find "$dir" -maxdepth 1 -type f -name '*.patch' | LC_ALL=C sort)
    local applied_tree head_tree
    applied_tree=$(GIT_INDEX_FILE=$tmp_index ngit write-tree)
    head_tree=$(ngit rev-parse "HEAD^{tree}")
    if [[ $applied_tree != "$head_tree" ]]; then
        echo "error: exported patch series tree ($applied_tree) does not match HEAD tree ($head_tree)" >&2
        exit 1
    fi
}

case "$cmd" in
    init|edit|open)
        reset=0
        while [[ $# -gt 0 ]]; do
            case "$1" in
                --reset|--force) reset=1; shift ;;
                -h|--help) usage; exit 0 ;;
                *) echo "error: unknown option for init: $1" >&2; exit 2 ;;
            esac
        done
        args=(--patch-only)
        [[ $reset -eq 1 ]] && args+=(--force)
        "$repo/scripts/build-node-wasm-dax.sh" "${args[@]}" >/dev/null
        cat >&2 <<EOF
[node-wasm-dax-patch] Editable checkout ready: $src
  Base ref:  cladefs-base ($base_sha)
  Branch:    $(ngit rev-parse --abbrev-ref HEAD) ($(ngit rev-list --count "${base_sha}..HEAD") commit(s) over BASE)

Workflow:
  1. Edit files under $src (e.g. deps/v8/..., src/..., test/wasm-dax/...)
  2. Incremental rebuild + test:
       scripts/node-wasm-dax-patch.sh build --test
  3. Commit or amend in $src:
       git -C "$src" add -p && git -C "$src" commit --amend --no-edit
     (or add a second commit on top of the first)
  4. Export back to crates/cladefs_node_dax/patches/node/:
       scripts/node-wasm-dax-patch.sh export
EOF
        echo "$src"
        ;;

    build)
        exec "$repo/scripts/build-node-wasm-dax.sh" --dirty "$@"
        ;;

    export|refresh)
        check_only=0
        while [[ $# -gt 0 ]]; do
            case "$1" in
                --check) check_only=1; shift ;;
                -h|--help) usage; exit 0 ;;
                *) echo "error: unknown option for export: $1" >&2; exit 2 ;;
            esac
        done

        [[ -d $src/.git ]] || { echo "error: $src does not exist; run 'init' first" >&2; exit 1; }
        ngit merge-base --is-ancestor "$base_sha" HEAD || {
            echo "error: HEAD in $src does not descend from BASE ($base_sha)" >&2
            exit 1
        }
        dirty_status=$(ngit status --porcelain)
        if [[ -n $dirty_status ]]; then
            echo "error: $src has uncommitted or untracked changes; commit, amend, or clean them before exporting:" >&2
            printf '%s\n' "$dirty_status" >&2
            exit 1
        fi

        tmp_export="$work/export-tmp.$$"
        trap 'rm -rf "$tmp_export"' EXIT
        export_to_dir "$tmp_export"
        verify_series_matches_head "$tmp_export"

        if [[ $check_only -eq 1 ]]; then
            tmp_cur="$work/export-cur.$$"
            mkdir -p "$tmp_cur"
            trap 'rm -rf "$tmp_export" "$tmp_cur"' EXIT
            cp "$patch_dir"/*.patch "$tmp_cur"/ 2>/dev/null || true
            if diff -ru "$tmp_cur" "$tmp_export" >&2; then
                echo "[node-wasm-dax-patch] OK: $patch_dir matches $src (BASE..HEAD)" >&2
                exit 0
            else
                echo "error: $patch_dir is out of sync with $src; run 'scripts/node-wasm-dax-patch.sh export'" >&2
                exit 1
            fi
        fi

        rm -f "$patch_dir"/*.patch
        cp "$tmp_export"/*.patch "$patch_dir"/
        rm -rf "$tmp_export"
        trap - EXIT

        ngit update-ref refs/cladefs/applied-series HEAD

        # If target/node-wasm-dax/out/node was already built from this exact tree AND effective
        # configure signature, stamp .key so subsequent `build-node-wasm-dax.sh` calls hit the fast
        # path immediately.
        configure_args=()
        if command -v ninja >/dev/null 2>&1; then
            configure_args+=(--ninja)
        fi
        if [[ -n ${CLADEFS_NODE_CONFIGURE:-} ]]; then
            # shellcheck disable=SC2206
            extra_args=($CLADEFS_NODE_CONFIGURE)
            configure_args+=("${extra_args[@]}")
        fi
        configure_sig="${configure_args[*]:-default}"
        head_tree=$(ngit rev-parse "HEAD^{tree}")
        if [[ -x $out_dir/node && -f $out_dir/.tree && $(cat "$out_dir/.tree") == "$head_tree" && -f $out_dir/.configure && $(cat "$out_dir/.configure") == "$configure_sig" ]]; then
            "$repo/scripts/node-wasm-dax-key.sh" "$repo" > "$out_dir/.key"
        fi

        echo "[node-wasm-dax-patch] Exported patch(es) to $patch_dir:" >&2
        find "$patch_dir" -maxdepth 1 -type f -name '*.patch' | LC_ALL=C sort | while IFS= read -r p; do
            echo "  - $(basename "$p")" >&2
        done
        ;;

    status)
        if [[ ! -d $src/.git ]]; then
            echo "Checkout: not initialized ($src missing)"
            echo "Run:      scripts/node-wasm-dax-patch.sh init"
            exit 0
        fi
        echo "Checkout: $src"
        echo "BASE:     $base_sha"
        echo "HEAD:     $(ngit rev-parse --short HEAD) ($(ngit rev-parse --abbrev-ref HEAD))"
        echo "Commits in BASE..HEAD:"
        ngit log --oneline --reverse "${base_sha}..HEAD" | sed 's/^/  /'
        dirty_status=$(ngit status --porcelain)
        if [[ -n $dirty_status ]]; then
            echo "Uncommitted/untracked changes:"
            printf '%s\n' "$dirty_status" | sed 's/^/  /'
        else
            echo "Working tree: clean"
        fi
        ;;

    -h|--help)
        usage
        exit 0
        ;;

    *)
        echo "error: unknown subcommand: $cmd" >&2
        usage
        exit 2
        ;;
esac
