#!/usr/bin/env bash
# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

# Checks that the tip of cladefs's Firecracker series builds both ways, as the series promises its
# users, who take it onto forks of their own (TASK-269): without the `cladefs` feature, in a
# checkout outside this repo, as upstream's builds, with the series' own Cargo.lock as it is; and
# with it, as cladefs builds it (scripts/firecracker-cargo.sh), vendor/firecracker.lock as it is.
# Clippy, its warnings errors, of every target: a gate that leaves code unused one way or the other
# fails it. The tip alone, not each commit below it (the user's call, 2026-12-05): a commit below
# held to today's crates failed whenever cladefs changed what the feature takes of them, each time
# a rewrite of the series for a history no build takes (board 16100, the rewrite to r9). The series
# stays linear and on its upstream release.
#
# Usage: firecracker-series-check.sh [BASE [TIP]]
# BASE defaults to the upstream release the series is on, by commit, as vendor/firecracker.base
# records it: no tag, which a fresh checkout of the fork may lack (the fork had no v1.16.1 tag, and
# git describe found an older one, CI runs 42542801715 and 42547087497). TIP defaults to
# vendor/firecracker's HEAD. CLADEFS_FIRECRACKER_SERIES_WORK is where the checkout outside this repo
# and the builds go (default $TMPDIR/cladefs-firecracker-series), kept from run to run.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
fc=$root/vendor/firecracker
work=${CLADEFS_FIRECRACKER_SERIES_WORK:-${TMPDIR:-/tmp}/cladefs-firecracker-series}
tip=$(git -C "$fc" rev-parse "${2:-HEAD}")
base=${1:-$(sed -n 's/^\([0-9a-f]\{40\}\) .*/\1/p' "$root/vendor/firecracker.base")}
[[ -n $base ]] || { echo "vendor/firecracker.base names no commit" >&2; exit 2; }
git -C "$fc" cat-file -e "$base^{commit}" 2> /dev/null ||
    { echo "$base: not in vendor/firecracker's history (git -C vendor/firecracker fetch --unshallow)" >&2; exit 2; }
git -C "$fc" merge-base --is-ancestor "$base" "$tip" ||
    { echo "$base is not below ${tip:0:12}: not the series' base" >&2; exit 2; }
echo "The series: $base..${tip:0:12}"
case "$work/" in
    "$root"/*) echo "CLADEFS_FIRECRACKER_SERIES_WORK $work is in $root: the default build must be outside it" >&2; exit 2 ;;
esac

[[ -z $(git -C "$fc" rev-list --merges "$base..$tip") ]] || { echo "$base..$tip has merges: not linear" >&2; exit 1; }
[[ -n $(git -C "$fc" rev-list "$base..$tip") ]] || { echo "$base..$tip: no commits" >&2; exit 1; }

mkdir -p "$work"
checkout=$work/firecracker
if [[ ! -e $checkout/.git ]]; then
    # One a container's run left registered, its directory gone with it.
    git -C "$fc" worktree prune
    git -C "$fc" worktree add --detach "$checkout" "$tip"
fi
git -C "$checkout" checkout -q --detach "$tip"
subject=$(git -C "$fc" log -1 --format='%h %s' "$tip")
log=$work/$(git -C "$fc" rev-parse --short "$tip").log
if (cd "$checkout" && CARGO_TARGET_DIR=$work/default cargo clippy --locked --workspace \
    --all-targets -- -D warnings) > "$log" 2>&1 &&
    CLADEFS_FIRECRACKER_SRC=$checkout CLADEFS_FIRECRACKER_TREE=$root/target/firecracker-series \
        CLADEFS_FIRECRACKER_UNLOCKED= CARGO_TARGET_DIR=$work/cladefs \
        "$root/scripts/firecracker-cargo.sh" clippy -p vmm -p firecracker --all-targets \
        --features cladefs -- -D warnings >> "$log" 2>&1; then
    echo "ok     $subject (both ways)"
else
    echo "FAILED $subject: $log"
    exit 1
fi
