#!/usr/bin/env bash
# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

# How long a fork of a large base takes, on trees of cladefs's (TASK-165.7): on a Linux host (x86-64
# or arm64), as root, for each LABEL=TREE, builds TREE's extent daemon and cladefsctl, starts the
# daemon on a file bucket and a part cache of its own, imports a base of CLADEFS_FORK_TIME_FILES
# files (2,560) of CLADEFS_FORK_TIME_FILE_MIB MiB (4) of random bytes, 10 GiB, which compress no
# smaller, waits for its uploads, then forks it CLADEFS_FORK_TIME_FORKS times (5), each fork timed,
# and the fork's first stat after it, which opens it. Every command goes through the daemon's
# control API, as a host's control plane's would, which both trees have the same way. One image,
# made once, for every tree. RESULTS/LABEL.tsv has `step iteration seconds` lines (import, sync,
# fork, stat), RESULTS/LABEL-stat.txt what each fork's stat said, and RESULTS/LABEL-stats.txt the
# daemon's counters, where its tree keeps them.
#
# CLADEFS_TEST_HOST_PHASE (linux-host-setup.sh's host_phase) is what of it runs: `build` builds each
# tree's binaries and makes the image, as work; `measure` times them, building nothing; unset,
# both (scripts/fork-time-host.sh runs the two as jobs of their own, TASK-368).
#
# Usage: fork-time-linux-host.sh SOURCE RESULTS LABEL=TREE...
set -euo pipefail
# SOURCE, this script's tree, is the host scripts' first argument (host_command); the trees
# timed are the LABEL=TREEs.
: "${1:?source required}"
results=${2:?results directory required}
shift 2
(( $# > 0 )) || { echo "Name a LABEL=TREE to time" >&2; exit 2; }
source "$(dirname "${BASH_SOURCE[0]}")/linux-host-setup.sh"
# cladefs: the daemon's cells encrypted under the bucket KMS of a test master key, unless the environment
# names a KMS (TASK-411.28).
source "$(dirname "${BASH_SOURCE[0]}")/test-kms.sh"
test_master_key
host_setup
host_record > "$results/host.txt"

files=${CLADEFS_FORK_TIME_FILES:-2560}
mib=${CLADEFS_FORK_TIME_FILE_MIB:-4}
forks=${CLADEFS_FORK_TIME_FORKS:-5}
scratch=$work/fork-time
mkdir -p "$scratch"

# The base's image: a tar archive of one layer, as `docker export` makes, of random files.
layer=$scratch/layer-$files-$mib.tar
# The cell's capacity: the image's data, half again for Fxfs's own, and a GiB.
capacity=$(( (files * mib << 20) * 3 / 2 + (1 << 30) ))
for pair in "$@"; do
    [[ ${pair%%=*} =~ ^[a-z0-9-]+$ ]] || { echo "${pair%%=*}: a label is a word" >&2; exit 2; }
done

# What the timing takes, made beforehand, as work: the image, and each tree's binaries.
if [[ $host_phase != measure ]]; then
    if [[ ! -f $layer ]]; then
        echo "== the image: $files files of $mib MiB" >&2
        made=$scratch/layer
        if [[ -e $made ]]; then rm -r -- "$made"; fi
        mkdir -p "$made/data"
        for (( i = 0; i < files; i++ )); do
            head -c $(( mib << 20 )) /dev/urandom > "$made/data/$i"
        done
        tar -cf "$layer.new" -C "$made" data
        mv "$layer.new" "$layer"
        rm -r -- "$made"
    fi
    source "$here/musl.sh"
    musl_setup
    for pair in "$@"; do
        label=${pair%%=*}
        tree=$(cd "${pair#*=}" && pwd)
        echo "== $label: building $tree" >&2
        (cd "$tree" && CARGO_TARGET_DIR=$scratch/target-$label env "${MUSL_ENV[@]}" host_cargo build \
            --release -q --target "$MUSL_TARGET" -p cladefs --bin cladefsd --bin cladefsctl)
    done
    if [[ $host_phase == build ]]; then exit 0; fi
fi
[[ -f $layer ]] || { echo "$layer: no image: CLADEFS_TEST_HOST_PHASE=build makes it" >&2; exit 2; }

musl_target="$(uname -m)-unknown-linux-musl"
for pair in "$@"; do
    label=${pair%%=*}
    bin=$scratch/target-$label/$musl_target/release
    [[ -x $bin/cladefsd && -x $bin/cladefsctl ]] ||
        { echo "$label: not built in $bin: CLADEFS_TEST_HOST_PHASE=build builds it" >&2; exit 2; }
    dir=$scratch/$label
    if [[ -e $dir ]]; then rm -r -- "$dir"; fi
    mkdir -p "$dir/stores" "$dir/bucket" "$dir/cache"
    out=$results/$label.tsv
    : > "$out"
    echo "== $label: timing" >&2
    if grep -qa -- '--socket' "$bin/cladefsctl"; then
        # Post-cutover unified TOML daemon and cladefsctl (board 15645).
        {
            cat <<EOF
[daemon]
vm_socket = "$dir/cladefsd.sock"
control_socket = "$dir/cladefsd.control"
token = 1

[bucket]
url = "file://$dir/bucket/"

[memory]
bytes = $(( 8 << 30 ))

[disk]
part_cache = true

[[disks]]
id = "disk0"
path = "$dir/stores"

[telemetry]
stats_file = "$results/$label-stats.txt"
EOF
            if [[ -n ${CLADEFS_KMS:-} ]]; then
                printf '\n[kms]\nurl = "%s"\n' "$CLADEFS_KMS"
            fi
        } > "$dir/cladefs.toml"
        "$bin/cladefsd" --config "$dir/cladefs.toml" > "$results/$label-cladefsd.log" 2>&1 &
        daemon=$!
        ctl=("$bin/cladefsctl" --config "$dir/cladefs.toml")
    else
        # Pre-cutover baseline binary (env-var daemon and CLADEFSD_GRPC cladefsctl). Clear any
        # inherited CLADEFS_CONFIG so the baseline CLI cannot be redirected elsewhere (#2669).
        env -u CLADEFS_CONFIG \
            CLADEFSD_BUCKET="file://$dir/bucket/" CLADEFSD_TOKEN=1 \
            CLADEFSD_ROOTS="$dir/stores" \
            CLADEFSD_PART_CACHE="$dir/cache" CLADEFSD_GRPC="$dir/cladefsd.control" \
            CLADEFSD_STATS="$results/$label-stats.txt" \
            "$bin/cladefsd" "$dir/cladefsd.sock" $(( 8 << 30 )) > "$results/$label-cladefsd.log" 2>&1 &
        daemon=$!
        ctl=(env -u CLADEFS_CONFIG "CLADEFSD_GRPC=$dir/cladefsd.control" "$bin/cladefsctl")
    fi
    for _ in {1..600}; do
        [[ -S $dir/cladefsd.control ]] && break
        kill -0 "$daemon" || { echo "$label: the daemon exited" >&2; exit 1; }
        sleep 0.1
    done
    # timed STEP ITERATION COMMAND... runs COMMAND and records how long it took.
    timed() {
        local step=$1 iteration=$2 start end
        shift 2
        start=$(date +%s.%N)
        "$@" >> "$results/$label-stat.txt" 2>&1
        end=$(date +%s.%N)
        printf '%s\t%s\t%.3f\n' "$step" "$iteration" "$(echo "$end - $start" | bc)" | tee -a "$out" >&2
    }
    start=$(date +%s.%N)
    base_cell=$("${ctl[@]}" import "$capacity" "$layer")
    end=$(date +%s.%N)
    echo "$base_cell" >> "$results/$label-stat.txt"
    printf '%s\t%s\t%.3f\n' import 0 "$(echo "$end - $start" | bc)" | tee -a "$out" >&2
    timed sync 0 "${ctl[@]}" sync "$base_cell"
    timed stat 0 "${ctl[@]}" stat "$base_cell"
    for (( i = 1; i <= forks; i++ )); do
        start=$(date +%s.%N)
        fork_cell=$("${ctl[@]}" fork "$base_cell")
        end=$(date +%s.%N)
        echo "$fork_cell" >> "$results/$label-stat.txt"
        printf '%s\t%s\t%.3f\n' fork "$i" "$(echo "$end - $start" | bc)" | tee -a "$out" >&2
        timed stat "$i" "${ctl[@]}" stat "$fork_cell"
    done
    kill -TERM "$daemon"
    wait "$daemon" || echo "$label: the daemon exited $?" >&2
    du -sb "$dir/stores" "$dir/bucket" "$dir/cache" > "$results/$label-disk.txt"
    rm -r -- "$dir"
done
