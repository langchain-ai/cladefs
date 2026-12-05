#!/bin/sh
# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.
#
# Autonomous RewindVM guest script for coverage-guided exploration of a cladefs host node.
# Runs unmodified `cladefsd` (with SanCov + BUGGIFY + probe instrumentation) alongside
# `cladefs-rewind-driver chaos-agent` on port 9100. Survives nemesis cold-restarts and
# temporary bucket partitions without false failures, while immediately reporting any
# cladefsd panic or BUGGIFY VIOLATION straight to `/dev/rewind`.
set -eu

export PATH="/bin:/rewind/tools:/rewind/tools/bin:$PATH"
NODE_NAME="${NODE_NAME:-host}"
DAEMON_MEM_BYTES="${DAEMON_MEM_BYTES:-67108864}"

export CLADEFSD_BUCKET="${CLADEFSD_BUCKET:-s3://cladefs}"
export CLADEFSD_TOKEN="${CLADEFSD_TOKEN:-1}"
if [ -n "${CLADEFS_MASTER_KEY_FILE:-}" ]; then
    unset CLADEFS_MASTER_KEY || true
    mkdir -p "$(dirname "$CLADEFS_MASTER_KEY_FILE")"
    if [ ! -f "$CLADEFS_MASTER_KEY_FILE" ] && [ -n "${CLADEFS_MASTER_KEY_INIT:-}" ]; then
        printf '%s\n' "$CLADEFS_MASTER_KEY_INIT" > "$CLADEFS_MASTER_KEY_FILE"
        chmod 600 "$CLADEFS_MASTER_KEY_FILE"
        sync
    fi
else
    export CLADEFS_MASTER_KEY="${CLADEFS_MASTER_KEY:-0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20}"
fi
export CLADEFSD_GRPC="/run/cladefsd/control.sock"
export CLADEFS_CONFIG="/tmp/cladefsd.toml"
export CLADEFSD_ROOTS="${CLADEFSD_ROOTS:-/data/cells}"
export CLADEFSD_PART_CACHE="${CLADEFSD_PART_CACHE:-/data/part-cache}"
export CLADEFSD_PART_CACHE_BYTES="${CLADEFSD_PART_CACHE_BYTES:-8388608}"
export CLADEFSD_EPHEMERAL="${CLADEFSD_EPHEMERAL:-/data/ephemeral}"
export CLADEFSD_EPHEMERAL_CELLS="${CLADEFSD_EPHEMERAL_CELLS:-/data/cells}"
export CLADEFS_LOG_LEVEL="${CLADEFS_LOG_LEVEL:-info}"
export CLADEFS_DISK_PRIVATE_BYTES="${CLADEFS_DISK_PRIVATE_BYTES:-16384}"
export CLADEFS_RSS_SCAN_MS="${CLADEFS_RSS_SCAN_MS:-50}"

export AWS_ACCESS_KEY_ID="${AWS_ACCESS_KEY_ID:-cladefstest}"
export AWS_SECRET_ACCESS_KEY="${AWS_SECRET_ACCESS_KEY:-cladefstestsecret}"
export AWS_REGION="${AWS_REGION:-us-east-1}"
export AWS_DEFAULT_REGION="$AWS_REGION"
export AWS_ENDPOINT="${AWS_ENDPOINT:-http://10.0.0.1:9000}"
export AWS_ALLOW_HTTP="true"
export SSL_CERT_FILE="/tmp/ca.pem"

mkdir -p /run/cladefsd /data/cells /data/part-cache /data/ephemeral /tmp/logs
OLD_IFS="$IFS"
IFS=':'
for RDIR in $CLADEFSD_ROOTS; do
    [ -n "$RDIR" ] && mkdir -p "$RDIR"
done
IFS="$OLD_IFS"

# Start chaos-agent immediately so driver can probe HEALTH and panic watchdog runs from t=0.
# Keep SanCov edge coverage focused strictly on the SUT (`cladefsd`, `cladefs-gc`) while keeping
# `/dev/rewind-cov` probes active on harness helpers (`CLADEFS_REWIND_NO_SANCOV=1`).
CLADEFS_REWIND_NO_SANCOV=1 /bin/cladefs-rewind-driver chaos-agent 0.0.0.0:9100 > /tmp/logs/chaos-agent.log 2>&1 < /dev/null &
AGENT_PID=$!

# Start fast in-process chaos-client agent alongside chaos-agent when installed (board 15730).
if [ -x /bin/cladefs-chaos-client ]; then
    CLADEFS_REWIND_NO_SANCOV=1 /bin/cladefs-chaos-client agent \
        --listen 0.0.0.0:9101 \
        --control /run/cladefsd/control.sock \
        --vms /run/cladefsd/vms.sock \
        --data-root /data > /tmp/logs/chaos-client.log 2>&1 < /dev/null &
    CHAOS_CLIENT_PID=$!
fi

# Start CAS control-socket TCP proxy when CAS is enabled (board 15894).
if [ "${CLADEFSD_CAS_ENABLED:-0}" = "1" ] && [ -x /bin/cladefs-cas-driver ]; then
    CLADEFS_REWIND_NO_SANCOV=1 /bin/cladefs-cas-driver proxy \
        --listen 0.0.0.0:9102 \
        --control /run/cladefsd/control.sock > /tmp/logs/cas-proxy.log 2>&1 < /dev/null &
    CAS_PROXY_PID=$!
fi

# Optional concurrent live GC sweeps racing against writers, forks, crashes, and Fast WAL.
if [ "${CLADEFS_LIVE_GC:-0}" = "1" ] && [ -x /bin/cladefs-gc ]; then
    (
        sleep 0.6
        while true; do
            /bin/cladefs-gc "$CLADEFSD_BUCKET" --lease 2 >> /tmp/logs/cladefs-gc.log 2>&1 || true
            if grep -qE "panicked at|BUGGIFY VIOLATION|SIGSEGV|SIGABRT|fatal runtime error|assertion failed" /tmp/logs/cladefs-gc.log 2>/dev/null; then
                LINE=$(grep -m1 -E "panicked at|BUGGIFY VIOLATION|SIGSEGV|SIGABRT|fatal runtime error|assertion failed" /tmp/logs/cladefs-gc.log || true)
                printf 'rewind-sdk 1 always fail cladefs_gc_panic %s: %s\n' "$NODE_NAME" "$LINE" > /dev/rewind 2>/dev/null || true
                echo "CLADEFS_GC_PANIC node=${NODE_NAME} line=${LINE}"
                exit 1
            fi
            sleep 0.4
        done
    ) &
    LIVE_GC_PID=$!
fi

# Keep cladefsd running across transient startup bucket-unreachable retries (e.g. cold restart
# during a nemesis partition), but NEVER hide a panic/signal/BUGGIFY violation!
while true; do
    rm -f /run/cladefsd/vms.sock /run/cladefsd/control.sock
    INIT_EP="${CLADEFSD_INIT_ENDPOINT:-10.0.0.1:9000}"
    INIT_BK="${CLADEFSD_INIT_BUCKET:-cladefs}"
    CLADEFS_REWIND_NO_SANCOV=1 /bin/cladefs-rewind-driver s3-init \
        "$INIT_EP" \
        "$INIT_BK" \
        "$AWS_ACCESS_KEY_ID" \
        "$AWS_SECRET_ACCESS_KEY" \
        "$AWS_REGION" > /dev/null 2>&1 || true

    set +e
    mkdir -p /data/jbod0 /data/jbod1
    cat > /tmp/cladefsd.toml <<TOML
[daemon]
vm_socket = "/run/cladefsd/vms.sock"
control_socket = "/run/cladefsd/control.sock"
token = ${CLADEFSD_TOKEN}

[bucket]
url = "${CLADEFSD_BUCKET}"
TOML
    if [ -n "${CLADEFSD_FAST_WAL_BUCKET:-}" ]; then
        cat >> /tmp/cladefsd.toml <<TOML

[fast_wal]
bucket = "${CLADEFSD_FAST_WAL_BUCKET}"
large_extent_bytes = "${CLADEFSD_FAST_WAL_LARGE_EXTENT_BYTES:-16384}"
TOML
    fi
    if [ -n "${CLADEFS_MASTER_KEY_FILE:-}" ]; then
        cat >> /tmp/cladefsd.toml <<TOML

[kms]
master_key_file = "${CLADEFS_MASTER_KEY_FILE}"
TOML
    fi
    cat >> /tmp/cladefsd.toml <<TOML

[memory]
bytes = "${DAEMON_MEM_BYTES}"

[disk]
cache_cap = "${CLADEFSD_PART_CACHE_BYTES:-8388608}"
ephemeral_journal = "/data/ephemeral"
part_cache = true
TOML
    if [ -n "${CLADEFSD_DISK_HEADROOM:-}" ]; then
        cat >> /tmp/cladefsd.toml <<TOML
headroom = "${CLADEFSD_DISK_HEADROOM}"
TOML
    fi
    if [ "${CLADEFSD_USE_TOML:-0}" = "1" ]; then
        JBOD_CAP="${CLADEFSD_JBOD_CAP_MIB:-48}MiB"
        cat >> /tmp/cladefsd.toml <<TOML

[[disks]]
id = "disk-0"
path = "/data/jbod0"
cap = "${JBOD_CAP}"

[[disks]]
id = "disk-1"
path = "/data/jbod1"
cap = "${JBOD_CAP}"
TOML
    else
        cat >> /tmp/cladefsd.toml <<TOML

[[disks]]
id = "disk-0"
path = "/data/cells"
TOML
    fi
    cat >> /tmp/cladefsd.toml <<TOML

[peers]
address = "${CLADEFSD_PEER_ADDRESS}"
peers = ["10.0.0.2:7000", "10.0.0.3:7000"]
tls_dir = "/tmp/peer-tls"
TOML
    if [ "${CLADEFSD_CAS_ENABLED:-0}" = "1" ]; then
        cat >> /tmp/cladefsd.toml <<TOML

[cas]
enabled = true
disk_bytes = "${CLADEFSD_CAS_DISK_BYTES:-64MiB}"
memory_bytes = "${CLADEFSD_CAS_MEMORY_BYTES:-1MiB}"
pack_bytes = "${CLADEFSD_CAS_PACK_BYTES:-1MiB}"
flush_ms = ${CLADEFSD_CAS_FLUSH_MS:-250}
large_blob_bytes = "${CLADEFSD_CAS_LARGE_BLOB_BYTES:-512KiB}"
push_below_bytes = "${CLADEFSD_CAS_PUSH_BELOW_BYTES:-16KiB}"
index_entries = ${CLADEFSD_CAS_INDEX_ENTRIES:-4096}
manifest_secs = ${CLADEFSD_CAS_MANIFEST_SECS:-2}
TOML
    fi
    export CLADEFS_CONFIG="/tmp/cladefsd.toml"
    if [ -n "${CLADEFSD_NOFILE:-}" ]; then
        (ulimit -n "$CLADEFSD_NOFILE" && exec /bin/cladefsd --config /tmp/cladefsd.toml) >> /tmp/logs/cladefsd.log 2>&1 < /dev/null &
    else
        /bin/cladefsd --config /tmp/cladefsd.toml >> /tmp/logs/cladefsd.log 2>&1 < /dev/null &
    fi
    CLADEFSD_PID=$!
    echo "$CLADEFSD_PID" > /run/cladefsd/cladefsd.pid
    wait "$CLADEFSD_PID"
    RC=$?
    rm -f /run/cladefsd/cladefsd.pid
    set -e

    if grep -qE "panicked at|BUGGIFY VIOLATION|SIGSEGV|SIGABRT|fatal runtime error|assertion failed" /tmp/logs/cladefsd.log 2>/dev/null; then
        LINE=$(grep -m1 -E "panicked at|BUGGIFY VIOLATION|SIGSEGV|SIGABRT|fatal runtime error|assertion failed" /tmp/logs/cladefsd.log || true)
        printf 'rewind-sdk 1 always fail cladefsd_panic %s: %s\n' "$NODE_NAME" "$LINE" > /dev/rewind 2>/dev/null || true
        echo "CLADEFSD_PANIC node=${NODE_NAME} rc=${RC} line=${LINE}"
        exit 1
    fi
    if [ -f /tmp/intentional-kill ]; then
        rm -f /tmp/intentional-kill
        sleep 0.05
        continue
    fi
    if [ "$RC" -ge 128 ]; then
        printf 'rewind-sdk 1 always fail cladefsd_signal %s exited with signal rc=%s\n' "$NODE_NAME" "$RC" > /dev/rewind 2>/dev/null || true
        echo "CLADEFSD_SIGNAL node=${NODE_NAME} rc=${RC}"
        exit 1
    fi

    # Otherwise bucket wasn't reachable yet (boot race or nemesis partition) or clean SIGTERM drain:
    sleep 0.15
done
