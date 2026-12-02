#!/bin/sh
# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.
#
# RewindVM guest script for a cladefs host node (cladefsd + interactive virtio-console command loop).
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
    fi
else
    export CLADEFS_MASTER_KEY="${CLADEFS_MASTER_KEY:-0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20}"
fi
export CLADEFSD_GRPC="/run/cladefsd/control.sock"
export CLADEFSD_ROOTS="${CLADEFSD_ROOTS:-/data/cells}"
export CLADEFSD_PART_CACHE="${CLADEFSD_PART_CACHE:-/data/part-cache}"
export CLADEFSD_PART_CACHE_BYTES="${CLADEFSD_PART_CACHE_BYTES:-8388608}"
export CLADEFS_LOG_LEVEL="${CLADEFS_LOG_LEVEL:-info}"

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

# Optional ephemeral host dir & peer mTLS setup when enabled by test env.
if [ -n "${CLADEFSD_EPHEMERAL:-}" ]; then
    mkdir -p "$CLADEFSD_EPHEMERAL"
fi
if [ -n "${CLADEFSD_EPHEMERAL_CELLS:-}" ]; then
    mkdir -p "$CLADEFSD_EPHEMERAL_CELLS"
fi

# Wait until RustFS is reachable before booting cladefsd (cladefsd loads bucket format gates at boot).
BUCKET_ADDR="${AWS_ENDPOINT#http://}"
BUCKET_ADDR="${BUCKET_ADDR%/}"
/bin/cladefs-rewind-driver s3-init \
    "$BUCKET_ADDR" \
    "cladefs" \
    "$AWS_ACCESS_KEY_ID" \
    "$AWS_SECRET_ACCESS_KEY" \
    "$AWS_REGION" > /dev/null 2>&1 || true

# Start unmodified cladefsd with fixed memory budget (bypassing host-wide swap/MGLRU governor checks).
/bin/cladefsd /run/cladefsd/vms.sock "$DAEMON_MEM_BYTES" > /tmp/logs/cladefsd.log 2>&1 < /dev/null &
DAEMON_PID=$!

# Wait for both VM and control sockets to appear.
READY=0
TRIES=0
while [ "$TRIES" -lt 200 ]; do
    if ! kill -0 "$DAEMON_PID" 2>/dev/null; then
        echo "DAEMON_DIED_EARLY node=${NODE_NAME}"
        cat /tmp/logs/cladefsd.log || true
        exit 1
    fi
    if [ -S /run/cladefsd/vms.sock ] && [ -S /run/cladefsd/control.sock ]; then
        READY=1
        break
    fi
    TRIES=$((TRIES + 1))
    sleep 0.1
done

if [ "$READY" -ne 1 ]; then
    echo "DAEMON_BOOT_TIMEOUT node=${NODE_NAME}"
    cat /tmp/logs/cladefsd.log || true
    exit 1
fi

echo "HOST_READY node=${NODE_NAME} token=${CLADEFSD_TOKEN} pid=${DAEMON_PID}"

# Deterministic command loop over virtio-console (/dev/rewind-console).
# Protocol:
#   run <id> <shell command...>   -> runs synchronously, prints CMD_DONE id=<id> rc=<rc>
#   bg <id> <shell command...>    -> runs in background, prints BG_STARTED id=<id> and later BG_DONE id=<id> rc=<rc>
#   daemon-log <id>               -> dumps recent cladefsd.log lines and prints CMD_DONE id=<id> rc=0
#   quit <id>                     -> prints CMD_DONE id=<id> rc=0 and exits 0
while IFS= read -r LINE; do
    [ -z "$LINE" ] && continue
    MODE=$(printf '%s\n' "$LINE" | awk '{print $1}')
    CMD_ID=$(printf '%s\n' "$LINE" | awk '{print $2}')
    REST=$(printf '%s\n' "$LINE" | cut -d' ' -f3-)
    case "$MODE" in
        run)
            set +e
            sh -c "$REST"
            RC=$?
            set -e
            echo "CMD_DONE id=${CMD_ID} rc=${RC}"
            ;;
        bg)
            (
                set +e
                sh -c "$REST"
                RC=$?
                echo "BG_DONE id=${CMD_ID} rc=${RC}"
            ) &
            echo "BG_STARTED id=${CMD_ID} pid=$!"
            ;;
        daemon-log)
            echo "DAEMON_LOG_BEGIN id=${CMD_ID}"
            tail -n 120 /tmp/logs/cladefsd.log 2>/dev/null || true
            echo "DAEMON_LOG_END id=${CMD_ID}"
            echo "CMD_DONE id=${CMD_ID} rc=0"
            ;;
        quit)
            echo "CMD_DONE id=${CMD_ID} rc=0"
            kill "$DAEMON_PID" 2>/dev/null || true
            wait "$DAEMON_PID" 2>/dev/null || true
            exit 0
            ;;
        *)
            echo "UNKNOWN_CMD line=${LINE}"
            echo "CMD_DONE id=${CMD_ID:-0} rc=2"
            ;;
    esac
done < /dev/rewind-console
