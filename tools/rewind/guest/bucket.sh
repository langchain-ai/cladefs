#!/bin/sh
# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.
#
# RewindVM guest script for the S3 bucket node (RustFS or lightweight cladefs-rewind-s3).
set -eu

export PATH="/bin:/rewind/tools/bin:$PATH"
BUCKET_IP="${BUCKET_IP:-10.0.0.1}"
BUCKET_PORT="${BUCKET_PORT:-9000}"
BUCKET_NAME="${BUCKET_NAME:-cladefs}"
export AWS_ACCESS_KEY_ID="${AWS_ACCESS_KEY_ID:-cladefstest}"
export AWS_SECRET_ACCESS_KEY="${AWS_SECRET_ACCESS_KEY:-cladefstestsecret}"
export AWS_REGION="${AWS_REGION:-us-east-1}"
export AWS_DEFAULT_REGION="$AWS_REGION"
export AWS_ENDPOINT="http://${BUCKET_IP}:${BUCKET_PORT}"
export AWS_ALLOW_HTTP="true"
export SSL_CERT_FILE="/tmp/ca.pem"
export CLADEFS_MASTER_KEY="${CLADEFS_MASTER_KEY:-0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20}"

mkdir -p /tmp/rustfs-logs

if [ "${FAST_S3:-0}" = "1" ]; then
    DATA_DIR="/data/s3"
    LOG_FILE="/tmp/rustfs-logs/cladefs-rewind-s3.log"
    mkdir -p "$DATA_DIR"
    set -- --listen "0.0.0.0:${BUCKET_PORT}" --data-dir "$DATA_DIR" --bucket "$BUCKET_NAME"
    for EXTRA in ${EXTRA_BUCKETS:-}; do
        set -- "$@" --bucket "$EXTRA"
    done
    if [ "${FAST_S3_FAULTS:-1}" = "1" ]; then
        set -- "$@" --faults
    fi
    /bin/cladefs-rewind-s3 "$@" > "$LOG_FILE" 2>&1 < /dev/null &
    S3_PID=$!
else
    DATA_DIR="/data/rustfs"
    LOG_FILE="/tmp/rustfs-logs/rustfs.log"
    mkdir -p "$DATA_DIR"
    /bin/rustfs server \
        --address "${BUCKET_IP}:${BUCKET_PORT}" \
        --access-key "$AWS_ACCESS_KEY_ID" \
        --secret-key "$AWS_SECRET_ACCESS_KEY" \
        "$DATA_DIR" > "$LOG_FILE" 2>&1 < /dev/null &
    S3_PID=$!
fi

# Wait for S3 server readiness and ensure the S3 bucket exists.
/bin/cladefs-rewind-driver s3-init \
    "${BUCKET_IP}:${BUCKET_PORT}" \
    "$BUCKET_NAME" \
    "$AWS_ACCESS_KEY_ID" \
    "$AWS_SECRET_ACCESS_KEY" \
    "$AWS_REGION"

# Optional chaos-agent on bucket node (for pre-MAC S3 object tamper nemesis).
if [ "${BUCKET_AGENT:-0}" = "1" ]; then
    /bin/cladefs-rewind-driver chaos-agent 0.0.0.0:9100 > /tmp/rustfs-logs/bucket-agent.log 2>&1 < /dev/null &
fi

# Format bucket on first boot unless this is a secondary bucket node registered by primary.
if [ "${BUCKET_ROLE:-primary}" = "primary" ]; then
    if FMT_OUT=$(/bin/cladefsctl format-bucket "s3://${BUCKET_NAME}" --endpoint "http://${BUCKET_IP}:${BUCKET_PORT}" 2>&1); then
        echo "BUCKET_FORMATTED=$FMT_OUT"
    else
        echo "BUCKET_FORMAT_NOTE=$FMT_OUT"
    fi

    # Optional extra buckets on the same RustFS server.
    for EXTRA in ${EXTRA_BUCKETS:-}; do
        /bin/cladefs-rewind-driver s3-init \
            "${BUCKET_IP}:${BUCKET_PORT}" \
            "$EXTRA" \
            "$AWS_ACCESS_KEY_ID" \
            "$AWS_SECRET_ACCESS_KEY" \
            "$AWS_REGION"
        if ADD_OUT=$(/bin/cladefsctl add-bucket "s3://${BUCKET_NAME}" "s3://${EXTRA}" 2>&1); then
            echo "BUCKET_ADDED name=${EXTRA} out=${ADD_OUT}"
        else
            echo "BUCKET_ADD_NOTE name=${EXTRA} out=${ADD_OUT}"
        fi
    done

    # Optional independent secondary RustFS server (format: NAME@HOST:PORT).
    if [ -n "${REMOTE_BUCKET_SPEC:-}" ]; then
        RNAME="${REMOTE_BUCKET_SPEC%%@*}"
        RADDR="${REMOTE_BUCKET_SPEC#*@}"
        /bin/cladefs-rewind-driver s3-init \
            "$RADDR" \
            "$RNAME" \
            "$AWS_ACCESS_KEY_ID" \
            "$AWS_SECRET_ACCESS_KEY" \
            "$AWS_REGION"
        if ADD_OUT=$(/bin/cladefsctl add-bucket "s3://${BUCKET_NAME}" "s3://${RNAME}" --endpoint "http://${RADDR}" 2>&1); then
            echo "REMOTE_BUCKET_ADDED name=${RNAME} ep=${RADDR} out=${ADD_OUT}"
        else
            echo "REMOTE_BUCKET_ADD_NOTE name=${RNAME} ep=${RADDR} out=${ADD_OUT}"
        fi
    fi
fi

echo "BUCKET_READY ip=${BUCKET_IP} port=${BUCKET_PORT} pid=${S3_PID}"

# Keep service alive (and surface server logs if it exits unexpectedly).
if ! wait "$S3_PID"; then
    if [ "${FAST_S3:-0}" = "1" ]; then
        echo "FAST_S3_EXITED_ERROR"
    else
        echo "RUSTFS_EXITED_ERROR"
    fi
    cat "$LOG_FILE" || true
    exit 1
fi
