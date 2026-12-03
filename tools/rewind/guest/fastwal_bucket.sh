#!/bin/sh
# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.
#
# RewindVM guest script running a persistent S3 + S3 Express One Zone
# (`x-amz-write-offset-bytes`) server for Fast WAL (`doc-29`) exploration.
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

DATA_DIR="/data/s3"
mkdir -p "$DATA_DIR" /tmp/s3-logs

if [ "${FAST_S3:-0}" = "1" ]; then
    set -- --listen "0.0.0.0:${BUCKET_PORT}" --data-dir "$DATA_DIR" --bucket "$BUCKET_NAME"
    for EXTRA in ${EXTRA_BUCKETS:-}; do
        set -- "$@" --bucket "$EXTRA"
    done
    if [ "${FAST_S3_FAULTS:-0}" = "1" ]; then
        set -- "$@" --faults
    fi
    /bin/cladefs-rewind-s3 "$@" > /tmp/s3-logs/server.log 2>&1 < /dev/null &
    SRV_PID=$!
else
    /bin/cladefs-rewind-driver fast-wal-server "${BUCKET_IP}:${BUCKET_PORT}" "$DATA_DIR" > /tmp/s3-logs/server.log 2>&1 < /dev/null &
    SRV_PID=$!
fi

/bin/cladefs-rewind-driver s3-init \
    "${BUCKET_IP}:${BUCKET_PORT}" \
    "$BUCKET_NAME" \
    "$AWS_ACCESS_KEY_ID" \
    "$AWS_SECRET_ACCESS_KEY" \
    "$AWS_REGION"

if FMT_OUT=$(/bin/cladefsctl format-bucket "s3://${BUCKET_NAME}" --endpoint "http://${BUCKET_IP}:${BUCKET_PORT}" 2>&1); then
    echo "FASTWAL_BUCKET_FORMATTED=$FMT_OUT"
else
    echo "FASTWAL_BUCKET_FORMAT_NOTE=$FMT_OUT"
fi

echo "FASTWAL_BUCKET_READY ip=${BUCKET_IP} port=${BUCKET_PORT} pid=${SRV_PID}"

if ! wait "$SRV_PID"; then
    echo "FASTWAL_SERVER_EXITED_ERROR"
    cat /tmp/s3-logs/server.log || true
    exit 1
fi
