#!/bin/sh
# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.
#
# Colocated bucket + driver launcher for compact 3-VM RewindVM exploration.
# Runs `/tmp/bucket.sh` in the background on 10.0.0.1:9000, waits until the
# bucket is formatted and ready, then runs `/tmp/driver_explore.sh`.
set -eu

export PATH="/bin:/rewind/tools:/rewind/tools/bin:$PATH"

/bin/sh /tmp/bucket.sh > /tmp/bucket.log 2>&1 < /dev/null &
BUCKET_PID=$!

_tries=0
while [ "$_tries" -lt 200 ]; do
    if grep -qE "BUCKET_READY|FASTWAL_BUCKET_READY" /tmp/bucket.log 2>/dev/null; then
        break
    fi
    if ! kill -0 "$BUCKET_PID" 2>/dev/null; then
        echo "COLOCATED_BUCKET_EXITED_EARLY" >&2
        cat /tmp/bucket.log >&2 || true
        exit 1
    fi
    _tries=$((_tries + 1))
    sleep 0.05
done

if ! grep -qE "BUCKET_READY|FASTWAL_BUCKET_READY" /tmp/bucket.log 2>/dev/null; then
    echo "COLOCATED_BUCKET_READY_TIMEOUT" >&2
    cat /tmp/bucket.log >&2 || true
    exit 1
fi

set +e
/bin/sh /tmp/driver_explore.sh
DRIVER_RC=$?
set -e

if ! kill -0 "$BUCKET_PID" 2>/dev/null; then
    echo "COLOCATED_BUCKET_DIED_DURING_RUN" >&2
    cat /tmp/bucket.log >&2 || true
    [ "$DRIVER_RC" -eq 0 ] && DRIVER_RC=1
fi

exit "$DRIVER_RC"
