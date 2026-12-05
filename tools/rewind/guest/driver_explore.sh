#!/bin/sh
# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.
#
# Autonomous RewindVM driver script for coverage-guided exploration of cladefs.
set -eu

export PATH="/bin:/rewind/tools:/rewind/tools/bin:$PATH"
# Keep SanCov edge coverage focused strictly on the SUT (`cladefsd`, `cladefs-gc`) while keeping
# `/dev/rewind-cov` probes active on driver-side harness tools.
export CLADEFS_REWIND_NO_SANCOV=1
CHAOS_OPS="${CHAOS_OPS:-24}"
CHAOS_SUITE="${CHAOS_SUITE:-mixed}"
CHAOS_BUDGET_MS="${CHAOS_BUDGET_MS:-3000}"
CHAOS_WORKERS="${CHAOS_WORKERS:-6}"
FAST_DRIVER="${FAST_DRIVER:-0}"
RUN_AUDIT="${RUN_AUDIT:-0}"
CHAOS_AUDIT_DRAIN_MS="${CHAOS_AUDIT_DRAIN_MS:-3000}"
CHAOS_VQ_ROUNDS="${CHAOS_VQ_ROUNDS:-2}"
CHAOS_VQ_THREADS="${CHAOS_VQ_THREADS:-4}"

report_fail() {
    _id="$1"
    _msg="$2"
    printf 'rewind-sdk 1 always fail %s %s\n' "$_id" "$_msg" > /dev/rewind 2>/dev/null || true
    printf 'DRIVER_FAIL id=%s msg=%s\n' "$_id" "$_msg" >&2
}

agent_health() {
    printf 'HEALTH\n' | nc -w 2 "$1" 9100 2>/dev/null || true
}

agent_exec() {
    _host="$1"
    _timeout_ms="$2"
    _cmd="$3"
    _nc_w=$(( (_timeout_ms + 2999) / 1000 ))
    [ "$_nc_w" -lt 3 ] && _nc_w=3
    [ "$_nc_w" -gt 7 ] && _nc_w=7
    printf 'EXEC %s %s\n' "$_timeout_ms" "$_cmd" | nc -w "$_nc_w" "$_host" 9100 2>/dev/null || true
}

wait_host_ready() {
    _host="$1"
    _tries=0
    while [ "$_tries" -lt 60 ]; do
        _h=$(agent_health "$_host")
        case "$_h" in
            PANIC*)
                report_fail "cladefsd_panic" "host=$_host $_h"
                return 1
                ;;
            OK*)
                return 0
                ;;
        esac
        _tries=$((_tries + 1))
        sleep 0.1
    done
    return 1
}

check_panics() {
    for _h in 10.0.0.2 10.0.0.3; do
        _res=$(agent_health "$_h")
        case "$_res" in
            PANIC*)
                report_fail "cladefsd_panic" "host=$_h $_res"
                return 1
                ;;
        esac
    done
    return 0
}

run_uffd_commit_vq() {
    wait_host_ready 10.0.0.2 || return 1

    # Create a dedicated memory cell on host-a via chaos-agent (retry across transient startup races).
    MEM_CELL=""
    _attempt=0
    while [ "$_attempt" -lt 5 ] && [ -z "$MEM_CELL" ]; do
        _create_out=$(agent_exec 10.0.0.2 5000 "/bin/cladefs-memory-driver create-ephemeral-memory /run/cladefsd/control.sock 1048576")
        _hdr=$(printf '%s\n' "$_create_out" | head -n 1)
        case "$_hdr" in
            "RC 0 "*)
                MEM_CELL=$(printf '%s\n' "$_create_out" | tail -n +2 | awk 'NF{print $1; exit}')
                ;;
        esac
        _attempt=$((_attempt + 1))
        [ -z "$MEM_CELL" ] && sleep 0.15
    done
    if [ -z "$MEM_CELL" ]; then
        echo "uffd_commit_vq: failed to create memory cell on host-a" >&2
        check_panics || return 1
        return 0
    fi

    # Concurrently hit host-a/host-b with cladefs-chaos-client (also emits /tmp/chaos-model.json for audit).
    ORCH_PID=""
    if [ -x /bin/cladefs-chaos-client ]; then
        /bin/cladefs-chaos-client orchestrate \
            10.0.0.2:9101 \
            10.0.0.3:9101 \
            --suite concurrent_control \
            --workers "$CHAOS_WORKERS" \
            --budget-ms "$CHAOS_BUDGET_MS" \
            --model-out /tmp/chaos-model.json > /tmp/chaos-client-orch.log 2>&1 &
        ORCH_PID=$!
    fi

    # Concurrently hammer host-a with governor shrink-memory eviction pressure while UFFD +
    # F_COMMIT_VQ + live `--promote-live` (`mem_handle_swap`) + `--reclaim-nodes 12`
    # (`fdisk_reclaim_ran` / `fdisk_retired_piece_recovered`) are actively running.
    (
        sleep 0.04
        _i=0
        while [ "$_i" -lt 8 ]; do
            agent_exec 10.0.0.2 1500 "/bin/cladefsctl --timeout 1 shrink-memory 0" > /dev/null 2>&1 || true
            _i=$((_i + 1))
            sleep 0.08
        done
    ) &
    SHRINK_PID=$!

    # Foreground Phase 1: high-contention UFFD + F_COMMIT_VQ + live promotion + clean-node
    # reclaim + reopen integrity stress on host-a.
    _vq_rounds="${CHAOS_VQ_ROUNDS}"
    [ "$_vq_rounds" -lt 10 ] && _vq_rounds=10
    _stress_out=$(agent_exec 10.0.0.2 6000 "/bin/cladefs-memory-driver commit-vq-stress --vms /run/cladefsd/vms.sock --control /run/cladefsd/control.sock --cell ${MEM_CELL} --rounds ${_vq_rounds} --threads ${CHAOS_VQ_THREADS} --promote-live --reclaim-nodes 4")
    _stress_hdr=$(printf '%s\n' "$_stress_out" | head -n 1)
    printf '%s\n' "$_stress_out"
    wait "$SHRINK_PID" || true

    if printf '%s\n' "$_stress_out" | grep -q "UFFD_CORRUPT"; then
        report_fail "uffd_vq_corrupt" "phase1 host-a cell=${MEM_CELL}: $_stress_hdr"
        [ -n "$ORCH_PID" ] && { kill "$ORCH_PID" 2>/dev/null || true; wait "$ORCH_PID" 2>/dev/null || true; }
        return 99
    fi
    case "$_stress_hdr" in
        "RC 99 "*)
            report_fail "uffd_vq_corrupt" "phase1 rc=99 host-a cell=${MEM_CELL}"
            [ -n "$ORCH_PID" ] && { kill "$ORCH_PID" 2>/dev/null || true; wait "$ORCH_PID" 2>/dev/null || true; }
            return 99
            ;;
    esac
    check_panics || {
        [ -n "$ORCH_PID" ] && { kill "$ORCH_PID" 2>/dev/null || true; wait "$ORCH_PID" 2>/dev/null || true; }
        return 1
    }

    # Foreground Phase 2: SIGTERM clean drain while UFFD + F_COMMIT_VQ is actively running on host-a.
    rm -f /tmp/vq-drain.out
    (
        agent_exec 10.0.0.2 4000 "/bin/cladefs-memory-driver commit-vq-stress --vms /run/cladefsd/vms.sock --control /run/cladefsd/control.sock --cell ${MEM_CELL} --rounds 6 --threads ${CHAOS_VQ_THREADS} --seed 99" > /tmp/vq-drain.out 2>&1 || true
    ) &
    VQ_DRAIN_PID=$!
    sleep 0.15
    agent_exec 10.0.0.2 2000 'if [ -f /run/cladefsd/cladefsd.pid ]; then kill -TERM "$(cat /run/cladefsd/cladefsd.pid)" 2>/dev/null || true; fi' > /dev/null 2>&1 || true
    wait "$VQ_DRAIN_PID" || true

    if [ -f /tmp/vq-drain.out ] && grep -qE "UFFD_CORRUPT|^RC 99 " /tmp/vq-drain.out; then
        report_fail "uffd_vq_corrupt" "drain host-a cell=${MEM_CELL}"
        cat /tmp/vq-drain.out >&2 || true
        [ -n "$ORCH_PID" ] && { kill "$ORCH_PID" 2>/dev/null || true; wait "$ORCH_PID" 2>/dev/null || true; }
        return 99
    fi

    # Verify host-a drained cleanly without hanging or panicking and came back healthy.
    if ! wait_host_ready 10.0.0.2; then
        report_fail "uffd_vq_drain_hang" "host-a did not recover after SIGTERM drain"
        [ -n "$ORCH_PID" ] && { kill "$ORCH_PID" 2>/dev/null || true; wait "$ORCH_PID" 2>/dev/null || true; }
        return 1
    fi
    check_panics || {
        [ -n "$ORCH_PID" ] && { kill "$ORCH_PID" 2>/dev/null || true; wait "$ORCH_PID" 2>/dev/null || true; }
        return 1
    }

    # Best-effort cleanup of the ephemeral memory cell.
    agent_exec 10.0.0.2 2000 "/bin/cladefsctl --timeout 2 delete ${MEM_CELL}" > /dev/null 2>&1 || true

    ORCH_RC=0
    if [ -n "$ORCH_PID" ]; then
        set +e
        wait "$ORCH_PID"
        ORCH_RC=$?
        set -e
        cat /tmp/chaos-client-orch.log || true
    fi
    return "$ORCH_RC"
}

WORKLOAD_RC=0
if [ "$CHAOS_SUITE" = "cas_chaos" ]; then
    set +e
    set -- \
        10.0.0.2:9102 \
        10.0.0.3:9102 \
        --peer-a 10.0.0.2:7000 \
        --peer-b 10.0.0.3:7000 \
        --agents 10.0.0.2:9100,10.0.0.3:9100 \
        --workers "$CHAOS_WORKERS" \
        --budget-ms "$CHAOS_BUDGET_MS" \
        --model-out /tmp/chaos-model.json
    if [ "${CAS_PRESSURE:-0}" = "1" ]; then
        set -- "$@" --pressure
    fi
    /bin/cladefs-cas-driver orchestrate "$@"
    WORKLOAD_RC=$?
    set -e
    if [ "$WORKLOAD_RC" -ne 0 ]; then
        check_panics || true
    fi
elif [ "$FAST_DRIVER" = "1" ] || [ "$CHAOS_SUITE" = "multi_vm_density" ]; then
    if [ "$CHAOS_SUITE" = "uffd_commit_vq" ]; then
        set +e
        run_uffd_commit_vq
        WORKLOAD_RC=$?
        set -e
    else
        set +e
        /bin/cladefs-chaos-client orchestrate \
            10.0.0.2:9101 \
            10.0.0.3:9101 \
            --suite "$CHAOS_SUITE" \
            --workers "$CHAOS_WORKERS" \
            --budget-ms "$CHAOS_BUDGET_MS" \
            --model-out /tmp/chaos-model.json
        WORKLOAD_RC=$?
        set -e
        if [ "$WORKLOAD_RC" -ne 0 ]; then
            check_panics || true
        fi
    fi
else
    if [ "$RUN_AUDIT" != "1" ]; then
        exec /bin/cladefs-rewind-driver chaos-oracle \
            10.0.0.2:9100 \
            10.0.0.3:9100 \
            --ops "$CHAOS_OPS" \
            --suite "$CHAOS_SUITE" \
            --budget-ms "$CHAOS_BUDGET_MS"
    fi
    set +e
    /bin/cladefs-rewind-driver chaos-oracle \
        10.0.0.2:9100 \
        10.0.0.3:9100 \
        --ops "$CHAOS_OPS" \
        --suite "$CHAOS_SUITE" \
        --budget-ms "$CHAOS_BUDGET_MS"
    WORKLOAD_RC=$?
    set -e
fi

if [ "$RUN_AUDIT" = "1" ] && [ "$WORKLOAD_RC" -eq 0 ]; then
    if [ -x /bin/cladefs-cluster-audit ]; then
        if [ ! -f /tmp/chaos-model.json ]; then
            printf '{"cells":{}}\n' > /tmp/chaos-model.json
        fi
        /bin/cladefs-cluster-audit cluster \
            --s3 http://10.0.0.1:9000 \
            --bucket cladefs \
            --model /tmp/chaos-model.json \
            --hosts 10.0.0.2:9100,10.0.0.3:9100 \
            --check-drain-ms "$CHAOS_AUDIT_DRAIN_MS"
    else
        echo "WARN: RUN_AUDIT=1 requested but /bin/cladefs-cluster-audit is not present" >&2
    fi
fi

exit "$WORKLOAD_RC"
