#!/usr/bin/env python3
# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

"""Tier 8 deep production-surface hunts for cladefs on RewindVM.

  31. hostile_unix_wire_and_grants      — Per-tenant grant/revoke Unix sockets + hostile raw
                                          Unix-socket/SCM_RIGHTS wire fuzzing on vms.sock,
                                          tenant socket, and ServeMemory sockets while healthy
                                          tenants write concurrently + fd-leak & SIGTERM checks.
  32. kms_master_key_rotation_reload    — CLADEFS_MASTER_KEY_FILE multi-key rotation, live
                                          `cladefsctl kms reload` (malformed/in-use refusals,
                                          add v2, rotate with mid-rotation RustFS crash, remove
                                          v1), `shred-tenant`, `cladefs-gc --delete-tenant` & GC.
  33. serve_memory_diff_overlay_crash   — ServeMemory with multiple overlapping sparse ext4
                                          diff_files + hostile diff refusals (FIFO, truncated,
                                          unaligned) + live dirty writes + mid-promote torn-write
                                          crash + cross-host verification + strict replay!
  34. real_local_cell_wal_bitflips      — Byte-level corruption of actual local_cell WAL,
                                          extent/segment files, and ephemeral journal on real
                                          ext4 -> verifies CRC detection / zero silent corruption
                                          / no daemon panics.
  35. hostile_ext4_tar_ratchet_races    — Hostile & rich tar `import --fs ext4` (traversal,
                                          hardlink-to-dir, whiteouts, special chars, lost+found,
                                          mid-import crash), `formats`/`ratchet`, live `set-peers`,
                                          and rapid `stat`/`public` cancel vs open/close races.
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import io
import json
import os
import sys
import tarfile
import time
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR))

from rewind import Cluster  # type: ignore[import-not-found]
from tier1_sim import (
    DEFAULT_INITRD,
    DEFAULT_KERNEL,
    DEFAULT_REWIND_BIN,
    DEFAULT_ROOTFS,
    NodeController,
    extract_cell_id,
    extract_int,
    verify_replay,
)
from tier2_bug_hunt import boot_and_wait_ready, make_peer_cluster_nodes
from tier4_memory_hunt import GRPC_SOCK, vmm_cmd

os.environ.setdefault("REWIND_KERNEL", DEFAULT_KERNEL)
os.environ.setdefault("REWIND_INITRD", DEFAULT_INITRD)

KEY_V1 = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
KEY_V2 = "a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0"


def _make_tar_b64(entries: list[tuple[str, str, bytes, dict[str, Any]]]) -> str:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.PAX_FORMAT) as tf:
        for name, kind, payload, extra in entries:
            ti = tarfile.TarInfo(name=name)
            ti.mode = extra.get("mode", 0o755 if kind == "dir" else 0o644)
            ti.uid = extra.get("uid", 0)
            ti.gid = extra.get("gid", 0)
            ti.mtime = extra.get("mtime", 1_700_000_000)
            if "pax_headers" in extra:
                ti.pax_headers = dict(extra["pax_headers"])
            if kind == "dir":
                ti.type = tarfile.DIRTYPE
                ti.size = 0
                tf.addfile(ti)
            elif kind == "file":
                ti.type = tarfile.REGTYPE
                ti.size = len(payload)
                tf.addfile(ti, io.BytesIO(payload))
            elif kind == "symlink":
                ti.type = tarfile.SYMTYPE
                ti.linkname = extra["linkname"]
                tf.addfile(ti)
            elif kind == "hardlink":
                ti.type = tarfile.LNKTYPE
                ti.linkname = extra["linkname"]
                tf.addfile(ti)
            else:
                raise ValueError(f"unknown tar kind {kind}")
    return base64.b64encode(buf.getvalue()).decode("ascii")


def _cell_dir_expr(cell_ref: str) -> str:
    tenant, cell = cell_ref.split("/")
    return (
        f"ls -d /data/cells/*{tenant}/*{cell} /data/cells/cells/*{tenant}/*{cell} 2>/dev/null "
        f"| head -n 1"
    )


async def _find_cladefsd_pid(nc: NodeController) -> int:
    rc, out = await nc.run(
        'for p in /proc/[0-9]*; do '
        '  [ "$(cat $p/comm 2>/dev/null)" = cladefsd ] && basename $p && break; '
        'done',
        check=False,
    )
    assert rc == 0 and out.strip().isdigit(), f"cladefsd not running: rc={rc} out={out!r}"
    return int(out.strip())


async def _count_fds(nc: NodeController, pid: int) -> int:
    _, out = await nc.run(f"ls /proc/{pid}/fd 2>/dev/null | wc -l")
    return int(out.strip())


async def _kill_and_restart_host(node, nc: NodeController) -> None:
    l0 = len(await node.logs())
    await node.crash()
    await node.restart()
    await nc.wait_for("HOST_READY", since_line=l0, max_steps=600, step_ms=100)


async def _kill_and_restart_bucket(bucket_node, bc: NodeController) -> None:
    l0 = len(await bucket_node.logs())
    await bucket_node.crash()
    await bucket_node.restart()
    await bc.wait_for("BUCKET_READY", since_line=l0, max_steps=600, step_ms=100)


async def _start_vmm_on_existing_sock(
    nc: NodeController,
    sock_path: str,
    fifo_path: str,
    size: int,
) -> tuple[str, int]:
    await nc.run(f"rm -f {fifo_path} && mkfifo {fifo_path}")
    cid, l0 = await nc.start_bg(
        f"/bin/cladefs-memory-driver vmm-session {sock_path} {size} {fifo_path} --auto"
    )
    await nc.wait_for("VMM_SESSION_READY", since_line=l0, max_steps=600, step_ms=100)
    return cid, l0


# -----------------------------------------------------------------------------
# Hunt 31: Hostile Unix-socket wire fuzzing + per-tenant grant/revoke isolation
# -----------------------------------------------------------------------------


async def hunt_hostile_unix_wire_and_grants(rewind_bin: str, rootfs: str, seed: int) -> dict[str, Any]:
    print(f"\n=== [Hunt 31] Hostile Unix-Socket Wire Fuzzing + Tenant Grant/Revoke (seed={seed}) ===")
    t0 = time.monotonic()
    async with Cluster(
        f"cladefs-hunt31-wire-grants-s{seed}",
        seed=seed,
        epoch=1_796_100_000,
        latency_ms=4,
        max_virtual_ms=180_000,
        keyframes=True,
        rewind_bin=rewind_bin,
    ) as c:
        bucket, host_a, host_b = make_peer_cluster_nodes(c, rootfs, enable_peers=True)
        _, ha, hb = await boot_and_wait_ready(c, bucket, host_a, host_b)

        pid0 = await _find_cladefsd_pid(ha)
        fds_before = await _count_fds(ha, pid0)
        print(f"  cladefsd pid={pid0} initial fds={fds_before}")

        # 1. Create cells for default tenant (0) and tenant 2, grant tenant 2 its own VM socket.
        _, out = await ha.run("cladefsctl create 16777216")
        c0 = extract_cell_id(out)

        _, out = await ha.run("cladefsctl create --tenant 2 16777216")
        c2 = extract_cell_id(out)

        _, out = await ha.run("cladefsctl grant 2")
        t2_sock = out.strip().splitlines()[-1].strip()
        print(f"  granted tenant 2 socket: {t2_sock} (c0={c0}, c2={c2})")

        # Granting tenant 0 (default) must be refused (EINVAL).
        rc, out = await ha.run("cladefsctl grant 0 2>&1", check=False)
        assert rc != 0, f"grant 0 should have been refused, got: {out}"

        # Cross-tenant open on tenant-2 granted socket must be refused!
        rc, out = await ha.run(
            f"/bin/cladefs-rewind-driver extent-write {t2_sock} {c0} "
            f"--count 2 --blocks 4 --mode ordered --seed 111 --tag cross_bad 2>&1",
            check=False,
        )
        assert rc != 0, f"SECURITY BUG: tenant 2 socket allowed opening tenant 0 cell! {out}"
        print("  cross-tenant open on granted socket refused as expected")

        # Open a live extent-session on tenant-2's granted socket.
        await ha.run("rm -f /tmp/t2.fifo && mkfifo /tmp/t2.fifo")
        sess_cid, sess_l0 = await ha.start_bg(
            f"/bin/cladefs-rewind-driver extent-session {t2_sock} {c2} /tmp/t2.fifo"
        )
        await ha.wait_for(f"EXTENT_SESSION_READY cell={c2}", since_line=sess_l0)

        w1_l0 = len(await host_a.logs())
        await ha.run("echo 'write w1 4 4 ordered 2001 t2_live' > /tmp/t2.fifo")
        await ha.wait_for("SESSION_DONE id=w1 rc=0", since_line=w1_l0)

        # 2. Blast BOTH /run/cladefsd/vms.sock and tenant-2 socket with hostile wire frames & SCM_RIGHTS
        #    WHILE healthy tenant 0 writes concurrently!
        w_cid, w_l0 = await ha.start_bg(
            f"/bin/cladefs-rewind-driver extent-write /run/cladefsd/vms.sock {c0} "
            f"--count 8 --blocks 4 --mode uploaded --seed 1001 --tag healthy_c0"
        )
        _, out1 = await ha.run("/bin/cladefs-memory-driver hostile-probe vms /run/cladefsd/vms.sock")
        assert "HOSTILE_PROBE_OK" in out1, f"hostile probe vms failed: {out1}"
        _, out2 = await ha.run(f"/bin/cladefs-memory-driver hostile-probe vms {t2_sock}")
        assert "HOSTILE_PROBE_OK" in out2, f"hostile probe t2 failed: {out2}"
        _, out_w = await ha.wait_bg(w_cid, w_l0)
        assert "EXTENT_WRITE_OK" in out_w, out_w

        # 3. Revoke tenant 2 while its session is STILL open!
        await ha.run("cladefsctl revoke 2")
        rc, out = await ha.run(
            f"/bin/cladefs-rewind-driver extent-write {t2_sock} {c2} "
            f"--count 2 --blocks 4 --mode ordered --seed 2002 --tag after_revoke 2>&1",
            check=False,
        )
        assert rc != 0, f"new connect after revoke should fail: {out}"

        # Existing live session MUST still commit cleanly!
        w2_l0 = len(await host_a.logs())
        await ha.run("echo 'write w2 4 4 uploaded 2002 t2_after_revoke' > /tmp/t2.fifo")
        await ha.wait_for("SESSION_DONE id=w2 rc=0", since_line=w2_l0)
        await ha.run("echo 'close c1' > /tmp/t2.fifo")
        await ha.wait_bg(sess_cid, sess_l0)

        # Re-grant tenant 2 and verify both writes survived on its new socket!
        _, out = await ha.run("cladefsctl grant 2")
        t2_sock2 = out.strip().splitlines()[-1].strip()
        _, vout = await ha.run(
            f"/bin/cladefs-rewind-driver extent-verify {t2_sock2} {c2} "
            f"--min-commits 8 --expect-tag t2_after_revoke"
        )
        assert "VERIFY_OK" in vout, vout

        # 4. Hostile probes on ServeMemory sockets (bad handshake + bad Persist fds/runs).
        _, out = await ha.run(f"/bin/cladefs-memory-driver create-ephemeral-memory {GRPC_SOCK} 65536")
        mem_cell = extract_cell_id(out)

        await ha.run(
            f"/bin/cladefs-memory-driver serve-memory {GRPC_SOCK} {mem_cell} /run/cladefsd/hostile-mem1.sock"
        )
        _, out = await ha.run(
            "/bin/cladefs-memory-driver hostile-probe memory /run/cladefsd/hostile-mem1.sock"
        )
        assert "HOSTILE_PROBE_OK" in out, f"hostile memory handshake failed: {out}"
        await c.advance(ms=300)

        await ha.run(
            f"/bin/cladefs-memory-driver serve-memory {GRPC_SOCK} {mem_cell} /run/cladefsd/hostile-mem2.sock"
        )
        _, out = await ha.run(
            "/bin/cladefs-memory-driver hostile-probe memory-persist /run/cladefsd/hostile-mem2.sock"
        )
        assert "HOSTILE_PROBE_OK" in out, f"hostile memory persist failed: {out}"
        await c.advance(ms=400)

        # 5. Verify cladefsd never crashed, no fd leak, healthy data intact, clean SIGTERM drain!
        pid1 = await _find_cladefsd_pid(ha)
        assert pid1 == pid0, f"cladefsd restarted during hostile probes! {pid0} -> {pid1}"
        fds_after = await _count_fds(ha, pid1)
        print(f"  cladefsd pid={pid1} fds before={fds_before} after={fds_after}", flush=True)
        _, fd_list = await ha.run(
            f"ls -la /proc/{pid1}/fd 2>/dev/null; echo '---TASKS---'; "
            f"for t in /proc/{pid1}/task/*; do echo \"$(basename $t) $(cat $t/comm 2>/dev/null) $(awk '{{print $3,$14,$15}}' $t/stat 2>/dev/null)\"; done",
            check=False,
        )
        print(f"  cladefsd fds/tasks before verify:\n{fd_list}", flush=True)
        assert fds_after <= fds_before + 32, f"FD LEAK in cladefsd: {fds_before} -> {fds_after}"

        print("  running extent-verify on c0...", flush=True)
        _, vout0 = await ha.run(
            f"/bin/cladefs-rewind-driver extent-verify /run/cladefsd/vms.sock {c0} "
            f"--min-commits 8 --expect-tag healthy_c0"
        )
        assert "VERIFY_OK" in vout0, vout0
        print("  extent-verify OK; sending SIGTERM...", flush=True)

        rc, out = await ha.run(
            f"kill -TERM {pid1}; i=0; while [ $i -lt 50 ]; do "
            f"  kill -0 {pid1} 2>/dev/null || {{ echo DRAINED_IN=$i; exit 0; }}; "
            f"  sleep 0.1; i=$((i+1)); "
            f"done; echo DRAIN_WEDGED; "
            f"for t in /proc/{pid1}/task/*; do echo \"$(basename $t) $(cat $t/comm 2>/dev/null) $(awk '{{print $3,$14,$15}}' $t/stat 2>/dev/null)\"; done; "
            f"tail -n 60 /tmp/logs/cladefsd.log; exit 1",
            check=False,
            max_steps=150,
            step_ms=100,
        )
        print(f"  SIGTERM result rc={rc}:\n{out}", flush=True)
        assert rc == 0 and "DRAINED_IN=" in out, f"SIGTERM drain wedged after hostile probes: {out}"
        print(f"  clean SIGTERM drain: {out.strip()}", flush=True)

        await c.finish(verdict="passed")
        run_id = (c.result or {}).get("id")

    dt = time.monotonic() - t0
    print(f"  [Hunt 31 PASS] cluster={run_id} ({dt:.1f}s)")
    return {"hunt": "hostile_unix_wire_and_grants", "cluster_id": run_id, "seconds": round(dt, 1)}


# -----------------------------------------------------------------------------
# Hunt 32: Bucket KMS Master Key Rotation + Live `kms reload` + `shred-tenant`
# -----------------------------------------------------------------------------


async def hunt_kms_master_key_rotation(rewind_bin: str, rootfs: str, seed: int) -> dict[str, Any]:
    print(f"\n=== [Hunt 32] Bucket KMS Master Key Rotation + Live Reload + Shred-Tenant (seed={seed}) ===")
    t0 = time.monotonic()
    kms_env = {
        "CLADEFS_MASTER_KEY_FILE": "/data/master.keys",
        "CLADEFS_MASTER_KEY_INIT": KEY_V1,
    }
    async with Cluster(
        f"cladefs-hunt32-kms-rot-s{seed}",
        seed=seed,
        epoch=1_796_200_000,
        latency_ms=4,
        max_virtual_ms=240_000,
        keyframes=True,
        rewind_bin=rewind_bin,
    ) as c:
        bucket, host_a, host_b = make_peer_cluster_nodes(
            c, rootfs, enable_peers=True, host_a_extra_env=kms_env, host_b_extra_env=kms_env
        )
        bc, ha, hb = await boot_and_wait_ready(c, bucket, host_a, host_b)

        # 1. Create cells for tenants 1, 2, 3 on host-a, write & sync to RustFS.
        cells: dict[int, str] = {}
        for tid in (1, 2, 3):
            _, out = await ha.run(f"cladefsctl create --tenant {tid} 16777216")
            cid = extract_cell_id(out)
            _, wout = await ha.run(
                f"/bin/cladefs-rewind-driver extent-write /run/cladefsd/vms.sock {cid} "
                f"--count 4 --blocks 4 --mode uploaded --seed {3200 + tid} --tag t{tid}_v1"
            )
            assert "EXTENT_WRITE_OK" in wout, wout
            cells[tid] = cid
        print(f"  created & synced 3 tenant cells under KEY_V1: {cells}")

        # 2. Negative tests on `kms reload`:
        rc, out = await ha.run(
            "printf 'not-a-valid-hex-key\\n' > /data/master.keys && cladefsctl kms reload 2>&1",
            check=False,
        )
        assert rc != 0, f"malformed master.keys should fail kms reload: {out}"

        rc, out = await ha.run(
            f"printf '{KEY_V2}\\n' > /data/master.keys && cladefsctl kms reload 2>&1",
            check=False,
        )
        assert rc != 0, f"removing in-use KEY_V1 before rotate should fail kms reload: {out}"
        print("  kms reload correctly refused malformed file and premature KEY_V1 removal")

        # 3. Stage KEY_V2 (newest) + KEY_V1 on both hosts and live-reload!
        for name, h in (("host-a", ha), ("host-b", hb)):
            _, out = await h.run(
                f"printf '{KEY_V2}\\n{KEY_V1}\\n' > /data/master.keys && cladefsctl kms reload"
            )
            assert "master_key_added" in out, f"{name} kms reload add KEY_V2 failed: {out}"
            print(f"  {name} kms reload (+KEY_V2): {out.strip()}")

        # 4. Run `cladefs-gc --rotate-master-key` while crashing RustFS mid-flight, then recover!
        rot_cid, rot_l0 = await ha.start_bg(
            "CLADEFS_MASTER_KEY_FILE=/data/master.keys cladefs-gc s3://cladefs --rotate-master-key 2>&1"
        )
        await c.advance(ms=40)
        await _kill_and_restart_bucket(bucket, bc)
        rc_r1, out_r1 = await ha.wait_bg(rot_cid, rot_l0, check=False)
        print(f"  first rotate-master-key (with RustFS crash): rc={rc_r1}")

        # Complete rotation idempotently after bucket restart.
        _, out = await ha.run(
            "CLADEFS_MASTER_KEY_FILE=/data/master.keys cladefs-gc s3://cladefs --rotate-master-key 2>&1"
        )
        print(f"  rotate-master-key completed cleanly: {out.strip()[:180]}")

        # 5. Drop KEY_V1 completely on BOTH hosts, sync to ext4, and live-reload!
        for name, h in (("host-a", ha), ("host-b", hb)):
            _, out = await h.run(f"printf '{KEY_V2}\\n' > /data/master.keys && sync && cladefsctl kms reload")
            assert "master_key_removed" in out, f"{name} kms reload remove KEY_V1 failed: {out}"
            print(f"  {name} kms reload (-KEY_V1): {out.strip()}")

        # Restart host-b cold with ONLY KEY_V2 on disk and take+verify all 3 tenants' cells!
        await _kill_and_restart_host(host_b, hb)
        for tid in (1, 2, 3):
            cid = cells[tid]
            await hb.run(f"cladefsctl take 16777216 {cid} 5")
            _, vout = await hb.run(
                f"/bin/cladefs-rewind-driver extent-verify /run/cladefsd/vms.sock {cid} "
                f"--min-commits 4 --expect-tag t{tid}_v1"
            )
            assert "VERIFY_OK" in vout, vout
        print("  cold host-b verified all 3 tenants under KEY_V2 alone!")

        # 6. Shred tenant 2 on host-a & host-b -> tenant 2 must become unreadable, tenants 1 & 3 survive!
        _, out = await ha.run("cladefsctl shred-tenant 2")
        assert "shredded_now 1" in out, f"shred-tenant 2 on host-a unexpected output: {out}"
        _, out = await hb.run("cladefsctl shred-tenant 2")
        assert "shredded_now 0" in out, f"shred-tenant 2 on host-b unexpected output: {out}"

        rc, out = await hb.run(
            f"/bin/cladefs-rewind-driver extent-verify /run/cladefsd/vms.sock {cells[2]} "
            f"--min-commits 4 --expect-tag t2_v1 2>&1",
            check=False,
        )
        assert rc != 0, f"SHRED BUG: tenant 2 still readable after shred-tenant! {out}"

        # Delete tenant 2 via cladefs-gc --delete-tenant 2 and run full GC sweep.
        await ha.run(
            "CLADEFS_MASTER_KEY_FILE=/data/master.keys cladefs-gc s3://cladefs --delete-tenant 2 && "
            "CLADEFS_MASTER_KEY_FILE=/data/master.keys cladefs-gc s3://cladefs"
        )

        # Tenants 1 & 3 must still write & verify cleanly on host-b!
        for tid in (1, 3):
            cid = cells[tid]
            _, wout = await hb.run(
                f"/bin/cladefs-rewind-driver extent-write /run/cladefsd/vms.sock {cid} "
                f"--count 3 --blocks 4 --mode uploaded --seed {3300 + tid} --tag t{tid}_v2"
            )
            assert "EXTENT_WRITE_OK" in wout, wout
            _, vout = await hb.run(
                f"/bin/cladefs-rewind-driver extent-verify /run/cladefsd/vms.sock {cid} "
                f"--min-commits 7 --expect-tag t{tid}_v2"
            )
            assert "VERIFY_OK" in vout, vout

        await c.finish(verdict="passed")
        run_id = (c.result or {}).get("id")

    dt = time.monotonic() - t0
    print(f"  [Hunt 32 PASS] cluster={run_id} ({dt:.1f}s)")
    return {"hunt": "kms_master_key_rotation", "cluster_id": run_id, "seconds": round(dt, 1)}


# -----------------------------------------------------------------------------
# Hunt 33: ServeMemory sparse diff_files overlay + mid-promote torn crash + strict replay
# -----------------------------------------------------------------------------


async def hunt_serve_memory_diff_overlay_crash(rewind_bin: str, rootfs: str, seed: int) -> dict[str, Any]:
    print(f"\n=== [Hunt 33] ServeMemory Sparse diff_files Overlay + Mid-Promote Crash + Replay (seed={seed}) ===")
    t0 = time.monotonic()
    size_bytes = 2 * 1024 * 1024  # 2 MiB (512 x 4 KiB pages)
    async with Cluster(
        f"cladefs-hunt33-diff-overlay-s{seed}",
        seed=seed,
        epoch=1_796_300_000,
        latency_ms=4,
        max_virtual_ms=200_000,
        keyframes=True,
        rewind_bin=rewind_bin,
    ) as c:
        bucket, host_a, host_b = make_peer_cluster_nodes(c, rootfs, enable_peers=True)
        _, ha, hb = await boot_and_wait_ready(c, bucket, host_a, host_b)

        await host_a.set_disk_faults(
            seed=seed + 3300,
            torn_write_on_crash_ppm=500_000,
            partial_flush_on_crash_ppm=500_000,
        )

        # 1. Create a 2 MiB base memory file filled with 0x11 and import as versioned memory cell.
        _, out = await ha.run(
            f"tr '\\000' '\\021' < /dev/zero | dd of=/tmp/base_mem.bin bs=4096 count={size_bytes // 4096} 2>/dev/null && "
            f"cladefsctl import-memory --version /tmp/base_mem.bin"
        )
        parts = out.strip().splitlines()[-1].split()
        base_cell, base_ver = parts[0], parts[1]

        _, out = await ha.run(f"cladefsctl fork-version --ephemeral {base_cell} {base_ver}")
        eph_cell = extract_cell_id(out)
        print(f"  base={base_cell}@{base_ver} -> ephemeral={eph_cell}")

        # 2. Hostile diff_files checks (must refuse fast without hanging or corrupting cell!).
        await ha.run(
            "rm -f /tmp/diff.fifo /tmp/diff_unaligned.bin /tmp/diff_short.bin && "
            "mkfifo /tmp/diff.fifo && "
            "dd if=/dev/zero of=/tmp/diff_unaligned.bin bs=1 count=5000 2>/dev/null && "
            "dd if=/dev/zero of=/tmp/diff_short.bin bs=1 count=0 seek=65536 2>/dev/null"
        )
        for bad_label, bad_path in (
            ("fifo", "/tmp/diff.fifo"),
            ("unaligned", "/tmp/diff_unaligned.bin"),
            ("short", "/tmp/diff_short.bin"),
        ):
            rc, out = await ha.run(
                f"/bin/cladefs-memory-driver serve-memory {GRPC_SOCK} {eph_cell} "
                f"/run/cladefsd/bad-{bad_label}.sock --diff-file {bad_path} 2>&1",
                check=False,
            )
            assert rc != 0, f"hostile diff {bad_label} unexpectedly succeeded: {out}"
        print("  hostile diff_files (fifo, unaligned, short) refused fast")

        # 3. Create TWO real sparse ext4 diff files on /data (real ext4, supports SEEK_DATA/SEEK_HOLE!):
        #    diff1: 0x22 at pages 2..6 and 10..14
        #    diff2: 0x33 at pages 4..8 and 20..24 (wins over diff1 on pages 4..6!)
        await ha.run(
            f"rm -f /data/diff1.bin /data/diff2.bin && "
            f"dd if=/dev/zero of=/data/diff1.bin bs=1 count=0 seek={size_bytes} 2>/dev/null && "
            f"dd if=/dev/zero of=/data/diff2.bin bs=1 count=0 seek={size_bytes} 2>/dev/null && "
            f"tr '\\000' '\\042' < /dev/zero | dd of=/data/diff1.bin bs=4096 seek=2 count=4 conv=notrunc 2>/dev/null && "
            f"tr '\\000' '\\042' < /dev/zero | dd of=/data/diff1.bin bs=4096 seek=10 count=4 conv=notrunc 2>/dev/null && "
            f"tr '\\000' '\\063' < /dev/zero | dd of=/data/diff2.bin bs=4096 seek=4 count=4 conv=notrunc 2>/dev/null && "
            f"tr '\\000' '\\063' < /dev/zero | dd of=/data/diff2.bin bs=4096 seek=20 count=4 conv=notrunc 2>/dev/null"
        )

        # 4. Serve ephemeral cell with BOTH sparse diff files and attach VMM!
        await ha.run(
            f"/bin/cladefs-memory-driver serve-memory {GRPC_SOCK} {eph_cell} "
            f"/run/cladefsd/diff-mem.sock --diff-file /data/diff1.bin --diff-file /data/diff2.bin"
        )
        vmm_cid, vmm_l0 = await _start_vmm_on_existing_sock(
            ha, "/run/cladefsd/diff-mem.sock", "/tmp/vmm33.fifo", size_bytes
        )

        for check_id, pstart, pcount, byte_hex in (
            ("base0", 0, 2, "11"),
            ("d1_a", 2, 2, "22"),
            ("d2_over_d1", 4, 2, "33"),
            ("d2_a", 6, 2, "33"),
            ("base1", 8, 2, "11"),
            ("d1_b", 10, 4, "22"),
            ("d2_b", 20, 4, "33"),
            ("base_tail", 500, 12, "11"),
        ):
            await vmm_cmd(ha, "/tmp/vmm33.fifo", check_id, f"verify-byte {check_id} {pstart} {pcount} {byte_hex}")
        print("  diff_files layered overlay verified across all 8 page ranges!")

        # Store live dirty pages at 30..36, persist, close, then crash mid-promote!
        await vmm_cmd(ha, "/tmp/vmm33.fifo", "s1", "store s1 30 6 3301 live-dirty")
        await vmm_cmd(ha, "/tmp/vmm33.fifo", "p1", "persist p1")
        await vmm_cmd(ha, "/tmp/vmm33.fifo", "cl1", "close cl1")
        await ha.wait_bg(vmm_cid, vmm_l0)

        await ha.start_bg(f"cladefsctl promote-ephemeral {eph_cell}")
        await c.advance(ms=30)
        await _kill_and_restart_host(host_a, ha)

        await ha.run(f"cladefsctl promote-ephemeral {eph_cell}")
        await ha.run(f"cladefsctl sync {eph_cell}")

        # 5. Take promoted memory cell on host-b and verify EVERY overlaid + live-dirty page!
        await hb.run(f"cladefsctl take --kind memory {size_bytes} {eph_cell} 5")
        await hb.run(
            f"/bin/cladefs-memory-driver serve-memory {GRPC_SOCK} {eph_cell} /run/cladefsd/verify-b.sock"
        )
        vmm_b_cid, vmm_b_l0 = await _start_vmm_on_existing_sock(
            hb, "/run/cladefsd/verify-b.sock", "/tmp/vmm33b.fifo", size_bytes
        )
        for check_id, pstart, pcount, byte_hex in (
            ("b_base0", 0, 2, "11"),
            ("b_d1_a", 2, 2, "22"),
            ("b_d2_over_d1", 4, 2, "33"),
            ("b_d2_a", 6, 2, "33"),
            ("b_d1_b", 10, 4, "22"),
            ("b_d2_b", 20, 4, "33"),
        ):
            await vmm_cmd(hb, "/tmp/vmm33b.fifo", check_id, f"verify-byte {check_id} {pstart} {pcount} {byte_hex}")
        await vmm_cmd(hb, "/tmp/vmm33b.fifo", "b_live", "verify b_live 30 6 3301 live-dirty")
        await vmm_cmd(hb, "/tmp/vmm33b.fifo", "cl2", "close cl2")
        await hb.wait_bg(vmm_b_cid, vmm_b_l0)

        await c.finish(verdict="passed")
        run_id = (c.result or {}).get("id")
        # Verify strict replay including FaultKind::SetDiskFaults!
        await verify_replay(c, "Hunt 33 diff_overlay + set_disk_faults")

    dt = time.monotonic() - t0
    print(f"  [Hunt 33 PASS + STRICT REPLAY IDENTICAL] cluster={run_id} ({dt:.1f}s)")
    return {"hunt": "serve_memory_diff_overlay_crash", "cluster_id": run_id, "seconds": round(dt, 1)}


# -----------------------------------------------------------------------------
# Hunt 34: Real local_cell WAL, extent/segment, and ephemeral journal bitflips
# -----------------------------------------------------------------------------


async def hunt_real_local_cell_bitflips(rewind_bin: str, rootfs: str, seed: int) -> dict[str, Any]:
    print(f"\n=== [Hunt 34] Real local_cell WAL / Extent / Segment / Journal Bitflips (seed={seed}) ===")
    t0 = time.monotonic()
    async with Cluster(
        f"cladefs-hunt34-local-bitflip-s{seed}",
        seed=seed,
        epoch=1_796_400_000,
        latency_ms=4,
        max_virtual_ms=200_000,
        keyframes=True,
        rewind_bin=rewind_bin,
    ) as c:
        bucket, host_a, host_b = make_peer_cluster_nodes(c, rootfs, enable_peers=False)
        _, ha, hb = await boot_and_wait_ready(c, bucket, host_a, host_b)

        # 1. Create a synced cell (c_sync), a locally-committed unsynced cell (c_wal), and an ephemeral cell (c_eph).
        _, out = await ha.run("cladefsctl create 16777216")
        c_sync = extract_cell_id(out)
        _, dir_sync = await ha.run(_cell_dir_expr(c_sync))
        dir_sync = dir_sync.strip()
        _, wout = await ha.run(
            f"/bin/cladefs-rewind-driver extent-write /run/cladefsd/vms.sock {c_sync} "
            f"--count 8 --blocks 4 --mode uploaded --seed 3401 --tag synced_data"
        )
        assert "EXTENT_WRITE_OK" in wout, wout

        _, out = await ha.run("cladefsctl create 16777216")
        c_wal = extract_cell_id(out)
        _, dir_wal = await ha.run(_cell_dir_expr(c_wal))
        dir_wal = dir_wal.strip()

        # Open session BEFORE partitioning so head is already taken; then partition so commits stay local!
        await ha.run("rm -f /tmp/wal34.fifo && mkfifo /tmp/wal34.fifo")
        wal_cid, wal_l0 = await ha.start_bg(
            f"/bin/cladefs-rewind-driver extent-session /run/cladefsd/vms.sock {c_wal} /tmp/wal34.fifo"
        )
        await ha.wait_for(f"EXTENT_SESSION_READY cell={c_wal}", since_line=wal_l0)
        await c.partition(["host-a"], ["bucket"])
        wl0 = len(await host_a.logs())
        await ha.run("echo 'write wloc 6 4 ordered 3402 wal_local' > /tmp/wal34.fifo")
        await ha.wait_for("SESSION_DONE id=wloc rc=0", since_line=wl0)
        await c.advance(ms=400)
        await ha.run("echo 'close clw' > /tmp/wal34.fifo")
        await ha.wait_bg(wal_cid, wal_l0)
        await c.heal()

        _, out = await ha.run(f"cladefsctl version {c_sync}")
        ver_sync = out.strip().splitlines()[-1].strip()
        _, out = await ha.run(f"cladefsctl fork-version --ephemeral {c_sync} {ver_sync}")
        c_eph = extract_cell_id(out)
        _, dir_eph = await ha.run(_cell_dir_expr(c_eph))
        dir_eph = dir_eph.strip()
        _, wout = await ha.run(
            f"/bin/cladefs-rewind-driver extent-write /run/cladefsd/vms.sock {c_eph} "
            f"--count 4 --blocks 4 --mode ordered --seed 3404 --tag eph_data"
        )
        assert "EXTENT_WRITE_OK" in wout, wout

        _, layout = await ha.run(
            f"echo '---SYNC---'; ls -laR {dir_sync}; echo '---WAL---'; ls -laR {dir_wal}; "
            f"echo '---EPH---'; ls -laR {dir_eph}; echo '---EPH_JOURNAL---'; ls -laR /data/ephemeral"
        )
        print(f"  local_cell on-disk layout:\n{layout[:1400]}")

        # Stop cladefsd cleanly before flipping bytes on disk.
        pid = await _find_cladefsd_pid(ha)
        await ha.run(
            f"kill -TERM {pid}; i=0; while [ $i -lt 50 ]; do "
            f"  kill -0 {pid} 2>/dev/null || break; sleep 0.1; i=$((i+1)); done"
        )

        # 2. Corrupt actual local segment/extent/wal files in dir_sync (NOT store/manifest).
        _, out = await ha.run(
            f"N=0; for f in {dir_sync}/* {dir_sync}/*/* {dir_sync}/*/*/*; do "
            f"  [ -f \"$f\" ] || continue; "
            f"  case \"$(basename \"$f\")\" in store|store.*|local-checkpoint|ancestry|public-*) continue ;; esac; "
            f"  SZ=$(wc -c < \"$f\"); "
            f"  [ \"$SZ\" -gt 64 ] || continue; "
            f"  printf '\\377\\000\\377\\000' | dd of=\"$f\" bs=1 seek=32 conv=notrunc 2>/dev/null; "
            f"  echo \"CORRUPTED_SYNC=$f sz=$SZ\"; N=$((N+1)); "
            f"done; echo \"TOTAL_SYNC_FLIPPED=$N\""
        )
        print(f"  c_sync corruption:\n{out.strip()}")
        flipped_sync = extract_int(r"TOTAL_SYNC_FLIPPED=(\d+)", out)
        assert flipped_sync > 0, f"expected >0 local files in c_sync to corrupt! layout:\n{layout}"

        # 3. Corrupt a byte inside c_wal's local WAL/segment/raw file!
        _, out = await ha.run(
            f"N=0; for f in {dir_wal}/* {dir_wal}/*/* {dir_wal}/*/*/*; do "
            f"  [ -f \"$f\" ] || continue; "
            f"  case \"$(basename \"$f\")\" in store|store.*|local-checkpoint|ancestry|public-*) continue ;; esac; "
            f"  SZ=$(wc -c < \"$f\"); "
            f"  [ \"$SZ\" -gt 32 ] || continue; "
            f"  printf '\\377\\252\\125\\377' | dd of=\"$f\" bs=1 seek=$((SZ / 2)) conv=notrunc 2>/dev/null; "
            f"  echo \"CORRUPTED_WAL=$f sz=$SZ\"; N=$((N+1)); "
            f"done; echo \"TOTAL_WAL_FLIPPED=$N\""
        )
        print(f"  c_wal corruption:\n{out.strip()}")
        flipped_wal = extract_int(r"TOTAL_WAL_FLIPPED=(\d+)", out)
        assert flipped_wal > 0, f"expected >0 local files in c_wal to corrupt!"

        await _kill_and_restart_host(host_a, ha)

        # 4. Read c_sync: must NEVER silently return corrupted bytes, and cladefsd must NOT panic!
        pid_after = await _find_cladefsd_pid(ha)
        rc_sync, out_sync = await ha.run(
            f"/bin/cladefs-rewind-driver extent-verify /run/cladefsd/vms.sock {c_sync} "
            f"--min-commits 8 --expect-tag synced_data 2>&1",
            check=False,
        )
        print(f"  c_sync post-bitflip verify: rc={rc_sync} out={out_sync.strip()[:220]}")
        assert "DATA CORRUPTION" not in out_sync, f"SILENT CORRUPTION on c_sync! {out_sync}"
        assert await _find_cladefsd_pid(ha) == pid_after, "cladefsd PANICKED on c_sync bitflip!"

        # 5. Read c_wal: must NEVER silently return corrupted bytes, and cladefsd must NOT panic!
        rc_wal, out_wal = await ha.run(
            f"/bin/cladefs-rewind-driver extent-verify /run/cladefsd/vms.sock {c_wal} "
            f"--min-commits 1 --expect-tag wal_local 2>&1",
            check=False,
        )
        print(f"  c_wal post-bitflip verify: rc={rc_wal} out={out_wal.strip()[:220]}")
        assert "DATA CORRUPTION" not in out_wal, f"SILENT CORRUPTION on c_wal! {out_wal}"
        assert await _find_cladefsd_pid(ha) == pid_after, "cladefsd PANICKED on c_wal bitflip!"

        # 6. Healthy cell (c_eph) must STILL work cleanly on the same cladefsd!
        _, vout = await ha.run(
            f"/bin/cladefs-rewind-driver extent-verify /run/cladefsd/vms.sock {c_eph} "
            f"--min-commits 4 --expect-tag eph_data"
        )
        assert "VERIFY_OK" in vout, vout

        # 7. Verify c_sync is 100% intact in RustFS from host-b!
        await hb.run(f"cladefsctl take 16777216 {c_sync} 5")
        _, vout_b = await hb.run(
            f"/bin/cladefs-rewind-driver extent-verify /run/cladefsd/vms.sock {c_sync} "
            f"--min-commits 8 --expect-tag synced_data"
        )
        assert "VERIFY_OK" in vout_b, vout_b

        await c.finish(verdict="passed")
        run_id = (c.result or {}).get("id")

    dt = time.monotonic() - t0
    print(f"  [Hunt 34 PASS] cluster={run_id} ({dt:.1f}s)")
    return {"hunt": "real_local_cell_bitflips", "cluster_id": run_id, "seconds": round(dt, 1)}


# -----------------------------------------------------------------------------
# Hunt 35: Hostile & rich ext4 tar import + ratchet/formats + set-peers + stat/public cancel race
# -----------------------------------------------------------------------------


async def hunt_hostile_ext4_tar_ratchet_races(rewind_bin: str, rootfs: str, seed: int) -> dict[str, Any]:
    print(f"\n=== [Hunt 35] Hostile/Rich ext4 Tar Import + Ratchet + Set-Peers + Cancel Races (seed={seed}) ===")
    t0 = time.monotonic()

    evil_traversal = _make_tar_b64([("../escape.txt", "file", b"pwned", {})])
    evil_hardlink_dir = _make_tar_b64(
        [
            ("d1", "dir", b"", {}),
            ("d2", "hardlink", b"", {"linkname": "d1"}),
        ]
    )
    evil_missing_link = _make_tar_b64([("orphan", "hardlink", b"", {"linkname": "no-such-file"})])
    rich_valid = _make_tar_b64(
        [
            ("etc", "dir", b"", {"mode": 0o755}),
            ("etc/old.txt", "file", b"to-be-whited-out\n", {"mode": 0o644}),
            ("etc/.wh.old.txt", "file", b"", {"mode": 0o644}),
            ("etc/hello world.txt", "file", b"hello cladefs ext4\n", {"mode": 0o644}),
            ("etc/quote's;semi$dollar.txt", "file", b"tricky filename\n", {"mode": 0o644}),
            ("etc/hardlink.txt", "hardlink", b"", {"linkname": "etc/hello world.txt"}),
            ("etc/symlink.txt", "symlink", b"", {"linkname": "hello world.txt"}),
            ("lost+found", "dir", b"", {"mode": 0o700}),
            ("var", "dir", b"", {"mode": 0o755}),
            ("var/data.bin", "file", b"\xab" * 4096, {"mode": 0o640}),
        ]
    )

    async with Cluster(
        f"cladefs-hunt35-ext4-ratchet-s{seed}",
        seed=seed,
        epoch=1_796_500_000,
        latency_ms=4,
        max_virtual_ms=240_000,
        keyframes=True,
        rewind_bin=rewind_bin,
    ) as c:
        bucket, host_a, host_b = make_peer_cluster_nodes(c, rootfs, enable_peers=True)
        _, ha, hb = await boot_and_wait_ready(c, bucket, host_a, host_b)

        _, out = await ha.run("ls -la /rewind/tools/mke2fs /rewind/tools/bin 2>&1 || true", check=False)
        print(f"  mke2fs location check: {out.strip()[:200]}")

        for fname, b64 in (
            ("evil_traversal.tar", evil_traversal),
            ("evil_hardlink_dir.tar", evil_hardlink_dir),
            ("evil_missing_link.tar", evil_missing_link),
            ("rich_valid.tar", rich_valid),
        ):
            await ha.run(f"printf '%s' '{b64}' | busybox base64 -d > /tmp/{fname}")

        # 1. Hostile tarballs MUST be refused cleanly (EINVAL), never crash cladefsd!
        pid0 = await _find_cladefsd_pid(ha)
        for fname in ("evil_traversal.tar", "evil_hardlink_dir.tar", "evil_missing_link.tar"):
            rc, out = await ha.run(
                f"cladefsctl import --fs ext4 16777216 /tmp/{fname} 2>&1", check=False
            )
            assert rc != 0, f"HOSTILE TAR {fname} unexpectedly succeeded: {out}"
            print(f"  refused {fname}: {out.strip()[:120]}")

        # 2. Rich valid tar import --fs ext4 (with spaces, quotes, semicolons, $, hardlinks, whiteouts, lost+found!)
        rc, out = await ha.run(
            "cladefsctl import --fs ext4 --version 16777216 /tmp/rich_valid.tar 2>&1", check=False
        )
        if rc != 0 and "not found in PATH" in out:
            print(f"  NOTE: mke2fs not on PATH ({out.strip()[:120]}); skipping ext4 materialization")
        else:
            assert rc == 0, f"rich_valid.tar import --fs ext4 failed: {out}"
            imp_parts = out.strip().splitlines()[-1].split()
            imp_cell, imp_ver = imp_parts[0], imp_parts[1]
            print(f"  rich_valid.tar imported as ext4 cell {imp_cell}@{imp_ver}!")

            # Crash host-a mid-import --fs ext4 and verify staging cleanup + retry!
            await ha.start_bg("cladefsctl import --fs ext4 16777216 /tmp/rich_valid.tar")
            await c.advance(ms=40)
            await _kill_and_restart_host(host_a, ha)
            await ha.run("cladefsctl import --fs ext4 16777216 /tmp/rich_valid.tar")
            pid0 = await _find_cladefsd_pid(ha)

        # 3. Bucket formats & ratchet check.
        _, out = await ha.run("cladefsctl formats s3://cladefs")
        assert "storage" in out, f"cladefsctl formats failed: {out}"
        print(f"  bucket formats:\n{out.strip()}")
        await ha.run("cladefsctl ratchet s3://cladefs")

        # 4. Live `set-peers` reconfiguration (empty -> re-add both peers)!
        await ha.run("cladefsctl set-peers")
        await ha.run("cladefsctl set-peers 10.0.0.2:7000 10.0.0.3:7000")

        # 5. Stress `cells::stat` and `cells::make_public` cancel races vs concurrent open/close!
        _, out = await ha.run("cladefsctl create 16777216")
        c_race = extract_cell_id(out)
        _, wout = await ha.run(
            f"/bin/cladefs-rewind-driver extent-write /run/cladefsd/vms.sock {c_race} "
            f"--count 4 --blocks 4 --mode uploaded --seed 3501 --tag race_seed"
        )
        assert "EXTENT_WRITE_OK" in wout, wout

        race_cid, race_l0 = await ha.start_bg(
            f"for i in 1 2 3 4 5 6 7 8 9 10 11 12; do "
            f"  /bin/cladefs-rewind-driver extent-write /run/cladefsd/vms.sock {c_race} "
            f"    --count 1 --blocks 2 --mode ordered --seed $((3510+i)) --tag r$i >/dev/null 2>&1 || true; "
            f"done"
        )
        stat_cid, stat_l0 = await ha.start_bg(
            f"for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do "
            f"  cladefsctl --timeout 0.02 stat {c_race} >/dev/null 2>&1 || true; "
            f"  cladefsctl --timeout 0.02 public {c_race} >/dev/null 2>&1 || true; "
            f"done"
        )
        await ha.wait_bg(race_cid, race_l0, check=False)
        await ha.wait_bg(stat_cid, stat_l0, check=False)
        await c.advance(ms=500)

        pid1 = await _find_cladefsd_pid(ha)
        assert pid1 == pid0, f"cladefsd crashed during stat/public cancel race! {pid0} -> {pid1}"
        await ha.run(f"cladefsctl stat {c_race}")
        _, vout = await ha.run(
            f"/bin/cladefs-rewind-driver extent-verify /run/cladefsd/vms.sock {c_race} "
            f"--min-commits 4 --expect-tag race_seed"
        )
        assert "VERIFY_OK" in vout, vout
        rc, out = await ha.run(
            f"kill -TERM {pid1}; i=0; while [ $i -lt 50 ]; do "
            f"  kill -0 {pid1} 2>/dev/null || {{ echo DRAINED_IN=$i; exit 0; }}; "
            f"  sleep 0.1; i=$((i+1)); "
            f"done; echo DRAIN_WEDGED; exit 1",
            check=False,
        )
        assert rc == 0 and "DRAINED_IN=" in out, f"SIGTERM drain wedged after stat/public cancel race: {out}"
        print(f"  stat/public cancel race clean + SIGTERM drain: {out.strip()}")

        await c.finish(verdict="passed")
        run_id = (c.result or {}).get("id")

    dt = time.monotonic() - t0
    print(f"  [Hunt 35 PASS] cluster={run_id} ({dt:.1f}s)")
    return {"hunt": "hostile_ext4_tar_ratchet_races", "cluster_id": run_id, "seconds": round(dt, 1)}


HUNTS = {
    "31": ("hostile_unix_wire_and_grants", hunt_hostile_unix_wire_and_grants),
    "32": ("kms_master_key_rotation", hunt_kms_master_key_rotation),
    "33": ("serve_memory_diff_overlay_crash", hunt_serve_memory_diff_overlay_crash),
    "34": ("real_local_cell_bitflips", hunt_real_local_cell_bitflips),
    "35": ("hostile_ext4_tar_ratchet_races", hunt_hostile_ext4_tar_ratchet_races),
}


async def main() -> int:
    parser = argparse.ArgumentParser(description="Tier 8 deep cladefs bug hunts on RewindVM")
    parser.add_argument("--rewind", default=DEFAULT_REWIND_BIN)
    parser.add_argument("--rootfs", default=DEFAULT_ROOTFS)
    parser.add_argument("--seed", type=int, default=800)
    parser.add_argument("--only", default="", help="Comma-separated hunt numbers (31..35)")
    args = parser.parse_args()

    selected = [k.strip() for k in args.only.split(",") if k.strip()] if args.only else list(HUNTS.keys())
    results: list[dict[str, Any]] = []
    failures: list[tuple[str, str]] = []
    for idx, key in enumerate(selected):
        name, fn = HUNTS[key]
        try:
            res = await fn(args.rewind, args.rootfs, args.seed + idx)
            results.append(res)
        except Exception as exc:
            print(f"\n!!! [Hunt {key} ({name}) FAILED]: {exc!r} !!!")
            failures.append((f"{key}:{name}", repr(exc)))

    print("\n=== Tier 8 Summary ===")
    print(json.dumps({"passed": results, "failed": failures}, indent=2))
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
