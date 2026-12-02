#!/usr/bin/env python3
# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

"""Tier 4 deep adversarial bug-hunting suite for cladefsd's ServeMemory backend on RewindVM.

Exercises the 6,600-line `cladefsd::memory_backend` + live `PromoteEphemeralCell` pause/resume +
multi-hop memory forks + `DeleteCell` + `cladefs-gc` + torn-write crashes + asymmetric partitions
on unmodified Linux + ext4 + O_DIRECT + RustFS:

  14. live_memory_promote_multihop   — Cold-boot ephemeral Kind::Memory -> ServeMemory ->
                                       ephemeral persist -> live promote-ephemeral while open ->
                                       v1/v2 -> cross-host ephemeral fork -> delete parent + GC ->
                                       verify + live promote hop 2 -> shrink-memory 0 -> v3 ->
                                       torn-write crash -> byte-for-byte page verification.
  15. live_memory_promote_crash_sweep — Fan-out crash sweep (5..120ms) crashing host-a right
                                       during live promote-ephemeral while ServeMemory is actively
                                       hammering/verifying pages, with 50% torn/partial disk faults
                                       + concurrent cladefs-gc.
  16. memory_promote_asym_abort      — Asymmetric partition (bucket -> host-a dropped) during live
                                       promote-ephemeral of an open ServeMemory cell (targets
                                       PausedBackend::abort + PROMOTING_MARKER uncertain swap) +
                                       hard RustFS crash mid-FromVmm::Persist.
  17. memory_persist_eviction_gc     — Tight memory-limit + shrink-memory 0 + 10 rapid persist
                                       versions + concurrent cross-host version forks +
                                       drop-versions + cladefs-gc + mid-persist torn-write crash.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import re
import sys
import tempfile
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
    verify_replay,
)
from tier2_bug_hunt import boot_and_wait_ready, make_peer_cluster_nodes

os.environ.setdefault("REWIND_KERNEL", DEFAULT_KERNEL)
os.environ.setdefault("REWIND_INITRD", DEFAULT_INITRD)

GRPC_SOCK = "/run/cladefsd/control.sock"
MEM_SIZE = 512 * 1024  # 512 KiB = 128 x 4 KiB pages


def extract_vmm_json(lines: list[str], cmd_id: str) -> dict[str, Any]:
    prefix = f"VMM_DONE id={cmd_id} rc=0 json="
    for line in reversed(lines):
        idx = line.find(prefix)
        if idx != -1:
            return json.loads(line[idx + len(prefix) :].strip())
    raise AssertionError(f"could not find {prefix!r} in logs (tail: {lines[-20:]})")


async def start_vmm_on(
    nc: NodeController,
    cell: str,
    sock_path: str,
    fifo_path: str,
    size: int = MEM_SIZE,
) -> tuple[int, str]:
    await nc.run(f"rm -f {sock_path} {fifo_path} && mkfifo {fifo_path}")
    await nc.run(f"/bin/cladefs-memory-driver serve-memory {GRPC_SOCK} {cell} {sock_path}")
    _, l0 = await nc.start_bg(
        f"/bin/cladefs-memory-driver vmm-session {sock_path} {size} {fifo_path} --auto"
    )
    await nc.wait_for("VMM_SESSION_READY", since_line=l0, max_steps=600, step_ms=100)
    logs = await nc.node.logs()
    mode = "unknown"
    for line in reversed(logs[l0:]):
        m = re.search(r"VMM_SESSION_READY mode=(\w+)", line)
        if m:
            mode = m.group(1)
            break
    return l0, mode


async def vmm_cmd(
    nc: NodeController,
    fifo_path: str,
    cmd_id: str,
    body: str,
    *,
    expect_ok: bool = True,
    max_steps: int = 800,
) -> list[str]:
    l0 = len(await nc.node.logs())
    await nc.run(f"echo '{body}' > {fifo_path}")
    target = f"VMM_DONE id={cmd_id} rc=0" if expect_ok else f"VMM_DONE id={cmd_id} rc="
    await nc.wait_for(target, since_line=l0, max_steps=max_steps, step_ms=100)
    return (await nc.node.logs())[l0:]


# -----------------------------------------------------------------------------
# Hunt 14: Live ephemeral memory promotion + multi-hop fork + parent delete + GC + crash
# -----------------------------------------------------------------------------


async def hunt_live_memory_promote_multihop(rewind_bin: str, rootfs: str, seed: int) -> dict[str, Any]:
    print(f"\n=== [Hunt 14] Live Ephemeral ServeMemory Promote + Multi-Hop Fork/Delete/GC + Crash (seed={seed}) ===")
    t0 = time.monotonic()
    async with Cluster(
        f"cladefs-hunt14-mem-promote-s{seed}",
        seed=seed,
        epoch=1_796_000_000,
        latency_ms=3,
        max_virtual_ms=240_000,
        keyframes=True,
        rewind_bin=rewind_bin,
    ) as c:
        bucket, host_a, host_b = make_peer_cluster_nodes(c, rootfs, enable_peers=True)
        _, ha, hb = await boot_and_wait_ready(c, bucket, host_a, host_b)

        await host_b.set_disk_faults(
            seed=seed + 901,
            torn_write_on_crash_ppm=500_000,
            partial_flush_on_crash_ppm=500_000,
        )

        # 1. Cold-boot standalone ephemeral Kind::Memory cell mem1 on host-a & start ServeMemory!
        _, m1_out = await ha.run(
            f"/bin/cladefs-memory-driver create-ephemeral-memory {GRPC_SOCK} {MEM_SIZE}"
        )
        mem1 = extract_cell_id(m1_out)
        _, mode1 = await start_vmm_on(ha, mem1, "/run/cladefsd/m1.sock", "/tmp/m1.fifo")
        print(f"  created ephemeral memory cell {mem1} and connected VMM (mode={mode1})")

        # Store pages while ephemeral -> ephemeral persist MUST return version=0, ephemeral=true!
        await vmm_cmd(ha, "/tmp/m1.fifo", "s1", f"store s1 0 16 {seed + 1} p0_16")
        await vmm_cmd(ha, "/tmp/m1.fifo", "s2", f"store s2 40 16 {seed + 2} p40_56")
        p0_lines = await vmm_cmd(ha, "/tmp/m1.fifo", "p0", "persist p0")
        p0 = extract_vmm_json(p0_lines, "p0")
        assert p0.get("version") == 0 and p0.get("ephemeral") is True, f"expected ephemeral persist: {p0}"
        print(f"  ephemeral persist OK: {p0}")

        # 2. LIVE-PROMOTE mem1 WHILE ServeMemory holds it open!
        _, pr1_out = await ha.run(f"/bin/cladefsctl promote-ephemeral --token 1 {mem1}")
        print(f"  LIVE promote-ephemeral on open ServeMemory {mem1}: {pr1_out.strip()}")
        # Idempotent retry while STILL open must succeed without killing VMM!
        _, pr1_retry = await ha.run(f"/bin/cladefsctl promote-ephemeral --token 1 {mem1}")
        print(f"  idempotent live promote retry: {pr1_retry.strip()}")

        # Store more pages and persist -> real bucket version v1!
        await vmm_cmd(ha, "/tmp/m1.fifo", "s3", f"store s3 16 16 {seed + 3} p16_32")
        p1_lines = await vmm_cmd(ha, "/tmp/m1.fifo", "p1", "persist p1")
        p1 = extract_vmm_json(p1_lines, "p1")
        assert p1.get("ephemeral") is False and p1.get("version", 0) != 0, f"expected real v1: {p1}"
        await ha.run(f"/bin/cladefsctl sync {mem1}")

        # Overwrite pages 0..8 and write 64..80 -> real bucket version v2!
        await vmm_cmd(ha, "/tmp/m1.fifo", "s4", f"store s4 0 8 {seed + 4} p0_8_v2")
        await vmm_cmd(ha, "/tmp/m1.fifo", "s5", f"store s5 64 16 {seed + 5} p64_80")
        p2_lines = await vmm_cmd(ha, "/tmp/m1.fifo", "p2", "persist p2")
        p2 = extract_vmm_json(p2_lines, "p2")
        v2_hex = f"{int(p2['version']):x}"
        assert p2.get("ephemeral") is False and p2["version"] != p1["version"], f"expected real v2: {p2}"
        await ha.run(f"/bin/cladefsctl sync {mem1}")
        print(f"  persisted bucket versions v1={int(p1['version']):x}, v2={v2_hex}")

        # 3. Target host-b forks mem1@v2 ephemerally (mem2); source closes VMM & DELETES mem1 + GC!
        _, m2_out = await hb.run(f"/bin/cladefsctl fork-version --ephemeral {mem1} {v2_hex}")
        mem2 = extract_cell_id(m2_out)
        await vmm_cmd(ha, "/tmp/m1.fifo", "cl1", "close cl1")
        await c.advance(ms=200)
        await ha.run(f"/bin/cladefsctl delete {mem1}")
        await ha.run("/bin/cladefs-gc s3://cladefs")
        print(f"  deleted parent {mem1} + ran GC while host-b holds ephemeral fork {mem2}")

        # 4. ServeMemory on mem2 on host-b AFTER parent mem1 is deleted & GC'd!
        _, mode2 = await start_vmm_on(hb, mem2, "/run/cladefsd/m2.sock", "/tmp/m2.fifo")
        await vmm_cmd(hb, "/tmp/m2.fifo", "v0", f"verify v0 0 8 {seed + 4} p0_8_v2")
        await vmm_cmd(hb, "/tmp/m2.fifo", "v1", f"verify v1 8 8 {seed + 1} p0_16")
        await vmm_cmd(hb, "/tmp/m2.fifo", "v2", f"verify v2 16 16 {seed + 3} p16_32")
        await vmm_cmd(hb, "/tmp/m2.fifo", "vz", "verify-zero vz 32 8")
        await vmm_cmd(hb, "/tmp/m2.fifo", "v3", f"verify v3 40 16 {seed + 2} p40_56")
        await vmm_cmd(hb, "/tmp/m2.fifo", "v4", f"verify v4 64 16 {seed + 5} p64_80")
        print(f"  hop-2 {mem2} verified ALL inherited pages byte-for-byte after parent delete+GC (mode={mode2})!")

        # 5. Live-promote hop-2 mem2 WHILE ServeMemory holds it open, evict cache, re-verify, persist v3!
        _, pr2_out = await hb.run(f"/bin/cladefsctl promote-ephemeral --token 2 {mem2}")
        print(f"  LIVE promote-ephemeral hop-2 {mem2}: {pr2_out.strip()}")
        await hb.run("/bin/cladefsctl shrink-memory 0")
        await vmm_cmd(hb, "/tmp/m2.fifo", "rv0", f"verify rv0 0 8 {seed + 4} p0_8_v2")
        await vmm_cmd(hb, "/tmp/m2.fifo", "rv4", f"verify rv4 64 16 {seed + 5} p64_80")
        await vmm_cmd(hb, "/tmp/m2.fifo", "s6", f"store s6 80 16 {seed + 6} p80_96_v3")
        p3_lines = await vmm_cmd(hb, "/tmp/m2.fifo", "p3", "persist p3")
        p3 = extract_vmm_json(p3_lines, "p3")
        assert p3.get("ephemeral") is False and p3.get("version", 0) != 0, f"expected v3: {p3}"
        await hb.run(f"/bin/cladefsctl sync {mem2}")

        # 6. Hard torn-write crash of host-b while ServeMemory is still connected!
        await host_b.crash()
        hb_pre = len(await host_b.logs())
        await host_b.restart()
        await hb.wait_for("HOST_READY node=host-b", since_line=hb_pre, max_steps=600, step_ms=100)
        await ha.run("/bin/cladefs-gc s3://cladefs")

        # Re-attach ServeMemory on host-b after crash and verify EVERY single page byte-for-byte!
        await start_vmm_on(hb, mem2, "/run/cladefsd/m2post.sock", "/tmp/m2post.fifo")
        await vmm_cmd(hb, "/tmp/m2post.fifo", "pv0", f"verify pv0 0 8 {seed + 4} p0_8_v2")
        await vmm_cmd(hb, "/tmp/m2post.fifo", "pv1", f"verify pv1 8 8 {seed + 1} p0_16")
        await vmm_cmd(hb, "/tmp/m2post.fifo", "pv2", f"verify pv2 16 16 {seed + 3} p16_32")
        await vmm_cmd(hb, "/tmp/m2post.fifo", "pvz", "verify-zero pvz 32 8")
        await vmm_cmd(hb, "/tmp/m2post.fifo", "pv3", f"verify pv3 40 16 {seed + 2} p40_56")
        await vmm_cmd(hb, "/tmp/m2post.fifo", "pv4", f"verify pv4 64 16 {seed + 5} p64_80")
        await vmm_cmd(hb, "/tmp/m2post.fifo", "pv5", f"verify pv5 80 16 {seed + 6} p80_96_v3")
        await vmm_cmd(hb, "/tmp/m2post.fifo", "cl2", "close cl2")
        print("  post-crash hop-2 memory cell verified ALL 88 dirty/zero pages byte-for-byte!")

        await c.finish(verdict="passed")
        run_id = (c.result or {}).get("id")
        dt = time.monotonic() - t0
        print(f"  Hunt 14 PASSED in {dt:.1f}s (run_id={run_id}, mode={mode1})")
        return {"hunt": "live_memory_promote_multihop", "run_id": run_id, "mode": mode1, "elapsed_s": round(dt, 2)}


# -----------------------------------------------------------------------------
# Hunt 15: Crash-timing sweep right during live promote-ephemeral of open ServeMemory
# -----------------------------------------------------------------------------


async def hunt_live_memory_promote_crash_sweep(rewind_bin: str, rootfs: str, seed: int) -> dict[str, Any]:
    print(f"\n=== [Hunt 15] Crash-Timing Sweep During LIVE Promote of Open ServeMemory (seed={seed}) ===")
    t0 = time.monotonic()
    timings_ms = [5, 15, 30, 50, 80, 120]

    with tempfile.TemporaryDirectory(prefix="cladefs-hunt15-") as td:
        snap_path = Path(td) / "pre_live_prom.rwcsnap"
        async with Cluster(
            f"cladefs-hunt15-base-s{seed}",
            seed=seed,
            epoch=1_796_000_000,
            latency_ms=4,
            max_virtual_ms=240_000,
            keyframes=True,
            rewind_bin=rewind_bin,
        ) as base:
            bucket, host_a, host_b = make_peer_cluster_nodes(base, rootfs, enable_peers=True)
            _, ha, _ = await boot_and_wait_ready(base, bucket, host_a, host_b)
            _, m_out = await ha.run(
                f"/bin/cladefs-memory-driver create-ephemeral-memory {GRPC_SOCK} {MEM_SIZE}"
            )
            mem_c = extract_cell_id(m_out)
            await start_vmm_on(ha, mem_c, "/run/cladefsd/mc.sock", "/tmp/mc.fifo")
            # Persist 48 pages ephemerally before live promotion!
            await vmm_cmd(ha, "/tmp/mc.fifo", "s1", f"store s1 0 48 {seed + 10} pre_live_prom")
            p0_lines = await vmm_cmd(ha, "/tmp/mc.fifo", "p0", "persist p0")
            p0 = extract_vmm_json(p0_lines, "p0")
            assert p0.get("ephemeral") is True, f"expected ephemeral persist: {p0}"
            await base.save_snapshot(str(snap_path), name="pre_live_prom")
            await base.finish(verdict="passed")

        async def test_ms(c_br: Cluster, ms: int) -> dict[str, Any]:
            ha = NodeController(c_br, c_br.node("host-a"), "host-a")
            hb = NodeController(c_br, c_br.node("host-b"), "host-b")
            await c_br.node("host-a").set_disk_faults(
                seed=seed + 1000 + ms,
                torn_write_on_crash_ppm=500_000,
                partial_flush_on_crash_ppm=500_000,
            )
            # Start hammering pages 64..80 in background WHILE firing live promote-ephemeral!
            await c_br.node("host-a").send_input(
                f"bg ham echo 'hammer h1 64 16 20 {seed + 50} ham' > /tmp/mc.fifo\n"
            )
            await c_br.node("host-a").send_input(
                f"bg prom /bin/cladefsctl promote-ephemeral --token 1 {mem_c}\n"
            )
            await c_br.advance(ms=ms)
            await c_br.node("host-a").crash()
            # Run GC on host-b while host-a is crashed!
            await hb.run("/bin/cladefs-gc s3://cladefs")

            pre = len(await c_br.node("host-a").logs())
            await c_br.node("host-a").restart()
            await ha.wait_for("HOST_READY node=host-a", since_line=pre, max_steps=600, step_ms=100)

            # Retry promote-ephemeral -> MUST succeed!
            pr_rc, pr_out = await ha.run(f"/bin/cladefsctl promote-ephemeral --token 1 {mem_c}", check=False)
            assert pr_rc == 0, f"crash_ms={ms}: post-crash promote retry failed: {pr_out}"
            await ha.run(f"/bin/cladefsctl sync {mem_c}")

            # Verify ALL 48 persisted pages on host-a AND after take on host-b!
            await start_vmm_on(ha, mem_c, "/run/cladefsd/mc_a.sock", "/tmp/mc_a.fifo")
            await vmm_cmd(ha, "/tmp/mc_a.fifo", "va", f"verify va 0 48 {seed + 10} pre_live_prom")
            await vmm_cmd(ha, "/tmp/mc_a.fifo", "vz", "verify-zero vz 48 16")
            await vmm_cmd(ha, "/tmp/mc_a.fifo", "cla", "close cla")

            await hb.run(f"/bin/cladefsctl take --kind memory {MEM_SIZE} {mem_c} 2")
            await start_vmm_on(hb, mem_c, "/run/cladefsd/mc_b.sock", "/tmp/mc_b.fifo")
            await vmm_cmd(hb, "/tmp/mc_b.fifo", "vb", f"verify vb 0 48 {seed + 10} pre_live_prom")
            await vmm_cmd(hb, "/tmp/mc_b.fifo", "clb", "close clb")

            await c_br.finish(verdict="passed")
            rid = (c_br.result or {}).get("id")
            print(f"  crash_at={ms}ms: post-crash live-promote retry OK -> ALL 48 pages verified on host-a & host-b (run={rid})")
            return {"crash_ms": ms, "run_id": rid}

        pairs = await Cluster.fan_out(
            str(snap_path),
            timings_ms,
            test_ms,
            max_workers=4,
            name_prefix="cladefs-mempromcrash",
            keyframes=True,
            rewind_bin=rewind_bin,
        )
        branches = [r for _, r in pairs]

    dt = time.monotonic() - t0
    print(f"  Hunt 15 PASSED ({len(branches)} crash timings in {dt:.1f}s)")
    return {"hunt": "live_memory_promote_crash_sweep", "branches": branches, "elapsed_s": round(dt, 2)}


# -----------------------------------------------------------------------------
# Hunt 16: Asymmetric bucket partition during live promote + RustFS crash mid-Persist
# -----------------------------------------------------------------------------


async def hunt_memory_promote_asym_abort(rewind_bin: str, rootfs: str, seed: int) -> dict[str, Any]:
    print(f"\n=== [Hunt 16] Asymmetric Partition During Live Promote (PausedBackend::abort) + RustFS Crash Mid-Persist (seed={seed}) ===")
    t0 = time.monotonic()
    async with Cluster(
        f"cladefs-hunt16-mem-asym-s{seed}",
        seed=seed,
        epoch=1_796_000_000,
        latency_ms=4,
        max_virtual_ms=240_000,
        keyframes=True,
        rewind_bin=rewind_bin,
    ) as c:
        bucket, host_a, host_b = make_peer_cluster_nodes(c, rootfs, enable_peers=True)
        bc, ha, hb = await boot_and_wait_ready(c, bucket, host_a, host_b)

        # Create ephemeral memory cell, store 32 pages, ephemeral persist.
        _, m_out = await ha.run(
            f"/bin/cladefs-memory-driver create-ephemeral-memory {GRPC_SOCK} {MEM_SIZE}"
        )
        mem_c = extract_cell_id(m_out)
        await start_vmm_on(ha, mem_c, "/run/cladefsd/ma.sock", "/tmp/ma.fifo")
        await vmm_cmd(ha, "/tmp/ma.fifo", "s1", f"store s1 0 32 {seed + 1} asym_mem")
        await vmm_cmd(ha, "/tmp/ma.fifo", "p0", "persist p0")

        # Fire live promote-ephemeral and inject asymmetric partition (bucket -> host-a dropped) +15ms in!
        await host_a.send_input(f"bg prom /bin/cladefsctl --timeout 5 promote-ephemeral --token 1 {mem_c}\n")
        await c.advance(ms=15)
        await c.partition(["bucket"], ["host-a"], symmetric=False)
        print("  injected asymmetric partition (bucket -> host-a dropped) +15ms into live promote!")
        await c.advance(ms=6500)
        await c.heal()
        await c.advance(ms=1000)

        # Whether the live promote succeeded, timed out, or aborted the parked ServeMemory backend:
        # closing/retrying promote-ephemeral MUST cleanly recover with ZERO data loss!
        await host_a.send_input("bg cl echo 'close cl0' > /tmp/ma.fifo\n")
        await c.advance(ms=500)
        pr_rc, pr_out = await ha.run(f"/bin/cladefsctl promote-ephemeral --token 1 {mem_c}", check=False)
        print(f"  post-asym-partition promote-ephemeral retry: rc={pr_rc} ({pr_out.strip()[:120]})")
        assert pr_rc == 0, f"promote retry failed after asymmetric partition: {pr_out}"

        # Re-open ServeMemory, verify all 32 pages, now write 16 more pages and CRASH RustFS mid-Persist!
        await start_vmm_on(ha, mem_c, "/run/cladefsd/ma2.sock", "/tmp/ma2.fifo")
        await vmm_cmd(ha, "/tmp/ma2.fifo", "v1", f"verify v1 0 32 {seed + 1} asym_mem")
        await vmm_cmd(ha, "/tmp/ma2.fifo", "s2", f"store s2 32 16 {seed + 2} during_bucket_crash")

        l_p = len(await host_a.logs())
        await host_a.send_input("bg pers echo 'persist p_bc' > /tmp/ma2.fifo\n")
        await c.advance(ms=40)
        print("  CRASHING RustFS bucket node mid-FromVmm::Persist!")
        await bucket.crash()
        await c.advance(ms=800)
        b_pre = len(await bucket.logs())
        await bucket.restart()
        await bc.wait_for("BUCKET_READY", since_line=b_pre, max_steps=600, step_ms=100)
        await ha.wait_for("VMM_DONE id=p_bc rc=0", since_line=l_p, max_steps=1200, step_ms=100)
        p_bc = extract_vmm_json((await host_a.logs())[l_p:], "p_bc")
        print(f"  FromVmm::Persist survived RustFS crash cleanly: {p_bc}")
        await vmm_cmd(ha, "/tmp/ma2.fifo", "cl2", "close cl2")

        # Sync, take on host-b, verify ALL 48 pages byte-for-byte!
        await ha.run(f"/bin/cladefsctl sync {mem_c}")
        await hb.run(f"/bin/cladefsctl take --kind memory {MEM_SIZE} {mem_c} 2")
        await start_vmm_on(hb, mem_c, "/run/cladefsd/mb.sock", "/tmp/mb.fifo")
        await vmm_cmd(hb, "/tmp/mb.fifo", "vb1", f"verify vb1 0 32 {seed + 1} asym_mem")
        await vmm_cmd(hb, "/tmp/mb.fifo", "vb2", f"verify vb2 32 16 {seed + 2} during_bucket_crash")
        await vmm_cmd(hb, "/tmp/mb.fifo", "clb", "close clb")

        await c.finish(verdict="passed")
        run_id = (c.result or {}).get("id")
        await verify_replay(c, "hunt_memory_promote_asym_abort")
        dt = time.monotonic() - t0
        print(f"  Hunt 16 PASSED in {dt:.1f}s (run_id={run_id})")
        return {"hunt": "memory_promote_asym_abort", "run_id": run_id, "elapsed_s": round(dt, 2)}


# -----------------------------------------------------------------------------
# Hunt 17: Rapid multi-version memory persist + tight eviction + cross-host forks + GC + crash
# -----------------------------------------------------------------------------


async def hunt_memory_persist_eviction_gc(rewind_bin: str, rootfs: str, seed: int) -> dict[str, Any]:
    print(f"\n=== [Hunt 17] Rapid Memory Persist Versions + Tight Eviction + Cross-Host Forks + GC + Crash (seed={seed}) ===")
    t0 = time.monotonic()
    async with Cluster(
        f"cladefs-hunt17-mem-evict-s{seed}",
        seed=seed,
        epoch=1_796_000_000,
        latency_ms=3,
        max_virtual_ms=240_000,
        keyframes=True,
        rewind_bin=rewind_bin,
    ) as c:
        bucket, host_a, host_b = make_peer_cluster_nodes(c, rootfs, enable_peers=True)
        _, ha, hb = await boot_and_wait_ready(c, bucket, host_a, host_b)

        await host_a.set_disk_faults(
            seed=seed + 700,
            torn_write_on_crash_ppm=500_000,
            partial_flush_on_crash_ppm=500_000,
        )
        # Tight memory limit to force constant arena eviction across persists!
        await ha.run("/bin/cladefsctl memory-limit 2097152")
        await hb.run("/bin/cladefsctl memory-limit 2097152")

        _, m_out = await ha.run(f"/bin/cladefsctl create --kind memory {MEM_SIZE}")
        mem_c = extract_cell_id(m_out)
        await start_vmm_on(ha, mem_c, "/run/cladefsd/mv.sock", "/tmp/mv.fifo")

        versions: list[str] = []
        forks: list[tuple[int, str]] = []
        for r in range(8):
            start_pg = (r * 8) % 96
            await vmm_cmd(ha, "/tmp/mv.fifo", f"sr{r}", f"store sr{r} {start_pg} 12 {seed + 100 + r} round_{r}")
            pl = await vmm_cmd(ha, "/tmp/mv.fifo", f"pr{r}", f"persist pr{r}")
            pj = extract_vmm_json(pl, f"pr{r}")
            vhex = f"{int(pj['version']):x}"
            versions.append(vhex)
            await ha.run("/bin/cladefsctl shrink-memory 0")
            if r in (2, 5):
                await ha.run(f"/bin/cladefsctl sync {mem_c}")
                _, fout = await hb.run(f"/bin/cladefsctl fork-version --ephemeral {mem_c} {vhex}")
                forks.append((r, extract_cell_id(fout)))

        # Drop early versions (0, 1, 3, 4) while keeping forked versions (2, 5) alive, run GC!
        drop_list = " ".join(versions[i] for i in (0, 1, 3, 4))
        await ha.run(f"/bin/cladefsctl drop-versions {mem_c} {drop_list}")
        await hb.run("/bin/cladefs-gc s3://cladefs")

        # Start another store+persist and CRASH host-a mid-persist!
        await vmm_cmd(ha, "/tmp/mv.fifo", "sfin", f"store sfin 96 16 {seed + 999} mid_crash")
        await host_a.send_input("bg pcr echo 'persist pcr' > /tmp/mv.fifo\n")
        await c.advance(ms=20)
        await host_a.crash()
        await hb.run("/bin/cladefs-gc s3://cladefs")

        # Verify BOTH forked versions on host-b survived drop-versions + GC + host-a crash!
        for r, fcell in forks:
            start_pg = (r * 8) % 96
            await start_vmm_on(hb, fcell, f"/run/cladefsd/fk_{r}.sock", f"/tmp/fk_{r}.fifo")
            await vmm_cmd(hb, f"/tmp/fk_{r}.fifo", f"vf{r}", f"verify vf{r} {start_pg} 12 {seed + 100 + r} round_{r}")
            await vmm_cmd(hb, f"/tmp/fk_{r}.fifo", f"cf{r}", f"close cf{r}")
        print(f"  verified both cross-host forks {[f for _, f in forks]} after drop-versions + GC + host-a crash!")

        # Restart host-a and verify latest pre-crash durable round (round 7) is 100% intact!
        ha_pre = len(await host_a.logs())
        await host_a.restart()
        await ha.wait_for("HOST_READY node=host-a", since_line=ha_pre, max_steps=600, step_ms=100)
        await start_vmm_on(ha, mem_c, "/run/cladefsd/mv_post.sock", "/tmp/mv_post.fifo")
        await vmm_cmd(ha, "/tmp/mv_post.fifo", "v7", f"verify v7 {(7 * 8) % 96} 12 {seed + 107} round_7")
        await vmm_cmd(ha, "/tmp/mv_post.fifo", "clp", "close clp")
        print("  post-crash primary memory cell verified round 7 intact!")

        await c.finish(verdict="passed")
        run_id = (c.result or {}).get("id")
        dt = time.monotonic() - t0
        print(f"  Hunt 17 PASSED in {dt:.1f}s (run_id={run_id})")
        return {"hunt": "memory_persist_eviction_gc", "run_id": run_id, "elapsed_s": round(dt, 2)}


async def main() -> int:
    ap = argparse.ArgumentParser(description="Tier 4 ServeMemory adversarial bug hunt for cladefs on RewindVM")
    ap.add_argument("--rewind-bin", default=DEFAULT_REWIND_BIN)
    ap.add_argument("--rootfs", default=DEFAULT_ROOTFS)
    ap.add_argument("--seed", type=int, default=400)
    ap.add_argument(
        "--hunts",
        default="live_memory_promote_multihop,live_memory_promote_crash_sweep,memory_promote_asym_abort,memory_persist_eviction_gc",
    )
    args = ap.parse_args()

    dispatch = {
        "live_memory_promote_multihop": hunt_live_memory_promote_multihop,
        "live_memory_promote_crash_sweep": hunt_live_memory_promote_crash_sweep,
        "memory_promote_asym_abort": hunt_memory_promote_asym_abort,
        "memory_persist_eviction_gc": hunt_memory_persist_eviction_gc,
    }
    selected = [h.strip() for h in args.hunts.split(",") if h.strip()]
    results = []
    failed = 0
    for i, name in enumerate(selected):
        if name not in dispatch:
            raise SystemExit(f"unknown hunt {name!r}; expected one of {list(dispatch)}")
        try:
            res = await dispatch[name](args.rewind_bin, args.rootfs, args.seed + i)
            results.append({"status": "passed", **res})
        except Exception as exc:
            failed += 1
            print(f"\n!!! HUNT FAILED [{name}]: {exc}", file=sys.stderr)
            import traceback
            traceback.print_exc()
            results.append({"status": "FAILED", "hunt": name, "error": str(exc)})

    print("\n=== TIER 4 MEMORY BACKEND BUG HUNT SUMMARY ===")
    print(json.dumps(results, indent=2))
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
