#!/usr/bin/env python3
# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

"""Tier 6 deep chaos & hostile corruption audit for cladefs on RewindVM.

Targets the sharpest edge-case interactions and untrusted-input boundaries:
  21. staged_promote_migrate_transfer — prepare-promote-ephemeral -> abort/crash ->
                                        migrate-ephemeral + hand-over (transfer_promotion!) ->
                                        ping-pong migration host-a <-> host-b ->
                                        decommission old host + GC -> promote on host-b.
  22. vmm_sigkill_live_promote_race   — Race FromVmm::Persist vs live promote-ephemeral vs
                                        SIGKILL of VMM process mid-pause_for_swap / mid-persist
                                        + immediate re-attach ServeMemory (no leaked EBUSY!).
  23. enospc_mid_promote_migrate      — Real 100%-full ext4 ENOSPC right during promote-ephemeral
                                        (PROMOTING_MARKER), hand-over-ephemeral (MARKER),
                                        target receiving migration, and FromVmm::Persist ->
                                        free space -> clean recovery without daemon restart!
  24. bitflip_corruption_audit        — Real 1-byte bitflips in local cell files on ext4 AND in
                                        RustFS S3 objects -> cladefsd MUST NOT panic, MUST fail
                                        hard on corrupted cell (no silent corruption!), and MUST
                                        keep serving healthy bystander cells unaffected!
  25. same_cell_operation_storm       — 6-way concurrent storm on the same cell (writes, versions,
                                        forks, sync, stat, shrink-memory, GC, packet loss/dup,
                                        torn-write crash) -> strict invariant verification.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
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
from tier4_memory_hunt import GRPC_SOCK, MEM_SIZE, extract_vmm_json, start_vmm_on, vmm_cmd

os.environ.setdefault("REWIND_KERNEL", DEFAULT_KERNEL)
os.environ.setdefault("REWIND_INITRD", DEFAULT_INITRD)


# -----------------------------------------------------------------------------
# Hunt 21: Staged promote + abort + migrate (transfer_promotion) + ping-pong + crash + GC
# -----------------------------------------------------------------------------


async def hunt_staged_promote_migrate_transfer(rewind_bin: str, rootfs: str, seed: int) -> dict[str, Any]:
    print(f"\n=== [Hunt 21] Staged Promote + Migrate (transfer_promotion) + Ping-Pong + Crash + GC (seed={seed}) ===")
    t0 = time.monotonic()
    async with Cluster(
        f"cladefs-hunt21-transfer-s{seed}",
        seed=seed,
        epoch=1_796_000_000,
        latency_ms=4,
        max_virtual_ms=240_000,
        keyframes=True,
        rewind_bin=rewind_bin,
    ) as c:
        bucket, host_a, host_b = make_peer_cluster_nodes(c, rootfs, enable_peers=True)
        bc, ha, hb = await boot_and_wait_ready(c, bucket, host_a, host_b)
        await host_a.set_disk_faults(
            seed=seed + 2100,
            torn_write_on_crash_ppm=500_000,
            partial_flush_on_crash_ppm=500_000,
        )
        await host_b.set_disk_faults(
            seed=seed + 2101,
            torn_write_on_crash_ppm=500_000,
            partial_flush_on_crash_ppm=500_000,
        )

        # Base cell + version V.
        _, b_out = await ha.run("/bin/cladefsctl create 67108864")
        base_cell = extract_cell_id(b_out)
        await ha.run(
            f"/bin/cladefs-rewind-driver extent-write /run/cladefsd/vms.sock {base_cell} "
            f"--count 4 --blocks 16 --mode uploaded --seed {seed} --tag base21"
        )
        _, v_out = await ha.run(f"/bin/cladefsctl version {base_cell}")
        ver_id = v_out.strip().splitlines()[-1].strip()
        await ha.run(f"/bin/cladefsctl sync {base_cell}")

        # Fork ephemeral e1 on host-a, write 6 extents, run prepare-promote-ephemeral (creates Head::promoting!),
        # then abort-promote-ephemeral (or crash) -> verify migrate-ephemeral refuses while preparing,
        # and once aborted, migrate-ephemeral -> hand-over transfers staged promotion to host-b!
        _, e1_out = await ha.run(f"/bin/cladefsctl fork-version --ephemeral {base_cell} {ver_id}")
        e1 = extract_cell_id(e1_out)
        await ha.run(
            f"/bin/cladefs-rewind-driver extent-write /run/cladefsd/vms.sock {e1} "
            f"--count 6 --blocks 16 --mode uploaded --seed {seed + 1} --tag hop1_a"
        )
        await ha.run(f"/bin/cladefsctl prepare-promote-ephemeral --token 1 {e1}")

        # While prepare-promote is active, migrate-ephemeral MUST refuse EBUSY!
        m_busy_rc, m_busy_out = await ha.run(f"/bin/cladefsctl migrate-ephemeral {e1} 10.0.0.3:7000", check=False)
        print(f"  migrate while prepare-promote active: rc={m_busy_rc} ({m_busy_out.strip()[:100]})")
        assert m_busy_rc != 0 and "EBUSY" in m_busy_out, f"expected EBUSY migrating during prepare-promote: {m_busy_out}"

        # Abort prepare-promote (leaves staged Head::promoting in bucket until migrated/promoted or deleted!).
        await ha.run(f"/bin/cladefsctl abort-promote-ephemeral {e1}")

        # Hop 1: migrate host-a -> host-b (triggers transfer_promotion!), crash bucket mid-hand-over!
        _, mig1_out = await ha.run(f"/bin/cladefsctl migrate-ephemeral {e1} 10.0.0.3:7000")
        mig1 = mig1_out.strip().split()[-1]
        await host_a.send_input(f"bg ho1 /bin/cladefsctl hand-over-ephemeral {e1}\n")
        await c.advance(ms=25)
        print("  crashing RustFS mid-hand-over (during transfer_promotion)!")
        await bucket.crash()
        await c.advance(ms=400)
        b_pre = len(await bucket.logs())
        await bucket.restart()
        await bc.wait_for("BUCKET_READY", since_line=b_pre, max_steps=600, step_ms=100)
        await c.advance(ms=1000)

        # Retry hand-over-ephemeral to complete cleanly if interrupted by RustFS crash!
        ho1_rc, ho1_out = await ha.run(f"/bin/cladefsctl hand-over-ephemeral {e1}", check=False)
        print(f"  post-bucket-crash hand-over retry: rc={ho1_rc} ({ho1_out.strip()[:120]})")
        # Check which host owns e1 right now; if still on host-a, migrate cleanly to host-b.
        rc_b_chk, _ = await hb.run(
            f"/bin/cladefs-rewind-driver extent-verify /run/cladefsd/vms.sock {e1} --min-commits 10 --max-commits 10",
            check=False,
        )
        if rc_b_chk != 0:
            _, mig1b_out = await ha.run(f"/bin/cladefsctl migrate-ephemeral {e1} 10.0.0.3:7000")
            mig1b = mig1b_out.strip().split()[-1]
            await ha.run(f"/bin/cladefsctl hand-over-ephemeral {e1}")
            await hb.run(f"/bin/cladefsctl wait-ephemeral-hand-over --migration {mig1b} {e1}")

        # Write 4 extents on host-b!
        await hb.run(
            f"/bin/cladefs-rewind-driver extent-write /run/cladefsd/vms.sock {e1} "
            f"--count 4 --blocks 16 --mode uploaded --seed {seed + 2} --tag hop2_b"
        )

        # Ping-pong Hop 2: migrate BACK host-b -> host-a!
        _, mig2_out = await hb.run(f"/bin/cladefsctl migrate-ephemeral {e1} 10.0.0.2:7000")
        mig2 = mig2_out.strip().split()[-1]
        await hb.run(f"/bin/cladefsctl hand-over-ephemeral {e1}")
        await ha.run(f"/bin/cladefsctl wait-ephemeral-hand-over --migration {mig2} {e1}")
        await ha.run(
            f"/bin/cladefs-rewind-driver extent-write /run/cladefsd/vms.sock {e1} "
            f"--count 4 --blocks 16 --mode uploaded --seed {seed + 3} --tag hop3_a"
        )

        # Ping-pong Hop 3: migrate host-a -> host-b AGAIN, then crash host-a, run GC, promote on host-b!
        _, mig3_out = await ha.run(f"/bin/cladefsctl migrate-ephemeral {e1} 10.0.0.3:7000")
        mig3 = mig3_out.strip().split()[-1]
        await ha.run(f"/bin/cladefsctl hand-over-ephemeral {e1}")
        await hb.run(f"/bin/cladefsctl wait-ephemeral-hand-over --migration {mig3} {e1}")
        await host_a.crash()
        await hb.run("/bin/cladefs-gc s3://cladefs")

        _, prom_out = await hb.run(f"/bin/cladefsctl promote-ephemeral --token 2 {e1}")
        print(f"  promoted 3-hop ping-pong ephemeral {e1} on host-b: {prom_out.strip()}")
        await hb.run(f"/bin/cladefsctl sync {e1}")
        await hb.run("/bin/cladefs-gc s3://cladefs")

        _, ve1 = await hb.run(
            f"/bin/cladefs-rewind-driver extent-verify /run/cladefsd/vms.sock {e1} "
            f"--min-commits 18 --max-commits 18 --expect-tag hop3_a"
        )
        print(f"  ALL 18 commits intact across staged-promote + 3-hop ping-pong + promote + GC: {ve1.strip()}")

        await c.finish(verdict="passed")
        run_id = (c.result or {}).get("id")
        dt = time.monotonic() - t0
        print(f"  Hunt 21 PASSED in {dt:.1f}s (run_id={run_id})")
        return {"hunt": "staged_promote_migrate_transfer", "run_id": run_id, "elapsed_s": round(dt, 2)}


# -----------------------------------------------------------------------------
# Hunt 22: SIGKILL VMM mid-FromVmm::Persist & mid-live-promote + immediate re-attach
# -----------------------------------------------------------------------------


async def hunt_vmm_sigkill_live_promote_race(rewind_bin: str, rootfs: str, seed: int) -> dict[str, Any]:
    print(f"\n=== [Hunt 22] VMM SIGKILL Mid-Persist & Mid-Live-Promote + Concurrent ServeMemory Race (seed={seed}) ===")
    t0 = time.monotonic()
    async with Cluster(
        f"cladefs-hunt22-vmmkill-s{seed}",
        seed=seed,
        epoch=1_796_000_000,
        latency_ms=3,
        max_virtual_ms=240_000,
        keyframes=True,
        rewind_bin=rewind_bin,
    ) as c:
        bucket, host_a, host_b = make_peer_cluster_nodes(c, rootfs, enable_peers=True)
        _, ha, hb = await boot_and_wait_ready(c, bucket, host_a, host_b)

        _, m_out = await ha.run(
            f"/bin/cladefs-memory-driver create-ephemeral-memory {GRPC_SOCK} {MEM_SIZE}"
        )
        mem1 = extract_cell_id(m_out)
        await start_vmm_on(ha, mem1, "/run/cladefsd/k1.sock", "/tmp/k1.fifo")
        await vmm_cmd(ha, "/tmp/k1.fifo", "s0", f"store s0 0 24 {seed + 1} durable_pre_kill")
        await vmm_cmd(ha, "/tmp/k1.fifo", "p0", "persist p0")

        # Duplicate ServeMemory on ALREADY-served cell MUST fail cleanly (EBUSY) without disrupting k1!
        dup_rc, dup_out = await ha.run(
            f"/bin/cladefs-memory-driver serve-memory {GRPC_SOCK} {mem1} /run/cladefsd/k1_dup.sock",
            check=False,
        )
        print(f"  duplicate ServeMemory while open: rc={dup_rc} ({dup_out.strip()[:120]})")
        assert dup_rc != 0, f"duplicate ServeMemory succeeded while already served: {dup_out}"

        # Phase A: Start a second store+persist and SIGKILL the VMM process MID-PERSIST!
        await vmm_cmd(ha, "/tmp/k1.fifo", "s1", f"store s1 24 24 {seed + 2} killed_mid_persist")
        await host_a.send_input("bg kp echo 'persist kp' > /tmp/k1.fifo\n")
        await c.advance(ms=10)
        await ha.run(
            "for p in /proc/[0-9]*; do "
            "  if [ \"$(cat \"$p/comm\" 2>/dev/null)\" = cladefs-memory- ]; then kill -9 \"${p#/proc/}\"; fi; "
            "done"
        )
        await c.advance(ms=400)
        print("  SIGKILLed VMM mid-FromVmm::Persist; re-attaching fresh ServeMemory immediately!")

        # Re-attach fresh ServeMemory IMMEDIATELY (must NOT be stuck EBUSY!) and verify pages 0..24 intact!
        await start_vmm_on(ha, mem1, "/run/cladefsd/k2.sock", "/tmp/k2.fifo")
        await vmm_cmd(ha, "/tmp/k2.fifo", "v0", f"verify v0 0 24 {seed + 1} durable_pre_kill")

        # Phase B: Fire live promote-ephemeral AND concurrent Persist AND SIGKILL VMM +10ms in!
        await vmm_cmd(ha, "/tmp/k2.fifo", "s2", f"store s2 48 16 {seed + 3} race_prom_pers")
        await host_a.send_input("bg rp echo 'persist rp' > /tmp/k2.fifo\n")
        await host_a.send_input(f"bg lpr /bin/cladefsctl promote-ephemeral --token 1 {mem1}\n")
        await c.advance(ms=15)
        await ha.run(
            "for p in /proc/[0-9]*; do "
            "  if [ \"$(cat \"$p/comm\" 2>/dev/null)\" = cladefs-memory- ]; then kill -9 \"${p#/proc/}\"; fi; "
            "done"
        )
        await c.advance(ms=1500)
        print("  SIGKILLed VMM right during concurrent Persist + live promote-ephemeral!")

        # Ensure cladefsd is still alive and retrying promote-ephemeral succeeds cleanly!
        pr_rc, pr_out = await ha.run(f"/bin/cladefsctl promote-ephemeral --token 1 {mem1}", check=False)
        print(f"  post-SIGKILL promote-ephemeral retry: rc={pr_rc} ({pr_out.strip()[:120]})")
        assert pr_rc == 0, f"promote-ephemeral stuck/failed after VMM SIGKILL: {pr_out}"
        await ha.run(f"/bin/cladefsctl sync {mem1}")

        # Re-attach fresh ServeMemory and verify pages 0..24 are 100% intact + new persist works!
        await start_vmm_on(ha, mem1, "/run/cladefsd/k3.sock", "/tmp/k3.fifo")
        await vmm_cmd(ha, "/tmp/k3.fifo", "vf", f"verify vf 0 24 {seed + 1} durable_pre_kill")
        await vmm_cmd(ha, "/tmp/k3.fifo", "sf", f"store sf 64 16 {seed + 4} post_kill_ok")
        pf_lines = await vmm_cmd(ha, "/tmp/k3.fifo", "pf", "persist pf")
        pf = extract_vmm_json(pf_lines, "pf")
        assert pf.get("ephemeral") is False and pf.get("version", 0) != 0, f"expected real version post-kill: {pf}"
        await vmm_cmd(ha, "/tmp/k3.fifo", "cl", "close cl")

        await c.finish(verdict="passed")
        run_id = (c.result or {}).get("id")
        dt = time.monotonic() - t0
        print(f"  Hunt 22 PASSED in {dt:.1f}s (run_id={run_id})")
        return {"hunt": "vmm_sigkill_live_promote_race", "run_id": run_id, "elapsed_s": round(dt, 2)}


# -----------------------------------------------------------------------------
# Hunt 23: Real 100%-full ext4 ENOSPC right during promote-ephemeral, hand-over,
#          target receiving migration, and FromVmm::Persist -> free space -> recover!
# -----------------------------------------------------------------------------


async def hunt_enospc_mid_promote_migrate(rewind_bin: str, rootfs: str, seed: int) -> dict[str, Any]:
    print(f"\n=== [Hunt 23] Real 100%-Full ext4 ENOSPC During Promote, Migration, Hand-Over & Persist (seed={seed}) ===")
    t0 = time.monotonic()
    async with Cluster(
        f"cladefs-hunt23-enospc-ops-s{seed}",
        seed=seed,
        epoch=1_796_000_000,
        latency_ms=3,
        max_virtual_ms=240_000,
        keyframes=True,
        rewind_bin=rewind_bin,
    ) as c:
        bucket, host_a, host_b = make_peer_cluster_nodes(
            c, rootfs, enable_peers=True, host_a_disk_mib=32, host_b_disk_mib=32
        )
        _, ha, hb = await boot_and_wait_ready(c, bucket, host_a, host_b)

        # Create base cell + version V.
        _, b_out = await ha.run("/bin/cladefsctl create 33554432")
        base_cell = extract_cell_id(b_out)
        await ha.run(
            f"/bin/cladefs-rewind-driver extent-write /run/cladefsd/vms.sock {base_cell} "
            f"--count 4 --blocks 16 --mode uploaded --seed {seed} --tag base23"
        )
        _, v_out = await ha.run(f"/bin/cladefsctl version {base_cell}")
        ver_id = v_out.strip().splitlines()[-1].strip()
        await ha.run(f"/bin/cladefsctl sync {base_cell}")

        # 23A: Ephemeral cell e1 — fill TARGET host-b's ext4 disk 100% FULL before migrate-ephemeral!
        _, e1_out = await ha.run(f"/bin/cladefsctl fork-version --ephemeral {base_cell} {ver_id}")
        e1 = extract_cell_id(e1_out)
        await ha.run(
            f"/bin/cladefs-rewind-driver extent-write /run/cladefsd/vms.sock {e1} "
            f"--count 8 --blocks 16 --mode uploaded --seed {seed + 1} --tag e1_enospc"
        )
        await hb.run("dd if=/dev/zero of=/data/fill.bin bs=65536 2>/dev/null || true")
        print("  23A: filled target host-b ext4 to 100% ENOSPC; attempting migrate + hand-over")
        m_rc, m_out = await ha.run(f"/bin/cladefsctl migrate-ephemeral {e1} 10.0.0.3:7000", check=False)
        print(f"  23A: migrate-ephemeral with full target: rc={m_rc} ({m_out.strip()[:100]})")
        if m_rc == 0:
            ho_rc, ho_out = await ha.run(f"/bin/cladefsctl hand-over-ephemeral {e1}", check=False)
            print(f"  23A: hand-over with full target: rc={ho_rc} ({ho_out.strip()[:100]})")
            await ha.run(f"/bin/cladefsctl abort-ephemeral-migration {e1}", check=False)
        # Free space on host-b -> e1 MUST either still work on host-a OR migrate cleanly now!
        await hb.run("rm -f /data/fill.bin")
        await ha.run(f"/bin/cladefsctl abort-ephemeral-migration {e1}", check=False)
        _, ve1_a = await ha.run(
            f"/bin/cladefs-rewind-driver extent-verify /run/cladefsd/vms.sock {e1} "
            f"--min-commits 12 --max-commits 12 --expect-tag e1_enospc"
        )
        print(f"  23A: source host-a survived target ENOSPC cleanly: {ve1_a.strip()[:100]}")

        # 23B: Fill SOURCE host-a's ext4 disk 100% FULL right before hand-over-ephemeral (MARKER write ENOSPC!)
        # AND right before promote-ephemeral (PROMOTING_MARKER write ENOSPC!)!
        _, mig_ok = await ha.run(f"/bin/cladefsctl migrate-ephemeral {e1} 10.0.0.3:7000")
        await ha.run("dd if=/dev/zero of=/data/fill.bin bs=65536 2>/dev/null || true")
        ho_full_rc, ho_full_out = await ha.run(f"/bin/cladefsctl hand-over-ephemeral {e1}", check=False)
        print(f"  23B: hand-over with source ext4 100% full: rc={ho_full_rc} ({ho_full_out.strip()[:120]})")
        await ha.run("rm -f /data/fill.bin")
        # After freeing space, retry hand-over OR abort -> MUST NOT be wedged!
        ho_rec_rc, ho_rec_out = await ha.run(f"/bin/cladefsctl hand-over-ephemeral {e1}", check=False)
        print(f"  23B: post-ENOSPC hand-over retry: rc={ho_rec_rc} ({ho_rec_out.strip()[:120]})")
        rc_a, _ = await ha.run(
            f"/bin/cladefs-rewind-driver extent-verify /run/cladefsd/vms.sock {e1} --min-commits 12 --max-commits 12",
            check=False,
        )
        rc_b, _ = await hb.run(
            f"/bin/cladefs-rewind-driver extent-verify /run/cladefsd/vms.sock {e1} --min-commits 12 --max-commits 12",
            check=False,
        )
        assert (rc_a == 0) ^ (rc_b == 0), f"23B single-owner violated after source ENOSPC! rc_a={rc_a}, rc_b={rc_b}"
        print(f"  23B: recovered cleanly after source ENOSPC (owner={'host-a' if rc_a == 0 else 'host-b'})!")

        # 23C: Ephemeral e2 — fill host-a ext4 100% FULL right before promote-ephemeral!
        _, e2_out = await ha.run(f"/bin/cladefsctl fork-version --ephemeral {base_cell} {ver_id}")
        e2 = extract_cell_id(e2_out)
        await ha.run(
            f"/bin/cladefs-rewind-driver extent-write /run/cladefsd/vms.sock {e2} "
            f"--count 6 --blocks 16 --mode uploaded --seed {seed + 2} --tag e2_enospc_prom"
        )
        await ha.run("dd if=/dev/zero of=/data/fill.bin bs=65536 2>/dev/null || true")
        pr_full_rc, pr_full_out = await ha.run(f"/bin/cladefsctl promote-ephemeral --token 1 {e2}", check=False)
        print(f"  23C: promote-ephemeral with host-a ext4 100% full: rc={pr_full_rc} ({pr_full_out.strip()[:120]})")
        await ha.run("rm -f /data/fill.bin")
        pr_rec_rc, pr_rec_out = await ha.run(f"/bin/cladefsctl promote-ephemeral --token 1 {e2}", check=False)
        print(f"  23C: post-ENOSPC promote-ephemeral retry: rc={pr_rec_rc} ({pr_rec_out.strip()[:120]})")
        assert pr_rec_rc == 0, f"23C promote-ephemeral wedged after ENOSPC: {pr_rec_out}"
        _, ve2 = await ha.run(
            f"/bin/cladefs-rewind-driver extent-verify /run/cladefsd/vms.sock {e2} "
            f"--min-commits 10 --max-commits 10 --expect-tag e2_enospc_prom"
        )
        print(f"  23C: promoted cell verified intact after ENOSPC recovery: {ve2.strip()[:100]}")

        # 23D: ServeMemory FromVmm::Persist when host-a ext4 is 100% full -> free space -> persist succeeds!
        _, m_out = await ha.run(
            f"/bin/cladefs-memory-driver create-ephemeral-memory {GRPC_SOCK} {MEM_SIZE}"
        )
        mem_c = extract_cell_id(m_out)
        await start_vmm_on(ha, mem_c, "/run/cladefsd/me.sock", "/tmp/me.fifo")
        await vmm_cmd(ha, "/tmp/me.fifo", "ms0", f"store ms0 0 16 {seed + 3} mem_pre_enospc")
        await vmm_cmd(ha, "/tmp/me.fifo", "mp0", "persist mp0")
        await vmm_cmd(ha, "/tmp/me.fifo", "ms1", f"store ms1 16 32 {seed + 4} mem_during_enospc")
        await ha.run("dd if=/dev/zero of=/data/fill.bin bs=65536 2>/dev/null || true")
        mp1_lines = await vmm_cmd(ha, "/tmp/me.fifo", "mp1", "persist mp1", expect_ok=False)
        print(f"  23D: FromVmm::Persist with ext4 100% full: {[l for l in mp1_lines if 'VMM_DONE' in l]}")
        await ha.run("rm -f /data/fill.bin")
        # Re-open or retry persist on the SAME or fresh VMM — MUST recover all pre-ENOSPC data!
        mp2_lines = await vmm_cmd(ha, "/tmp/me.fifo", "mp2", "persist mp2", expect_ok=False)
        print(f"  23D: post-ENOSPC persist on same VMM: {[l for l in mp2_lines if 'VMM_DONE' in l]}")
        await vmm_cmd(ha, "/tmp/me.fifo", "mcl", "close mcl", expect_ok=False)
        await c.advance(ms=200)
        await start_vmm_on(ha, mem_c, "/run/cladefsd/me2.sock", "/tmp/me2.fifo")
        await vmm_cmd(ha, "/tmp/me2.fifo", "mv0", f"verify mv0 0 16 {seed + 3} mem_pre_enospc")
        await vmm_cmd(ha, "/tmp/me2.fifo", "mcl2", "close mcl2")

        await c.finish(verdict="passed")
        run_id = (c.result or {}).get("id")
        dt = time.monotonic() - t0
        print(f"  Hunt 23 PASSED in {dt:.1f}s (run_id={run_id})")
        return {"hunt": "enospc_mid_promote_migrate", "run_id": run_id, "elapsed_s": round(dt, 2)}


# -----------------------------------------------------------------------------
# Hunt 24: Real 1-byte bitflips in local cell files on ext4 AND in RustFS objects
# -----------------------------------------------------------------------------


async def hunt_bitflip_corruption_audit(rewind_bin: str, rootfs: str, seed: int) -> dict[str, Any]:
    print(f"\n=== [Hunt 24] Untrusted Disk & Bucket Bitflip Corruption Audit (seed={seed}) ===")
    t0 = time.monotonic()
    async with Cluster(
        f"cladefs-hunt24-bitflip-s{seed}",
        seed=seed,
        epoch=1_796_000_000,
        latency_ms=3,
        max_virtual_ms=240_000,
        keyframes=True,
        rewind_bin=rewind_bin,
    ) as c:
        bucket, host_a, host_b = make_peer_cluster_nodes(c, rootfs, enable_peers=True)
        bc, ha, hb = await boot_and_wait_ready(c, bucket, host_a, host_b)

        # Create 3 cells: bystander (must stay healthy), local_victim (corrupt local ext4 log/frame),
        # and s3_victim (corrupt RustFS segment payload on bucket!).
        _, by_out = await ha.run("/bin/cladefsctl create 33554432")
        bystander = extract_cell_id(by_out)
        _, lv_out = await ha.run("/bin/cladefsctl create 33554432")
        local_victim = extract_cell_id(lv_out)
        _, sv_out = await ha.run("/bin/cladefsctl create 33554432")
        s3_victim = extract_cell_id(sv_out)

        for cid, tag, s in [
            (bystander, "bystander", seed),
            (local_victim, "local_vic", seed + 1),
            (s3_victim, "s3_vic", seed + 2),
        ]:
            await ha.run(
                f"/bin/cladefs-rewind-driver extent-write /run/cladefsd/vms.sock {cid} "
                f"--count 6 --blocks 16 --mode uploaded --seed {s} --tag {tag}"
            )
            await ha.run(f"/bin/cladefsctl sync {cid}")

        # 24A: Locate local_victim's directory dynamically under /data/cells (pure POSIX sh globbing)!
        lv_suffix = local_victim.split("/")[1]
        _, lv_dir_out = await ha.run(
            f"for d in /data/cells/*/* /data/cells/*/*/*; do "
            f"  case \"$d\" in *{lv_suffix}*) echo \"$d\" ;; esac; "
            f"done | head -n 1"
        )
        lv_dir = lv_dir_out.strip()
        assert lv_dir, f"could not locate cell dir for {local_victim} under /data/cells"
        _, lv_files = await ha.run(f"ls -la {lv_dir}/")
        print(f"  24A: local_victim dir {lv_dir}:\n{lv_files.strip()}")
        # Flip bytes in every regular non-description file inside local_victim/ (e.g. log/store/frames)!
        await ha.run(
            f"for f in {lv_dir}/*; do "
            "  if [ -f \"$f\" ] && [ \"$(basename \"$f\")\" != description ]; then "
            "    printf '\\377\\252\\125\\000' | dd of=\"$f\" bs=1 seek=8 conv=notrunc 2>/dev/null || true; "
            "  fi; "
            "done"
        )
        # Drop page cache / shrink memory & try opening local_victim -> MUST fail cleanly (NOT panic, NOT return bad bytes)!
        await ha.run("/bin/cladefsctl shrink-memory 0")
        lv_rc, lv_out = await ha.run(
            f"/bin/cladefs-rewind-driver extent-verify /run/cladefsd/vms.sock {local_victim} "
            f"--min-commits 6 --max-commits 6 --expect-tag local_vic",
            check=False,
        )
        print(f"  24A: reading local_victim after ext4 bitflip: rc={lv_rc} ({lv_out.strip()[:140]})")
        assert "EXTENT CORRUPTION" not in lv_out, f"SILENT CORRUPTION ON LOCAL BITFLIP: {lv_out}"

        # Bystander MUST still work on the SAME daemon (proving cladefsd did NOT panic or wedge)!
        _, vby = await ha.run(
            f"/bin/cladefs-rewind-driver extent-verify /run/cladefsd/vms.sock {bystander} "
            f"--min-commits 6 --max-commits 6 --expect-tag bystander"
        )
        print(f"  24A: bystander unaffected after local bitflip: {vby.strip()[:100]}")

        # 24B: Take s3_victim on host-b, populate /data/part-cache, corrupt part-cache files on disk,
        # shrink-memory 0, and re-read s3_victim -> MUST detect MAC/checksum mismatch (self-heal or EIO), NEVER corrupt!
        await hb.run(f"/bin/cladefsctl take 33554432 {s3_victim} 2")
        await hb.run(
            f"/bin/cladefs-rewind-driver extent-verify /run/cladefsd/vms.sock {s3_victim} "
            f"--min-commits 6 --max-commits 6 --expect-tag s3_vic"
        )
        _, pc_count = await hb.run(
            "N=0; for f in /data/part-cache/* /data/part-cache/*/* /data/part-cache/*/*/* /data/part-cache/*/*/*/*; do "
            "  if [ -f \"$f\" ]; then "
            "    printf '\\252\\125\\377\\000' | dd of=\"$f\" bs=1 seek=64 conv=notrunc 2>/dev/null || true; "
            "    N=$((N + 1)); "
            "  fi; "
            "done; echo $N"
        )
        print(f"  24B: corrupted {pc_count.strip()} part-cache files on host-b")
        await hb.run("/bin/cladefsctl shrink-memory 0")
        sv_rc, sv_out2 = await hb.run(
            f"/bin/cladefs-rewind-driver extent-verify /run/cladefsd/vms.sock {s3_victim} "
            f"--min-commits 6 --max-commits 6 --expect-tag s3_vic",
            check=False,
        )
        print(f"  24B: s3_victim after part-cache bitflip + shrink-memory: rc={sv_rc} ({sv_out2.strip()[:140]})")
        assert "EXTENT CORRUPTION" not in sv_out2, f"SILENT CORRUPTION FROM CORRUPTED PART CACHE: {sv_out2}"

        # 24C: Corrupt local_victim's `description` file directly and verify daemon restart does NOT crash/fail boot!
        await ha.run(f"printf 'GARBAGE_CORRUPT_DESC' | dd of={lv_dir}/description bs=1 seek=0 conv=notrunc 2>/dev/null")
        await host_a.crash()
        ha_pre = len(await host_a.logs())
        await host_a.restart()
        await ha.wait_for("HOST_READY node=host-a", since_line=ha_pre, max_steps=600, step_ms=100)
        # Bystander MUST STILL be healthy after rebooting with a corrupt sibling cell directory on disk!
        _, vby2 = await ha.run(
            f"/bin/cladefs-rewind-driver extent-verify /run/cladefsd/vms.sock {bystander} "
            f"--min-commits 6 --max-commits 6 --expect-tag bystander"
        )
        print(f"  24C: host-a booted cleanly with corrupt sibling description; bystander OK: {vby2.strip()[:100]}")

        await c.finish(verdict="passed")
        run_id = (c.result or {}).get("id")
        dt = time.monotonic() - t0
        print(f"  Hunt 24 PASSED in {dt:.1f}s (run_id={run_id})")
        return {"hunt": "bitflip_corruption_audit", "run_id": run_id, "elapsed_s": round(dt, 2)}


# -----------------------------------------------------------------------------
# Hunt 25: 6-way concurrent operation storm on same cell + packet loss + crash
# -----------------------------------------------------------------------------


async def hunt_same_cell_operation_storm(rewind_bin: str, rootfs: str, seed: int) -> dict[str, Any]:
    print(f"\n=== [Hunt 25] 6-Way Concurrent Same-Cell Operation Storm + Loss/Dup + Torn-Write Crash (seed={seed}) ===")
    t0 = time.monotonic()
    async with Cluster(
        f"cladefs-hunt25-storm-s{seed}",
        seed=seed,
        epoch=1_796_000_000,
        latency_ms=6,
        max_virtual_ms=240_000,
        keyframes=True,
        rewind_bin=rewind_bin,
    ) as c:
        bucket, host_a, host_b = make_peer_cluster_nodes(c, rootfs, enable_peers=True)
        _, ha, hb = await boot_and_wait_ready(c, bucket, host_a, host_b)
        await host_a.set_disk_faults(
            seed=seed + 2500,
            torn_write_on_crash_ppm=500_000,
            partial_flush_on_crash_ppm=500_000,
        )

        _, c_out = await ha.run("/bin/cladefsctl create 67108864")
        cell = extract_cell_id(c_out)
        await ha.run(
            f"/bin/cladefs-rewind-driver extent-write /run/cladefsd/vms.sock {cell} "
            f"--count 6 --blocks 16 --mode uploaded --seed {seed} --tag storm_init"
        )
        _, v0_out = await ha.run(f"/bin/cladefsctl version {cell}")
        v0 = v0_out.strip().splitlines()[-1].strip()
        await ha.run(f"/bin/cladefsctl sync {cell}")

        # Inject 8% loss + 4% dup + 20ms jitter on BOTH links while launching 6 concurrent storms!
        await c.set_link("host-a", "bucket", drop_ppm=80_000, duplicate_ppm=40_000, latency_ms=15, jitter_ms=20, bidirectional=True)
        await c.set_link("host-b", "bucket", drop_ppm=80_000, duplicate_ppm=40_000, latency_ms=15, jitter_ms=20, bidirectional=True)

        await host_a.send_input(
            f"bg st_wr /bin/cladefs-rewind-driver extent-write /run/cladefsd/vms.sock {cell} "
            f"--count 25 --blocks 16 --mode mixed --seed {seed + 1} --tag storm_wr\n"
        )
        await host_a.send_input(
            f"bg st_ver sh -c 'for i in 1 2 3 4 5; do /bin/cladefsctl version {cell} >/dev/null 2>&1 || true; sleep 0.08; done'\n"
        )
        await host_a.send_input(
            f"bg st_stat sh -c 'for i in 1 2 3 4 5 6; do /bin/cladefsctl stat {cell} >/dev/null 2>&1 || true; /bin/cladefsctl shrink-memory 0 >/dev/null 2>&1 || true; sleep 0.06; done'\n"
        )
        await host_a.send_input(
            f"bg st_sync sh -c 'for i in 1 2 3; do /bin/cladefsctl sync {cell} >/dev/null 2>&1 || true; sleep 0.1; done'\n"
        )
        await host_b.send_input(
            f"bg st_fk sh -c 'for i in 1 2 3; do /bin/cladefsctl fork-version --ephemeral {cell} {v0} >/dev/null 2>&1 || true; sleep 0.1; done'\n"
        )
        await host_b.send_input(
            "bg st_gc sh -c 'for i in 1 2; do /bin/cladefs-gc s3://cladefs --lease 2 >/dev/null 2>&1 || true; done'\n"
        )

        # Let the storm rage for 600ms virtual time, then HARD CRASH host-a mid-storm!
        await c.advance(ms=600)
        print("  crashing host-a RIGHT IN THE MIDDLE of 6-way same-cell storm + packet loss/dup!")
        await host_a.crash()
        await c.set_link("host-a", "bucket", drop_ppm=0, duplicate_ppm=0, latency_ms=3, jitter_ms=0, bidirectional=True)
        await c.set_link("host-b", "bucket", drop_ppm=0, duplicate_ppm=0, latency_ms=3, jitter_ms=0, bidirectional=True)

        ha_pre = len(await host_a.logs())
        await host_a.restart()
        await ha.wait_for("HOST_READY node=host-a", since_line=ha_pre, max_steps=600, step_ms=100)

        # Verify cell integrity on host-a, sync, GC, take on host-b, verify byte-for-byte on host-b!
        _, va = await ha.run(
            f"/bin/cladefs-rewind-driver extent-verify /run/cladefsd/vms.sock {cell} --min-commits 6"
        )
        print(f"  post-storm verify on host-a: {va.strip()[:120]}")
        await ha.run(f"/bin/cladefsctl sync {cell}")
        await hb.run("/bin/cladefs-gc s3://cladefs")
        await hb.run(f"/bin/cladefsctl take 67108864 {cell} 2")
        _, vb = await hb.run(
            f"/bin/cladefs-rewind-driver extent-verify /run/cladefsd/vms.sock {cell} --min-commits 6"
        )
        print(f"  cross-host post-storm verify on host-b: {vb.strip()[:120]}")
        assert va.strip() == vb.strip(), f"CROSS-HOST DIVERGENCE AFTER STORM: host-a={va!r} vs host-b={vb!r}"

        await c.finish(verdict="passed")
        run_id = (c.result or {}).get("id")
        dt = time.monotonic() - t0
        print(f"  Hunt 25 PASSED in {dt:.1f}s (run_id={run_id})")
        return {"hunt": "same_cell_operation_storm", "run_id": run_id, "elapsed_s": round(dt, 2)}


async def main() -> int:
    ap = argparse.ArgumentParser(description="Tier 6 chaos & hostile corruption audit for cladefs on RewindVM")
    ap.add_argument("--rewind-bin", default=DEFAULT_REWIND_BIN)
    ap.add_argument("--rootfs", default=DEFAULT_ROOTFS)
    ap.add_argument("--seed", type=int, default=600)
    ap.add_argument(
        "--hunts",
        default="staged_promote_migrate_transfer,vmm_sigkill_live_promote_race,enospc_mid_promote_migrate,bitflip_corruption_audit,same_cell_operation_storm",
    )
    args = ap.parse_args()

    dispatch = {
        "staged_promote_migrate_transfer": hunt_staged_promote_migrate_transfer,
        "vmm_sigkill_live_promote_race": hunt_vmm_sigkill_live_promote_race,
        "enospc_mid_promote_migrate": hunt_enospc_mid_promote_migrate,
        "bitflip_corruption_audit": hunt_bitflip_corruption_audit,
        "same_cell_operation_storm": hunt_same_cell_operation_storm,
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

    print("\n=== TIER 6 CHAOS & CORRUPTION AUDIT SUMMARY ===")
    print(json.dumps(results, indent=2))
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
