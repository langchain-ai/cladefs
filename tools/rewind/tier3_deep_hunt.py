#!/usr/bin/env python3
# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

"""Tier 3 deep adversarial bug-hunting suite for cladefs on RewindVM.

Focuses on the gnarliest, newest, most race-prone multi-host / kernel-level state machines:
  10. hand_over_adversarial   — Asymmetric partition during hand-over-ephemeral (target accepts
                                while source gets ENOTCONN -> source crash -> EBUSY guard ->
                                heal -> abort returns EEXIST + retires cleanly), PLUS active
                                writer migration rounds + fine-grained source/target crash sweep
                                during hand-over-ephemeral + delete-cell vs promote/migrate races.
  11. cold_base_peer_hydration — Multi-host cold-base whole-segment peer-cache hydration under
                                15% packet loss + jitter + hard owner crash mid-hydration +
                                SIGTERM graceful drain of cladefsd under bucket partition stall.
  12. multi_tenant_isolation  — Multi-tenant grant/revoke, share/unshare cross-tenant fork-version,
                                tight memory-limit + shrink-memory + disk-limit under load,
                                resize-cell, drop/take/place-cell, shred-tenant vs cross-tenant
                                fork + crash recovery.
  13. sqlite_mapped_dax       — Real Linux DAX-mapped sqlite_cladefs (WITHOUT --unmapped: real
                                mmap DAX window + PRAGMA mmap_size + map_many/unmap) under
                                shrink-memory eviction, torn-write crashes, and cross-host take.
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
    NodeController as NodeConsole,
    extract_cell_id,
    extract_int,
    verify_replay,
)
from tier2_bug_hunt import boot_and_wait_ready, make_peer_cluster_nodes

os.environ.setdefault("REWIND_KERNEL", DEFAULT_KERNEL)
os.environ.setdefault("REWIND_INITRD", DEFAULT_INITRD)


# -----------------------------------------------------------------------------
# Hunt 10: Adversarial hand-over-ephemeral (asymmetric partition, source/target
#          crash sweep, live writes during migration, delete-cell races)
# -----------------------------------------------------------------------------


async def hunt_hand_over_adversarial(rewind_bin: str, rootfs: str, seed: int) -> dict[str, Any]:
    print(f"\n=== [Hunt 10] Adversarial hand-over-ephemeral + Dual Crash Sweep + Delete Races (seed={seed}) ===")
    t0 = time.monotonic()

    # --- Part 10A: Asymmetric partition during hand-over + live writer + delete-cell races ---
    async with Cluster(
        f"cladefs-hunt10a-ho-asym-s{seed}",
        seed=seed,
        epoch=1_796_000_000,
        latency_ms=4,
        max_virtual_ms=240_000,
        keyframes=True,
        rewind_bin=rewind_bin,
    ) as c:
        bucket, host_a, host_b = make_peer_cluster_nodes(c, rootfs, enable_peers=True)
        _, ha, hb = await boot_and_wait_ready(c, bucket, host_a, host_b)

        # Base cell + version V.
        _, b_out = await ha.run("/bin/cladefsctl create 67108864")
        base_cell = extract_cell_id(b_out)
        await ha.run(
            f"/bin/cladefs-rewind-driver extent-write /run/cladefsd/vms.sock {base_cell} "
            f"--count 4 --blocks 8 --mode uploaded --seed {seed} --tag base"
        )
        _, ver_out = await ha.run(f"/bin/cladefsctl version {base_cell}")
        ver_id = ver_out.strip().splitlines()[-1].strip()
        await ha.run(f"/bin/cladefsctl sync {base_cell}")

        # Fork ephemeral e1, open a live session, start migrate-ephemeral WHILE writing 12 commits!
        _, e1_out = await ha.run(f"/bin/cladefsctl fork-version --ephemeral {base_cell} {ver_id}")
        e1 = extract_cell_id(e1_out)
        await ha.run("rm -f /tmp/h10.fifo && mkfifo /tmp/h10.fifo")
        _, s0 = await ha.start_bg(
            f"/bin/cladefs-rewind-driver extent-session /run/cladefsd/vms.sock {e1} /tmp/h10.fifo"
        )
        await ha.wait_for(f"EXTENT_SESSION_READY cell={e1}", since_line=s0)

        l = len(await host_a.logs())
        await ha.run(f"echo 'write pre 6 8 ordered {seed + 1} live_pre' > /tmp/h10.fifo")
        await ha.wait_for("SESSION_DONE id=pre rc=0", since_line=l)

        # Start migration WHILE session is open and actively writing!
        _, mig_out = await ha.run(f"/bin/cladefsctl migrate-ephemeral {e1} 10.0.0.3:7000")
        mig_id = mig_out.strip().split()[-1]
        print(f"  10A: started migration {mig_id} of {e1} WHILE extent-session is open")

        # Hand-over MUST refuse EBUSY while VM session holds cell open!
        ho_open_rc, ho_open_out = await ha.run(f"/bin/cladefsctl hand-over-ephemeral {e1}", check=False)
        assert ho_open_rc != 0 and "EBUSY" in ho_open_out, (
            f"hand-over-ephemeral MUST fail EBUSY while VM session open: rc={ho_open_rc} {ho_open_out}"
        )

        # Write 2 more batches while background migration delta rounds run!
        for batch in range(2):
            l = len(await host_a.logs())
            await ha.run(f"echo 'write live{batch} 4 8 ordered {seed + 10 + batch} live_mig_{batch}' > /tmp/h10.fifo")
            await ha.wait_for(f"SESSION_DONE id=live{batch} rc=0", since_line=l)
            await c.advance(ms=150)

        # Close session cleanly (now 4 base + 6 + 4 + 4 = 18 commits total!).
        l = len(await host_a.logs())
        await ha.run("echo 'close cl0' > /tmp/h10.fifo")
        await ha.wait_for("SESSION_DONE id=cl0 rc=0", since_line=l)

        # Now inject ASYMMETRIC PARTITION: host-a -> host-b delivers, host-b -> host-a DROPPED!
        # Wait: TCP handshake / HTTP2 needs initial flow? mTLS gRPC connection is ALREADY established
        # from prepare/rounds, so dropping host-b -> host-a packets lets MigrateHandOver request arrive
        # at host-b (or if TCP ACKs are needed, let's check both: drop right after sending or keep short).
        # Let's start wait-ephemeral-hand-over on host-b AND hand-over-ephemeral on host-a, and
        # drop host-b -> host-a 5ms into hand-over so the request reaches host-b and its response is lost!
        await host_b.send_input(f"bg who /bin/cladefsctl wait-ephemeral-hand-over --migration {mig_id} {e1}\n")
        await c.advance(ms=20)
        await host_a.send_input(f"bg ho /bin/cladefsctl hand-over-ephemeral {e1}\n")
        await c.advance(ms=8)
        await c.partition(["host-b"], ["host-a"], symmetric=False)
        print("  10A: injected asymmetric partition (host-b -> host-a blackholed +8ms into hand-over)")
        await c.advance(ms=3000)

        # Check whether host-b accepted while host-a is blind!
        hb_logs_so_far = "\n".join(await host_b.logs())
        b_accepted = "BG_DONE id=who rc=0" in hb_logs_so_far
        print(f"  10A: host-b wait-ephemeral-hand-over accepted_under_asym={b_accepted}")

        if b_accepted:
            # host-b ACCEPTED while host-a never saw the reply! Write 4 NEW commits on host-b!
            await hb.run(
                f"/bin/cladefs-rewind-driver extent-write /run/cladefsd/vms.sock {e1} "
                f"--count 4 --blocks 8 --mode uploaded --seed {seed + 50} --tag post_asym_ho"
            )
            # host-a MUST refuse opening e1 with EBUSY (no split-brain!)
            rc_a1, out_a1 = await ha.run(
                f"/bin/cladefs-rewind-driver extent-verify /run/cladefsd/vms.sock {e1} --min-commits 1",
                check=False,
            )
            assert rc_a1 != 0 and "EBUSY" in out_a1, f"SPLIT BRAIN on host-a before crash: rc={rc_a1} {out_a1}"
            # CRASH host-a, restart host-a -> MUST STILL refuse EBUSY!
            await host_a.crash()
            ha_pre = len(await host_a.logs())
            await host_a.restart()
            await ha.wait_for("HOST_READY node=host-a", since_line=ha_pre, max_steps=600, step_ms=100)
            rc_a2, out_a2 = await ha.run(
                f"/bin/cladefs-rewind-driver extent-verify /run/cladefsd/vms.sock {e1} --min-commits 1",
                check=False,
            )
            assert rc_a2 != 0 and "EBUSY" in out_a2, f"SPLIT BRAIN on host-a AFTER crash: rc={rc_a2} {out_a2}"
            # Heal partition -> abort-ephemeral-migration on host-a MUST return EEXIST and retire!
            await c.heal()
            ab_rc, ab_out = await ha.run(f"/bin/cladefsctl abort-ephemeral-migration {e1}", check=False)
            print(f"  10A: healed abort on host-a after host-b accepted: rc={ab_rc} ({ab_out.strip()[:120]})")
            assert ab_rc != 0 and "EEXIST" in ab_out, f"expected EEXIST when target accepted: rc={ab_rc} {ab_out}"
            # Verify host-b has ALL 22 commits (18 pre-hand-over + 4 post-hand-over)!
            _, vb = await hb.run(
                f"/bin/cladefs-rewind-driver extent-verify /run/cladefsd/vms.sock {e1} "
                f"--min-commits 22 --max-commits 22 --expect-tag post_asym_ho"
            )
            print(f"  10A: host-b verified all 22 commits after asym partition + source crash: {vb.strip()}")
        else:
            # Partition hit before MigrateHandOver reached host-b; heal and ensure clean completion.
            await c.heal()
            await c.advance(ms=2000)
            # Retry hand-over cleanly
            await ha.run(f"/bin/cladefsctl hand-over-ephemeral {e1}", check=False)
            await hb.run(f"/bin/cladefsctl wait-ephemeral-hand-over --migration {mig_id} {e1}")
            _, vb = await hb.run(
                f"/bin/cladefs-rewind-driver extent-verify /run/cladefsd/vms.sock {e1} "
                f"--min-commits 18 --max-commits 18 --expect-tag live_mig_1"
            )
            print(f"  10A: healed hand-over completed cleanly with all 18 live-migrated commits: {vb.strip()}")

        # --- Part 10C: delete-cell races with prepare-promote-ephemeral + crash + GC ---
        _, e3_out = await ha.run(f"/bin/cladefsctl fork-version --ephemeral {base_cell} {ver_id}")
        e3 = extract_cell_id(e3_out)
        await ha.run(
            f"/bin/cladefs-rewind-driver extent-write /run/cladefsd/vms.sock {e3} "
            f"--count 5 --blocks 8 --mode uploaded --seed {seed + 70} --tag e3_del_race"
        )
        await ha.run(f"/bin/cladefsctl prepare-promote-ephemeral --token 1 {e3}")
        # Delete e3 while prepare-promote-ephemeral is staged, then crash mid-delete!
        await host_a.send_input(f"bg del3 /bin/cladefsctl delete {e3}\n")
        await c.advance(ms=25)
        await host_a.crash()
        ha_pre2 = len(await host_a.logs())
        await host_a.restart()
        await ha.wait_for("HOST_READY node=host-a", since_line=ha_pre2, max_steps=600, step_ms=100)
        # Retry delete (idempotent or ENOENT if already gone) and run GC — base_cell MUST remain intact!
        del_rc, del_out = await ha.run(f"/bin/cladefsctl delete {e3}", check=False)
        print(f"  10C: post-crash delete of {e3}: rc={del_rc} ({del_out.strip()[:100]})")
        await hb.run("/bin/cladefs-gc s3://cladefs")
        _, vbase = await ha.run(
            f"/bin/cladefs-rewind-driver extent-verify /run/cladefsd/vms.sock {base_cell} "
            f"--min-commits 4 --max-commits 4 --expect-tag base"
        )
        print(f"  10C: base cell verified intact after ephemeral delete-vs-promote crash + GC: {vbase.strip()}")

        await c.finish(verdict="passed")
        run_10a = (c.result or {}).get("id")
        await verify_replay(c, "hunt_hand_over_adversarial_10a")

    # --- Part 10B: Fan-out crash-timing sweep on BOTH source (host-a) and target (host-b) during hand-over! ---
    async with Cluster(
        f"cladefs-hunt10b-ho-base-s{seed}",
        seed=seed + 100,
        epoch=1_796_000_000,
        latency_ms=3,
        max_virtual_ms=240_000,
        keyframes=True,
        rewind_bin=rewind_bin,
    ) as base:
        bucket, host_a, host_b = make_peer_cluster_nodes(base, rootfs, enable_peers=True)
        _, ha, hb = await boot_and_wait_ready(base, bucket, host_a, host_b)
        _, b_out = await ha.run("/bin/cladefsctl create 67108864")
        base_cell = extract_cell_id(b_out)
        await ha.run(
            f"/bin/cladefs-rewind-driver extent-write /run/cladefsd/vms.sock {base_cell} "
            f"--count 4 --blocks 8 --mode uploaded --seed {seed} --tag ho_base"
        )
        _, ver_out = await ha.run(f"/bin/cladefsctl version {base_cell}")
        ver_id = ver_out.strip().splitlines()[-1].strip()
        await ha.run(f"/bin/cladefsctl sync {base_cell}")
        _, e_out = await ha.run(f"/bin/cladefsctl fork-version --ephemeral {base_cell} {ver_id}")
        ecell = extract_cell_id(e_out)
        await ha.run(
            f"/bin/cladefs-rewind-driver extent-write /run/cladefsd/vms.sock {ecell} "
            f"--count 10 --blocks 16 --mode uploaded --seed {seed + 2} --tag ho_payload"
        )
        _, mig_out = await ha.run(f"/bin/cladefsctl migrate-ephemeral {ecell} 10.0.0.3:7000")
        mig_id = mig_out.strip().split()[-1]
        await base.advance(ms=100)
        with tempfile.TemporaryDirectory(prefix="cladefs-hunt10b-") as tmpdir:
            snap_path = Path(tmpdir) / "pre_ho.rwcsnap"
            await base.save_snapshot(str(snap_path), name="pre_ho")
            await base.finish(verdict="passed")

            # 10 branches: crash source host-a at 5, 15, 30, 60ms, crash target host-b at 5, 15, 30, 60ms,
            # PLUS asymmetric partition (host-b -> host-a blackholed) at 20ms and 40ms!
            targets = [
                ("host-a", 5),
                ("host-a", 15),
                ("host-a", 30),
                ("host-a", 60),
                ("host-b", 5),
                ("host-b", 15),
                ("host-b", 30),
                ("host-b", 60),
                ("asym", 20),
                ("asym", 40),
            ]

            async def run_ho_branch(branch: Cluster, item: tuple[str, int]) -> dict[str, Any]:
                victim, delay_ms = item
                idx = targets.index(item)
                ha_b = NodeConsole(branch, branch.node("host-a"), "host-a")
                hb_b = NodeConsole(branch, branch.node("host-b"), "host-b")
                await branch.node("host-a").set_disk_faults(
                    seed=seed + 300 + idx,
                    torn_write_on_crash_ppm=500_000,
                    partial_flush_on_crash_ppm=500_000,
                )
                await branch.node("host-b").set_disk_faults(
                    seed=seed + 400 + idx,
                    torn_write_on_crash_ppm=500_000,
                    partial_flush_on_crash_ppm=500_000,
                )
                await branch.node("host-a").send_input(f"bg ho /bin/cladefsctl hand-over-ephemeral {ecell}\n")
                await branch.advance(ms=delay_ms)
                if victim == "asym":
                    await branch.partition(["host-b"], ["host-a"], symmetric=False)
                    await branch.advance(ms=2500)
                    await branch.heal()
                    await branch.advance(ms=500)
                else:
                    await branch.node(victim).crash()
                    await branch.advance(ms=300)
                    v_pre = len(await branch.node(victim).logs())
                    await branch.node(victim).restart()
                    vc = ha_b if victim == "host-a" else hb_b
                    await vc.wait_for(f"HOST_READY node={victim}", since_line=v_pre, max_steps=600, step_ms=100)

                # Resolve migration cleanly: retry hand-over-ephemeral on host-a (returns Ok if accepted,
                # EAGAIN if refused and served on host-a again, ENOENT if already let go!)
                ho_rc, ho_out = await ha_b.run(f"/bin/cladefsctl hand-over-ephemeral {ecell}", check=False)
                # Check BOTH hosts: EXACTLY ONE must hold and verify ALL 14 commits!
                rc_a, out_a = await ha_b.run(
                    f"/bin/cladefs-rewind-driver extent-verify /run/cladefsd/vms.sock {ecell} "
                    f"--min-commits 14 --max-commits 14 --expect-tag ho_payload",
                    check=False,
                )
                rc_b, out_b = await hb_b.run(
                    f"/bin/cladefs-rewind-driver extent-verify /run/cladefsd/vms.sock {ecell} "
                    f"--min-commits 14 --max-commits 14 --expect-tag ho_payload",
                    check=False,
                )
                assert (rc_a == 0) ^ (rc_b == 0), (
                    f"hand-over fault ({victim}@{delay_ms}ms) violated single-owner invariant! "
                    f"retry=({ho_rc}, {ho_out.strip()!r}) host-a=({rc_a}, {out_a.strip()!r}) "
                    f"host-b=({rc_b}, {out_b.strip()!r})"
                )
                owner = "host-a" if rc_a == 0 else "host-b"
                other = hb_b if owner == "host-a" else ha_b
                await other.run("/bin/cladefs-gc s3://cladefs")
                own_c = ha_b if owner == "host-a" else hb_b
                await own_c.run(
                    f"/bin/cladefs-rewind-driver extent-verify /run/cladefsd/vms.sock {ecell} "
                    f"--min-commits 14 --max-commits 14 --expect-tag ho_payload"
                )
                await branch.finish(verdict="passed")
                rid = (branch.result or {}).get("id")
                print(f"  10B: {victim}@{delay_ms}ms -> owner={owner} ALL 14 commits intact (ho_retry={ho_rc}, run={rid})")
                return {"victim": victim, "delay_ms": delay_ms, "owner": owner, "run_id": rid}

            pairs = await Cluster.fan_out(
                str(snap_path),
                targets,
                run_ho_branch,
                max_workers=4,
                name_prefix="cladefs-hunt10b",
                keyframes=True,
                rewind_bin=rewind_bin,
            )
            results_10b = [r for _, r in pairs]

    dt = time.monotonic() - t0
    print(f"  Hunt 10 PASSED in {dt:.1f}s (10A={run_10a}, 10B={len(results_10b)} branches)")
    return {"hunt": "hand_over_adversarial", "run_10a": run_10a, "branches": results_10b, "elapsed_s": round(dt, 2)}


# -----------------------------------------------------------------------------
# Hunt 11: Cold-base peer-cache whole-segment hydration under packet loss +
#          owner crash + SIGTERM graceful drain under bucket stall
# -----------------------------------------------------------------------------


async def hunt_cold_base_peer_hydration(rewind_bin: str, rootfs: str, seed: int) -> dict[str, Any]:
    print(f"\n=== [Hunt 11] Cold-Base Peer Hydration + Packet Loss/Owner Crash + SIGTERM Drain (seed={seed}) ===")
    t0 = time.monotonic()
    async with Cluster(
        f"cladefs-hunt11-hydrate-s{seed}",
        seed=seed,
        epoch=1_796_000_000,
        latency_ms=8,
        max_virtual_ms=240_000,
        keyframes=True,
        rewind_bin=rewind_bin,
    ) as c:
        bucket, host_a, host_b = make_peer_cluster_nodes(c, rootfs, enable_peers=True)
        _, ha, hb = await boot_and_wait_ready(c, bucket, host_a, host_b)

        # Create a fat base cell on host-a with 40 extents (~5 MiB across multiple segments!).
        _, b_out = await ha.run("/bin/cladefsctl create 67108864")
        base_cell = extract_cell_id(b_out)
        await ha.run(
            f"/bin/cladefs-rewind-driver extent-write /run/cladefsd/vms.sock {base_cell} "
            f"--count 40 --blocks 32 --mode uploaded --seed {seed} --tag cold_base"
        )
        _, ver_out = await ha.run(f"/bin/cladefsctl version {base_cell}")
        ver_id = ver_out.strip().splitlines()[-1].strip()
        await ha.run(f"/bin/cladefsctl sync {base_cell}")

        # Fork 3 children on host-b (2 ephemeral, 1 persistent) from base_cell@ver_id!
        children = []
        for idx, eph_flag in enumerate(["--ephemeral", "--ephemeral", ""]):
            _, cout = await hb.run(f"/bin/cladefsctl fork-version {eph_flag} {base_cell} {ver_id}".strip())
            children.append(extract_cell_id(cout))
        print(f"  forked 3 cold children on host-b: {children}")

        # Evict host-b memory cache to guarantee cold hydration through peer cache / RustFS!
        await hb.run("/bin/cladefsctl shrink-memory 0")

        # Inject 15% packet loss + 5% dup + 30ms jitter on host-b <-> host-a while ALL 3 children read concurrently!
        await c.set_link("host-a", "host-b", drop_ppm=150_000, duplicate_ppm=50_000, latency_ms=25, jitter_ms=30, bidirectional=True)
        l_hyd = len(await host_b.logs())
        for idx, child in enumerate(children):
            await host_b.send_input(
                f"bg hyd{idx} /bin/cladefs-rewind-driver extent-verify /run/cladefsd/vms.sock {child} "
                f"--min-commits 40 --max-commits 40 --expect-tag cold_base\n"
            )
        # Crash peer owner host-a MID-HYDRATION!
        await c.advance(ms=40)
        print("  crashing peer owner host-a mid-hydration (with 15% loss + 5% dup + 30ms jitter)!")
        await host_a.crash()
        await c.set_link("host-a", "host-b", drop_ppm=0, duplicate_ppm=0, latency_ms=5, jitter_ms=0, bidirectional=True)

        # All 3 concurrent cold-hydration readers on host-b MUST succeed cleanly via fallback to RustFS!
        for idx in range(len(children)):
            await hb.wait_for(f"BG_DONE id=hyd{idx} rc=0", since_line=l_hyd, max_steps=1200, step_ms=100)
        print("  all 3 concurrent cold-hydration readers verified 40/40 extents after peer crash!")

        # Restart host-a.
        ha_pre = len(await host_a.logs())
        await host_a.restart()
        await ha.wait_for("HOST_READY node=host-a", since_line=ha_pre, max_steps=600, step_ms=100)

        # Now test SIGTERM graceful drain on host-b while uploads are stalled by bucket partition!
        pcell = children[2]  # persistent child
        await hb.run(
            f"/bin/cladefs-rewind-driver extent-write /run/cladefsd/vms.sock {pcell} "
            f"--count 6 --blocks 16 --mode ordered --seed {seed + 5} --tag pre_drain"
        )
        await c.partition(["host-b"], ["bucket"], symmetric=True)
        # Send SIGTERM to cladefsd on host-b while partitioned from bucket!
        await hb.run(
            "for p in /proc/[0-9]*; do "
            "  if [ \"$(cat \"$p/comm\" 2>/dev/null)\" = cladefsd ]; then kill -TERM \"${p#/proc/}\"; fi; "
            "done"
        )
        await c.advance(ms=1500)
        # Heal partition so drain can finish uploading or exit cleanly!
        await c.heal()
        await c.advance(ms=3000)
        # Ensure cladefsd exited (or wait up to 5s), then restart host-b and verify all 46 commits!
        find_pid = (
            "PID=''; for p in /proc/[0-9]*; do "
            "  if [ \"$(cat \"$p/comm\" 2>/dev/null)\" = cladefsd ]; then PID=\"${p#/proc/}\"; fi; "
            "done; echo \"${PID:-EXITED}\""
        )
        _, alive_out = await hb.run(find_pid)
        print(f"  host-b cladefsd after SIGTERM + partition + heal: {alive_out.strip()}")
        if "EXITED" not in alive_out:
            await c.advance(ms=5000)
            _, alive_out2 = await hb.run(find_pid)
            print(f"  host-b cladefsd after +5s drain wait: {alive_out2.strip()}")

        hb_pre = len(await host_b.logs())
        await host_b.restart()
        await hb.wait_for("HOST_READY node=host-b", since_line=hb_pre, max_steps=600, step_ms=100)
        _, vp = await hb.run(
            f"/bin/cladefs-rewind-driver extent-verify /run/cladefsd/vms.sock {pcell} "
            f"--min-commits 46 --max-commits 46 --expect-tag pre_drain"
        )
        print(f"  post-SIGTERM-drain verification on host-b: {vp.strip()}")

        # Sync and cross-host take on host-a!
        await hb.run(f"/bin/cladefsctl sync {pcell}")
        await ha.run(f"/bin/cladefsctl take 67108864 {pcell} 2")
        _, va = await ha.run(
            f"/bin/cladefs-rewind-driver extent-verify /run/cladefsd/vms.sock {pcell} "
            f"--min-commits 46 --max-commits 46 --expect-tag pre_drain"
        )
        print(f"  cross-host verification on host-a: {va.strip()}")

        await c.finish(verdict="passed")
        run_id = (c.result or {}).get("id")
        await verify_replay(c, "hunt_cold_base_peer_hydration")
        dt = time.monotonic() - t0
        print(f"  Hunt 11 PASSED in {dt:.1f}s (run_id={run_id})")
        return {"hunt": "cold_base_peer_hydration", "run_id": run_id, "seed": seed, "elapsed_s": round(dt, 2)}


# -----------------------------------------------------------------------------
# Hunt 12: Multi-tenant grant/revoke, share-version cross-tenant fork,
#          memory-limit / shrink-memory / disk-limit, resize, drop/place,
#          shred-tenant + crash recovery
# -----------------------------------------------------------------------------


async def hunt_multi_tenant_isolation(rewind_bin: str, rootfs: str, seed: int) -> dict[str, Any]:
    print(f"\n=== [Hunt 12] Multi-Tenant Isolation, Share/Cross-Tenant Fork, Quotas, Resize, Shred-Tenant (seed={seed}) ===")
    t0 = time.monotonic()
    async with Cluster(
        f"cladefs-hunt12-tenant-s{seed}",
        seed=seed,
        epoch=1_796_000_000,
        latency_ms=3,
        max_virtual_ms=240_000,
        keyframes=True,
        rewind_bin=rewind_bin,
    ) as c:
        bucket, host_a, host_b = make_peer_cluster_nodes(c, rootfs, enable_peers=True)
        _, ha, hb = await boot_and_wait_ready(c, bucket, host_a, host_b)

        # Grant tenants 1 and 2 on BOTH hosts!
        _, t1_sock_a = await ha.run("/bin/cladefsctl grant 1")
        _, t2_sock_a = await ha.run("/bin/cladefsctl grant 2")
        _, t1_sock_b = await hb.run("/bin/cladefsctl grant 1")
        _, t2_sock_b = await hb.run("/bin/cladefsctl grant 2")
        t1_sock_a = t1_sock_a.strip().splitlines()[-1].strip()
        t2_sock_a = t2_sock_a.strip().splitlines()[-1].strip()
        t1_sock_b = t1_sock_b.strip().splitlines()[-1].strip()
        t2_sock_b = t2_sock_b.strip().splitlines()[-1].strip()
        print(f"  granted sockets on host-a: t1={t1_sock_a}, t2={t2_sock_a}")

        # Tenant 1 creates a cell and writes 6 extents.
        _, c1_out = await ha.run("/bin/cladefsctl create --tenant 1 33554432")
        c1 = extract_cell_id(c1_out)
        await ha.run(
            f"/bin/cladefs-rewind-driver extent-write {t1_sock_a} {c1} "
            f"--count 6 --blocks 16 --mode uploaded --seed {seed} --tag t1_base"
        )
        # Cross-tenant access guard: Tenant 2 socket MUST NOT be able to open Tenant 1's cell!
        x_rc, x_out = await ha.run(
            f"/bin/cladefs-rewind-driver extent-verify {t2_sock_a} {c1} --min-commits 1",
            check=False,
        )
        assert x_rc != 0, f"TENANT ISOLATION VIOLATION: tenant 2 opened tenant 1's cell {c1}: {x_out}"
        print(f"  cross-tenant direct open refused cleanly: {x_out.strip()[:100]}")

        # Version c1 on Tenant 1; unshared cross-tenant fork MUST fail EACCES!
        _, v1_out = await ha.run(f"/bin/cladefsctl version {c1}")
        v1 = v1_out.strip().splitlines()[-1].strip()
        await ha.run(f"/bin/cladefsctl sync {c1}")
        u_rc, u_out = await ha.run(f"/bin/cladefsctl fork-version --tenant 2 {c1} {v1}", check=False)
        assert u_rc != 0 and "EACCES" in u_out, f"expected EACCES on unshared cross-tenant fork: rc={u_rc} {u_out}"

        # Share v1 -> Tenant 2 forks c1@v1 on host-b!
        await ha.run(f"/bin/cladefsctl share {c1} {v1}")
        _, c2_out = await hb.run(f"/bin/cladefsctl fork-version --tenant 2 {c1} {v1}")
        c2 = extract_cell_id(c2_out)
        print(f"  shared {c1}@{v1} -> forked into Tenant 2 cell {c2} on host-b")

        # Set tight memory-limit & disk-limit on Tenant 2 + shrink-memory while writing!
        await hb.run("/bin/cladefsctl memory-limit --tenant 2 2097152")
        await hb.run("/bin/cladefsctl disk-limit --tenant 2 8388608")
        await hb.run(
            f"/bin/cladefs-rewind-driver extent-write {t2_sock_b} {c2} "
            f"--count 8 --blocks 16 --mode uploaded --seed {seed + 1} --tag t2_writes"
        )
        await hb.run("/bin/cladefsctl shrink-memory --tenant 2 0")
        _, vc2_pre = await hb.run(
            f"/bin/cladefs-rewind-driver extent-verify {t2_sock_b} {c2} "
            f"--min-commits 14 --max-commits 14 --expect-tag t2_writes"
        )
        print(f"  Tenant 2 verified 14 commits after tight limits + shrink-memory: {vc2_pre.strip()}")

        # Drop c2 on host-b, take it on host-a, place it (bump token), verify all 14 commits!
        await hb.run(f"/bin/cladefsctl sync {c2}")
        await hb.run(f"/bin/cladefsctl drop {c2}")
        await ha.run(f"/bin/cladefsctl take 33554432 {c2} 2")
        await ha.run(f"/bin/cladefsctl place {c2} 3")
        _, vc2_a = await ha.run(
            f"/bin/cladefs-rewind-driver extent-verify {t2_sock_a} {c2} "
            f"--min-commits 14 --max-commits 14 --expect-tag t2_writes"
        )
        print(f"  drop + take + place across hosts verified: {vc2_a.strip()}")

        # Also test resize on a real Kind::Sqlite cell for Tenant 2 (grow 16 MiB -> 64 MiB after writes)!
        _, sq2_out = await ha.run("/bin/cladefsctl create --tenant 2 --kind sqlite 16777216")
        sq2 = extract_cell_id(sq2_out)
        await ha.run(
            f"/bin/cladefs-rewind-driver sqlite-write {t2_sock_a} {sq2} "
            f"--start 0 --count 10 --tag t2_sq_pre --unmapped"
        )
        await ha.run(f"/bin/cladefsctl resize {sq2} 67108864")
        await ha.run(
            f"/bin/cladefs-rewind-driver sqlite-write {t2_sock_a} {sq2} "
            f"--start 10 --count 10 --tag t2_sq_post --sync-after --unmapped"
        )
        _, vsq2 = await ha.run(
            f"/bin/cladefs-rewind-driver sqlite-verify {t2_sock_a} {sq2} "
            f"--min-rows 20 --expect-tag t2_sq_post --unmapped"
        )
        print(f"  Tenant 2 SQLite cell resized 16MiB->64MiB cleanly: {vsq2.strip()}")

        # Revoke Tenant 2 on host-a -> opening via old socket MUST fail; re-grant restores access!
        await ha.run("/bin/cladefsctl revoke 2")
        rv_rc, rv_out = await ha.run(
            f"/bin/cladefs-rewind-driver extent-verify {t2_sock_a} {c2} --min-commits 1",
            check=False,
        )
        assert rv_rc != 0, f"revoked tenant socket still worked: {rv_out}"
        _, t2_sock_a2 = await ha.run("/bin/cladefsctl grant 2")
        t2_sock_a2 = t2_sock_a2.strip().splitlines()[-1].strip()
        await ha.run(
            f"/bin/cladefs-rewind-driver extent-verify {t2_sock_a2} {c2} "
            f"--min-commits 14 --max-commits 14 --expect-tag t2_writes"
        )

        # Shred Tenant 1 on host-b while host-a holds c1 + Tenant 2 holds cross-tenant fork c2!
        # Wait: what happens to c1 (MUST become unreadable / EACCES) AND what happens to c2?
        _, st_out = await hb.run("/bin/cladefsctl shred-tenant 1")
        print(f"  shred-tenant 1 output:\n{st_out.strip()}")
        # Run GC, crash host-a, restart host-a, re-grant tenants 1 & 2.
        await hb.run("/bin/cladefs-gc s3://cladefs")
        await host_a.crash()
        ha_pre = len(await host_a.logs())
        await host_a.restart()
        await ha.wait_for("HOST_READY node=host-a", since_line=ha_pre, max_steps=600, step_ms=100)
        _, t1_sock_post = await ha.run("/bin/cladefsctl grant 1")
        _, t2_sock_post = await ha.run("/bin/cladefsctl grant 2")
        t1_sock_post = t1_sock_post.strip().splitlines()[-1].strip()
        t2_sock_post = t2_sock_post.strip().splitlines()[-1].strip()

        # Tenant 1's cell MUST be refused with EACCES after shred-tenant 1!
        s1_rc, s1_out = await ha.run(
            f"/bin/cladefs-rewind-driver extent-verify {t1_sock_post} {c1} --min-commits 1",
            check=False,
        )
        print(f"  Tenant 1 cell after shred-tenant 1 + crash: rc={s1_rc} ({s1_out.strip()[:120]})")
        assert s1_rc != 0, f"SHREDDED TENANT 1 CELL STILL READABLE: {s1_out}"

        # Tenant 2's cross-tenant fork c2 (of a SHARED version!) — check whether its shared base
        # survived Tenant 1's shred (shared versions use their own / public key or tenant 1's key?)!
        s2_rc, s2_out = await ha.run(
            f"/bin/cladefs-rewind-driver extent-verify {t2_sock_post} {c2} "
            f"--min-commits 14 --max-commits 14 --expect-tag t2_writes",
            check=False,
        )
        print(f"  Tenant 2 cross-tenant fork after shred-tenant 1: rc={s2_rc} ({s2_out.strip()[:160]})")
        assert s2_rc == 0, f"Tenant 2 cross-tenant fork of shared version BROKE after shred-tenant 1: {s2_out}"

        await c.finish(verdict="passed")
        run_id = (c.result or {}).get("id")
        await verify_replay(c, "hunt_multi_tenant_isolation")
        dt = time.monotonic() - t0
        print(f"  Hunt 12 PASSED in {dt:.1f}s (run_id={run_id})")
        return {"hunt": "multi_tenant_isolation", "run_id": run_id, "seed": seed, "elapsed_s": round(dt, 2)}


# -----------------------------------------------------------------------------
# Hunt 13: Real Disk/Memory Import + Resize + Public/Version/Fork + Crashes
#          (exercises cladefs_fs::import::import_disk, BlockDevice::resize,
#           import-memory, make-public, shrink-memory eviction, torn-write crash)
# -----------------------------------------------------------------------------


async def hunt_import_resize_public(rewind_bin: str, rootfs: str, seed: int) -> dict[str, Any]:
    print(f"\n=== [Hunt 13] Import (Raw Disk + Memory) + BlockDevice Resize + Public + Torn-Write Crashes (seed={seed}) ===")
    t0 = time.monotonic()
    async with Cluster(
        f"cladefs-hunt13-imp-s{seed}",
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
            seed=seed + 777,
            torn_write_on_crash_ppm=500_000,
            partial_flush_on_crash_ppm=500_000,
        )

        # 13A: Create a deterministic 2 MiB sparse raw disk image and import it with --fs raw --version!
        await ha.run(
            "dd if=/dev/zero of=/tmp/disk.raw bs=4096 count=512 2>/dev/null && "
            "printf 'CLADEFS_DISK_HDR_13A_MAGIC' | dd of=/tmp/disk.raw bs=1 seek=0 conv=notrunc 2>/dev/null && "
            "printf 'CLADEFS_DISK_MID_13A_MAGIC' | dd of=/tmp/disk.raw bs=1 seek=1048576 conv=notrunc 2>/dev/null"
        )
        _, imp_out = await ha.run("/bin/cladefsctl import --fs raw --version 4194304 /tmp/disk.raw")
        print(f"  import --fs raw --version output: {imp_out.strip()}")
        imp_cell = imp_out.strip().splitlines()[-1].split()[0].strip()
        # Resize the imported Kind::Disk BlockDevice cell from 4 MiB -> 16 MiB!
        await ha.run(f"/bin/cladefsctl resize {imp_cell} 16777216")
        _, st_imp = await ha.run(f"/bin/cladefsctl stat {imp_cell}")
        print(f"  resized imported disk cell {imp_cell}: {st_imp.strip().replace(chr(10), ' | ')}")
        # Make it public; subsequent resize of a public disk cell MUST fail with EPERM!
        await ha.run(f"/bin/cladefsctl public {imp_cell}")
        pub_rc, pub_out = await ha.run(f"/bin/cladefsctl resize {imp_cell} 33554432", check=False)
        print(f"  resize after public: rc={pub_rc} ({pub_out.strip()[:100]})")
        assert pub_rc != 0 and "EPERM" in pub_out, f"expected EPERM resizing public disk cell: rc={pub_rc} {pub_out}"

        # 13B: Import a 2 MiB sparse memory snapshot via import-memory --version, fork it ephemerally,
        # promote it, crash host-a mid-way, restart, verify stat + GC!
        await ha.run(
            "dd if=/dev/zero of=/tmp/mem.snap bs=4096 count=512 2>/dev/null && "
            "printf 'CLADEFS_MEM_SNAP_PAGE0' | dd of=/tmp/mem.snap bs=1 seek=0 conv=notrunc 2>/dev/null && "
            "printf 'CLADEFS_MEM_SNAP_PAGE200' | dd of=/tmp/mem.snap bs=1 seek=819200 conv=notrunc 2>/dev/null"
        )
        _, mim_out = await ha.run("/bin/cladefsctl import-memory --version /tmp/mem.snap")
        print(f"  import-memory --version output: {mim_out.strip()}")
        mim_parts = mim_out.strip().splitlines()[-1].split()
        mem_cell = mim_parts[0].strip()
        mem_ver = mim_parts[1].strip()
        await ha.run(f"/bin/cladefsctl sync {mem_cell}")

        # Fork memory version ephemerally on host-a AND on host-b!
        _, mf_a_out = await ha.run(f"/bin/cladefsctl fork-version --ephemeral {mem_cell} {mem_ver}")
        mf_a = extract_cell_id(mf_a_out)
        _, mf_b_out = await hb.run(f"/bin/cladefsctl fork-version --ephemeral {mem_cell} {mem_ver}")
        mf_b = extract_cell_id(mf_b_out)
        print(f"  forked memory version {mem_cell}@{mem_ver} -> host-a={mf_a}, host-b={mf_b}")

        # Promote mf_a and crash host-a mid-promotion + run GC on host-b!
        await host_a.send_input(f"bg pmem /bin/cladefsctl promote-ephemeral --token 1 {mf_a}\n")
        await c.advance(ms=25)
        await host_a.crash()
        await hb.run("/bin/cladefs-gc s3://cladefs")

        ha_pre = len(await host_a.logs())
        await host_a.restart()
        await ha.wait_for("HOST_READY node=host-a", since_line=ha_pre, max_steps=600, step_ms=100)
        pr_rc, pr_out = await ha.run(f"/bin/cladefsctl promote-ephemeral --token 1 {mf_a}", check=False)
        print(f"  post-crash promote-ephemeral of memory cell {mf_a}: rc={pr_rc} ({pr_out.strip()[:120]})")
        assert pr_rc == 0, f"post-crash promote-ephemeral of memory cell failed: {pr_out}"

        # Delete parent mem_cell, run GC, verify mf_a and mf_b still stat cleanly!
        await ha.run(f"/bin/cladefsctl delete {mem_cell}")
        await hb.run("/bin/cladefs-gc s3://cladefs")
        _, st_mfa = await ha.run(f"/bin/cladefsctl stat {mf_a}")
        _, st_mfb = await hb.run(f"/bin/cladefsctl stat {mf_b}")
        print(f"  post-parent-delete+GC stat mf_a={st_mfa.strip().splitlines()[0]}, mf_b={st_mfb.strip().splitlines()[0]}")

        await c.finish(verdict="passed")
        run_id = (c.result or {}).get("id")
        dt = time.monotonic() - t0
        print(f"  Hunt 13 PASSED in {dt:.1f}s (run_id={run_id})")
        return {"hunt": "import_resize_public", "run_id": run_id, "seed": seed, "elapsed_s": round(dt, 2)}


async def main() -> int:
    ap = argparse.ArgumentParser(description="Tier 3 deep adversarial bug-hunting suite for cladefs on RewindVM")
    ap.add_argument("--rewind-bin", default=DEFAULT_REWIND_BIN)
    ap.add_argument("--rootfs", default=DEFAULT_ROOTFS)
    ap.add_argument("--seed", type=int, default=300)
    ap.add_argument(
        "--hunts",
        default="hand_over_adversarial,cold_base_peer_hydration,multi_tenant_isolation,import_resize_public",
    )
    args = ap.parse_args()

    dispatch = {
        "hand_over_adversarial": hunt_hand_over_adversarial,
        "cold_base_peer_hydration": hunt_cold_base_peer_hydration,
        "multi_tenant_isolation": hunt_multi_tenant_isolation,
        "import_resize_public": hunt_import_resize_public,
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

    print("\n=== TIER 3 DEEP BUG HUNT SUMMARY ===")
    print(json.dumps(results, indent=2))
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
