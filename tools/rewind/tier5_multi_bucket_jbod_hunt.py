#!/usr/bin/env python3
# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

"""Tier 5 deep adversarial hunts: Multi-Bucket GC/Forks, Multi-Disk JBOD, and KMS/Share Races.

  18. multi_bucket_gc_forks   — Root bucket s3://cladefs + added bucket s3://cladefs-b2,
                                cross-bucket persistent & ephemeral forks, ephemeral promotion
                                into bucket 2, parent deletion in bucket 1, dual-bucket
                                cladefs-gc + RustFS crash mid-GC + torn-write crash.
  19. multi_disk_jbod_drain   — Multi-root JBOD DiskPool (CLADEFSD_ROOTS=/data/d1:/data/d2),
                                live set-disk placement (drain, read_only, dirty-budget, cap),
                                torn-write crash mid-create across JBOD (.staging-* reap),
                                verification across all disks.
  20. unshare_forget_kms      — Share/unshare race vs cross-tenant fork-version + drop-versions
                                + GC, PLUS forget-tenant-keys while an open extent-session is
                                writing, PLUS kms reload + crash recovery.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
import time
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR))

from rewind import Cluster  # type: ignore[import-not-found]
from tier1_sim import (
    BUCKET_SCRIPT,
    DEFAULT_INITRD,
    DEFAULT_KERNEL,
    DEFAULT_REWIND_BIN,
    DEFAULT_ROOTFS,
    HOST_SCRIPT,
    TEST_MASTER_KEY,
    NodeController,
    boot_and_wait_ready,
    extract_cell_id,
    first_system_ca_pem,
    verify_replay,
)
from tier2_bug_hunt import make_peer_cluster_nodes

os.environ.setdefault("REWIND_KERNEL", DEFAULT_KERNEL)
os.environ.setdefault("REWIND_INITRD", DEFAULT_INITRD)


# -----------------------------------------------------------------------------
# Hunt 18: Multi-Bucket (add-bucket) + Cross-Bucket Forks/Promotion + Dual GC + Crash
# -----------------------------------------------------------------------------


async def hunt_multi_bucket_gc_forks(rewind_bin: str, rootfs: str, seed: int) -> dict[str, Any]:
    print(f"\n=== [Hunt 18] Multi-Bucket (add-bucket) + Cross-Bucket Forks/Promote + Dual GC + Crash (seed={seed}) ===")
    t0 = time.monotonic()
    ca_pem = first_system_ca_pem()

    async with Cluster(
        f"cladefs-hunt18-multibucket-s{seed}",
        seed=seed,
        epoch=1_796_000_000,
        latency_ms=4,
        max_virtual_ms=240_000,
        keyframes=True,
        rewind_bin=rewind_bin,
    ) as c:
        bucket = c.add_node(
            "bucket",
            ip="10.0.0.1",
            role="service",
            command=["/bin/sh", "/tmp/bucket.sh"],
            root=rootfs,
            disk_mib=128,
            disk_mount="/data",
            mem_mib=768,
            env={
                "BUCKET_IP": "10.0.0.1",
                "BUCKET_PORT": "9000",
                "BUCKET_NAME": "cladefs",
                "EXTRA_BUCKETS": "cladefs-b2",
                "AWS_ACCESS_KEY_ID": "cladefstest",
                "AWS_SECRET_ACCESS_KEY": "cladefstestsecret",
                "AWS_REGION": "us-east-1",
                "CLADEFS_MASTER_KEY": TEST_MASTER_KEY,
            },
            files={
                "/tmp/bucket.sh": BUCKET_SCRIPT.read_text(),
                "/tmp/ca.pem": ca_pem,
            },
        )
        host_a = c.add_node(
            "host-a",
            ip="10.0.0.2",
            role="driver",
            command=["/bin/sh", "/tmp/host.sh"],
            root=rootfs,
            disk_mib=96,
            disk_mount="/data",
            mem_mib=512,
            env={
                "NODE_NAME": "host-a",
                "CLADEFSD_TOKEN": "1",
                "CLADEFSD_BUCKET": "s3://cladefs",
                "CLADEFSD_EPHEMERAL": "/data/ephemeral",
                "CLADEFS_MASTER_KEY": TEST_MASTER_KEY,
                "AWS_ENDPOINT": "http://10.0.0.1:9000",
                "DAEMON_MEM_BYTES": "67108864",
            },
            files={
                "/tmp/host.sh": HOST_SCRIPT.read_text(),
                "/tmp/ca.pem": ca_pem,
            },
        )
        host_b = c.add_node(
            "host-b",
            ip="10.0.0.3",
            role="service",
            command=["/bin/sh", "/tmp/host.sh"],
            root=rootfs,
            disk_mib=96,
            disk_mount="/data",
            mem_mib=512,
            env={
                "NODE_NAME": "host-b",
                "CLADEFSD_TOKEN": "2",
                "CLADEFSD_BUCKET": "s3://cladefs-b2",
                "CLADEFSD_EPHEMERAL": "/data/ephemeral",
                "CLADEFS_MASTER_KEY": TEST_MASTER_KEY,
                "AWS_ENDPOINT": "http://10.0.0.1:9000",
                "DAEMON_MEM_BYTES": "67108864",
            },
            files={
                "/tmp/host.sh": HOST_SCRIPT.read_text(),
                "/tmp/ca.pem": ca_pem,
            },
        )
        bc, ha, hb = await boot_and_wait_ready(c, bucket, host_a, host_b)
        await host_b.set_disk_faults(
            seed=seed + 1800,
            torn_write_on_crash_ppm=500_000,
            partial_flush_on_crash_ppm=500_000,
        )

        # Verify bucket registry lists BOTH buckets!
        _, b_list = await ha.run("/bin/cladefsctl buckets s3://cladefs")
        print(f"  bucket registry:\n{b_list.strip()}")
        assert "cladefs-b2" in b_list, f"cladefs-b2 missing from bucket registry: {b_list}"

        # host-a (bucket 1) creates C1, writes 10 extents, versions V1, syncs!
        _, c1_out = await ha.run("/bin/cladefsctl create 67108864")
        c1 = extract_cell_id(c1_out)
        await ha.run(
            f"/bin/cladefs-rewind-driver extent-write /run/cladefsd/vms.sock {c1} "
            f"--count 10 --blocks 16 --mode uploaded --seed {seed} --tag b1_base"
        )
        _, v1_out = await ha.run(f"/bin/cladefsctl version {c1}")
        v1 = v1_out.strip().splitlines()[-1].strip()
        await ha.run(f"/bin/cladefsctl sync {c1}")

        # host-b (bucket 2!) forks C1@V1 persistently (C2) AND ephemerally (E2)!
        _, c2_out = await hb.run(f"/bin/cladefsctl fork-version {c1} {v1}")
        c2 = extract_cell_id(c2_out)
        _, e2_out = await hb.run(f"/bin/cladefsctl fork-version --ephemeral {c1} {v1}")
        e2 = extract_cell_id(e2_out)
        print(f"  cross-bucket forks in bucket 2 from {c1}@{v1} (bucket 1): persistent={c2}, ephemeral={e2}")

        # Write 6 own extents into C2 and 6 own extents into E2 in bucket 2!
        await hb.run(
            f"/bin/cladefs-rewind-driver extent-write /run/cladefsd/vms.sock {c2} "
            f"--count 6 --blocks 16 --mode uploaded --seed {seed + 1} --tag b2_pers"
        )
        await hb.run(
            f"/bin/cladefs-rewind-driver extent-write /run/cladefsd/vms.sock {e2} "
            f"--count 6 --blocks 16 --mode uploaded --seed {seed + 2} --tag b2_eph"
        )
        await hb.run(f"/bin/cladefsctl sync {c2}")

        # Delete parent C1 in bucket 1 while BOTH C2 (persistent in b2) & E2 (ephemeral on host-b) reference it!
        await ha.run(f"/bin/cladefsctl delete {c1}")
        print(f"  deleted parent {c1} in bucket 1 while bucket 2 forks {c2} & {e2} remain live!")

        # Run dual-bucket cladefs-gc AND crash RustFS MID-GC!
        await host_a.send_input("bg gc1 /bin/cladefs-gc s3://cladefs\n")
        await host_b.send_input("bg gc2 /bin/cladefs-gc s3://cladefs-b2\n")
        await c.advance(ms=80)
        print("  crashing RustFS mid-dual-bucket-GC!")
        await bucket.crash()
        await c.advance(ms=500)
        b_pre = len(await bucket.logs())
        await bucket.restart()
        await bc.wait_for("BUCKET_READY", since_line=b_pre, max_steps=600, step_ms=100)
        await c.advance(ms=1000)

        # Clean dual-bucket GC passes after RustFS restart!
        await ha.run("/bin/cladefs-gc s3://cladefs")
        await hb.run("/bin/cladefs-gc s3://cladefs-b2")

        # Promote cross-bucket ephemeral E2 into bucket 2!
        _, prom_out = await hb.run(f"/bin/cladefsctl promote-ephemeral --token 2 {e2}")
        print(f"  promoted cross-bucket ephemeral {e2} into bucket 2: {prom_out.strip()}")
        await hb.run(f"/bin/cladefsctl sync {e2}")

        # Evict cache + torn-write crash host-b + re-run dual GC -> verify ALL 16 commits on C2 & E2!
        await hb.run("/bin/cladefsctl shrink-memory 0")
        await host_b.crash()
        hb_pre = len(await host_b.logs())
        await host_b.restart()
        await hb.wait_for("HOST_READY node=host-b", since_line=hb_pre, max_steps=600, step_ms=100)
        await ha.run("/bin/cladefs-gc s3://cladefs")
        await hb.run("/bin/cladefs-gc s3://cladefs-b2")

        _, vc2 = await hb.run(
            f"/bin/cladefs-rewind-driver extent-verify /run/cladefsd/vms.sock {c2} "
            f"--min-commits 16 --max-commits 16 --expect-tag b2_pers"
        )
        _, ve2 = await hb.run(
            f"/bin/cladefs-rewind-driver extent-verify /run/cladefsd/vms.sock {e2} "
            f"--min-commits 16 --max-commits 16 --expect-tag b2_eph"
        )
        print(f"  cross-bucket persistent {c2} intact: {vc2.strip()}")
        print(f"  cross-bucket promoted {e2} intact: {ve2.strip()}")

        await c.finish(verdict="passed")
        run_id = (c.result or {}).get("id")
        dt = time.monotonic() - t0
        print(f"  Hunt 18 PASSED in {dt:.1f}s (run_id={run_id})")
        return {"hunt": "multi_bucket_gc_forks", "run_id": run_id, "elapsed_s": round(dt, 2)}


# -----------------------------------------------------------------------------
# Hunt 19: Multi-Disk JBOD DiskPool + live set-disk drain/read_only/dirty_budget + crash
# -----------------------------------------------------------------------------


async def hunt_multi_disk_jbod_drain(rewind_bin: str, rootfs: str, seed: int) -> dict[str, Any]:
    print(f"\n=== [Hunt 19] Multi-Disk JBOD DiskPool + Live set-disk Drain/ReadOnly + Crash (seed={seed}) ===")
    t0 = time.monotonic()
    ca_pem = first_system_ca_pem()

    async with Cluster(
        f"cladefs-hunt19-jbod-s{seed}",
        seed=seed,
        epoch=1_796_000_000,
        latency_ms=3,
        max_virtual_ms=240_000,
        keyframes=True,
        rewind_bin=rewind_bin,
    ) as c:
        bucket = c.add_node(
            "bucket",
            ip="10.0.0.1",
            role="service",
            command=["/bin/sh", "/tmp/bucket.sh"],
            root=rootfs,
            disk_mib=128,
            disk_mount="/data",
            mem_mib=768,
            env={
                "BUCKET_IP": "10.0.0.1",
                "BUCKET_PORT": "9000",
                "BUCKET_NAME": "cladefs",
                "AWS_ACCESS_KEY_ID": "cladefstest",
                "AWS_SECRET_ACCESS_KEY": "cladefstestsecret",
                "AWS_REGION": "us-east-1",
                "CLADEFS_MASTER_KEY": TEST_MASTER_KEY,
            },
            files={"/tmp/bucket.sh": BUCKET_SCRIPT.read_text(), "/tmp/ca.pem": ca_pem},
        )
        host_a = c.add_node(
            "host-a",
            ip="10.0.0.2",
            role="driver",
            command=["/bin/sh", "/tmp/host.sh"],
            root=rootfs,
            disk_mib=96,
            disk_mount="/data",
            mem_mib=512,
            env={
                "NODE_NAME": "host-a",
                "CLADEFSD_TOKEN": "1",
                "CLADEFSD_BUCKET": "s3://cladefs",
                "CLADEFSD_ROOTS": "/data/d1:/data/d2",
                "CLADEFSD_EPHEMERAL": "/data/ephemeral",
                "CLADEFS_MASTER_KEY": TEST_MASTER_KEY,
                "AWS_ENDPOINT": "http://10.0.0.1:9000",
                "DAEMON_MEM_BYTES": "67108864",
            },
            files={"/tmp/host.sh": HOST_SCRIPT.read_text(), "/tmp/ca.pem": ca_pem},
        )
        host_b = c.add_node(
            "host-b",
            ip="10.0.0.3",
            role="service",
            command=["/bin/sh", "/tmp/host.sh"],
            root=rootfs,
            disk_mib=96,
            disk_mount="/data",
            mem_mib=512,
            env={
                "NODE_NAME": "host-b",
                "CLADEFSD_TOKEN": "2",
                "CLADEFSD_BUCKET": "s3://cladefs",
                "CLADEFS_MASTER_KEY": TEST_MASTER_KEY,
                "AWS_ENDPOINT": "http://10.0.0.1:9000",
                "DAEMON_MEM_BYTES": "67108864",
            },
            files={"/tmp/host.sh": HOST_SCRIPT.read_text(), "/tmp/ca.pem": ca_pem},
        )
        _, ha, hb = await boot_and_wait_ready(c, bucket, host_a, host_b)
        await host_a.set_disk_faults(
            seed=seed + 1900,
            torn_write_on_crash_ppm=500_000,
            partial_flush_on_crash_ppm=500_000,
        )

        # Inspect JBOD DiskPool!
        _, disks_json = await ha.run("/bin/cladefsctl disks --json")
        parsed = json.loads(disks_json)
        disks = parsed.get("disks", parsed) if isinstance(parsed, dict) else parsed
        print(f"  JBOD disks ({len(disks)}): {[d.get('id') for d in disks]}")
        assert len(disks) == 2, f"expected 2 JBOD disks, got {disks}"
        d1_id, d2_id = disks[0]["id"], disks[1]["id"]

        # Create 2 cells, write extents.
        _, c1_out = await ha.run("/bin/cladefsctl create 33554432")
        _, c2_out = await ha.run("/bin/cladefsctl create 33554432")
        c1, c2 = extract_cell_id(c1_out), extract_cell_id(c2_out)
        await ha.run(
            f"/bin/cladefs-rewind-driver extent-write /run/cladefsd/vms.sock {c1} "
            f"--count 6 --blocks 16 --mode uploaded --seed {seed} --tag jbod_c1"
        )
        await ha.run(
            f"/bin/cladefs-rewind-driver extent-write /run/cladefsd/vms.sock {c2} "
            f"--count 6 --blocks 16 --mode uploaded --seed {seed + 1} --tag jbod_c2"
        )

        # Drain d1 + tighten dirty-budget -> new cell c3 MUST land on d2!
        await ha.run(f"/bin/cladefsctl set-disk {d1_id} --placement drain --dirty-budget 131072")
        _, c3_out = await ha.run("/bin/cladefsctl create 33554432")
        c3 = extract_cell_id(c3_out)
        await ha.run(
            f"/bin/cladefs-rewind-driver extent-write /run/cladefsd/vms.sock {c3} "
            f"--count 6 --blocks 16 --mode uploaded --seed {seed + 2} --tag jbod_c3"
        )
        # Existing cells on d1 MUST still accept writes while d1 is draining!
        await ha.run(
            f"/bin/cladefs-rewind-driver extent-write /run/cladefsd/vms.sock {c1} "
            f"--count 4 --blocks 16 --mode uploaded --seed {seed + 3} --tag jbod_c1_drain"
        )

        # Put BOTH disks into read_only -> new create MUST be refused cleanly!
        await ha.run(f"/bin/cladefsctl set-disk {d1_id} --placement read_only")
        await ha.run(f"/bin/cladefsctl set-disk {d2_id} --placement read_only")
        ro_rc, ro_out = await ha.run("/bin/cladefsctl create 33554432", check=False)
        print(f"  create with all JBOD disks read_only: rc={ro_rc} ({ro_out.strip()[:100]})")
        assert ro_rc != 0, f"create succeeded with all disks read_only: {ro_out}"

        # Restore d2 to read_write, fire concurrent creates + writes, and CRASH host-a mid-flight!
        await ha.run(f"/bin/cladefsctl set-disk {d2_id} --placement read_write")
        await host_a.send_input("bg cr4 /bin/cladefsctl create 33554432\n")
        await host_a.send_input(
            f"bg wr2 /bin/cladefs-rewind-driver extent-write /run/cladefsd/vms.sock {c2} "
            f"--count 8 --blocks 16 --mode mixed --seed {seed + 4} --tag jbod_c2_crash\n"
        )
        await c.advance(ms=40)
        await host_a.crash()

        ha_pre = len(await host_a.logs())
        await host_a.restart()
        await ha.wait_for("HOST_READY node=host-a", since_line=ha_pre, max_steps=600, step_ms=100)

        # Verify ALL 3 cells across BOTH JBOD disks survive cleanly!
        _, v1 = await ha.run(
            f"/bin/cladefs-rewind-driver extent-verify /run/cladefsd/vms.sock {c1} "
            f"--min-commits 10 --max-commits 10 --expect-tag jbod_c1_drain"
        )
        _, v2 = await ha.run(
            f"/bin/cladefs-rewind-driver extent-verify /run/cladefsd/vms.sock {c2} "
            f"--min-commits 6 --expect-tag jbod_c2"
        )
        _, v3 = await ha.run(
            f"/bin/cladefs-rewind-driver extent-verify /run/cladefsd/vms.sock {c3} "
            f"--min-commits 6 --max-commits 6 --expect-tag jbod_c3"
        )
        print(f"  post-crash JBOD verify: c1={v1.strip()[:80]} | c2={v2.strip()[:80]} | c3={v3.strip()[:80]}")

        await c.finish(verdict="passed")
        run_id = (c.result or {}).get("id")
        dt = time.monotonic() - t0
        print(f"  Hunt 19 PASSED in {dt:.1f}s (run_id={run_id})")
        return {"hunt": "multi_disk_jbod_drain", "run_id": run_id, "elapsed_s": round(dt, 2)}


# -----------------------------------------------------------------------------
# Hunt 20: Share/Unshare Race + forget-tenant-keys on Open Session + KMS Reload + Crash
# -----------------------------------------------------------------------------


async def hunt_unshare_forget_kms(rewind_bin: str, rootfs: str, seed: int) -> dict[str, Any]:
    print(f"\n=== [Hunt 20] Share/Unshare Races + forget-tenant-keys on Open Session + KMS Reload (seed={seed}) ===")
    t0 = time.monotonic()
    async with Cluster(
        f"cladefs-hunt20-kms-s{seed}",
        seed=seed,
        epoch=1_796_000_000,
        latency_ms=3,
        max_virtual_ms=240_000,
        keyframes=True,
        rewind_bin=rewind_bin,
    ) as c:
        bucket, host_a, host_b = make_peer_cluster_nodes(c, rootfs, enable_peers=True)
        _, ha, hb = await boot_and_wait_ready(c, bucket, host_a, host_b)

        _, t1_a = await ha.run("/bin/cladefsctl grant 1")
        _, t2_b = await hb.run("/bin/cladefsctl grant 2")
        t1_sock = t1_a.strip().splitlines()[-1].strip()
        t2_sock = t2_b.strip().splitlines()[-1].strip()

        # Tenant 1 creates C1, writes 8 extents, makes V1, shares V1.
        _, c1_out = await ha.run("/bin/cladefsctl create --tenant 1 33554432")
        c1 = extract_cell_id(c1_out)
        await ha.run(
            f"/bin/cladefs-rewind-driver extent-write {t1_sock} {c1} "
            f"--count 8 --blocks 16 --mode uploaded --seed {seed} --tag t1_v1"
        )
        _, v1_out = await ha.run(f"/bin/cladefsctl version {c1}")
        v1 = v1_out.strip().splitlines()[-1].strip()
        await ha.run(f"/bin/cladefsctl sync {c1}")
        await ha.run(f"/bin/cladefsctl share {c1} {v1}")

        # Tenant 2 forks C1@V1 before unshare -> succeeds!
        _, c2_out = await hb.run(f"/bin/cladefsctl fork-version --tenant 2 {c1} {v1}")
        c2 = extract_cell_id(c2_out)

        # Unshare V1 -> new cross-tenant fork MUST fail EACCES, while existing fork C2 stays intact!
        await ha.run(f"/bin/cladefsctl unshare {c1} {v1}")
        u_rc, u_out = await hb.run(f"/bin/cladefsctl fork-version --tenant 2 {c1} {v1}", check=False)
        assert u_rc != 0 and "EACCES" in u_out, f"expected EACCES after unshare: rc={u_rc} {u_out}"
        await ha.run(f"/bin/cladefsctl drop-versions {c1} {v1}")
        await hb.run("/bin/cladefs-gc s3://cladefs")
        _, vc2 = await hb.run(
            f"/bin/cladefs-rewind-driver extent-verify {t2_sock} {c2} "
            f"--min-commits 8 --max-commits 8 --expect-tag t1_v1"
        )
        print(f"  existing cross-tenant fork {c2} survived unshare + drop-versions + GC: {vc2.strip()}")

        # Open a live extent-session on Tenant 1 C1, write 4 commits, then call forget-tenant-keys 1!
        await ha.run("rm -f /tmp/h20.fifo && mkfifo /tmp/h20.fifo")
        _, s0 = await ha.start_bg(
            f"/bin/cladefs-rewind-driver extent-session {t1_sock} {c1} /tmp/h20.fifo"
        )
        await ha.wait_for(f"EXTENT_SESSION_READY cell={c1}", since_line=s0)
        l = len(await host_a.logs())
        await ha.run(f"echo 'write pre 4 8 uploaded {seed + 10} pre_forget' > /tmp/h20.fifo")
        await ha.wait_for("SESSION_DONE id=pre rc=0", since_line=l)

        _, fk_out = await ha.run("/bin/cladefsctl forget-tenant-keys 1")
        print(f"  forget-tenant-keys 1 while session open:\n{fk_out.strip()}")

        # Next write on the ALREADY-OPEN session MUST fail (store halted on key forget)!
        l2 = len(await host_a.logs())
        await ha.run(f"echo 'write post 2 8 uploaded {seed + 11} post_forget' > /tmp/h20.fifo")
        await ha.wait_for("SESSION_DONE id=post rc=1", since_line=l2)
        await ha.run("echo 'close cl0' > /tmp/h20.fifo")
        await c.advance(ms=200)

        # kms reload + reopening C1 MUST recover cleanly with all 12 pre-forget commits intact!
        _, kr_out = await ha.run("/bin/cladefsctl kms reload")
        print(f"  kms reload output: {kr_out.strip()!r}")
        _, vc1 = await ha.run(
            f"/bin/cladefs-rewind-driver extent-verify {t1_sock} {c1} "
            f"--min-commits 12 --max-commits 12 --expect-tag pre_forget"
        )
        print(f"  Tenant 1 cell recovered cleanly after forget-tenant-keys + kms reload: {vc1.strip()}")

        await c.finish(verdict="passed")
        run_id = (c.result or {}).get("id")
        await verify_replay(c, "hunt_unshare_forget_kms")
        dt = time.monotonic() - t0
        print(f"  Hunt 20 PASSED in {dt:.1f}s (run_id={run_id})")
        return {"hunt": "unshare_forget_kms", "run_id": run_id, "elapsed_s": round(dt, 2)}


async def main() -> int:
    ap = argparse.ArgumentParser(description="Tier 5 multi-bucket, JBOD, and KMS/share bug hunts")
    ap.add_argument("--rewind-bin", default=DEFAULT_REWIND_BIN)
    ap.add_argument("--rootfs", default=DEFAULT_ROOTFS)
    ap.add_argument("--seed", type=int, default=500)
    ap.add_argument("--hunts", default="multi_bucket_gc_forks,multi_disk_jbod_drain,unshare_forget_kms")
    args = ap.parse_args()

    dispatch = {
        "multi_bucket_gc_forks": hunt_multi_bucket_gc_forks,
        "multi_disk_jbod_drain": hunt_multi_disk_jbod_drain,
        "unshare_forget_kms": hunt_unshare_forget_kms,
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

    print("\n=== TIER 5 MULTI-BUCKET / JBOD / KMS HUNT SUMMARY ===")
    print(json.dumps(results, indent=2))
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
