#!/usr/bin/env python3
# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

"""Tier 2 adversarial bug-hunting suite for cladefs on RewindVM.

Targets the highest-yield real-kernel / real-ext4 / real-S3 / multi-host fault surfaces:
  1. torn_crash_chain       Torn writes + partial flushes on crash + 3x chained
                            crash-during-recovery on bucket cells, ephemeral cells
                            (local checkpoints), and SQLite cells.
  2. real_ext4_enospc_eio   Real kernel ext4 ENOSPC (disk filled behind cladefsd)
                            recovery WITHOUT daemon restart + transient virtio-blk
                            EIO isolation across cells.
  3. asymmetric_bucket      Asymmetric partitions (PUT reaches RustFS, response
                            dropped) + hard RustFS crash/restart mid-upload & mid-GC.
  4. ephemeral_mig_promote  Multi-host mTLS peers + live ephemeral migration with
                            target crash mid-migration + crash mid-ephemeral-promotion.
  5. gc_adversarial         Racing cladefs-gc passes (with SIGKILL mid-lease) under
                            60s clock skew against active versions, forks, ephemeral
                            refs, and parent cell deletion.
  6. nemesis_sweep          Multi-seed randomized fault sweep branched from a warm
                            snapshot with torn writes, partitions, bucket crashes,
                            clock steps, and concurrent GC.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import random
import re
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(Path(__file__).resolve().parent))

from tier1_sim import (  # noqa: E402
    BUCKET_SCRIPT,
    DEFAULT_INITRD,
    DEFAULT_KERNEL,
    DEFAULT_REWIND_BIN,
    DEFAULT_ROOTFS,
    HOST_SCRIPT,
    TEST_MASTER_KEY,
    Cluster,
    NodeController,
    boot_and_wait_ready,
    extract_cell_id,
    extract_int,
    first_system_ca_pem,
    make_cluster_nodes,
    verify_replay,
)

PEER_TLS_DIR = REPO_ROOT / "crates" / "cladefs" / "tests" / "peer-tls"


def peer_tls_files() -> dict[str, str]:
    return {
        "/tmp/peer-tls/ca.crt": (PEER_TLS_DIR / "ca.crt").read_text(),
        "/tmp/peer-tls/peer.crt": (PEER_TLS_DIR / "peer.crt").read_text(),
        "/tmp/peer-tls/peer.key": (PEER_TLS_DIR / "peer.key").read_text(),
    }


def make_peer_cluster_nodes(
    c: Cluster,
    rootfs: str,
    *,
    host_a_disk_mib: int = 64,
    host_b_disk_mib: int = 64,
    bucket_disk_mib: int = 128,
    host_a_skew_ms: int = 0,
    host_b_skew_ms: int = 0,
    enable_peers: bool = True,
    host_a_extra_env: dict[str, str] | None = None,
    host_b_extra_env: dict[str, str] | None = None,
):
    bucket_text = BUCKET_SCRIPT.read_text()
    host_text = HOST_SCRIPT.read_text()
    ca_pem = first_system_ca_pem()
    tls = peer_tls_files() if enable_peers else {}

    bucket = c.add_node(
        "bucket",
        ["/bin/sh", "/tmp/bucket.sh"],
        role="service",
        ip="10.0.0.1",
        root=rootfs,
        mem_mib=512,
        disk_mib=bucket_disk_mib,
        disk_mount="/data",
        env={
            "BUCKET_IP": "10.0.0.1",
            "BUCKET_PORT": "9000",
            "BUCKET_NAME": "cladefs",
            "AWS_ACCESS_KEY_ID": "cladefstest",
            "AWS_SECRET_ACCESS_KEY": "cladefstestsecret",
            "AWS_REGION": "us-east-1",
            "AWS_ALLOW_HTTP": "true",
            "SSL_CERT_FILE": "/tmp/ca.pem",
            "CLADEFS_MASTER_KEY": TEST_MASTER_KEY,
        },
        files={"/tmp/bucket.sh": bucket_text, "/tmp/ca.pem": ca_pem},
    )

    common = {
        "CLADEFSD_BUCKET": "s3://cladefs",
        "CLADEFS_MASTER_KEY": TEST_MASTER_KEY,
        "AWS_ENDPOINT": "http://10.0.0.1:9000",
        "AWS_ACCESS_KEY_ID": "cladefstest",
        "AWS_SECRET_ACCESS_KEY": "cladefstestsecret",
        "AWS_REGION": "us-east-1",
        "AWS_ALLOW_HTTP": "true",
        "SSL_CERT_FILE": "/tmp/ca.pem",
        "DAEMON_MEM_BYTES": "67108864",
        "CLADEFSD_EPHEMERAL": "/data/ephemeral",
        "CLADEFSD_EPHEMERAL_CELLS": "/data/cells",
    }
    env_a = dict(common, NODE_NAME="host-a", CLADEFSD_TOKEN="1")
    env_b = dict(common, NODE_NAME="host-b", CLADEFSD_TOKEN="2")
    if enable_peers:
        env_a.update(
            {
                "CLADEFSD_PEER_ADDRESS": "10.0.0.2:7000",
                "CLADEFSD_PEERS": "10.0.0.2:7000,10.0.0.3:7000",
                "CLADEFSD_PEER_TLS": "/tmp/peer-tls",
            }
        )
        env_b.update(
            {
                "CLADEFSD_PEER_ADDRESS": "10.0.0.3:7000",
                "CLADEFSD_PEERS": "10.0.0.2:7000,10.0.0.3:7000",
                "CLADEFSD_PEER_TLS": "/tmp/peer-tls",
            }
        )
    if host_a_extra_env:
        env_a.update(host_a_extra_env)
    if host_b_extra_env:
        env_b.update(host_b_extra_env)

    files_host = {"/tmp/host.sh": host_text, "/tmp/ca.pem": ca_pem, **tls}
    host_a = c.add_node(
        "host-a",
        ["/bin/sh", "/tmp/host.sh"],
        role="driver",
        ip="10.0.0.2",
        root=rootfs,
        mem_mib=384,
        disk_mib=host_a_disk_mib,
        disk_mount="/data",
        clock_skew_ms=host_a_skew_ms,
        env=env_a,
        files=files_host,
    )
    host_b = c.add_node(
        "host-b",
        ["/bin/sh", "/tmp/host.sh"],
        role="service",
        ip="10.0.0.3",
        root=rootfs,
        mem_mib=384,
        disk_mib=host_b_disk_mib,
        disk_mount="/data",
        clock_skew_ms=host_b_skew_ms,
        env=env_b,
        files=files_host,
    )
    return bucket, host_a, host_b


# -----------------------------------------------------------------------------
# Hunt 1: Torn writes + partial flushes + 3x chained crash-during-recovery
# -----------------------------------------------------------------------------


async def hunt_torn_crash_chain(rewind_bin: str, rootfs: str, seed: int) -> dict[str, Any]:
    print(f"\n=== [Hunt 1] Torn Writes + Partial Flushes + 3x Crash-During-Recovery (seed={seed}) ===")
    t0 = time.monotonic()
    async with Cluster(
        f"cladefs-hunt-tornchain-s{seed}",
        seed=seed,
        epoch=1_733_000_000,
        latency_ms=2,
        max_virtual_ms=240_000,
        keyframes=True,
        rewind_bin=rewind_bin,
    ) as c:
        bucket, host_a, host_b = make_peer_cluster_nodes(c, rootfs, enable_peers=False)
        _, ha, hb = await boot_and_wait_ready(c, bucket, host_a, host_b)

        # Arm aggressive crash-time disk faults on host-a: 50% torn sectors + 50% partial flushes!
        await host_a.set_disk_faults(
            seed=seed,
            torn_write_on_crash_ppm=500_000,
            partial_flush_on_crash_ppm=500_000,
        )

        # Create regular cell C, version V, ephemeral child E, and SQLite cell S.
        _, c_out = await ha.run("/bin/cladefsctl create 67108864")
        cell_c = extract_cell_id(c_out)
        await ha.run(
            f"/bin/cladefs-rewind-driver extent-write /run/cladefsd/vms.sock {cell_c} "
            f"--count 4 --blocks 8 --mode uploaded --seed {seed} --tag c_base"
        )
        _, ver_out = await ha.run(f"/bin/cladefsctl version {cell_c}")
        ver_id = ver_out.strip().splitlines()[-1].strip()
        await ha.run(f"/bin/cladefsctl sync {cell_c}")

        _, e_out = await ha.run(f"/bin/cladefsctl fork-version --ephemeral {cell_c} {ver_id}")
        cell_e = extract_cell_id(e_out)

        _, s_out = await ha.run("/bin/cladefsctl create --kind sqlite 33554432")
        cell_s = extract_cell_id(s_out)
        print(f"  cells: regular={cell_c}, version={ver_id}, ephemeral={cell_e}, sqlite={cell_s}")

        # Open persistent sessions on C, E, S.
        await ha.run("rm -f /tmp/c.fifo /tmp/e.fifo /tmp/s.fifo && mkfifo /tmp/c.fifo /tmp/e.fifo /tmp/s.fifo")
        _, c0 = await ha.start_bg(f"/bin/cladefs-rewind-driver extent-session /run/cladefsd/vms.sock {cell_c} /tmp/c.fifo")
        await ha.wait_for(f"EXTENT_SESSION_READY cell={cell_c}", since_line=c0)
        _, e0 = await ha.start_bg(f"/bin/cladefs-rewind-driver extent-session /run/cladefsd/vms.sock {cell_e} /tmp/e.fifo")
        await ha.wait_for(f"EXTENT_SESSION_READY cell={cell_e}", since_line=e0)
        _, s0 = await ha.start_bg(f"/bin/cladefs-rewind-driver sqlite-session /run/cladefsd/vms.sock {cell_s} /tmp/s.fifo --unmapped")
        await ha.wait_for(f"SQLITE_SESSION_READY cell={cell_s}", since_line=s0)

        # Write durable Local/Uploaded commits to E (ephemeral: commit(Uploaded) == Local!) and S.
        l = len(await host_a.logs())
        await ha.run(f"echo 'write e1 6 8 uploaded {seed + 1} e_local1' > /tmp/e.fifo")
        await ha.wait_for("SESSION_DONE id=e1 rc=0", since_line=l)
        l = len(await host_a.logs())
        await ha.run("echo 'write s1 0 12 s_base 1' > /tmp/s.fifo")
        await ha.wait_for("SQLITE_SESSION_DONE id=s1 rc=0", since_line=l)

        # Partition host-a from bucket, write 4 Local commits on C + 4 on E, wait 500ms for flush.
        await c.partition(["host-a"], ["bucket"])
        l = len(await host_a.logs())
        await ha.run(f"echo 'write c1 4 8 ordered {seed + 2} c_local1' > /tmp/c.fifo")
        await ha.wait_for("SESSION_DONE id=c1 rc=0", since_line=l)
        l = len(await host_a.logs())
        await ha.run(f"echo 'write e2 4 8 uploaded {seed + 3} e_local2' > /tmp/e.fifo")
        await ha.wait_for("SESSION_DONE id=e2 rc=0", since_line=l)
        await c.advance(ms=500)

        # Blast concurrent Ordered bursts to C, E, and S -> wait for dirty_sectors > 0 -> CRASH 1!
        await host_a.send_input(f"bg bc echo 'write cb 60 16 ordered {seed + 4} c_burst' > /tmp/c.fifo\n")
        await host_a.send_input(f"bg be echo 'write eb 60 16 ordered {seed + 5} e_burst' > /tmp/e.fifo\n")
        await host_a.send_input("bg bs echo 'write sb 12 20 s_burst 0' > /tmp/s.fifo\n")
        dirty1 = 0
        for _ in range(400):
            await c.advance(ms=2)
            st = await host_a.disk_stats()
            if st and st["dirty_sectors"] > 0:
                dirty1 = st["dirty_sectors"]
                break
        print(f"  CRASH 1 with dirty_sectors={dirty1}")
        await host_a.crash()
        await c.heal()

        # CRASH 2: restart and crash RIGHT in the middle of boot/recovery (180ms)!
        await host_a.restart()
        await c.advance(ms=180)
        print("  CRASH 2 mid-recovery (+180ms after restart)")
        await host_a.crash()

        # Restart after crash 2, open C & E, immediately start another burst, and CRASH 3 mid-write!
        pre2 = len(await host_a.logs())
        await host_a.restart()
        await ha.wait_for("HOST_READY node=host-a", since_line=pre2, max_steps=600, step_ms=100)
        await host_a.send_input(
            f"bg c3 /bin/cladefs-rewind-driver extent-write /run/cladefsd/vms.sock {cell_c} "
            f"--count 20 --blocks 16 --mode ordered --seed {seed + 6} --tag c_burst3\n"
        )
        await host_a.send_input(
            f"bg e3 /bin/cladefs-rewind-driver extent-write /run/cladefsd/vms.sock {cell_e} "
            f"--count 20 --blocks 16 --mode ordered --seed {seed + 7} --tag e_burst3\n"
        )
        dirty3 = 0
        for _ in range(300):
            await c.advance(ms=2)
            st = await host_a.disk_stats()
            if st and st["dirty_sectors"] > 0:
                dirty3 = st["dirty_sectors"]
                break
        print(f"  CRASH 3 mid-post-recovery-write with dirty_sectors={dirty3}")
        await host_a.crash()

        # Final restart + FULL VERIFICATION of C, E, and S!
        pre3 = len(await host_a.logs())
        await host_a.restart()
        await ha.wait_for("HOST_READY node=host-a", since_line=pre3, max_steps=600, step_ms=100)

        st_final = await host_a.disk_stats()
        print(f"  final host-a disk_stats: {st_final}")

        _, vc = await ha.run(
            f"/bin/cladefs-rewind-driver extent-verify /run/cladefsd/vms.sock {cell_c} "
            f"--min-commits 8 --expect-tag c_local1"
        )
        _, ve = await ha.run(
            f"/bin/cladefs-rewind-driver extent-verify /run/cladefsd/vms.sock {cell_e} "
            f"--min-commits 14 --expect-tag e_local2"
        )
        _, vs = await ha.run(
            f"/bin/cladefs-rewind-driver sqlite-verify /run/cladefsd/vms.sock {cell_s} "
            f"--min-rows 12 --expect-tag s_base --unmapped"
        )
        print(f"  C verified: {vc.strip()}")
        print(f"  E verified: {ve.strip()}")
        print(f"  S verified: {vs.strip()}")

        # Sync C & S to RustFS and verify on host-b too!
        await ha.run(f"/bin/cladefsctl sync {cell_c}")
        await ha.run(f"/bin/cladefsctl sync {cell_s}")
        await hb.run(f"/bin/cladefsctl take 67108864 {cell_c} 2")
        c_rec = extract_int(r"commits=(\d+)", vc)
        await hb.run(
            f"/bin/cladefs-rewind-driver extent-verify /run/cladefsd/vms.sock {cell_c} "
            f"--min-commits {c_rec} --max-commits {c_rec}"
        )

        await c.finish(verdict="passed")
        run_id = (c.result or {}).get("id")
        # Note: skip verify_replay here until RewindVM records SetDiskFaults in the replay timeline.
        dt = time.monotonic() - t0
        print(f"  Hunt 1 PASSED in {dt:.1f}s (run_id={run_id}, torn={st_final['torn_sectors_on_crash']}, partial={st_final['partial_flushed_on_crash']})")
        return {"hunt": "torn_crash_chain", "run_id": run_id, "seed": seed, "disk_stats": st_final, "elapsed_s": round(dt, 2)}


# -----------------------------------------------------------------------------
# Hunt 2: Real kernel ext4 ENOSPC (no restart recovery!) + transient virtio-blk EIO
# -----------------------------------------------------------------------------


async def hunt_real_ext4_enospc_eio(rewind_bin: str, rootfs: str, seed: int) -> dict[str, Any]:
    print(f"\n=== [Hunt 2] Real Kernel ext4 ENOSPC (No Restart) + Transient Disk EIO (seed={seed}) ===")
    t0 = time.monotonic()
    async with Cluster(
        f"cladefs-hunt-enospc-eio-s{seed}",
        seed=seed,
        epoch=1_733_000_000,
        latency_ms=2,
        max_virtual_ms=240_000,
        keyframes=True,
        rewind_bin=rewind_bin,
    ) as c:
        bucket, host_a, host_b = make_peer_cluster_nodes(
            c,
            rootfs,
            host_a_disk_mib=32,
            enable_peers=False,
            host_a_extra_env={
                "CLADEFSD_DISK_HEADROOM": "524288",
                "CLADEFSD_PART_CACHE_BYTES": "1048576",
            },
        )
        _, ha, hb = await boot_and_wait_ready(c, bucket, host_a, host_b)

        # Create cell C1 (will experience real ext4 ENOSPC) and C2 (control / EIO isolation).
        _, c1_out = await ha.run("/bin/cladefsctl create 67108864")
        c1 = extract_cell_id(c1_out)
        _, c2_out = await ha.run("/bin/cladefsctl create 67108864")
        c2 = extract_cell_id(c2_out)
        await ha.run(
            f"/bin/cladefs-rewind-driver extent-write /run/cladefsd/vms.sock {c1} "
            f"--count 4 --blocks 8 --mode uploaded --seed {seed} --tag c1_base"
        )
        await ha.run(
            f"/bin/cladefs-rewind-driver extent-write /run/cladefsd/vms.sock {c2} "
            f"--count 4 --blocks 8 --mode uploaded --seed {seed + 1} --tag c2_base"
        )

        # Part A: Keep C1 open in a session, fill /data/hog.bin right up to REAL kernel ext4
        # ENOSPC behind cladefsd's back so ENOSPC hits BOTH write admission AND open-segment
        # flush/framing!
        await ha.run("rm -f /tmp/h2.fifo && mkfifo /tmp/h2.fifo")
        _, h2_s0 = await ha.start_bg(
            f"/bin/cladefs-rewind-driver extent-session /run/cladefsd/vms.sock {c1} /tmp/h2.fifo"
        )
        await ha.wait_for(f"EXTENT_SESSION_READY cell={c1}", since_line=h2_s0)

        await ha.run("dd if=/dev/zero of=/data/hog.bin bs=65536 2>/dev/null || true; sync")
        _, df_out = await ha.run("ls -lh /data/hog.bin")
        print(f"  filled real ext4 behind cladefsd: {df_out.strip()}")

        # Try Ordered + Uploaded writes through the ALREADY-OPEN session while ext4 has 0 free blocks!
        l_e = len(await host_a.logs())
        await ha.run(f"echo 'write en1 4 16 ordered {seed + 2} during_enospc' > /tmp/h2.fifo")
        idx_e, lines_e = await ha.wait_for("SESSION_DONE id=en1 rc=", since_line=l_e)
        w_out = "\n".join(lines_e[l_e : idx_e + 1])
        w_rc = extract_int(r"rc=(\d+)", lines_e[idx_e])
        print(f"  open-session write during real ext4 ENOSPC: rc={w_rc}, out={w_out.strip()[:220]}")
        if w_rc != 0 and "ENOSPC" not in w_out:
            dlog = await ha.dump_daemon_log()
            raise AssertionError(
                f"POTENTIAL CLADEFS BUG (AGENTS.md transient-faults / board 15016): "
                f"real ext4 ENOSPC returned non-ENOSPC error!\nwrite_out:\n{w_out}\ndaemon_log:\n{dlog}"
            )
        # Also trigger flush/framing while ext4 is completely full!
        await c.advance(ms=300)

        # Also try creating a new cell while ext4 is full: must return ENOSPC, not panic!
        cr_rc, cr_out = await ha.run("/bin/cladefsctl create 16777216", check=False)
        print(f"  create during real ext4 ENOSPC: rc={cr_rc}, out={cr_out.strip()[:160]}")

        # Free space WITHOUT restarting cladefsd!
        await ha.run("rm -f /data/hog.bin && sync")
        await c.advance(ms=500)

        # AGENTS.md Transient Faults contract: cladefs MUST work again with NO restart!
        # First test writing on the SAME open session, then close and reopen!
        l_post = len(await host_a.logs())
        await ha.run(f"echo 'write en2 4 8 uploaded {seed + 3} post_enospc' > /tmp/h2.fifo")
        idx_p, lines_p = await ha.wait_for("SESSION_DONE id=en2 rc=", since_line=l_post)
        post_rc = extract_int(r"rc=(\d+)", lines_p[idx_p])
        post_out = "\n".join(lines_p[l_post : idx_p + 1])
        print(f"  SAME open-session write after ENOSPC cleared: rc={post_rc}, out={post_out.strip()[:220]}")
        l_cl = len(await host_a.logs())
        await ha.run("echo 'close cl2' > /tmp/h2.fifo")
        await ha.wait_for("SESSION_DONE id=cl2 rc=0", since_line=l_cl)

        if post_rc != 0:
            dlog = await ha.dump_daemon_log()
            raise AssertionError(
                f"POTENTIAL CLADEFS BUG (transient ENOSPC broke open cell!): "
                f"same open session on {c1} failed after real ext4 ENOSPC cleared (no restart)!\n"
                f"out:\n{post_out}\ndaemon_log:\n{dlog}"
            )
        _, vc1 = await ha.run(
            f"/bin/cladefs-rewind-driver extent-verify /run/cladefsd/vms.sock {c1} "
            f"--min-commits 8 --expect-tag post_enospc"
        )
        print(f"  C1 recovered after real ext4 ENOSPC (no restart): {vc1.strip()}")

        # Part B: Transient virtio-blk io_error_ppm on C2, then clear -> verify C1 stays healthy & daemon alive!
        await host_a.set_disk_faults(seed=seed + 77, io_error_ppm=300_000)
        eio_rc, eio_out = await ha.run(
            f"/bin/cladefs-rewind-driver extent-write /run/cladefsd/vms.sock {c2} "
            f"--count 8 --blocks 16 --mode uploaded --seed {seed + 4} --tag during_eio",
            check=False,
        )
        print(f"  C2 write under 30% virtio-blk EIO: rc={eio_rc}, out={eio_out.strip()[:180]}")
        await host_a.set_disk_faults(seed=seed + 77, io_error_ppm=0)
        await c.advance(ms=500)

        # Verify daemon did NOT crash and unrelated cell C1 is completely unaffected!
        await ha.run(
            f"/bin/cladefs-rewind-driver extent-write /run/cladefsd/vms.sock {c1} "
            f"--count 2 --blocks 8 --mode uploaded --seed {seed + 5} --tag post_eio_c1"
        )
        await ha.run(
            f"/bin/cladefs-rewind-driver extent-verify /run/cladefsd/vms.sock {c1} "
            f"--min-commits 10 --expect-tag post_eio_c1"
        )
        # And verify C2 has ZERO silent corruption (either readable cleanly on host-a or cleanly from bucket on host-b!).
        await hb.run(f"/bin/cladefsctl take 67108864 {c2} 2")
        _, vc2_b = await hb.run(
            f"/bin/cladefs-rewind-driver extent-verify /run/cladefsd/vms.sock {c2} "
            f"--min-commits 4 --expect-tag c2_base"
        )
        print(f"  C2 bucket-verified on host-b after host-a EIO: {vc2_b.strip()}")

        await c.finish(verdict="passed")
        run_id = (c.result or {}).get("id")
        # Note: skip verify_replay here until RewindVM records SetDiskFaults in the replay timeline.
        dt = time.monotonic() - t0
        print(f"  Hunt 2 PASSED in {dt:.1f}s (run_id={run_id})")
        return {"hunt": "real_ext4_enospc_eio", "run_id": run_id, "seed": seed, "elapsed_s": round(dt, 2)}


# -----------------------------------------------------------------------------
# Hunt 3: Asymmetric partition + hard bucket (RustFS) crash mid-upload & mid-GC
# -----------------------------------------------------------------------------


async def hunt_asymmetric_bucket_crash(rewind_bin: str, rootfs: str, seed: int) -> dict[str, Any]:
    print(f"\n=== [Hunt 3] Asymmetric Partition + Hard Bucket (RustFS) Crash Mid-Upload (seed={seed}) ===")
    t0 = time.monotonic()
    async with Cluster(
        f"cladefs-hunt-asym-bucket-s{seed}",
        seed=seed,
        epoch=1_733_000_000,
        latency_ms=3,
        max_virtual_ms=240_000,
        keyframes=True,
        rewind_bin=rewind_bin,
    ) as c:
        bucket, host_a, host_b = make_peer_cluster_nodes(c, rootfs, enable_peers=False)
        bc, ha, hb = await boot_and_wait_ready(c, bucket, host_a, host_b)

        _, c_out = await ha.run("/bin/cladefsctl create 67108864")
        cell_c = extract_cell_id(c_out)
        await ha.run("rm -f /tmp/ab.fifo && mkfifo /tmp/ab.fifo")
        _, s0 = await ha.start_bg(
            f"/bin/cladefs-rewind-driver extent-session /run/cladefsd/vms.sock {cell_c} /tmp/ab.fifo"
        )
        await ha.wait_for(f"EXTENT_SESSION_READY cell={cell_c}", since_line=s0)

        l = len(await host_a.logs())
        await ha.run(f"echo 'write w0 5 8 uploaded {seed} base' > /tmp/ab.fifo")
        await ha.wait_for("SESSION_DONE id=w0 rc=0", since_line=l)

        # Fault A: Asymmetric partition — host-a -> bucket PUTs DELIVER, bucket -> host-a responses DROPPED!
        await c.partition(["bucket"], ["host-a"], symmetric=False)
        l_asym = len(await host_a.logs())
        await host_a.send_input(f"bg asym echo 'write w1 6 8 mixed {seed + 1} asym_writes' > /tmp/ab.fifo\n")
        await c.advance(ms=2500)
        print("  healing asymmetric partition (bucket -> host-a responses were blackholed for 2.5s)")
        await c.heal()
        await ha.wait_for("SESSION_DONE id=w1 rc=0", since_line=l_asym, max_steps=800, step_ms=100)

        # Fault B: Hard CRASH of RustFS bucket node RIGHT in the middle of Uploaded commits + cladefs-gc!
        l_bc = len(await host_a.logs())
        await host_a.send_input(f"bg bcw echo 'write w2 10 8 uploaded {seed + 2} during_bucket_crash' > /tmp/ab.fifo\n")
        await host_b.send_input("bg bcgc /bin/cladefs-gc s3://cladefs\n")
        await c.advance(ms=150)
        print("  CRASHING bucket (RustFS) node mid-upload + mid-GC!")
        await bucket.crash()
        await c.advance(ms=1000)

        # Restart RustFS and wait for BUCKET_READY.
        b_pre = len(await bucket.logs())
        await bucket.restart()
        await bc.wait_for("BUCKET_READY", since_line=b_pre, max_steps=600, step_ms=100)
        print("  bucket (RustFS) restarted; waiting for host-a in-flight Uploaded commits to complete")
        await ha.wait_for("SESSION_DONE id=w2 rc=0", since_line=l_bc, max_steps=1200, step_ms=100)

        # Close session, sync, take over on host-b, and verify ALL 21 commits byte-for-byte!
        l_cl = len(await host_a.logs())
        await ha.run("echo 'close cl1' > /tmp/ab.fifo")
        await ha.wait_for("SESSION_DONE id=cl1 rc=0", since_line=l_cl)
        await ha.run(f"/bin/cladefsctl sync {cell_c}")
        await hb.run(f"/bin/cladefsctl take 67108864 {cell_c} 2")
        _, vb = await hb.run(
            f"/bin/cladefs-rewind-driver extent-verify /run/cladefsd/vms.sock {cell_c} "
            f"--min-commits 21 --max-commits 21 --expect-tag during_bucket_crash"
        )
        print(f"  host-b verified all 21 commits after asymmetric partition + RustFS crash: {vb.strip()}")

        await c.finish(verdict="passed")
        run_id = (c.result or {}).get("id")
        await verify_replay(c, "hunt_asymmetric_bucket_crash")
        dt = time.monotonic() - t0
        print(f"  Hunt 3 PASSED in {dt:.1f}s (run_id={run_id})")
        return {"hunt": "asymmetric_bucket_crash", "run_id": run_id, "seed": seed, "elapsed_s": round(dt, 2)}


# -----------------------------------------------------------------------------
# Hunt 4: Multi-host mTLS peers + live ephemeral migration + ephemeral promotion crashes
# -----------------------------------------------------------------------------


async def hunt_ephemeral_mig_promote(rewind_bin: str, rootfs: str, seed: int) -> dict[str, Any]:
    print(f"\n=== [Hunt 4] Multi-Host mTLS Ephemeral Migration + Promotion Under Crashes (seed={seed}) ===")
    t0 = time.monotonic()
    async with Cluster(
        f"cladefs-hunt-ephmig-s{seed}",
        seed=seed,
        # peer-tls test cert is valid from Nov 23 2026 to Oct 30 2126.
        epoch=1_796_000_000,
        latency_ms=3,
        max_virtual_ms=240_000,
        keyframes=True,
        rewind_bin=rewind_bin,
    ) as c:
        bucket, host_a, host_b = make_peer_cluster_nodes(c, rootfs, enable_peers=True)
        _, ha, hb = await boot_and_wait_ready(c, bucket, host_a, host_b)

        # Create base cell B, write 4 extents, snapshot version V.
        _, b_out = await ha.run("/bin/cladefsctl create 67108864")
        base_cell = extract_cell_id(b_out)
        await ha.run(
            f"/bin/cladefs-rewind-driver extent-write /run/cladefsd/vms.sock {base_cell} "
            f"--count 4 --blocks 8 --mode uploaded --seed {seed} --tag base"
        )
        _, ver_out = await ha.run(f"/bin/cladefsctl version {base_cell}")
        ver_id = ver_out.strip().splitlines()[-1].strip()
        await ha.run(f"/bin/cladefsctl sync {base_cell}")

        # Sub-hunt 4A: Ephemeral cell live migration — crash target host-b mid-migration, verify source keeps serving, then migrate cleanly!
        _, e1_out = await ha.run(f"/bin/cladefsctl fork-version --ephemeral {base_cell} {ver_id}")
        e1 = extract_cell_id(e1_out)
        await ha.run(
            f"/bin/cladefs-rewind-driver extent-write /run/cladefsd/vms.sock {e1} "
            f"--count 6 --blocks 8 --mode uploaded --seed {seed + 1} --tag e1_pre_mig"
        )
        print(f"  starting live ephemeral migration of {e1} host-a -> host-b, then crashing target host-b")
        mig_rc, mig_out = await ha.run(f"/bin/cladefsctl migrate-ephemeral {e1} 10.0.0.3:7000")
        print(f"  migrate-ephemeral started: {mig_out.strip()}")
        await c.advance(ms=80)
        await host_b.crash()
        await c.advance(ms=200)
        # Hand-over while target dead writes MARKER and returns ENOTCONN; abort while target dead
        # ALSO returns ENOTCONN because host-a cannot safely reopen locally without target refusal!
        ho_rc, ho_out = await ha.run(f"/bin/cladefsctl hand-over-ephemeral {e1}", check=False)
        print(f"  hand-over while target dead: rc={ho_rc} ({ho_out.strip()[:120]})")
        assert ho_rc != 0 and "ENOTCONN" in ho_out, f"expected ENOTCONN hand-over while target dead: {ho_out}"
        ab1_rc, ab1_out = await ha.run(f"/bin/cladefsctl abort-ephemeral-migration {e1}", check=False)
        print(f"  abort while target dead: rc={ab1_rc} ({ab1_out.strip()[:120]})")
        assert ab1_rc != 0 and "ENOTCONN" in ab1_out, f"expected ENOTCONN abort while target dead: {ab1_out}"

        # Before host-b confirms refusal, opening e1 on host-a MUST fail with EBUSY (split-brain guard)!
        eb_rc, eb_out = await ha.run(
            f"/bin/cladefs-rewind-driver extent-verify /run/cladefsd/vms.sock {e1} "
            f"--min-commits 10 --max-commits 10 --expect-tag e1_pre_mig",
            check=False,
        )
        assert eb_rc != 0 and "EBUSY" in eb_out, f"expected EBUSY before target confirms refusal: rc={eb_rc} {eb_out}"

        # Restart host-b, retry abort-ephemeral-migration -> host-b refuses (EAGAIN), host-a removes MARKER!
        hb_pre = len(await host_b.logs())
        await host_b.restart()
        await hb.wait_for("HOST_READY node=host-b", since_line=hb_pre, max_steps=600, step_ms=100)
        ab2_rc, ab2_out = await ha.run(f"/bin/cladefsctl abort-ephemeral-migration {e1}", check=False)
        print(f"  abort after target restart: rc={ab2_rc} ({ab2_out.strip()[:120]})")
        assert ab2_rc != 0 and "EAGAIN" in ab2_out, f"expected EAGAIN (refused -> served here again): rc={ab2_rc} {ab2_out}"
        _, ve1_a = await ha.run(
            f"/bin/cladefs-rewind-driver extent-verify /run/cladefsd/vms.sock {e1} "
            f"--min-commits 10 --max-commits 10 --expect-tag e1_pre_mig"
        )
        print(f"  source host-a survived aborted migration cleanly: {ve1_a.strip()}")

        # Now run a full successful live migration + hand-over to host-b!
        _, mig2_out = await ha.run(f"/bin/cladefsctl migrate-ephemeral {e1} 10.0.0.3:7000")
        mig2_id = mig2_out.strip().split()[-1]
        await ha.run(f"/bin/cladefsctl hand-over-ephemeral {e1}")
        await hb.run(f"/bin/cladefsctl wait-ephemeral-hand-over --migration {mig2_id} {e1}")
        await hb.run(
            f"/bin/cladefs-rewind-driver extent-write /run/cladefsd/vms.sock {e1} "
            f"--count 4 --blocks 8 --mode uploaded --seed {seed + 2} --tag e1_on_hostb"
        )
        # Crash host-b after taking over migrated ephemeral cell, restart, verify all 14 commits survive!
        await host_b.crash()
        hb_pre2 = len(await host_b.logs())
        await host_b.restart()
        await hb.wait_for("HOST_READY node=host-b", since_line=hb_pre2, max_steps=600, step_ms=100)
        _, ve1_b = await hb.run(
            f"/bin/cladefs-rewind-driver extent-verify /run/cladefsd/vms.sock {e1} "
            f"--min-commits 14 --max-commits 14 --expect-tag e1_on_hostb"
        )
        print(f"  migrated ephemeral cell survived target crash: {ve1_b.strip()}")

        # Sub-hunt 4B: Ephemeral promotion — crash host-a MID-PROMOTION, restart, verify zero data loss!
        _, e2_out = await ha.run(f"/bin/cladefsctl fork-version --ephemeral {base_cell} {ver_id}")
        e2 = extract_cell_id(e2_out)
        await ha.run(
            f"/bin/cladefs-rewind-driver extent-write /run/cladefsd/vms.sock {e2} "
            f"--count 6 --blocks 16 --mode uploaded --seed {seed + 3} --tag e2_pre_promote"
        )
        await ha.run(f"/bin/cladefsctl prepare-promote-ephemeral --token 1 {e2}")
        await ha.run(
            f"/bin/cladefs-rewind-driver extent-write /run/cladefsd/vms.sock {e2} "
            f"--count 3 --blocks 16 --mode uploaded --seed {seed + 4} --tag e2_delta"
        )
        await host_a.send_input(f"bg prom /bin/cladefsctl promote-ephemeral --token 1 {e2}\n")
        await c.advance(ms=40)
        print(f"  CRASHING host-a mid-promote-ephemeral of {e2} (+40ms)")
        await host_a.crash()

        # Run cladefs-gc while host-a is down!
        await hb.run("/bin/cladefs-gc s3://cladefs")

        ha_pre = len(await host_a.logs())
        await host_a.restart()
        await ha.wait_for("HOST_READY node=host-a", since_line=ha_pre, max_steps=600, step_ms=100)

        # Retry promote-ephemeral (or verify it already promoted cleanly!) — either way ALL 13 commits MUST be intact!
        pr_rc, pr_out = await ha.run(f"/bin/cladefsctl promote-ephemeral --token 1 {e2}", check=False)
        print(f"  post-crash promote-ephemeral retry: rc={pr_rc} ({pr_out.strip()[:140]})")
        _, ve2 = await ha.run(
            f"/bin/cladefs-rewind-driver extent-verify /run/cladefsd/vms.sock {e2} "
            f"--min-commits 13 --max-commits 13 --expect-tag e2_delta"
        )
        print(f"  ephemeral cell {e2} verified intact after mid-promotion crash: {ve2.strip()}")

        await c.finish(verdict="passed")
        run_id = (c.result or {}).get("id")
        await verify_replay(c, "hunt_ephemeral_mig_promote")
        dt = time.monotonic() - t0
        print(f"  Hunt 4 PASSED in {dt:.1f}s (run_id={run_id})")
        return {"hunt": "ephemeral_mig_promote", "run_id": run_id, "seed": seed, "elapsed_s": round(dt, 2)}


# -----------------------------------------------------------------------------
# Hunt 5: Racing cladefs-gc passes + SIGKILL mid-lease + 60s clock skew + parent deletion
# -----------------------------------------------------------------------------


async def hunt_gc_adversarial(rewind_bin: str, rootfs: str, seed: int) -> dict[str, Any]:
    print(f"\n=== [Hunt 5] Racing cladefs-gc + SIGKILL Mid-Lease + 60s Clock Skew (seed={seed}) ===")
    t0 = time.monotonic()
    async with Cluster(
        f"cladefs-hunt-gc-adv-s{seed}",
        seed=seed,
        epoch=1_733_000_000,
        latency_ms=4,
        drop_ppm=20_000,
        max_virtual_ms=240_000,
        keyframes=True,
        rewind_bin=rewind_bin,
    ) as c:
        bucket, host_a, host_b = make_peer_cluster_nodes(
            c,
            rootfs,
            host_a_skew_ms=-30_000,
            host_b_skew_ms=30_000,
            enable_peers=False,
        )
        _, ha, hb = await boot_and_wait_ready(c, bucket, host_a, host_b)

        # Create base B -> write 8 extents -> V1 -> fork bucket child C1 + ephemeral child E1
        # -> write 8 more extents on B -> V2 -> fork cross-host child C2 on host-b
        # -> drop V1 -> delete B while C1, C2, E1 remain live!
        _, b_out = await ha.run("/bin/cladefsctl create 67108864")
        cell_b = extract_cell_id(b_out)
        await ha.run(
            f"/bin/cladefs-rewind-driver extent-write /run/cladefsd/vms.sock {cell_b} "
            f"--count 8 --blocks 8 --mode uploaded --seed {seed} --tag b_v1"
        )
        _, v1_out = await ha.run(f"/bin/cladefsctl version {cell_b}")
        v1 = v1_out.strip().splitlines()[-1].strip()
        await ha.run(f"/bin/cladefsctl sync {cell_b}")

        _, c1_out = await ha.run(f"/bin/cladefsctl fork-version {cell_b} {v1}")
        cell_c1 = extract_cell_id(c1_out)
        _, e1_out = await ha.run(f"/bin/cladefsctl fork-version --ephemeral {cell_b} {v1}")
        cell_e1 = extract_cell_id(e1_out)

        # Start racing cladefs-gc passes with short --lease 2 (and SIGKILL one mid-pass!).
        await host_a.send_input("bg gca /bin/cladefs-gc s3://cladefs --lease 2\n")
        await host_b.send_input("bg gcb /bin/cladefs-gc s3://cladefs --lease 2\n")
        await c.advance(ms=80)
        await ha.run("kill -9 $(pidof cladefs-gc 2>/dev/null || true) 2>/dev/null || true", check=False)

        await ha.run(
            f"/bin/cladefs-rewind-driver extent-write /run/cladefsd/vms.sock {cell_b} "
            f"--count 8 --blocks 8 --mode uploaded --seed {seed + 1} --tag b_v2"
        )
        _, v2_out = await ha.run(f"/bin/cladefsctl version {cell_b}")
        v2 = v2_out.strip().splitlines()[-1].strip()
        await ha.run(f"/bin/cladefsctl sync {cell_b}")

        # Cross-host fork C2 on host-b (with +60s clock skew relative to host-a!)
        _, c2_out = await hb.run(f"/bin/cladefsctl fork-version {cell_b} {v2}")
        cell_c2 = extract_cell_id(c2_out)

        # Write child-specific data into C1, C2, and E1, then drop V1 and DELETE parent B!
        await ha.run(
            f"/bin/cladefs-rewind-driver extent-write /run/cladefsd/vms.sock {cell_c1} "
            f"--count 4 --blocks 8 --mode uploaded --seed {seed + 2} --tag c1_own"
        )
        await hb.run(
            f"/bin/cladefs-rewind-driver extent-write /run/cladefsd/vms.sock {cell_c2} "
            f"--count 4 --blocks 8 --mode uploaded --seed {seed + 3} --tag c2_own"
        )
        await ha.run(
            f"/bin/cladefs-rewind-driver extent-write /run/cladefsd/vms.sock {cell_e1} "
            f"--count 4 --blocks 8 --mode uploaded --seed {seed + 4} --tag e1_own"
        )
        await ha.run(f"/bin/cladefsctl drop-versions {cell_b} {v1}")
        await ha.run(f"/bin/cladefsctl delete {cell_b}")

        # Advance virtual time past the 2s collector lease expiry + run 3 aggressive GC passes!
        await c.advance(ms=3500)
        for r in range(3):
            await hb.run("/bin/cladefs-gc s3://cladefs --lease 2")
            await c.advance(ms=500)

        # Drop C1's local copy on host-a and re-take on host-b so ALL inherited extents MUST come from RustFS!
        await ha.run(f"/bin/cladefsctl sync {cell_c1}")
        await ha.run(f"/bin/cladefsctl drop {cell_c1}")
        await hb.run(f"/bin/cladefsctl take 67108864 {cell_c1} 2")

        _, vc1 = await hb.run(
            f"/bin/cladefs-rewind-driver extent-verify /run/cladefsd/vms.sock {cell_c1} "
            f"--min-commits 12 --max-commits 12 --expect-tag c1_own"
        )
        _, vc2 = await hb.run(
            f"/bin/cladefs-rewind-driver extent-verify /run/cladefsd/vms.sock {cell_c2} "
            f"--min-commits 20 --max-commits 20 --expect-tag c2_own"
        )
        _, ve1 = await ha.run(
            f"/bin/cladefs-rewind-driver extent-verify /run/cladefsd/vms.sock {cell_e1} "
            f"--min-commits 12 --max-commits 12 --expect-tag e1_own"
        )
        print(f"  C1 verified from bucket after parent delete + 3 GC sweeps: {vc1.strip()}")
        print(f"  C2 verified from bucket after parent delete + 3 GC sweeps: {vc2.strip()}")
        print(f"  E1 verified with inherited parent extents intact: {ve1.strip()}")

        await c.finish(verdict="passed")
        run_id = (c.result or {}).get("id")
        await verify_replay(c, "hunt_gc_adversarial")
        dt = time.monotonic() - t0
        print(f"  Hunt 5 PASSED in {dt:.1f}s (run_id={run_id})")
        return {"hunt": "gc_adversarial", "run_id": run_id, "seed": seed, "elapsed_s": round(dt, 2)}


# -----------------------------------------------------------------------------
# Hunt 6: Randomized high-fanout Nemesis sweep from a warm snapshot
# -----------------------------------------------------------------------------


async def hunt_nemesis_sweep(
    rewind_bin: str, rootfs: str, base_seed: int, num_seeds: int = 8
) -> dict[str, Any]:
    print(f"\n=== [Hunt 6] Randomized Nemesis Fault Sweep ({num_seeds} seeds from warm snapshot) ===")
    t0 = time.monotonic()
    branch_results: list[dict[str, Any]] = []

    with tempfile.TemporaryDirectory(prefix="cladefs-hunt-nemesis-") as td:
        snap_path = Path(td) / "warm.rwcsnap"
        async with Cluster(
            f"cladefs-hunt-nemesis-warm-s{base_seed}",
            seed=base_seed,
            epoch=1_733_000_000,
            latency_ms=2,
            max_virtual_ms=240_000,
            keyframes=True,
            rewind_bin=rewind_bin,
        ) as c:
            bucket, host_a, host_b = make_peer_cluster_nodes(c, rootfs, enable_peers=False)
            _, ha, _ = await boot_and_wait_ready(c, bucket, host_a, host_b)
            _, c_out = await ha.run("/bin/cladefsctl create 67108864")
            cell_id = extract_cell_id(c_out)
            _, s_out = await ha.run("/bin/cladefsctl create --kind sqlite 33554432")
            sql_id = extract_cell_id(s_out)
            await ha.run(
                f"/bin/cladefs-rewind-driver extent-write /run/cladefsd/vms.sock {cell_id} "
                f"--count 4 --blocks 8 --mode uploaded --seed {base_seed} --tag warm"
            )
            await ha.run(
                f"/bin/cladefs-rewind-driver sqlite-write /run/cladefsd/vms.sock {sql_id} "
                f"--start 0 --count 8 --tag warm --sync-after --unmapped"
            )
            await c.save_snapshot(str(snap_path), name="warm")
            await c.finish(verdict="passed")

        async def run_one_seed(c_br: Cluster, s: int) -> dict[str, Any]:
            rng = random.Random(s)
            tb = time.monotonic()
            bucket_n = c_br.node("bucket")
            ha_n = c_br.node("host-a")
            hb_n = c_br.node("host-b")
            bc = NodeController(c_br, bucket_n, "bucket")
            ha = NodeController(c_br, ha_n, "host-a")
            hb = NodeController(c_br, hb_n, "host-b")

            # Randomize disk faults, network drop/latency, and clock skew!
            torn_ppm = rng.choice([0, 250_000, 500_000])
            pflush_ppm = rng.choice([0, 250_000, 500_000])
            drop_ppm = rng.choice([0, 20_000, 50_000, 100_000])
            lat_ms = rng.choice([2, 8, 20])
            crash_ms = rng.randint(40, 350)
            fault_kind = rng.choice(["torn_crash", "asym_then_crash", "bucket_crash", "gc_race_crash"])

            await ha_n.set_disk_faults(
                seed=s,
                torn_write_on_crash_ppm=torn_ppm,
                partial_flush_on_crash_ppm=pflush_ppm,
            )
            await c_br.set_link("host-a", "bucket", latency_ms=lat_ms, drop_ppm=drop_ppm)
            await ha_n.step_clock(delta_ms=rng.randint(100, 15_000))

            # Open sessions and write guaranteed commits + burst!
            await ha.run("rm -f /tmp/n.fifo && mkfifo /tmp/n.fifo")
            _, s0 = await ha.start_bg(
                f"/bin/cladefs-rewind-driver extent-session /run/cladefsd/vms.sock {cell_id} /tmp/n.fifo"
            )
            await ha.wait_for(f"EXTENT_SESSION_READY cell={cell_id}", since_line=s0)

            l = len(await ha_n.logs())
            await ha.run(f"echo 'write g1 3 8 uploaded {s} guar' > /tmp/n.fifo")
            await ha.wait_for("SESSION_DONE id=g1 rc=0", since_line=l, max_steps=800, step_ms=100)

            await ha_n.send_input(f"bg nb echo 'write b1 30 12 mixed {s + 1} burst' > /tmp/n.fifo\n")
            await ha_n.send_input(
                f"bg nsql /bin/cladefs-rewind-driver sqlite-write /run/cladefsd/vms.sock {sql_id} "
                f"--start 8 --count 10 --tag nem_{s} --unmapped\n"
            )

            if fault_kind == "asym_then_crash":
                await c_br.partition(["bucket"], ["host-a"], symmetric=False)
                await c_br.advance(ms=crash_ms)
                await ha_n.crash()
                await c_br.heal()
            elif fault_kind == "bucket_crash":
                await c_br.advance(ms=crash_ms)
                await bucket_n.crash()
                await c_br.advance(ms=250)
                await ha_n.crash()
                bpre = len(await bucket_n.logs())
                await bucket_n.restart()
                await bc.wait_for("BUCKET_READY", since_line=bpre, max_steps=600, step_ms=100)
            elif fault_kind == "gc_race_crash":
                await hb_n.send_input("bg ngc /bin/cladefs-gc s3://cladefs --lease 2\n")
                await c_br.advance(ms=crash_ms)
                await ha_n.crash()
                await hb.run("/bin/cladefs-gc s3://cladefs --lease 2")
            else:
                await c_br.advance(ms=crash_ms)
                await ha_n.crash()

            await c_br.set_link("host-a", "bucket", latency_ms=2, drop_ppm=0)
            hpre = len(await ha_n.logs())
            await ha_n.restart()
            await ha.wait_for("HOST_READY node=host-a", since_line=hpre, max_steps=600, step_ms=100)

            # Verify ZERO torn commits, >= 7 guaranteed commits, and SQLite PRAGMA integrity_check == ok!
            _, vc = await ha.run(
                f"/bin/cladefs-rewind-driver extent-verify /run/cladefsd/vms.sock {cell_id} "
                f"--min-commits 7 --expect-tag guar"
            )
            _, vs = await ha.run(
                f"/bin/cladefs-rewind-driver sqlite-verify /run/cladefsd/vms.sock {sql_id} "
                f"--min-rows 8 --expect-tag warm --unmapped"
            )
            rec_c = extract_int(r"commits=(\d+)", vc)
            rec_s = extract_int(r"rows=(\d+)", vs)

            await ha.run(f"/bin/cladefsctl sync {cell_id}")
            await hb.run(f"/bin/cladefsctl take 67108864 {cell_id} 2")
            await hb.run(
                f"/bin/cladefs-rewind-driver extent-verify /run/cladefsd/vms.sock {cell_id} "
                f"--min-commits {rec_c} --max-commits {rec_c}"
            )

            await c_br.finish(verdict="passed")
            run_id = (c_br.result or {}).get("id")
            dt_b = time.monotonic() - tb
            print(
                f"  seed={s} [{fault_kind} torn={torn_ppm} drop={drop_ppm} crash={crash_ms}ms] "
                f"-> PASSED in {dt_b:.1f}s (commits={rec_c}, sql_rows={rec_s}, run={run_id})"
            )
            return {
                "seed": s,
                "fault_kind": fault_kind,
                "run_id": run_id,
                "commits": rec_c,
                "sql_rows": rec_s,
                "elapsed_s": round(dt_b, 2),
            }

        seeds = [base_seed + 100 + i for i in range(num_seeds)]
        pairs = await Cluster.fan_out(
            str(snap_path),
            seeds,
            run_one_seed,
            max_workers=4,
            name_prefix="cladefs-nemesis",
            keyframes=True,
            rewind_bin=rewind_bin,
        )
        branch_results = [res for _, res in pairs]

    dt = time.monotonic() - t0
    print(f"  Hunt 6 PASSED ({num_seeds} randomized seeds in {dt:.1f}s)")
    return {"hunt": "nemesis_sweep", "seeds": num_seeds, "elapsed_s": round(dt, 2), "branches": branch_results}


# -----------------------------------------------------------------------------
# Hunt 7: Writer Relocation (Compaction) + Concurrent GC + Crashes + Asymmetric Partitions
# -----------------------------------------------------------------------------


async def hunt_compaction_relocation(rewind_bin: str, rootfs: str, seed: int) -> dict[str, Any]:
    print(f"\n=== [Hunt 7] Writer Compaction/Relocation + Peer Cache + GC + Crashes (seed={seed}) ===")
    t0 = time.monotonic()
    async with Cluster(
        f"cladefs-hunt-reloc-s{seed}",
        seed=seed,
        epoch=1_796_000_000,
        latency_ms=3,
        max_virtual_ms=300_000,
        keyframes=True,
        rewind_bin=rewind_bin,
    ) as c:
        bucket, host_a, host_b = make_peer_cluster_nodes(c, rootfs, enable_peers=True)
        bc, ha, hb = await boot_and_wait_ready(c, bucket, host_a, host_b)

        await host_a.set_disk_faults(
            seed=seed,
            torn_write_on_crash_ppm=400_000,
            partial_flush_on_crash_ppm=400_000,
        )

        _, c_out = await ha.run("/bin/cladefsctl create 134217728")
        cell_c = extract_cell_id(c_out)

        # Drive 100 rolling commits (64 KiB each = 6.4 MiB) with free_window=10 and upload_every=4
        # so early uploaded segments drop below 50% live and trigger background writer relocation!
        p_cid, p_start = await ha.start_bg(
            f"/bin/cladefs-rewind-driver extent-pressure /run/cladefsd/vms.sock {cell_c} "
            f"--target-commits 100 --blocks 16 --free-window 10 --seed {seed} --tag reloc1 "
            f"--upload-every 4 --max-enospc 100 --retry-sleep-ms 50"
        )

        # Interleave concurrent GC passes + brief asymmetric partition while compaction runs!
        await c.advance(ms=400)
        await hb.run("/bin/cladefs-gc s3://cladefs --lease 2")
        await c.partition(["bucket"], ["host-a"], symmetric=False)
        await c.advance(ms=800)
        await c.heal()
        await hb.run("/bin/cladefs-gc s3://cladefs --lease 2")

        _, p_out = await ha.wait_bg(p_cid, p_start, max_steps=1600, step_ms=100)
        c1 = extract_int(r"PRESSURE_DONE[^\n]*commits=(\d+)", p_out)
        print(f"  relocation phase 1 done: commits={c1}")

        # Phase 2: Drive another 60 rolling commits + mid-flight crash of host-a + concurrent GC!
        await host_a.send_input(
            f"bg rel2 /bin/cladefs-rewind-driver extent-pressure /run/cladefsd/vms.sock {cell_c} "
            f"--target-commits 60 --blocks 16 --free-window 10 --seed {seed + 1} --tag reloc2 "
            f"--upload-every 4 --max-enospc 100 --retry-sleep-ms 50\n"
        )
        await host_b.send_input("bg gc2 /bin/cladefs-gc s3://cladefs --lease 2\n")
        await c.advance(ms=250)
        print("  crashing host-a mid-relocation/GC!")
        await host_a.crash()

        await hb.run("/bin/cladefs-gc s3://cladefs --lease 2")
        pre = len(await host_a.logs())
        await host_a.restart()
        await ha.wait_for("HOST_READY node=host-a", since_line=pre, max_steps=600, step_ms=100)

        _, va = await ha.run(
            f"/bin/cladefs-rewind-driver extent-verify /run/cladefsd/vms.sock {cell_c} "
            f"--min-commits {c1}"
        )
        rec = extract_int(r"commits=(\d+)", va)
        live = extract_int(r"verified_extents=(\d+)", va)
        print(f"  post-crash relocation verify on host-a: commits={rec}, live={live}")

        # Sync, run 2 more GC passes, then take on host-b (which fetches from bucket/peer) and verify!
        await ha.run(f"/bin/cladefsctl sync {cell_c}")
        await hb.run("/bin/cladefs-gc s3://cladefs --lease 2")
        await hb.run(f"/bin/cladefsctl take 134217728 {cell_c} 2")
        _, vb = await hb.run(
            f"/bin/cladefs-rewind-driver extent-verify /run/cladefsd/vms.sock {cell_c} "
            f"--min-commits {rec} --max-commits {rec}"
        )
        print(f"  cross-host bucket verify after compaction + GC + crash: {vb.strip()}")

        await c.finish(verdict="passed")
        run_id = (c.result or {}).get("id")
        dt = time.monotonic() - t0
        print(f"  Hunt 7 PASSED in {dt:.1f}s (run_id={run_id})")
        return {"hunt": "compaction_relocation", "run_id": run_id, "seed": seed, "commits": rec, "live": live, "elapsed_s": round(dt, 2)}


# -----------------------------------------------------------------------------
# Hunt 8: Shredding & Host Decommissioning Races Under Partition & Crash
# -----------------------------------------------------------------------------


async def hunt_shred_decommission(rewind_bin: str, rootfs: str, seed: int) -> dict[str, Any]:
    print(f"\n=== [Hunt 8] Shred-Cell / Decommission-Host Races Under Partition (seed={seed}) ===")
    t0 = time.monotonic()
    async with Cluster(
        f"cladefs-hunt-shred-decomm-s{seed}",
        seed=seed,
        epoch=1_796_000_000,
        latency_ms=3,
        max_virtual_ms=240_000,
        keyframes=True,
        rewind_bin=rewind_bin,
    ) as c:
        bucket, host_a, host_b = make_peer_cluster_nodes(c, rootfs, enable_peers=True)
        _, ha, hb = await boot_and_wait_ready(c, bucket, host_a, host_b)

        # Part A: Shred a cell from host-b while host-a holds it OPEN and partitioned!
        _, c_out = await ha.run("/bin/cladefsctl create 67108864")
        cell_c = extract_cell_id(c_out)
        await ha.run("rm -f /tmp/sh.fifo && mkfifo /tmp/sh.fifo")
        _, s0 = await ha.start_bg(
            f"/bin/cladefs-rewind-driver extent-session /run/cladefsd/vms.sock {cell_c} /tmp/sh.fifo"
        )
        await ha.wait_for(f"EXTENT_SESSION_READY cell={cell_c}", since_line=s0)
        l = len(await host_a.logs())
        await ha.run(f"echo 'write sh0 4 4 uploaded {seed} before_shred' > /tmp/sh.fifo")
        await ha.wait_for("SESSION_DONE id=sh0 rc=0", since_line=l)

        # Partition host-a from bucket + host-b; shred cell_c from host-b!
        await c.partition(["host-a"], ["bucket", "host-b"])
        _, sh_out = await hb.run(f"/bin/cladefsctl shred-cell {cell_c}")
        print(f"  host-b shredded {cell_c} while host-a partitioned: {sh_out.strip()}")

        # Stale host-a writes while partitioned, then heals!
        l = len(await host_a.logs())
        await ha.run(f"echo 'write sh1 2 4 ordered {seed + 1} during_part' > /tmp/sh.fifo")
        await ha.wait_for("SESSION_DONE id=sh1 rc=0", since_line=l)
        await c.heal()
        # Advance virtual time so host-a's global events poller observes the shred event!
        await c.advance(ms=6000)

        # Attempt another write on host-a's open session: MUST fail (halted by shred, EACCES)!
        l = len(await host_a.logs())
        await ha.run(f"echo 'write sh2 1 4 uploaded {seed + 2} after_shred' > /tmp/sh.fifo")
        idx, lines = await ha.wait_for("SESSION_DONE id=sh2 rc=", since_line=l, max_steps=300, step_ms=100)
        sh2_rc = extract_int(r"rc=(\d+)", lines[idx])
        sh2_out = "\n".join(lines[l : idx + 1])
        print(f"  post-shred open-session write on host-a: rc={sh2_rc}, out={sh2_out.strip()[:160]}")
        if sh2_rc == 0:
            dlog = await ha.dump_daemon_log()
            raise AssertionError(
                f"POTENTIAL CLADEFS BUG: shredded cell {cell_c} STILL ACCEPTED Uploaded commit on host-a after heal!\n"
                f"out={sh2_out}\ndaemon_log:\n{dlog}"
            )

        # Also verify after restarting host-a that opening the shredded cell fails!
        await host_a.crash()
        pre = len(await host_a.logs())
        await host_a.restart()
        await ha.wait_for("HOST_READY node=host-a", since_line=pre, max_steps=600, step_ms=100)
        reopen_rc, reopen_out = await ha.run(
            f"/bin/cladefs-rewind-driver extent-verify /run/cladefsd/vms.sock {cell_c} --min-commits 0",
            check=False,
        )
        print(f"  post-restart reopen of shredded cell {cell_c}: rc={reopen_rc}, out={reopen_out.strip()[:160]}")
        if reopen_rc == 0:
            raise AssertionError(
                f"POTENTIAL CLADEFS BUG: shredded cell {cell_c} reopened cleanly after host-a restart!\n{reopen_out}"
            )

        # Part B: Ephemeral host decommissioning race!
        _, b_out = await hb.run("/bin/cladefsctl create 67108864")
        base_b = extract_cell_id(b_out)
        await hb.run(
            f"/bin/cladefs-rewind-driver extent-write /run/cladefsd/vms.sock {base_b} "
            f"--count 4 --blocks 8 --mode uploaded --seed {seed + 10} --tag decomm_base"
        )
        _, v_out = await hb.run(f"/bin/cladefsctl version {base_b}")
        ver_b = v_out.strip().splitlines()[-1].strip()
        await hb.run(f"/bin/cladefsctl sync {base_b}")

        # Fork an ephemeral cell on host-a (registers host-a's incarnation in bucket).
        _, e_out = await ha.run(f"/bin/cladefsctl fork-version --ephemeral {base_b} {ver_b}")
        eph_a = extract_cell_id(e_out)
        _, hosts_out = await hb.run("/bin/cladefsctl ephemeral-hosts")
        print(f"  ephemeral hosts before decommission:\n{hosts_out.strip()}")
        incarnation = hosts_out.strip().splitlines()[0].split()[0]

        # Crash host-a, decommission its incarnation from host-b, run GC!
        await host_a.crash()
        _, dec_out = await hb.run(f"/bin/cladefsctl decommission-host {incarnation}")
        print(f"  decommissioned host-a incarnation {incarnation}: {dec_out.strip()}")
        await hb.run("/bin/cladefs-gc s3://cladefs --lease 2")

        # Restart host-a with its OLD decommissioned /data/ephemeral incarnation -> cladefsd MUST refuse to boot!
        pre_d = len(await host_a.logs())
        await host_a.restart()
        await c.advance(ms=2500)
        new_logs = "\n".join((await host_a.logs())[pre_d:])
        print(f"  restarted decommissioned host-a logs (tail):\n{new_logs[-400:]}")
        if "HOST_READY node=host-a" in new_logs:
            raise AssertionError(
                f"POTENTIAL CLADEFS BUG (doc-25): decommissioned incarnation {incarnation} "
                f"booted HOST_READY instead of refusing to start!\n{new_logs}"
            )

        await c.finish(verdict="passed")
        run_id = (c.result or {}).get("id")
        await verify_replay(c, "hunt_shred_decommission")
        dt = time.monotonic() - t0
        print(f"  Hunt 8 PASSED in {dt:.1f}s (run_id={run_id})")
        return {"hunt": "shred_decommission", "run_id": run_id, "seed": seed, "elapsed_s": round(dt, 2)}


# -----------------------------------------------------------------------------
# Hunt 9: Fine-grained Crash-Timing Sweep Across Ephemeral Promotion Cutover!
# -----------------------------------------------------------------------------


async def hunt_promote_crash_sweep(rewind_bin: str, rootfs: str, seed: int) -> dict[str, Any]:
    print(f"\n=== [Hunt 9] Fine-Grained Crash-Timing Sweep Across promote-ephemeral Cutover (seed={seed}) ===")
    t0 = time.monotonic()
    timings_ms = [5, 15, 30, 50, 80, 120, 200]
    branch_results = []

    with tempfile.TemporaryDirectory(prefix="cladefs-hunt-promsweep-") as td:
        snap_path = Path(td) / "pre_promote.rwcsnap"
        async with Cluster(
            f"cladefs-hunt-prom-base-s{seed}",
            seed=seed,
            epoch=1_796_000_000,
            latency_ms=5,
            max_virtual_ms=240_000,
            keyframes=True,
            rewind_bin=rewind_bin,
        ) as c:
            bucket, host_a, host_b = make_peer_cluster_nodes(c, rootfs, enable_peers=True)
            _, ha, _ = await boot_and_wait_ready(c, bucket, host_a, host_b)
            _, b_out = await ha.run("/bin/cladefsctl create 67108864")
            base_c = extract_cell_id(b_out)
            await ha.run(
                f"/bin/cladefs-rewind-driver extent-write /run/cladefsd/vms.sock {base_c} "
                f"--count 4 --blocks 16 --mode uploaded --seed {seed} --tag base"
            )
            _, v_out = await ha.run(f"/bin/cladefsctl version {base_c}")
            ver_id = v_out.strip().splitlines()[-1].strip()
            await ha.run(f"/bin/cladefsctl sync {base_c}")

            _, e_out = await ha.run(f"/bin/cladefsctl fork-version --ephemeral {base_c} {ver_id}")
            eph_c = extract_cell_id(e_out)
            await ha.run(
                f"/bin/cladefs-rewind-driver extent-write /run/cladefsd/vms.sock {eph_c} "
                f"--count 6 --blocks 16 --mode uploaded --seed {seed + 1} --tag pre_prep"
            )
            await ha.run(f"/bin/cladefsctl prepare-promote-ephemeral --token 1 {eph_c}")
            await ha.run(
                f"/bin/cladefs-rewind-driver extent-write /run/cladefsd/vms.sock {eph_c} "
                f"--count 4 --blocks 16 --mode uploaded --seed {seed + 2} --tag delta"
            )
            await c.save_snapshot(str(snap_path), name="pre_promote")
            await c.finish(verdict="passed")

        async def test_timing(c_br: Cluster, ms: int) -> dict[str, Any]:
            ha_n = c_br.node("host-a")
            hb_n = c_br.node("host-b")
            ha = NodeController(c_br, ha_n, "host-a")
            hb = NodeController(c_br, hb_n, "host-b")
            await ha_n.set_disk_faults(
                seed=seed + ms,
                torn_write_on_crash_ppm=500_000,
                partial_flush_on_crash_ppm=500_000,
            )
            await ha_n.send_input(f"bg p /bin/cladefsctl promote-ephemeral --token 1 {eph_c}\n")
            await c_br.advance(ms=ms)
            await ha_n.crash()

            # Run GC while host-a is crashed mid-promotion!
            await hb.run("/bin/cladefs-gc s3://cladefs --lease 2")

            pre = len(await ha_n.logs())
            await ha_n.restart()
            await ha.wait_for("HOST_READY node=host-a", since_line=pre, max_steps=600, step_ms=100)

            # Retry promote-ephemeral (idempotent if already promoted, or completes if aborted before swap).
            pr_rc, pr_out = await ha.run(f"/bin/cladefsctl promote-ephemeral --token 1 {eph_c}", check=False)
            # Verify ALL 14 extents (4 base + 6 pre_prep + 4 delta) are intact on host-a!
            _, va = await ha.run(
                f"/bin/cladefs-rewind-driver extent-verify /run/cladefsd/vms.sock {eph_c} "
                f"--min-commits 14 --max-commits 14 --expect-tag delta"
            )
            # Sync and verify host-b can now take & read ALL 14 extents from bucket!
            await ha.run(f"/bin/cladefsctl sync {eph_c}")
            await hb.run("/bin/cladefs-gc s3://cladefs --lease 2")
            await hb.run(f"/bin/cladefsctl take 67108864 {eph_c} 2")
            _, vb = await hb.run(
                f"/bin/cladefs-rewind-driver extent-verify /run/cladefsd/vms.sock {eph_c} "
                f"--min-commits 14 --max-commits 14 --expect-tag delta"
            )
            await c_br.finish(verdict="passed")
            run_id = (c_br.result or {}).get("id")
            print(f"  crash_at={ms}ms: retry_rc={pr_rc} -> ALL 14 extents verified on host-a & host-b (run={run_id})")
            return {"crash_ms": ms, "retry_rc": pr_rc, "run_id": run_id}

        pairs = await Cluster.fan_out(
            str(snap_path),
            timings_ms,
            test_timing,
            max_workers=4,
            name_prefix="cladefs-promcrash",
            keyframes=True,
            rewind_bin=rewind_bin,
        )
        branch_results = [r for _, r in pairs]

    dt = time.monotonic() - t0
    print(f"  Hunt 9 PASSED ({len(timings_ms)} crash timings in {dt:.1f}s)")
    return {"hunt": "promote_crash_sweep", "elapsed_s": round(dt, 2), "branches": branch_results}


async def main() -> None:
    parser = argparse.ArgumentParser(description="Tier 2 adversarial bug hunt for cladefs on RewindVM")
    parser.add_argument(
        "--hunts",
        default="torn_crash_chain,real_ext4_enospc_eio,asymmetric_bucket_crash,ephemeral_mig_promote,gc_adversarial,compaction_relocation,shred_decommission,promote_crash_sweep,nemesis_sweep",
        help="Comma-separated hunts to run",
    )
    parser.add_argument("--seed", type=int, default=100, help="Base seed")
    parser.add_argument("--nemesis-seeds", type=int, default=8, help="Number of randomized nemesis fan-out seeds")
    parser.add_argument("--rewind-bin", default=os.environ.get("REWIND_BIN", DEFAULT_REWIND_BIN))
    parser.add_argument("--kernel", default=os.environ.get("REWIND_KERNEL", DEFAULT_KERNEL))
    parser.add_argument("--initrd", default=os.environ.get("REWIND_INITRD", DEFAULT_INITRD))
    parser.add_argument("--rootfs", default=os.environ.get("CLADEFS_REWIND_ROOTFS", DEFAULT_ROOTFS))
    args = parser.parse_args()

    os.environ["REWIND_KERNEL"] = str(Path(args.kernel).resolve())
    os.environ["REWIND_INITRD"] = str(Path(args.initrd).resolve())
    rootfs = str(Path(args.rootfs).resolve())

    dispatch = {
        "torn_crash_chain": hunt_torn_crash_chain,
        "real_ext4_enospc_eio": hunt_real_ext4_enospc_eio,
        "asymmetric_bucket_crash": hunt_asymmetric_bucket_crash,
        "ephemeral_mig_promote": hunt_ephemeral_mig_promote,
        "gc_adversarial": hunt_gc_adversarial,
        "compaction_relocation": hunt_compaction_relocation,
        "shred_decommission": hunt_shred_decommission,
        "promote_crash_sweep": hunt_promote_crash_sweep,
    }
    wanted = [h.strip() for h in args.hunts.split(",") if h.strip()]
    results = []
    failures = []
    for i, name in enumerate(wanted):
        try:
            if name == "nemesis_sweep":
                res = await hunt_nemesis_sweep(
                    args.rewind_bin, rootfs, args.seed + i, num_seeds=args.nemesis_seeds
                )
            elif name in dispatch:
                res = await dispatch[name](args.rewind_bin, rootfs, args.seed + i)
            else:
                raise ValueError(f"unknown hunt {name!r}")
            results.append({"status": "passed", **res})
        except Exception as exc:
            import traceback
            tb = traceback.format_exc()
            print(f"\n!!! HUNT FAILED [{name}]: {exc}\n{tb}")
            failures.append({"hunt": name, "error": str(exc)})
            results.append({"status": "FAILED", "hunt": name, "error": str(exc)})

    print("\n=== TIER 2 BUG HUNT SUMMARY ===")
    print(json.dumps(results, indent=2))
    if failures:
        sys.exit(1)


if __name__ == "__main__":
    asyncio.run(main())
