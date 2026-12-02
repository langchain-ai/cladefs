#!/usr/bin/env python3
# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

"""Tier 1 deterministic simulation suite for cladefs on RewindVM.

Runs a multi-node RewindVM cluster with unmodified Linux + unmodified cladefsd,
cladefsctl, cladefs-gc, sqlite_cladefs (via cladefs-rewind-driver), and RustFS
over real ext4 + O_DIRECT + crash-consistent virtio-blk + deterministic virtio-net.

Scenarios:
  0. smoke       Boot 3-node cluster (bucket, host-a, host-b), basic cell I/O,
                 and bit-for-bit replay(machine="every").
  1. power_loss  doc-12 durability contract: Uploaded + partitioned Local commits
                 (verified 0 bucket delivery while partitioned + VIRTIO_BLK_T_FLUSH)
                 + rapid Ordered burst with dirty_sectors > 0 -> host-a crash &
                 restart -> zero torn commits, every Local/Uploaded commit survives
                 byte-for-byte, SQLite PRAGMA integrity_check == ok, cross-host
                 verify on host-b, and replay(machine="every") identical == True.
  2. split_brain Split-brain fencing & takeover under network partition + clock
                 skew/drift: host-a (-5s skew, -2000 ppm) vs host-b (+7.5s skew,
                 +3000 ppm); partition host-a from [bucket, host-b]; host-b takes
                 cell (token 2 > 1) and commits while host-a keeps writing stale
                 data; heal; verify host-a is fenced, host-b's data is 100% intact,
                 cladefs-gc runs cleanly, and replay(machine="every") identical.
  3. disk_enospc Disk governor & real ext4 ENOSPC + cladefs-gc safety: small
                 virtio-blk disk (32 MiB) + tight governor headroom, sustained
                 rolling writes/frees alongside concurrent cladefs-gc sweeps and
                 mid-flight crash/restart -> verify space pressure triggered, zero
                 deadlock, zero corrupt open segment, cladefs-gc never deletes live
                 extents, and replay(machine="every") identical == True.
  4. sweep       Snapshot-branched fault sweep from a warm snapshot: restore warm
                 snapshot across multiple crash timings, packet-drop rates, and
                 partition branches without rebooting, plus restore-determinism
                 equivalence check and replay(machine="every") identical == True.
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

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_REWIND_REPO = Path("/Users/ramon/.t3/worktrees/rewindvm/t3-20624bcf-e9d25a5933b75efa")
DEFAULT_REWIND_BIN = str(DEFAULT_REWIND_REPO / "target" / "debug" / "rewind")
DEFAULT_KERNEL = str(DEFAULT_REWIND_REPO / "target" / "hvf-test-artifacts" / "Image")
DEFAULT_INITRD = str(DEFAULT_REWIND_REPO / "target" / "hvf-test-artifacts" / "initrd")
DEFAULT_ROOTFS = str(REPO_ROOT / "target" / "rewind-artifacts" / "cladefs-rootfs.erofs")

GUEST_DIR = Path(__file__).resolve().parent / "guest"
BUCKET_SCRIPT = GUEST_DIR / "bucket.sh"
HOST_SCRIPT = GUEST_DIR / "host.sh"

SDK_PYTHON = os.environ.get("REWIND_SDK_PYTHON", str(DEFAULT_REWIND_REPO / "sdk" / "python"))
if SDK_PYTHON not in sys.path:
    sys.path.insert(0, SDK_PYTHON)

from rewind import Cluster  # noqa: E402
from rewind.node import NodeHandle  # noqa: E402

TEST_MASTER_KEY = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"


class NodeController:
    """Deterministic interactive command controller over virtio-console."""

    def __init__(self, cluster: Cluster, node: NodeHandle, name: str) -> None:
        self.cluster = cluster
        self.node = node
        self.name = name
        self._cmd_seq = 0

    async def wait_for(
        self,
        needle: str,
        *,
        since_line: int = 0,
        max_steps: int = 600,
        step_ms: int = 100,
    ) -> tuple[int, list[str]]:
        for _ in range(max_steps):
            lines = await self.node.logs()
            for idx in range(since_line, len(lines)):
                if needle in lines[idx]:
                    return idx, lines
            await self.cluster.advance(ms=step_ms)
        lines = await self.node.logs()
        tail = "\n".join(lines[-60:])
        raise AssertionError(
            f"[{self.name}] timed out waiting for {needle!r} (since line {since_line}); "
            f"last 60 log lines:\n{tail}"
        )

    async def run(
        self,
        cmd: str,
        *,
        check: bool = True,
        max_steps: int = 600,
        step_ms: int = 100,
    ) -> tuple[int, str]:
        self._cmd_seq += 1
        cid = f"{self.name}-{self._cmd_seq}"
        start_lines = len(await self.node.logs())
        await self.node.send_input(f"run {cid} {cmd}\n")
        marker = f"CMD_DONE id={cid} rc="
        done_idx, lines = await self.wait_for(
            marker, since_line=start_lines, max_steps=max_steps, step_ms=step_ms
        )
        m = re.search(rf"CMD_DONE id={re.escape(cid)} rc=(\d+)", lines[done_idx])
        assert m is not None, f"malformed CMD_DONE line: {lines[done_idx]!r}"
        rc = int(m.group(1))
        output = "\n".join(lines[start_lines:done_idx])
        if check and rc != 0:
            raise AssertionError(
                f"[{self.name}] command failed (rc={rc}): {cmd}\n--- output ---\n{output}"
            )
        return rc, output

    async def start_bg(
        self,
        cmd: str,
        *,
        max_steps: int = 200,
        step_ms: int = 50,
    ) -> tuple[str, int]:
        self._cmd_seq += 1
        cid = f"{self.name}-bg-{self._cmd_seq}"
        start_lines = len(await self.node.logs())
        await self.node.send_input(f"bg {cid} {cmd}\n")
        await self.wait_for(
            f"BG_STARTED id={cid}", since_line=start_lines, max_steps=max_steps, step_ms=step_ms
        )
        return cid, start_lines

    async def wait_bg(
        self,
        cid: str,
        start_lines: int,
        *,
        check: bool = True,
        max_steps: int = 600,
        step_ms: int = 100,
    ) -> tuple[int, str]:
        marker = f"BG_DONE id={cid} rc="
        done_idx, lines = await self.wait_for(
            marker, since_line=start_lines, max_steps=max_steps, step_ms=step_ms
        )
        m = re.search(rf"BG_DONE id={re.escape(cid)} rc=(\d+)", lines[done_idx])
        assert m is not None, f"malformed BG_DONE line: {lines[done_idx]!r}"
        rc = int(m.group(1))
        output = "\n".join(lines[start_lines:done_idx])
        if check and rc != 0:
            raise AssertionError(
                f"[{self.name}] bg command {cid} failed (rc={rc})\n--- output ---\n{output}"
            )
        return rc, output

    async def dump_daemon_log(self) -> str:
        _, out = await self.run("tail -n 120 /tmp/logs/cladefsd.log 2>/dev/null || true", check=False)
        return out


def first_system_ca_pem() -> str:
    """Returns a single valid PEM CA certificate for reqwest/rustls in minimal rootfs."""
    for candidate in ("/etc/ssl/cert.pem", "/etc/ssl/certs/ca-certificates.crt"):
        p = Path(candidate)
        if p.exists():
            text = p.read_text(errors="ignore")
            m = re.search(
                r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----\n?",
                text,
                re.DOTALL,
            )
            if m:
                return m.group(0)
    raise FileNotFoundError("no host CA bundle found to seed /tmp/ca.pem")


def make_cluster_nodes(
    c: Cluster,
    rootfs: str,
    *,
    host_a_disk_mib: int = 64,
    host_b_disk_mib: int = 64,
    bucket_disk_mib: int = 128,
    host_a_skew_ms: int = 0,
    host_a_drift_ppm: int = 0,
    host_b_skew_ms: int = 0,
    host_b_drift_ppm: int = 0,
    host_a_extra_env: dict[str, str] | None = None,
    host_b_extra_env: dict[str, str] | None = None,
) -> tuple[NodeHandle, NodeHandle, NodeHandle]:
    bucket_text = BUCKET_SCRIPT.read_text()
    host_text = HOST_SCRIPT.read_text()
    ca_pem = first_system_ca_pem()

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

    env_a = {
        "NODE_NAME": "host-a",
        "CLADEFSD_BUCKET": "s3://cladefs",
        "CLADEFSD_TOKEN": "1",
        "CLADEFS_MASTER_KEY": TEST_MASTER_KEY,
        "AWS_ENDPOINT": "http://10.0.0.1:9000",
        "AWS_ACCESS_KEY_ID": "cladefstest",
        "AWS_SECRET_ACCESS_KEY": "cladefstestsecret",
        "AWS_REGION": "us-east-1",
        "AWS_ALLOW_HTTP": "true",
        "SSL_CERT_FILE": "/tmp/ca.pem",
        "DAEMON_MEM_BYTES": "67108864",
    }
    if host_a_extra_env:
        env_a.update(host_a_extra_env)

    env_b = {
        "NODE_NAME": "host-b",
        "CLADEFSD_BUCKET": "s3://cladefs",
        "CLADEFSD_TOKEN": "2",
        "CLADEFS_MASTER_KEY": TEST_MASTER_KEY,
        "AWS_ENDPOINT": "http://10.0.0.1:9000",
        "AWS_ACCESS_KEY_ID": "cladefstest",
        "AWS_SECRET_ACCESS_KEY": "cladefstestsecret",
        "AWS_REGION": "us-east-1",
        "AWS_ALLOW_HTTP": "true",
        "SSL_CERT_FILE": "/tmp/ca.pem",
        "DAEMON_MEM_BYTES": "67108864",
    }
    if host_b_extra_env:
        env_b.update(host_b_extra_env)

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
        clock_drift_ppm=host_a_drift_ppm,
        env=env_a,
        files={"/tmp/host.sh": host_text, "/tmp/ca.pem": ca_pem},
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
        clock_drift_ppm=host_b_drift_ppm,
        env=env_b,
        files={"/tmp/host.sh": host_text, "/tmp/ca.pem": ca_pem},
    )
    return bucket, host_a, host_b


async def boot_and_wait_ready(
    c: Cluster, bucket: NodeHandle, host_a: NodeHandle, host_b: NodeHandle
) -> tuple[NodeController, NodeController, NodeController]:
    await c.start()
    bc = NodeController(c, bucket, "bucket")
    ha = NodeController(c, host_a, "host-a")
    hb = NodeController(c, host_b, "host-b")
    await bc.wait_for("BUCKET_READY", max_steps=600, step_ms=100)
    await ha.wait_for("HOST_READY node=host-a", max_steps=600, step_ms=100)
    await hb.wait_for("HOST_READY node=host-b", max_steps=600, step_ms=100)
    return bc, ha, hb


def extract_cell_id(output: str) -> str:
    for line in reversed(output.strip().splitlines()):
        tok = line.strip()
        if "/" in tok and not tok.startswith("CMD_"):
            return tok
    raise AssertionError(f"could not extract cell ID from output:\n{output}")


def extract_int(pattern: str, text: str) -> int:
    m = re.search(pattern, text)
    assert m is not None, f"pattern {pattern!r} not found in:\n{text}"
    return int(m.group(1))


async def verify_replay(c: Cluster, label: str) -> dict[str, Any]:
    replay = await c.replay(machine="every")
    assert replay.get("identical") is True, f"{label} replay diverged: {replay}"
    return replay


# -----------------------------------------------------------------------------
# Scenario 0: Cluster boot + basic read/write + bit-for-bit replay verification
# -----------------------------------------------------------------------------


async def scenario_smoke(rewind_bin: str, rootfs: str, seed: int) -> dict[str, Any]:
    print(f"\n=== [Scenario 0] Smoke Boot + Cross-Host Bucket Round-Trip + Replay (seed={seed}) ===")
    t0 = time.monotonic()
    async with Cluster(
        f"cladefs-t1-smoke-s{seed}",
        seed=seed,
        epoch=1_733_000_000,
        latency_ms=2,
        max_virtual_ms=120_000,
        keyframes=True,
        rewind_bin=rewind_bin,
    ) as c:
        bucket, host_a, host_b = make_cluster_nodes(c, rootfs)
        _, ha, hb = await boot_and_wait_ready(c, bucket, host_a, host_b)

        _, create_out = await ha.run("/bin/cladefsctl create 33554432")
        cell_id = extract_cell_id(create_out)
        print(f"  created cell {cell_id} on host-a")

        _, wout = await ha.run(
            f"/bin/cladefs-rewind-driver extent-write /run/cladefsd/vms.sock {cell_id} "
            f"--count 5 --blocks 4 --mode uploaded --seed {seed} --tag smokeA"
        )
        assert "EXTENT_WRITE_OK" in wout, wout

        _, vout_a = await ha.run(
            f"/bin/cladefs-rewind-driver extent-verify /run/cladefsd/vms.sock {cell_id} "
            f"--min-commits 5 --expect-tag smokeA"
        )
        assert "VERIFY_OK" in vout_a, vout_a

        # Take over on host-b (token 2) and verify every extent from RustFS.
        await hb.run(f"/bin/cladefsctl take 33554432 {cell_id} 2")
        _, vout_b = await hb.run(
            f"/bin/cladefs-rewind-driver extent-verify /run/cladefsd/vms.sock {cell_id} "
            f"--min-commits 5 --expect-tag smokeA"
        )
        assert "VERIFY_OK" in vout_b and "verified_extents=5" in vout_b, vout_b

        await c.finish(verdict="passed")
        run_id = (c.result or {}).get("id")
        await verify_replay(c, "smoke")
        dt = time.monotonic() - t0
        print(f"  Scenario 0 PASSED in {dt:.1f}s (run_id={run_id}, replay identical=True)")
        return {
            "scenario": "smoke",
            "run_id": run_id,
            "seed": seed,
            "elapsed_s": round(dt, 2),
            "replay_identical": True,
        }


# -----------------------------------------------------------------------------
# Scenario 1: Real host power-loss & WAL / open-segment crash recovery (doc-12)
# -----------------------------------------------------------------------------


async def scenario_power_loss(rewind_bin: str, rootfs: str, seed: int) -> dict[str, Any]:
    print(f"\n=== [Scenario 1] Power-Loss & WAL / Open-Segment Crash Recovery (doc-12, seed={seed}) ===")
    t0 = time.monotonic()
    async with Cluster(
        f"cladefs-t1-powerloss-s{seed}",
        seed=seed,
        epoch=1_733_000_000,
        latency_ms=2,
        max_virtual_ms=180_000,
        keyframes=True,
        rewind_bin=rewind_bin,
    ) as c:
        bucket, host_a, host_b = make_cluster_nodes(c, rootfs)
        _, ha, hb = await boot_and_wait_ready(c, bucket, host_a, host_b)

        # Part A: Extent cell + SQLite cell kept open across partition via session drivers
        # (matching real running VM processes holding open cells when network drops).
        _, create_out = await ha.run("/bin/cladefsctl create 67108864")
        cell_id = extract_cell_id(create_out)

        _, create_sql_out = await ha.run("/bin/cladefsctl create --kind sqlite 33554432")
        sql_cell_id = extract_cell_id(create_sql_out)
        print(f"  extent cell={cell_id}, sqlite cell={sql_cell_id}")

        await ha.run("rm -f /tmp/ext.fifo /tmp/sql.fifo && mkfifo /tmp/ext.fifo /tmp/sql.fifo")
        _, ext_start = await ha.start_bg(
            f"/bin/cladefs-rewind-driver extent-session /run/cladefsd/vms.sock {cell_id} /tmp/ext.fifo"
        )
        await ha.wait_for(f"EXTENT_SESSION_READY cell={cell_id}", since_line=ext_start)
        _, sql_start = await ha.start_bg(
            f"/bin/cladefs-rewind-driver sqlite-session /run/cladefsd/vms.sock {sql_cell_id} /tmp/sql.fifo --unmapped"
        )
        await ha.wait_for(f"SQLITE_SESSION_READY cell={sql_cell_id}", since_line=sql_start)

        # 1. Baseline Uploaded commits (1..=5) — durable in both host-a ext4 and RustFS.
        s1_line = len(await host_a.logs())
        await ha.run(f"echo 'write base 5 8 uploaded {seed} uploaded_base' > /tmp/ext.fifo")
        await ha.wait_for("SESSION_DONE id=base rc=0", since_line=s1_line)

        # Baseline synced SQLite rows (0..10).
        sq1_line = len(await host_a.logs())
        await ha.run("echo 'write sqbase 0 10 base 1' > /tmp/sql.fifo")
        await ha.wait_for("SQLITE_SESSION_DONE id=sqbase rc=0", since_line=sq1_line)

        # 2. Partition host-a from bucket while cells stay OPEN, so NO subsequent commit can upload.
        await c.partition(["host-a"], ["bucket"])
        flushes_before = (await host_a.disk_stats() or {}).get("flushes", 0)

        # Write 5 Ordered commits (6..=10) while partitioned, then advance 600ms so cladefsd's
        # 50ms local flusher syncs them to Local on ext4 (VIRTIO_BLK_T_FLUSH).
        s2_line = len(await host_a.logs())
        await ha.run(f"echo 'write loc 5 8 ordered {seed + 1} local_synced' > /tmp/ext.fifo")
        await ha.wait_for("SESSION_DONE id=loc rc=0", since_line=s2_line)

        # Also write 6 SQLite transactions while partitioned (flushed to Local on ext4).
        sq2_line = len(await host_a.logs())
        await ha.run("echo 'write sqloc 10 6 local_part 0' > /tmp/sql.fifo")
        await ha.wait_for("SQLITE_SESSION_DONE id=sqloc rc=0", since_line=sq2_line)

        # Wait well past cladefsd's 50ms flush cadence so commits 6..=10 & SQLite rows 10..16 are Local.
        await c.advance(ms=600)
        stats_after_local = await host_a.disk_stats()
        assert stats_after_local is not None
        assert stats_after_local["flushes"] > flushes_before, (
            f"expected VIRTIO_BLK_T_FLUSH during Local commit sync: before={flushes_before}, after={stats_after_local}"
        )
        print(
            f"  partitioned Local commits flushed to ext4 "
            f"(flushes {flushes_before} -> {stats_after_local['flushes']})"
        )

        # 3. Kick off a larger Ordered burst (commits 11..=90, 64 KiB each = 5 MiB) and step
        #    in fine 2ms virtual-time increments so we catch virtio-blk's volatile write cache
        #    mid-flight (dirty_sectors > 0, before cladefsd's 50ms flusher calls fsync), then CRASH!
        await host_a.send_input(
            f"bg burst-1 echo 'write burst 80 16 ordered {seed + 2} ordered_burst' > /tmp/ext.fifo\n"
        )
        dirty_seen = 0
        for _ in range(400):
            await c.advance(ms=2)
            st = await host_a.disk_stats()
            assert st is not None
            if st["dirty_sectors"] > 0:
                dirty_seen = st["dirty_sectors"]
                break
        assert dirty_seen > 0, (
            f"expected dirty_sectors > 0 before power-loss crash; last stats={await host_a.disk_stats()}"
        )
        print(f"  crashing host-a with dirty_sectors={dirty_seen} (dropping volatile virtio-blk cache)")

        # Power loss! Drops all unflushed sectors in VirtioBlk volatile cache.
        await host_a.crash()

        # Heal partition so restarted cladefsd can read bucket format gates at boot,
        # while commits 6..=10 exist ONLY in host-a's local ext4 WAL.
        await c.heal()
        pre_restart_lines = len(await host_a.logs())
        await host_a.restart()
        await ha.wait_for("HOST_READY node=host-a", since_line=pre_restart_lines, max_steps=600, step_ms=100)

        post_stats = await host_a.disk_stats()
        assert post_stats is not None and post_stats["power_losses"] == 1, post_stats
        assert post_stats["dirty_dropped_on_crash"] > 0, (
            f"expected dirty_dropped_on_crash > 0: {post_stats}"
        )
        print(
            f"  post-crash disk_stats: power_losses={post_stats['power_losses']}, "
            f"dirty_dropped_on_crash={post_stats['dirty_dropped_on_crash']} sectors"
        )

        # 4. Verify extent cell recovered cleanly on host-a:
        #    - Every Uploaded (1..=5) AND every Local (6..=10) commit MUST survive!
        #    - Zero torn commits: every extent in recovered prefix verifies byte-for-byte!
        _, vout = await ha.run(
            f"/bin/cladefs-rewind-driver extent-verify /run/cladefsd/vms.sock {cell_id} "
            f"--min-commits 10 --max-commits 90 --expect-tag local_synced"
        )
        recovered_commits = extract_int(r"commits=(\d+)", vout)
        verified_extents = extract_int(r"verified_extents=(\d+)", vout)
        assert recovered_commits == verified_extents >= 10, vout
        print(
            f"  host-a recovered {recovered_commits} untorn commits "
            f"(>= 10 Local+Uploaded guaranteed; burst lost {90 - recovered_commits} unflushed Ordered commits)"
        )

        # 5. Verify SQLite cell recovered cleanly: PRAGMA integrity_check == ok & >= 16 rows.
        _, sql_vout = await ha.run(
            f"/bin/cladefs-rewind-driver sqlite-verify /run/cladefsd/vms.sock {sql_cell_id} "
            f"--min-rows 16 --expect-tag local_part --unmapped"
        )
        assert "SQLITE_VERIFY_OK" in sql_vout and "integrity=ok" in sql_vout, sql_vout
        print(f"  SQLite cell recovered cleanly: {sql_vout.strip()}")

        # 6. Sync recovered local commits from host-a to RustFS, then take on host-b and verify!
        await ha.run(f"/bin/cladefsctl sync {cell_id}")
        await ha.run(f"/bin/cladefsctl sync {sql_cell_id}")
        await hb.run(f"/bin/cladefsctl take 67108864 {cell_id} 2")
        _, vout_b = await hb.run(
            f"/bin/cladefs-rewind-driver extent-verify /run/cladefsd/vms.sock {cell_id} "
            f"--min-commits {recovered_commits} --max-commits {recovered_commits} --expect-tag local_synced"
        )
        assert "VERIFY_OK" in vout_b, vout_b
        await hb.run(f"/bin/cladefsctl take --kind sqlite 33554432 {sql_cell_id} 2")
        _, sql_vb = await hb.run(
            f"/bin/cladefs-rewind-driver sqlite-verify /run/cladefsd/vms.sock {sql_cell_id} "
            f"--min-rows 16 --expect-tag local_part --unmapped"
        )
        assert "SQLITE_VERIFY_OK" in sql_vb, sql_vb

        await c.finish(verdict="passed")
        run_id = (c.result or {}).get("id")
        await verify_replay(c, "power_loss")
        dt = time.monotonic() - t0
        print(f"  Scenario 1 PASSED in {dt:.1f}s (run_id={run_id}, replay identical=True)")
        return {
            "scenario": "power_loss",
            "run_id": run_id,
            "seed": seed,
            "dirty_sectors_at_crash": dirty_seen,
            "recovered_commits": recovered_commits,
            "elapsed_s": round(dt, 2),
            "replay_identical": True,
        }


# -----------------------------------------------------------------------------
# Scenario 2: Split-brain fencing & takeover under partition + clock skew
# -----------------------------------------------------------------------------


async def scenario_split_brain(rewind_bin: str, rootfs: str, seed: int) -> dict[str, Any]:
    print(f"\n=== [Scenario 2] Split-Brain Fencing & Takeover + Clock Skew (seed={seed}) ===")
    t0 = time.monotonic()
    async with Cluster(
        f"cladefs-t1-splitbrain-s{seed}",
        seed=seed,
        epoch=1_733_000_000,
        latency_ms=3,
        max_virtual_ms=180_000,
        keyframes=True,
        rewind_bin=rewind_bin,
    ) as c:
        bucket, host_a, host_b = make_cluster_nodes(
            c,
            rootfs,
            host_a_skew_ms=-5000,
            host_a_drift_ppm=-2000,
            host_b_skew_ms=7500,
            host_b_drift_ppm=3000,
        )
        _, ha, hb = await boot_and_wait_ready(c, bucket, host_a, host_b)

        _, create_out = await ha.run("/bin/cladefsctl create 67108864")
        cell_id = extract_cell_id(create_out)

        # Keep host-a's CellClient open across the partition (real split-brain VM writer).
        await ha.run("rm -f /tmp/sb.fifo && mkfifo /tmp/sb.fifo")
        _, sb_start = await ha.start_bg(
            f"/bin/cladefs-rewind-driver extent-session /run/cladefsd/vms.sock {cell_id} /tmp/sb.fifo"
        )
        await ha.wait_for(f"EXTENT_SESSION_READY cell={cell_id}", since_line=sb_start)

        # Baseline Uploaded commits 1..=5 from host-a (token 1).
        l0 = len(await host_a.logs())
        await ha.run(f"echo 'write base 5 4 uploaded {seed} hostA_base' > /tmp/sb.fifo")
        await ha.wait_for("SESSION_DONE id=base rc=0", since_line=l0)

        # Partition host-a from [bucket, host-b].
        await c.partition(["host-a"], ["bucket", "host-b"])
        print("  partitioned host-a from [bucket, host-b]")

        # While partitioned:
        # 1) host-b takes over the cell with higher fencing token (2 > 1) and commits 6 new extents.
        await hb.run(f"/bin/cladefsctl take 67108864 {cell_id} 2")
        await hb.run(
            f"/bin/cladefs-rewind-driver extent-write /run/cladefsd/vms.sock {cell_id} "
            f"--count 6 --blocks 4 --mode uploaded --seed {seed + 10} --tag hostB_takeover"
        )
        # 2) Simultaneously, stale host-a keeps committing Ordered writes into its open cell's WAL!
        l1 = len(await host_a.logs())
        await ha.run(f"echo 'write stale 5 4 ordered {seed + 99} hostA_stale' > /tmp/sb.fifo")
        await ha.wait_for("SESSION_DONE id=stale rc=0", since_line=l1)
        await c.advance(ms=300)

        # Heal the partition so stale host-a's uploader attempts to upload & swap head in RustFS!
        await c.heal()
        print("  healed partition; checking that stale host-a is fenced")
        await c.advance(ms=1500)

        # Attempt explicit sync and uploaded commit from stale host-a: MUST be rejected!
        sync_rc, sync_out = await ha.run(f"/bin/cladefsctl sync {cell_id}", check=False)
        l2 = len(await host_a.logs())
        await ha.run(f"echo 'write post 1 4 uploaded {seed + 199} hostA_postheal' > /tmp/sb.fifo")
        done_idx, lines = await ha.wait_for("SESSION_DONE id=post rc=", since_line=l2)
        write_rc = extract_int(r"rc=(\d+)", lines[done_idx])
        write_out = "\n".join(lines[l2 : done_idx + 1])
        print(
            f"  stale host-a sync rc={sync_rc} ({sync_out.strip()[:120]}), "
            f"post-heal write rc={write_rc} ({write_out.strip()[:120]})"
        )
        assert sync_rc != 0 or write_rc != 0, (
            f"BUG: fenced host-a was NOT rejected!\nsync_out={sync_out}\nwrite_out={write_out}"
        )

        # host-b commits 3 more Uploaded extents and verifies NO stale host-a data leaked!
        await hb.run(
            f"/bin/cladefs-rewind-driver extent-write /run/cladefsd/vms.sock {cell_id} "
            f"--count 3 --blocks 4 --mode uploaded --seed {seed + 20} --tag hostB_postheal"
        )
        _, vout_b = await hb.run(
            f"/bin/cladefs-rewind-driver extent-verify /run/cladefsd/vms.sock {cell_id} "
            f"--min-commits 14 --max-commits 14 --expect-tag hostB_postheal --forbid-tag hostA_stale"
        )
        assert "VERIFY_OK" in vout_b and "verified_extents=14" in vout_b, vout_b

        # Run cladefs-gc pass against the bucket and re-verify host-b's data is untouched.
        _, gc_out = await hb.run("/bin/cladefs-gc s3://cladefs")
        print(f"  cladefs-gc sweep completed cleanly")
        _, vout_b2 = await hb.run(
            f"/bin/cladefs-rewind-driver extent-verify /run/cladefsd/vms.sock {cell_id} "
            f"--min-commits 14 --max-commits 14 --expect-tag hostB_postheal --forbid-tag hostA_stale"
        )
        assert "VERIFY_OK" in vout_b2, vout_b2

        await c.finish(verdict="passed")
        run_id = (c.result or {}).get("id")
        await verify_replay(c, "split_brain")
        dt = time.monotonic() - t0
        print(f"  Scenario 2 PASSED in {dt:.1f}s (run_id={run_id}, replay identical=True)")
        return {
            "scenario": "split_brain",
            "run_id": run_id,
            "seed": seed,
            "stale_sync_rc": sync_rc,
            "stale_write_rc": write_rc,
            "elapsed_s": round(dt, 2),
            "replay_identical": True,
        }


# -----------------------------------------------------------------------------
# Scenario 3: Disk governor & real ext4 ENOSPC + cladefs-gc safety
# -----------------------------------------------------------------------------


async def scenario_disk_enospc_gc(rewind_bin: str, rootfs: str, seed: int) -> dict[str, Any]:
    print(f"\n=== [Scenario 3] Disk Governor & ext4 ENOSPC + cladefs-gc Safety (seed={seed}) ===")
    t0 = time.monotonic()
    async with Cluster(
        f"cladefs-t1-enospc-gc-s{seed}",
        seed=seed,
        epoch=1_733_000_000,
        latency_ms=2,
        max_virtual_ms=240_000,
        keyframes=True,
        rewind_bin=rewind_bin,
    ) as c:
        # Give host-a a small 32 MiB real ext4 virtio-blk disk and a tight disk governor cap
        # (6 MiB total allowance, 20% headroom) so sustained writes reliably hit disk governor
        # backpressure / ENOSPC while rolling frees generate garbage for cladefs-gc!
        bucket, host_a, host_b = make_cluster_nodes(
            c,
            rootfs,
            host_a_disk_mib=32,
            host_b_disk_mib=64,
            host_a_extra_env={
                "CLADEFSD_DISK_HEADROOM": "20%",
                "CLADEFSD_DISK_BYTES": "6291456",
                "CLADEFSD_PART_CACHE_BYTES": "1048576",
            },
        )
        _, ha, hb = await boot_and_wait_ready(c, bucket, host_a, host_b)

        _, disks_out = await ha.run("/bin/cladefsctl disks --json")
        print(f"  host-a disks: {disks_out.strip()[:200]}")

        _, create_out = await ha.run("/bin/cladefsctl create 67108864")
        cell_id = extract_cell_id(create_out)

        # Phase 1: Drive sustained writes (256 KiB per extent = 64 blocks) with rolling free-window
        # of 8 live extents (16 MiB total written on a 6 MiB disk cap!) while cladefs-gc runs
        # concurrently on host-b!
        pressure_cid, pressure_start = await ha.start_bg(
            f"/bin/cladefs-rewind-driver extent-pressure /run/cladefsd/vms.sock {cell_id} "
            f"--target-commits 40 --blocks 64 --free-window 8 --seed {seed} --tag pressure1 "
            f"--upload-every 6 --max-enospc 200 --retry-sleep-ms 50"
        )

        # Run 3 concurrent cladefs-gc passes from host-b while host-a is under pressure.
        for gc_round in range(1, 4):
            await c.advance(ms=400)
            gc_rc, _ = await hb.run("/bin/cladefs-gc s3://cladefs", check=False)
            print(f"  concurrent cladefs-gc pass {gc_round} rc={gc_rc}")
            assert gc_rc == 0, f"cladefs-gc pass {gc_round} failed"

        _, pout1 = await ha.wait_bg(pressure_cid, pressure_start, max_steps=1200, step_ms=100)
        enospc_hits = extract_int(r"PRESSURE_DONE[^\n]*enospc_hits=(\d+)", pout1)
        commits_p1 = extract_int(r"PRESSURE_DONE[^\n]*commits=(\d+)", pout1)
        print(f"  phase 1 completed: commits={commits_p1}, enospc_hits={enospc_hits}")

        # Phase 2: Open session BEFORE partitioning so WAL builds up against the 6 MiB disk
        # governor cap while partitioned (guaranteeing disk-governor ENOSPC + dirty sectors).
        await ha.run("rm -f /tmp/enospc.fifo && mkfifo /tmp/enospc.fifo")
        _, es_start = await ha.start_bg(
            f"/bin/cladefs-rewind-driver extent-session /run/cladefsd/vms.sock {cell_id} /tmp/enospc.fifo"
        )
        await ha.wait_for(f"EXTENT_SESSION_READY cell={cell_id}", since_line=es_start)
        await c.partition(["host-a"], ["bucket"])
        burst_start = len(await host_a.logs())
        await host_a.send_input(
            f"bg p2-burst echo 'write p2 30 64 ordered {seed + 50} pressure_burst' > /tmp/enospc.fifo\n"
        )
        burst_enospc = False
        dirty_seen = 0
        for _ in range(400):
            await c.advance(ms=5)
            lines = await host_a.logs()
            if any("ENOSPC" in ln for ln in lines[burst_start:]):
                burst_enospc = True
            st = await host_a.disk_stats()
            if st and st["dirty_sectors"] > 0:
                dirty_seen = st["dirty_sectors"]
            if burst_enospc and dirty_seen > 0:
                break
        print(
            f"  phase 2 pressure before mid-flight crash: "
            f"phase1_enospc={enospc_hits}, phase2_enospc={burst_enospc}, dirty_sectors={dirty_seen}"
        )
        assert enospc_hits > 0 or burst_enospc, (
            "expected disk governor / ext4 ENOSPC to trigger under tight 6 MiB cap on 32 MiB disk"
        )

        # Mid-flight crash under disk pressure!
        await host_a.crash()
        await c.heal()

        # Run a cladefs-gc sweep while host-a is down!
        await hb.run("/bin/cladefs-gc s3://cladefs")

        # Restart host-a and verify clean WAL/open-segment recovery with zero corruption.
        pre_restart = len(await host_a.logs())
        await host_a.restart()
        await ha.wait_for("HOST_READY node=host-a", since_line=pre_restart, max_steps=600, step_ms=100)

        _, vout_a = await ha.run(
            f"/bin/cladefs-rewind-driver extent-verify /run/cladefsd/vms.sock {cell_id} "
            f"--min-commits {commits_p1}"
        )
        recovered_commits = extract_int(r"commits=(\d+)", vout_a)
        verified_live = extract_int(r"verified_extents=(\d+)", vout_a)
        assert verified_live >= 8, vout_a
        print(
            f"  post-crash recovery clean: commits={recovered_commits}, "
            f"verified_live_extents={verified_live}"
        )

        # Sync recovered state to bucket, run another cladefs-gc pass, and verify on host-b!
        await ha.run(f"/bin/cladefsctl sync {cell_id}")
        await hb.run("/bin/cladefs-gc s3://cladefs")
        await hb.run(f"/bin/cladefsctl take 67108864 {cell_id} 2")
        _, vout_b = await hb.run(
            f"/bin/cladefs-rewind-driver extent-verify /run/cladefsd/vms.sock {cell_id} "
            f"--min-commits {recovered_commits} --max-commits {recovered_commits}"
        )
        assert "VERIFY_OK" in vout_b, vout_b

        await c.finish(verdict="passed")
        run_id = (c.result or {}).get("id")
        await verify_replay(c, "disk_enospc_gc")
        dt = time.monotonic() - t0
        print(f"  Scenario 3 PASSED in {dt:.1f}s (run_id={run_id}, replay identical=True)")
        return {
            "scenario": "disk_enospc_gc",
            "run_id": run_id,
            "seed": seed,
            "phase1_enospc_hits": enospc_hits,
            "phase2_enospc": burst_enospc,
            "recovered_commits": recovered_commits,
            "verified_live_extents": verified_live,
            "elapsed_s": round(dt, 2),
            "replay_identical": True,
        }


# -----------------------------------------------------------------------------
# Scenario 4: Snapshot-branched fault sweep from warm snapshot
# -----------------------------------------------------------------------------


async def scenario_snapshot_sweep(rewind_bin: str, rootfs: str, seed: int) -> dict[str, Any]:
    print(f"\n=== [Scenario 4] Snapshot-Branched Fault Sweep (seed={seed}) ===")
    t0 = time.monotonic()
    branches_summary: list[dict[str, Any]] = []

    with tempfile.TemporaryDirectory(prefix="cladefs-rewind-sweep-") as td:
        snap_path = Path(td) / "warm.rwcsnap"

        # 1. Boot once, initialize warm cell with 5 Uploaded baseline commits, capture warm snapshot.
        async with Cluster(
            f"cladefs-t1-sweep-warm-s{seed}",
            seed=seed,
            epoch=1_733_000_000,
            latency_ms=2,
            max_virtual_ms=240_000,
            keyframes=True,
            rewind_bin=rewind_bin,
        ) as c:
            bucket, host_a, host_b = make_cluster_nodes(c, rootfs)
            _, ha, hb = await boot_and_wait_ready(c, bucket, host_a, host_b)

            _, create_out = await ha.run("/bin/cladefsctl create 67108864")
            cell_id = extract_cell_id(create_out)
            await ha.run(
                f"/bin/cladefs-rewind-driver extent-write /run/cladefsd/vms.sock {cell_id} "
                f"--count 5 --blocks 4 --mode uploaded --seed {seed} --tag warm_base"
            )
            warm_snap = await c.snapshot("warm")
            await c.save_snapshot(str(snap_path), name="warm")
            t_warm = time.monotonic() - t0
            print(f"  captured 'warm' snapshot for cell {cell_id} in {t_warm:.1f}s")

            # Helper for a crash-timing + packet-drop branch restored from in-memory warm_snap.
            async def run_crash_branch(
                label: str, crash_after_ms: int, drop_ppm: int, latency_ms: int
            ) -> tuple[int, str]:
                tb = time.monotonic()
                await c.restore(warm_snap)
                # Reset command counter offset cleanly (each restore resets guest state too).
                ha_b = NodeController(c, host_a, "host-a")
                hb_b = NodeController(c, host_b, "host-b")

                if drop_ppm > 0 or latency_ms > 2:
                    await c.set_link("host-a", "bucket", latency_ms=latency_ms, drop_ppm=drop_ppm)

                await ha_b.start_bg(
                    f"/bin/cladefs-rewind-driver extent-write /run/cladefsd/vms.sock {cell_id} "
                    f"--count 15 --blocks 6 --mode mixed --upload-every 5 "
                    f"--seed {seed + crash_after_ms} --tag {label}"
                )
                await c.advance(ms=crash_after_ms)
                await host_a.crash()
                # Clear drop rate before restart so reboot + sync proceeds cleanly.
                await c.set_link("host-a", "bucket", latency_ms=2, drop_ppm=0)
                pre = len(await host_a.logs())
                await host_a.restart()
                await ha_b.wait_for("HOST_READY node=host-a", since_line=pre, max_steps=600, step_ms=100)
                _, vout = await ha_b.run(
                    f"/bin/cladefs-rewind-driver extent-verify /run/cladefsd/vms.sock {cell_id} "
                    f"--min-commits 5 --expect-tag warm_base"
                )
                rec = extract_int(r"commits=(\d+)", vout)
                # Also verify cross-host bucket readability after sync.
                await ha_b.run(f"/bin/cladefsctl sync {cell_id}")
                await hb_b.run(f"/bin/cladefsctl take 67108864 {cell_id} 2")
                _, vb = await hb_b.run(
                    f"/bin/cladefs-rewind-driver extent-verify /run/cladefsd/vms.sock {cell_id} "
                    f"--min-commits {rec} --max-commits {rec}"
                )
                assert "VERIFY_OK" in vb, vb
                dt_b = time.monotonic() - tb
                print(
                    f"  branch {label}: crash_after={crash_after_ms}ms drop_ppm={drop_ppm} "
                    f"-> recovered={rec} commits in {dt_b:.1f}s"
                )
                return rec, vout.strip()

            # Branch 1: early crash, clean network
            rec1, out1 = await run_crash_branch("early_clean", crash_after_ms=120, drop_ppm=0, latency_ms=2)
            branches_summary.append({"branch": "early_clean", "recovered": rec1})

            # Branch 2: mid crash + 5% packet loss + 15ms latency
            rec2, _ = await run_crash_branch("mid_lossy", crash_after_ms=300, drop_ppm=50_000, latency_ms=15)
            branches_summary.append({"branch": "mid_lossy", "recovered": rec2})

            # Branch 3: late crash + 10% packet loss + 25ms latency
            rec3, _ = await run_crash_branch("late_lossy", crash_after_ms=600, drop_ppm=100_000, latency_ms=25)
            branches_summary.append({"branch": "late_lossy", "recovered": rec3})

            # Branch 4: repeat Branch 1 from warm_snap and assert IDENTICAL recovery!
            rec1_repeat, out1_repeat = await run_crash_branch(
                "early_clean", crash_after_ms=120, drop_ppm=0, latency_ms=2
            )
            assert rec1 == rec1_repeat and out1 == out1_repeat, (
                f"restore determinism mismatch:\n  run1: {out1}\n  run2: {out1_repeat}"
            )
            branches_summary.append({"branch": "early_clean_repeat", "recovered": rec1_repeat, "exact_match": True})

            await c.finish(verdict="passed")
            warm_run_id = (c.result or {}).get("id")
            await verify_replay(c, "sweep_warm")

        # 2. Verify persistent v10 .rwcsnap reopen via Cluster.from_snapshot() with a partition+takeover branch!
        async with await Cluster.from_snapshot(
            str(snap_path),
            name=f"cladefs-t1-sweep-reopen-s{seed}",
            keyframes=True,
            rewind_bin=rewind_bin,
        ) as c2:
            ha2 = NodeController(c2, c2.node("host-a"), "host-a")
            hb2 = NodeController(c2, c2.node("host-b"), "host-b")
            await c2.set_link("host-b", "bucket", latency_ms=20, drop_ppm=50_000)
            await c2.partition(["host-a"], ["bucket", "host-b"])
            await hb2.run(f"/bin/cladefsctl take 67108864 {cell_id} 2")
            await hb2.run(
                f"/bin/cladefs-rewind-driver extent-write /run/cladefsd/vms.sock {cell_id} "
                f"--count 4 --blocks 4 --mode uploaded --seed {seed + 777} --tag reopen_lossy_b"
            )
            await c2.heal()
            await c2.set_link("host-b", "bucket", latency_ms=2, drop_ppm=0)
            _, vb2 = await hb2.run(
                f"/bin/cladefs-rewind-driver extent-verify /run/cladefsd/vms.sock {cell_id} "
                f"--min-commits 9 --max-commits 9 --expect-tag reopen_lossy_b"
            )
            assert "VERIFY_OK" in vb2, vb2
            await c2.finish(verdict="passed")
            reopen_run_id = (c2.result or {}).get("id")
            await verify_replay(c2, "sweep_reopen")
            branches_summary.append({"branch": "from_snapshot_lossy_takeover", "recovered": 9, "run_id": reopen_run_id})

    dt = time.monotonic() - t0
    print(
        f"  Scenario 4 PASSED in {dt:.1f}s "
        f"(warm_run={warm_run_id}, reopen_run={reopen_run_id}, replay identical=True)"
    )
    return {
        "scenario": "sweep",
        "run_id": warm_run_id,
        "reopen_run_id": reopen_run_id,
        "seed": seed,
        "branches": branches_summary,
        "elapsed_s": round(dt, 2),
        "replay_identical": True,
    }


async def main() -> None:
    parser = argparse.ArgumentParser(description="Tier 1 RewindVM deterministic simulation tests for cladefs")
    parser.add_argument(
        "--scenarios",
        default="smoke,power_loss,split_brain,disk_enospc,sweep",
        help="Comma-separated list of scenarios to run (default: all)",
    )
    parser.add_argument("--seed", type=int, default=42, help="Base deterministic seed")
    parser.add_argument("--rewind-bin", default=os.environ.get("REWIND_BIN", DEFAULT_REWIND_BIN))
    parser.add_argument("--kernel", default=os.environ.get("REWIND_KERNEL", DEFAULT_KERNEL))
    parser.add_argument("--initrd", default=os.environ.get("REWIND_INITRD", DEFAULT_INITRD))
    parser.add_argument("--rootfs", default=os.environ.get("CLADEFS_REWIND_ROOTFS", DEFAULT_ROOTFS))
    args = parser.parse_args()

    for label, path in [
        ("rewind_bin", args.rewind_bin),
        ("kernel", args.kernel),
        ("initrd", args.initrd),
        ("rootfs", args.rootfs),
    ]:
        if not Path(path).exists():
            raise FileNotFoundError(f"missing {label}: {path}")

    # RewindVM reads REWIND_KERNEL and REWIND_INITRD from the process environment.
    os.environ["REWIND_KERNEL"] = str(Path(args.kernel).resolve())
    os.environ["REWIND_INITRD"] = str(Path(args.initrd).resolve())

    wanted = [s.strip() for s in args.scenarios.split(",") if s.strip()]
    dispatch = {
        "smoke": scenario_smoke,
        "power_loss": scenario_power_loss,
        "split_brain": scenario_split_brain,
        "disk_enospc": scenario_disk_enospc_gc,
        "sweep": scenario_snapshot_sweep,
    }
    for name in wanted:
        if name not in dispatch:
            raise ValueError(f"unknown scenario {name!r}; valid: {list(dispatch)}")

    results = []
    for i, name in enumerate(wanted):
        res = await dispatch[name](
            args.rewind_bin,
            str(Path(args.rootfs).resolve()),
            args.seed + i,
        )
        results.append(res)

    print("\n=== TIER 1 REWINDVM SUMMARY ===")
    print(json.dumps(results, indent=2))
    print("ALL REQUESTED TIER 1 SCENARIOS PASSED")


if __name__ == "__main__":
    asyncio.run(main())
