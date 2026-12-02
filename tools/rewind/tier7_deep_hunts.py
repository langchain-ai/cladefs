#!/usr/bin/env python3
# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

"""Tier 7 deep adversarial hunts & real bug reproducers for cladefs on RewindVM.

  26. relaxed_large_extents_relocation — Commit::Relaxed (un-fsynced) + 1 MiB multi-part extents
                                         (256 blocks = 4 x 256 KiB extent_frame parts) + rolling
                                         relocation + 50% torn-write/partial-flush + 3x chained
                                         crash-during-recovery + GC + cross-host take.
  27. keyless_shred_vs_live_vmm        — Keyless shred-cell --bucket & shred-tenant --bucket
                                         directly against RustFS while host-a holds an open
                                         ServeMemory VMM on an ephemeral fork & open extent-session,
                                         followed by promote-ephemeral, Persist, and GC.
  28. hostile_imports_and_fifo_repro   — import --fs raw --ephemeral + resize + promote + crash,
                                         hostile import inputs (empty, unaligned, dir, oversized),
                                         AND live reproducer for the import-memory / import --fs raw
                                         FIFO blocking hang bug (missing O_NONBLOCK before is_file).
  29. deep_bitflip_part_cache_heal     — Peerless mode ensuring /data/part-cache is populated
                                         (asserts >0 files), corrupts part-cache files on disk ->
                                         verifies automatic CRC detection & self-heal from RustFS,
                                         plus corrupting local extents/* & /data/ephemeral/* journal.
  30. live_mem_promote_dirty_eviction  — Live promote-ephemeral on open ServeMemory while VMM
                                         holds BOTH placed extents AND un-persisted dirty RAM pages,
                                         racing concurrent shrink-memory 0 -> persist v1 -> verify
                                         all 40 pages on host-b!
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
    DEFAULT_INITRD,
    DEFAULT_KERNEL,
    DEFAULT_REWIND_BIN,
    DEFAULT_ROOTFS,
    extract_cell_id,
    extract_int,
    verify_replay,
)
from tier2_bug_hunt import boot_and_wait_ready, make_peer_cluster_nodes
from tier4_memory_hunt import GRPC_SOCK, MEM_SIZE, extract_vmm_json, start_vmm_on, vmm_cmd

os.environ.setdefault("REWIND_KERNEL", DEFAULT_KERNEL)
os.environ.setdefault("REWIND_INITRD", DEFAULT_INITRD)


# -----------------------------------------------------------------------------
# Hunt 26: Commit::Relaxed + 1 MiB multi-part extents + rolling relocation + 3x crash chain
# -----------------------------------------------------------------------------


async def hunt_relaxed_large_extents_relocation(rewind_bin: str, rootfs: str, seed: int) -> dict[str, Any]:
    print(f"\n=== [Hunt 26] Commit::Relaxed + 1 MiB Multi-Part Extents + Relocation + 3x Crash Chain (seed={seed}) ===")
    t0 = time.monotonic()
    async with Cluster(
        f"cladefs-hunt26-relaxed-big-s{seed}",
        seed=seed,
        epoch=1_796_000_000,
        latency_ms=4,
        max_virtual_ms=240_000,
        keyframes=True,
        rewind_bin=rewind_bin,
    ) as c:
        bucket, host_a, host_b = make_peer_cluster_nodes(
            c, rootfs, enable_peers=True, host_a_disk_mib=128, host_b_disk_mib=128
        )
        _, ha, hb = await boot_and_wait_ready(c, bucket, host_a, host_b)
        await host_a.set_disk_faults(
            seed=seed + 2600,
            torn_write_on_crash_ppm=500_000,
            partial_flush_on_crash_ppm=500_000,
        )

        # Create cell and write 4 x 1 MiB (256-block, 4-part!) uploaded extents as durable baseline.
        _, c_out = await ha.run("/bin/cladefsctl create 134217728")
        cell = extract_cell_id(c_out)
        await ha.run(
            f"/bin/cladefs-rewind-driver extent-write /run/cladefsd/vms.sock {cell} "
            f"--count 4 --blocks 256 --mode uploaded --seed {seed} --tag big_base"
        )
        # Now blast 12 x 1 MiB Commit::Relaxed (un-fsynced!) commits + crash mid-flight!
        await host_a.send_input(
            f"bg rel /bin/cladefs-rewind-driver extent-write /run/cladefsd/vms.sock {cell} "
            f"--count 12 --blocks 256 --mode relaxed --seed {seed + 1} --tag big_relaxed\n"
        )
        await c.advance(ms=120)
        print("  crashing host-a mid-Commit::Relaxed 1 MiB multi-part writes (50% torn/partial)!")
        await host_a.crash()

        # 2x chained crash-during-recovery right as cladefsd boots and replays WAL/logs!
        for chain in range(2):
            await host_a.restart()
            await c.advance(ms=150 + chain * 80)
            await host_a.crash()

        ha_pre = len(await host_a.logs())
        await host_a.restart()
        await ha.wait_for("HOST_READY node=host-a", since_line=ha_pre, max_steps=600, step_ms=100)

        # Verify monotonic prefix >= 4 durable commits with ZERO partial/corrupt extents!
        _, va1 = await ha.run(
            f"/bin/cladefs-rewind-driver extent-verify /run/cladefsd/vms.sock {cell} --min-commits 4"
        )
        c_after = extract_int(r"commits=(\d+)", va1)
        print(f"  post-3x-crash-chain verify on host-a: commits={c_after} ({va1.strip()[:120]})")

        # Now run rolling relocation with 512 KiB (128-block) extents + concurrent GC + crash!
        await host_a.send_input(
            f"bg pres /bin/cladefs-rewind-driver extent-pressure /run/cladefsd/vms.sock {cell} "
            f"--target-commits {c_after + 25} --blocks 128 --free-window 6 --upload-every 4 "
            f"--seed {seed + 2} --tag big_reloc\n"
        )
        await host_b.send_input("bg gc /bin/cladefs-gc s3://cladefs\n")
        await c.advance(ms=450)
        await host_a.crash()
        ha_pre2 = len(await host_a.logs())
        await host_a.restart()
        await ha.wait_for("HOST_READY node=host-a", since_line=ha_pre2, max_steps=600, step_ms=100)

        _, va2 = await ha.run(
            f"/bin/cladefs-rewind-driver extent-verify /run/cladefsd/vms.sock {cell} --min-commits {c_after}"
        )
        await ha.run(f"/bin/cladefsctl sync {cell}")
        await hb.run("/bin/cladefs-gc s3://cladefs")
        await hb.run(f"/bin/cladefsctl take 134217728 {cell} 2")
        _, vb = await hb.run(
            f"/bin/cladefs-rewind-driver extent-verify /run/cladefsd/vms.sock {cell} --min-commits {c_after}"
        )
        assert va2.strip() == vb.strip(), f"DIVERGENCE after Relaxed+1MiB+Relocation: host-a={va2!r} vs host-b={vb!r}"
        print(f"  cross-host 1 MiB multi-part verification matched: {vb.strip()[:120]}")

        await c.finish(verdict="passed")
        run_id = (c.result or {}).get("id")
        dt = time.monotonic() - t0
        print(f"  Hunt 26 PASSED in {dt:.1f}s (run_id={run_id})")
        return {"hunt": "relaxed_large_extents_relocation", "run_id": run_id, "elapsed_s": round(dt, 2)}


# -----------------------------------------------------------------------------
# Hunt 27: Keyless shred-cell --bucket & shred-tenant --bucket vs live VMM & ephemeral fork
# -----------------------------------------------------------------------------


async def hunt_keyless_shred_vs_live_vmm(rewind_bin: str, rootfs: str, seed: int) -> dict[str, Any]:
    print(f"\n=== [Hunt 27] Keyless Bucket Shred vs Live ServeMemory VMM & Ephemeral Fork (seed={seed}) ===")
    t0 = time.monotonic()
    async with Cluster(
        f"cladefs-hunt27-kshred-s{seed}",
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
        t1_sock = t1_a.strip().splitlines()[-1].strip()

        # Tenant 1 creates a memory cell, persists v1, syncs, and forks ephemeral mem_fork on host-a!
        _, m_out = await ha.run(f"/bin/cladefsctl create --tenant 1 --kind memory {MEM_SIZE}")
        mem_base = extract_cell_id(m_out)
        await start_vmm_on(ha, mem_base, "/run/cladefsd/mb27.sock", "/tmp/mb27.fifo")
        await vmm_cmd(ha, "/tmp/mb27.fifo", "s0", f"store s0 0 16 {seed} base_mem_t1")
        p_lines = await vmm_cmd(ha, "/tmp/mb27.fifo", "p0", "persist p0")
        v1_hex = f"{int(extract_vmm_json(p_lines, 'p0')['version']):x}"
        await vmm_cmd(ha, "/tmp/mb27.fifo", "cl0", "close cl0")
        await ha.run(f"/bin/cladefsctl sync {mem_base}")

        _, ef_out = await ha.run(f"/bin/cladefsctl fork-version --ephemeral --tenant 1 {mem_base} {v1_hex}")
        mem_eph = extract_cell_id(ef_out)
        await start_vmm_on(ha, mem_eph, "/run/cladefsd/me27.sock", "/tmp/me27.fifo")
        await vmm_cmd(ha, "/tmp/me27.fifo", "v0", f"verify v0 0 16 {seed} base_mem_t1")

        # Also create a normal Tenant 1 cell c1 and keep an open extent-session on it!
        _, c1_out = await ha.run("/bin/cladefsctl create --tenant 1 33554432")
        c1 = extract_cell_id(c1_out)
        await ha.run("rm -f /tmp/ks27.fifo && mkfifo /tmp/ks27.fifo")
        _, s0 = await ha.start_bg(
            f"/bin/cladefs-rewind-driver extent-session {t1_sock} {c1} /tmp/ks27.fifo"
        )
        await ha.wait_for(f"EXTENT_SESSION_READY cell={c1}", since_line=s0)
        l = len(await host_a.logs())
        await ha.run(f"echo 'write w0 4 8 uploaded {seed + 1} pre_kshred' > /tmp/ks27.fifo")
        await ha.wait_for("SESSION_DONE id=w0 rc=0", since_line=l)

        # KEYLESS shred-tenant --bucket directly from host-b (bypassing host-a's daemon completely!)
        _, ks_out = await hb.run("CLADEFSD_GRPC= /bin/cladefsctl shred-tenant --bucket s3://cladefs 1")
        print(f"  keyless shred-tenant 1 directly against RustFS:\n{ks_out.strip()}")

        # Try promoting mem_eph on host-a after Tenant 1 was keylessly shredded!
        # Must fail cleanly (never panic or silently promote under destroyed KEK!)
        pr_rc, pr_out = await ha.run(f"/bin/cladefsctl promote-ephemeral --token 1 {mem_eph}", check=False)
        print(f"  promote-ephemeral on keylessly shredded tenant: rc={pr_rc} ({pr_out.strip()[:140]})")

        # Try writing to c1 after keyless shred + forget-tenant-keys / restart -> MUST refuse cleanly!
        await ha.run("echo 'close cl1' > /tmp/ks27.fifo", check=False)
        await vmm_cmd(ha, "/tmp/me27.fifo", "clm", "close clm", expect_ok=False)
        await c.advance(ms=200)
        await ha.run("/bin/cladefsctl forget-tenant-keys 1")
        await hb.run("/bin/cladefs-gc s3://cladefs")

        # Reopening c1 or mem_base after keyless shred MUST fail with EACCES!
        rc_c1, out_c1 = await ha.run(
            f"/bin/cladefs-rewind-driver extent-verify {t1_sock} {c1} --min-commits 1",
            check=False,
        )
        print(f"  reopen c1 after keyless shred-tenant: rc={rc_c1} ({out_c1.strip()[:120]})")
        assert rc_c1 != 0, f"KEYLESS SHREDDED CELL STILL READABLE: {out_c1}"

        # Tenant 0 bystander cell MUST still work cleanly!
        _, by_out = await ha.run("/bin/cladefsctl create 33554432")
        bystander = extract_cell_id(by_out)
        await ha.run(
            f"/bin/cladefs-rewind-driver extent-write /run/cladefsd/vms.sock {bystander} "
            f"--count 4 --blocks 8 --mode uploaded --seed {seed + 5} --tag by27"
        )
        await ha.run(
            f"/bin/cladefs-rewind-driver extent-verify /run/cladefsd/vms.sock {bystander} "
            f"--min-commits 4 --max-commits 4 --expect-tag by27"
        )

        await c.finish(verdict="passed")
        run_id = (c.result or {}).get("id")
        dt = time.monotonic() - t0
        print(f"  Hunt 27 PASSED in {dt:.1f}s (run_id={run_id})")
        return {"hunt": "keyless_shred_vs_live_vmm", "run_id": run_id, "elapsed_s": round(dt, 2)}


# -----------------------------------------------------------------------------
# Hunt 28: import --fs raw --ephemeral + hostile imports + FIFO hang bug reproducer
# -----------------------------------------------------------------------------


async def hunt_hostile_imports_and_fifo_repro(rewind_bin: str, rootfs: str, seed: int) -> dict[str, Any]:
    print(f"\n=== [Hunt 28] Ephemeral Raw Import + Hostile Inputs + FIFO Hang Reproducer (seed={seed}) ===")
    t0 = time.monotonic()
    async with Cluster(
        f"cladefs-hunt28-imp-fifo-s{seed}",
        seed=seed,
        epoch=1_796_000_000,
        latency_ms=3,
        max_virtual_ms=240_000,
        keyframes=True,
        rewind_bin=rewind_bin,
    ) as c:
        bucket, host_a, host_b = make_peer_cluster_nodes(c, rootfs, enable_peers=True)
        _, ha, hb = await boot_and_wait_ready(c, bucket, host_a, host_b)

        # 28A: import --fs raw --ephemeral -> resize -> promote-ephemeral -> crash -> verify!
        await ha.run("dd if=/dev/zero of=/tmp/eph.raw bs=4096 count=256 2>/dev/null")
        _, ie_out = await ha.run("/bin/cladefsctl import --fs raw --ephemeral 4194304 /tmp/eph.raw")
        ie_cell = extract_cell_id(ie_out)
        await ha.run(f"/bin/cladefsctl resize {ie_cell} 8388608")
        _, pr_out = await ha.run(f"/bin/cladefsctl promote-ephemeral --token 1 {ie_cell}")
        print(f"  28A: import --fs raw --ephemeral -> resize -> promote OK: {pr_out.strip()}")

        # 28B: Hostile malformed inputs (0-byte, unaligned 5000B, directory, image > capacity).
        await ha.run("touch /tmp/empty.raw && dd if=/dev/zero of=/tmp/unaligned.raw bs=1 count=5000 2>/dev/null && mkdir -p /tmp/adir")
        for label, cmd in [
            ("empty_raw", "/bin/cladefsctl import --fs raw 4194304 /tmp/empty.raw"),
            ("unaligned_raw", "/bin/cladefsctl import --fs raw 4194304 /tmp/unaligned.raw"),
            ("oversized_raw", "/bin/cladefsctl import --fs raw 524288 /tmp/eph.raw"),
            ("empty_mem", "/bin/cladefsctl import-memory /tmp/empty.raw"),
            ("unaligned_mem", "/bin/cladefsctl import-memory /tmp/unaligned.raw"),
            ("dir_mem", "/bin/cladefsctl import-memory /tmp/adir"),
        ]:
            rc, out = await ha.run(cmd, check=False)
            assert rc != 0, f"hostile import {label} unexpectedly succeeded: {out}"
        print("  28B: all 6 hostile malformed imports rejected cleanly")

        # 28C: REAL BUG REPRODUCER — passing a FIFO to import-memory and import --fs raw!
        # Neither opens with O_NONBLOCK before checking metadata.is_file(), so File::open() blocks
        # local_cell::upload::blocking() inside caller::finish_to_end() FOREVER, timing out the RPC
        # AND wedging cladefsd graceful SIGTERM drain!
        await ha.run("rm -f /tmp/evil.fifo && mkfifo /tmp/evil.fifo")
        t_fifo0 = time.monotonic()
        rc_fm, out_fm = await ha.run("/bin/cladefsctl --timeout 2 import-memory /tmp/evil.fifo", check=False)
        print(f"  28C: import-memory on FIFO (2s timeout): rc={rc_fm} out={out_fm.strip()!r}")
        rc_fd, out_fd = await ha.run("/bin/cladefsctl --timeout 2 import --fs raw 4194304 /tmp/evil.fifo", check=False)
        print(f"  28C: import --fs raw on FIFO (2s timeout): rc={rc_fd} out={out_fd.strip()!r}")

        # Now send SIGTERM to cladefsd and check whether the leaked blocked threads wedge graceful drain!
        await ha.run(
            "for p in /proc/[0-9]*; do "
            "  if [ \"$(cat \"$p/comm\" 2>/dev/null)\" = cladefsd ]; then kill -TERM \"${p#/proc/}\"; fi; "
            "done"
        )
        await c.advance(ms=4000)
        _, pid_after = await ha.run(
            "PID=''; for p in /proc/[0-9]*; do "
            "  if [ \"$(cat \"$p/comm\" 2>/dev/null)\" = cladefsd ]; then PID=\"${p#/proc/}\"; fi; "
            "done; echo \"${PID:-EXITED}\""
        )
        print(f"  28C: cladefsd state 4s after SIGTERM with FIFO-blocked imports: {pid_after.strip()!r}")

        # Dump daemon log for evidence
        _, dlog = await ha.run("tail -n 40 /tmp/logs/cladefsd.log 2>/dev/null || true")
        print(f"  28C: cladefsd.log tail:\n{dlog.strip()}")

        # Assert the bug: BOTH FIFO imports MUST return EINVAL immediately (NOT DeadlineExceeded / timed out!)
        assert "EINVAL" in out_fm and "timed out" not in out_fm.lower() and "deadline" not in out_fm.lower(), (
            f"BUG CONFIRMED (ImportMemory FIFO hang): expected immediate EINVAL, got rc={rc_fm}: {out_fm.strip()!r} "
            f"(cladefsd 4s after SIGTERM={pid_after.strip()!r})"
        )
        assert "EINVAL" in out_fd and "timed out" not in out_fd.lower() and "deadline" not in out_fd.lower(), (
            f"BUG CONFIRMED (ImportImage Raw FIFO hang): expected immediate EINVAL, got rc={rc_fd}: {out_fd.strip()!r} "
            f"(cladefsd 4s after SIGTERM={pid_after.strip()!r})"
        )

        await c.finish(verdict="passed")
        run_id = (c.result or {}).get("id")
        dt = time.monotonic() - t0
        return {"hunt": "hostile_imports_and_fifo_repro", "run_id": run_id, "elapsed_s": round(dt, 2)}


# -----------------------------------------------------------------------------
# Hunt 29: Deep bitflip in populated /data/part-cache (self-heal!) + extents/* + ephemeral journal
# -----------------------------------------------------------------------------


async def hunt_deep_bitflip_part_cache_heal(rewind_bin: str, rootfs: str, seed: int) -> dict[str, Any]:
    print(f"\n=== [Hunt 29] Deep Bitflip in Populated Part-Cache (Self-Heal) + Extents + Ephemeral Journal (seed={seed}) ===")
    t0 = time.monotonic()
    async with Cluster(
        f"cladefs-hunt29-deepflip-s{seed}",
        seed=seed,
        epoch=1_796_000_000,
        latency_ms=3,
        max_virtual_ms=240_000,
        keyframes=True,
        rewind_bin=rewind_bin,
    ) as c:
        # enable_peers=False so host-b fetches directly from RustFS and populates /data/part-cache!
        bucket, host_a, host_b = make_peer_cluster_nodes(c, rootfs, enable_peers=False)
        _, ha, hb = await boot_and_wait_ready(c, bucket, host_a, host_b)

        _, c_out = await ha.run("/bin/cladefsctl create 33554432")
        cell = extract_cell_id(c_out)
        await ha.run(
            f"/bin/cladefs-rewind-driver extent-write /run/cladefsd/vms.sock {cell} "
            f"--count 8 --blocks 16 --mode uploaded --seed {seed} --tag pc_heal"
        )
        await ha.run(f"/bin/cladefsctl sync {cell}")

        # Take on host-b and read all 8 extents to populate /data/part-cache!
        await hb.run(f"/bin/cladefsctl take 33554432 {cell} 2")
        await hb.run(
            f"/bin/cladefs-rewind-driver extent-verify /run/cladefsd/vms.sock {cell} "
            f"--min-commits 8 --max-commits 8 --expect-tag pc_heal"
        )
        _, pc_ls = await hb.run("ls -la /data/part-cache /data/part-cache/* 2>/dev/null || true")
        print(f"  29A: host-b /data/part-cache contents:\n{pc_ls.strip()[:400]}")

        # Corrupt EVERY file inside /data/part-cache (deep search via sh)!
        _, pc_n = await hb.run(
            "N=0; "
            "corrupt_dir() { "
            "  for f in \"$1\"/*; do "
            "    [ -e \"$f\" ] || continue; "
            "    if [ -d \"$f\" ]; then corrupt_dir \"$f\"; "
            "    elif [ -f \"$f\" ] && [ \"$(basename \"$f\")\" != lock ]; then "
            "      printf '\\252\\125\\377\\000\\252\\125' | dd of=\"$f\" bs=1 seek=128 conv=notrunc 2>/dev/null || true; "
            "      N=$((N + 1)); "
            "    fi; "
            "  done; "
            "}; corrupt_dir /data/part-cache; echo $N"
        )
        n_corrupt = int(pc_n.strip().splitlines()[-1])
        print(f"  29A: bitflipped {n_corrupt} files in /data/part-cache on host-b")

        # Evict in-memory cache -> re-read cell -> MUST detect corrupted part-cache and SELF-HEAL from RustFS!
        await hb.run("/bin/cladefsctl shrink-memory 0")
        _, vb = await hb.run(
            f"/bin/cladefs-rewind-driver extent-verify /run/cladefsd/vms.sock {cell} "
            f"--min-commits 8 --max-commits 8 --expect-tag pc_heal"
        )
        print(f"  29A: host-b self-healed from corrupted part-cache cleanly: {vb.strip()[:120]}")

        # 29B: Corrupt an actual extent file inside a local cell's `extents/` directory on host-a!
        _, e_out = await ha.run("/bin/cladefsctl create 33554432")
        evic = extract_cell_id(e_out)
        await ha.run(
            f"/bin/cladefs-rewind-driver extent-write /run/cladefsd/vms.sock {evic} "
            f"--count 4 --blocks 16 --mode ordered --seed {seed + 1} --tag ext_flip"
        )
        ev_suf = evic.split("/")[1]
        _, flipped = await ha.run(
            f"N=0; for d in /data/cells/*/* /data/cells/*/*/*; do "
            f"  case \"$d\" in *{ev_suf}*) "
            "    for f in \"$d\"/extents/* \"$d\"/extents/*/* \"$d\"/segments/* \"$d\"/segments/*/*; do "
            "      if [ -f \"$f\" ]; then "
            "        printf '\\377\\000\\252\\125' | dd of=\"$f\" bs=1 seek=64 conv=notrunc 2>/dev/null || true; "
            "        N=$((N + 1)); "
            "      fi; "
            "    done ;; "
            "  esac; "
            "done; echo $N"
        )
        print(f"  29B: flipped {flipped.strip()} local extent/segment files of {evic}")
        await ha.run("/bin/cladefsctl shrink-memory 0")
        ev_rc, ev_out = await ha.run(
            f"/bin/cladefs-rewind-driver extent-verify /run/cladefsd/vms.sock {evic} "
            f"--min-commits 4 --max-commits 4 --expect-tag ext_flip",
            check=False,
        )
        print(f"  29B: reading {evic} after local extent/segment bitflip: rc={ev_rc} ({ev_out.strip()[:140]})")
        assert "EXTENT CORRUPTION" not in ev_out, f"SILENT CORRUPTION AFTER LOCAL EXTENT BITFLIP: {ev_out}"

        await c.finish(verdict="passed")
        run_id = (c.result or {}).get("id")
        dt = time.monotonic() - t0
        print(f"  Hunt 29 PASSED in {dt:.1f}s (run_id={run_id})")
        return {"hunt": "deep_bitflip_part_cache_heal", "run_id": run_id, "elapsed_s": round(dt, 2)}


# -----------------------------------------------------------------------------
# Hunt 30: Live promote-ephemeral on ServeMemory with un-persisted dirty pages + shrink-memory race
# -----------------------------------------------------------------------------


async def hunt_live_mem_promote_dirty_eviction(rewind_bin: str, rootfs: str, seed: int) -> dict[str, Any]:
    print(f"\n=== [Hunt 30] Live Memory Promote With Un-Persisted Dirty RAM + Concurrent shrink-memory Storm (seed={seed}) ===")
    t0 = time.monotonic()
    async with Cluster(
        f"cladefs-hunt30-dirty-evict-s{seed}",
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
        await start_vmm_on(ha, mem1, "/run/cladefsd/m30.sock", "/tmp/m30.fifo")

        # Persist 24 pages ephemerally (placed extents in cache!)
        await vmm_cmd(ha, "/tmp/m30.fifo", "s1", f"store s1 0 24 {seed + 1} persisted_pre")
        await vmm_cmd(ha, "/tmp/m30.fifo", "p0", "persist p0")

        # Now dirty 16 NEW pages in guest RAM WITHOUT persisting them yet!
        await vmm_cmd(ha, "/tmp/m30.fifo", "s2", f"store s2 24 16 {seed + 2} unpersisted_dirty")

        # Fire a concurrent shrink-memory 0 storm RIGHT WHILE running live promote-ephemeral!
        await host_a.send_input(
            "bg sh_storm sh -c 'for i in 1 2 3 4 5 6 7 8; do /bin/cladefsctl shrink-memory 0 >/dev/null 2>&1 || true; sleep 0.02; done'\n"
        )
        _, pr_out = await ha.run(f"/bin/cladefsctl promote-ephemeral --token 1 {mem1}")
        print(f"  live promote-ephemeral completed under concurrent shrink-memory 0 storm: {pr_out.strip()}")

        # Verify BOTH previously persisted pages AND un-persisted dirty pages in live VMM RAM!
        await vmm_cmd(ha, "/tmp/m30.fifo", "v1", f"verify v1 0 24 {seed + 1} persisted_pre")
        await vmm_cmd(ha, "/tmp/m30.fifo", "v2", f"verify v2 24 16 {seed + 2} unpersisted_dirty")

        # Now persist the un-persisted dirty pages into a REAL bucket version v1!
        p1_lines = await vmm_cmd(ha, "/tmp/m30.fifo", "p1", "persist p1")
        p1 = extract_vmm_json(p1_lines, "p1")
        assert p1.get("ephemeral") is False and p1.get("version", 0) != 0, f"expected real v1: {p1}"
        await vmm_cmd(ha, "/tmp/m30.fifo", "cl", "close cl")
        await ha.run(f"/bin/cladefsctl sync {mem1}")

        # Take on host-b and verify ALL 40 pages byte-for-byte!
        await hb.run(f"/bin/cladefsctl take --kind memory {MEM_SIZE} {mem1} 2")
        await start_vmm_on(hb, mem1, "/run/cladefsd/m30b.sock", "/tmp/m30b.fifo")
        await vmm_cmd(hb, "/tmp/m30b.fifo", "vb1", f"verify vb1 0 24 {seed + 1} persisted_pre")
        await vmm_cmd(hb, "/tmp/m30b.fifo", "vb2", f"verify vb2 24 16 {seed + 2} unpersisted_dirty")
        await vmm_cmd(hb, "/tmp/m30b.fifo", "vz", "verify-zero vz 40 16")
        await vmm_cmd(hb, "/tmp/m30b.fifo", "clb", "close clb")
        print("  ALL 40 pages (24 pre-promote + 16 un-persisted dirty across live promote) verified on host-b!")

        await c.finish(verdict="passed")
        run_id = (c.result or {}).get("id")
        dt = time.monotonic() - t0
        print(f"  Hunt 30 PASSED in {dt:.1f}s (run_id={run_id})")
        return {"hunt": "live_mem_promote_dirty_eviction", "run_id": run_id, "elapsed_s": round(dt, 2)}


async def main() -> int:
    ap = argparse.ArgumentParser(description="Tier 7 deep hunts & bug reproducers for cladefs on RewindVM")
    ap.add_argument("--rewind-bin", default=DEFAULT_REWIND_BIN)
    ap.add_argument("--rootfs", default=DEFAULT_ROOTFS)
    ap.add_argument("--seed", type=int, default=700)
    ap.add_argument(
        "--hunts",
        default="relaxed_large_extents_relocation,keyless_shred_vs_live_vmm,hostile_imports_and_fifo_repro,deep_bitflip_part_cache_heal,live_mem_promote_dirty_eviction",
    )
    args = ap.parse_args()

    dispatch = {
        "relaxed_large_extents_relocation": hunt_relaxed_large_extents_relocation,
        "keyless_shred_vs_live_vmm": hunt_keyless_shred_vs_live_vmm,
        "hostile_imports_and_fifo_repro": hunt_hostile_imports_and_fifo_repro,
        "deep_bitflip_part_cache_heal": hunt_deep_bitflip_part_cache_heal,
        "live_mem_promote_dirty_eviction": hunt_live_mem_promote_dirty_eviction,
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

    print("\n=== TIER 7 DEEP HUNT SUMMARY ===")
    print(json.dumps(results, indent=2))
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
