#!/usr/bin/env python3
# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.
"""Tier 9: Coverage-guided RewindVM exploration of unmodified cladefs!

Uses RewindVM's `Cluster.explore(mode="guided")` with:
  - `/dev/rewind-cov` BUGGIFY wired directly into cladefs's `bucket_cell::buggify!()` sites (`--config=rewind`)
  - Named probes, continuous `probe_max` counters, cross-node pairs, and switch features
  - Optional LLVM SanCov 8-bit edge counters (`--config=rewind-sancov` + `--sancov-nodes host-a,host-b`)
  - Autonomous nemesis (network partitions, heals, pauses, hard node crashes + cold restarts)
  - Real ext4 + crash-consistent `virtio-blk` DiskFaults (torn writes + partial flushes on crash)
  - Automatic failure recording + lineage minimization (`record_failure=True, minimize=True`)

Run via:
  uv run --directory /Users/ramon/.t3/worktrees/rewindvm/t3-20624bcf-e9d25a5933b75efa/sdk/python \
      python -u /Users/ramon/.t3/worktrees/fxdax/t3-65688b3d-ebc9ed993e825934/tools/rewind/tier9_guided_explore.py \
      --suite mixed --time-budget-s 90 --branches 500
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import platform
import shutil
import sys
from pathlib import Path

from rewind import Cluster, DiskFaults

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_REWIND_WORKTREE = Path(
    "/Users/ramon/.t3/worktrees/rewindvm/t3-20624bcf-e9d25a5933b75efa"
)


def resolve_rewind_repo() -> Path:
    env_repo = os.environ.get("REWIND_REPO")
    if env_repo:
        return Path(env_repo).expanduser()
    for candidate in (DEFAULT_REWIND_WORKTREE, Path.home() / "rewindvm"):
        if candidate.exists():
            return candidate
    return Path.home() / "rewindvm"


REWIND_REPO = resolve_rewind_repo()
REWIND_BIN_RELEASE = REWIND_REPO / "target" / "release" / "rewind"
REWIND_BIN_DEBUG = REWIND_REPO / "target" / "debug" / "rewind"
ROOTFS_REWIND = REPO_ROOT / "target" / "rewind-artifacts" / "cladefs-rootfs-rewind.erofs"
ROOTFS_SANCOV = REPO_ROOT / "target" / "rewind-artifacts" / "cladefs-rootfs-sancov.erofs"
CLADEFSD_SANCOV = REPO_ROOT / "target" / "rewind-artifacts" / "cladefsd-sancov"
DRIVER_SANCOV = REPO_ROOT / "target" / "rewind-artifacts" / "cladefs-rewind-driver-sancov"


def is_linux_x86_64() -> bool:
    return sys.platform.startswith("linux") and platform.machine().lower() in ("x86_64", "amd64")


def select_rewind_bin(override: str | None) -> Path:
    if override:
        return Path(override).expanduser()
    env_bin = os.environ.get("REWIND_BIN")
    if env_bin:
        return Path(env_bin).expanduser()
    if REWIND_BIN_RELEASE.exists():
        return REWIND_BIN_RELEASE
    if REWIND_BIN_DEBUG.exists():
        return REWIND_BIN_DEBUG
    which_bin = shutil.which("rewind")
    if which_bin:
        return Path(which_bin)
    return REWIND_BIN_DEBUG


def select_rootfs(override: str | None, *, want_sancov: bool = False) -> Path:
    if override:
        return Path(override).expanduser()
    env_rootfs = os.environ.get("REWIND_ROOTFS")
    if env_rootfs:
        return Path(env_rootfs).expanduser()
    artifacts = REPO_ROOT / "target" / "rewind-artifacts"
    if is_linux_x86_64():
        candidates = (
            (artifacts / "cladefs-rootfs-sancov-x86_64.erofs", artifacts / "cladefs-rootfs-rewind-x86_64.erofs")
            if want_sancov
            else (artifacts / "cladefs-rootfs-rewind-x86_64.erofs", artifacts / "cladefs-rootfs-sancov-x86_64.erofs")
        )
    else:
        candidates = (
            (ROOTFS_SANCOV, ROOTFS_REWIND)
            if want_sancov
            else (ROOTFS_REWIND, ROOTFS_SANCOV)
        )
    for candidate in candidates:
        if candidate.exists():
            return candidate
    return candidates[0]


def select_kernel(rewind_bin: Path) -> Path:
    env_kernel = os.environ.get("REWIND_KERNEL")
    if env_kernel:
        return Path(env_kernel).expanduser()
    if is_linux_x86_64():
        candidates = (
            rewind_bin.parent / "vmlinux",
            rewind_bin.parent / "bzImage",
            rewind_bin.parent / "guest-x86_64" / "vmlinux",
            rewind_bin.parent / "guest-x86_64" / "bzImage",
            REWIND_REPO / "guest-x86_64" / "vmlinux",
            REWIND_REPO / "guest-x86_64" / "bzImage",
            REWIND_REPO / "target" / "release" / "vmlinux",
            REWIND_REPO / "target" / "release" / "bzImage",
            REWIND_REPO / "target" / "debug" / "vmlinux",
            REWIND_REPO / "target" / "debug" / "bzImage",
            REWIND_REPO / "target" / "kvm-test-artifacts" / "vmlinux",
            REWIND_REPO / "target" / "kvm-test-artifacts" / "bzImage",
            REWIND_REPO / "target" / "vmlinux",
            REWIND_REPO / "target" / "bzImage",
            REWIND_REPO / "vmlinux",
            REWIND_REPO / "bzImage",
        )
        for cand in candidates:
            if cand.exists():
                return cand
    return REWIND_REPO / "target" / "hvf-test-artifacts" / "Image"


def select_initrd(rewind_bin: Path) -> Path:
    env_initrd = os.environ.get("REWIND_INITRD")
    if env_initrd:
        return Path(env_initrd).expanduser()
    if is_linux_x86_64():
        candidates = (
            rewind_bin.parent / "initrd",
            rewind_bin.parent / "initrd.img",
            rewind_bin.parent / "guest-x86_64" / "initrd",
            rewind_bin.parent / "guest-x86_64" / "initrd.img",
            REWIND_REPO / "guest-x86_64" / "initrd",
            REWIND_REPO / "guest-x86_64" / "initrd.img",
            REWIND_REPO / "target" / "release" / "initrd",
            REWIND_REPO / "target" / "debug" / "initrd",
            REWIND_REPO / "target" / "kvm-test-artifacts" / "initrd",
            REWIND_REPO / "target" / "initrd",
            REWIND_REPO / "initrd",
        )
        for cand in candidates:
            if cand.exists():
                return cand
    return REWIND_REPO / "target" / "hvf-test-artifacts" / "initrd"


KERNEL = select_kernel(select_rewind_bin(None))
INITRD = select_initrd(select_rewind_bin(None))


def parse_sancov_selection(raw: str) -> tuple[str, list[str] | None]:
    spec = raw.strip()
    lower = spec.lower()
    if lower in ("all", "services", "service", "none"):
        return ("services" if lower == "service" else lower, None)
    nodes = [part.strip() for part in spec.split(",") if part.strip()]
    if not nodes:
        raise ValueError(
            f"invalid --sancov-nodes {raw!r}: expected comma-separated node names or 'all'|'services'|'none'"
        )
    return ("all", nodes)


GUEST_DIR = REPO_ROOT / "tools" / "rewind" / "guest"
PEER_TLS_DIR = REPO_ROOT / "crates" / "cladefs" / "tests" / "peer-tls"

# peer-tls cert is valid Nov 23 2026 .. Oct 30 2126.
EPOCH_NOV_2026 = 1795651200

# High-contention suites that automatically default --fast-driver, --fast-s3, and --audit ON
# unless explicitly overridden on the CLI (board 15734).
FAST_DEFAULT_SUITES = frozenset({
    "concurrent_control",
    "same_path_crash",
    "discard_resize",
    "uffd_commit_vq",
    "full_chaos",
    "multi_vm_density",
    "pressure_reclaim_gc",
    "cas_chaos",
})


def peer_tls_files() -> dict[str, str]:
    return {
        "/tmp/peer-tls/ca.crt": (PEER_TLS_DIR / "ca.crt").read_text(),
        "/tmp/peer-tls/peer.crt": (PEER_TLS_DIR / "peer.crt").read_text(),
        "/tmp/peer-tls/peer.key": (PEER_TLS_DIR / "peer.key").read_text(),
    }


def guest_script(name: str) -> str:
    return (GUEST_DIR / name).read_text()


async def run_explore(args: argparse.Namespace) -> int:
    sancov_filter, sancov_nodes = parse_sancov_selection(args.sancov_nodes)
    rewind_bin = select_rewind_bin(args.rewind_bin)
    kernel = select_kernel(rewind_bin)
    initrd = select_initrd(rewind_bin)
    rootfs = select_rootfs(args.rootfs, want_sancov=(sancov_filter != "none"))
    os.environ["REWIND_BIN"] = str(rewind_bin)
    os.environ["REWIND_KERNEL"] = str(kernel)
    os.environ["REWIND_INITRD"] = str(initrd)

    for p in (rewind_bin, kernel, initrd, rootfs):
        if not p.exists():
            raise FileNotFoundError(f"missing required artifact: {p}")

    if args.colocate_driver and not args.protect_bucket:
        raise ValueError("--colocate-driver cannot be combined with --no-protect-bucket")

    protect = ["driver"]
    if args.protect_bucket:
        if not args.colocate_driver:
            protect.append("bucket")
        if args.two_bucket_nodes:
            protect.append("bucket-b")
    nemesis = {
        "tick_ms": args.tick_ms,
        "partition_prob_ppm": args.partition_ppm,
        "heal_prob_ppm": args.heal_ppm,
        "pause_prob_ppm": args.pause_ppm,
        "crash_prob_ppm": args.crash_ppm,
        "restart_prob_ppm": args.restart_ppm,
        "max_crashed": 1,
        "protect_nodes": protect,
    }

    disk_faults = (
        DiskFaults(
            torn_write_on_crash_ppm=args.torn_ppm,
            partial_flush_on_crash_ppm=args.partial_flush_ppm,
            io_error_ppm=args.io_error_ppm,
        )
        if args.disk_faults
        else None
    )

    sites_from = None

    tls_files = peer_tls_files()
    ca_pem = tls_files["/tmp/peer-tls/ca.crt"]
    bucket_script = (
        guest_script("fastwal_bucket.sh") if args.fast_wal else guest_script("bucket.sh")
    )
    host_script = guest_script("host_explore.sh")
    driver_script = guest_script("driver_explore.sh")

    is_fast_suite = args.suite in FAST_DEFAULT_SUITES
    fast_s3 = is_fast_suite if args.fast_s3 is None else args.fast_s3
    fast_s3_faults = fast_s3 and not args.no_s3_faults
    fast_driver = is_fast_suite if args.fast_driver is None else args.fast_driver
    run_audit = is_fast_suite if args.audit is None else args.audit
    budget_ms = (
        args.budget_ms
        if args.budget_ms is not None
        else (2000 if args.suite == "cas_chaos" else (4000 if fast_driver else 3000))
    )
    warm_ms = (
        args.warm_ms
        if args.warm_ms is not None
        else (600 if args.suite in ("cas_chaos", "stream_block") else 2500)
    )
    workers = (
        args.workers
        if args.workers is not None
        else (3 if args.suite == "cas_chaos" else 6)
    )

    bucket_mem_mib = args.bucket_mem_mib if args.bucket_mem_mib is not None else (128 if fast_s3 else 512)
    default_bucket_disk = (256 if args.suite == "cas_chaos" else 192) if fast_s3 else 512
    bucket_disk_mib = args.bucket_disk_mib if args.bucket_disk_mib is not None else default_bucket_disk
    driver_mem_mib = args.driver_mem_mib if args.driver_mem_mib is not None else (
        max(160, bucket_mem_mib + 32) if args.colocate_driver else 128
    )

    cluster_name = f"cladefs-explore-{args.suite}"
    print(
        f"=== Starting Tier 9 {args.mode} exploration: {cluster_name} "
        f"(bin={rewind_bin.parent.name}/{rewind_bin.name}, rootfs={rootfs.name}, ops={args.ops}, warm_ms={warm_ms}, "
        f"max_virtual_ms={args.max_virtual_ms}, branches={args.branches}, budget={args.time_budget_s}s, "
        f"jobs={args.jobs}, nemesis={not args.no_nemesis}, buggify={not args.no_buggify}, "
        f"disk_faults={args.disk_faults}, fast_s3={fast_s3}, s3_faults={fast_s3_faults}, "
        f"fast_driver={fast_driver}, colocate_driver={args.colocate_driver}, workers={workers}, "
        f"budget_ms={budget_ms}, mem_mib=host:{args.host_mem_mib}/bucket:{bucket_mem_mib}/driver:{driver_mem_mib}, "
        f"disk_mib=host:{args.host_disk_mib}/bucket:{bucket_disk_mib}, "
        f"audit={run_audit}, edge_buckets={args.edge_buckets}, sancov_nodes={args.sancov_nodes}) ==="
    )

    async with Cluster(
        cluster_name,
        latency_us=500,
        jitter_us=300,
        mem_mib=256,
        stop_when="driver",
        max_virtual_ms=args.max_virtual_ms,
        epoch=EPOCH_NOV_2026,
        nemesis=nemesis,
    ) as c:
        bucket_env: dict[str, str] = {}
        if fast_s3:
            bucket_env["FAST_S3"] = "1"
            bucket_env["FAST_S3_FAULTS"] = "1" if fast_s3_faults else "0"
        if args.multi_bucket:
            bucket_env["EXTRA_BUCKETS"] = "cladefs-extra"
        if args.bucket_agent:
            bucket_env["BUCKET_AGENT"] = "1"
        if args.two_bucket_nodes:
            bucket_env["REMOTE_BUCKET_SPEC"] = "cladefs-b@10.0.0.4:9000"
            bucket_env["CLADEFSD_BUCKET_1_AWS_ENDPOINT"] = "http://10.0.0.1:9000"
            bucket_env["CLADEFSD_BUCKET_2_AWS_ENDPOINT"] = "http://10.0.0.4:9000"
            bucket_b_env = {
                "BUCKET_IP": "10.0.0.4",
                "BUCKET_NAME": "cladefs-b",
                "BUCKET_ROLE": "secondary",
            }
            if fast_s3:
                bucket_b_env["FAST_S3"] = "1"
                bucket_b_env["FAST_S3_FAULTS"] = "1" if fast_s3_faults else "0"
            c.add_node(
                "bucket-b",
                ["/bin/sh", "/tmp/bucket.sh"],
                ip="10.0.0.4",
                role="service",
                root=str(rootfs),
                mem_mib=bucket_mem_mib if fast_s3 else 384,
                disk_mib=bucket_disk_mib if fast_s3 else 384,
                disk_mount="/data",
                files={"/tmp/bucket.sh": bucket_script, "/tmp/ca.pem": ca_pem},
                env=bucket_b_env,
            )
        if not args.colocate_driver:
            c.add_node(
                "bucket",
                ["/bin/sh", "/tmp/bucket.sh"],
                ip="10.0.0.1",
                role="service",
                root=str(rootfs),
                mem_mib=bucket_mem_mib,
                disk_mib=bucket_disk_mib,
                disk_mount="/data",
                files={"/tmp/bucket.sh": bucket_script, "/tmp/ca.pem": ca_pem},
                env=bucket_env,
            )
        for idx, (name, ip, token) in enumerate(
            [("host-a", "10.0.0.2", "1"), ("host-b", "10.0.0.3", "1")]
        ):
            files = dict(tls_files)
            files["/tmp/host_explore.sh"] = host_script
            files["/tmp/ca.pem"] = ca_pem
            env_map = {
                "NODE_NAME": name,
                "CLADEFSD_TOKEN": token,
                "CLADEFSD_PEER_ADDRESS": f"{ip}:7000",
                "CLADEFSD_PEERS": "10.0.0.2:7000,10.0.0.3:7000",
                "CLADEFSD_PEER_TLS": "/tmp/peer-tls",
            }
            if args.nofile:
                env_map["CLADEFSD_NOFILE"] = str(args.nofile)
            if args.fast_wal:
                env_map["CLADEFSD_FAST_WAL_BUCKET"] = "s3://cladefs/fastwal"
                env_map["CLADEFSD_FAST_WAL_LARGE_EXTENT_BYTES"] = "16384"
            if args.live_gc or args.pressure or args.suite == "pressure_reclaim_gc":
                env_map["CLADEFS_LIVE_GC"] = "1"
            if args.toml_jbod or args.pressure or args.suite == "pressure_reclaim_gc":
                env_map["CLADEFSD_USE_TOML"] = "1"
            if args.pressure or args.suite == "pressure_reclaim_gc":
                env_map["DAEMON_MEM_BYTES"] = "16777216"
                env_map["CLADEFSD_PART_CACHE_BYTES"] = "1048576"
                env_map["CLADEFS_DISK_PRIVATE_BYTES"] = "8192"
                env_map["CLADEFS_RSS_SCAN_MS"] = "25"
                env_map["CLADEFSD_JBOD_CAP_MIB"] = "24"
            if args.suite == "cas_chaos":
                env_map["CLADEFSD_CAS_ENABLED"] = "1"
                env_map["CLADEFSD_DISK_HEADROOM"] = "1%"
                env_map["CLADEFSD_CAS_DISK_BYTES"] = "64MiB"
                env_map["CLADEFSD_CAS_MEMORY_BYTES"] = "65536" if args.pressure else "131072"
                env_map["CLADEFSD_CAS_PACK_BYTES"] = "1MiB"
                env_map["CLADEFSD_CAS_FLUSH_MS"] = "600"
                env_map["CLADEFSD_CAS_LARGE_BLOB_BYTES"] = "128KiB"
                env_map["CLADEFSD_CAS_PUSH_BELOW_BYTES"] = "16KiB"
                env_map["CLADEFSD_CAS_INDEX_ENTRIES"] = "1024"
                env_map["CLADEFSD_CAS_MANIFEST_SECS"] = "2"
                # Tight failpoint-only overrides so 2s exploration branches exercise disk eviction,
                # admit exhaustion, manifest pressure, evicted-index bloom/lookup recovery, and
                # action-patience expiry without relaxing production CasConfig validation.
                env_map["CLADEFS_CAS_DISK_BYTES_OVERRIDE"] = "2097152" if args.pressure else "4194304"
                env_map["CLADEFS_CAS_PACK_BYTES_OVERRIDE"] = "262144"
                env_map["CLADEFS_CAS_INDEX_ENTRIES_OVERRIDE"] = "48" if args.pressure else "64"
                env_map["CLADEFS_CAS_ACTION_PATIENCE_MS_OVERRIDE"] = "400"
            if args.two_bucket_nodes:
                env_map["CLADEFSD_BUCKET_1_AWS_ENDPOINT"] = "http://10.0.0.1:9000"
                env_map["CLADEFSD_BUCKET_2_AWS_ENDPOINT"] = "http://10.0.0.4:9000"
                if idx == 1:
                    env_map["CLADEFSD_BUCKET"] = "s3://cladefs-b"
                    env_map["AWS_ENDPOINT"] = "http://10.0.0.4:9000"
                    env_map["CLADEFSD_INIT_ENDPOINT"] = "10.0.0.4:9000"
                    env_map["CLADEFSD_INIT_BUCKET"] = "cladefs-b"
            elif args.multi_bucket and idx == 1:
                env_map["CLADEFSD_BUCKET"] = "s3://cladefs-extra"
            if args.kms_file:
                env_map["CLADEFS_MASTER_KEY_FILE"] = "/data/master.keys"
                env_map["CLADEFS_MASTER_KEY_INIT"] = (
                    "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
                )
            if args.jbod:
                env_map["CLADEFSD_ROOTS"] = "/data/d1:/data/d2"
            c.add_node(
                name,
                ["/bin/sh", "/tmp/host_explore.sh"],
                ip=ip,
                role="service",
                root=str(rootfs),
                mem_mib=args.host_mem_mib,
                disk_mib=args.host_disk_mib,
                disk_mount="/data",
                files=files,
                env=env_map,
            )
        driver_env = {
            "CHAOS_OPS": str(args.ops),
            "CHAOS_SUITE": args.suite,
        }
        if fast_driver:
            driver_env["FAST_DRIVER"] = "1"
            driver_env["CHAOS_WORKERS"] = str(workers)
            driver_env["CHAOS_BUDGET_MS"] = str(budget_ms)
        elif args.budget_ms is not None:
            driver_env["CHAOS_BUDGET_MS"] = str(budget_ms)
        if run_audit:
            driver_env["RUN_AUDIT"] = "1"
            driver_env["CHAOS_AUDIT_DRAIN_MS"] = str(args.audit_drain_ms)
        if args.suite == "cas_chaos" and args.pressure:
            driver_env["CAS_PRESSURE"] = "1"
        if args.colocate_driver:
            colocated_env = dict(bucket_env)
            colocated_env.update(driver_env)
            colocated_files = {
                "/tmp/bucket.sh": bucket_script,
                "/tmp/driver_explore.sh": driver_script,
                "/tmp/colocated_bucket_driver.sh": guest_script("colocated_bucket_driver.sh"),
                "/tmp/ca.pem": ca_pem,
            }
            c.add_node(
                "driver",
                ["/bin/sh", "/tmp/colocated_bucket_driver.sh"],
                ip="10.0.0.1",
                role="driver",
                root=str(rootfs),
                mem_mib=driver_mem_mib,
                disk_mib=bucket_disk_mib,
                disk_mount="/data",
                files=colocated_files,
                env=colocated_env,
            )
        else:
            c.add_node(
                "driver",
                ["/bin/sh", "/tmp/driver_explore.sh"],
                ip="10.0.0.10",
                role="driver",
                root=str(rootfs),
                mem_mib=driver_mem_mib,
                files={"/tmp/driver_explore.sh": driver_script},
                env=driver_env,
            )

        report = await c.explore(
            mode=args.mode,
            branches=args.branches,
            time_budget_ms=args.time_budget_s * 1000 if args.time_budget_s else None,
            sample_ms=args.sample_ms,
            warm_ms=warm_ms,
            seed=args.seed,
            jobs=args.jobs,
            nemesis=not args.no_nemesis,
            buggify=not args.no_buggify,
            disk_faults=disk_faults,
            all=args.run_all,
            record_failure=True,
            minimize=args.minimize,
            wall_timeout_ms=args.wall_timeout_s * 1000 if args.wall_timeout_s else None,
            sites_from=sites_from or None,
            edge_buckets=args.edge_buckets,
            sancov=sancov_filter,
            sancov_nodes=sancov_nodes,
        )

    out_path = (
        Path(args.report_out).expanduser()
        if args.report_out
        else REPO_ROOT / "target" / "rewind-artifacts" / f"explore-{args.suite}-report.json"
    )
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2))
    print(f"\n=== Report saved to {out_path} ===")

    sancov = report.get("sancov", {})
    outcomes = report.get("outcomes", [])
    real_failures = [
        o for o in outcomes if not o.get("passed", True) and o.get("stop") != "max_virtual_time"
    ]
    timeout_failures = [
        o for o in outcomes if not o.get("passed", True) and o.get("stop") == "max_virtual_time"
    ]
    corpus = report.get("corpus", [])
    corpus_with_new_syscalls = sum(1 for entry in corpus if entry.get("new_syscalls"))
    max_depth = max((o.get("depth", 0) for o in outcomes), default=0)
    summary = {
        "name": report.get("name"),
        "mode": report.get("mode"),
        "workers": report.get("workers"),
        "warm_ms": report.get("warm_ms"),
        "boot_ms": report.get("boot_ms"),
        "total_branches": report.get("total_branches"),
        "passed": report.get("passed"),
        "failed": report.get("failed"),
        "real_failures_count": len(real_failures),
        "timeout_failures_count": len(timeout_failures),
        "max_depth": max_depth,
        "elapsed_ms": report.get("elapsed_ms"),
        "branches_per_sec": round(report.get("branches_per_sec", 0.0), 2),
        "avg_rewind_ms": round(report.get("avg_rewind_ms", 0.0), 2),
        "features": report.get("features"),
        "points": report.get("points"),
        "syscall_features": report.get("syscall_features"),
        "syscalls_dropped": report.get("syscalls_dropped"),
        "corpus_size": report.get("corpus_size"),
        "corpus_with_new_syscalls": corpus_with_new_syscalls,
        "cross_node_pairs": report.get("cross_node_pairs"),
        "switch_features": report.get("switch_features"),
        "sancov": sancov,
        "probes_reached": len(report.get("probes", [])),
        "probes": report.get("probes", []),
        "max_probes": report.get("max_probes", {}),
        "recorded_run_id": report.get("recorded_run_id"),
        "real_failures": real_failures[:10],
        "first_failure": report.get("first_failure"),
    }
    print(json.dumps(summary, indent=2))
    if real_failures or (args.fail_on_timeout and timeout_failures):
        return 1
    return 0


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument(
        "--suite",
        choices=[
            "mixed",
            "ephemeral",
            "memory",
            "fencing",
            "deep",
            "multibucket",
            "stream_block",
            "import_fuzz",
            "storage_chaos",
            "uffd_memory",
            "fdisk_window",
            "hostile_fuzz",
            "security_drain",
            "crash_emfile",
            "fdisk_race",
            "tamper_fuzz",
            "two_bucket_outage",
            "fast_wal",
            "toml_jbod",
            "warm_hydrator",
            "kms_rotate",
            "lifecycle_acl",
            "concurrent_control",
            "same_path_crash",
            "discard_resize",
            "uffd_commit_vq",
            "full_chaos",
            "multi_vm_density",
            "pressure_reclaim_gc",
            "cas_chaos",
        ],
        default="mixed",
    )
    p.add_argument(
        "--edge-buckets",
        choices=["presence", "afl"],
        default="presence",
        help="SanCov edge counter bucketing mode for Cluster.explore() (default: presence)",
    )
    p.add_argument(
        "--sancov-nodes",
        default="none",
        help="Comma-separated node names for SanCov collection, or 'all', 'services', or 'none' (default: none)",
    )
    p.add_argument(
        "--fast-s3",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="Use fast in-process Rust S3 server (FAST_S3=1, 192 MiB bucket RAM)",
    )
    p.add_argument(
        "--no-s3-faults",
        action="store_true",
        help="Disable S3 fault injection when --fast-s3 is active (FAST_S3_FAULTS=0)",
    )
    p.add_argument(
        "--fast-driver",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="Use fast in-process cladefs-chaos-client driver (FAST_DRIVER=1)",
    )
    p.add_argument(
        "--audit",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="Run cladefs-cluster-audit invariant verification after workload completes",
    )
    p.add_argument("--workers", type=int, default=None)
    p.add_argument("--budget-ms", type=int, default=None)
    p.add_argument("--audit-drain-ms", type=int, default=3000)
    p.add_argument("--rewind-bin", default=None)
    p.add_argument(
        "--rootfs",
        default=None,
        help="Path to guest EROFS rootfs image (overrides REWIND_ROOTFS and arch default)",
    )
    p.add_argument(
        "--report-out",
        default=None,
        help="Path to write JSON exploration report (default: target/rewind-artifacts/explore-<suite>-report.json)",
    )
    p.add_argument("--host-mem-mib", type=int, default=256)
    p.add_argument("--host-disk-mib", type=int, default=128)
    p.add_argument("--bucket-mem-mib", type=int, default=None)
    p.add_argument("--bucket-disk-mib", type=int, default=None)
    p.add_argument("--driver-mem-mib", type=int, default=None)
    p.add_argument(
        "--colocate-driver",
        action="store_true",
        help="Run primary S3 bucket and driver inside one VM on 10.0.0.1 (3 VMs instead of 4)",
    )
    p.add_argument(
        "--fail-on-timeout",
        action="store_true",
        help="Exit non-zero if any branch stops on max_virtual_time (useful for deadlock hunting)",
    )
    p.add_argument("--nofile", type=int, default=0)
    p.add_argument("--bucket-agent", action="store_true")
    p.add_argument("--two-bucket-nodes", action="store_true")
    p.add_argument("--fast-wal", action="store_true")
    p.add_argument(
        "--live-gc",
        action="store_true",
        help="Run concurrent cladefs-gc --lease 2 sweeps on host-a and host-b during chaos",
    )
    p.add_argument("--toml-jbod", action="store_true")
    p.add_argument(
        "--pressure",
        action="store_true",
        help="Tighten daemon RAM (16 MiB), part cache (1 MiB), disk-private cap (8 KiB), JBOD (24 MiB), and enable live GC",
    )
    p.add_argument("--mode", choices=["guided", "flat"], default="guided")
    p.add_argument("--ops", type=int, default=36)
    p.add_argument("--branches", type=int, default=500)
    p.add_argument("--time-budget-s", type=int, default=90)
    p.add_argument("--warm-ms", type=int, default=None)
    p.add_argument("--max-virtual-ms", type=int, default=20_000)
    p.add_argument("--sample-ms", type=int, default=50)
    p.add_argument("--seed", type=int, default=1)
    p.add_argument("--jobs", type=int, default=4)
    p.add_argument("--tick-ms", type=int, default=120)
    p.add_argument("--partition-ppm", type=int, default=45_000)
    p.add_argument("--heal-ppm", type=int, default=350_000)
    p.add_argument("--pause-ppm", type=int, default=30_000)
    p.add_argument("--crash-ppm", type=int, default=30_000)
    p.add_argument("--restart-ppm", type=int, default=450_000)
    p.add_argument("--torn-ppm", type=int, default=400_000)
    p.add_argument("--partial-flush-ppm", type=int, default=400_000)
    p.add_argument("--io-error-ppm", type=int, default=0)
    p.add_argument("--no-nemesis", action="store_true")
    p.add_argument("--no-buggify", action="store_true")
    p.add_argument("--no-disk-faults", dest="disk_faults", action="store_false", default=True)
    p.add_argument("--no-protect-bucket", dest="protect_bucket", action="store_false", default=True)
    p.add_argument("--jbod", action="store_true")
    p.add_argument("--multi-bucket", action="store_true")
    p.add_argument("--kms-file", action="store_true")
    p.add_argument("--no-minimize", dest="minimize", action="store_false", default=True)
    p.add_argument("--wall-timeout-s", type=int, default=35)
    p.add_argument("--run-all", action="store_true")
    return p.parse_args()


def main() -> None:
    args = parse_args()
    rc = asyncio.run(run_explore(args))
    sys.exit(rc)


if __name__ == "__main__":
    main()
