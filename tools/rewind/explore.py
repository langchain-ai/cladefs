#!/usr/bin/env python3
# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.
"""Coverage-guided RewindVM exploration of unmodified cladefs, one suite a run.

Boots a RewindVM cluster (a bucket node running cladefs-rewind-s3, two cladefsd hosts, a driver)
and explores it with `Cluster.explore(mode="guided")`:
  - `/dev/rewind-cov` BUGGIFY wired into cladefs's `bucket_cell::buggify!()` sites (`--config=rewind-x86_64`)
  - named probes, continuous `probe_max` counters, cross-node pairs and switch features
  - optional LLVM SanCov 8-bit edge counters (`--config=rewind-sancov-x86_64`, `--sancov-nodes`)
  - a nemesis (partitions, heals, pauses, hard crashes and cold restarts)
  - crash-consistent `virtio-blk` disk faults (torn writes, partial flushes on crash)
  - failure recording and lineage minimization

tools/rewind/run_kvm_explore.sh builds everything and runs this once a suite; run by hand, give it
the RewindVM binary, its guest kernel and initrd, and the rootfs (flags or REWIND_* variables), from
the RewindVM SDK's environment (--run-once runs one branch and prints its nodes' logs instead):

  uv run --directory "$REWIND_REPO/sdk/python" python -u tools/rewind/explore.py \\
      --suite full_chaos --time-budget-s 90 --branches 500
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
import time
from pathlib import Path

from rewind import Cluster, DiskFaults

REPO_ROOT = Path(__file__).resolve().parents[2]
GUEST_DIR = REPO_ROOT / "tools" / "rewind" / "guest"
PEER_TLS_DIR = REPO_ROOT / "crates" / "cladefs" / "tests" / "peer-tls"

# peer-tls cert is valid Nov 23 2026 .. Oct 30 2126.
EPOCH_NOV_2026 = 1795651200

# The chaos client's suites (cladefs-chaos-client orchestrate): its concurrent in-process driver
# and the bucket audit after it are on for them unless the command line says otherwise.
CHAOS_CLIENT_SUITES = frozenset({
    "concurrent_control",
    "same_path_crash",
    "discard_resize",
    "uffd_commit_vq",
    "full_chaos",
    "multi_vm_density",
    "pressure_reclaim_gc",
})

# The rewind driver's suites (cladefs-rewind-driver chaos-oracle), one operation at a time.
ORACLE_SUITES = (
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
    "toml_jbod",
    "warm_hydrator",
    "kms_rotate",
    "lifecycle_acl",
)


def artifact(flag: str | None, env: str, what: str) -> Path:
    raw = flag or os.environ.get(env)
    if not raw:
        raise SystemExit(f"explore.py: no {what}: pass its flag or set {env}")
    path = Path(raw).expanduser()
    if not path.exists():
        raise SystemExit(f"explore.py: {what} {path} does not exist")
    return path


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


def peer_tls_files() -> dict[str, str]:
    return {
        "/tmp/peer-tls/ca.crt": (PEER_TLS_DIR / "ca.crt").read_text(),
        "/tmp/peer-tls/peer.crt": (PEER_TLS_DIR / "peer.crt").read_text(),
        "/tmp/peer-tls/peer.key": (PEER_TLS_DIR / "peer.key").read_text(),
    }


def guest_script(name: str) -> str:
    return (GUEST_DIR / name).read_text()


def rootfs_from_args(args: argparse.Namespace) -> Path:
    """Checks the artifacts and points the SDK's Cluster at the hypervisor and its guest."""
    rewind_bin = artifact(args.rewind_bin, "REWIND_BIN", "RewindVM binary")
    kernel = artifact(args.kernel, "REWIND_KERNEL", "guest kernel")
    initrd = artifact(args.initrd, "REWIND_INITRD", "guest initrd")
    rootfs = artifact(args.rootfs, "REWIND_ROOTFS", "rootfs image")
    os.environ["REWIND_BIN"] = str(rewind_bin)
    os.environ["REWIND_KERNEL"] = str(kernel)
    os.environ["REWIND_INITRD"] = str(initrd)
    return rootfs


def build_cluster(args: argparse.Namespace, rootfs: Path, **cluster_kwargs) -> tuple[Cluster, int]:
    """The suite's cluster, its nodes added, and its warm_ms. Both modes run this same cluster."""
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

    tls_files = peer_tls_files()
    ca_pem = tls_files["/tmp/peer-tls/ca.crt"]
    bucket_script = guest_script("bucket.sh")
    host_script = guest_script("host_explore.sh")
    driver_script = guest_script("driver_explore.sh")

    chaos_client_suite = args.suite in CHAOS_CLIENT_SUITES
    s3_faults = not args.no_s3_faults
    fast_driver = chaos_client_suite if args.fast_driver is None else args.fast_driver
    run_audit = chaos_client_suite if args.audit is None else args.audit
    budget_ms = args.budget_ms if args.budget_ms is not None else (4000 if fast_driver else 3000)
    warm_ms = args.warm_ms if args.warm_ms is not None else (600 if args.suite == "stream_block" else 2500)
    workers = args.workers if args.workers is not None else 6

    bucket_mem_mib = args.bucket_mem_mib
    bucket_disk_mib = args.bucket_disk_mib
    driver_mem_mib = args.driver_mem_mib if args.driver_mem_mib is not None else (
        max(160, bucket_mem_mib + 32) if args.colocate_driver else 128
    )

    cluster_name = f"cladefs-explore-{args.suite}"
    print(
        f"=== {cluster_name} (rootfs={rootfs.name}, ops={args.ops}, warm_ms={warm_ms}, "
        f"max_virtual_ms={args.max_virtual_ms}, s3_faults={s3_faults}, fast_driver={fast_driver}, "
        f"colocate_driver={args.colocate_driver}, workers={workers}, budget_ms={budget_ms}, "
        f"mem_mib=host:{args.host_mem_mib}/bucket:{bucket_mem_mib}/driver:{driver_mem_mib}, "
        f"disk_mib=host:{args.host_disk_mib}/bucket:{bucket_disk_mib}, audit={run_audit}) ==="
    )

    c = Cluster(
        cluster_name,
        latency_us=500,
        jitter_us=300,
        mem_mib=256,
        stop_when="driver",
        max_virtual_ms=args.max_virtual_ms,
        epoch=EPOCH_NOV_2026,
        nemesis=nemesis,
        **cluster_kwargs,
    )
    bucket_env: dict[str, str] = {"S3_FAULTS": "1" if s3_faults else "0"}
    if args.multi_bucket:
        bucket_env["EXTRA_BUCKETS"] = "cladefs-extra"
    if args.bucket_agent:
        bucket_env["BUCKET_AGENT"] = "1"
    if args.two_bucket_nodes:
        bucket_env["REMOTE_BUCKET_SPEC"] = "cladefs-b@10.0.0.4:9000"
        bucket_env["CLADEFSD_BUCKET_1_AWS_ENDPOINT"] = "http://10.0.0.1:9000"
        bucket_env["CLADEFSD_BUCKET_2_AWS_ENDPOINT"] = "http://10.0.0.4:9000"
        c.add_node(
            "bucket-b",
            ["/bin/sh", "/tmp/bucket.sh"],
            ip="10.0.0.4",
            role="service",
            root=str(rootfs),
            mem_mib=bucket_mem_mib,
            disk_mib=bucket_disk_mib,
            disk_mount="/data",
            files={"/tmp/bucket.sh": bucket_script, "/tmp/ca.pem": ca_pem},
            env={
                "BUCKET_IP": "10.0.0.4",
                "BUCKET_NAME": "cladefs-b",
                "BUCKET_ROLE": "secondary",
                "S3_FAULTS": bucket_env["S3_FAULTS"],
            },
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
    pressure = args.pressure or args.suite == "pressure_reclaim_gc"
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
        if args.live_gc or pressure:
            env_map["CLADEFS_LIVE_GC"] = "1"
        if args.toml_jbod or pressure:
            env_map["CLADEFSD_USE_TOML"] = "1"
        if pressure:
            env_map["DAEMON_MEM_BYTES"] = "16777216"
            env_map["CLADEFSD_PART_CACHE_BYTES"] = "1048576"
            env_map["CLADEFS_DISK_PRIVATE_BYTES"] = "8192"
            env_map["CLADEFS_RSS_SCAN_MS"] = "25"
            env_map["CLADEFSD_JBOD_CAP_MIB"] = "24"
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
    if args.colocate_driver:
        colocated_env = dict(bucket_env)
        colocated_env.update(driver_env)
        c.add_node(
            "driver",
            ["/bin/sh", "/tmp/colocated_bucket_driver.sh"],
            ip="10.0.0.1",
            role="driver",
            root=str(rootfs),
            mem_mib=driver_mem_mib,
            disk_mib=bucket_disk_mib,
            disk_mount="/data",
            files={
                "/tmp/bucket.sh": bucket_script,
                "/tmp/driver_explore.sh": driver_script,
                "/tmp/colocated_bucket_driver.sh": guest_script("colocated_bucket_driver.sh"),
                "/tmp/ca.pem": ca_pem,
            },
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
    return c, warm_ms


async def run_explore(args: argparse.Namespace) -> int:
    sancov_filter, sancov_nodes = parse_sancov_selection(args.sancov_nodes)
    c, warm_ms = build_cluster(args, rootfs_from_args(args))
    disk_faults = (
        DiskFaults(
            torn_write_on_crash_ppm=args.torn_ppm,
            partial_flush_on_crash_ppm=args.partial_flush_ppm,
            io_error_ppm=args.io_error_ppm,
        )
        if args.disk_faults
        else None
    )
    print(
        f"=== {args.mode} exploration: branches={args.branches}, budget={args.time_budget_s}s, "
        f"jobs={args.jobs}, disk_faults={args.disk_faults}, edge_buckets={args.edge_buckets}, "
        f"sancov_nodes={args.sancov_nodes} ==="
    )
    async with c:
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
            sites_from=None,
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

    outcomes = report.get("outcomes", [])
    real_failures = [
        o for o in outcomes if not o.get("passed", True) and o.get("stop") != "max_virtual_time"
    ]
    timeout_failures = [
        o for o in outcomes if not o.get("passed", True) and o.get("stop") == "max_virtual_time"
    ]
    corpus = report.get("corpus", [])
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
        "max_depth": max((o.get("depth", 0) for o in outcomes), default=0),
        "elapsed_ms": report.get("elapsed_ms"),
        "branches_per_sec": round(report.get("branches_per_sec", 0.0), 2),
        "avg_rewind_ms": round(report.get("avg_rewind_ms", 0.0), 2),
        "features": report.get("features"),
        "points": report.get("points"),
        "syscall_features": report.get("syscall_features"),
        "syscalls_dropped": report.get("syscalls_dropped"),
        "corpus_size": report.get("corpus_size"),
        "corpus_with_new_syscalls": sum(1 for entry in corpus if entry.get("new_syscalls")),
        "cross_node_pairs": report.get("cross_node_pairs"),
        "switch_features": report.get("switch_features"),
        "sancov": report.get("sancov", {}),
        "probes_reached": len(report.get("probes", [])),
        "probes": report.get("probes", []),
        "max_probes": report.get("max_probes", {}),
        "recorded_run_id": report.get("recorded_run_id"),
        "real_failures": real_failures[:10],
        "first_failure": report.get("first_failure"),
    }
    print(json.dumps(summary, indent=2))
    # A suite none of whose branches passed explored nothing: the cluster never came up, or every
    # branch hung. Either is a failure, though no branch reported one.
    if real_failures or not report.get("passed") or (args.fail_on_timeout and timeout_failures):
        return 1
    return 0


# Each node's log files, beside its console, for --run-once.
NODE_LOGS = {
    "bucket": ["/tmp/s3-logs/cladefs-rewind-s3.log"],
    "host": [
        "/tmp/logs/cladefsd.log",
        "/tmp/logs/chaos-agent.log",
        "/tmp/logs/chaos-client.log",
        "/tmp/logs/cladefs-gc.log",
    ],
    "driver": ["/tmp/chaos-client-orch.log", "/tmp/bucket.log"],
}


def node_names(args: argparse.Namespace) -> list[str]:
    names = []
    if args.two_bucket_nodes:
        names.append("bucket-b")
    if not args.colocate_driver:
        names.append("bucket")
    return names + ["host-a", "host-b", "driver"]


async def run_once(args: argparse.Namespace) -> int:
    """One branch, no exploration: steps it a virtual second at a time, saying what each cost in
    wall time, then prints every node's console and log files. For when a suite explores nothing
    or a branch's failure needs its nodes' side of the story."""
    c, _ = build_cluster(
        args,
        rootfs_from_args(args),
        seed=args.seed,
        nemesis_enabled=not args.no_nemesis,
        buggify=not args.no_buggify,
    )
    async with c:
        began = time.monotonic()
        print(f"=== started: {json.dumps(await c.start())}", flush=True)
        print(f"=== boot took {time.monotonic() - began:.1f}s of wall time", flush=True)
        for second in range(1, args.max_virtual_ms // 1000 + 1):
            stepped = time.monotonic()
            state = await c.advance(until_ms=second * 1000)
            nodes = " ".join(
                f"{n['name']}:{n['step']}{'(crashed)' if n.get('crashed') else ''}"
                f"{'(exited %s)' % n.get('exit_code') if n.get('exited') else ''}"
                for n in state.get("nodes", [])
            )
            print(
                f"=== virtual {second}s took {time.monotonic() - stepped:.1f}s of wall time "
                f"(stop={state.get('stop')}, steps {nodes})",
                flush=True,
            )
            # "Paused" is advance() reaching the time it was asked for; anything else ends the run.
            if state.get("stop") not in (None, "Paused"):
                print(f"=== stopped: {json.dumps(state)[:2000]}")
                break
        for name in node_names(args):
            print(f"\n##### {name}: console")
            print("\n".join((await c.logs(name))["lines"])[-6000:])
            kind = "host" if name.startswith("host") else ("bucket" if name.startswith("bucket") else "driver")
            for path in NODE_LOGS[kind]:
                print(f"\n##### {name}: {path}")
                try:
                    print((await c.cat(name, path))[-6000:])
                except Exception as err:  # A log its node never wrote is worth a line, not a stop.
                    print(f"(unreadable: {err})")
    return 0


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--suite", choices=sorted(CHAOS_CLIENT_SUITES) + list(ORACLE_SUITES), default="full_chaos")
    p.add_argument("--rewind-bin", default=None, help="RewindVM binary (default: $REWIND_BIN)")
    p.add_argument("--kernel", default=None, help="RewindVM guest kernel (default: $REWIND_KERNEL)")
    p.add_argument("--initrd", default=None, help="RewindVM guest initrd (default: $REWIND_INITRD)")
    p.add_argument("--rootfs", default=None, help="cladefs EROFS rootfs (default: $REWIND_ROOTFS)")
    p.add_argument(
        "--report-out",
        default=None,
        help="JSON report path (default: target/rewind-artifacts/explore-<suite>-report.json)",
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
    p.add_argument("--no-s3-faults", action="store_true", help="Run cladefs-rewind-s3 without its injected faults")
    p.add_argument(
        "--fast-driver",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="Drive with the concurrent cladefs-chaos-client (default: on for its suites)",
    )
    p.add_argument(
        "--audit",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="Run cladefs-cluster-audit's invariants after the workload (default: on for the chaos client's suites)",
    )
    p.add_argument("--workers", type=int, default=None)
    p.add_argument("--budget-ms", type=int, default=None)
    p.add_argument("--audit-drain-ms", type=int, default=3000)
    p.add_argument("--host-mem-mib", type=int, default=256)
    p.add_argument("--host-disk-mib", type=int, default=128)
    p.add_argument("--bucket-mem-mib", type=int, default=128)
    p.add_argument("--bucket-disk-mib", type=int, default=192)
    p.add_argument("--driver-mem-mib", type=int, default=None)
    p.add_argument(
        "--colocate-driver",
        action="store_true",
        help="Run the bucket and the driver in one VM on 10.0.0.1 (3 VMs instead of 4)",
    )
    p.add_argument(
        "--fail-on-timeout",
        action="store_true",
        help="Exit non-zero if any branch stops on max_virtual_time (useful for deadlock hunting)",
    )
    p.add_argument("--nofile", type=int, default=0)
    p.add_argument("--bucket-agent", action="store_true")
    p.add_argument("--two-bucket-nodes", action="store_true")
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
    p.add_argument(
        "--run-once",
        action="store_true",
        help="Run one branch without exploring, then print every node's console and logs",
    )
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
    p.add_argument("--multi-bucket", action="store_true")
    p.add_argument("--kms-file", action="store_true")
    p.add_argument(
        "--minimize",
        action="store_true",
        help="Minimize a failure's lineage (unbounded: RewindVM's time budget does not cover it)",
    )
    p.add_argument("--wall-timeout-s", type=int, default=35)
    p.add_argument("--run-all", action="store_true")
    return p.parse_args()


def main() -> None:
    args = parse_args()
    sys.exit(asyncio.run(run_once(args) if args.run_once else run_explore(args)))


if __name__ == "__main__":
    main()
