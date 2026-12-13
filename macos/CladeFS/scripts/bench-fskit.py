#!/usr/bin/env python3
# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.
"""Portable filesystem + pgbench benchmark suite for APFS, CladeFS FSKit, and Lima."""

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path


def find_pg_bin(name: str) -> str:
    for candidate in [
        f"/opt/homebrew/opt/postgresql@17/bin/{name}",
        f"/usr/lib/postgresql/18/bin/{name}",
        f"/usr/lib/postgresql/17/bin/{name}",
        f"/usr/lib/postgresql/16/bin/{name}",
        f"/usr/lib/postgresql/15/bin/{name}",
        shutil.which(name),
    ]:
        if candidate and os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    raise RuntimeError(f"cannot find PostgreSQL binary: {name}")


def bench_fio(target_dir: Path) -> dict:
    res = {}
    fpath = target_dir / "fio_seq.dat"

    j = json.loads(
        subprocess.run(
            [
                "fio",
                "--name=seq_write_1m",
                f"--filename={fpath}",
                "--rw=write",
                "--bs=1M",
                "--size=256M",
                "--end_fsync=1",
                "--output-format=json",
            ],
            capture_output=True,
            text=True,
            check=True,
        ).stdout
    )["jobs"][0]
    res["seq_write_1m_mb_s"] = round(j["write"]["bw_bytes"] / (1024 * 1024), 2)

    j = json.loads(
        subprocess.run(
            [
                "fio",
                "--name=seq_read_1m",
                f"--filename={fpath}",
                "--rw=read",
                "--bs=1M",
                "--size=256M",
                "--output-format=json",
            ],
            capture_output=True,
            text=True,
            check=True,
        ).stdout
    )["jobs"][0]
    res["seq_read_1m_mb_s"] = round(j["read"]["bw_bytes"] / (1024 * 1024), 2)

    j = json.loads(
        subprocess.run(
            [
                "fio",
                "--name=rand_read_4k",
                f"--filename={fpath}",
                "--rw=randread",
                "--bs=4k",
                "--size=256M",
                "--time_based=1",
                "--runtime=6",
                "--output-format=json",
            ],
            capture_output=True,
            text=True,
            check=True,
        ).stdout
    )["jobs"][0]
    res["rand_read_4k_iops"] = round(j["read"]["iops"], 1)
    res["rand_read_4k_lat_us"] = round(j["read"]["lat_ns"]["mean"] / 1000.0, 2)

    j = json.loads(
        subprocess.run(
            [
                "fio",
                "--name=rand_write_4k",
                f"--filename={fpath}",
                "--rw=randwrite",
                "--bs=4k",
                "--size=256M",
                "--time_based=1",
                "--runtime=6",
                "--end_fsync=1",
                "--output-format=json",
            ],
            capture_output=True,
            text=True,
            check=True,
        ).stdout
    )["jobs"][0]
    res["rand_write_4k_iops"] = round(j["write"]["iops"], 1)
    res["rand_write_4k_lat_us"] = round(j["write"]["lat_ns"]["mean"] / 1000.0, 2)

    j = json.loads(
        subprocess.run(
            [
                "fio",
                "--name=sync_write_4k",
                f"--filename={fpath}",
                "--rw=randwrite",
                "--bs=4k",
                "--size=64M",
                "--fsync=1",
                "--time_based=1",
                "--runtime=6",
                "--output-format=json",
            ],
            capture_output=True,
            text=True,
            check=True,
        ).stdout
    )["jobs"][0]
    res["sync_write_4k_iops"] = round(j["write"]["iops"], 1)
    res["sync_write_4k_lat_us"] = round(j["sync"]["lat_ns"]["mean"] / 1000.0, 2)
    res["sync_write_4k_p99_us"] = round(
        j["sync"]["lat_ns"].get("percentile", {}).get("99.000000", 0) / 1000.0, 2
    )

    try:
        fpath.unlink()
    except FileNotFoundError:
        pass
    return res


def bench_metadata(target_dir: Path, n_dirs: int = 20, per_dir: int = 100) -> dict:
    base = target_dir / "meta_bench"
    if base.exists():
        shutil.rmtree(base)
    base.mkdir()
    total = n_dirs * per_dir
    payload = b"x" * 1024
    paths = []

    t0 = time.perf_counter()
    for d in range(n_dirs):
        dp = base / f"d{d:02d}"
        dp.mkdir()
        for f in range(per_dir):
            fp = dp / f"f{f:03d}.txt"
            with open(fp, "wb") as fh:
                fh.write(payload)
            paths.append(fp)
    t_create = time.perf_counter() - t0

    t0 = time.perf_counter()
    for fp in paths:
        os.stat(fp)
    t_stat = time.perf_counter() - t0

    t0 = time.perf_counter()
    for d in range(n_dirs):
        list(os.scandir(base / f"d{d:02d}"))
    t_readdir = time.perf_counter() - t0

    t0 = time.perf_counter()
    for fp in paths:
        with open(fp, "rb") as fh:
            _ = fh.read()
    t_read = time.perf_counter() - t0

    t0 = time.perf_counter()
    for fp in paths:
        os.unlink(fp)
    for d in range(n_dirs):
        os.rmdir(base / f"d{d:02d}")
    os.rmdir(base)
    t_unlink = time.perf_counter() - t0

    return {
        "files": total,
        "create_files_s": round(total / t_create, 1),
        "create_ms": round(t_create * 1000, 1),
        "stat_ops_s": round(total / t_stat, 1),
        "stat_ms": round(t_stat * 1000, 1),
        "readdir_ms": round(t_readdir * 1000, 2),
        "read_files_s": round(total / t_read, 1),
        "read_ms": round(t_read * 1000, 1),
        "unlink_files_s": round(total / t_unlink, 1),
        "unlink_ms": round(t_unlink * 1000, 1),
    }


def parse_pgbench(stdout: str) -> dict:
    tps = None
    lat = None
    m = re.search(r"tps\s*=\s*([0-9.]+)", stdout)
    if m:
        tps = round(float(m.group(1)), 1)
    m = re.search(r"latency average\s*=\s*([0-9.]+)\s*ms", stdout)
    if m:
        lat = round(float(m.group(1)), 3)
    return {"tps": tps, "lat_ms": lat}


def bench_pgbench(target_dir: Path, port: int = 55432, scale: int = 10, duration: int = 12) -> dict:
    initdb = find_pg_bin("initdb")
    pg_ctl = find_pg_bin("pg_ctl")
    createdb = find_pg_bin("createdb")
    pgbench = find_pg_bin("pgbench")

    pgdata = target_dir / "pgdata"
    if pgdata.exists():
        shutil.rmtree(pgdata)
    pgdata.mkdir(mode=0o700)
    sock_dir = Path(tempfile.mkdtemp(prefix="pgsock_"))
    log_file = sock_dir / "pg.log"

    try:
        subprocess.run(
            [initdb, "-D", str(pgdata), "--no-locale", "-E", "UTF8", "-A", "trust"],
            check=True,
            capture_output=True,
            text=True,
        )
        with open(pgdata / "postgresql.conf", "a", encoding="utf-8") as f:
            f.write(
                f"\nlisten_addresses = ''\n"
                f"unix_socket_directories = '{sock_dir}'\n"
                f"port = {port}\n"
                f"shared_buffers = 128MB\n"
                f"fsync = on\n"
                f"synchronous_commit = on\n"
                f"checkpoint_timeout = 15min\n"
                f"max_wal_size = 1GB\n"
            )

        subprocess.run(
            [pg_ctl, "-D", str(pgdata), "-l", str(log_file), "-w", "start"],
            check=True,
            capture_output=True,
            text=True,
        )
        try:
            subprocess.run(
                [createdb, "-h", str(sock_dir), "-p", str(port), "pgbench"],
                check=True,
                capture_output=True,
                text=True,
            )

            t0 = time.perf_counter()
            subprocess.run(
                [pgbench, "-h", str(sock_dir), "-p", str(port), "-i", "-s", str(scale), "pgbench"],
                check=True,
                capture_output=True,
                text=True,
            )
            init_s = round(time.perf_counter() - t0, 2)

            p1 = subprocess.run(
                [pgbench, "-h", str(sock_dir), "-p", str(port), "-c", "1", "-j", "1", "-T", str(duration), "pgbench"],
                check=True,
                capture_output=True,
                text=True,
            )
            p4 = subprocess.run(
                [pgbench, "-h", str(sock_dir), "-p", str(port), "-c", "4", "-j", "4", "-T", str(duration), "pgbench"],
                check=True,
                capture_output=True,
                text=True,
            )
            pro = subprocess.run(
                [pgbench, "-h", str(sock_dir), "-p", str(port), "-S", "-c", "4", "-j", "4", "-T", str(duration), "pgbench"],
                check=True,
                capture_output=True,
                text=True,
            )
            return {
                "scale": scale,
                "init_s": init_s,
                "tpcb_1c": parse_pgbench(p1.stdout),
                "tpcb_4c": parse_pgbench(p4.stdout),
                "select_4c": parse_pgbench(pro.stdout),
            }
        finally:
            subprocess.run(
                [pg_ctl, "-D", str(pgdata), "-m", "fast", "-w", "stop"],
                capture_output=True,
                text=True,
            )
    finally:
        shutil.rmtree(pgdata, ignore_errors=True)
        shutil.rmtree(sock_dir, ignore_errors=True)


def main() -> None:
    if len(sys.argv) < 3:
        print("usage: bench-fskit.py <label> <dir>", file=sys.stderr)
        sys.exit(2)
    label = sys.argv[1]
    target = Path(sys.argv[2])
    target.mkdir(parents=True, exist_ok=True)
    t_all = time.perf_counter()
    out = {"label": label, "dir": str(target)}
    out["fio"] = bench_fio(target)
    out["metadata"] = bench_metadata(target)
    out["pgbench"] = bench_pgbench(target)
    out["elapsed_s"] = round(time.perf_counter() - t_all, 1)
    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
