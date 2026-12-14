"""Measure small writes on a disposable cladefs NFSv4.1 export or explicit local control."""

import argparse
import fcntl
import hashlib
import json
import math
import os
import re
import subprocess
import sys
import tarfile
import tempfile
import threading
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
from pathlib import Path
from time import perf_counter_ns as now


def ctl(*args):
    return subprocess.check_output(
        ["cladefsctl", *args], text=True, timeout=300
    ).strip()


@contextmanager
def fresh_cell(wal=False):
    with tempfile.TemporaryDirectory() as tmp:
        image = Path(tmp) / "seed.tar"
        with tarfile.open(image, "w") as tar:
            tar.addfile(tarfile.TarInfo("seed"))
        cell = ctl("import", "--fs", "xfs", str(10 << 30), str(image))
    if not re.fullmatch(r"[a-zA-Z0-9]+/[a-zA-Z0-9]+", cell):
        raise ValueError(f"Unexpected imported cell: {cell!r}")
    print(f"Imported temporary cell {cell}", file=sys.stderr)
    if wal:
        ctl("sync", cell)
        ctl("drop", cell)
        ctl("take", "--fsync", "wal", str(10 << 30), cell)
        if json.loads(ctl("stat", "--json", cell))["fsync"] != "FSYNC_LEVEL_WAL":
            raise ValueError("Expected WAL durability for the test cell")
    yield cell
    ctl("delete", cell)


@contextmanager
def mounted(cell, count):
    with ExitStack() as stack:
        response = ctl("serve-nfs", "--listen", "127.0.0.1:0", cell)
        stack.callback(ctl, "stop-nfs", cell)
        match = re.fullmatch(r"127[.]0[.]0[.]1:([0-9]+) rw tcp", response)
        if not match:
            raise ValueError(f"Expected a loopback plaintext test export: {response!r}")
        options = (
            f"addr=127.0.0.1,port={match[1]},vers=4.1,proto=tcp,hard,nosharecache,"
            "lookupcache=none,nosuid,nodev,noexec"
        )
        roots = []
        for _ in range(count):
            root = Path(tempfile.mkdtemp())
            stack.callback(root.rmdir)
            subprocess.run(
                ["mount", "-i", "-t", "nfs4", "-o", options, "127.0.0.1:/", root],
                check=True,
                timeout=60,
            )
            stack.callback(subprocess.run, ["umount", root], check=True, timeout=60)
            roots.append(root)
        yield roots


def payload(name, size):
    return hashlib.shake_256(name.encode()).digest(size)


def phase(pool, roots, kind, size, sync, samples):
    start = threading.Barrier(len(roots), timeout=60)

    def write(worker):
        files = [(roots[worker] / f"{kind}-{worker}-{i}") for i in range(samples)]
        data = [payload(file.name, size) for file in files]
        start.wait()
        begin = now()
        latencies = []
        for file, block in zip(files, data):
            t = now()
            with file.open("xb") as out:
                out.write(block)
                if sync:
                    out.flush()
                    os.fsync(out.fileno())
            latencies.append(now() - t)
        return begin, now(), latencies

    results = list(pool.map(write, range(len(roots))))
    elapsed = max(r[1] for r in results) - min(r[0] for r in results)
    times = sorted(t for _, _, values in results for t in values)
    return {
        "ops": len(times),
        "ops_per_sec": len(times) * 1e9 / elapsed,
        **{
            f"p{p}_ms": times[math.ceil(len(times) * p / 100) - 1] / 1e6
            for p in (50, 95, 99)
        },
    }


CASES = [
    ("create", 0, False),
    ("write4k_close", 4096, False),
    ("write4k_fsync", 4096, True),
]


def verify(roots, writers, samples):
    for worker in range(writers):
        reader = roots[(worker + 1) % len(roots)]
        for kind, size, _ in CASES:
            for i in range(samples):
                file = reader / f"{kind}-{worker}-{i}"
                if file.read_bytes() != payload(file.name, size):
                    raise ValueError(f"Data mismatch: {file.name}")
    for root in roots:
        if (root / "counter").read_text() != str(writers * 30):
            raise ValueError("Lost locked increments")


def exercise(roots, samples):
    (roots[0] / "counter").write_text("0")
    gate = threading.Barrier(len(roots), timeout=60)

    def increment(root):
        gate.wait()
        for _ in range(30):
            with (root / "counter").open("r+") as file:
                fcntl.flock(file, fcntl.LOCK_EX)
                value = int(file.read())
                file.seek(0)
                file.write(str(value + 1))
                file.flush()
                os.fsync(file.fileno())

    with ThreadPoolExecutor(max_workers=len(roots)) as pool:
        list(pool.map(increment, roots))
        report = {
            kind: phase(pool, roots, kind, size, sync, samples)
            for kind, size, sync in CASES
        }
    verify(roots, len(roots), samples)
    return report


def check_reopens(cell, cycles):
    for index in range(cycles + 1):
        with mounted(cell, 1) as (root,):
            for previous in range(index):
                path = root / f"reopen-{previous}"
                if path.read_bytes() != payload(path.name, 4096):
                    raise ValueError(f"Data mismatch after export restart: {path.name}")
            if index < cycles:
                path = root / f"reopen-{index}"
                with path.open("xb") as out:
                    out.write(payload(path.name, 4096))
                    out.flush()
                    os.fsync(out.fileno())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--writers", type=int, choices=range(1, 11), default=3)
    parser.add_argument("--samples", type=int, default=100)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--local-control", type=Path)
    mode.add_argument("--cladefs", action="store_true")
    parser.add_argument("--wal", action="store_true", help="take the test cell with --fsync wal")
    parser.add_argument("--single-mount", action="store_true", help="share one NFS mount across writers")
    parser.add_argument("--reopen-cycles", type=int, default=0, help="verify WAL reopens before timing")
    args = parser.parse_args()
    if args.single_mount and not args.cladefs:
        parser.error("--single-mount requires --cladefs")
    if args.reopen_cycles and (not args.wal or not 1 <= args.reopen_cycles <= 100):
        parser.error("--reopen-cycles requires --wal and 1..100 cycles")
    if args.wal and not args.cladefs:
        parser.error("--wal requires --cladefs")
    if not 1 <= args.samples <= 10000:
        parser.error("expected 1..10000 samples per writer")
    if args.cladefs:
        if not os.environ.get("CLADEFSD_GRPC"):
            parser.error("set CLADEFSD_GRPC to a local test daemon socket")
        with fresh_cell(args.wal) as cell:
            if args.reopen_cycles:
                check_reopens(cell, args.reopen_cycles)
            with mounted(cell, 1 if args.single_mount else args.writers) as roots:
                report = exercise(roots * args.writers if args.single_mount else roots, args.samples)
                report["mounts"] = len(roots)
                report["reopen_cycles"] = args.reopen_cycles
                stat = json.loads(ctl("stat", "--json", cell))
                report["fsync_policy"] = stat["fsync"]
                report["pending_upload_bytes"] = stat["pending_upload_bytes"]
                t = now()
            report["unmount_and_stop_ms"] = (now() - t) / 1e6
            t = now()
            ctl("sync", cell)
            report["post_stop_sync_ms"] = (now() - t) / 1e6
            with mounted(cell, 1) as roots:
                verify(roots, args.writers, args.samples)
    else:
        with tempfile.TemporaryDirectory(dir=args.local_control) as tmp:
            report = exercise([Path(tmp)] * args.writers, args.samples)
    print(
        json.dumps(
            {
                "backend": "cladefs-nfs41" if args.cladefs else "local-control",
                "writers": args.writers,
                "results": report,
            }
        )
    )


if __name__ == "__main__":
    main()
