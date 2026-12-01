#!/usr/bin/env python3
# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

"""Compares the filesystems the benchmark measured, as a Markdown table.

Reads the JSON each benchmark case wrote to a results directory (see scripts/bench.sh) and prints,
for each workload, each filesystem's median with its spread (minimum to maximum), and how many
times slower than its baseline the others are: their median time over the baseline's, or the
baseline's median rate over theirs. The guest kernel's Fxfs compares with ext4 with DAX on pmem,
or ext4 on virtio-blk, booted on the same kernel; a warm fork with a cold one
(scripts/bench_results.py, which scripts/bench-history.py shares). Ratios over 2 are in bold. Runs
before cladefs left libkrun (TASK-40) measured the default kernel's ext4 on virtio-blk and libkrun's
virtio-fs device too, which the others compared with, and runs before live followers went (board
8237) a writer with followers: the report still reads them.

When the extent daemon kept cells in a bucket (CLADEFSD_BUCKET), a section after the table
counts its requests by kind, with their estimated cost, and the bytes it uploaded and downloaded,
from the stats it kept in logs/cladefsd-stats.txt (bucket_cell::object_bucket::Stats::line). Another
says what the VM processes' requests took the daemon, by kind, and its commits, by phase.

Usage: scripts/bench-report.py RESULTS_DIR
"""

import importlib.util
import statistics
import sys
from pathlib import Path

# By its path, which needs no module path naming this directory.
spec = importlib.util.spec_from_file_location(
    "bench", Path(__file__).resolve().with_name("bench_results.py")
)
bench = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bench)


def baseline_of(backend, cases):
    """The first of `backend`'s baselines `cases` measured, if any."""
    return next((base for base in bench.baselines(backend) if base in cases), None)


# Object storage's prices, in dollars per 1,000 requests: GCS Standard storage in one region, flat
# namespace, as https://cloud.google.com/storage/pricing gave them on 2026-10-17 (S3 Standard's
# are the same). Class A: writes and listings; class B: reads; deletes are free.
PRICES = {"A": 0.005, "B": 0.0004, "free": 0.0}
CLASSES = {
    "get": "B",
    "get-range": "B",
    "head": "B",
    "list": "A",
    "create": "A",
    "update": "A",
    "overwrite": "A",
    "delete": "free",
}
UPLOADS = ["segments", "extents", "checkpoints", "other"]


def daemon_stats(directory, kind):
    """The extent daemon's stats of `kind`, by name, if it kept them: its stats file
    (CLADEFSD_STATS, which scripts/test-e2e.sh sets), a line of `NAME=COUNT` after `KIND:`
    for each kind: object-store (what it did with object storage, if it kept cells there),
    daemon (what serving the cells cost it) and requests (the VM processes' requests it served, by kind)."""
    logs = Path(directory) / "logs"
    # A run of a tree from before TASK-503 names it for the daemon's old name, extent[d].
    path = next(logs.glob("cladefsd-stats.txt"), None) or next(logs.glob("extent[d]-stats.txt"),
                                                                None)
    if path is None:
        return None
    for line in path.read_text().splitlines():
        if line.startswith(f"{kind}:"):
            fields = line.split(":", 1)[1].split()
            return {name: int(value) for name, value in (field.split("=", 1) for field in fields)}
    return None


def object_store_stats(directory):
    """What the extent daemon did with object storage, by name, if it kept cells there."""
    return daemon_stats(directory, "object-store")


def size(count):
    for unit, scale in (("GiB", 1 << 30), ("MiB", 1 << 20), ("KiB", 1 << 10)):
        if count >= scale:
            return f"{count / scale:.1f} {unit}"
    return f"{count} B"


def object_storage(stats):
    """The section of the report on object storage, of `stats`, as lines."""
    lines = [
        "Object storage: the extent daemon's requests to its bucket, for the cases that kept their",
        "cells there, at GCS Standard single-region prices (class A $0.005 per 1,000, class B",
        "$0.0004 per 1,000, deletes free).",
        "",
        "| Request | Count | Class | Cost |",
        "|---|---|---|---|",
    ]
    total_count, total_cost = 0, 0.0
    for request, kind in CLASSES.items():
        count = stats.get(request, 0)
        cost = count * PRICES[kind] / 1000
        total_count += count
        total_cost += cost
        lines.append(f"| {request} | {count:,} | {kind} | ${cost:.6f} |")
    lines.append(f"| all | {total_count:,} | | ${total_cost:.6f} |")
    lines.append("")
    uploaded = sum(stats.get(f"up-{kind}", 0) for kind in UPLOADS)
    by_kind = ", ".join(f"{kind} {size(stats.get(f'up-{kind}', 0))}" for kind in UPLOADS)
    lines.append(f"Uploaded {size(uploaded)} ({by_kind}); downloaded {size(stats.get('down', 0))}.")
    # cladefs: the requests that failed, unanswered, each retried, which cladefsd.log says why of
    # (TASK-314); none from a daemon before it counted them.
    failed = {request: stats.get(f"failed-{request}", 0) for request in CLASSES}
    if any(failed.values()):
        by_request = ", ".join(f"{request} {count:,}" for request, count in failed.items() if count)
        lines.append("")
        lines.append(
            f"Failed: {sum(failed.values()):,} requests ({by_request}), each retried until answered; "
            "cladefsd.log says why."
        )
    return lines


def served(requests, daemon):
    """The section of the report on the requests the extent daemon served, of `requests` (a count
    and nanoseconds by kind) and `daemon` (what serving them cost, `cladefs::stats::Stats`), as
    lines: if it served any."""
    kinds = [name for name in requests if not name.endswith("-ns")]
    if not kinds:
        return []
    lines = [
        "Extent daemon: the VM processes' requests, as it served them, from their dispatch to their",
        "reply.",
        "",
        "| Request | Count | Each |",
        "|---|---|---|",
    ]
    for kind in kinds:
        count = requests[kind]
        lines.append(f"| {kind} | {count:,} | {requests[f'{kind}-ns'] / count / 1e3:,.1f} µs |")
    commits = daemon.get("commits", 0)
    if commits:

        def each(name):
            return daemon[name] / commits / 1e3

        # The phases the daemon counted: older ones counted writing open extents and sealing
        # windows' mappings, which copy-on-write DAX's commits no longer do, and the oldest did
        # not count the writing apart.
        phases = []
        if "commit-write-ns" in daemon:
            written = daemon["commit-written-bytes"] / commits / 1024
            phases.append(
                f"writing the open extents' {written:,.1f} KiB {each('commit-write-ns'):,.1f} µs"
            )
        phases += [
            f"{phase} {each(name):,.1f} µs"
            for phase, name in [
                ("committing the extent store", "commit-store-ns"),
                ("sealing the windows' mappings", "commit-seal-ns"),
                ("waiting for object storage", "commit-wait-ns"),
            ]
            if name in daemon
        ]
        lines += [
            "",
            f"Commits: {commits:,}, {each('commit-ns'):,.1f} µs each: " + ", ".join(phases) + ".",
        ]
    closes = daemon.get("segment-closes", 0)
    if closes:
        lines += [
            "",
            f"Segments closed and framed: {closes:,}, "
            f"{daemon['segment-close-ns'] / closes / 1e6:,.1f} ms each.",
        ]
    return lines


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    cases = bench.load(sys.argv[1]) or sys.exit(f"{sys.argv[1]}: no results")
    # The backends measured, in order; ratios only for those whose baseline was measured too.
    backends = bench.ordered(cases)
    others = [b for b in backends if baseline_of(b, cases)]
    by_workload = {
        backend: {result["workload"]: result for result in report["results"]}
        for backend, report in cases.items()
    }
    first = cases[backends[0]]
    iterations = {
        backend: cases[backend].get(
            "iterations",
            max((len(r.get("values", ())) for r in cases[backend].get("results", ())), default=0),
        )
        for backend in backends
    }
    print(
        f"Host: {first.get('host_os', 'unknown')}. VMM: {first.get('vmm', 'libkrun')}. Iterations: "
        + ", ".join(f"{backend} {n}" for backend, n in iterations.items())
        + ".\n"
    )
    header = ["Workload", "Unit"] + backends + [f"{b} vs {baseline_of(b, cases)}" for b in others]
    print("| " + " | ".join(header) + " |")
    print("|" + "---|" * len(header))
    # Every workload a filesystem measured, in the order the filesystems are shown in and, within
    # each, its own: the first to measure it says what it measures. A workload that failed in
    # every iteration of every filesystem has no row; its failures are listed below.
    workloads = {}
    for backend in backends:
        for result in cases[backend]["results"]:
            workloads.setdefault(result["workload"], result)
    over = []
    for workload, result in workloads.items():
        row = [workload, result["unit"]]
        medians = {}
        for backend in backends:
            values = by_workload[backend].get(workload, {}).get("values")
            if not values:
                # Failed, or not one of the workloads of its case.
                failed = bench.failed(workload, cases[backend].get("failures", {}))
                row.append("failed" if failed else "–")
                medians[backend] = None
                continue
            medians[backend] = statistics.median(values)
            row.append(
                f"{bench.fmt(medians[backend])} "
                f"({bench.fmt(min(values))}–{bench.fmt(max(values))})"
            )
        for backend in others:
            base = medians[baseline_of(backend, cases)]
            if medians[backend] is None or base is None:
                row.append("–")
                continue
            ratio = bench.ratio(medians[backend], base, result["higher_is_better"])
            if ratio > bench.LIMIT:
                over.append((workload, backend, ratio))
            row.append(bench.times(ratio))
        print("| " + " | ".join(row) + " |")
    print()
    for backend in backends:
        for workload, count in cases[backend].get("failures", {}).items():
            print(f"- {workload} failed in {count} of {backend}'s iterations, which have no measurement.")
        for name, values in cases[backend].get("observations", {}).items():
            print(
                f"- {backend}: {name} {bench.fmt(statistics.median(values))} median "
                f"({bench.fmt(min(values))}–{bench.fmt(max(values))})"
            )
    print()
    stats = object_store_stats(sys.argv[1])
    if stats is not None:
        print("\n".join(object_storage(stats)))
        print()
    requests = daemon_stats(sys.argv[1], "requests") or {}
    serving = served(requests, daemon_stats(sys.argv[1], "daemon") or {})
    if serving:
        print("\n".join(serving))
        print()
    if not others:
        return
    if over:
        print(f"Over {bench.LIMIT:g}× slower than ext4:")
        for workload, backend, ratio in over:
            print(f"- {workload} on {backend}: {ratio:.2f}× {baseline_of(backend, cases)}'s")
    else:
        print(f"Every workload is within {bench.LIMIT:g}× of ext4.")


if __name__ == "__main__":
    main()
