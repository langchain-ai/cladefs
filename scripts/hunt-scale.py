#!/usr/bin/env python3
# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.
"""How much a night's hunters run, where they run (board 17468): Nightly's and Hunt's `plan` job
says it once for the run, and their jobs take their shards, seeds, cases, seconds and timeouts
from it (`fromJson(needs.plan.outputs.scale)`), so that one workflow file runs at either scale.

The same files run on GitHub's runners and as hotbed's registered `nightly` and `hunt`. A runner
of GitHub's has 4 vCPUs, 16 GB and 6 hours a job: the `github` scale, what fits it. hotbed's
nodes are the user's, kept for this (2026-12-15): `vultr-ord-b92f` (48 CPUs, some 170 GiB of
work memory), ubu1 (16, 18 GiB) and ubu2 (8, 8 GiB), 72 amd64 CPUs between them; a job's VM is
given its node's CPUs, and hotbed starts no more work on a node past 60% CPU pressure, so that
more shards queue rather than crowd. The `hotbed` scale fills some 250 CPU-hours of them a night:

- madsim: 20,000 seeds, 20 shards of one range (`scripts/madsim-seeds.py --shard`, so that the
  regression seeds, `cold_base` and the rule searches run once). A seed's 107 tests took 23 vCPU-s
  on GitHub's runners (1,040 seeds in 101 minutes on 4 vCPUs, 2026-12-14): some 130 CPU-hours.
- fuzz: an hour each harness, its corpus carried from night to night (CLADEFS_FUZZ_CORPUS_DIR,
  kept in the workflow's cache); a target's harnesses run one after another (`--test-threads=1`),
  four at most today, and the targets side by side, as many as the node has CPUs (fewer seconds
  each where it has fewer CPUs than targets, so that the job keeps to its budget).
- Go's fuzzers half an hour each, the cladefsd soak four hours, cladefsd's compromised VM process
  at 61,440 cases (eight times GitHub's), and the F_DISK shadow fuzzer at 128 seeds.

Each scale's seeds start from the night's date, in a range of the scale's own, so that GitHub's
and hotbed's runs of a night search different seeds, and each night new ones. Every job stays
within 6 hours (no timeout past 330 minutes): GitHub's limit, and hotbed's default.

The scale: `--scale` if given (a workflow_dispatch's input), else CLADEFS_HUNT_SCALE (`hotbed ci
trigger --env CLADEFS_HUNT_SCALE=smoke`), else `hotbed` where hotbed runs the job (HOTBED_CI=true,
which hotbed sets in every CI job), else `github`. `smoke` is a few minutes of each, to try the
workflows' plumbing.

Usage: scripts/hunt-scale.py [--scale NAME] [--date YYYYMMDD]
Writes `scale=JSON` to $GITHUB_OUTPUT (to standard output without it), and the scale, a table, to
$GITHUB_STEP_SUMMARY.

Usage: scripts/hunt-scale.py fuzz SECS BUDGET TARGETS CPUS
Says a fuzz suite's seconds a harness and its Bazel test timeout on the node it runs on (see
`fuzz_run`), as `SECS TEST_TIMEOUT`.
"""

import argparse
import datetime
import json
import os
import sys

# The most harnesses one fuzz target runs, one after another (cladefsd, cladefs_fskit,
# unkernel_host): its Bazel timeout is this many times a harness's seconds, and some to minimize a
# crash. A target given a fifth outlasts it, said TIMEOUT, not cut short unseen.
MOST_HARNESSES = 4
FUZZ_SLACK_SECS = 900
# What a fuzz job may spend before it fuzzes: Bazel's fuzz build, some 20 minutes on GitHub's
# runners; a scale's fuzz budget, slack and this fit its job's timeout.
FUZZ_BUILD_SECS = 2_700

# The F_DISK shadow fuzzer's Bazel timeout, a seed's operation: 1,800 s for 4 seeds of 150 on
# GitHub's runners, as Hunt gave it before scaling.
FDISK_SECS_PER_OP = 3

# No job past this, in minutes: within GitHub's runners' 6 hours, and within the 6 hours hotbed's
# controller holds a job to when its timeout is an expression, as these are (its worker evaluates
# the expression; the controller's backstop takes its default).
MOST_MINUTES = 330

# Each scale's seeds: from the night's date, times this, plus its offset, so that no two scales'
# ranges of a night meet (madsim's 20,000 the most any takes).
SEEDS_PER_NIGHT = 1_000_000

SCALES = {
    # GitHub's runners: what Nightly and Hunt ran before board 17468.
    "github": {
        "offset": 0,
        "madsim": {"shards": 2, "seeds": 2_000, "timeout": 300},
        "hostile": {"shards": 4, "cases": 1_920, "timeout": 120},
        "soak": {"secs": 1_800, "timeout": 90},
        "fuzz": {"secs": 30, "budget": 1_800, "timeout": 90},
        "go_fuzz": {"secs": 15, "timeout": 30},
        "fdisk": {"shards": 4, "seeds": 4, "ops": 150, "timeout": 90},
        "proptest": {"cases": 4_096, "timeout": 60},
        "unkernel": {
            "abi_secs": 30,
            "hostile_ops": 10_000,
            "xfs_seeds": 4,
            "xfs_ops": 200,
            "crash_rounds": 6,
            "corrupt_cases": 48,
            "gofer_rounds": 3,
            "timeout": 120,
        },
    },
    # hotbed's nodes: see the module's docs.
    "hotbed": {
        "offset": 200_000,
        "madsim": {"shards": 20, "seeds": 20_000, "timeout": 300},
        "hostile": {"shards": 8, "cases": 7_680, "timeout": 240},
        "soak": {"secs": 14_400, "timeout": 300},
        "fuzz": {"secs": 3_600, "budget": 14_400, "timeout": MOST_MINUTES},
        "go_fuzz": {"secs": 1_800, "timeout": 180},
        "fdisk": {"shards": 8, "seeds": 16, "ops": 150, "timeout": 180},
        "proptest": {"cases": 16_384, "timeout": 120},
        "unkernel": {
            "abi_secs": 300,
            "hostile_ops": 50_000,
            "xfs_seeds": 12,
            "xfs_ops": 300,
            "crash_rounds": 20,
            "corrupt_cases": 160,
            "gofer_rounds": 10,
            "timeout": 240,
        },
    },
    # A few minutes of each, its shards more than one: the workflows' plumbing tried.
    "smoke": {
        "offset": 900_000,
        "madsim": {"shards": 3, "seeds": 6, "timeout": 90},
        "hostile": {"shards": 2, "cases": 16, "timeout": 60},
        "soak": {"secs": 300, "timeout": 60},
        "fuzz": {"secs": 20, "budget": 600, "timeout": 90},
        "go_fuzz": {"secs": 5, "timeout": 30},
        "fdisk": {"shards": 2, "seeds": 1, "ops": 30, "timeout": 60},
        "proptest": {"cases": 32, "timeout": 30},
        "unkernel": {
            "abi_secs": 3,
            "hostile_ops": 1_000,
            "xfs_seeds": 1,
            "xfs_ops": 50,
            "crash_rounds": 2,
            "corrupt_cases": 8,
            "gofer_rounds": 1,
            "timeout": 60,
        },
    },
}


def chosen(given, environ):
    """The scale's name: `given`, else CLADEFS_HUNT_SCALE, else `hotbed` under hotbed's CI, else
    `github`. A name no scale has is refused."""
    name = given or environ.get("CLADEFS_HUNT_SCALE") or (
        "hotbed" if environ.get("HOTBED_CI") == "true" else "github")
    if name not in SCALES:
        raise ValueError(f"no scale {name!r}: one of {', '.join(SCALES)}")
    return name


def plan(name, night):
    """What each hunter runs at the scale `name` on the night `night` (a date): the values the
    workflows' jobs read, their shards as the lists their matrices take."""
    scale = SCALES[name]
    seed = int(night.strftime("%Y%m%d")) * SEEDS_PER_NIGHT + scale["offset"]
    madsim, hostile, soak = scale["madsim"], scale["hostile"], scale["soak"]
    fuzz, go_fuzz, fdisk, proptest, unkernel = (
        scale["fuzz"], scale["go_fuzz"], scale["fdisk"], scale["proptest"], scale["unkernel"]
    )
    planned = {
        "name": name,
        "seed": seed,
        "madsim": {
            "shards": [f"{k}/{madsim['shards']}" for k in range(1, madsim["shards"] + 1)],
            "first": seed,
            "count": madsim["seeds"],
            "timeout": madsim["timeout"],
        },
        "hostile": {
            "shards": list(range(hostile["shards"])),
            "seed": seed,
            "cases": hostile["cases"],
            "timeout": hostile["timeout"],
        },
        "soak": {"secs": soak["secs"], "timeout": soak["timeout"]},
        "fuzz": {
            "secs": fuzz["secs"],
            "budget": fuzz["budget"],
            "seed": seed,
            "timeout": fuzz["timeout"],
        },
        "go_fuzz": {"secs": go_fuzz["secs"], "timeout": go_fuzz["timeout"]},
        "fdisk": {
            "shards": list(range(fdisk["shards"])),
            "seed": seed,
            "seeds": fdisk["seeds"],
            "ops": fdisk["ops"],
            "test_timeout": fdisk["seeds"] * fdisk["ops"] * FDISK_SECS_PER_OP,
            "timeout": fdisk["timeout"],
        },
        "proptest": {
            "cases": proptest["cases"],
            "seed": seed,
            "timeout": proptest["timeout"],
        },
        "unkernel": {
            "seed": seed,
            "abi_secs": unkernel["abi_secs"],
            "hostile_ops": unkernel["hostile_ops"],
            "xfs_seeds": unkernel["xfs_seeds"],
            "xfs_ops": unkernel["xfs_ops"],
            "crash_rounds": unkernel["crash_rounds"],
            "corrupt_cases": unkernel["corrupt_cases"],
            "gofer_rounds": unkernel["gofer_rounds"],
            "timeout": unkernel["timeout"],
        },
    }
    for hunter, values in planned.items():
        if isinstance(values, dict) and not 0 < values["timeout"] <= MOST_MINUTES:
            raise ValueError(f"{name}: {hunter}'s timeout {values['timeout']} min is past "
                             f"{MOST_MINUTES}")
    if FUZZ_BUILD_SECS + fuzz["budget"] + FUZZ_SLACK_SECS > fuzz["timeout"] * 60:
        raise ValueError(f"{name}: the fuzz budget, its build and slack outlast its job")
    return planned


def fuzz_run(secs, budget, targets, cpus):
    """A fuzz suite's seconds a harness, and its Bazel test timeout, on a node of `cpus` CPUs:
    Bazel runs its `targets` side by side, a CPU each, in waves where the CPUs are fewer, and a
    target's harnesses one after another. Each harness the plan's `secs`, or fewer, so that every
    wave fits the plan's `budget` (review 1167); and no target past the time its harnesses take, and
    some, so that a hang shows as Bazel's TIMEOUT within the job's time, not its end unsaid."""
    if targets < 1 or cpus < 1:
        raise ValueError(f"{targets} targets on {cpus} CPUs: a suite of none, or a node of none")
    waves = -(-targets // cpus)
    each = max(1, min(secs, budget // (waves * MOST_HARNESSES)))
    return each, each * MOST_HARNESSES + FUZZ_SLACK_SECS


def table(planned):
    """The scale, as Markdown, for the run's summary."""
    madsim, hostile, fuzz, fdisk, proptest, unkernel = (
        planned[key] for key in ("madsim", "hostile", "fuzz", "fdisk", "proptest", "unkernel")
    )
    rows = [
        ("madsim", f"{madsim['count']:,} seeds from {madsim['first']}, "
                   f"{len(madsim['shards'])} shards"),
        ("cladefsd hostile", f"{hostile['cases']:,} cases x {len(hostile['shards'])} shards"),
        ("cladefsd soak", f"{planned['soak']['secs']:,} s"),
        ("fuzz", f"{fuzz['secs']:,} s a harness, from seed {fuzz['seed']}"),
        ("Go fuzz", f"{planned['go_fuzz']['secs']:,} s a fuzzer"),
        ("F_DISK shadow fuzz", f"{fdisk['seeds']} seeds of {fdisk['ops']} ops x "
                               f"{len(fdisk['shards'])} shards"),
        ("proptest", f"{proptest['cases']:,} cases a test, from seed {proptest['seed']}"),
        ("unkernel torture", f"ABI {unkernel['abi_secs']} s, {unkernel['xfs_seeds']} XFS seeds, "
                             f"{unkernel['crash_rounds']} crashes, {unkernel['corrupt_cases']} "
                             f"corrupt images, {unkernel['gofer_rounds']} gofer rounds"),
    ]
    lines = [f"### Hunters' scale: {planned['name']}", "", "| hunter | runs |", "| --- | --- |"]
    lines += [f"| {hunter} | {runs} |" for hunter, runs in rows]
    return "\n".join(lines) + "\n"


def main(argv, environ=os.environ):
    if argv[:1] == ["fuzz"]:
        try:
            secs, budget, targets, cpus = (int(arg) for arg in argv[1:])
            sizes = fuzz_run(secs, budget, targets, cpus)
        except ValueError as err:
            sys.exit(f"hunt-scale: fuzz SECS BUDGET TARGETS CPUS: {err}")
        print(*sizes)
        return 0
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--scale", default="", help=f"one of {', '.join(SCALES)}")
    parser.add_argument("--date", help="the night, YYYYMMDD (default: today, UTC)")
    options = parser.parse_args(argv)
    try:
        name = chosen(options.scale, environ)
    except ValueError as err:
        sys.exit(f"hunt-scale: {err}")
    night = (datetime.datetime.strptime(options.date, "%Y%m%d").date() if options.date
             else datetime.datetime.now(datetime.timezone.utc).date())
    planned = plan(name, night)
    line = f"scale={json.dumps(planned, separators=(',', ':'))}\n"
    if output := environ.get("GITHUB_OUTPUT"):
        with open(output, "a", encoding="utf-8") as out:
            out.write(line)
    else:
        sys.stdout.write(line)
    if summary := environ.get("GITHUB_STEP_SUMMARY"):
        with open(summary, "a", encoding="utf-8") as out:
            out.write(table(planned))
    print(table(planned), file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
