#!/usr/bin/env python3
# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.
"""Gates a run of pgbench and of DAX's cases on throughput and memory.

The sandbox team's pgbench (TASK-131.5), and copy-on-write DAX's cases (TASK-164.5): DAX copies
on write, the only DAX since writable DAX was deleted (doc-13, dead-ends/writable-dax.md). Reads the
cases' logs of scripts/test-host.sh results directories (e2e/CASE/CASE/log.txt, or each repeat's,
repeat-K/CASE/log.txt), each directory's repeats after the last's:

- pgbench's (test_fxfs_guest_pgbench.rs): their runs' tps in order, RUNS a VM as the guest's output
  beside the log says (stdout.txt's `OK runs RUNS`), as many VMs as one daemon served
  (CLADEFS_PGBENCH_VMS). On the guest's Fxfs without a DAX window (fxfs-guest-pgbench: no-dax), or
  with one, its writes copying on write (-dax: dax), each VM making its database; on a database a
  base holds, each VM running on a fork of it (fxfs-guest-pgbench-forked, -dax-forked:
  no-dax-forked, dax-forked), its files read in, which DAX maps; so, each VM kept running until the
  last's runs are done, the host's memory measured as each is added (fxfs-guest-pgbench-density,
  -dax-density: no-dax-density, dax-density); and on ext4 with DAX on virtio-pmem, a static DAX
  device (pgbench-ext4-dax-pmem: ext4-dax-pmem); and the sandbox team's baselines, ext4 on virtio-blk
  whose flushes the host drops, their runtime (pgbench-ext4-blk-unsafe: ext4-blk-unsafe), or makes
  each a host fsync (pgbench-ext4-blk-writeback: ext4-blk-writeback) (TASK-91.8).
- bigmap's (test_fxfs_guest_bigmap.rs): a file four times the guest's memory, in a base, mapped
  shared by a VM on a fork of it, read all over, 5% of it written, and synced: its results
  (`bigmap: NAME VALUE` on the console), without a DAX window (fxfs-guest-bigmap: bigmap-no-dax),
  or with one, its writes copying on write (-dax: bigmap-dax).
- the host's memory, which the density and bigmap cases say as their guests ask
  (`memory: vm=VM phase=PHASE NAME=VALUE...`, test_cases' measure.rs): MemTotal less MemAvailable
  (`host_used`), the VM process's, the daemon's, the guest's.

It writes them, and the gates, as JSON, and fails unless every gate passes. Each gate's value is at
least its threshold, or at most for those marked so. Copy-on-write DAX's were set from the first
run measured, GCE r632 (docs/measurements/dax-cow-gate.md): from its numbers, but for `dax` and
`forked-dax`: `dax` holds doc-13's expectation, `forked-dax` the user's decision (2026-11-06) that
copy-on-write DAX's one host round trip a page's first write, measured 0.836 and 0.854 (r650), is
acceptable, with room for noise.

- decay: each guest Fxfs pgbench case's last run of its first VM against its first run (the
  sandbox team saw ~21% lost over five), at least DECAY;
- dax: DAX against no DAX, each case's median run of its first VM: a database made
  in the run is files created in the mount, which take the page cache's path (doc-13), at least
  DAX;
- forked-dax: DAX against no DAX on a base's database, as `dax`: a round trip to the host for
  each page's first write, nothing after (doc-13 expected 0.9 to 1; 0.84-0.85 measured and
  accepted, TASK-164.10), at least FORKED_DAX;
- static-dax: DAX against ext4 with DAX on pmem, as `dax`: the gap to a static DAX device, at least
  STATIC_DAX, by default 0, reported and not gated;
- unsafe-dax, writeback-dax: DAX against ext4 on virtio-blk, its flushes dropped (the sandbox
  team's runtime) or each a host fsync, as `dax`: at least UNSAFE_DAX and WRITEBACK_DAX, by default
  0, reported and not gated (TASK-91.8);
- density: of one daemon serving many VMs, the first repeat that had more than one, its last VM's
  median run against its first's, at least DENSITY;
- density-memory: each DAX density case's host memory per added VM against no DAX's,
  at most DENSITY_MEMORY;
- density-memory-mib: each DAX density case's host memory per added VM, in MiB, at
  most DENSITY_MEMORY_MIB;
- bigmap-read: each DAX bigmap case's cold random reads, MiB/s, against no DAX's, at
  least BIGMAP_READ;
- bigmap-guest-cache: each DAX bigmap case's guest page cache grown over its cold
  reads, a share of the file, at most BIGMAP_GUEST_CACHE: DAX reads cost the guest no memory;
- bigmap-written-memory: the DAX bigmap case's host memory grown over the writes,
  per byte written, at most BIGMAP_WRITTEN_MEMORY: only the written pages cost memory (doc-13).

A density case's host memory per added VM is its first repeat's host_used after each VM's runs,
less after the VM's before (or, for the first, before any VM): the mean over the VMs after the
first, which pays for what they share, the base's pages in the daemon.

Each pgbench run's guest latencies (TASK-111.6), the histograms the guest's Fxfs keeps of its
faults, seals and window MAPs (`NAME_hist` in /proc/fs/cladefs/extents, which the case's log has before
and after each run on its `fxfs stats:` lines), are reported as their percentiles, in us: the upper
bound of the bucket each falls in, bucket k's 1.024 us times 2 to the k, the last's none.

A gate whose cases didn't run is left out. The host's kind (`nested`, as a cloud VM is, or
`bare-metal`, as the test host is) is reported with the numbers, which differ much between the two
(window remaps and first-touch mappings cost more nested), never compared across.

Usage: scripts/pgbench-gate.py [--host nested|bare-metal] [--json PATH] RESULTS...

The thresholds: CLADEFS_GATE_<GATE> (its name in capitals, dashes as underscores), or DEFAULTS'.
"""

import argparse
import json
import os
import re
import statistics
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from guest_results import case_lines, case_logs  # noqa: E402

# The pgbench cases, by the name the JSON gives them.
CASES = {
    "pgbench-xfs-dax-disk": "xfs-dax-disk",
    "pgbench-xfs-dax-disk-forked": "xfs-dax-disk-forked",
    "pgbench-xfs-dax-disk-density": "xfs-dax-disk-density",
    "pgbench-ext4-dax-disk": "ext4-dax-disk",
    "pgbench-ext4-dax-disk-forked": "ext4-dax-disk-forked",
    "pgbench-ext4-dax-disk-density": "ext4-dax-disk-density",
    "fxfs-guest-pgbench": "no-dax",
    "fxfs-guest-pgbench-dax": "dax",
    "pgbench-ext4-dax-pmem": "ext4-dax-pmem",
    "pgbench-ext4-blk-unsafe": "ext4-blk-unsafe",
    "pgbench-ext4-blk-writeback": "ext4-blk-writeback",
    "fxfs-guest-pgbench-forked": "no-dax-forked",
    "fxfs-guest-pgbench-dax-forked": "dax-forked",
    "fxfs-guest-pgbench-density": "no-dax-density",
    "fxfs-guest-pgbench-dax-density": "dax-density",
}
# Cladefs storage cases (XFS/ext4 on F_DISK and legacy Fxfs) held to decay and density gates.
FXFS = tuple(
    name for name in CASES.values()
    if name not in ("ext4-dax-pmem", "ext4-blk-unsafe", "ext4-blk-writeback")
)
# The gates of a case against another's median run of its first VM: the case and the other.
AGAINST = {
    "xfs-static-dax": ("xfs-dax-disk", "ext4-dax-pmem"),
    "xfs-unsafe-dax": ("xfs-dax-disk", "ext4-blk-unsafe"),
    "xfs-writeback-dax": ("xfs-dax-disk", "ext4-blk-writeback"),
    "dax": ("dax", "no-dax"),
    "forked-dax": ("dax-forked", "no-dax-forked"),
    "static-dax": ("dax", "ext4-dax-pmem"),
    "unsafe-dax": ("dax", "ext4-blk-unsafe"),
    "writeback-dax": ("dax", "ext4-blk-writeback"),
}
# The DAX density cases, gated on their memory ceiling (and against no-dax if present).
DENSITY_DAX = ("xfs-dax-disk-density", "ext4-dax-disk-density", "dax-density")
# The bigmap cases, by the name the JSON gives them.
BIGMAP = {
    "fxfs-guest-bigmap": "bigmap-no-dax",
    "fxfs-guest-bigmap-dax": "bigmap-dax",
}
# The DAX bigmap cases, gated on their reads and memory.
BIGMAP_DAX = ("bigmap-dax",)
# The steps of a bigmap case at which the host measures, in order, the host before the VM first.
BIGMAP_PHASES = ("base", "mounted", "read-cold", "read-warm", "written", "synced", "end")
# A run's result, as pgbench prints it.
TPS = re.compile(r"^tps = ([0-9.]+) \(without initial connection time\)")
# The runs a VM makes, as its guest says once they are done (test_fxfs_guest_pgbench.rs).
RUNS = re.compile(r"^OK runs ([0-9]+)$")
# The guest's Fxfs's stats, names and values, on one line, as the case logs them around each run.
STATS = re.compile(r"^fxfs stats: (.*)$")
# The host's memory, as the host says it when a guest asks (measure.rs).
MEMORY = re.compile(r"^memory: (.*)$")
# A bigmap case's result (test_fxfs_guest_bigmap.rs).
RESULT = re.compile(r"^bigmap: ([a-z0-9_]+) (-?[0-9.]+)$")
# The percentiles of each run's latencies reported.
PERCENTILES = (50, 90, 99)
DEFAULTS = {
    "decay": 0.9,
    "xfs-static-dax": 0.5,
    "xfs-unsafe-dax": 0.5,
    "xfs-writeback-dax": 0.5,
    "dax": 0.95,
    # The user's decision (2026-11-06): 0.836 and 0.854 measured (r650), with room for noise.
    "forked-dax": 0.8,
    "static-dax": 0.0,
    "unsafe-dax": 0.0,
    "writeback-dax": 0.0,
    "density": 0.9,
    # Set from r632 (0.86, 2,361 MiB, 5.76, 0.0, 1.29), with room for a nested host's noise.
    "density-memory": 0.9,
    "density-memory-mib": 2560.0,
    "bigmap-read": 4.0,
    "bigmap-guest-cache": 0.05,
    "bigmap-written-memory": 1.5,
}
# The gates whose value is at most their threshold; every other's is at least its.
AT_MOST = frozenset({"density-memory", "density-memory-mib", "bigmap-guest-cache",
                     "bigmap-written-memory"})
MIB = 1 << 20


def records(lines):
    """Each pgbench run's record in `lines`, a case's log, in order: its tps, and its guest's
    latencies' percentiles (`latencies`); and the runs a VM made, if the guest said."""
    found, stats, per_vm = [], [], None
    for line in lines:
        if match := STATS.match(line):
            stats.append(match.group(1).split())
        elif match := TPS.match(line):
            # The run's stats are the last before its tps, and those before them, before it.
            between = latencies(stats[-2], stats[-1]) if len(stats) > 1 else {}
            found.append((float(match.group(1)), between))
        elif match := RUNS.match(line.strip()):
            per_vm = int(match.group(1))
    return found, per_vm


def by_vm(values, per_vm):
    """`values`, a value each run, VM by VM: `per_vm` runs each, or all one VM's."""
    per_vm = per_vm or len(values)
    return [values[at:at + per_vm] for at in range(0, len(values), per_vm)]


def runs(lines):
    """The tps of each VM's pgbench runs in `lines`, a case's log, VM by VM, in order."""
    found, per_vm = records(lines)
    return by_vm([tps for tps, _ in found], per_vm)


def latencies(before, after):
    """The percentiles of each histogram's counts between the stats `before` and `after` (each a
    stats line's words, names and values in turn), by the name before its `_hist`: how many, and
    each percentile's bucket's upper bound in us."""
    pairs = [dict(zip(words[::2], words[1::2])) for words in (before, after)]
    found = {}
    for name, value in pairs[1].items():
        if not name.endswith("_hist") or name not in pairs[0]:
            continue
        counts = [int(now) - int(then)
                  for now, then in zip(value.split(","), pairs[0][name].split(","))]
        found[name.removesuffix("_hist")] = percentiles(counts)
    return found


def percentiles(counts):
    """How many `counts`, a histogram's buckets, count, and each of PERCENTILES' bucket's upper
    bound in us: none for the last bucket, which has none, nor for no count."""
    total, found = sum(counts), {}
    for percentile in PERCENTILES:
        bound = None
        if total:
            reached, at = 0, 0
            for at, count in enumerate(counts):
                reached += count
                if reached * 100 >= percentile * total:
                    break
            bound = None if at == len(counts) - 1 else round(1.024 * 2 ** at, 3)
        found[f"p{percentile}_us"] = bound
    return {"count": total, **found}


def samples(lines):
    """The host's memory said in `lines`, a case's log, in order: each a dict of its `NAME=VALUE`
    words, `phase` a name, every other a number."""
    found = []
    for line in lines:
        if match := MEMORY.match(line.strip()):
            words = dict(word.split("=", 1) for word in match.group(1).split())
            found.append({name: value if name == "phase" else int(value)
                          for name, value in words.items()})
    return found


def results(lines):
    """A bigmap case's results said in `lines`, its log, by name."""
    return {match.group(1): float(match.group(2))
            for line in lines if (match := RESULT.match(line.strip()))}


def repeats_of(directories, case):
    """The lines of each repeat's log of `case` in the results `directories`, each directory's
    repeats after the last's."""
    return [case_lines(log) for directory in directories for log in case_logs(directory, case)]


def measure(*directories):
    """Each pgbench case's repeats in the results `directories`, by its JSON name: each repeat's
    VMs' runs' tps, each directory's repeats after the last's."""
    return measure_each(directories, lambda found: [tps for tps, _ in found])


def measure_latencies(*directories):
    """As `measure`, each run's guest latencies' percentiles (`latencies`): of the cases whose
    guests keep them."""
    measured = measure_each(directories, lambda found: [between for _, between in found])
    return {name: repeats for name, repeats in measured.items()
            if any(run for vms in repeats for runs in vms for run in runs)}


def measure_each(directories, values):
    """Each pgbench case's repeats in the results `directories`, by its JSON name: each repeat's
    VMs' runs' `values`, of its runs' records (`records`), each directory's repeats after the
    last's."""
    measured = {}
    for case, name in CASES.items():
        repeats = []
        for lines in repeats_of(directories, case):
            found, per_vm = records(lines)
            repeats.append(by_vm(values(found), per_vm) if found else [])
        if any(repeats):
            measured[name] = [vms for vms in repeats if vms]
    return measured


def mib(value):
    """`value` bytes in MiB, to a tenth; None as None."""
    return None if value is None else round(value / MIB, 1)


def complete_tps_vms(vms, per_vm=None):
    """True iff `vms` has at least one VM and every VM has a full, uniform run count (no partial
    trailing chunk; hotbed review 307 #1800)."""
    if not vms or any(not runs for runs in vms):
        return False
    lengths = {len(runs) for runs in vms}
    if len(lengths) != 1:
        return False
    if per_vm is not None and next(iter(lengths)) != per_vm:
        return False
    return True


def density_memory(memory):
    """What a density case's VMs cost the host, of its first repeat's `memory` (`samples`): what
    the first VM cost (`first_vm_mib`), the mean of what each after it did (`per_added_vm_mib`),
    and the host's, each VM process's, the daemon's and each guest's memory after each VM's runs;
    or None, without one base sample (`vm=0`) and consecutive per-VM samples (`vm=1..N`, no
    duplicates or gaps; hotbed review 307 #1800)."""
    before = [
        sample for sample in memory
        if sample.get("vm") == 0 and "host_used" in sample
        and sample.get("phase") == "base"
    ]
    ran = sorted(
        (
            sample for sample in memory
            if sample.get("vm", 0) > 0 and "host_used" in sample
        ),
        key=lambda s: s["vm"],
    )
    if len(before) != 1 or not ran:
        return None
    if [sample["vm"] for sample in ran] != list(range(1, len(ran) + 1)):
        return None
    if any(sample.get("phase") != "ran" for sample in ran):
        return None
    if any(("guest_total" in sample) != ("guest_available" in sample) for sample in ran):
        return None
    used = [before[0]["host_used"]] + [sample["host_used"] for sample in ran]
    added = [now - then for then, now in zip(used, used[1:])]

    def column(name):
        return [mib(sample.get(name)) for sample in ran]

    summary = {
        "vms": len(ran),
        "first_vm_mib": mib(added[0]),
        "per_added_vm_mib": mib(statistics.mean(added[1:])) if len(added) > 1 else None,
        "host_used_mib": [mib(value) for value in used],
        "vmm_pss_mib": column("vmm_pss"),
        "vmm_anon_mib": column("vmm_anon"),
        "vmm_shmem_mib": column("vmm_shmem"),
        "cladefsd_memory_mib": column("cladefsd_memory_bytes"),
        "guest_used_mib": [mib(sample["guest_total"] - sample["guest_available"])
                           if "guest_total" in sample and "guest_available" in sample
                           else None for sample in ran],
        "guest_cached_mib": column("guest_cached"),
    }
    # Copy-on-write DAX's private pages, as the daemon or the guest counts them, if they do.
    for name in sorted({name for sample in ran for name in sample if "private" in name}):
        summary[name] = [sample.get(name) for sample in ran]
    return summary


def bigmap_summary(said_results, memory):
    """A bigmap case's `said_results` (`results`), with what its steps cost, of its `memory`
    (`samples`): the guest's page cache grown over the cold reads, a share of the file
    (`guest_cache_share`); the host's memory grown over them and over the writes, in MiB, and over
    the writes per byte written (`written_memory_per_byte`); the host's, the VM process's and the
    daemon's at each step, against the host's before the VM; and the private pages counted at each.
    None without every step."""
    at = {sample["phase"]: sample for sample in memory if "phase" in sample}
    if any(phase not in at for phase in BIGMAP_PHASES) or any(
            name not in said_results for name in ("file_bytes", "read_cold_mib_s", "write_pages")):
        return None
    if any("host_used" not in at[phase] for phase in BIGMAP_PHASES) or any(
            "guest_cached" not in at[phase] for phase in ("mounted", "read-cold")):
        return None
    if said_results["file_bytes"] <= 0 or said_results["write_pages"] <= 0:
        return None

    def grown(name, then, now):
        return at[now][name] - at[then][name]

    written = said_results["write_pages"] * 4096
    summary = dict(said_results)
    summary.update({
        "guest_cache_share": round(grown("guest_cached", "mounted", "read-cold")
                                   / said_results["file_bytes"], 4),
        "host_read_mib": mib(grown("host_used", "mounted", "read-cold")),
        "host_written_mib": mib(grown("host_used", "read-warm", "written")),
        "written_memory_per_byte": round(grown("host_used", "read-warm", "written") / written, 4),
        "host_used_mib": {phase: mib(grown("host_used", "base", phase))
                          for phase in BIGMAP_PHASES[1:]},
        "vmm_pss_mib": {phase: mib(at[phase].get("vmm_pss")) for phase in BIGMAP_PHASES[1:]},
        "cladefsd_memory_mib": {phase: mib(at[phase].get("cladefsd_memory_bytes"))
                               for phase in BIGMAP_PHASES},
    })
    # Copy-on-write DAX's private pages, as the daemon or the guest counts them, if they do.
    for name in sorted({name for sample in memory for name in sample if "private" in name}):
        summary[name] = {phase: at[phase].get(name) for phase in BIGMAP_PHASES}
    return summary


def measure_memory(*directories):
    """Each density case's host memory (`density_memory`), and each bigmap case's results and
    what its steps cost (`bigmap_summary`), by its JSON name, each of its first repeat that has
    them."""
    density, bigmap = {}, {}
    for case, name in CASES.items():
        for lines in repeats_of(directories, case):
            try:
                parsed = samples(lines)
            except ValueError:
                continue
            if summary := density_memory(parsed):
                density[name] = summary
                break
    for case, name in BIGMAP.items():
        for lines in repeats_of(directories, case):
            try:
                parsed = samples(lines)
            except ValueError:
                continue
            if summary := bigmap_summary(results(lines), parsed):
                bigmap[name] = summary
                break
    return density, bigmap


def judge(name, case, value, thresholds):
    """Gate `name` of `case`, of `value`, against its threshold in `thresholds`: at most it, for
    those of AT_MOST, at least it for the others."""
    threshold, most = thresholds[name], name in AT_MOST
    return {"gate": name, "case": case, "value": round(value, 4), "threshold": threshold,
            "bound": "at most" if most else "at least",
            "passed": value <= threshold if most else value >= threshold}


def gates(measured, thresholds, density=None, bigmap=None, selected_density_tps=None):
    """The gates of `measured`, as `measure` has it, and of `density` and `bigmap`, as
    `measure_memory` has them, against `thresholds`, by gate (`judge`). Of each pgbench case's
    first repeat, but density's, of its first complete repeat of more than one VM (or the repeat
    pinned by `selected_density_tps` when `--require-vms` is active; hotbed review 307 #1793)."""
    found = []
    first = {case: repeats[0] for case, repeats in measured.items()}
    selected_density_tps = selected_density_tps or {}
    for case in FXFS:
        if case not in measured:
            continue
        vms = first[case]
        found.append(judge("decay", case, vms[0][-1] / vms[0][0], thresholds))
        if case in selected_density_tps:
            dense = selected_density_tps[case]
        else:
            dense = next(
                (vms for vms in measured[case] if len(vms) > 1 and complete_tps_vms(vms)),
                None,
            )
        if dense and len(dense) > 1:
            value = statistics.median(dense[-1]) / statistics.median(dense[0])
            found.append(judge("density", case, value, thresholds))
    for name, (case, other) in AGAINST.items():
        if case in first and other in first:
            value = statistics.median(first[case][0]) / statistics.median(first[other][0])
            found.append(judge(name, case, value, thresholds))
    density, bigmap = density or {}, bigmap or {}
    no_dax = (density.get("no-dax-density") or {}).get("per_added_vm_mib")
    for case in DENSITY_DAX:
        per_vm = (density.get(case) or {}).get("per_added_vm_mib")
        if per_vm is None:
            continue
        if no_dax is not None and no_dax > 0:
            found.append(judge("density-memory", case, per_vm / no_dax, thresholds))
        found.append(judge("density-memory-mib", case, per_vm, thresholds))
    for case in BIGMAP_DAX:
        if case not in bigmap:
            continue
        if "bigmap-no-dax" in bigmap:
            value = bigmap[case]["read_cold_mib_s"] / bigmap["bigmap-no-dax"]["read_cold_mib_s"]
            found.append(judge("bigmap-read", case, value, thresholds))
        found.append(judge("bigmap-guest-cache", case, bigmap[case]["guest_cache_share"],
                           thresholds))
        found.append(judge("bigmap-written-memory", case,
                           bigmap[case]["written_memory_per_byte"], thresholds))
    return found


def thresholds():
    """The gates' thresholds: the environment's CLADEFS_GATE_<GATE>, or their defaults."""
    return {name: float(os.environ.get(f"CLADEFS_GATE_{name.upper().replace('-', '_')}", default))
            for name, default in DEFAULTS.items()}


PRIMARY_CASES = (
    "xfs-dax-disk",
    "xfs-dax-disk-forked",
    "xfs-dax-disk-density",
    "xfs-dax-disk-cold",
    # Historical Fxfs cases kept for old result directories.
    "dax",
    "no-dax",
    "forked-dax",
    "dax-forked",
    "no-dax-forked",
    "dax-density",
    "no-dax-density",
)


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--host", choices=["nested", "bare-metal"], default="nested")
    parser.add_argument("--json")
    parser.add_argument(
        "--require", action="append", default=[],
        help="Require short case name to be present in measured TPS results (repeatable)",
    )
    parser.add_argument(
        "--require-gate", action="append", default=[],
        help="Require named gate (`GATE` or `CASE:GATE`) to be evaluated in report['gates'] (repeatable)",
    )
    parser.add_argument(
        "--require-vms", action="append", default=[],
        help="Require `CASE:N` to have at least N VMs in TPS results (and density memory when present)",
    )
    parser.add_argument(
        "--allow-partial", action="store_true",
        help="Allow non-XFS-only or partial result directories when no --require is given",
    )
    parser.add_argument("results", nargs="+")
    args = parser.parse_args()
    measured = measure(*args.results)
    density, bigmap = measure_memory(*args.results)
    if not measured and not bigmap:
        raise SystemExit(f"no pgbench runs in {' '.join(args.results)}")
    missing_required = [case for case in args.require if case not in measured]
    if missing_required:
        raise SystemExit(
            f"missing required pgbench cases in {' '.join(args.results)}: "
            + ", ".join(missing_required)
        )
    min_vms = {}
    for spec in args.require_vms:
        if ":" not in spec:
            raise SystemExit(f"invalid --require-vms {spec!r}: expected CASE:N")
        case, need_text = spec.rsplit(":", 1)
        need = int(need_text)
        if need < 1:
            raise SystemExit(f"invalid --require-vms {spec!r}: N must be >= 1")
        min_vms[case] = max(min_vms.get(case, 0), need)

    # Classify required gates so repeat selection for `--require-vms` matches both explicit
    # `CASE:GATE` requirements and existential/ratio gate preferences (review 309 #1806-#1809,
    # review 311 #1814-#1816).
    require_multi_vm_cases = set()
    require_memory_cases = set()
    require_any_density_gate = False
    require_any_memory_mib_gate = False
    require_any_memory_ratio_gate = False
    for spec in args.require_gate:
        if ":" in spec:
            case, gname = spec.split(":", 1)
            if gname == "density":
                require_multi_vm_cases.add(case)
            elif gname == "density-memory-mib":
                require_multi_vm_cases.add(case)
                require_memory_cases.add(case)
            elif gname == "density-memory":
                require_multi_vm_cases.add(case)
                require_memory_cases.add(case)
                require_any_memory_ratio_gate = True
        else:
            if spec == "density":
                require_any_density_gate = True
            elif spec == "density-memory-mib":
                require_any_memory_mib_gate = True
            elif spec == "density-memory":
                require_any_memory_ratio_gate = True

    short_to_raw = {short: raw for raw, short in CASES.items()}
    selected_density_tps = {}
    for case, need in min_vms.items():
        raw_case = short_to_raw.get(case)
        if raw_case is None:
            raise SystemExit(f"unknown case in --require-vms: {case!r}")
        need_mem = case in require_memory_cases
        eff_need = max(need, 2) if case in require_multi_vm_cases else need
        prefer_mem = (
            (require_any_memory_mib_gate and case in DENSITY_DAX)
            or (require_any_memory_ratio_gate and case in (*DENSITY_DAX, "no-dax-density"))
        )
        prefer_multi_vm = prefer_mem or (require_any_density_gate and case in FXFS)

        def usable_mem(mem):
            if mem is None or mem["per_added_vm_mib"] is None:
                return False
            if case == "no-dax-density" and require_any_memory_ratio_gate:
                return mem["per_added_vm_mib"] > 0
            return True

        candidates = []
        matched = None
        for lines in repeats_of(args.results, raw_case):
            found_runs, per_vm = records(lines)
            if not found_runs:
                continue
            vms = by_vm([tps for tps, _ in found_runs], per_vm)
            if not complete_tps_vms(vms, per_vm) or len(vms) < eff_need:
                continue
            has_mem_lines = any(MEMORY.match(line.strip()) for line in lines)
            if has_mem_lines:
                try:
                    mem_lines = samples(lines)
                except ValueError:
                    # Malformed memory line on this repeat: skip it rather than aborting a valid
                    # repeat (hotbed review 313 #1817).
                    continue
                mem = density_memory(mem_lines)
                # Reject repeats whose memory log is malformed or disagrees with the TPS VM count
                # (hotbed review 311 #1814).
                if mem is None or mem["vms"] != len(vms):
                    continue
            else:
                mem = None
            if need_mem and not usable_mem(mem):
                continue
            pair = (vms, mem)
            candidates.append(pair)
            # Short-circuit as soon as a repeat satisfies the top preference so malformed later
            # repeats are never even parsed (hotbed review 313 #1817 & #1818).
            if prefer_mem:
                if usable_mem(mem):
                    matched = pair
                    break
            elif prefer_multi_vm:
                if len(vms) >= 2:
                    matched = pair
                    break
            else:
                matched = pair
                break

        if matched is None and prefer_multi_vm:
            matched = next((pair for pair in candidates if len(pair[0]) >= 2), None)
        if matched is None and candidates:
            matched = candidates[0]

        if matched is None:
            detail = "complete TPS and matching memory samples" if need_mem else "complete TPS"
            raise SystemExit(
                f"no single repeat for {case} in {' '.join(args.results)} has at least "
                f"{eff_need} VMs with {detail}"
            )
        matched_tps, matched_mem = matched
        selected_density_tps[case] = matched_tps
        # Always bind memory strictly to the selected repeat (never leak memory from another
        # repeat when --require-vms was requested; hotbed review 309 #1807).
        if matched_mem is not None:
            density[case] = matched_mem
        else:
            density.pop(case, None)

    # If a density-memory ratio gate is requested and no-dax-density was not constrained via
    # --require-vms, ensure a 0 MiB/VM first repeat does not mask a later usable baseline
    # (hotbed review 313 #1818).
    if require_any_memory_ratio_gate and "no-dax-density" not in min_vms:
        cur_base = (density.get("no-dax-density") or {}).get("per_added_vm_mib")
        if cur_base is None or cur_base <= 0:
            for lines in repeats_of(args.results, "fxfs-guest-pgbench-density"):
                try:
                    parsed = samples(lines)
                except ValueError:
                    continue
                summary = density_memory(parsed)
                if summary and (summary["per_added_vm_mib"] or 0) > 0:
                    density["no-dax-density"] = summary
                    break

    if measured and not args.allow_partial and not any(c in measured for c in PRIMARY_CASES):
        raise SystemExit(
            f"no XFS/cladefs pgbench measurements in {' '.join(args.results)} "
            f"(only found: {', '.join(sorted(measured))})"
        )
    found = gates(measured, thresholds(), density, bigmap,
                  selected_density_tps=selected_density_tps)
    if not found:
        raise SystemExit(
            f"no cladefs performance gates evaluated in {' '.join(args.results)} "
            "(missing XFS/DAX pgbench measurements)"
        )
    evaluated_gates = {g["gate"] for g in found}
    evaluated_case_gates = {(g["case"], g["gate"]) for g in found}
    missing_gates = []
    for spec in args.require_gate:
        if ":" in spec:
            case, name = spec.split(":", 1)
            if (case, name) not in evaluated_case_gates:
                missing_gates.append(spec)
        elif spec not in evaluated_gates:
            missing_gates.append(spec)
    if missing_gates:
        raise SystemExit(
            f"missing required performance gates in {' '.join(args.results)}: "
            + ", ".join(missing_gates)
        )
    report = {"host": args.host, "tps": measured, "gates": found}
    if latency := measure_latencies(*args.results):
        report["latency"] = latency
    if density:
        report["memory"] = density
    if bigmap:
        report["bigmap"] = bigmap
    text = json.dumps(report, indent=2)
    if args.json:
        Path(args.json).write_text(text + "\n")
    print(text)
    failed = [gate for gate in report["gates"] if not gate["passed"]]
    for gate in failed:
        side = "over" if gate["bound"] == "at most" else "under"
        print(f"failed: {gate['gate']} of {gate['case']}: {gate['value']} {side} "
              f"{gate['threshold']}", file=sys.stderr)
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
