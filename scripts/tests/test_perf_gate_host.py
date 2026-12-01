# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

"""Tests of scripts/perf-gate-host.sh, the sandbox team's performance gate, and copy-on-write DAX's,
on a Linux host of one's own: run in a copy of the scripts whose test-host.sh is a fake, which says
how it was run and writes the logs the gate reads."""

import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

import script

# The fake test-host.sh: records its arguments and the variables the gate sets, and writes each case
# it is to run, those of the suite CLADEFS_E2E_TEST tags as the runner has them, a log as the case's
# would be, or fails if FAKE_FAIL names its results. A pgbench
# case's: a VM a run of tps 100, every VM after the first one a run of tps 80, as
# CLADEFS_PGBENCH_VMS has it: the tps on the console (log.txt), the runs each VM made in the guest's
# output (stdout.txt); a density case's, the host's memory too, before the first VM and after each
# VM's runs, each VM costing it 1000 MiB without DAX, 300 with it. A bigmap case's: its results,
# cold reads at 100 MiB/s without DAX, 400 with it, its guest's cache grown by a quarter of its
# file without DAX, and the host's memory at each step, its 200 MiB of writes costing the host
# 200 MiB.
FAKE_TEST_HOST = r"""#!/usr/bin/env bash
set -euo pipefail
results=$1
echo "$* E2E_TEST=$CLADEFS_E2E_TEST VMS=${CLADEFS_PGBENCH_VMS:-} RUNS=${CLADEFS_PGBENCH_RUNS:-} \
ROUNDS=$CLADEFS_E2E_REPEATS WORKSPACE=$CLADEFS_WORKSPACE_TESTS KERNEL=$CLADEFS_GUEST_KERNEL_BUILD \
JAIL=${CLADEFS_FIRECRACKER_JAIL:-} BENCH=$CLADEFS_TEST_HOST_BENCH" >> "$CALLS"
mib=1048576
case $CLADEFS_E2E_TEST in
    "--tag perf-single") cases="pgbench-xfs-dax-disk pgbench-xfs-dax-disk-forked
        pgbench-ext4-dax-disk pgbench-ext4-dax-pmem pgbench-ext4-blk-unsafe
        pgbench-ext4-blk-writeback" ;;
    "--tag perf-density") cases="pgbench-xfs-dax-disk-density pgbench-ext4-dax-disk-density" ;;
    *) echo "no such suite: $CLADEFS_E2E_TEST" >&2; exit 2 ;;
esac
for case in $cases; do
    place=$results/e2e/$case/$case
    log=$place/log.txt
    mkdir -p "$place"
    : > "$log"
    if [[ $case == *bigmap* ]]; then
        if [[ $case == *dax* ]]; then read=400 cached=0; else read=100 cached=1024; fi
        echo "bigmap: file_bytes $((4096 * mib)).000" >> "$log"
        echo "bigmap: read_cold_mib_s $read.000" >> "$log"
        echo "bigmap: write_pages 51200.000" >> "$log"
        used=1000 guest=0 vm=0
        for phase in base mounted read-cold read-warm written synced end; do
            case $phase in
                mounted) vm=1 ;;
                read-cold) used=$((used + 100)) guest=$cached ;;
                written) used=$((used + 200)) ;;
            esac
            echo "memory: vm=$vm phase=$phase host_used=$((used * mib))" \
                "guest_cached=$((guest * mib))" >> "$log"
        done
        printf 'OK base\nOK checked\n' > "$place/stdout.txt"
        continue
    fi
    if [[ $case == *dax* ]]; then per=300; else per=1000; fi
    if [[ $case == *density* ]]; then
        echo "memory: vm=0 phase=base host_used=$((1000 * mib))" >> "$log"
    fi
    echo 'OK base' > "$place/stdout.txt"
    for ((vm = 0; vm < ${CLADEFS_PGBENCH_VMS:-1}; vm++)); do
        tps=$((vm == 0 ? 100 : 80))
        echo "pgbench: at 16.00 s: pgbench -h /run/postgresql -c 4 -j 2 -T 60 bench" >> "$log"
        echo "pgbench: 60.1s, exit status: 0" >> "$log"
        echo "tps = $tps (without initial connection time)" >> "$log"
        if [[ $case == *density* ]]; then
            echo "memory: vm=$((vm + 1)) phase=ran host_used=$(((1000 + (vm + 1) * per) * mib))" \
                "guest_total=$((1024 * mib)) guest_available=$((512 * mib))" >> "$log"
        fi
        printf 'OK load 5000000\nOK runs 1\nOK checked\n' >> "$place/stdout.txt"
    done
done
[[ ${FAKE_FAIL:-} != "$(basename "$results")" ]]
"""

# The suites of the single run, and of the density run.
SINGLE = "--tag perf-single"
DENSITY = "--tag perf-density"


class PerfGateHost(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp())
        scripts = self.root / "scripts"
        scripts.mkdir()
        for name in ["perf-gate-host.sh", "pgbench-gate.py", "pgbench-steps.py", "guest_results.py"]:
            shutil.copy2(script.SCRIPTS / name, scripts / name)
        fake = scripts / "test-host.sh"
        fake.write_text(FAKE_TEST_HOST)
        fake.chmod(0o755)
        self.calls = self.root / "calls.txt"
        self.results = self.root / "results"

    def gate(self, *args, phases=(), **environment):
        return subprocess.run(
            [self.root / "scripts" / "perf-gate-host.sh", *args, self.results, *phases],
            env={"PATH": "/usr/bin:/bin", "CALLS": str(self.calls), **environment},
            capture_output=True, text=True)

    def test_the_cases_then_the_density_run_then_the_gate(self):
        gated = self.gate()
        self.assertEqual(self.calls.read_text().splitlines(), [
            f"{self.results}/single E2E_TEST={SINGLE} VMS= RUNS= "
            "ROUNDS=1 WORKSPACE=0 KERNEL=release JAIL=1 BENCH=1",
            f"{self.results}/density E2E_TEST={DENSITY} VMS=3 "
            "RUNS=2 ROUNDS=1 WORKSPACE=0 KERNEL=release JAIL=1 BENCH=1",
        ])
        # Each density run's last VM at 80 tps against its first's 100.
        self.assertEqual((gated.returncode, gated.stderr), (1, "".join(
            f"failed: density of {case}: 0.8 under 0.9\n"
            for case in ["xfs-dax-disk-density", "ext4-dax-disk-density"])))
        report = json.loads((self.results / "gate.json").read_text())
        self.assertEqual(report["host"], "bare-metal")
        self.assertEqual(report["tps"]["xfs-dax-disk"], [[[100.0]]])
        self.assertEqual(report["tps"]["xfs-dax-disk-density"], [[[100.0], [80.0], [80.0]]])
        self.assertEqual(report["tps"]["ext4-dax-pmem"], [[[100.0]]])
        self.assertEqual(report["tps"]["ext4-blk-unsafe"], [[[100.0]]])
        # Each case's runs step by step (TASK-91.8).
        steps = (self.results / "steps.md").read_text().splitlines()
        self.assertEqual(steps[:2], ["| Case | Load | Run 1 tps | Run 2 tps | Run 3 tps |",
                                     "|---|---|---|---|---|"])
        self.assertIn("| pgbench-ext4-blk-writeback | – | 100 | – | – |", steps)
        self.assertIn("| pgbench-xfs-dax-disk-density | – | 100 | 80 | 80 |", steps)
        self.assertEqual(report["memory"]["xfs-dax-disk-density"]["per_added_vm_mib"], 300.0)
        self.assertEqual(report["memory"]["ext4-dax-disk-density"]["per_added_vm_mib"], 300.0)
        self.assertEqual([(each["gate"], each["case"], each["passed"])
                          for each in report["gates"]], [
            ("decay", "xfs-dax-disk", True),
            ("decay", "xfs-dax-disk-forked", True),
            ("decay", "xfs-dax-disk-density", True),
            ("density", "xfs-dax-disk-density", False),
            ("decay", "ext4-dax-disk", True),
            ("decay", "ext4-dax-disk-density", True),
            ("density", "ext4-dax-disk-density", False),
            ("xfs-static-dax", "xfs-dax-disk", True),
            ("xfs-unsafe-dax", "xfs-dax-disk", True),
            ("xfs-writeback-dax", "xfs-dax-disk", True),
            ("density-memory-mib", "xfs-dax-disk-density", True),
            ("density-memory-mib", "ext4-dax-disk-density", True),
        ])

    def test_a_nested_host_with_the_gates_passing(self):
        gated = self.gate("--nested", CLADEFS_GATE_DENSITY="0.8", CLADEFS_PERF_GATE_VMS="2",
                          CLADEFS_PERF_GATE_DENSITY_RUNS="3", CLADEFS_GUEST_KERNEL_BUILD="debug")
        self.assertEqual((gated.returncode, gated.stderr), (0, ""))
        self.assertIn("VMS=2 RUNS=3 ROUNDS=1 WORKSPACE=0 KERNEL=debug JAIL=1",
                      self.calls.read_text().splitlines()[1])
        self.assertEqual(json.loads((self.results / "gate.json").read_text())["host"], "nested")

    def test_a_failed_run_fails_it_after_the_gate(self):
        gated = self.gate(CLADEFS_GATE_DENSITY="0.8", FAKE_FAIL="single")
        self.assertEqual(gated.returncode, 1)
        self.assertEqual(len(self.calls.read_text().splitlines()), 2)
        self.assertTrue((self.results / "gate.json").exists())

    def test_its_phases_one_a_command_then_the_gate_over_both(self):
        """TASK-164.5: each phase a command of its own, as a driver whose commands have a time limit
        runs them (r580 met a two-hour limit), unjailed if asked; the gate reads both runs'."""
        self.assertEqual(self.gate(phases=["single"], CLADEFS_FIRECRACKER_JAIL="").returncode, 0)
        self.assertEqual(self.gate(phases=["density"]).returncode, 0)
        self.assertEqual(self.calls.read_text().splitlines(), [
            f"{self.results}/single E2E_TEST={SINGLE} VMS= RUNS= "
            "ROUNDS=1 WORKSPACE=0 KERNEL=release JAIL= BENCH=1",
            f"{self.results}/density E2E_TEST={DENSITY} VMS=3 "
            "RUNS=2 ROUNDS=1 WORKSPACE=0 KERNEL=release JAIL=1 BENCH=1",
        ])
        self.assertFalse((self.results / "gate.json").exists())
        gated = self.gate(phases=["gate"], CLADEFS_GATE_DENSITY="0.8")
        self.assertEqual((gated.returncode, gated.stderr), (0, ""))
        self.assertEqual(len(self.calls.read_text().splitlines()), 2)
        report = json.loads((self.results / "gate.json").read_text())
        self.assertEqual(report["memory"]["xfs-dax-disk-density"]["per_added_vm_mib"], 300.0)

    def test_its_usage(self):
        for args in [[], ["results", "bigmap"]]:
            usage = subprocess.run([script.SCRIPTS / "perf-gate-host.sh", *args],
                                   capture_output=True, text=True)
            self.assertEqual(usage.returncode, 2)
            self.assertRegex(usage.stderr, r"Usage: .*perf-gate-host.sh \[--nested\] "
                                           r"RESULTS \[single\|density\|gate\]\.\.\.\n$")
