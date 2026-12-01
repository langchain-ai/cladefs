# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

"""Tests of scripts/pgbench-gate.py, which gates a test host run of pgbench, and of DAX's cases, on their
throughput and memory."""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import script

gate = script.load("pgbench-gate")

THRESHOLDS = {"decay": 0.9, "xfs-static-dax": 0.5, "xfs-unsafe-dax": 0.5,
              "xfs-writeback-dax": 0.5, "dax": 0.95, "forked-dax": 0.8, "static-dax": 0.0,
              "unsafe-dax": 0.0, "writeback-dax": 0.0, "density": 0.9,
              "density-memory": 0.9, "density-memory-mib": 2560.0, "bigmap-read": 4.0,
              "bigmap-guest-cache": 0.05, "bigmap-written-memory": 1.5}
MIB = 1 << 20


def least(name, case, value, threshold, passed):
    """Gate `name` of `case`, whose `value` is to be at least its `threshold`, as it `passed`."""
    return {"gate": name, "case": case, "value": value, "threshold": threshold,
            "bound": "at least", "passed": passed}


def most(name, case, value, threshold, passed):
    """Gate `name` of `case`, whose `value` is to be at most its `threshold`, as it `passed`."""
    return {"gate": name, "case": case, "value": value, "threshold": threshold,
            "bound": "at most", "passed": passed}


def log(*vms):
    """A case's log of `vms`, each its runs' tps, as a run keeps it: its console (log.txt), where
    pgbench says each run's tps, and its guest's output (stdout.txt), where the guest says how many
    runs each VM made."""
    console = ["pgbench: at 1.15 s: initdb -D /mnt/fxfs/pgdata -A trust"]
    stdout = ["OK base"]
    for runs in vms:
        for tps in runs:
            console += ["latency average = 3.840 ms", "initial connection time = 4.1 ms",
                        f"tps = {tps} (without initial connection time)"]
        stdout += ["OK load 5000000", f"OK runs {len(runs)}", "OK checked"]
    return "\n".join(console) + "\n", "\n".join(stdout) + "\n"


def density_log(per_vm_mib, tps=(100, 80, 80)):
    """A density case's log of a VM a run of each of `tps`: its console (log.txt), where the host
    says its memory before the first VM and after each VM's runs, each VM costing it `per_vm_mib`,
    and its guest's output (stdout.txt)."""
    console = [f"memory: vm=0 phase=base host_used={1000 * MIB} cladefsd_pss={10 * MIB}"]
    stdout = ["OK load 5000000", "OK base"]
    for vm, each in enumerate(tps, 1):
        console += [
            f"tps = {each} (without initial connection time)",
            f"memory: vm={vm} phase=ran host_used={(1000 + vm * per_vm_mib) * MIB} "
            f"vmm_pss={per_vm_mib * MIB} vmm_anon={(per_vm_mib - 50) * MIB} vmm_shmem={50 * MIB} "
            f"cladefsd_memory_bytes={vm * 100 * MIB} cladefsd_private_pages={vm * 10} "
            f"guest_total={1024 * MIB} guest_available={512 * MIB} guest_cached={256 * MIB}",
        ]
        stdout += ["OK runs 1", "OK checked"]
    return "\n".join(console) + "\n", "\n".join(stdout) + "\n"


def bigmap_log(read, cached, written_mib=200):
    """A bigmap case's log: its cold reads of its 4 GiB file at `read` MiB/s, over which its guest's
    page cache grows by `cached` MiB and the host's memory by 100; its 200 MiB of writes, over which
    the host's grows by `written_mib`, and which its guest counts private; and its guest's
    output."""
    console = [f"bigmap: file_bytes {4096 * MIB}.000",
               f"bigmap: read_cold_mib_s {read}.000", "bigmap: write_pages 51200.000",
               "bigmap: store_p99_us 120.500"]
    used, guest = 1000, 0
    for phase in gate.BIGMAP_PHASES:
        if phase == "read-cold":
            used, guest = used + 100, cached
        elif phase == "written":
            used += written_mib
        privates = 51200 if phase in ("written", "synced", "end") else 0
        vm = ("vm=0" if phase == "base"
              else f"vm=1 vmm_pss={50 * MIB} guest_fxfs_window_privates={privates}")
        console.append(f"memory: {vm} phase={phase} host_used={used * MIB} "
                       f"cladefsd_memory_bytes={used * MIB // 2} guest_cached={guest * MIB}")
    return "\n".join(console) + "\n", "OK base\nOK checked\n"


class PgbenchGate(unittest.TestCase):
    def results(self, cases, repeats=False):
        """A results directory of `cases`, each case's log by its name: in e2e/CASE/CASE, or, if
        `repeats`, each of a list of logs in e2e/CASE/repeat-K/CASE."""
        root = Path(tempfile.mkdtemp())
        for case, logged in cases.items():
            for at, (console, stdout) in enumerate(logged if repeats else [logged], 1):
                place = root / "e2e" / case / (f"repeat-{at}" if repeats else case)
                if repeats:
                    place = place / case
                place.mkdir(parents=True)
                (place / "log.txt").write_text(console)
                (place / "stdout.txt").write_text(stdout)
        return root

    def test_runs_are_split_by_vm(self):
        console, stdout = log([1, 2, 3], [4, 5, 6])
        self.assertEqual(gate.runs((console + stdout).splitlines()),
                         [[1.0, 2.0, 3.0], [4.0, 5.0, 6.0]])

    def test_vms_are_told_apart_by_the_guest_s_output_beside_the_console(self):
        console, stdout = log([1, 2], [3, 4])
        place = self.results({"fxfs-guest-pgbench-dax": (console, stdout)})
        log_txt = place / "e2e" / "fxfs-guest-pgbench-dax" / "fxfs-guest-pgbench-dax" / "log.txt"
        self.assertEqual(gate.runs(gate.case_lines(log_txt)), [[1.0, 2.0], [3.0, 4.0]])
        log_txt.with_name("stdout.txt").unlink()
        self.assertEqual(gate.runs(gate.case_lines(log_txt)), [[1.0, 2.0, 3.0, 4.0]])

    def test_each_repeats_runs_are_measured_in_order(self):
        results = self.results({"fxfs-guest-pgbench-dax": [log([1, 2]), log([3, 4])] * 5},
                               repeats=True)
        self.assertEqual(gate.measure(results)["dax"][::5], [[[1.0, 2.0]], [[3.0, 4.0]]])
        self.assertEqual(len(gate.measure(results)["dax"]), 10)

    def test_the_team_s_decay_and_dax_against_no_dax_fail(self):
        measured = gate.measure(self.results({
            "fxfs-guest-pgbench": log([839, 840, 845, 838, 842]),
            "fxfs-guest-pgbench-dax": log([922.3, 811.1, 795.0, 644.8, 669.8]),
        }))
        self.assertEqual(gate.gates(measured, THRESHOLDS), [
            least("decay", "no-dax", 1.0036, 0.9, True),
            least("decay", "dax", 0.7262, 0.9, False),
            least("dax", "dax", 0.9464, 0.95, False),
        ])

    def test_each_runs_latencies_are_its_guests_histograms_over_it(self):
        lines = [
            "fxfs stats: seals 0 seals_hist 0,0,0,0 device_reads 3",
            "fxfs stats: seals 10 seals_hist 0,5,4,1 device_reads 9",
            "tps = 100.0 (without initial connection time)",
            "fxfs stats: seals 10 seals_hist 0,5,4,1",
            "fxfs stats: seals 12 seals_hist 2,5,4,1",
            "tps = 90.0 (without initial connection time)",
        ]
        found, per_vm = gate.records(lines)
        self.assertEqual((found, per_vm), ([
            (100.0, {"seals": {"count": 10, "p50_us": 2.048, "p90_us": 4.096, "p99_us": None}}),
            (90.0, {"seals": {"count": 2, "p50_us": 1.024, "p90_us": 1.024, "p99_us": 1.024}}),
        ], None))
        results = self.results({"fxfs-guest-pgbench-dax": ("\n".join(lines), "OK runs 2\n")})
        self.assertEqual(gate.measure_latencies(results)["dax"][0][0][1]["seals"]["count"], 2)
        self.assertEqual(gate.measure_latencies(self.results({"fxfs-guest-pgbench": log([1])})),
                         {}, "no histograms, no latencies")

    def test_one_daemon_s_last_vm_is_gated_against_its_first(self):
        measured = gate.measure(self.results({
            "fxfs-guest-pgbench-dax": log([100, 100, 95], [90, 85, 80]),
        }))
        self.assertEqual(gate.gates(measured, THRESHOLDS), [
            least("decay", "dax", 0.95, 0.9, True),
            least("density", "dax", 0.85, 0.9, False),
        ])

    def test_dax_is_reported_against_ext4_with_dax_on_pmem_which_decays_ungated(self):
        measured = gate.measure(self.results({
            "fxfs-guest-pgbench-dax": log([900, 880, 860]),
            "pgbench-ext4-dax-pmem": log([2000, 1000, 1500]),
        }))
        self.assertEqual(gate.gates(measured, THRESHOLDS), [
            least("decay", "dax", 0.9556, 0.9, True),
            least("static-dax", "dax", 0.5867, 0.0, True),
        ])
        gated = gate.gates(measured, {**THRESHOLDS, "static-dax": 0.6})
        self.assertEqual(gated[1]["passed"], False)

    def test_dax_is_reported_against_ext4_on_virtio_blk_ungated(self):
        # The sandbox team's baselines (TASK-91.8): flushes dropped, and each a host fsync.
        measured = gate.measure(self.results({
            "fxfs-guest-pgbench-dax": log([900, 900]),
            "pgbench-ext4-blk-unsafe": log([1800, 2000]),
            "pgbench-ext4-blk-writeback": log([600, 600]),
        }))
        self.assertEqual(gate.gates(measured, THRESHOLDS), [
            least("decay", "dax", 1.0, 0.9, True),
            least("unsafe-dax", "dax", 0.4737, 0.0, True),
            least("writeback-dax", "dax", 1.5, 0.0, True),
        ])

    def test_density_is_of_the_first_repeat_of_many_vms_in_any_results(self):
        single = self.results({
            "fxfs-guest-pgbench": log([1000, 1000]),
            "fxfs-guest-pgbench-dax": log([900, 900]),
        })
        density = self.results({"fxfs-guest-pgbench-dax": log([800, 800], [700, 720], [600, 600])})
        measured = gate.measure(single, density)
        self.assertEqual(measured["dax"], [[[900.0, 900.0]],
                                           [[800.0, 800.0], [700.0, 720.0], [600.0, 600.0]]])
        self.assertEqual(gate.gates(measured, THRESHOLDS), [
            least("decay", "no-dax", 1.0, 0.9, True),
            least("decay", "dax", 1.0, 0.9, True),
            least("density", "dax", 0.75, 0.9, False),
            least("dax", "dax", 0.9, 0.95, False),
        ])

    def test_the_static_dax_threshold_is_set_from_the_environment(self):
        os.environ["CLADEFS_GATE_STATIC_DAX"] = "0.7"
        try:
            self.assertEqual(gate.thresholds()["static-dax"], 0.7)
        finally:
            del os.environ["CLADEFS_GATE_STATIC_DAX"]

    def test_the_command_writes_json_and_fails_on_a_gate(self):
        results = self.results({"fxfs-guest-pgbench-dax": log([100, 80])})
        out = Path(tempfile.mkdtemp()) / "gate.json"
        environment = {**os.environ, "CLADEFS_GATE_DECAY": "0.75"}
        passed = subprocess.run(
            [sys.executable, script.SCRIPTS / "pgbench-gate.py", "--json", out, results],
            env=environment, capture_output=True, text=True)
        self.assertEqual((passed.returncode, passed.stderr), (0, ""))
        self.assertEqual(json.loads(out.read_text()), {
            "host": "nested",
            "tps": {"dax": [[[100.0, 80.0]]]},
            "gates": [least("decay", "dax", 0.8, 0.75, True)],
        })
        failed = subprocess.run(
            [sys.executable, script.SCRIPTS / "pgbench-gate.py", "--host", "bare-metal", results],
            capture_output=True, text=True)
        self.assertEqual((failed.returncode, failed.stderr),
                         (1, "failed: decay of dax: 0.8 under 0.9\n"))
        self.assertEqual(json.loads(failed.stdout)["host"], "bare-metal")

    def test_repeats_that_passed_are_read_from_their_whole_logs(self):
        root = Path(tempfile.mkdtemp())
        case = root / "e2e" / "fxfs-guest-pgbench-dax"
        case.mkdir(parents=True)
        for at, runs in [(1, [10, 9]), (2, [8, 7])]:
            console, stdout = log(runs)
            (case / f"repeat-{at}.log").write_text(console + stdout)
        self.assertEqual(gate.measure(root)["dax"], [[[10.0, 9.0]], [[8.0, 7.0]]])

    def test_a_run_without_pgbench_fails(self):
        empty = subprocess.run(
            [sys.executable, script.SCRIPTS / "pgbench-gate.py", tempfile.mkdtemp()],
            capture_output=True, text=True)
        self.assertEqual(empty.returncode, 1)
        self.assertRegex(empty.stderr, r"^no pgbench runs in ")

    def test_dax_and_a_base_s_database_are_gated_against_no_dax(self):
        measured = gate.measure(self.results({
            "fxfs-guest-pgbench": log([1000, 1000, 1000]),
            "fxfs-guest-pgbench-dax": log([960, 950, 940]),
            "fxfs-guest-pgbench-forked": log([800, 800, 800]),
            "fxfs-guest-pgbench-dax-forked": log([620, 640, 630]),
        }))
        self.assertEqual(gate.gates(measured, THRESHOLDS), [
            least("decay", "no-dax", 1.0, 0.9, True),
            least("decay", "dax", 0.9792, 0.9, True),
            least("decay", "no-dax-forked", 1.0, 0.9, True),
            least("decay", "dax-forked", 1.0161, 0.9, True),
            least("dax", "dax", 0.95, 0.95, True),
            least("forked-dax", "dax-forked", 0.7875, 0.8, False),
        ])

    def test_the_host_s_memory_is_read_as_said(self):
        self.assertEqual(gate.samples([
            "memory: vm=0 phase=base host_used=100 cladefsd_pss=7",
            "tps = 1.0 (without initial connection time)",
            "  memory: vm=1 phase=ran host_used=300 vmm_pss=150 guest_cached=20  ",
        ]), [
            {"vm": 0, "phase": "base", "host_used": 100, "cladefsd_pss": 7},
            {"vm": 1, "phase": "ran", "host_used": 300, "vmm_pss": 150, "guest_cached": 20},
        ])

    def test_a_density_case_s_memory_is_what_each_vm_after_the_first_adds(self):
        console, _ = density_log(300)
        self.assertEqual(gate.density_memory(gate.samples(console.splitlines())), {
            "vms": 3,
            "first_vm_mib": 300.0,
            "per_added_vm_mib": 300.0,
            "host_used_mib": [1000.0, 1300.0, 1600.0, 1900.0],
            "vmm_pss_mib": [300.0, 300.0, 300.0],
            "vmm_anon_mib": [250.0, 250.0, 250.0],
            "vmm_shmem_mib": [50.0, 50.0, 50.0],
            "cladefsd_memory_mib": [100.0, 200.0, 300.0],
            "guest_used_mib": [512.0, 512.0, 512.0],
            "guest_cached_mib": [256.0, 256.0, 256.0],
            "cladefsd_private_pages": [10, 20, 30],
        })
        one_vm = [f"memory: vm=0 phase=base host_used={MIB}",
                  f"memory: vm=1 phase=ran host_used={3 * MIB}"]
        self.assertEqual(gate.density_memory(gate.samples(one_vm))["per_added_vm_mib"], None)
        self.assertEqual(gate.density_memory(gate.samples(one_vm[1:])), None, "no VM 0, no cost")

    def test_dax_density_memory_is_gated_at_most_against_no_dax_and_in_mib(self):
        density, _ = gate.measure_memory(self.results({
            "fxfs-guest-pgbench-density": density_log(1000),
            "fxfs-guest-pgbench-dax-density": density_log(300),
        }))
        self.assertEqual(sorted(density), ["dax-density", "no-dax-density"])
        found = gate.gates({}, THRESHOLDS, density, {})
        self.assertEqual(found, [
            most("density-memory", "dax-density", 0.3, 0.9, True),
            most("density-memory-mib", "dax-density", 300.0, 2560.0, True),
        ])
        dense = gate.measure_memory(self.results({
            "fxfs-guest-pgbench-density": density_log(2500),
            "fxfs-guest-pgbench-dax-density": density_log(2600),
        }))[0]
        self.assertEqual(gate.gates({}, THRESHOLDS, dense, {}), [
            most("density-memory", "dax-density", 1.04, 0.9, False),
            most("density-memory-mib", "dax-density", 2600.0, 2560.0, False),
        ])
        without_no_dax = {name: density[name] for name in ["dax-density"]}
        self.assertEqual(gate.gates({}, THRESHOLDS, without_no_dax, {}), [
            most("density-memory-mib", "dax-density", 300.0, 2560.0, True),
        ])

    def test_a_bigmap_case_s_steps_are_what_they_cost(self):
        console, _ = bigmap_log(400, 0)
        lines = console.splitlines()
        self.assertEqual(gate.bigmap_summary(gate.results(lines), gate.samples(lines)), {
            "file_bytes": 4096.0 * MIB,
            "read_cold_mib_s": 400.0,
            "write_pages": 51200.0,
            "store_p99_us": 120.5,
            "guest_cache_share": 0.0,
            "host_read_mib": 100.0,
            "host_written_mib": 200.0,
            "written_memory_per_byte": 1.0,
            "host_used_mib": {"mounted": 0.0, "read-cold": 100.0, "read-warm": 100.0,
                              "written": 300.0, "synced": 300.0, "end": 300.0},
            "vmm_pss_mib": {"mounted": 50.0, "read-cold": 50.0, "read-warm": 50.0,
                            "written": 50.0, "synced": 50.0, "end": 50.0},
            "cladefsd_memory_mib": {"base": 500.0, "mounted": 500.0, "read-cold": 550.0,
                                   "read-warm": 550.0, "written": 650.0, "synced": 650.0,
                                   "end": 650.0},
            "guest_fxfs_window_privates": {"base": None, "mounted": 0, "read-cold": 0,
                                           "read-warm": 0, "written": 51200, "synced": 51200,
                                           "end": 51200},
        })
        unfinished = [line for line in lines if "phase=end" not in line]
        self.assertEqual(gate.bigmap_summary(gate.results(unfinished), gate.samples(unfinished)),
                         None, "a step not measured, no summary")

    def test_bigmap_s_dax_reads_cache_and_writes_are_gated(self):
        _, bigmap = gate.measure_memory(self.results({
            "fxfs-guest-bigmap": bigmap_log(100, 1024, written_mib=10),
            "fxfs-guest-bigmap-dax": bigmap_log(400, 8, written_mib=600),
        }))
        self.assertEqual(bigmap["bigmap-no-dax"]["guest_cache_share"], 0.25)
        self.assertEqual(gate.gates({}, THRESHOLDS, {}, bigmap), [
            least("bigmap-read", "bigmap-dax", 4.0, 4.0, True),
            most("bigmap-guest-cache", "bigmap-dax", 0.002, 0.05, True),
            most("bigmap-written-memory", "bigmap-dax", 3.0, 1.5, False),
        ])

    def test_a_new_threshold_is_set_from_the_environment(self):
        os.environ["CLADEFS_GATE_DENSITY_MEMORY_MIB"] = "512"
        try:
            self.assertEqual(gate.thresholds()["density-memory-mib"], 512.0)
        finally:
            del os.environ["CLADEFS_GATE_DENSITY_MEMORY_MIB"]

    def test_the_command_reports_memory_and_bigmap_and_fails_over_a_ceiling(self):
        results = self.results({
            "fxfs-guest-pgbench-density": density_log(1000, tps=(100, 95, 95)),
            "fxfs-guest-pgbench-dax-density": density_log(300, tps=(100, 95, 95)),
            "fxfs-guest-bigmap": bigmap_log(100, 1024, written_mib=10),
            "fxfs-guest-bigmap-dax": bigmap_log(400, 0, written_mib=600),
        })
        out = Path(tempfile.mkdtemp()) / "gate.json"
        failed = subprocess.run(
            [sys.executable, script.SCRIPTS / "pgbench-gate.py", "--json", out, results],
            capture_output=True, text=True)
        self.assertEqual((failed.returncode, failed.stderr),
                         (1, "failed: bigmap-written-memory of bigmap-dax: 3.0 over 1.5\n"))
        report = json.loads(out.read_text())
        self.assertEqual(sorted(report), ["bigmap", "gates", "host", "memory", "tps"])
        self.assertEqual(report["memory"]["dax-density"]["per_added_vm_mib"], 300.0)
        self.assertEqual(report["bigmap"]["bigmap-dax"]["written_memory_per_byte"], 3.0)
        self.assertEqual(report["tps"]["dax-density"], [[[100.0], [95.0], [95.0]]])

    def test_bigmap_alone_is_gated(self):
        results = self.results({"fxfs-guest-bigmap-dax": bigmap_log(400, 0)})
        passed = subprocess.run(
            [sys.executable, script.SCRIPTS / "pgbench-gate.py", results],
            capture_output=True, text=True)
        self.assertEqual((passed.returncode, passed.stderr), (0, ""))
        self.assertEqual(json.loads(passed.stdout)["tps"], {})

    def test_xfs_dax_disk_regression_fails_and_missing_xfs_results_fail(self):
        """Hotbed review 292 #1693 & review 301 #1766: XFS DAX-disk cases must be measured and
        gated against ext4 baselines; ext4-only (including ext4-dax-disk alone) or missing
        --require cases must fail non-zero."""
        regressed = self.results({
            "pgbench-ext4-dax-pmem": log([100, 100, 100]),
            "pgbench-xfs-dax-disk": log([1, 1, 1]),
        })
        failed = subprocess.run(
            [sys.executable, script.SCRIPTS / "pgbench-gate.py", regressed],
            capture_output=True, text=True)
        self.assertEqual(failed.returncode, 1, failed.stdout + failed.stderr)
        report = json.loads(failed.stdout)
        self.assertIn("xfs-dax-disk", report["tps"])
        self.assertIn("failed: xfs-static-dax of xfs-dax-disk: 0.01 under 0.5", failed.stderr)

        ext4_pmem_only = self.results({"pgbench-ext4-dax-pmem": log([100, 100, 100])})
        missing = subprocess.run(
            [sys.executable, script.SCRIPTS / "pgbench-gate.py", ext4_pmem_only],
            capture_output=True, text=True)
        self.assertNotEqual(missing.returncode, 0, missing.stdout + missing.stderr)
        self.assertIn("no XFS/cladefs pgbench measurements", missing.stderr)

        # Review 301 #1766: ext4-dax-disk alone produces a decay gate, yet must still fail when
        # XFS measurements are absent unless --allow-partial is explicitly requested.
        ext4_disk_only = self.results({"pgbench-ext4-dax-disk": log([100, 100])})
        missing_xfs = subprocess.run(
            [sys.executable, script.SCRIPTS / "pgbench-gate.py", ext4_disk_only],
            capture_output=True, text=True)
        self.assertNotEqual(missing_xfs.returncode, 0, missing_xfs.stdout + missing_xfs.stderr)
        self.assertIn("no XFS/cladefs pgbench measurements", missing_xfs.stderr)

        # --require fails when an expected comparison input (e.g. ext4-dax-pmem or
        # ext4-blk-unsafe/ext4-blk-writeback) is missing (review 305 #1780).
        xfs_only = self.results({"pgbench-xfs-dax-disk": log([100, 100])})
        missing_req = subprocess.run(
            [sys.executable, script.SCRIPTS / "pgbench-gate.py",
             "--require", "xfs-dax-disk", "--require", "ext4-dax-pmem",
             "--require", "ext4-blk-unsafe", "--require", "ext4-blk-writeback", xfs_only],
            capture_output=True, text=True)
        self.assertNotEqual(missing_req.returncode, 0, missing_req.stdout + missing_req.stderr)
        self.assertIn("missing required pgbench cases", missing_req.stderr)
        for missing_case in ("ext4-dax-pmem", "ext4-blk-unsafe", "ext4-blk-writeback"):
            self.assertIn(missing_case, missing_req.stderr)

    def test_require_gate_rejects_incomplete_density_measurements(self):
        """Hotbed review 305 #1781: --require-gate (CASE:GATE) and --require-vms fail if XFS
        density only ran 1 VM, fewer than N VMs, or emitted no host memory samples — even when
        ext4-dax-disk-density succeeded."""
        # 1-VM XFS density run beside a full ext4 density run must still fail CASE:GATE!
        one_vm_xfs_with_ext4 = self.results({
            "pgbench-ext4-dax-disk-density": density_log(300, tps=(100, 95, 95)),
            "pgbench-xfs-dax-disk-density": log([100, 100]),
        })
        missing_density = subprocess.run(
            [sys.executable, script.SCRIPTS / "pgbench-gate.py",
             "--require", "xfs-dax-disk-density",
             "--require-vms", "xfs-dax-disk-density:3",
             "--require-gate", "xfs-dax-disk-density:density",
             "--require-gate", "xfs-dax-disk-density:density-memory-mib",
             one_vm_xfs_with_ext4],
            capture_output=True, text=True)
        self.assertNotEqual(missing_density.returncode, 0,
                            missing_density.stdout + missing_density.stderr)
        self.assertIn("no single repeat for xfs-dax-disk-density", missing_density.stderr)

        # Multi-VM density run without host memory samples fails density-memory-mib.
        no_memory_density = self.results({
            "pgbench-ext4-dax-disk-density": density_log(300, tps=(100, 95, 95)),
            "pgbench-xfs-dax-disk-density": log([100, 100], [95, 95], [95, 95]),
        })
        missing_mem = subprocess.run(
            [sys.executable, script.SCRIPTS / "pgbench-gate.py",
             "--require", "xfs-dax-disk-density",
             "--require-vms", "xfs-dax-disk-density:3",
             "--require-gate", "xfs-dax-disk-density:density",
             "--require-gate", "xfs-dax-disk-density:density-memory-mib",
             no_memory_density],
            capture_output=True, text=True)
        self.assertNotEqual(missing_mem.returncode, 0, missing_mem.stdout + missing_mem.stderr)
        self.assertIn("no single repeat for xfs-dax-disk-density", missing_mem.stderr)

        # Hotbed review 307 #1793: Repeat 1 (2 VMs passing, no memory) + Repeat 2 (3 VMs failing
        # at 0.20 with 3 memory samples) MUST evaluate Repeat 2 for BOTH density and memory and
        # fail with ratio 0.20 (never approve using Repeat 1's 1.00!).
        split_repeats = self.results({
            "pgbench-xfs-dax-disk-density": [
                log([100], [100]),
                density_log(300, tps=(100, 100, 20)),
            ],
        }, repeats=True)
        failed_split = subprocess.run(
            [sys.executable, script.SCRIPTS / "pgbench-gate.py",
             "--require", "xfs-dax-disk-density",
             "--require-vms", "xfs-dax-disk-density:3",
             "--require-gate", "xfs-dax-disk-density:density",
             "--require-gate", "xfs-dax-disk-density:density-memory-mib",
             split_repeats],
            capture_output=True, text=True)
        self.assertEqual(failed_split.returncode, 1, failed_split.stdout + failed_split.stderr)
        self.assertIn("failed: density of xfs-dax-disk-density: 0.2 under 0.9", failed_split.stderr)

        # Hotbed review 307 #1800: Partial trailing TPS chunk ([2, 2, 1] with OK runs 2) and
        # duplicate memory VM IDs (1, 2, 2 instead of 1, 2, 3) MUST fail.
        bad_console = "\n".join([
            f"memory: vm=0 phase=base host_used={1000 * MIB}",
            "tps = 100 (without initial connection time)",
            "tps = 100 (without initial connection time)",
            f"memory: vm=1 phase=ran host_used={1300 * MIB}",
            "tps = 100 (without initial connection time)",
            "tps = 100 (without initial connection time)",
            f"memory: vm=2 phase=ran host_used={1600 * MIB}",
            "tps = 100 (without initial connection time)",
            f"memory: vm=2 phase=ran host_used={1900 * MIB}",
        ]) + "\n"
        bad_stdout = "OK base\nOK runs 2\nOK checked\nOK runs 2\nOK checked\nOK runs 2\nOK checked\n"
        partial_density = self.results({
            "pgbench-xfs-dax-disk-density": (bad_console, bad_stdout),
        })
        failed_partial = subprocess.run(
            [sys.executable, script.SCRIPTS / "pgbench-gate.py",
             "--require", "xfs-dax-disk-density",
             "--require-vms", "xfs-dax-disk-density:3",
             "--require-gate", "xfs-dax-disk-density:density",
             "--require-gate", "xfs-dax-disk-density:density-memory-mib",
             partial_density],
            capture_output=True, text=True)
        self.assertNotEqual(failed_partial.returncode, 0,
                            failed_partial.stdout + failed_partial.stderr)
        self.assertIn("no single repeat for xfs-dax-disk-density", failed_partial.stderr)

        # Multi-VM density run WITH memory samples satisfies both VM count and gates.
        full_density = self.results({
            "pgbench-xfs-dax-disk-density": density_log(300, tps=(100, 95, 95)),
        })
        ok = subprocess.run(
            [sys.executable, script.SCRIPTS / "pgbench-gate.py",
             "--require", "xfs-dax-disk-density",
             "--require-vms", "xfs-dax-disk-density:3",
             "--require-gate", "xfs-dax-disk-density:density",
             "--require-gate", "xfs-dax-disk-density:density-memory-mib",
             full_density],
            capture_output=True, text=True)
        self.assertEqual(ok.returncode, 0, ok.stdout + ok.stderr)

    def test_review_309_density_edge_cases(self):
        """Hotbed review 309 #1806-#1809: single-VM density refused, optional memory stays bound
        to the selected repeat, missing phases rejected, unqualified memory gate stays existential."""
        # #1806: --require-vms CASE:1 must never emit a self-compared density=1.0 gate.
        one_vm = self.results({"pgbench-xfs-dax-disk-density": log([90, 90])})
        proc_1806 = subprocess.run(
            [sys.executable, script.SCRIPTS / "pgbench-gate.py",
             "--require-vms", "xfs-dax-disk-density:1",
             "--require-gate", "xfs-dax-disk-density:density",
             one_vm],
            capture_output=True, text=True)
        self.assertNotEqual(proc_1806.returncode, 0, proc_1806.stdout + proc_1806.stderr)
        self.assertIn("at least 2 VMs", proc_1806.stderr)

        # #1807: Repeat 1 has 2 VMs + memory, Repeat 2 has 3 VMs TPS-only; with --require-vms 3
        # (and no required memory gate), memory from Repeat 1 must NOT leak into the report.
        split_mem = self.results({
            "pgbench-xfs-dax-disk-density": [
                density_log(300, tps=(100, 95)),
                log([100], [95], [95]),
            ],
        }, repeats=True)
        proc_1807 = subprocess.run(
            [sys.executable, script.SCRIPTS / "pgbench-gate.py",
             "--require-vms", "xfs-dax-disk-density:3",
             split_mem],
            capture_output=True, text=True)
        self.assertEqual(proc_1807.returncode, 0, proc_1807.stdout + proc_1807.stderr)
        report_1807 = json.loads(proc_1807.stdout)
        self.assertNotIn("memory", report_1807)
        self.assertNotIn("density-memory-mib", [g["gate"] for g in report_1807["gates"]])

        # #1808: Memory samples missing phase=base / phase=ran must be rejected.
        console, stdout = density_log(300, tps=(100, 95, 95))
        no_phase_console = console.replace("phase=base ", "").replace("phase=ran ", "")
        no_phase = self.results({"pgbench-xfs-dax-disk-density": (no_phase_console, stdout)})
        proc_1808 = subprocess.run(
            [sys.executable, script.SCRIPTS / "pgbench-gate.py",
             "--require-vms", "xfs-dax-disk-density:3",
             "--require-gate", "xfs-dax-disk-density:density-memory-mib",
             no_phase],
            capture_output=True, text=True)
        self.assertNotEqual(proc_1808.returncode, 0, proc_1808.stdout + proc_1808.stderr)

        # #1809: Unqualified --require-gate density-memory-mib stays existential and must not
        # fail unrelated throughput-only cases (like xfs-dax-disk) that also use --require-vms.
        mixed = self.results({
            "pgbench-xfs-dax-disk": log([100, 100]),
            "pgbench-xfs-dax-disk-density": density_log(300, tps=(100, 95, 95)),
        })
        proc_1809 = subprocess.run(
            [sys.executable, script.SCRIPTS / "pgbench-gate.py",
             "--require-vms", "xfs-dax-disk:1",
             "--require-vms", "xfs-dax-disk-density:3",
             "--require-gate", "density-memory-mib",
             mixed],
            capture_output=True, text=True)
        self.assertEqual(proc_1809.returncode, 0, proc_1809.stdout + proc_1809.stderr)

    def test_review_311_repeat_selection_invariants(self):
        """Hotbed review 311 #1814-#1816: mismatched memory VM count rejected, no-dax-density
        baseline preserved for density-memory ratio, and 1-VM repeat does not mask a later
        multi-VM repeat."""
        # #1814: 3 complete TPS VMs with only 2 memory-sampled VMs (0, 1, 2) must fail
        # --require-vms even without --require-gate density-memory-mib.
        console_3, stdout_3 = density_log(300, tps=(100, 95, 95))
        trimmed_mem = "\n".join(
            line for line in console_3.splitlines() if "vm=3 " not in line
        ) + "\n"
        mismatched = self.results({"pgbench-xfs-dax-disk-density": (trimmed_mem, stdout_3)})
        proc_1814 = subprocess.run(
            [sys.executable, script.SCRIPTS / "pgbench-gate.py",
             "--require-vms", "xfs-dax-disk-density:3",
             mismatched],
            capture_output=True, text=True)
        self.assertNotEqual(proc_1814.returncode, 0, proc_1814.stdout + proc_1814.stderr)

        # #1815: no-dax-density has Repeat 1 (TPS-only) and Repeat 2 (TPS + memory); requiring
        # density-memory must pick Repeat 2 for no-dax-density and evaluate the ratio gate.
        ratio_run = self.results({
            "fxfs-guest-pgbench-density": [
                log([100], [95], [95]),
                density_log(1000, tps=(100, 95, 95)),
            ],
            "fxfs-guest-pgbench-dax-density": [
                density_log(300, tps=(100, 95, 95)),
            ],
        }, repeats=True)
        proc_1815 = subprocess.run(
            [sys.executable, script.SCRIPTS / "pgbench-gate.py",
             "--require-vms", "no-dax-density:3",
             "--require-vms", "dax-density:3",
             "--require-gate", "density-memory",
             ratio_run],
            capture_output=True, text=True)
        self.assertEqual(proc_1815.returncode, 0, proc_1815.stdout + proc_1815.stderr)
        gates_1815 = {g["gate"] for g in json.loads(proc_1815.stdout)["gates"]}
        self.assertIn("density-memory", gates_1815)

        # #1816: Repeat 1 (1 VM with 1-VM memory, per_added_vm_mib=None) followed by Repeat 2
        # (3 VMs with memory) must select Repeat 2 for required density and memory gates even
        # when --require-vms specifies :1.
        masked = self.results({
            "pgbench-xfs-dax-disk-density": [
                density_log(300, tps=(100,)),
                density_log(300, tps=(100, 95, 95)),
            ],
        }, repeats=True)
        proc_1816 = subprocess.run(
            [sys.executable, script.SCRIPTS / "pgbench-gate.py",
             "--require-vms", "xfs-dax-disk-density:1",
             "--require-gate", "xfs-dax-disk-density:density",
             "--require-gate", "density-memory-mib",
             masked],
            capture_output=True, text=True)
        self.assertEqual(proc_1816.returncode, 0, proc_1816.stdout + proc_1816.stderr)
        gates_1816 = {g["gate"] for g in json.loads(proc_1816.stdout)["gates"]}
        self.assertTrue({"density", "density-memory-mib"} <= gates_1816, gates_1816)

    def test_review_313_malformed_later_repeat_and_zero_baseline(self):
        """Hotbed review 313 #1817 & #1818: a malformed memory line in another repeat does not
        crash the gate, and a zero per-added-VM baseline does not mask a later usable baseline."""
        # #1817: Repeat 1 is a valid 3-VM repeat; Repeat 2 has malformed host_used=bad.
        bad_console, bad_stdout = density_log(300, tps=(100, 95, 95))
        bad_console = bad_console.replace(f"host_used={1300 * MIB}", "host_used=bad", 1)
        with_corrupt_later = self.results({
            "pgbench-xfs-dax-disk-density": [
                density_log(300, tps=(100, 95, 95)),
                (bad_console, bad_stdout),
            ],
        }, repeats=True)
        proc_1817 = subprocess.run(
            [sys.executable, script.SCRIPTS / "pgbench-gate.py",
             "--require-vms", "xfs-dax-disk-density:3",
             "--require-gate", "xfs-dax-disk-density:density-memory-mib",
             with_corrupt_later],
            capture_output=True, text=True)
        self.assertEqual(proc_1817.returncode, 0, proc_1817.stdout + proc_1817.stderr)

        # #1818: no-dax-density Repeat 1 has 0 MiB/VM, Repeat 2 has 1000 MiB/VM; ratio against
        # 300 MiB/VM dax-density must evaluate to 0.3 and pass.
        zero_then_real = self.results({
            "fxfs-guest-pgbench-density": [
                density_log(0, tps=(100, 95, 95)),
                density_log(1000, tps=(100, 95, 95)),
            ],
            "fxfs-guest-pgbench-dax-density": [
                density_log(300, tps=(100, 95, 95)),
            ],
        }, repeats=True)
        proc_1818 = subprocess.run(
            [sys.executable, script.SCRIPTS / "pgbench-gate.py",
             "--require-vms", "no-dax-density:3",
             "--require-vms", "dax-density:3",
             "--require-gate", "density-memory",
             zero_then_real],
            capture_output=True, text=True)
        self.assertEqual(proc_1818.returncode, 0, proc_1818.stdout + proc_1818.stderr)
        gates_1818 = {g["gate"]: g["value"] for g in json.loads(proc_1818.stdout)["gates"]}
        self.assertEqual(gates_1818["density-memory"], 0.3)

    def test_review_314_partial_guest_memory_and_negative_baseline(self):
        """Hotbed review 314 #1819 & #1820: guest_total without guest_available does not raise
        KeyError (allowing selection of a later valid repeat), and a negative no-dax-density
        baseline never produces a passing negative density-memory ratio."""
        # #1819: Repeat 1 has guest_total without guest_available; Repeat 2 is valid.
        broken_console, broken_stdout = density_log(300, tps=(100, 95, 95))
        broken_console = broken_console.replace(f"guest_available={512 * MIB} ", "")
        partial_then_valid = self.results({
            "pgbench-xfs-dax-disk-density": [
                (broken_console, broken_stdout),
                density_log(300, tps=(100, 95, 95)),
            ],
        }, repeats=True)
        proc_1819 = subprocess.run(
            [sys.executable, script.SCRIPTS / "pgbench-gate.py",
             "--require-vms", "xfs-dax-disk-density:3",
             "--require-gate", "xfs-dax-disk-density:density-memory-mib",
             partial_then_valid],
            capture_output=True, text=True)
        self.assertEqual(proc_1819.returncode, 0, proc_1819.stdout + proc_1819.stderr)

        # #1820: -100 MiB/VM baseline vs 300 MiB/VM numerator must NOT pass with ratio -3.0,
        # both with and without --require-vms.
        neg_baseline = self.results({
            "fxfs-guest-pgbench-density": density_log(-100, tps=(100, 95, 95)),
            "fxfs-guest-pgbench-dax-density": density_log(300, tps=(100, 95, 95)),
        })
        for extra in ([], ["--require-vms", "no-dax-density:3", "--require-vms", "dax-density:3"]):
            proc_1820 = subprocess.run(
                [sys.executable, script.SCRIPTS / "pgbench-gate.py",
                 *extra, "--require-gate", "density-memory", neg_baseline],
                capture_output=True, text=True)
            self.assertNotEqual(proc_1820.returncode, 0, proc_1820.stdout + proc_1820.stderr)

    def test_measured_json_record_renders_in_bench_report(self):
        """Hotbed review 301 #1764: Measured-shaped bench-*.json records render cleanly through
        scripts/bench-report.py."""
        results = Path(tempfile.mkdtemp())
        for case, vals in [
            ("pgbench-ext4-dax-pmem", [1200.0, 1210.0, 1190.0]),
            ("pgbench-xfs-dax-disk", [1100.0, 1120.0, 1080.0]),
        ]:
            (results / f"bench-{case}.json").write_text(json.dumps({
                "case": case,
                "backend": case,
                "host_os": "linux",
                "vmm": "firecracker",
                "iterations": len(vals),
                "results": [{
                    "workload": "pgbench.tps",
                    "unit": "tps",
                    "higher_is_better": True,
                    "values": vals,
                }],
                "failures": {},
                "failed": [],
            }))
        proc = subprocess.run(
            [sys.executable, script.SCRIPTS / "bench-report.py", str(results)],
            capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("pgbench.tps", proc.stdout)
        self.assertIn("pgbench-xfs-dax-disk", proc.stdout)
