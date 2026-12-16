# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

"""scripts/perf_nightly.py's pure parts: what it reads of a case's logs (malformed lines refused,
not skipped), the gates it sets from noise, and what it calls a regression at their edges. The
run itself is the schedule's, on the bench host."""

import copy
import json
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch
from pathlib import Path

from script import load

perf_nightly = load("perf_nightly")
profiles = load("profiles")

ROOT = Path(__file__).resolve().parent.parent.parent

FIELDS = (
    "free_before_kib={free_before} free_after_kib={free_after} made_before=0 made_after=0 "
    "make_ns=0 elapsed_ns={elapsed} flushes=1 flush_ns={flush}"
)


def profile_line(window, role, elapsed, flush=500000, free_before=455074, free_after=455074):
    fields = FIELDS.format(free_before=free_before, free_after=free_after, elapsed=elapsed, flush=flush)
    return f"dax-profile window={window} role={role} {fields}"


def repeat_log(window, elapsed, boot_us=(223323, 223016)):
    """One repeat's log: a write VM's console and its profile line, then a read VM's."""
    lines = []
    for role, boot, at in (("write", boot_us[0], elapsed), ("read", boot_us[1], elapsed // 2)):
        lines += [
            "[    0.000000] Linux version 6.18.62 (cladefs guest)",
            f"[    0.{boot:06d}] Run /init as init process",
            profile_line(window, role, at),
        ]
    return "\n".join(lines) + "\n"


def record(run_id, commit="a" * 40, host="ubu1", values=None):
    """A nightly-shaped record whose metrics are `values` ({(case, metric): (value, direction)})."""
    cases = {}
    for (case, name), (value, direction) in (values or {}).items():
        cases.setdefault(case, []).append(
            {"name": name, "value": value, "unit": "ns", "direction": direction, "samples": [value]}
        )
    return perf_nightly.make_record(
        run_id,
        commit,
        [{"suite": "s", "name": case, "metrics": metrics} for case, metrics in sorted(cases.items())],
        {
            "host": host, "arch": "x86_64", "os": "Linux", "kernel": "6.18", "cpu_model": "AMD EPYC",
            "cpus": 8, "filesystem": "ext4", "isolated_bench": True, "build_config": "ci",
        },
        "perf_nightly.py run",
        "2026-12-15T07:30:00Z",
        "",
    )


class ProfileParsing(unittest.TestCase):
    def test_a_line_parses_and_others_are_not_ones(self):
        parsed = perf_nightly.parse_profile_line("x " + profile_line(16 << 30, "write", 125))
        self.assertEqual(parsed["window"], 16 << 30)
        self.assertEqual(parsed["role"], "write")
        self.assertEqual(parsed["elapsed_ns"], 125)
        self.assertIsNone(perf_nightly.parse_profile_line("dax-disk: wrote 64 pages"))

    def test_malformed_lines_are_refused(self):
        for line in (
            profile_line(16 << 30, "write", 125).replace("elapsed_ns=125", "elapsed_ns=-1"),
            profile_line(16 << 30, "write", 125).replace("elapsed_ns=125", "elapsed_ns=1.5"),
            profile_line(16 << 30, "write", 125).replace(" flush_ns=500000", ""),
            profile_line(16 << 30, "erase", 125),
            profile_line(16 << 30, "write", 125).replace("window=17179869184 ", ""),
        ):
            with self.assertRaises(ValueError, msg=line):
                perf_nightly.parse_profile_line(line)

    def test_cases_take_the_median_of_repeats_and_keep_the_samples(self):
        with tempfile.TemporaryDirectory() as tmp:
            case = Path(tmp)
            for k, elapsed in enumerate((300, 100, 200), 1):
                (case / f"repeat-{k}.log").write_text(repeat_log(16 << 30, elapsed))
            cases = {c["name"]: c for c in perf_nightly.profile_cases(case)}
        self.assertEqual(sorted(cases), ["16g-read", "16g-write"])
        write = {m["name"]: m for m in cases["16g-write"]["metrics"]}
        self.assertEqual(write["elapsed_ns"]["samples"], [300, 100, 200])
        self.assertEqual(write["elapsed_ns"]["value"], 200)
        self.assertEqual(write["boot_kernel_ns"]["value"], 223323000)
        self.assertEqual(write["free_drop_kib"]["value"], 0)
        self.assertEqual(cases["16g-write"]["parameters"], {"window_gib": 16, "samples": 3})

    def test_a_repeat_without_a_role_or_with_another_window_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            case = Path(tmp)
            (case / "repeat-1.log").write_text(repeat_log(16 << 30, 100))
            write_only = repeat_log(16 << 30, 100).split("[    0.000000] Linux version", 2)
            (case / "repeat-2.log").write_text("[    0.000000] Linux version".join(write_only[:2]))
            with self.assertRaisesRegex(ValueError, "lack a read line"):
                perf_nightly.profile_cases(case)
            (case / "repeat-2.log").write_text(repeat_log(64 << 30, 100))
            with self.assertRaisesRegex(ValueError, "disagree on the window"):
                perf_nightly.profile_cases(case)

    def test_two_lines_of_one_role_in_a_repeat_fail(self):
        log = repeat_log(16 << 30, 100) + profile_line(16 << 30, "read", 100) + "\n"
        with self.assertRaisesRegex(ValueError, "two dax-profile lines"):
            perf_nightly.profile_samples(log)


class Gates(unittest.TestCase):
    def noise(self, elapsed, made_after=(0, 0, 0), commits=("a" * 40,) * 3):
        return [
            record(f"n{k}", commit=commit, values={
                ("c", "elapsed_ns"): (e, "lower_is_better"),
                ("c", "made_after"): (m, "lower_is_better"),
                ("c", "flushes"): (1, "informational"),
            })
            for k, (e, m, commit) in enumerate(zip(elapsed, made_after, commits))
        ]

    def test_gates_are_twice_the_spread_with_a_floor(self):
        gates, _ = perf_nightly.gates_of(self.noise((100, 110, 105)))
        self.assertEqual(gates["s/c/elapsed_ns"]["pct"], 19.1)  # 2 x (10 / 105 = 9.52%), rounded up
        self.assertEqual(gates["s/c/elapsed_ns"]["noise_pct"], 9.52)
        self.assertEqual(gates["s/c/elapsed_ns"]["abs"], 20)
        self.assertNotIn("s/c/flushes", gates)
        quiet, _ = perf_nightly.gates_of(self.noise((100, 100, 101)))
        self.assertEqual(quiet["s/c/elapsed_ns"]["pct"], perf_nightly.FLOOR_PCT)

    def test_a_metric_at_zero_gets_an_absolute_gate(self):
        gates, _ = perf_nightly.gates_of(self.noise((100, 100, 100), made_after=(0, 0, 4096)))
        self.assertEqual(gates["s/c/made_after"], {"pct": None, "abs": 8192, "noise_pct": None})
        still, _ = perf_nightly.gates_of(self.noise((100, 100, 100)))
        self.assertEqual(still["s/c/made_after"]["abs"], 0)

    def test_a_metric_too_noisy_to_gate_is_left_ungated(self):
        gates, ungated = perf_nightly.gates_of(self.noise((100, 150, 120)))  # 2 x 41.7% > 50%
        self.assertNotIn("s/c/elapsed_ns", gates)
        self.assertEqual(ungated["s/c/elapsed_ns"], {"noise_pct": 41.67})
        _, ungated = perf_nightly.gates_of(self.noise((100, 120, 110)))  # 2 x 18.2%: gated
        self.assertEqual(ungated, {})

    def test_noise_needs_enough_records_of_one_commit(self):
        with self.assertRaisesRegex(ValueError, "noise records at least"):
            perf_nightly.gates_of(self.noise((100, 100, 100))[:2])
        with self.assertRaisesRegex(ValueError, "one commit"):
            perf_nightly.gates_of(self.noise((100, 100, 100), commits=("a" * 40, "a" * 40, "b" * 40)))


class Regressions(unittest.TestCase):
    GATES = {
        "s/c/elapsed_ns": {"pct": 10.0, "abs": 5, "noise_pct": 5.0},
        "s/c/tps": {"pct": 5.0, "abs": 0, "noise_pct": 2.5},
        "s/c/made_after": {"pct": None, "abs": 0, "noise_pct": None},
    }

    def pair(self, before, after):
        def values(v):
            return {
                ("c", "elapsed_ns"): (v[0], "lower_is_better"),
                ("c", "tps"): (v[1], "higher_is_better"),
                ("c", "made_after"): (v[2], "lower_is_better"),
                ("c", "ungated"): (v[3], "lower_is_better"),
                ("c", "flushes"): (v[4], "informational"),
            }
        return record("before", values=values(before)), record("after", values=values(after))

    def found(self, before, after):
        return {r["metric"] for r in perf_nightly.regressions(*self.pair(before, after), self.GATES)}

    def test_interrupted_reporting_preserves_the_previous_baseline(self):
        before, after = self.pair((100, 1000, 0, 1, 1), (200, 1000, 0, 1, 1))
        after["source"]["commit"] = "b" * 40
        args = SimpleNamespace(dry_run=False, noise=False)
        before["id"], after["id"] = "01-before", "02-after"
        for failure in ("compare/", "regressions/", "filing", "runs/"):
            with self.subTest(failure=failure), patch.object(perf_nightly, "file_task") as file_task:
                objects = {}
                def put(key, body):
                    if key.startswith(failure):
                        raise OSError("interrupted upload")
                    objects[key] = body

                bucket = Mock(put=put)
                def run():
                    return perf_nightly.report_night(args, {"gates": self.GATES}, bucket, before, [after])

                if failure == "filing":
                    file_task.side_effect = OSError("board unavailable")
                with self.assertRaises(OSError):
                    run()
                file_task.side_effect = None
                self.assertNotIn("runs/02-after.json", objects)
                bucket.put = objects.__setitem__
                bucket.get = objects.__getitem__
                bucket.keys = lambda prefix: sorted(k for k in objects if k.startswith(prefix))
                bucket.latest = lambda prefix: perf_nightly.Bucket.latest(bucket, prefix)
                self.assertEqual(perf_nightly.load("02-after", bucket), after)
                file_task.return_value = True
                self.assertEqual(perf_nightly.resume_report({"gates": self.GATES}, bucket, before), (after, 0))
                self.assertEqual(json.loads(objects["runs/02-after.json"]), after)
                file_task.assert_called_with(objects["regressions/02-after.md"], "02-after")
                self.assertEqual({call.args[1] for call in file_task.call_args_list}, {"02-after"})
                file_task.reset_mock()
                self.assertEqual(perf_nightly.resume_report({"gates": self.GATES}, bucket, after), (after, 0))
                file_task.assert_not_called()

    def test_manual_report_is_fetchable_and_does_not_block_future_nights(self):
        before, after = self.pair((100, 1000, 0, 1, 1), (200, 1000, 0, 1, 1))
        args = SimpleNamespace(dry_run=False, noise=False)
        objects = {}
        bucket = Mock(put=objects.__setitem__)
        with patch.object(perf_nightly, "file_task", return_value=False):
            status = perf_nightly.report_night(args, {"gates": self.GATES}, bucket, before, [after])
        self.assertEqual(status, perf_nightly.UNFILED)
        self.assertIn("regressions/after.md", objects)
        self.assertEqual(json.loads(objects["runs/after.json"]), after)

    def test_worse_past_the_gate_in_either_direction(self):
        self.assertEqual(self.found((100, 1000, 0, 1, 1), (110, 950, 0, 1, 1)), set())  # at the gates
        self.assertEqual(self.found((100, 1000, 0, 1, 1), (111, 1000, 0, 1, 1)), {"elapsed_ns"})
        self.assertEqual(self.found((100, 1000, 0, 1, 1), (100, 949, 0, 1, 1)), {"tps"})

    def test_better_ungated_and_informational_never_regress(self):
        self.assertEqual(self.found((100, 1000, 4096, 1, 1), (10, 5000, 0, 1000, 99)), set())

    def test_a_count_that_should_stay_zero(self):
        self.assertEqual(self.found((100, 1000, 0, 1, 1), (100, 1000, 1, 1, 1)), {"made_after"})

    def test_from_zero_only_past_the_noise(self):
        # A percentage of 0 is nothing: the absolute gate, the noise's, holds.
        self.assertEqual(self.found((0, 1000, 0, 1, 1), (5, 1000, 0, 1, 1)), set())
        self.assertEqual(self.found((0, 1000, 0, 1, 1), (6, 1000, 0, 1, 1)), {"elapsed_ns"})

    def test_the_report_names_both_commits(self):
        before, after = self.pair((100, 1000, 0, 1, 1), (200, 1000, 0, 1, 1))
        after["source"]["commit"] = "b" * 40
        found = perf_nightly.regressions(before, after, self.GATES)
        text = perf_nightly.regressions_md(before, after, found)
        self.assertIn("a" * 40, text)
        self.assertIn("b" * 40, text)
        self.assertIn("+100.0%", text)

    def test_nights_of_other_hosts_are_not_compared(self):
        before, after = self.pair((100, 1000, 0, 1, 1), (100, 1000, 0, 1, 1))
        self.assertIsNone(perf_nightly.comparable(before, after))
        moved = copy.deepcopy(after)
        moved["environment"]["cpu_model"] = "Intel Xeon"
        self.assertIn("cpu_model", perf_nightly.comparable(before, moved))


class Completeness(unittest.TestCase):
    GROUPS = [{"cases": ["dax-disk-profile-16g", "pgbench-xfs-dax-disk"], "repeats": 1, "env": {}}]

    def night(self, drop_case=None, drop_metric=None):
        cases = []
        for suite, name in sorted(perf_nightly.expected_cases(self.GROUPS)):
            if name == drop_case:
                continue
            metrics = [{"name": m, "value": 1, "unit": "ns", "direction": "lower_is_better"}
                       for m in ("elapsed_ns", "pgbench.tps") if m != drop_metric]
            cases.append({"suite": suite, "name": name, "metrics": metrics})
        return {"id": "n", "cases": cases}

    def test_every_case_and_gated_metric_is_there(self):
        gates = {"dax-disk-sparse/16g-read/elapsed_ns": {}, "guest-bench/pgbench-xfs-dax-disk/pgbench.tps": {}}
        perf_nightly.check_complete(self.night(), self.GROUPS, gates)
        with self.assertRaisesRegex(ValueError, "guest-bench/pgbench-xfs-dax-disk"):
            perf_nightly.check_complete(self.night(drop_case="pgbench-xfs-dax-disk"), self.GROUPS, gates)
        with self.assertRaisesRegex(ValueError, "16g-read/elapsed_ns"):
            perf_nightly.check_complete(self.night(drop_metric="elapsed_ns"), self.GROUPS, gates)
        # A gate of a case the night doesn't measure (--only) asks for nothing.
        perf_nightly.check_complete(self.night(), self.GROUPS, {"dax-disk-sparse/64g-read/elapsed_ns": {}})

    def test_a_vm_without_kernel_lines_fails_its_case(self):
        with tempfile.TemporaryDirectory() as tmp:
            case = Path(tmp)
            log = repeat_log(16 << 30, 100).replace("[    0.", "boot 0.")
            (case / "repeat-1.log").write_text(log)
            with self.assertRaisesRegex(ValueError, "no kernel console line"):
                perf_nightly.profile_cases(case)


class Configuration(unittest.TestCase):
    def test_gates_name_metrics_the_nightly_records(self):
        config = json.loads((ROOT / "profiles" / "nightly.json").read_text())
        for key, gate in config["gates"].items():
            self.assertEqual(len(key.split("/")), 3, key)
            self.assertTrue(gate["pct"] is None or gate["pct"] >= perf_nightly.FLOOR_PCT, key)
            self.assertGreaterEqual(gate["abs"], 0, key)
        for run_id in config["noise_runs"]:
            self.assertTrue((ROOT / "profiles" / "runs" / f"{run_id}.json").is_file(), run_id)


if __name__ == "__main__":
    unittest.main()
