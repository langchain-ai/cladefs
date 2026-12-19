# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

"""scripts/hunt-scale.py, and Nightly's and Hunt's jobs that read its plan (board 17468)."""

import datetime
import io
import json
import re
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

import script

ROOT = Path(__file__).resolve().parent.parent.parent
WORKFLOWS = [ROOT / ".github" / "workflows" / name for name in ("nightly.yml", "hunt.yml")]
SCALE = script.load("hunt-scale")
NIGHT = datetime.date(2026, 12, 15)
# What a job reads of the plan: `fromJson(needs.plan.outputs.scale)` and the path past it.
READ = re.compile(r"fromJson\(needs\.plan\.outputs\.scale\)((?:\.[a-z_]+)+)")


def jobs(text):
    """Each job of a workflow's `text`: its key and its text."""
    body = text.split("\njobs:\n", 1)[1]
    return re.findall(r"^  ([a-z][a-z0-9-]*):\n(.*?)(?=^  [a-z]|\Z)", body, re.MULTILINE | re.DOTALL)


class Workflows(unittest.TestCase):
    """What the workflows read of the plan is there at every scale: a path the plan lacks is ''
    to GitHub's expressions, a matrix of no shards a job skipped and a timeout of nothing its six
    hours, none of it said."""

    def test_every_path_a_job_reads_is_in_every_scales_plan(self):
        reads = 0
        for workflow in WORKFLOWS:
            for path in READ.findall(workflow.read_text()):
                reads += 1
                for name in SCALE.SCALES:
                    value = SCALE.plan(name, NIGHT)
                    for key in path.strip(".").split("."):
                        self.assertIn(key, value, f"{workflow.name}: {path} at {name}")
                        value = value[key]
                    self.assertNotIn(value, ("", [], None), f"{workflow.name}: {path} at {name}")
        self.assertGreater(reads, 20)

    def test_every_job_reading_the_plan_needs_it(self):
        for workflow in WORKFLOWS:
            for key, text in jobs(workflow.read_text()):
                if READ.search(text):
                    self.assertRegex(text, r"\n    needs: (plan|\[.*\bplan\b.*\])\n",
                                     f"{workflow.name}: {key}")

    def test_hunt_leaves_libtest_options_to_the_fuzz_targets(self):
        """Bazel appends --test_arg to the macro's args. Repeating either option
        stops libtest before corpus replay in both suites (board 17957)."""
        hunt = (ROOT / ".github/workflows/hunt.yml").read_text()
        fuzz = dict(jobs(hunt))["fuzz"]
        self.assertNotRegex(fuzz, r"""--test_arg(?:=|\s+)["']?--(?:nocapture|test-threads)\b""")

    def test_hunt_fuzz_reserves_heavy_build_memory(self):
        """Opt + SanCov Bazel fuzz builds match ci.yml's heavy Linux jobs."""
        hunt = (ROOT / ".github/workflows/hunt.yml").read_text()
        fuzz = dict(jobs(hunt))["fuzz"]
        self.assertEqual(re.findall(r"^      HOTBED_VM_MEMORY: (.+)$", fuzz, re.M), ["8G"])

    def test_the_plan_is_made_once_a_run_by_the_script(self):
        for workflow in WORKFLOWS:
            plan = dict(jobs(workflow.read_text()))["plan"]
            self.assertIn("scale: ${{ steps.scale.outputs.scale }}", plan)
            self.assertIn('run: scripts/hunt-scale.py --scale "$SCALE"', plan)


class Scales(unittest.TestCase):

    def test_hotbed_where_hotbed_runs_the_job_and_github_elsewhere(self):
        self.assertEqual(SCALE.chosen("", {"HOTBED_CI": "true"}), "hotbed")
        self.assertEqual(SCALE.chosen("", {}), "github")
        self.assertEqual(SCALE.chosen("", {"HOTBED_CI": "1"}), "github")

    def test_what_is_asked_for_wins_the_input_first(self):
        self.assertEqual(SCALE.chosen("", {"HOTBED_CI": "true", "CLADEFS_HUNT_SCALE": "smoke"}),
                         "smoke")
        self.assertEqual(SCALE.chosen("github", {"CLADEFS_HUNT_SCALE": "smoke"}), "github")

    def test_a_scale_no_one_has_is_refused(self):
        with self.assertRaisesRegex(ValueError, "no scale 'huge'"):
            SCALE.chosen("huge", {})
        with self.assertRaises(SystemExit), redirect_stderr(io.StringIO()):
            SCALE.main(["--scale", "huge"], {})

    def test_no_two_scales_of_a_night_or_two_nights_share_a_seed(self):
        """GitHub's runs and hotbed's search different seeds each night, and new ones the next."""
        ranges = []
        for night in (NIGHT, NIGHT + datetime.timedelta(days=1)):
            for name in SCALE.SCALES:
                planned = SCALE.plan(name, night)
                used = [planned["madsim"]["first"] + planned["madsim"]["count"],
                        planned["hostile"]["seed"] + len(planned["hostile"]["shards"]) + 1,
                        planned["fdisk"]["seed"] + len(planned["fdisk"]["shards"]) + 1,
                        planned["proptest"]["seed"] + 1]
                ranges.append((planned["seed"], max(used), f"{name} {night}"))
        ranges.sort()
        for (_, end, name), (start, _, other) in zip(ranges, ranges[1:]):
            self.assertLessEqual(end, start, f"{name} reaches {other}")

    def test_no_job_outlasts_six_hours(self):
        for name in SCALE.SCALES:
            planned = SCALE.plan(name, NIGHT)
            for hunter, values in planned.items():
                if isinstance(values, dict):
                    self.assertLessEqual(values["timeout"], 330, f"{name} {hunter}")
                    self.assertLessEqual(values.get("test_timeout", 0), values["timeout"] * 60,
                                         f"{name} {hunter}")

    def test_a_fuzz_job_keeps_its_plans_seconds_where_its_budget_holds_them(self):
        """GitHub's runners (4 vCPUs, //:fuzz_tests's 18 targets in 5 waves) keep their 30 s a
        harness, and hotbed's 48-CPU node its hour; smaller nodes give each harness less."""
        github, hotbed = (SCALE.plan(name, NIGHT)["fuzz"] for name in ("github", "hotbed"))
        self.assertEqual(SCALE.fuzz_run(github["secs"], github["budget"], 18, 4)[0], 30)
        self.assertEqual(SCALE.fuzz_run(hotbed["secs"], hotbed["budget"], 18, 48)[0], 3_600)
        self.assertEqual(SCALE.fuzz_run(hotbed["secs"], hotbed["budget"], 18, 8)[0], 1_200)
        self.assertEqual(SCALE.fuzz_run(hotbed["secs"], hotbed["budget"], 1, 1)[0], 3_600)

    def test_no_fuzz_job_outlasts_its_timeout_on_any_node(self):
        """Whatever node it lands on: every wave of harnesses within the budget, a hang in the last
        wave said by Bazel's TIMEOUT before the job's own (review 1169)."""
        for name in SCALE.SCALES:
            fuzz = SCALE.plan(name, NIGHT)["fuzz"]
            for targets in (1, 4, 18, 19, 40):
                for cpus in (1, 2, 4, 8, 16, 48, 64):
                    secs, test_timeout = SCALE.fuzz_run(fuzz["secs"], fuzz["budget"], targets, cpus)
                    waves = -(-targets // cpus)
                    self.assertGreaterEqual(secs, 1)
                    self.assertLessEqual(secs, fuzz["secs"])
                    last_starts = (waves - 1) * secs * SCALE.MOST_HARNESSES
                    if secs > 1:
                        self.assertLessEqual(last_starts + test_timeout,
                                             fuzz["budget"] + SCALE.FUZZ_SLACK_SECS,
                                             f"{name}: {targets} targets on {cpus} CPUs")
                    self.assertLessEqual(SCALE.FUZZ_BUILD_SECS + fuzz["budget"] + SCALE.FUZZ_SLACK_SECS,
                                         fuzz["timeout"] * 60, name)

    def test_fuzz_sizes_are_said_as_the_step_reads_them(self):
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(SCALE.main(["fuzz", "30", "1800", "18", "4"], {}), 0)
        self.assertEqual(out.getvalue(), f"30 {30 * 4 + SCALE.FUZZ_SLACK_SECS}\n")
        # A count that isn't one, or a suite or node of none (a Bazel query that failed): no sizes,
        # rather than a plan's full seconds for a suite of unknown waves (review 1170).
        for bad in (["eighteen", "4"], ["0", "4"], ["18", "0"]):
            with self.assertRaises(SystemExit), redirect_stdout(io.StringIO()):
                SCALE.main(["fuzz", "30", "1800", *bad], {})

    def test_the_plan_is_an_output_and_the_summary_a_table(self):
        with tempfile.TemporaryDirectory() as directory:
            output, summary = Path(directory) / "output", Path(directory) / "summary"
            with redirect_stderr(io.StringIO()):
                SCALE.main(["--date", "20261215"], {"HOTBED_CI": "true",
                                                    "GITHUB_OUTPUT": str(output),
                                                    "GITHUB_STEP_SUMMARY": str(summary)})
            key, value = output.read_text().rstrip("\n").split("=", 1)
            self.assertEqual(key, "scale")
            self.assertEqual(json.loads(value), SCALE.plan("hotbed", NIGHT))
            self.assertIn("| madsim | 20,000 seeds from 20261215200000, 20 shards |",
                          summary.read_text())
            self.assertIn("| proptest | 16,384 cases a test, from seed 20261215200000 |",
                          summary.read_text())


if __name__ == "__main__":
    unittest.main()
