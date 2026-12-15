# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

"""Tests of scripts/madsim-seeds.py (board 2912): builds madsim_test binaries via Bazel (glibc +
lld on Linux, native on macOS), runs every seed with per-test process-group isolation, passes known
failures from madsim-known, and fails on any other failure."""

import io
import json
import os
import stat
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from script import load

seeds = load("madsim-seeds")

KNOWN = r"""
# BOARD TEST PANIC
5721 ephemeral_cells_survive_disk_faults   round \d+: handing over: Errno\(ENOENT\)
5721 ephemeral_cells_survive_disk_faults   the cell noted on hosts \[\d+(, \d+)+\], held on \d+
5469 ephemeral_cells_survive_crashes_and_migrations  called `Result::unwrap\(\)` on an `Err` value: Errno\(EBUSY\)
"""

FAKE_BIN_TESTS = {
    "node_local::madsim": ["nodes_read_the_environments_they_are_given"],
    "host_fs::madsim": ["crash_keeps_synced_files"],
    "bucket_cell::madsim": ["head_takeover_is_deterministic"],
    "local_cell::madsim": ["blocking_on_the_bucket_runtime_fails_in_the_simulation"],
    "cladefs::madsim": [
        "uploaded_commits_survive_attrition",
        "ephemeral_cells_survive_disk_faults",
        "ephemeral_cells_survive_crashes_and_migrations",
        "cold_base::cold_base_hydration",
        "workloads::zombies::takes_needs_x",
        "workloads::zombies::takes_needs_y",
    ],
}


def panic(message, seed=6):
    return (f"thread '<unnamed>' (10924854) panicked at crates/cladefs/tests/madsim.rs:710:9:\n"
            f"{message}\nnote: run with `RUST_BACKTRACE=1` environment variable to display a "
            f'backtrace\ncontext: node=0 "madsim-main", task=0\n'
            f"note: run with `MADSIM_TEST_SEED={seed}` environment variable to reproduce this error")


class ParseTest(unittest.TestCase):
    def test_regression_seeds_are_each_lines_first_word(self):
        text = "# SEED what\n#\n3       TASK-699: a probe\n\n71      board 2934: # a marker\n"
        self.assertEqual(seeds.regression_seeds(text), [3, 71])

    def test_known_failures_are_a_board_a_test_and_a_panic(self):
        listed = seeds.known(KNOWN)
        self.assertEqual([(k.board, k.test) for k in listed], [
            (5721, "ephemeral_cells_survive_disk_faults"),
            (5721, "ephemeral_cells_survive_disk_faults"),
            (5469, "ephemeral_cells_survive_crashes_and_migrations"),
        ])
        self.assertEqual(listed[2].panic.pattern,
                         r"called `Result::unwrap\(\)` on an `Err` value: Errno\(EBUSY\)")

    def test_a_line_without_a_board_first_is_refused(self):
        with self.assertRaisesRegex(ValueError, r"madsim-known:2: not BOARD TEST PANIC"):
            seeds.known("# x\nephemeral_cells_survive_disk_faults host \\d+ never answered\n")

    def test_the_repositorys_list_parses_and_names_the_simulations_tests(self):
        """Empty once every bug it lists is fixed; each line it has, a test of tests/madsim.rs
        or one of its submodules under tests/madsim/: a function, or a rule search `needs!`
        makes."""
        madsim_dir = seeds.ROOT / "crates" / "cladefs" / "tests"
        sources = "\n".join(
            path.read_text()
            for path in [madsim_dir / "madsim.rs", *sorted((madsim_dir / "madsim").rglob("*.rs"))]
        )
        for listed in seeds.known(seeds.KNOWN.read_text()):
            name = listed.test.rsplit("::", 1)[-1]
            self.assertTrue(f"fn {name}(" in sources or f"needs!({name}," in sources, name)

    def test_a_panics_message_is_what_it_says_up_to_its_note(self):
        self.assertEqual(seeds.panic_of(" WARN x\n" + panic("the cell noted on hosts [0, 2]")),
                         "the cell noted on hosts [0, 2]")
        self.assertEqual(seeds.panic_of("\x1b[31;1mthread 'a' panicked at x.rs:1:2:\x1b[0m\n"
                                        "\x1b[31;1mtwo\nlines\x1b[0m\nnote: run"), "two\nlines")
        self.assertIsNone(seeds.panic_of("test timed out"))

    def test_default_bazel_config_uses_madsim_with_env_override(self):
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("CLADEFS_MADSIM_BAZEL_CONFIG", None)
            self.assertEqual(seeds.default_bazel_config(), "madsim")
        with mock.patch.dict(os.environ, {"CLADEFS_MADSIM_BAZEL_CONFIG": "custom-cfg"}):
            self.assertEqual(seeds.default_bazel_config(), "custom-cfg")


class FailuresTest(unittest.TestCase):
    def classify(self, binary, test, output="", rc=101, timed_out=False):
        return seeds.classify_failure(
            6, binary, test, output, rc, timed_out, 300, seeds.known(KNOWN),
        )

    def test_a_listed_panic_of_its_test_is_known(self):
        failure = self.classify(
            "cladefs::madsim",
            "ephemeral_cells_survive_disk_faults",
            panic("the cell noted on hosts [0, 2], held on 2"),
        )
        self.assertEqual(failure.known.board, 5721)
        self.assertEqual(str(failure), "seed 6: cladefs::madsim ephemeral_cells_survive_disk_faults:"
                                       " the cell noted on hosts [0, 2], held on 2: known, board 5721")

    def test_a_listed_panic_matches_however_many_hosts_it_names(self):
        failure = self.classify(
            "cladefs::madsim",
            "ephemeral_cells_survive_disk_faults",
            panic("the cell noted on hosts [0, 1, 2], held on 1"),
        )
        self.assertEqual(failure.known.board, 5721)

    def test_another_panic_of_a_listed_test_is_new(self):
        failure = self.classify(
            "cladefs::madsim",
            "ephemeral_cells_survive_disk_faults",
            panic("blocks told committed, lost or other: [3] of [1, 2, 3]"),
        )
        self.assertIsNone(failure.known)
        self.assertEqual(str(failure), "seed 6: cladefs::madsim ephemeral_cells_survive_disk_faults:"
                                       " blocks told committed, lost or other: [3] of [1, 2, 3]:"
                                       " MADSIM_TEST_SEED=6 replays it")

    def test_a_listed_panic_of_another_test_is_new(self):
        failure = self.classify(
            "cladefs::madsim",
            "ephemeral_cells_survive_crashes_and_migrations",
            panic("the cell noted on hosts [0, 1], held on 1"),
        )
        self.assertIsNone(failure.known)

    def test_a_listed_panic_of_another_binary_is_new(self):
        failure = self.classify(
            "local_cell::madsim",
            "ephemeral_cells_survive_disk_faults",
            panic("the cell noted on hosts [0, 1], held on 1"),
        )
        self.assertIsNone(failure.known)

    def test_a_failure_without_a_panic_is_new_with_timeout_message(self):
        failure = self.classify(
            "cladefs::madsim",
            "ephemeral_cells_survive_disk_faults",
            output="",
            rc=-1,
            timed_out=True,
        )
        self.assertIsNone(failure.known)
        self.assertEqual(failure.message, "test timed out after 300s")


FAKE_TEST_SCRIPT = r"""#!/usr/bin/env python3
import json, os, sys
from pathlib import Path

bin_name = os.environ["FAKE_BIN_NAME"]
state_dir = Path(os.environ["FAKE_MADSIM"])
tests = json.loads((state_dir / "tests.json").read_text())[bin_name]

if "--list" in sys.argv:
    for name in tests:
        print(f"{name}: test")
    sys.exit(0)

test_name = sys.argv[-1]
seed = os.environ.get("MADSIM_TEST_SEED", "searches")
checked = bool(os.environ.get("MADSIM_TEST_CHECK_DETERMINISM"))
with (state_dir / "calls").open("a") as log:
    log.write(json.dumps({
        "binary": bin_name,
        "test": test_name,
        "seed": seed,
        "checked": checked,
        "headroom": os.environ.get("CLADEFSD_HEADROOM"),
        "peer_tls": os.environ.get("CLADEFSD_PEER_TLS"),
    }) + "\n")

runs = json.loads((state_dir / "runs.json").read_text())
entries = runs.get(seed, [])
if isinstance(entries, int):
    sys.exit(entries)
for entry_bin, entry_test, text in entries:
    if entry_bin == bin_name and entry_test == test_name and text is not None:
        sys.stderr.write(text + "\n")
        sys.exit(101)
sys.exit(0)
"""


class RunTest(unittest.TestCase):
    """main over fake bazel + fake test executables: each seed's outcome as runs.json says."""

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.dir = Path(temporary.name)
        self.bin_dir = self.dir / "bin"
        self.bin_dir.mkdir()
        (self.dir / "tests.json").write_text(json.dumps(FAKE_BIN_TESTS))

        self.fake_binaries = {}
        for binary_name, label in seeds.TARGETS:
            crate = binary_name.split("::", 1)[0]
            exe = self.bin_dir / f"{crate}_madsim_test"
            exe.write_text(
                f"#!/bin/sh\n"
                f"export FAKE_BIN_NAME={binary_name!r}\n"
                f"export FAKE_MADSIM={str(self.dir)!r}\n"
                f"exec python3 {str(self.dir / 'fake_test.py')!r} \"$@\"\n"
            )
            exe.chmod(stat.S_IRWXU)
            self.fake_binaries[label] = exe
        (self.dir / "fake_test.py").write_text(FAKE_TEST_SCRIPT)

        bazel = self.bin_dir / "bazel"
        mapping = "\n".join(f"{label}\t{exe}" for label, exe in self.fake_binaries.items())
        bazel.write_text(
            "#!/usr/bin/env python3\n"
            "import json, os, sys\n"
            "from pathlib import Path\n"
            f"state = Path({str(self.dir)!r})\n"
            "with (state / 'bazel_calls').open('a') as f:\n"
            "    f.write(json.dumps(sys.argv[1:]) + '\\n')\n"
            "build_rc = int((state / 'build_rc').read_text()) if (state / 'build_rc').exists() else 0\n"
            "if sys.argv[1] == 'build':\n"
            "    sys.exit(build_rc)\n"
            "if sys.argv[1] == 'cquery':\n"
            f"    print({mapping!r})\n"
            "    sys.exit(0)\n"
            "sys.exit(2)\n"
        )
        bazel.chmod(stat.S_IRWXU)

        # Fake readelf that reports a clean static ELF (no INTERP, no NEEDED).
        readelf = self.bin_dir / "readelf"
        readelf.write_text(
            "#!/bin/sh\n"
            "if [ \"$1\" = \"-l\" ]; then echo '  LOAD 0x0 0x0'; exit 0; fi\n"
            "echo 'There is no dynamic section in this file.'\n"
            "exit 0\n"
        )
        readelf.chmod(stat.S_IRWXU)

        (self.dir / "known").write_text(KNOWN)
        (self.dir / "seeds").write_text("# SEED\n71 board 2934\n")
        self.step_summary = self.dir / "step_summary"
        env = {
            "PATH": f"{self.bin_dir}:{os.environ['PATH']}",
            "GITHUB_ACTIONS": "true",
            "GITHUB_STEP_SUMMARY": str(self.step_summary),
        }
        for patch in (
            mock.patch.dict(os.environ, env),
            mock.patch.object(seeds, "KNOWN", self.dir / "known"),
            mock.patch.object(seeds, "REGRESSIONS", self.dir / "seeds"),
        ):
            patch.start()
            self.addCleanup(patch.stop)

    def run_seeds(self, runs, *args):
        """main, each seed's run as `runs` says ({seed: [(binary, test, text)], or a status}):
        its status, what it printed, the per-test calls, and bazel calls."""
        (self.dir / "runs.json").write_text(json.dumps(runs))
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            try:
                status = seeds.main(["--first", "1", "--count", "3", "--jobs", "1", *args])
            except SystemExit as exc:
                status = exc.code
        calls_file = self.dir / "calls"
        calls = [json.loads(line) for line in calls_file.read_text().splitlines()] if calls_file.exists() else []
        bazel_file = self.dir / "bazel_calls"
        bazel_calls = [json.loads(line) for line in bazel_file.read_text().splitlines()] if bazel_file.exists() else []
        return status, out.getvalue() + err.getvalue(), calls, bazel_calls

    def phase_sequence(self, calls):
        """Collapses consecutive per-test calls of the same phase into (seed, checked, test_set)."""
        phases = []
        for call in calls:
            key = (call["seed"], call["checked"])
            if not phases or phases[-1][0] != key:
                phases.append((key, set()))
            phases[-1][1].add(call["test"])
        return phases

    def test_every_seed_runs_and_only_known_failures_pass(self):
        known = ("cladefs::madsim", "ephemeral_cells_survive_disk_faults",
                 panic("round 3: handing over: Errno(ENOENT)", 71))
        status, said, calls, bazel_calls = self.run_seeds({"71": [known], "2": [known]}, "--no-fail-fast")
        self.assertEqual(status, 0, said)
        phases = self.phase_sequence(calls)
        self.assertEqual([key[0] for key, _ in phases], ["71", "1", "2", "3", "1", "searches"])
        self.assertEqual(phases[-2][1], {"cold_base::cold_base_hydration"})
        self.assertEqual(phases[-1][1], {"workloads::zombies::takes_needs_x", "workloads::zombies::takes_needs_y"})
        self.assertEqual(bazel_calls[0][0], "build")
        self.assertEqual(calls[0]["headroom"], "0")
        self.assertEqual(calls[0]["peer_tls"], "crates/cladefs/tests/peer-tls")
        self.assertIn("madsim: 4 seeds, 0 new failures, 2 known\n"
                      "madsim: known, board 5721: seeds 2, 71\n", said)
        self.assertIn("::warning title=madsim: known, board 5721::seed 71: cladefs::madsim "
                      "ephemeral_cells_survive_disk_faults: round 3: handing over: "
                      "Errno(ENOENT): known, board 5721\n", said)

    def test_a_new_failure_fails_the_run_after_every_seed(self):
        new = ("cladefs::madsim", "uploaded_commits_survive_attrition",
               panic("blocks told uploaded, lost or other: [7] of [7]", 2))
        status, said, calls, _ = self.run_seeds({"2": [new]})
        self.assertEqual(status, 1)
        phases = self.phase_sequence(calls)
        self.assertEqual([key[0] for key, _ in phases], ["71", "1", "2", "3", "1", "searches"])
        self.assertIn("madsim: new: seed 2: cladefs::madsim uploaded_commits_survive_attrition: "
                      "blocks told uploaded, lost or other: [7] of [7]: "
                      "MADSIM_TEST_SEED=2 replays it\n", said)
        self.assertIn("::error title=madsim: a new failure::seed 2:", said)
        # In the run's summary too, where a night's run, GitHub's or hotbed's, is read (board 17468).
        self.assertIn("madsim: 4 seeds, 1 new failures, 0 known\n"
                      "madsim: new: seed 2: cladefs::madsim uploaded_commits_survive_attrition: "
                      "blocks told uploaded, lost or other: [7] of [7]: "
                      "MADSIM_TEST_SEED=2 replays it\n", self.step_summary.read_text())

    def test_the_first_fresh_seed_is_checked_to_replay(self):
        """Board 7583: the first fresh seed runs with MADSIM_TEST_CHECK_DETERMINISM, and its
        failure says how to replay it so."""
        diverged = ("cladefs::madsim", "uploaded_commits_survive_attrition",
                    panic("non-determinism detected at 0x2a", 1))
        status, said, calls, _ = self.run_seeds({"1": [diverged]})
        self.assertEqual(status, 1)
        phases = self.phase_sequence(calls)
        self.assertEqual([key for key, _ in phases],
                         [("71", False), ("1", True), ("2", False), ("3", False),
                          ("1", False), ("searches", False)])
        self.assertIn("madsim: new: seed 1: cladefs::madsim uploaded_commits_survive_attrition: "
                      "non-determinism detected at 0x2a: MADSIM_TEST_SEED=1 "
                      "MADSIM_TEST_CHECK_DETERMINISM=1 replays it\n", said)

    def test_the_rule_searches_run_once_after_the_seeds_their_known_failures_passing(self):
        """Board 16476: the `_needs_` searches, apart from the seeds, held to madsim-known."""
        (self.dir / "known").write_text(KNOWN + "16476 workloads::zombies::takes_needs_x "
                                        "no seed of 2000 of .* lost what it was told\n")
        lost = ("cladefs::madsim", "workloads::zombies::takes_needs_x",
                panic("no seed of 2000 of Profile { kept: .. } lost what it was told"))
        status, said, calls, _ = self.run_seeds({"searches": [lost]})
        self.assertEqual(status, 0, said)
        phases = self.phase_sequence(calls)
        self.assertEqual(phases[-1][0][0], "searches")
        self.assertEqual(phases[-1][1], {"workloads::zombies::takes_needs_x", "workloads::zombies::takes_needs_y"})
        self.assertEqual(phases[-2][1], {"cold_base::cold_base_hydration"})
        for _, test_set in phases[:-2]:
            self.assertFalse(any("_needs_" in t or t.startswith("cold_base::") for t in test_set))
        self.assertIn("madsim: known, board 16476: its rule searches\n", said)

    def test_regression_seeds_overlapping_fresh_range_run_once(self):
        """Seeds in madsim-seeds that also fall in first..first+count are not run twice."""
        (self.dir / "seeds").write_text("# SEED\n2 overlap\n71 board 2934\n")
        status, said, calls, _ = self.run_seeds({})
        self.assertEqual(status, 0, said)
        phases = self.phase_sequence(calls)
        self.assertEqual([key[0] for key, _ in phases], ["2", "71", "1", "3", "1", "searches"])
        self.assertEqual([key for key, _ in phases[:4]],
                         [("2", False), ("71", False), ("1", True), ("3", False)])

    def test_no_searches_skips_rule_searches(self):
        status, said, calls, _ = self.run_seeds({}, "--no-searches")
        self.assertEqual(status, 0, said)
        phases = self.phase_sequence(calls)
        self.assertEqual([key[0] for key, _ in phases], ["71", "1", "2", "3", "1"])
        self.assertEqual(phases[-1][1], {"cold_base::cold_base_hydration"})

    def test_shard_splits_phases_disjointly_and_completely(self):
        s1, said1, calls1, _ = self.run_seeds({}, "--no-searches", "--shard", "1/2")
        (self.dir / "calls").unlink()
        s2, said2, calls2, _ = self.run_seeds({}, "--no-searches", "--shard", "2/2")
        self.assertEqual((s1, s2), (0, 0), said1 + said2)
        phases1 = self.phase_sequence(calls1)
        phases2 = self.phase_sequence(calls2)
        self.assertEqual([key for key, _ in phases1],
                         [("71", False), ("2", False), ("1", False)])
        self.assertEqual([key for key, _ in phases2],
                         [("1", True), ("3", False)])
        self.assertEqual(phases1[-1][1], {"cold_base::cold_base_hydration"})
        self.assertIn("madsim: 2 seeds, 0 new failures, 0 known", said1)
        self.assertIn("madsim: 2 seeds, 0 new failures, 0 known", said2)

    def test_invalid_shard_is_refused(self):
        (self.dir / "runs.json").write_text("{}")
        for bad in ("0/2", "3/2", "1/0", "abc", "1/2/3"):
            with self.assertRaises(SystemExit) as refused:
                seeds.main(["--first", "1", "--count", "1", "--shard", bad])
            self.assertIn("invalid --shard", str(refused.exception.code), bad)

    def test_a_rule_search_failing_unlisted_fails_the_run(self):
        lost = ("cladefs::madsim", "workloads::zombies::takes_needs_y",
                panic("no seed of 2000 of Profile { kept: .. } lost what it was told"))
        status, said, _, _ = self.run_seeds({"searches": [lost]})
        self.assertEqual(status, 1)
        self.assertIn("madsim: new: its rule search: cladefs::madsim "
                      "workloads::zombies::takes_needs_y: no seed of 2000 of Profile { kept: .. } "
                      "lost what it was told: running the search alone replays it\n", said)

    def test_a_caller_seed_in_the_environment_reaches_no_search(self):
        """Review 747: a search draws its own seeds, MADSIM_TEST_SEED exported or not."""
        lost = ("cladefs::madsim", "workloads::zombies::takes_needs_y",
                panic("no seed of 2000 of Profile { kept: .. } lost what it was told"))
        with mock.patch.dict(os.environ, {"MADSIM_TEST_SEED": "42"}):
            status, _, calls, _ = self.run_seeds({"searches": [lost]})
        self.assertEqual(status, 1)
        self.assertEqual(self.phase_sequence(calls)[-1][0][0], "searches")

    def test_a_seed_runs_determinism_opt_in_stays_and_no_search_gets_it(self):
        """Review 749: MADSIM_TEST_CHECK_DETERMINISM exported checks every seed, as before."""
        with mock.patch.dict(os.environ, {"MADSIM_TEST_CHECK_DETERMINISM": "1"}):
            _, _, calls, _ = self.run_seeds({})
        phases = self.phase_sequence(calls)
        self.assertTrue(all(key[1] for key, _ in phases[:-1]), phases)
        self.assertFalse(phases[-1][0][1])

    def test_what_selects_tests_or_stops_a_run_early_is_refused(self):
        """Reviews 747, 749: a run whose failures are all known passes, so every test each phase
        selects must run, and each phase selects its own."""
        (self.dir / "runs.json").write_text("{}")
        for given in (["--fail-fast"], ["--ff"], ["--max-fail=2"], ["-E", "test(x)"],
                      ["-Etest(x)"], ["--filterset=test(x)"], ["--", "a_test"], ["a_test"],
                      ["--test-threads", "1"], ["--no-run"], ["--partition=hash:1/2"],
                      ["--run-ignored=only"]):
            with self.assertRaises(SystemExit) as refused:
                seeds.main(["--first", "1", "--count", "1", *given])
            self.assertIn("each phase selects its own tests", str(refused.exception.code), given)
        self.assertFalse((self.dir / "calls").exists())

    def test_unrecognized_flag_reports_unrecognized_option(self):
        (self.dir / "runs.json").write_text("{}")
        with self.assertRaises(SystemExit) as rejected:
            seeds.main(["--first", "1", "--count", "1", "--retries=2"])
        self.assertIn("unrecognized option", str(rejected.exception.code))
        self.assertFalse((self.dir / "calls").exists())

    def test_rule_searches_use_search_timeout_not_seed_timeout(self):
        seen_timeouts = []
        real_run_phase = seeds.run_phase

        def spy_run_phase(tests, seed, listed, **kwargs):
            seen_timeouts.append((seed, kwargs["timeout_secs"]))
            return real_run_phase(tests, seed, listed, **kwargs)

        with mock.patch.object(seeds, "run_phase", side_effect=spy_run_phase):
            status, said, _, _ = self.run_seeds({})
        self.assertEqual(status, 0, said)
        self.assertEqual(seen_timeouts[-1], (None, seeds.SEARCH_TIMEOUT_SECS))
        for seed, timeout_secs in seen_timeouts[:-1]:
            self.assertIsNotNone(seed)
            self.assertEqual(timeout_secs, seeds.TEST_TIMEOUT_SECS)

    def test_timeout_kills_test_process_group_including_grandchildren(self):
        import time

        pid_file = self.dir / "grandchild.pid"
        sleeper = self.dir / "spawn_and_hang.sh"
        sleeper.write_text(
            "#!/usr/bin/env bash\n"
            "sleep 60 &\n"
            f"echo $! > {pid_file}\n"
            "wait\n"
        )
        sleeper.chmod(stat.S_IRWXU)

        failed = seeds.run_phase(
            [("cladefs::madsim", sleeper, "hang_with_child")],
            seed=1,
            listed=[],
            jobs=1,
            timeout_secs=1,
        )
        self.assertEqual(len(failed), 1)
        self.assertIn("timed out", failed[0].message)
        grandchild_pid = int(pid_file.read_text().strip())
        # Give the kernel a brief window to reap the killed process group member.
        deadline = time.monotonic() + 2.0
        alive = True
        while time.monotonic() < deadline:
            try:
                os.kill(grandchild_pid, 0)
            except ProcessLookupError:
                alive = False
                break
            time.sleep(0.05)
        self.assertFalse(alive, f"grandchild pid {grandchild_pid} survived timeout")

    def test_bazel_build_failure_ends_the_run(self):
        (self.dir / "build_rc").write_text("1")
        status, _, calls, _ = self.run_seeds({}, "--config", "madsim")
        self.assertEqual(status, "madsim: bazel build --config=madsim failed (1)")
        self.assertEqual(calls, [])

    def test_one_build_serves_every_shard(self):
        """Board 17468: a build-only run copies the binaries and runs nothing; a prebuilt run runs
        them, every phase as a built one would, and builds nothing."""
        built = self.dir / "built"
        with mock.patch.dict(os.environ, {"CLADEFS_MADSIM_BUILD_ONLY": str(built)}):
            status, said, calls, bazel_calls = self.run_seeds({})
        self.assertEqual(status, 0, said)
        self.assertEqual(calls, [])
        self.assertEqual(sorted(path.name for path in built.iterdir()),
                         sorted(seeds.binary_file(name) for name, _ in seeds.TARGETS))
        (self.dir / "calls").unlink(missing_ok=True)
        (self.dir / "bazel_calls").unlink()
        with mock.patch.dict(os.environ, {"CLADEFS_MADSIM_PREBUILT": str(built)}):
            status, said, calls, bazel_calls = self.run_seeds({}, "--shard", "1/2")
        self.assertEqual(status, 0, said)
        self.assertEqual(bazel_calls, [])
        self.assertEqual([key[0] for key, _ in self.phase_sequence(calls)], ["71", "2", "1"])

    def test_a_prebuilt_directory_lacking_a_binary_ends_the_run(self):
        built = self.dir / "built"
        built.mkdir()
        with mock.patch.dict(os.environ, {"CLADEFS_MADSIM_PREBUILT": str(built)}):
            status, _, calls, bazel_calls = self.run_seeds({})
        self.assertRegex(status, r"^madsim: .*/node_local_madsim_test: no node_local::madsim binary")
        self.assertEqual((calls, bazel_calls), ([], []))

    def test_build_only_and_prebuilt_together_are_refused(self):
        with mock.patch.dict(os.environ, {"CLADEFS_MADSIM_BUILD_ONLY": "a",
                                          "CLADEFS_MADSIM_PREBUILT": "b"}):
            status, _, _, bazel_calls = self.run_seeds({})
        self.assertEqual(status, "madsim: CLADEFS_MADSIM_BUILD_ONLY and CLADEFS_MADSIM_PREBUILT: "
                                 "one or the other")
        self.assertEqual(bazel_calls, [])


if __name__ == "__main__":
    unittest.main()
