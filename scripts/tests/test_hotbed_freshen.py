# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

import os
import subprocess
import tempfile
import unittest
from pathlib import Path

SETUP = Path(__file__).absolute().parents[2] / ".hotbed"


class Freshen(unittest.TestCase):
    def test_freshen_reuses_one_server_and_stops_on_failure(self):
        # Exercise the actual step without a nested Bazel server. A failed
        # configuration must survive cleanup and prevent subsequent builds.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "MODULE.bazel").touch()
            (root / ".hotbed").symlink_to(SETUP)
            script = """
                git() { return 0; }
                nproc() { echo 16; }
                # Keep a smaller test runner's memory.max out of the VM fixture.
                read() { limit=max; }
                bazel() {
                    if [[ $OSTYPE == linux* ]]; then
                        python3 -c 'import os; print("cpus", len(os.sched_getaffinity(0)))'
                    fi
                    echo "call $*"
                    if [[ $* == *"$FAIL_ON"* ]]; then return 42; fi
                }
                source .hotbed/steps/160-bazel-build.sh
            """
            grpc = "--repo=@org_golang_google_grpc"
            # Cover the one-job floor, the second job threshold and ubu2's
            # actual budget (board 17822), including cleanup after failure.
            cases = [
                (4 << 30, 1, "none", 0),
                ((8 << 30) - 1, 1, "none", 0),
                (8 << 30, 2, "none", 0),
                (8_661_237_760, 2, "none", 0),
                (24 << 30, 10, "none", 0),  # Setup keeps its own budget outside CI.
                (4 << 30, 1, grpc, 42),
                (4 << 30, 1, "--config=madsim", 42),
                (4 << 30, 1, "shutdown", 42),
            ]
            for memory, jobs, fail_on, code in cases:
                with self.subTest(memory=memory, fail_on=fail_on):
                    result = subprocess.run(
                        ["bash", "-c", script], cwd=root, capture_output=True, text=True,
                        env=dict(os.environ, HOTBED_MEMORY_BYTES=str(memory), FAIL_ON=fail_on),
                    )
                    self.assertEqual(result.returncode, code, result.stderr)
                    calls = [line.split()[1:] for line in result.stdout.splitlines()
                             if line.startswith("call ")]
                    if hasattr(os, "sched_getaffinity"):
                        counts = [int(line.split()[1]) for line in result.stdout.splitlines()
                                  if line.startswith("cpus ")]
                        self.assertEqual(counts, [min(jobs, len(os.sched_getaffinity(0)))] * len(calls))
                    self.assertEqual(sum("shutdown" in args for args in calls), 1)
                    self.assertEqual(calls[-1][-1], "shutdown")
                    startup = calls[-1][:-1]
                    self.assertTrue(startup)
                    for args in calls[:-1]:
                        self.assertEqual(args[:len(startup)], startup)
                        self.assertIn(f"--jobs={jobs}", args)
                    expected = [
                        ["fetch", grpc],
                        ["build", "//vendor:sashiko_opt", "//:release_bins", "//crates/...",
                         "//go/...", "//guest/tests/...", "//scripts/tests:all"],
                        ["test", "//specs:placed_parts_tla_test"],
                        ["build", "--config=madsim", "//:madsim_tests"],
                        ["build", "--config=sim", "//crates/local_cell:shuttle_test",
                         "//crates/local_cell:local_cell_sim_test"],
                    ]
                    if fail_on == grpc:
                        expected = expected[:1]
                    elif fail_on == "--config=madsim":
                        expected.pop()
                    self.assertEqual([[a for a in args[len(startup):] if not a.startswith("--jobs=")]
                                      for args in calls[:-1]], expected)


if __name__ == "__main__":
    unittest.main()
