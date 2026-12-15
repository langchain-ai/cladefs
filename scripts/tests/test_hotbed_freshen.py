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
                bazel() {
                    echo "call $*"
                    if [[ $* == *"$FAIL_ON"* ]]; then return 42; fi
                }
                source .hotbed/steps/160-bazel-build.sh
            """
            client = "//go/cladefsd/v1:cladefsdv1"
            cases = [("none", 0), (client, 42), ("--config=madsim", 42), ("shutdown", 42)]
            for fail_on, code in cases:
                with self.subTest(fail_on=fail_on):
                    result = subprocess.run(
                        ["bash", "-c", script], cwd=root, capture_output=True, text=True,
                        env=dict(os.environ, HOTBED_MEMORY_BYTES=str(4 << 30), FAIL_ON=fail_on),
                    )
                    self.assertEqual(result.returncode, code, result.stderr)
                    calls = [line.split()[1:] for line in result.stdout.splitlines()
                             if line.startswith("call ")]
                    self.assertEqual(sum("shutdown" in args for args in calls), 1)
                    self.assertEqual(calls[-1][-1], "shutdown")
                    startup = calls[-1][:-1]
                    self.assertTrue(startup)
                    for args in calls[:-1]:
                        self.assertEqual(args[:len(startup)], startup)
                        self.assertIn("--jobs=1", args)
                    expected = [
                        ["build", "--nobuild", client],
                        ["build", "//vendor:sashiko_opt", "//:release_bins", "//crates/...",
                         "//go/...", "//guest/tests/...", "//scripts/tests:all"],
                        ["test", "//specs:placed_parts_tla_test"],
                        ["build", "--config=madsim", "//:madsim_tests"],
                        ["build", "--config=sim", "//crates/local_cell:shuttle_test",
                         "//crates/local_cell:local_cell_sim_test"],
                    ]
                    if fail_on == client:
                        expected = expected[:1]
                    elif fail_on == "--config=madsim":
                        expected.pop()
                    self.assertEqual([[a for a in args[len(startup):] if not a.startswith("--jobs=")]
                                      for args in calls[:-1]], expected)


if __name__ == "__main__":
    unittest.main()
