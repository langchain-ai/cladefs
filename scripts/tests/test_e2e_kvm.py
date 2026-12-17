# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

"""Linux guest runs must discover an unusable KVM before starting any builds."""

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from script import SCRIPTS


@unittest.skipUnless(sys.platform == "linux", "Linux guest runner")
class KvmPreflight(unittest.TestCase):
    def test_only_guest_runs_require_kvm_before_results_setup(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "lib").symlink_to(SCRIPTS / "lib")
            script = root / "test-e2e.sh"
            # Stop even a regression before it can start a real build.
            results = root / "blocked-results"
            results.touch()
            artifacts = root / "artifacts"
            artifacts.mkdir()
            for name in ("artifacts.txt", "runner", "guest-agent", "cladefsd",
                         "cladefsctl", "cladefs-gc", "firecracker"):
                (artifacts / name).touch(mode=0o755)
            env = {"PATH": os.environ["PATH"], "CLADEFS_E2E_RESULTS": str(results)}
            source = (SCRIPTS / script.name).read_text()
            for device in (root / "missing", Path("/dev/null")):
                script.write_text(source.replace("/dev/kvm", str(device)))
                for mode in ("", "CLADEFS_E2E_PREBUILT", "CLADEFS_E2E_BUILD_ONLY"):
                    with self.subTest(device=device, mode=mode):
                        run = subprocess.run(
                            ["bash", str(script), "fxfs-guest"], text=True, capture_output=True,
                            env={**env, **({mode: str(artifacts)} if mode else {})})
                        if mode == "CLADEFS_E2E_BUILD_ONLY":
                            self.assertIn(str(results), run.stderr)
                        else:
                            self.assertEqual(run.returncode, 2, run.stderr)
                            self.assertIn("KVM", run.stderr)
                            self.assertIn(str(device), run.stderr)
                            self.assertNotIn(str(results), run.stderr)


if __name__ == "__main__":
    unittest.main()
