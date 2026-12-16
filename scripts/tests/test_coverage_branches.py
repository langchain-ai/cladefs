# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

"""Exercise the nightly report against LLVM exports from another checkout (board 17537)."""

import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import script


class CoverageReport(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.report = self.root / "scripts/coverage-branches.py"
        self.report.parent.mkdir()
        shutil.copyfile(script.SCRIPTS / self.report.name, self.report)

    def export(self, name, paths, counts=(1, 0)):
        files = []
        for path in paths:
            source = self.root / "crates" / path
            source.parent.mkdir(parents=True, exist_ok=True)
            source.write_text("fn run() { if ready() {} }\n")
            files.append({"filename": f"/worker/crates/{path}", "branches": [[1, 15, 1, 22, *counts]]})
        target = self.root / f"{name}.json"
        target.write_text(json.dumps({"data": [{"files": files}]}))
        return target

    def run_report(self, *args):
        return subprocess.run([sys.executable, self.report, *args], capture_output=True, text=True)

    def test_each_pattern_must_match_across_the_combined_exports(self):
        first = self.export("first", ["local_cell/src/upload.rs"])
        second = self.export("second", ["local_cell/src/upload.rs", "bucket_cell/src/head.rs"], (0, 1))
        result = self.run_report(first, second, "upload.rs", "head.rs")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("| local_cell/src/upload.rs | 2 | 0 | 100.0% |", result.stdout)
        self.assertIn("never true", result.stdout)

        missing = self.run_report(first, second, "upload.rs", "old/cells.rs", "old/peers.rs")
        self.assertNotEqual(missing.returncode, 0)
        self.assertIn("old/cells.rs", missing.stderr)
        self.assertIn("old/peers.rs", missing.stderr)
        self.assertEqual(missing.stdout, "")

    def test_only_full_stack_requires_the_daemon_and_core(self):
        storage = self.export("local", [
            "local_cell/src/upload.rs", "local_cell/src/cell.rs", "local_cell/src/cell/ephemeral.rs",
            "bucket_cell/src/writer.rs", "bucket_cell/src/head.rs",
        ])
        local = self.run_report(storage, "--simulation", "local")
        self.assertEqual(local.returncode, 0, local.stderr)
        self.assertIn("local_cell/src/cell/ephemeral.rs", local.stdout)

        full = self.export("full", [
            "cladefsd/src/cells.rs", "cladefsd/src/server.rs", "cladefsd/src/peers.rs",
            "cladefsd/src/migration.rs", "cladefs_core/src/open_cell.rs",
            "cladefs_core/src/open_cell/opening.rs", "other_cladefs_core/src/host_cell.rs",
        ])
        missing = self.run_report(storage, full, "--simulation", "madsim")
        self.assertNotEqual(missing.returncode, 0)
        self.assertIn("cladefs_core/src/host_cell.rs", missing.stderr)

        core = self.export("core", ["cladefs_core/src/host_cell.rs"])
        result = self.run_report(storage, full, core, "--simulation", "madsim")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("| cladefs_core/src/host_cell.rs |", result.stdout)
        self.assertIn("| cladefsd/src/migration.rs |", result.stdout)
        self.assertNotIn("other_cladefs_core", result.stdout)


if __name__ == "__main__":
    unittest.main()
