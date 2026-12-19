# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

import json
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from test_ci import CI, CI_MATRIX, workflow_job


class MatrixMemory(unittest.TestCase):
    def test_linux_vm_sizes_in_workflow_outputs(self):
        text = CI.read_text()
        changes = workflow_job(text, "changes")
        for event, path, heavy in [
            ("pull_request", "crates/cladefs/src/lib.rs", {"unit", "clippy", "madsim"}),
            ("push", "", {"workspace", "clippy", "madsim"}),
            ("pull_request", "guest/linux/config", set()),
            ("pull_request", "README.md", set()),
        ]:
            with tempfile.TemporaryDirectory() as tmp:
                output = Path(tmp) / "outputs"
                subprocess.run([sys.executable, CI_MATRIX.__file__, "--event", event,
                                "--github-output", output], input=path, text=True, check=True)
                values = dict(line.split("=", 1) for line in output.read_text().splitlines())
            expected = CI_MATRIX.compute(event, [path])["linux"]
            for key, name in [("linux", "test"), ("linux_heavy", "test-heavy")]:
                rows = json.loads(values[key])
                self.assertEqual(rows, [e for e in expected if (e["name"] in heavy) == (key == "linux_heavy")])
                self.assertEqual(values["has_" + key], str(bool(rows)).lower())
                body = workflow_job(text, name)
                for field in (key, "has_" + key):
                    self.assertIn(f"{field}: ${{{{ steps.matrix.outputs.{field} }}}}", changes)
                self.assertIn(f"if: needs.changes.outputs.has_{key} == 'true'", body)
                self.assertIn(f"include: ${{{{ fromJson(needs.changes.outputs.{key}) }}}}", body)
                self.assertEqual(re.findall(r"^      HOTBED_VM_MEMORY: (.+)$", body, re.M),
                                 ["8G"] if key == "linux_heavy" else [])


if __name__ == "__main__":
    unittest.main()
