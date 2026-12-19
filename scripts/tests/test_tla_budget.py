# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

import os
import runpy
import subprocess
import tempfile
import unittest
from pathlib import Path

SCRIPTS = Path(__file__).absolute().parents[1]
budget = runpy.run_path(str(SCRIPTS / "tla-budget.py"))["budget"]


class TlaBudget(unittest.TestCase):
    def test_shared_worker_and_nested_limits(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            group = "0::/slice/job"
            worker = 179890552832
            (root / "slice/job").mkdir(parents=True)
            (root / "slice/job/memory.max").write_text("max")
            self.assertLessEqual(budget(worker, root, group), 1024)
            (root / "slice/memory.max").write_text(str(2 << 30))
            self.assertEqual(budget(worker, root, group), 512)
            (root / "memory.high").write_text(str(1 << 30))
            self.assertEqual(budget(worker, root, group), 256)
            self.assertEqual(budget(512 << 20, root, group), 128)
            (root / "memory").mkdir()
            (root / "memory/memory.limit_in_bytes").write_text(str(1 << 30))
            self.assertEqual(budget(worker, root, "5:memory:/job"), 256)

    def test_search_arguments(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "scripts").symlink_to(SCRIPTS)
            spec = root / "specs/example"
            spec.mkdir(parents=True)
            (spec / "Example.cfg").touch()
            (spec / "Example.tla").touch()
            tlx = root / "tlx"
            tlx.write_text("""#!/bin/sh
printf '%s\\n' "$@" > "$HOME/args"
echo 'Model checking completed. No error has been found'
""")
            tlx.chmod(0o755)
            subprocess.run(
                ["bash", "scripts/check-tla.sh", "example/Example"],
                cwd=root, check=True,
                env=dict(os.environ, TLX=str(tlx), HOME=tmp, XDG_CACHE_HOME=tmp,
                         HOTBED_MEMORY_BYTES=str(1 << 30)),
            )
            args = (root / "args").read_text().splitlines()
            self.assertLessEqual(int(args[args.index("-maxmem") + 1]), 256)
            self.assertEqual(args[args.index("-spill") + 1], "auto")


if __name__ == "__main__":
    unittest.main()
