# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

"""The scripts the tests in scripts/tests test, as they load them."""

import importlib.util
import os
import sys
import time
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(SCRIPTS))
# Bazel's py_test sets PYTHONSAFEPATH=1, which stops subprocess invocations of scripts/*.py
# (and git hooks calling them) from adding scripts/ to sys.path to import pylib.
os.environ.pop("PYTHONSAFEPATH", None)


def load(name):
    """scripts/NAME.py, as a module."""
    spec = importlib.util.spec_from_file_location(name.replace("-", "_"), SCRIPTS / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def wait_for_exit(pid):
    """Wait for a timed-out test's child to die. Its adopter controls when it is reaped."""
    deadline = time.monotonic() + 2
    while True:
        try:
            os.kill(pid, 0)
            if sys.platform == "linux":
                # kill(0) still finds zombies. The parenthesized command can itself contain ')'.
                stat = Path(f"/proc/{pid}/stat").read_bytes()
                if stat.rsplit(b") ", 1)[1].split()[0] == b"Z":
                    return
        except (ProcessLookupError, FileNotFoundError):
            return
        if time.monotonic() >= deadline:
            raise AssertionError(f"child pid {pid} survived timeout")
        time.sleep(0.05)
