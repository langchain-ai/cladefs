# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

"""Workspace root and Git commands with captured text output."""

import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def git(*args, check=True):
    return subprocess.run(["git", *args], check=check, capture_output=True, text=True)


def git_at(directory, *args, check=True):
    return git("-C", str(directory), *args, check=check)
