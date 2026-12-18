# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

"""Fuchsia checkout, source citations and revision recorded by the workspace."""

import os
import re
import tomllib
from pathlib import Path

from .repo import ROOT

FUCHSIA = Path(os.environ.get("FUCHSIA", Path.home() / "src" / "fuchsia"))
CITATION = re.compile(r"`((?:zircon|src|sdk|third_party|prebuilt)/[^`\s]+)`")


def recorded_commit():
    with open(ROOT / "Cargo.toml", "rb") as manifest:
        return (
            tomllib.load(manifest)
            .get("workspace", {})
            .get("metadata", {})
            .get("fuchsia", {})
            .get("commit")
        )
