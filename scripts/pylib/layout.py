# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

"""Paths checked by the gates and Rust source discovery."""

import re
from pathlib import Path

TEST_FILE = re.compile(r"(^|/)tests?/|_tests?\.rs$|(^|/)tests\.rs$|(^|/)test_[^/]*\.py$")

# Keep the gates' differing scopes until board 17536 resolves them.
LEGACY_LISTS = ("guest/sim/known-failures", "scripts/pjdfstest-fuse-known",
                "crates/fxfs-posix/known-panics")
# The lists of open bugs' failures, a line each: the task, then the failure.
EXCLUSION_LISTS = ["crates/cladefs/tests/budget-known"]
KNOWN_LISTS = {*LEGACY_LISTS, "crates/cladefs/tests/madsim-known", *EXCLUSION_LISTS}
GUEST_MUTANTS = "guest/mutants"
SPECS = r"^(?:specs/|crates/spec_models/)"
CHECKS = re.compile(
    TEST_FILE.pattern + r"|_test\.go$|" + SPECS + rf"|^{GUEST_MUTANTS}/|^guest/sim/(mutants|tests)/"
    + "".join(rf"|^{path}$" for path in LEGACY_LISTS))
MUTANTS = re.compile(
    r"^specs/[^/]+/mutations/|" + rf"^{GUEST_MUTANTS}/|^crates/[^/]+/(?:loom-)?mutants/")
SPEC_CONFIG = re.compile(r"^specs/.*\.cfg$")
SPEC_MODEL = re.compile(r"^crates/spec_models/src/.*\.rs$")
PATCHES = ("crates/*/mutants/*.patch", "crates/*/loom-mutants/*.patch")

# Hand mutants' patches: changes to files whose headers cover them, their leading comments their
# fields (see license-headers.py).
MUTANT = re.compile(r"(^|/)(loom-)?mutants/[^/]+\.patch$")


def rust_sources(directory, *, relative_to, exclude):
    return sorted(file for file in directory.rglob("*.rs")
                  if not exclude & set(file.relative_to(relative_to).parts))


def rust_files(path):
    """The Rust files of `path`, a file or a directory, targets' and vendored code aside."""
    path = Path(path)
    if path.is_file():
        return [path]
    return rust_sources(path, relative_to=path, exclude={"target", "vendor", "node_modules"})
