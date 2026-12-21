# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

"""unkernel guests are fused Wasm64, never kwemu (AGENTS.md, the user's rule of 2026-12-17, board
18844): no build rule, configuration, CI job or script of cladefs's builds unkernel's aarch64
emulator, links it into a kernel, or makes an aarch64 guest program for one. Its name may appear
in prose (a comment saying why it is gone), and as the kernel's make variable left empty
(`KWEMU=`), nowhere else."""

import re
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent

# What builds, configures or runs things: Bazel's files, CI's, the scripts, and the kernel
# patches and config fragments cladefs applies.
WATCHED = re.compile(
    r"(^|/)(BUILD(\.bazel)?|MODULE\.bazel|\.bazelrc)$|\.bzl$|^\.github/|^\.hotbed/|^scripts/"
    r"|^gpl/patches/|^tools/"
)
SELF = "scripts/tests/test_no_kwemu.py"
MENTION = re.compile(r"kwemu", re.IGNORECASE)
# The kernel's make variable, left empty: no emulator to link.
EMPTY_MAKE_VARIABLE = re.compile(r"\bKWEMU=(\)|\s|$)")
COMMENT = re.compile(r"^\s*(#|//|/?\*|\"\"\"|''')")


def offending(text):
    """The lines of `text` that use kwemu rather than mention it: neither prose (a comment) nor the
    kernel's empty make variable."""
    found = []
    for number, line in enumerate(text.splitlines(), 1):
        if not MENTION.search(line) or COMMENT.match(line):
            continue
        if EMPTY_MAKE_VARIABLE.search(line) and len(MENTION.findall(line)) == 1:
            continue
        found.append((number, line.strip()))
    return found


def watched_files():
    listed = subprocess.run(["git", "-C", str(ROOT), "ls-files"], capture_output=True,
                            text=True, check=True).stdout.splitlines()
    for path in listed:
        if path != SELF and WATCHED.search(path) and (ROOT / path).is_file():
            yield path


class NoKwemu(unittest.TestCase):
    def test_nothing_builds_or_runs_kwemu(self):
        uses = []
        for path in watched_files():
            try:
                text = (ROOT / path).read_text()
            except UnicodeDecodeError:
                continue
            uses += [f"{path}:{number}: {line}" for number, line in offending(text)]
        self.assertEqual(uses, [])

    def test_a_use_is_told_from_a_mention(self):
        # What the check above must catch, and what it must let be.
        self.assertTrue(offending('unkernel_kwemu(\n    name = "unkernel_kwemu",\n'))
        self.assertTrue(offending('    kwemu = ":unkernel_kwemu",\n'))
        self.assertTrue(offending('    KWEMU="$root/libkwemu.a")\n'))
        self.assertTrue(offending("CONFIG_KWEMU=y\n"))
        self.assertEqual(offending("# never kwemu: guests are fused\n"), [])
        self.assertEqual(offending("    CROSS_COMPILE=wasm64-unknown-unknown- HOSTCC=gcc\n"
                                   "    KWEMU=)\n"), [])


if __name__ == "__main__":
    unittest.main()
