#!/usr/bin/env python3
# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.
"""What the coverage-guided fuzz suites' Bazel logs say went wrong, for the end of the Hunt's
fuzz step's log and its step summary (board 17465): each test target that did not pass, each
fuzz crash (its fuzz target, panic, sizes and replay command), and the panics of the failed tests,
once each. The logs run to thousands of lines, so a job's log tail and a summary's grep missed
the one target that failed (run 49451674409).

Usage: scripts/fuzz-digest.py LOG...
"""

import re
import sys
from pathlib import Path

# Bazel's line for a test target at the end of `bazel test`.
STATUS = re.compile(r"^(//\S+)\s+(PASSED|FLAKY|FAILED TO BUILD|FAILED|TIMEOUT|NO STATUS|"
                    r"INCOMPLETE|SKIPPED)\b")
# Where `--test_output=all` puts a target's output, up to a line of `=`.
OUTPUT = re.compile(r"^=+ Test output for (//\S+):$")
CRASH = re.compile(r"^=== FUZZ CRASH in `([^`]+)` ===$")
PANIC = re.compile(r"^thread '([^']*)' (?:\(\d+\) )?panicked at (\S+):$")
# Where a panic's message ends, short of a blank line: libtest's lines, or the next panic.
END = re.compile(r"^(test \S+ \.\.\. .*|FAILED|ok|note: run with `RUST_BACKTRACE=1`.*)$|" +
                 PANIC.pattern[1:])
# The panics said of a failed target with no crash, once each, at most.
PANICS = 3
# A panic's lines said, at most.
PANIC_LINES = 6


def outputs(lines):
    """Each target's output in LINES, by target."""
    by_target = {}
    target = None
    for line in lines:
        start = OUTPUT.match(line)
        if start:
            target = start.group(1)
            by_target.setdefault(target, [])
        elif target and re.fullmatch(r"=+", line):
            target = None
        elif target:
            by_target[target].append(line)
    return by_target


def blocks(lines, start):
    """Each block of LINES from one START matches up to the next blank or END line, as the
    match and the block's other lines."""
    for i, line in enumerate(lines):
        head = start.match(line)
        if head:
            body = []
            for line in lines[i + 1:]:
                if not line.strip() or END.match(line):
                    break
                body.append(line)
            yield head, body


def failures(lines):
    """What a failed target's output LINES say of why: its fuzz crashes (the fuzz engine says
    each one's panic, sizes and replay command), its first few panics, or else the error the
    runner stopped on before any test started."""
    out = []
    for head, body in blocks(lines, CRASH):
        out.append(f"crash in `{head.group(1)}`:")
        out.extend(f"  {line}" for line in body if not line.startswith("hex: "))
    if out:
        return out
    seen = []
    for head, body in blocks(lines, PANIC):
        key = (head.group(2), body[:PANIC_LINES])
        if key not in seen and len(seen) < PANICS:
            seen.append(key)
            out.append(f"panic in {head.group(1)} at {head.group(2)}:")
            out.extend(f"  {line}" for line in key[1])
    if not out:
        # libtest rejects invalid arguments before printing its test count.
        first = next((line for line in lines if line.strip()), "")
        if first.startswith("error:"):
            out.append(first)
    return out


def digest(log):
    """The lines saying what went wrong in LOG's text: none if nothing did."""
    lines = log.splitlines()
    statuses = [m.groups() for m in map(STATUS.match, lines) if m]
    if not statuses:
        # Nothing was tested: the build failed, and says why.
        return [line for line in lines if line.startswith("ERROR:")] or ["no test ran"]
    by_target = outputs(lines)
    out = []
    for target, status in statuses:
        if status in ("PASSED", "SKIPPED"):
            continue
        out.append(f"{status}: {target}")
        out.extend(f"  {line}" for line in failures(by_target.get(target, [])))
    return out


def main(argv):
    """Prints each log's digest; says so of a log with nothing wrong."""
    for path in argv[1:]:
        found = digest(Path(path).read_text(errors="replace"))
        print(f"{path}: {'nothing failed' if not found else 'FAILED'}")
        for line in found:
            print(f"  {line}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
