#!/usr/bin/env python3
# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.
"""The full-stack simulation over its seeds (scripts/test.sh's madsim part, board 2912): the
simulated crates' tests/madsim.rs, each seed a process of its own (TASK-685.15), the regression
seeds first (crates/cladefs/tests/madsim-seeds, TASK-685.8), then COUNT fresh ones from FIRST.
The first fresh seed runs twice, its runs compared (`MADSIM_TEST_CHECK_DETERMINISM`): a seed that
does not replay is a failure as any other, as a simulation whose seed doesn't decide it finds
nothing it can show again (board 7583). Then the rule searches, `*_needs_*`, once: each runs its
own seeds (board 14565).

Every seed runs, whatever an earlier one found, all its tests (nextest's profile madsim, whose
JUnit report gives each failure's output). A failure crates/cladefs/tests/madsim-known lists, an
open bug's, by its test and the start of its panic's message, is said as known, with its board
task, and passes the run: the simulation stays in CI while the bugs it found are worked on. A
rule search's failure is held to the list as a seed's is (board 16476). Any other fails the
run: another test's, another panic's, a hang, a crash. Each is said with the command that
replays it.

Usage: scripts/madsim-seeds.py --first FIRST --count COUNT [NEXTEST-OPTION...]

NEXTEST-OPTIONs go to every run, each an option, its value after `=`; none that selects tests or
stops a run early (`REFUSED`).

Run as scripts/test.sh runs it, with RUSTFLAGS="--cfg madsim" and the madsim build's own
CARGO_TARGET_DIR.
"""

import argparse
import os
import re
import subprocess
import sys
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
REGRESSIONS = ROOT / "crates" / "cladefs" / "tests" / "madsim-seeds"
KNOWN = ROOT / "crates" / "cladefs" / "tests" / "madsim-known"
# The crates the simulation runs, each its tests/madsim.rs; the deterministic cold_base scenarios
# (`cold_base::*`, hardcoded RNG seeds and no buggify) run once rather than per-seed, and each rule
# search (`*_needs_*`) runs its own seeds once, apart ([`COLD_BASE`], [`SEARCHES`]).
CRATES = ["-p", "node_local", "-p", "host_fs", "-p", "bucket_cell", "-p", "local_cell",
          "-p", "cladefs", "--test", "madsim"]
SIMULATED = [*CRATES, "-E", "not test(/_needs_/) & not test(/^cold_base::/)"]
COLD_BASE = [*CRATES, "-E", "test(/^cold_base::/)"]
SEARCHES = [*CRATES, "-E", "test(/_needs_/)"]
# What the caller's nextest arguments may not do, as each phase selects its own tests and the run
# passes on known failures alone (reviews 747, 749, 750): stop before every selected test has run
# (fail-fast's flags), run none (`--no-run`), or select tests (a filterset, a partition, ignored
# tests, a test name, what follows `--`). An option's value goes after `=`. For one test, run
# nextest itself.
REFUSED = ("--fail-fast", "--ff", "--max-fail", "--no-run", "-E", "--filterset", "--filter-expr",
           "--partition", "--run-ignored", "--ignore-default-filter", "--")
# The test binary madsim-known's tests are of.
BINARY = "cladefs::madsim"
PROFILE = "madsim"
# The cargo profile its build is of (Cargo.toml's `madsim`, board 16640): the dev profile, every
# dependency optimized: with the copies of whole slices beside it, a seed's suite about a fifth
# faster and the searches a quarter, measured on one node (board 16640).
CARGO_PROFILE = "madsim"
# Where nextest writes the profile's JUnit report: its store, the workspace's target/nextest,
# whatever CARGO_TARGET_DIR says.
JUNIT = ROOT / "target" / "nextest" / PROFILE / "junit.xml"
# nextest's status when tests failed; any other but 0 is an error of the run itself.
TESTS_FAILED = 100


def regression_seeds(text):
    """The seeds crates/cladefs/tests/madsim-seeds lists: the first word of each line, what
    follows `#` a comment."""
    seeds = []
    for line in text.splitlines():
        words = line.split("#", 1)[0].split()
        if words:
            seeds.append(int(words[0]))
    return seeds


@dataclass(frozen=True)
class Known:
    """A failure of an open bug: of `test`, its panic's message starting as `panic` matches."""

    board: int
    test: str
    panic: re.Pattern

    def matches(self, test, message):
        return test == self.test and self.panic.match(message) is not None


def known(text):
    """The failures crates/cladefs/tests/madsim-known lists: `BOARD TEST PANIC` a line, PANIC a
    regular expression (Python's) the rest of the line, what follows a `#` starting a line a
    comment."""
    listed = []
    for number, line in enumerate(text.splitlines(), 1):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        parts = line.split(maxsplit=2)
        if len(parts) != 3 or not parts[0].isdigit():
            raise ValueError(f"madsim-known:{number}: not BOARD TEST PANIC: {line!r}")
        board, test, panic = parts
        listed.append(Known(int(board), test, re.compile(panic.strip())))
    return listed


ANSI = re.compile(r"\x1b\[[0-9;]*m")
PANIC = re.compile(r"panicked at [^\n]*:\n(.*?)(?:\nnote: |\Z)", re.DOTALL)


def panic_of(output):
    """The message of the first panic `output` says, if any."""
    found = PANIC.search(ANSI.sub("", output))
    return found.group(1).strip() if found else None


@dataclass(frozen=True)
class Failure:
    """A test's failure at a seed, or a rule search's (seed None): its panic's message, if it
    panicked, else what nextest says of it (a hang ended, a crash); and the bug it is, if
    madsim-known lists it."""

    seed: int | None
    binary: str
    test: str
    message: str
    known: Known | None
    checked: bool = False

    def where(self):
        return "its rule search" if self.seed is None else f"seed {self.seed}"

    def replay(self):
        if self.seed is None:
            return "running the search alone replays it"
        check = " MADSIM_TEST_CHECK_DETERMINISM=1" if self.checked else ""
        return f"MADSIM_TEST_SEED={self.seed}{check} replays it"

    def __str__(self):
        said = f"{self.where()}: {self.binary} {self.test}: {self.message.splitlines()[0]}"
        if self.known:
            return f"{said}: known, board {self.known.board}"
        return f"{said}: {self.replay()}"


def failures(report, seed, listed, checked=False):
    """The failures of the JUnit report `report`, of the run at `seed`, its determinism checked
    if `checked`, each known as `listed` says, or not."""
    found = []
    for case in ET.fromstring(report).iter("testcase"):
        failed = case.find("failure")
        if failed is None:
            failed = case.find("error")
        if failed is None:
            continue
        binary, test = case.get("classname"), case.get("name")
        output = "\n".join(filter(None, (failed.text, case.findtext("system-out"),
                                         case.findtext("system-err"))))
        panic = panic_of(output)
        message = panic if panic is not None else (failed.get("message") or failed.get("type")
                                                   or "failed")
        bug = None
        if panic is not None and binary == BINARY:
            bug = next((entry for entry in listed if entry.matches(test, panic)), None)
        found.append(Failure(seed, binary, test, message, bug, checked))
    return found


def run(seed, args, checked=False, selection=None):
    """The simulation's tests at `seed`, nextest given `args` too, each run twice and its runs
    compared if `checked`; or, `seed` None, the rule searches, each over its own seeds: their
    failures' JUnit report, or None if all passed. Exits as nextest did if it failed but for tests
    failing."""
    JUNIT.unlink(missing_ok=True)
    if selection is None:
        selection = SEARCHES if seed is None else SIMULATED
    command = ["cargo", "nextest", "run", "--locked", "--manifest-path", str(ROOT / "Cargo.toml"),
               "--cargo-profile", CARGO_PROFILE, "--profile", PROFILE,
               *selection, *args]
    env = dict(os.environ)
    if seed is None:
        # A rule search draws its own seeds, none inherited from the caller's environment.
        env.pop("MADSIM_TEST_SEED", None)
        env.pop("MADSIM_TEST_CHECK_DETERMINISM", None)
    else:
        env["MADSIM_TEST_SEED"] = str(seed)
    if checked:
        env["MADSIM_TEST_CHECK_DETERMINISM"] = "1"
    status = subprocess.run(command, env=env).returncode
    if status == 0:
        return None
    where = "the rule searches" if seed is None else f"seed {seed}"
    if status != TESTS_FAILED or not JUNIT.exists():
        sys.exit(f"madsim: {where}: cargo nextest failed ({status}), not a test")
    return JUNIT.read_text()


def refused(args):
    """The first of `args` that [`REFUSED`] names, alone or with its value attached
    (`--max-fail=2`, `-Etest(..)`), or any word not an option, a test name as like as not: an
    option's value goes with it, after `=`."""
    for arg in args:
        if not arg.startswith("-") or arg.startswith("-E") or any(
                arg == flag or arg.startswith(f"{flag}=") for flag in REFUSED):
            return arg
    return None


def annotate(level, title, message):
    """`message` as a GitHub Actions annotation, in a workflow's run."""
    if os.environ.get("GITHUB_ACTIONS") == "true":
        message = message.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
        print(f"::{level} title={title}::{message}")


def summary(seeds, found):
    """What the run found, a line each, and whether it passes: no failure but known ones."""
    new = [failure for failure in found if not failure.known]
    by_board = {}
    searched = {}
    for failure in found:
        if failure.known:
            at = searched if failure.seed is None else by_board
            at.setdefault(failure.known.board, set()).add(failure.seed)
    lines = [f"madsim: {len(seeds)} seeds, {len(new)} new failures, "
             f"{len(found) - len(new)} known"]
    for board, at in sorted(by_board.items()):
        lines.append(f"madsim: known, board {board}: seeds {', '.join(map(str, sorted(at)))}")
    for board in sorted(searched):
        lines.append(f"madsim: known, board {board}: its rule searches")
    lines += [f"madsim: new: {failure}" for failure in new]
    return lines, not new


def parse_shard(spec):
    """Parses `K/N` (1-indexed shard K of N) for splitting phases across parallel CI jobs."""
    match = re.fullmatch(r"(\d+)/(\d+)", spec)
    if not match:
        raise ValueError(f"invalid --shard {spec!r}: expected K/N with 1 <= K <= N")
    index, total = int(match.group(1)), int(match.group(2))
    if index < 1 or total < 1 or index > total:
        raise ValueError(f"invalid --shard {spec!r}: expected K/N with 1 <= K <= N")
    return index, total


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--first", type=int, required=True)
    parser.add_argument("--count", type=int, required=True)
    parser.add_argument("--no-searches", action="store_true",
                        help="skip the `*_needs_*` rule searches")
    parser.add_argument("--shard", help="run only shard K/N of the phases (1-indexed)")
    options, args = parser.parse_known_args(argv)
    shard = None
    if options.shard is not None:
        try:
            shard = parse_shard(options.shard)
        except ValueError as err:
            sys.exit(f"madsim: {err}")
    if (arg := refused(args)) is not None:
        sys.exit(f"madsim: {arg}: each phase selects its own tests and every one must run; "
                 "run nextest itself for fewer")
    listed = known(KNOWN.read_text())
    # Deduplicate regression seeds against `first..first+count` so seeds listed in madsim-seeds
    # don't run twice when the fresh range covers them.
    seen = set()
    seeds = []
    for seed in regression_seeds(REGRESSIONS.read_text()):
        if seed not in seen:
            seen.add(seed)
            seeds.append(seed)
    seeds += [seed for seed in range(options.first, options.first + options.count) if seed not in seen]
    checked = seeds.index(options.first) if options.count > 0 and options.first in seeds else None
    found = []
    # Each deduplicated seed, then cold_base once, then the rule searches once (unless --no-searches).
    cold_seed = options.first if options.count > 0 else (seeds[0] if seeds else 1)
    phases = [(seed, at == checked, SIMULATED) for at, seed in enumerate(seeds)]
    phases.append((cold_seed, False, COLD_BASE))
    if not options.no_searches:
        phases.append((None, False, SEARCHES))
    if shard is not None:
        index, total = shard
        phases = phases[index - 1::total]
        ran_seeds = [seed for seed, _, sel in phases if sel is SIMULATED]
    else:
        ran_seeds = seeds
    for seed, is_checked, selection in phases:
        report = run(seed, args, is_checked, selection)
        if report is None:
            continue
        failed = failures(report, seed, listed, is_checked)
        if not failed:
            where = "the rule searches" if seed is None else f"seed {seed}"
            sys.exit(f"madsim: {where}: tests failed, but the JUnit report names none")
        for failure in failed:
            print(f"madsim: {failure}", file=sys.stderr)
            if failure.known:
                annotate("warning", f"madsim: known, board {failure.known.board}", str(failure))
            else:
                annotate("error", "madsim: a new failure", str(failure))
        found += failed
    lines, passed = summary(ran_seeds, found)
    print("\n".join(lines), file=sys.stderr)
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
