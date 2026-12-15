#!/usr/bin/env python3
# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.
"""The full-stack simulation over its seeds (scripts/test.sh's madsim part, board 2912): builds the
simulated crates' `madsim_test` targets via Bazel (`--config=madsim`: host glibc + lld on Linux,
native on macOS), then runs each test in an isolated subprocess per seed: the
regression seeds first (crates/cladefs/tests/madsim-seeds, TASK-685.8), then COUNT fresh ones from
FIRST. The first fresh seed runs twice, its runs compared (`MADSIM_TEST_CHECK_DETERMINISM`): a
seed that does not replay is a failure as any other, as a simulation whose seed doesn't decide it
finds nothing it can show again (board 7583). Then `cold_base::*` once, and the rule searches,
`*_needs_*`, once: each runs its own seeds (board 14565).

Every seed runs, whatever an earlier one found, all its tests. A failure
crates/cladefs/tests/madsim-known lists, an open bug's, by its test and the start of its panic's
message, is said as known, with its board task, and passes the run: the simulation stays in CI
while the bugs it found are worked on. A rule search's failure is held to the list as a seed's is
(board 16476). Any other fails the run: another test's, another panic's, a hang, a crash. Each is
said with the command that replays it.

CLADEFS_MADSIM_BUILD_ONLY=DIR builds the binaries, copies them into DIR and runs nothing;
CLADEFS_MADSIM_PREBUILT=DIR runs DIR's, building nothing: so that a night's shards, each a job,
run one build's binaries rather than each building them again (Nightly, board 17468).

Usage: scripts/madsim-seeds.py --first FIRST --count COUNT [OPTIONS]
"""

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import threading

ROOT = Path(__file__).resolve().parent.parent
REGRESSIONS = ROOT / "crates" / "cladefs" / "tests" / "madsim-seeds"
KNOWN = ROOT / "crates" / "cladefs" / "tests" / "madsim-known"

# The simulated crates' Bazel test targets and their canonical binary names (matching
# crates/cladefs/tests/madsim-known).
TARGETS = (
    ("node_local::madsim", "//crates/node_local:madsim_test"),
    ("host_fs::madsim", "//crates/host_fs:madsim_test"),
    ("bucket_cell::madsim", "//crates/bucket_cell:madsim_test"),
    ("local_cell::madsim", "//crates/local_cell:madsim_test"),
    ("cladefs::madsim", "//crates/cladefs:madsim_test"),
)

# Phase test-name selectors: deterministic `cold_base::*` scenarios run once, `*_needs_*` rule
# searches run their own seeds once, and every other test runs for each seed.
SIMULATED = "simulated"
COLD_BASE = "cold_base"
SEARCHES = "searches"

# Flags that select a subset of tests or stop a run early are refused: each phase selects its own
# tests and every one must run (reviews 747, 749, 750).
REFUSED = ("--fail-fast", "--ff", "--max-fail", "--no-run", "-E", "--filterset", "--filter-expr",
           "--partition", "--run-ignored", "--ignore-default-filter", "--")

# The test binary madsim-known's tests are of.
BINARY = "cladefs::madsim"
# Per-test timeouts matching .config/nextest.toml's `[profile.madsim]` (5 min for regular seed
# tests; 60 min for `*_needs_*` rule searches, which run up to 2,000 seeds of up to 120 s each).
TEST_TIMEOUT_SECS = 300
SEARCH_TIMEOUT_SECS = 3600


def default_bazel_config():
    """Returns the Bazel `--config` for madsim (overrideable via CLADEFS_MADSIM_BAZEL_CONFIG)."""
    return os.environ.get("CLADEFS_MADSIM_BAZEL_CONFIG") or "madsim"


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
    panicked, else what the runner says of it (a hang ended, a crash); and the bug it is, if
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


def build_binaries(config):
    """Builds all madsim_test targets once via Bazel and returns `[(binary_name, Path)]`."""
    labels = [label for _, label in TARGETS]
    build_cmd = ["bazel", "build", f"--config={config}", *labels]
    status = subprocess.run(build_cmd, cwd=ROOT).returncode
    if status != 0:
        sys.exit(f"madsim: bazel build --config={config} failed ({status})")

    query_expr = "set(" + " ".join(labels) + ")"
    cquery_cmd = [
        "bazel", "cquery", f"--config={config}",
        "--output=starlark",
        "--starlark:expr=str(target.label) + '\\t' + target.files_to_run.executable.path",
        query_expr,
    ]
    queried = subprocess.run(cquery_cmd, cwd=ROOT, capture_output=True, text=True)
    if queried.returncode != 0:
        sys.stderr.write(queried.stderr)
        sys.exit(f"madsim: bazel cquery --config={config} failed ({queried.returncode})")

    by_label = {}
    for line in queried.stdout.splitlines():
        if "\t" not in line:
            continue
        raw_label, raw_path = line.split("\t", 1)
        # Normalize `@@//crates/...` or `@//crates/...` to `//crates/...`.
        norm_label = re.sub(r"^@+", "", raw_label.strip())
        path = Path(raw_path.strip())
        if not path.is_absolute():
            path = ROOT / path
        by_label[norm_label] = path

    built = []
    for binary_name, label in TARGETS:
        path = by_label.get(label)
        if path is None or not path.exists():
            sys.exit(f"madsim: bazel cquery did not resolve executable for {label}")
        built.append((binary_name, path))
    return built


def binary_file(binary_name):
    """The file a prebuilt directory holds `binary_name`'s binary in (cladefs::madsim's in
    cladefs_madsim_test)."""
    return binary_name.replace("::", "_") + "_test"


def copy_binaries(binaries, directory):
    """Copies `binaries` (`[(binary_name, Path)]`) into `directory`, as `prebuilt` finds them."""
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    for binary_name, path in binaries:
        shutil.copy2(path, directory / binary_file(binary_name))


def prebuilt(directory):
    """The binaries `copy_binaries` left in `directory`, `[(binary_name, Path)]`: every target's,
    or the run ends saying which it lacks."""
    found = []
    for binary_name, _ in TARGETS:
        path = Path(directory) / binary_file(binary_name)
        if not os.access(path, os.X_OK):
            sys.exit(f"madsim: {path}: no {binary_name} binary (CLADEFS_MADSIM_BUILD_ONLY makes them)")
        found.append((binary_name, path.resolve()))
    return found


def list_tests(binaries):
    """Lists runnable (non-ignored) libtest cases across all built madsim test binaries."""
    discovered = []
    for binary_name, path in binaries:
        proc = subprocess.run([str(path), "--list", "--format", "terse"],
                              cwd=ROOT, capture_output=True, text=True)
        if proc.returncode != 0:
            sys.stderr.write(proc.stderr)
            sys.exit(f"madsim: failed to list tests in {binary_name} ({path}): exit {proc.returncode}")
        for line in proc.stdout.splitlines():
            if line.endswith(": test"):
                discovered.append((binary_name, path, line[:-len(": test")]))
    return discovered


def select_tests(discovered, selection):
    """Filters `discovered` tests for `SIMULATED`, `COLD_BASE`, or `SEARCHES`."""
    if selection == SIMULATED:
        return [item for item in discovered
                if "_needs_" not in item[2] and not item[2].startswith("cold_base::")]
    if selection == COLD_BASE:
        return [item for item in discovered if item[2].startswith("cold_base::")]
    if selection == SEARCHES:
        return [item for item in discovered if "_needs_" in item[2]]
    raise ValueError(f"unknown selection: {selection!r}")


def classify_failure(seed, binary_name, test_name, output, returncode, timed_out, timeout_secs,
                     listed, checked=False):
    """Turns a failed test subprocess result into a `Failure` classified against `listed`."""
    panic = panic_of(output)
    if panic is not None:
        message = panic
    elif timed_out:
        message = f"test timed out after {timeout_secs}s"
    elif returncode < 0:
        message = f"terminated by signal {-returncode}"
    else:
        message = f"exited with status {returncode}"
    bug = None
    if panic is not None and binary_name == BINARY:
        bug = next((entry for entry in listed if entry.matches(test_name, panic)), None)
    return Failure(seed, binary_name, test_name, message, bug, checked)


def phase_env(seed, checked):
    """Builds the subprocess environment for a seed or rule-search phase."""
    env = dict(os.environ)
    env.setdefault("CLADEFSD_HEADROOM", "0")
    env.setdefault("CLADEFSD_PEER_TLS", "crates/cladefs/tests/peer-tls")
    if seed is None:
        # A rule search draws its own seeds, none inherited from the caller's environment.
        env.pop("MADSIM_TEST_SEED", None)
        env.pop("MADSIM_TEST_CHECK_DETERMINISM", None)
    else:
        env["MADSIM_TEST_SEED"] = str(seed)
    if checked:
        env["MADSIM_TEST_CHECK_DETERMINISM"] = "1"
    return env


def _kill_process_group(proc):
    """Kills a test subprocess's entire POSIX process group so re-exec'd seed children never leak."""
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    except PermissionError:
        try:
            proc.kill()
        except ProcessLookupError:
            pass


def run_phase(tests, seed, listed, checked=False, jobs=None, timeout_secs=TEST_TIMEOUT_SECS,
              active_procs=None, active_lock=None, stop_event=None):
    """Runs every `(binary_name, path, test_name)` in its own process group and returns all
    `Failure`s found (never stopping early unless `stop_event` is set by a signal)."""
    if not tests:
        return []
    env = phase_env(seed, checked)
    workers = max(1, jobs if jobs is not None else (os.cpu_count() or 4))
    procs = active_procs if active_procs is not None else set()
    lock = active_lock if active_lock is not None else threading.Lock()
    stopped = stop_event if stop_event is not None else threading.Event()

    def run_one(item):
        binary_name, path, test_name = item
        if stopped.is_set():
            return binary_name, test_name, 0, "", False
        proc = subprocess.Popen(
            [str(path), "--exact", "--nocapture", test_name],
            cwd=ROOT,
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            start_new_session=True,
        )
        with lock:
            procs.add(proc)
            cancel_now = stopped.is_set()
        if cancel_now:
            _kill_process_group(proc)
        try:
            try:
                out, _ = proc.communicate(timeout=timeout_secs)
                return binary_name, test_name, proc.returncode, out or "", False
            except subprocess.TimeoutExpired:
                _kill_process_group(proc)
                try:
                    out, _ = proc.communicate(timeout=10)
                except subprocess.TimeoutExpired:
                    out = ""
                return binary_name, test_name, -1, out or "", True
        finally:
            with lock:
                procs.discard(proc)

    failed = []
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = [pool.submit(run_one, item) for item in tests]
        for fut in as_completed(futures):
            binary_name, test_name, rc, output, timed_out = fut.result()
            if stopped.is_set():
                continue
            if timed_out or rc != 0:
                failed.append(
                    classify_failure(
                        seed, binary_name, test_name, output, rc, timed_out, timeout_secs,
                        listed, checked,
                    )
                )
    failed.sort(key=lambda f: (f.binary, f.test))
    return failed


def refused(args):
    """Returns `(arg, reason)` for the first leftover argument in `args`, or `None`.

    Flags in [`REFUSED`], `-E*`, and positional words are refused because each phase selects its
    own tests and every one must run; any other unrecognized flag (except `--no-fail-fast`) is
    rejected as an unrecognized option rather than silently dropped.
    """
    for arg in args:
        if arg == "--no-fail-fast":
            continue
        if not arg.startswith("-") or arg.startswith("-E") or any(
                arg == flag or arg.startswith(f"{flag}=") for flag in REFUSED):
            return (arg, "each phase selects its own tests and every one must run; "
                         "run bazel test directly for fewer")
    for arg in args:
        if arg == "--no-fail-fast":
            continue
        return (arg, "unrecognized option (madsim-seeds.py accepts --jobs, --timeout, "
                     "--search-timeout, --shard, --no-searches, --no-fail-fast)")
    return None


def annotate(level, title, message):
    """`message` as a GitHub Actions annotation, in a workflow's run."""
    if os.environ.get("GITHUB_ACTIONS") == "true":
        message = message.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
        print(f"::{level} title={title}::{message}")


def step_summary(lines):
    """`lines` in the workflow's run's summary ($GITHUB_STEP_SUMMARY), GitHub's or hotbed's, where
    what a night's soak found is read: its log alone said it before board 17468."""
    if path := os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(path, "a", encoding="utf-8") as out:
            out.write("### madsim\n```\n" + "\n".join(lines) + "\n```\n")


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
    parser.add_argument("--config", help="Bazel --config override (default: madsim)")
    parser.add_argument("-j", "--jobs", type=int,
                        default=int(os.environ.get("CLADEFS_MADSIM_JOBS") or (os.cpu_count() or 4)),
                        help="parallel test subprocesses per phase")
    parser.add_argument("--timeout", type=int, default=TEST_TIMEOUT_SECS,
                        help="per-test timeout in seconds for seed and cold_base phases")
    parser.add_argument("--search-timeout", type=int, default=SEARCH_TIMEOUT_SECS,
                        help="per-test timeout in seconds for `*_needs_*` rule searches")
    parser.add_argument("--no-fail-fast", action="store_true",
                        help="accepted for compatibility (every phase always runs all tests)")
    options, args = parser.parse_known_args(argv)
    shard = None
    if options.shard is not None:
        try:
            shard = parse_shard(options.shard)
        except ValueError as err:
            sys.exit(f"madsim: {err}")
    if (rejected := refused(args)) is not None:
        arg, reason = rejected
        sys.exit(f"madsim: {arg}: {reason}")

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

    cold_seed = options.first if options.count > 0 else (seeds[0] if seeds else 1)
    phases = [(seed, at == checked, SIMULATED) for at, seed in enumerate(seeds)]
    phases.append((cold_seed, False, COLD_BASE))
    if not options.no_searches:
        phases.append((None, False, SEARCHES))
    if shard is not None:
        index, total = shard
        phases = phases[index - 1::total]
        ran_seeds = [seed for seed, _, sel in phases if sel == SIMULATED]
    else:
        ran_seeds = seeds

    config = options.config or default_bazel_config()
    build_only = os.environ.get("CLADEFS_MADSIM_BUILD_ONLY")
    from_dir = os.environ.get("CLADEFS_MADSIM_PREBUILT")
    if build_only and from_dir:
        sys.exit("madsim: CLADEFS_MADSIM_BUILD_ONLY and CLADEFS_MADSIM_PREBUILT: one or the other")
    if build_only:
        copy_binaries(build_binaries(config), build_only)
        print(f"madsim: built into {build_only}", file=sys.stderr)
        return 0
    binaries = prebuilt(from_dir) if from_dir else build_binaries(config)
    discovered = list_tests(binaries)
    by_selection = {
        SIMULATED: select_tests(discovered, SIMULATED),
        COLD_BASE: select_tests(discovered, COLD_BASE),
        SEARCHES: select_tests(discovered, SEARCHES),
    }

    active_procs = set()
    active_lock = threading.Lock()
    stop_event = threading.Event()
    interrupted_sig = []

    def _handle_signal(signum, _frame):
        if not interrupted_sig:
            interrupted_sig.append(signum)
        stop_event.set()
        with active_lock:
            for proc in list(active_procs):
                _kill_process_group(proc)

    prev_handlers = {}
    if threading.current_thread() is threading.main_thread():
        for sig in (signal.SIGINT, signal.SIGTERM):
            prev_handlers[sig] = signal.signal(sig, _handle_signal)

    found = []
    try:
        for seed, is_checked, selection in phases:
            if stop_event.is_set():
                break
            tests = by_selection[selection]
            phase_timeout = options.search_timeout if selection == SEARCHES else options.timeout
            failed = run_phase(tests, seed, listed, checked=is_checked, jobs=options.jobs,
                               timeout_secs=phase_timeout, active_procs=active_procs,
                               active_lock=active_lock, stop_event=stop_event)
            if stop_event.is_set():
                break
            where = "rule searches" if seed is None else (
                f"cold_base (seed {seed})" if selection == COLD_BASE else f"seed {seed}"
            )
            print(f"madsim: {where}: {len(tests) - len(failed)}/{len(tests)} passed", file=sys.stderr)
            for failure in failed:
                print(f"madsim: {failure}", file=sys.stderr)
                if failure.known:
                    annotate("warning", f"madsim: known, board {failure.known.board}", str(failure))
                else:
                    annotate("error", "madsim: a new failure", str(failure))
            found += failed
    finally:
        for sig, handler in prev_handlers.items():
            signal.signal(sig, handler)
    if interrupted_sig:
        return 128 + interrupted_sig[0]
    lines, passed = summary(ran_seeds, found)
    print("\n".join(lines), file=sys.stderr)
    step_summary(lines)
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
