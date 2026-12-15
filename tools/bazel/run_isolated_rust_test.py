#!/usr/bin/env python3
# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.
"""Runs each Rust libtest case in its own subprocess with Bazel sharding support.

Matches cargo-nextest's per-test process isolation for crates whose unit tests
mutate process-wide state (log::set_logger, panic hooks, global fault settings,
or allocation caps) and advertises Bazel TEST_SHARD_STATUS_FILE support.

When CLADEFS_UNIT_PROFILE=1, also applies .config/nextest.toml's [profile.unit]
default-filter and slow-timeout per test so Bazel's `unit` part stays in parity
with `cargo nextest run --profile unit`.
"""

from concurrent.futures import ThreadPoolExecutor, as_completed
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import threading
from typing import Callable


def _parse_duration_secs(raw: str) -> float:
    m = re.fullmatch(r"(\d+)([smh])", raw.strip())
    if not m:
        raise ValueError(f"unsupported nextest duration: {raw!r}")
    val = int(m.group(1))
    unit = m.group(2)
    return val * {"s": 1, "m": 60, "h": 3600}[unit]


def _extract_profile_unit(toml_text: str) -> tuple[str, float]:
    """Return (default_filter, timeout_secs) from [profile.unit] in nextest.toml."""
    section_m = re.search(
        r"^\[profile\.unit\]\s*\n(.*?)(?=^\[|\Z)",
        toml_text,
        re.MULTILINE | re.DOTALL,
    )
    if not section_m:
        raise ValueError("missing [profile.unit] section in nextest.toml")
    body = section_m.group(1)

    filter_m = re.search(r'default-filter\s*=\s*"""(.*?)"""', body, re.DOTALL)
    if not filter_m:
        raise ValueError("missing default-filter in [profile.unit]")
    default_filter = filter_m.group(1)

    timeout_m = re.search(
        r'slow-timeout\s*=\s*\{[^}]*period\s*=\s*"([^"]+)"[^}]*terminate-after\s*=\s*(\d+)',
        body,
    )
    if not timeout_m:
        raise ValueError("missing slow-timeout in [profile.unit]")
    timeout_secs = _parse_duration_secs(timeout_m.group(1)) * int(timeout_m.group(2))
    return default_filter, timeout_secs


def _tokenize_filter(expr: str) -> list[tuple[str, str]]:
    tokens: list[tuple[str, str]] = []
    i = 0
    n = len(expr)
    while i < n:
        ch = expr[i]
        if ch.isspace():
            i += 1
        elif ch in "()|&=":
            tokens.append((ch, ch))
            i += 1
        elif ch == "/":
            j = i + 1
            while j < n:
                if expr[j] == "\\" and j + 1 < n:
                    j += 2
                elif expr[j] == "/":
                    break
                else:
                    j += 1
            if j >= n:
                raise ValueError(f"unterminated regex in nextest filter at {i}")
            tokens.append(("REGEX", expr[i + 1 : j]))
            i = j + 1
        elif re.match(r"[A-Za-z0-9_:-]", ch):
            j = i + 1
            while j < n and re.match(r"[A-Za-z0-9_:-]", expr[j]):
                j += 1
            word = expr[i:j]
            tokens.append(("NOT" if word == "not" else "IDENT", word))
            i = j
        else:
            raise ValueError(f"unexpected character {ch!r} in nextest filter at {i}")
    return tokens


Predicate = Callable[[str, str, str], bool]


def compile_nextest_filter(expr: str) -> Predicate:
    """Compile a nextest filterset expression into a (pkg, binary_id, test_name) predicate."""
    tokens = _tokenize_filter(expr)
    pos = 0

    def peek() -> tuple[str, str] | None:
        return tokens[pos] if pos < len(tokens) else None

    def take(expected_kind: str | None = None) -> tuple[str, str]:
        nonlocal pos
        if pos >= len(tokens):
            raise ValueError(f"unexpected end of nextest filter (expected {expected_kind})")
        tok = tokens[pos]
        if expected_kind is not None and tok[0] != expected_kind:
            raise ValueError(f"expected {expected_kind}, got {tok} in nextest filter")
        pos += 1
        return tok

    def parse_or() -> Predicate:
        left = parse_and()
        while (t := peek()) is not None and t[0] == "|":
            take("|")
            right = parse_and()
            prev_left, prev_right = left, right
            left = lambda pkg, bid, name, a=prev_left, b=prev_right: a(pkg, bid, name) or b(pkg, bid, name)
        return left

    def parse_and() -> Predicate:
        left = parse_not()
        while (t := peek()) is not None and t[0] == "&":
            take("&")
            right = parse_not()
            prev_left, prev_right = left, right
            left = lambda pkg, bid, name, a=prev_left, b=prev_right: a(pkg, bid, name) and b(pkg, bid, name)
        return left

    def parse_not() -> Predicate:
        t = peek()
        if t is not None and t[0] == "NOT":
            take("NOT")
            inner = parse_not()
            return lambda pkg, bid, name, fn=inner: not fn(pkg, bid, name)
        if t is not None and t[0] == "(":
            take("(")
            inner = parse_or()
            take(")")
            return inner
        return parse_atom()

    def parse_atom() -> Predicate:
        _, kind = take("IDENT")
        take("(")
        if kind == "package":
            _, pkg_target = take("IDENT")
            take(")")
            return lambda pkg, _bid, _name, p=pkg_target: pkg == p
        if kind == "binary_id":
            _, bid_target = take("IDENT")
            take(")")
            return lambda _pkg, bid, _name, b=bid_target: bid == b
        if kind == "test":
            nxt = peek()
            if nxt is not None and nxt[0] == "=":
                take("=")
                _, exact = take("IDENT")
                take(")")
                return lambda _pkg, _bid, name, ex=exact: name == ex
            if nxt is not None and nxt[0] == "REGEX":
                _, pat = take("REGEX")
                take(")")
                compiled = re.compile(pat)
                return lambda _pkg, _bid, name, rx=compiled: rx.search(name) is not None
            raise ValueError(f"unsupported test() matcher {nxt} in nextest filter")
        raise ValueError(f"unsupported predicate {kind!r} in nextest filter")

    pred = parse_or()
    if pos != len(tokens):
        raise ValueError(f"trailing tokens in nextest filter: {tokens[pos:]}")
    return pred


def load_unit_profile(toml_path: Path) -> tuple[Predicate, float]:
    default_filter, timeout_secs = _extract_profile_unit(toml_path.read_text(encoding="utf-8"))
    return compile_nextest_filter(default_filter), timeout_secs


def _resolve_nextest_toml() -> Path:
    explicit = os.environ.get("CLADEFS_NEXTEST_TOML")
    if explicit:
        return Path(explicit)
    local = Path(".config/nextest.toml")
    if local.is_file():
        return local
    return Path(__file__).resolve().parents[2] / ".config" / "nextest.toml"


def _kill_pgid(pid: int) -> None:
    try:
        os.killpg(pid, signal.SIGKILL)
    except ProcessLookupError:
        pass


def missing_schedules(registry: Path, target: str, names: list[str]) -> list[str]:
    """Check the linked schedules before optional user filters or sharding."""
    missing = []
    registered = False
    for line in registry.read_text().splitlines():
        fields = line.split("#", 1)[0].split()
        if fields[:2] != ["shuttle", target]:
            continue
        registered = True
        _, _, _, case, *only = fields
        # A schedule the map says is built on one OS alone is absent from the others' binaries.
        if only and only != [sys.platform]:
            continue
        if not any(name.endswith("shuttle_tests::" + case) for name in names):
            missing.append(case)
    return missing if registered else ["no registered schedules"]


def main() -> int:
    if len(sys.argv) < 2:
        print("usage: run_isolated_rust_test.py <test-binary> [libtest-args...]", file=sys.stderr)
        return 2

    binary = sys.argv[1]
    extra_args = sys.argv[2:]

    shard_status = os.environ.get("TEST_SHARD_STATUS_FILE")
    if shard_status:
        with open(shard_status, "wb"):
            pass

    list_cmd = [binary, "--list", "--format", "terse", *extra_args]
    listed = subprocess.run(list_cmd, capture_output=True, text=True, check=False)
    if listed.returncode != 0:
        sys.stderr.write(listed.stderr)
        sys.stdout.write(listed.stdout)
        return listed.returncode

    tests = []
    for line in listed.stdout.splitlines():
        if line.endswith(": test"):
            tests.append(line[: -len(": test")])

    if registry := os.environ.get("CLADEFS_SHUTTLE_MAP"):
        target = os.environ["TEST_TARGET"].lstrip("@")
        schedules = tests
        if len(extra_args) > 1:
            # An explicit --test_arg can intentionally select a subset of the binary.
            all_cases = subprocess.check_output(
                [binary, "--list", "--format", "terse", extra_args[0]], text=True)
            schedules = [line.removesuffix(": test") for line in all_cases.splitlines()
                         if line.endswith(": test")]
        missing = missing_schedules(Path(registry), target, schedules)
        if not schedules or missing:
            print(f"{target}: missing Shuttle schedules: {missing or 'all'}", file=sys.stderr)
            return 1

    if os.environ.get("CLADEFS_SKIP_FUSE") == "1":
        tests = [t for t in tests if not t.startswith("fuse::")]

    per_test_timeout: float | None = None
    if os.environ.get("CLADEFS_UNIT_PROFILE") == "1":
        pkg = os.environ.get("CLADEFS_TEST_PACKAGE", "")
        bin_name = os.environ.get("CLADEFS_TEST_BINARY", "")
        if not pkg:
            print(
                "run_isolated_rust_test.py: CLADEFS_UNIT_PROFILE=1 requires CLADEFS_TEST_PACKAGE",
                file=sys.stderr,
            )
            return 2
        binary_id = f"{pkg}::{bin_name}" if bin_name else ""
        toml_path = _resolve_nextest_toml()
        if not toml_path.is_file():
            print(
                f"run_isolated_rust_test.py: CLADEFS_UNIT_PROFILE=1 requires {toml_path}",
                file=sys.stderr,
            )
            return 2
        unit_pred, per_test_timeout = load_unit_profile(toml_path)
        tests = [t for t in tests if unit_pred(pkg, binary_id, t)]

    test_filter = os.environ.get("TESTBRIDGE_TEST_ONLY")
    if test_filter:
        pattern = re.compile(test_filter)
        tests = [t for t in tests if pattern.search(t)]

    total_shards = int(os.environ.get("TEST_TOTAL_SHARDS", "1"))
    shard_index = int(os.environ.get("TEST_SHARD_INDEX", "0"))
    selected = [t for i, t in enumerate(tests) if i % total_shards == shard_index]

    workers = max(1, int(os.environ.get("CLADEFS_ISOLATED_JOBS", "4")))
    nocapture = os.environ.get("CLADEFS_ISOLATED_NOCAPTURE") == "1"
    test_nice = os.environ.get("CLADEFS_TEST_NICE", "").strip()
    nice_prefix = ["nice", "-n", test_nice] if test_nice else []
    failures: list[tuple[str, int, str, str]] = []
    passed = 0

    lock = threading.Lock()
    active_pids: set[int] = set()
    stop_signal: list[int] = []

    def handle_signal(signum: int, _frame: object) -> None:
        stop_signal.append(signum)
        for pid in list(active_pids):
            _kill_pgid(pid)

    prev_int = signal.signal(signal.SIGINT, handle_signal)
    prev_term = signal.signal(signal.SIGTERM, handle_signal)

    def run_one(name: str) -> tuple[str, int, str, str]:
        if stop_signal:
            return name, 128 + stop_signal[0], "", "interrupted\n"
        proc = subprocess.Popen(
            [*nice_prefix, binary, "--exact", "--nocapture", name],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            start_new_session=True,
        )
        with lock:
            active_pids.add(proc.pid)
        if stop_signal:
            _kill_pgid(proc.pid)
        try:
            out, err = proc.communicate(timeout=per_test_timeout)
            return name, proc.returncode, out, err
        except subprocess.TimeoutExpired:
            _kill_pgid(proc.pid)
            out, err = proc.communicate()
            return (
                name,
                -1,
                out,
                f"TIMEOUT: exceeded [profile.unit] slow-timeout ({int(per_test_timeout or 0)}s)\n{err}",
            )
        finally:
            with lock:
                active_pids.discard(proc.pid)

    try:
        with ThreadPoolExecutor(max_workers=workers) as pool:
            futures = [pool.submit(run_one, name) for name in selected]
            for fut in as_completed(futures):
                name, rc, out, err = fut.result()
                if rc == 0:
                    passed += 1
                    if nocapture:
                        if out:
                            sys.stdout.write(out)
                            sys.stdout.flush()
                        if err:
                            sys.stderr.write(err)
                            sys.stderr.flush()
                else:
                    failures.append((name, rc, out, err))
    finally:
        signal.signal(signal.SIGINT, prev_int)
        signal.signal(signal.SIGTERM, prev_term)

    if stop_signal:
        return 128 + stop_signal[0]

    for name, rc, out, err in sorted(failures):
        print(f"FAIL {name} (exit {rc}):", file=sys.stderr)
        if out:
            sys.stderr.write(out)
        if err:
            sys.stderr.write(err)

    print(
        f"shard {shard_index + 1}/{total_shards}: "
        f"{passed} passed, {len(failures)} failed (of {len(selected)} tests)"
    )
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
