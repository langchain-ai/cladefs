#!/usr/bin/env python3
# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.
"""Discover and run workspace `proptest!` tests at nightly case counts via Bazel.

Scans `crates/*/src/**/*.rs` and `crates/*/tests/**/*.rs` for both block-form `proptest! { ... }`
macros and inline `proptest!(...)` invocations inside `#[test]` functions, resolves each crate's
Bazel Rust test target (`_bin` when `isolated = True` or `hvf_entitlement = True`), builds the
discovered targets once, and runs only the matched property tests in parallel with
`PROPTEST_CASES`, `PROPTEST_RNG_SEED`, and `PROPTEST_DISABLE_FAILURE_PERSISTENCE=1`.
"""

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import threading
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parent.parent

# Tests that have their own dedicated hunter jobs in `.github/workflows/hunt.yml`.
EXCLUDED_TESTS = frozenset({
    "a_compromised_vm_process_harms_no_tenant_beside_it",
})

# Matches `proptest!` macro invocations followed by `{` or `(`.
PROPTEST_MACRO_RE = re.compile(r"\bproptest!\s*([{(])")
# Matches `#[test]` (or `#[tokio::test...]`) attributes followed by optional attributes/vis and `fn NAME`.
TEST_FN_RE = re.compile(
    r"#\[(?:[a-zA-Z0-9_]+::)*test(?:\([^)]*\))?\]"
    r"(?:\s*#\[[^\]]*\])*"
    r"\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?(?:unsafe\s+)?fn\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*[<(]"
)
RULE_START_RE = re.compile(r"\b(?:cladefs_)?rust_test\s*\(")
ATTR_NAME_RE = re.compile(r'\bname\s*=\s*"([^"]+)"')
ATTR_ISOLATED_RE = re.compile(r"\b(?:isolated|hvf_entitlement)\s*=\s*True\b")
ATTR_SRCS_ASSIGN_RE = re.compile(r"\bsrcs\s*=")
GLOB_CALL_RE = re.compile(r"\bglob\s*\(")
STRING_LIT_RE = re.compile(r'"([^"]+)"')
UNEXPANDED_MAKE_VAR_RE = re.compile(r"\$\([^)]+\)")
LIBTEST_RESULT_RE = re.compile(
    r"^test result:\s+(\w+)\.\s+(\d+)\s+passed;\s+(\d+)\s+failed;\s+(\d+)\s+ignored;",
    re.MULTILINE,
)


def strip_rust_comments_and_strings(text: str) -> str:
    """Replace Rust comments and string/char literals with spaces, preserving newlines and offsets.

    Keeping byte/char lengths identical avoids false matches on `proptest!` or `{}` inside
    doc comments, line comments, block comments, or string literals while keeping character
    indices aligned with `text`.
    """
    out = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""

        # Line comment: // ... \n
        if ch == "/" and nxt == "/":
            while i < n and text[i] != "\n":
                out.append(" ")
                i += 1
            continue

        # Nested block comment: /* ... */
        if ch == "/" and nxt == "*":
            depth = 1
            out.append("  ")
            i += 2
            while i < n and depth > 0:
                if i + 1 < n and text[i] == "/" and text[i + 1] == "*":
                    depth += 1
                    out.append("  ")
                    i += 2
                elif i + 1 < n and text[i] == "*" and text[i + 1] == "/":
                    depth -= 1
                    out.append("  ")
                    i += 2
                else:
                    out.append("\n" if text[i] == "\n" else " ")
                    i += 1
            continue

        # Raw string literal: r###"..."### or br###"..."###
        if ch == "r" or (ch == "b" and nxt == "r"):
            start = i
            j = i + (2 if ch == "b" else 1)
            hashes = 0
            while j < n and text[j] == "#":
                hashes += 1
                j += 1
            if j < n and text[j] == '"':
                prev = text[start - 1] if start > 0 else ""
                if not (prev.isalnum() or prev == "_"):
                    out.append(" " * (j - start + 1))
                    i = j + 1
                    closing = '"' + "#" * hashes
                    while i < n:
                        if text.startswith(closing, i):
                            out.append(" " * len(closing))
                            i += len(closing)
                            break
                        out.append("\n" if text[i] == "\n" else " ")
                        i += 1
                    continue

        # Standard string literal: "..." or b"..."
        if ch == '"' or (ch == "b" and nxt == '"'):
            if ch == "b":
                out.append("  ")
                i += 2
            else:
                out.append(" ")
                i += 1
            while i < n:
                c = text[i]
                if c == "\\" and i + 1 < n:
                    out.append("\n" if text[i + 1] == "\n" else "  ")
                    i += 2
                elif c == '"':
                    out.append(" ")
                    i += 1
                    break
                else:
                    out.append("\n" if c == "\n" else " ")
                    i += 1
            continue

        # Byte / char literal like '{' or '\n' (avoid tripping on lifetimes like `'a`).
        if ch == "'" or (ch == "b" and nxt == "'"):
            start = i
            j = i + (2 if ch == "b" else 1)
            if j < n and text[j] == "\\":
                k = j + 2
                while k < n and text[k] not in ("'", "\n") and k - j <= 10:
                    k += 1
                if k < n and text[k] == "'":
                    out.append(" " * (k - start + 1))
                    i = k + 1
                    continue
            elif j + 1 < n and text[j] != "'" and text[j] != "\n" and text[j + 1] == "'":
                out.append(" " * (j + 2 - start))
                i = j + 2
                continue

        out.append(ch)
        i += 1
    return "".join(out)


def find_matching_delim(text: str, open_pos: int, open_ch: str, close_ch: str) -> int:
    """Return the index of the matching closing delimiter, or len(text) if unterminated."""
    depth = 0
    i = open_pos
    n = len(text)
    while i < n:
        c = text[i]
        if c == open_ch:
            depth += 1
        elif c == close_ch:
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return n


def extract_proptest_fns(source: str) -> list[str]:
    """Return every Rust test function name driven by `proptest!` in `source` (preserving duplicates)."""
    cleaned = strip_rust_comments_and_strings(source)
    if "proptest!" not in cleaned:
        return []

    found: list[str] = []

    # 1. Block-form `proptest! { #[test] fn foo(...) { ... } ... }`.
    block_spans: list[tuple[int, int]] = []
    for match in PROPTEST_MACRO_RE.finditer(cleaned):
        delim = match.group(1)
        if delim != "{":
            continue
        open_pos = match.end() - 1
        close_pos = find_matching_delim(cleaned, open_pos, "{", "}")
        block_spans.append((open_pos, close_pos))
        body = cleaned[open_pos + 1 : close_pos]
        for fn_match in TEST_FN_RE.finditer(body):
            found.append(fn_match.group(1))

    # 2. Inline `proptest!(...)` inside an enclosing `#[test] fn foo(...) { ... }`.
    inline_positions = [
        m.start() for m in PROPTEST_MACRO_RE.finditer(cleaned) if m.group(1) == "("
    ]
    if inline_positions:
        for fn_match in TEST_FN_RE.finditer(cleaned):
            fn_start = fn_match.start()
            if any(start <= fn_start <= end for start, end in block_spans):
                continue
            brace_pos = cleaned.find("{", fn_match.end())
            if brace_pos == -1:
                continue
            fn_end = find_matching_delim(cleaned, brace_pos, "{", "}")
            if any(brace_pos < pos < fn_end for pos in inline_positions):
                found.append(fn_match.group(1))

    return sorted(fn for fn in found if fn not in EXCLUDED_TESTS)


def _scan_starlark(text: str, blank_strings: bool) -> str:
    """Replace Starlark `#` comments (and optionally quoted strings) with spaces, keeping offsets."""
    out = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == "#":
            while i < n and text[i] != "\n":
                out.append(" ")
                i += 1
            continue
        if ch in ('"', "'"):
            quote = ch
            triple = text[i : i + 3] == quote * 3
            delim = quote * 3 if triple else quote
            out.append(" " * len(delim) if blank_strings else delim)
            i += len(delim)
            while i < n:
                if not triple and text[i] == "\\" and i + 1 < n:
                    if blank_strings:
                        out.append("\n" if text[i + 1] == "\n" else "  ")
                    else:
                        out.append(text[i : i + 2])
                    i += 2
                elif text.startswith(delim, i):
                    out.append(" " * len(delim) if blank_strings else delim)
                    i += len(delim)
                    break
                else:
                    if blank_strings:
                        out.append("\n" if text[i] == "\n" else " ")
                    else:
                        out.append(text[i])
                    i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _split_top_level_args(code: str, no_strings: str) -> list[tuple[int, int]]:
    """Split a Starlark call body into `(start, end)` spans of top-level comma-separated args."""
    spans: list[tuple[int, int]] = []
    depth = 0
    start = 0
    for idx, ch in enumerate(no_strings):
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif ch == "," and depth == 0:
            spans.append((start, idx))
            start = idx + 1
    if start < len(code):
        spans.append((start, len(code)))
    return spans


def _parse_srcs_expr(
    expr: str, expr_no_strings: str
) -> tuple[list[str], list[tuple[list[str], list[str]]]]:
    """Extract literal paths and `(includes, excludes)` glob pairs from a `srcs = ...` expr."""
    literals: list[str] = []
    globs: list[tuple[list[str], list[str]]] = []
    glob_ranges: list[tuple[int, int]] = []
    for m in GLOB_CALL_RE.finditer(expr_no_strings):
        open_pos = m.end() - 1
        close_pos = find_matching_delim(expr_no_strings, open_pos, "(", ")")
        glob_ranges.append((m.start(), close_pos + 1))
        inner_code = expr[open_pos + 1 : close_pos]
        inner_no_str = expr_no_strings[open_pos + 1 : close_pos]
        args = _split_top_level_args(inner_code, inner_no_str)
        includes: list[str] = []
        excludes: list[str] = []
        for idx, (start, end) in enumerate(args):
            arg_code = inner_code[start:end]
            arg_no_str = inner_no_str[start:end]
            if re.match(r"^\s*exclude\s*=", arg_no_str):
                eq = arg_no_str.find("=")
                excludes.extend(STRING_LIT_RE.findall(arg_code[eq + 1 :]))
            elif re.match(r"^\s*include\s*=", arg_no_str):
                eq = arg_no_str.find("=")
                includes.extend(STRING_LIT_RE.findall(arg_code[eq + 1 :]))
            elif idx == 0 and "=" not in arg_no_str:
                includes.extend(STRING_LIT_RE.findall(arg_code))
        if includes:
            globs.append((includes, excludes))

    for lit_m in STRING_LIT_RE.finditer(expr):
        if any(start <= lit_m.start() < end for start, end in glob_ranges):
            continue
        literals.append(lit_m.group(1))
    return literals, globs


def parse_build_bazel_tests(build_text: str) -> list[dict[str, object]]:
    """Parse `(cladefs_)?rust_test(...)` invocations in a crate's BUILD.bazel."""
    rules = []
    no_comments = _scan_starlark(build_text, blank_strings=False)
    no_strings = _scan_starlark(build_text, blank_strings=True)

    for match in RULE_START_RE.finditer(no_strings):
        open_pos = match.end() - 1
        close_pos = find_matching_delim(no_strings, open_pos, "(", ")")
        body_code = no_comments[open_pos + 1 : close_pos]
        body_no_str = no_strings[open_pos + 1 : close_pos]

        name = None
        isolated = False
        srcs: list[str] = []
        src_globs: list[str] = []

        for arg_start, arg_end in _split_top_level_args(body_code, body_no_str):
            arg_code = body_code[arg_start:arg_end]
            arg_no_str = body_no_str[arg_start:arg_end]

            # Match attribute keywords only against comment-free, string-free Starlark.
            if re.match(r"^\s*name\s*=", arg_no_str):
                name_m = ATTR_NAME_RE.search(arg_code)
                if name_m:
                    name = name_m.group(1)
            elif re.match(r"^\s*(?:isolated|hvf_entitlement)\s*=", arg_no_str):
                if ATTR_ISOLATED_RE.search(arg_no_str):
                    isolated = True
            elif re.match(r"^\s*srcs\s*=", arg_no_str):
                eq = arg_no_str.find("=")
                lits, globs = _parse_srcs_expr(arg_code[eq + 1 :], arg_no_str[eq + 1 :])
                srcs.extend(lits)
                src_globs.extend(globs)

        if name is None:
            continue
        rules.append({"name": name, "isolated": isolated, "srcs": srcs, "src_globs": src_globs})
    return rules


def _glob_matches_rel(rel_posix: str, pattern: str) -> bool:
    """Match a crate-relative POSIX path against a Bazel `glob` pattern (including `**`)."""
    regex_parts = ["^"]
    i = 0
    n = len(pattern)
    while i < n:
        if pattern.startswith("**/", i):
            regex_parts.append("(?:.*/)?")
            i += 3
        elif pattern.startswith("**", i):
            regex_parts.append(".*")
            i += 2
        elif pattern[i] == "*":
            regex_parts.append("[^/]*")
            i += 1
        elif pattern[i] == "?":
            regex_parts.append("[^/]")
            i += 1
        else:
            regex_parts.append(re.escape(pattern[i]))
            i += 1
    regex_parts.append("$")
    return bool(re.match("".join(regex_parts), rel_posix))


def resolve_bazel_target(
    crate_dir: Path, rel_path: Path, rules: list[dict[str, object]]
) -> str | None:
    """Resolve a Rust source file inside `crate_dir` to its Bazel test binary label."""
    crate_name = crate_dir.name
    rel_posix = rel_path.as_posix()

    chosen = None
    if rel_posix.startswith("tests/"):
        for rule in rules:
            in_globs = any(
                any(_glob_matches_rel(rel_posix, inc) for inc in includes)
                and not any(_glob_matches_rel(rel_posix, exc) for exc in excludes)
                for includes, excludes in rule["src_globs"]
            )
            if rel_posix in rule["srcs"] or in_globs:
                chosen = rule
                break
    else:
        default_name = f"{crate_name}_test"
        for rule in rules:
            if rule["name"] == default_name:
                chosen = rule
                break
        if chosen is None:
            for rule in rules:
                if (
                    not rule["srcs"]
                    and not rule["src_globs"]
                    and not str(rule["name"]).endswith(("_shuttle_test", "_loom_test", "_fuzz_test"))
                ):
                    chosen = rule
                    break

    if chosen is None:
        return None
    target_name = f"{chosen['name']}_bin" if chosen["isolated"] else str(chosen["name"])
    return f"//crates/{crate_name}:{target_name}"


def discover(root: Path = ROOT) -> tuple[dict[str, list[str]], list[tuple[str, list[str]]]]:
    """Discover `({bazel_target: sorted_fns}, [(unresolved_rel_path, sorted_fns)])` across crates.

    Preserves multiplicity when multiple files/modules in the same target define a property with
    the same leaf function name, so `match_compiled_tests` catches missing duplicates.
    """
    crates_dir = root / "crates"
    discovered: dict[str, list[str]] = {}
    unresolved: list[tuple[str, list[str]]] = []
    if not crates_dir.is_dir():
        return {}, []

    for crate_dir in sorted(p for p in crates_dir.iterdir() if p.is_dir()):
        build_file = crate_dir / "BUILD.bazel"
        rules = (
            parse_build_bazel_tests(build_file.read_text(encoding="utf-8"))
            if build_file.is_file()
            else []
        )

        for sub in ("src", "tests"):
            sub_dir = crate_dir / sub
            if not sub_dir.is_dir():
                continue
            for rs_file in sorted(sub_dir.rglob("*.rs")):
                fns = extract_proptest_fns(rs_file.read_text(encoding="utf-8"))
                if not fns:
                    continue
                target = resolve_bazel_target(crate_dir, rs_file.relative_to(crate_dir), rules)
                if target is None:
                    unresolved.append((rs_file.relative_to(root).as_posix(), sorted(fns)))
                    continue
                discovered.setdefault(target, []).extend(sorted(fns))

    return {target: sorted(fns) for target, fns in sorted(discovered.items())}, unresolved


def parse_target_meta(xml_text: str) -> tuple[dict[str, str], list[str]]:
    """Extract `env` and `args` attributes from `bazel query --output=xml`."""
    root = ET.fromstring(xml_text)
    target_env: dict[str, str] = {}
    target_args: list[str] = []
    rule = root.find("rule")
    if rule is not None:
        for child in rule:
            if child.tag == "dict" and child.attrib.get("name") == "env":
                for pair in child.findall("pair"):
                    elems = list(pair)
                    if len(elems) == 2 and "value" in elems[0].attrib and "value" in elems[1].attrib:
                        target_env[elems[0].attrib["value"]] = elems[1].attrib["value"]
            elif child.tag == "list" and child.attrib.get("name") == "args":
                for item in child.findall("string"):
                    if "value" in item.attrib:
                        target_args.append(item.attrib["value"])
    return target_env, target_args


def validate_target_env(target: str, target_env: dict[str, str]) -> list[str]:
    """Return errors for any unexpanded Bazel Make variables (e.g. `$(rootpath ...)`) in `env`."""
    errors = []
    for key, val in sorted(target_env.items()):
        if UNEXPANDED_MAKE_VAR_RE.search(val):
            errors.append(
                f"{target}: env {key}={val!r} contains an unexpanded Bazel Make variable; "
                "run-proptests executes test binaries directly and cannot expand $(...) values"
            )
    return errors


def match_compiled_tests(
    compiled_names: list[str], fn_names: list[str]
) -> tuple[list[str], list[str]]:
    """Return `(matched_compiled_names, missing_descriptions)` checking exact leaf multiplicity."""
    expected_counts: dict[str, int] = {}
    for fn in fn_names:
        expected_counts[fn] = expected_counts.get(fn, 0) + 1

    matched: list[str] = []
    actual_counts: dict[str, int] = {}
    for name in compiled_names:
        leaf = name.rsplit("::", 1)[-1]
        if leaf in expected_counts:
            matched.append(name)
            actual_counts[leaf] = actual_counts.get(leaf, 0) + 1

    missing: list[str] = []
    for fn, expected in sorted(expected_counts.items()):
        actual = actual_counts.get(fn, 0)
        if actual < expected:
            missing.append(fn if expected == 1 else f"{fn} (expected {expected}, found {actual})")
    return matched, missing


def check_libtest_execution(target: str, name: str, rc: int, out: str) -> str | None:
    """Verify a single `--exact` libtest invocation actually ran and passed 1 non-ignored test."""
    if rc != 0:
        return f"exit {rc}"
    match = LIBTEST_RESULT_RE.search(out)
    if match is None:
        return "missing libtest `test result:` summary line"
    status, passed, failed, ignored = (
        match.group(1),
        int(match.group(2)),
        int(match.group(3)),
        int(match.group(4)),
    )
    if status != "ok" or failed != 0 or ignored != 0 or passed != 1:
        return (
            f"expected 1 passed / 0 failed / 0 ignored for {target} {name}, "
            f"got status={status!r} passed={passed} failed={failed} ignored={ignored}"
        )
    return None


def execute_matched_tests(
    matched: list[tuple[str, str, dict[str, str], str]],
    cases: int,
    seed: int,
    sequential: bool,
) -> tuple[int, list[tuple[str, str, str, str, str]]]:
    """Execute `(target, binary, target_env, test_name)` items in parallel and validate results."""
    lock = threading.Lock()
    active_pids: set[int] = set()
    stop_signal: list[int] = []

    def kill_pgid(pid: int) -> None:
        try:
            os.killpg(pid, signal.SIGKILL)
        except ProcessLookupError:
            pass

    def handle_signal(signum: int, _frame: object) -> None:
        stop_signal.append(signum)
        for pid in list(active_pids):
            kill_pgid(pid)

    prev_int = signal.getsignal(signal.SIGINT)
    prev_term = signal.getsignal(signal.SIGTERM)
    signal.signal(signal.SIGINT, handle_signal)
    signal.signal(signal.SIGTERM, handle_signal)

    def run_one(item: tuple[str, str, dict[str, str], str]) -> tuple[str, str, str | None, str, str]:
        target, binary, t_env, name = item
        if stop_signal:
            return target, name, f"interrupted (signal {stop_signal[0]})", "", ""
        env = dict(os.environ)
        for k, v in t_env.items():
            env.setdefault(k, v)
        env["PROPTEST_CASES"] = str(cases)
        env["PROPTEST_RNG_SEED"] = str(seed)
        env["PROPTEST_DISABLE_FAILURE_PERSISTENCE"] = "1"
        abs_bin = os.path.abspath(binary)
        runfiles_main = f"{abs_bin}.runfiles/_main"
        cwd = runfiles_main if os.path.isdir(runfiles_main) else os.getcwd()
        proc = subprocess.Popen(
            [abs_bin, "--exact", "--nocapture", name],
            cwd=cwd,
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            start_new_session=True,
        )
        with lock:
            active_pids.add(proc.pid)
        if stop_signal:
            kill_pgid(proc.pid)
        try:
            out, err = proc.communicate()
            reason = check_libtest_execution(target, name, proc.returncode, out)
            return target, name, reason, out, err
        finally:
            with lock:
                active_pids.discard(proc.pid)

    failures: list[tuple[str, str, str, str, str]] = []
    try:
        workers = 1 if sequential else max(1, min(len(matched), os.cpu_count() or 4))
        with ThreadPoolExecutor(max_workers=workers) as pool:
            for fut in as_completed([pool.submit(run_one, item) for item in matched]):
                target, name, reason, out, err = fut.result()
                if reason is not None:
                    failures.append((target, name, reason, out, err))
                    print(f"FAIL {target} {name} ({reason})", flush=True)
                else:
                    print(f"PASS {target} {name}", flush=True)
    finally:
        signal.signal(signal.SIGINT, prev_int)
        signal.signal(signal.SIGTERM, prev_term)

    return len(matched) - len(failures), failures


def run_proptests(
    discovered: dict[str, list[str]],
    unresolved: list[tuple[str, list[str]]],
    cases: int,
    seed: int,
    replay_path: Path | None,
    sequential: bool,
    filter_re: re.Pattern[str] | None,
) -> int:
    if unresolved:
        print("run-proptests: unresolved files containing `proptest!`:", file=sys.stderr)
        for path, fns in unresolved:
            print(f"  {path}: {', '.join(fns)}", file=sys.stderr)
        return 1

    if filter_re is not None:
        filtered: dict[str, list[str]] = {}
        for target, fns in discovered.items():
            kept = [fn for fn in fns if filter_re.search(f"{target} {fn}")]
            if kept:
                filtered[target] = kept
        discovered = filtered

    if not discovered:
        print("run-proptests: no proptest targets discovered", file=sys.stderr)
        return 1

    targets = sorted(discovered)
    if replay_path is not None:
        replay_path.parent.mkdir(parents=True, exist_ok=True)
        sha = os.environ.get("GITHUB_SHA", "HEAD")
        replay_path.write_text(
            f"# At {sha}:\n"
            f"scripts/run-proptests.py --cases {cases} --seed {seed}\n",
            encoding="utf-8",
        )

    print(
        f"run-proptests: building {len(targets)} targets "
        f"(PROPTEST_CASES={cases}, PROPTEST_RNG_SEED={seed})",
        flush=True,
    )
    subprocess.run(["bazel", "build", *targets], check=True)

    matched: list[tuple[str, str, dict[str, str], str]] = []
    for target in targets:
        cquery = subprocess.run(
            ["bazel", "cquery", "--output=files", target],
            capture_output=True,
            text=True,
            check=True,
        )
        bins = [line.strip() for line in cquery.stdout.splitlines() if line.strip()]
        if not bins:
            print(
                f"run-proptests: skipping {target} (not compatible with this platform)",
                file=sys.stderr,
            )
            continue
        binary = bins[0]
        if not os.access(binary, os.X_OK):
            print(f"run-proptests: {target} produced non-executable {binary!r}", file=sys.stderr)
            return 1

        xml_proc = subprocess.run(
            ["bazel", "query", "--output=xml", target],
            capture_output=True,
            text=True,
            check=True,
        )
        t_env, t_args = parse_target_meta(xml_proc.stdout)
        env_errors = validate_target_env(target, t_env)
        if env_errors:
            for err in env_errors:
                print(f"run-proptests: {err}", file=sys.stderr)
            return 1

        listed = subprocess.run(
            [binary, "--list", "--format", "terse", *t_args],
            capture_output=True,
            text=True,
            check=True,
        )
        compiled = [
            line[: -len(": test")]
            for line in listed.stdout.splitlines()
            if line.endswith(": test")
        ]
        target_matches, missing = match_compiled_tests(compiled, discovered[target])
        if missing:
            print(
                f"run-proptests: {target} missing compiled proptests {missing} "
                f"(matched {len(target_matches)} of {len(discovered[target])})",
                file=sys.stderr,
            )
            return 1
        for test_name in target_matches:
            matched.append((target, binary, t_env, test_name))

    if not matched:
        print("run-proptests: 0 compiled tests matched across all targets", file=sys.stderr)
        return 1

    passed, failures = execute_matched_tests(matched, cases=cases, seed=seed, sequential=sequential)
    for target, name, reason, out, err in sorted(failures):
        print(f"\n=== FAIL {target} {name} ({reason}) ===", file=sys.stderr)
        if out:
            sys.stderr.write(out)
        if err:
            sys.stderr.write(err)

    print(f"run-proptests: {passed}/{len(matched)} passed (cases={cases}, seed={seed})", flush=True)
    return 1 if failures else 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--list", action="store_true", help="print discovered targets and test names")
    parser.add_argument("--cases", type=int, default=256, help="PROPTEST_CASES value (default: 256)")
    parser.add_argument("--seed", type=int, default=1, help="PROPTEST_RNG_SEED value (default: 1)")
    parser.add_argument("--replay", type=Path, help="write replay command to this path")
    parser.add_argument("--filter", default="", help="regex filtering `<target> <test_name>`")
    parser.add_argument("--sequential", action="store_true", help="run matched tests sequentially")
    args = parser.parse_args(argv)

    if args.cases < 1:
        sys.exit("run-proptests: --cases must be >= 1")
    if args.seed < 0:
        sys.exit("run-proptests: --seed must be >= 0")

    discovered, unresolved = discover(ROOT)
    filter_re = re.compile(args.filter) if args.filter else None

    if args.list:
        if unresolved:
            print("run-proptests: unresolved files containing `proptest!`:", file=sys.stderr)
            for path, fns in unresolved:
                print(f"  {path}: {', '.join(fns)}", file=sys.stderr)
            return 1
        for target, fns in discovered.items():
            for fn in fns:
                line = f"{target}\t{fn}"
                if filter_re is None or filter_re.search(line):
                    print(line)
        return 0

    return run_proptests(
        discovered=discovered,
        unresolved=unresolved,
        cases=args.cases,
        seed=args.seed,
        replay_path=args.replay,
        sequential=args.sequential,
        filter_re=filter_re,
    )


if __name__ == "__main__":
    sys.exit(main())
