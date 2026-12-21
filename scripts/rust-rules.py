#!/usr/bin/env python3
# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

"""Rules from the host crates' past bugs (TASK-444.6), as scripts/cocci-guest.py has the guest's:
each a shape a bug had, checked over the crates' Rust, so that the next instance is found as it is
written. Syntactic, in seconds, no build: what needs types is clippy's (clippy.toml's
disallowed-methods, TASK-98).

    scripts/rust-rules.py [PATH...]
    scripts/rust-rules.py --mutants

checks PATH, files or directories, or crates/. Any match fails, printed as FILE:LINE: RULE: WHY.

--mutants checks the rules instead. A rule names the mutants whose bugs it finds (MUTANTS below):
each, put back in a copy of the files it changes, it must match. And every mutant of the crates
(crates/*/mutants, crates/*/loom-mutants) is named by a rule or in scripts/rust-rules/unruled, with
why no rule finds its kind.
"""

import os
import re
import sys
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

from pylib import bazel_graph, mutant_rules
from pylib.layout import PATCHES, rust_files
from pylib.repo import ROOT

UNRULED = ROOT / "scripts/rust-rules/unruled"


def mutant_patches():
    """Every mutant of the crates, by name."""
    return {patch.stem: patch for pattern in PATCHES for patch in sorted(ROOT.glob(pattern))}


@dataclass
class Match:
    path: Path
    line: int
    rule: str
    why: str

    def __str__(self):
        return f"{self.path}:{self.line}: {self.rule}: {self.why}"


# An atomic's operation: what it is called on (a field or static), the operation, and where its
# arguments begin.
ATOMIC_CALL = re.compile(r"(\w+)\s*\.\s*(load|store|swap|fetch_\w+|compare_exchange(?:_weak)?|"
                         r"fetch_update|try_update)\s*\(")
ORDERING = re.compile(r"Ordering::(Relaxed|Acquire|Release|AcqRel|SeqCst)")
# How far above a Relaxed operation a comment may say why: its function's doc comment, or the
# comment over its statement.
REASON_LINES = 6


def arguments(text, start):
    """The text of a call's arguments, from `start`, just past its open parenthesis."""
    depth, at = 1, start
    while at < len(text) and depth:
        depth += {"(": 1, ")": -1}.get(text[at], 0)
        at += 1
    return text[start:at - 1]


def mixed_orderings(path, text):
    """An atomic with operations Relaxed and operations ordered, in one file: as loom's mutants
    weaken one operation of a synchronizing atomic to Relaxed (TASK-444.2), which no test but a loom
    model finds. An atomic is a counter, all Relaxed, or a synchronizer, none: a Relaxed operation
    of a synchronizer says why in a comment naming Relaxed, on its line or the few above. Atomics
    are known by name, a file's operations on fields or statics of one name taken for one atomic's.
    """
    lines = text.splitlines()
    atomics = {}
    for call in ATOMIC_CALL.finditer(text):
        orders = set(ORDERING.findall(arguments(text, call.end())))
        if orders:
            line = text.count("\n", 0, call.start()) + 1
            atomics.setdefault(call[1], []).append((line, orders))
    for name, operations in atomics.items():
        if not any(orders - {"Relaxed"} for _, orders in operations):
            continue
        for line, orders in operations:
            if "Relaxed" not in orders:
                continue
            above = lines[max(0, line - 1 - REASON_LINES):line]
            if any("//" in said and "Relaxed" in said.split("//", 1)[1] for said in above):
                continue
            yield Match(path, line, "mixed-orderings",
                        f"`{name}` is Relaxed here and ordered elsewhere in this file, and no "
                        "comment says why it may be Relaxed here")


def pattern_rule(name, pattern, why):
    """A rule matching a line's code, comments aside."""
    compiled = re.compile(pattern)

    def rule(path, text):
        for number, line in enumerate(text.splitlines(), 1):
            if compiled.search(line.split("//", 1)[0]):
                yield Match(path, number, name, why)

    rule.__name__ = name
    return rule


# cladefs: what of the daemon's code starts a thread, builds a runtime or blocks a thread on a
# future: the daemon's seam's alone (doc-24, TASK-685.3).
UNSEAMED = re.compile(r"\bthread::spawn\b|\bthread::Builder::new\(\)|\bruntime::Builder::new_\w+_thread\b|"
                      r"\bblock_in_place\b|\bspawn_blocking\b|\.block_on\(|\bexecutor::block_on\b")
# How far above such a line a comment may say why it is outside the simulation.
UNSEAMED_REASON_LINES = 3


# A module declared, with any visibility: `mod`, `pub mod`, `pub(crate) mod`.
MODULE = re.compile(r"(pub(\([\w:]+\))? )?mod ")


# A `#[cfg(...)]` line, its predicate; and the predicate's tokens.
CFG = re.compile(r"#\[cfg\((.*)\)\]$")
CFG_TOKEN = re.compile(r'\w+|"[^"]*"|[(),=]')


def cfg_tree(predicate):
    """A cfg `predicate` as (name, children): children None for an option, `name = "value"`
    named `name="value"`."""
    tokens = CFG_TOKEN.findall(predicate)
    position = 0

    def node():
        nonlocal position
        name = tokens[position]
        position += 1
        if position < len(tokens) and tokens[position] == "=":
            position += 2
            return (f"{name}={tokens[position - 1]}", None)
        if position == len(tokens) or tokens[position] != "(":
            return (name, None)
        position += 1
        children = []
        while tokens[position] != ")":
            children.append(node())
            if tokens[position] == ",":
                position += 1
        position += 1
        return (name, children)

    return node()


def only_in_tests(tree, tests=("test",)):
    """Whether a cfg predicate, as cfg_tree says it, holds only where one of `tests` does:
    `test`, `all` of one such among others, `any` of such alone (board 6490: `all(test, target_os
    = "linux")`)."""
    name, children = tree
    if children is None:
        return name in tests
    if name == "all":
        return any(only_in_tests(child, tests) for child in children)
    if name == "any":
        return bool(children) and all(only_in_tests(child, tests) for child in children)
    return False


# What tests alone build: `test`; the `testing` feature, which a crate's tests turn on in the
# crates they test for their harnesses (`any(test, feature = "testing")`); `madsim`, the
# full-stack simulation's build (doc-24); and the model checkers' features, Shuttle's and loom's.
TESTS_AND_HARNESSES = ("test", 'feature="testing"', "madsim", 'feature="shuttle"', 'feature="loom"')


def starts_tests(lines, number, tests=("test",)):
    """Whether line `number` of `lines`, from 1, begins a test module: a `#[cfg(...)]` holding
    only in `tests` on a module's declaration with its body, at any depth. One in a file of its own
    (`mod sim;`) is that file's (built_only_in), the lines after it the declaring file's."""
    cfg = CFG.match(lines[number - 1].strip())
    return cfg is not None and only_in_tests(cfg_tree(cfg.group(1)), tests) and \
        number < len(lines) and MODULE.match(lines[number].lstrip()) is not None and \
        not lines[number].split("//", 1)[0].rstrip().endswith(";")


def built_only_in_tests(lines, number, tests=("test",)):
    """Whether line `number` of `lines`, from 1, is a `#[cfg(...)]` holding only in `tests`: on an
    item or a statement, of any kind (board 6908: a function of tests', a statement of theirs)."""
    cfg = CFG.match(lines[number - 1].strip())
    return cfg is not None and only_in_tests(cfg_tree(cfg.group(1)), tests)


def _strip_strings_and_comments(line, state=None):
    """`line` with string/raw-string/char literals and `//` line comments stripped so bracket
    counting ignores `//` or brackets inside literals (e.g. `#[doc = "https://..."]`, multiline
    strings, or `r"foo\\"`). Returns `(stripped, next_state)` to carry multiline literal state."""
    out = []
    i, n = 0, len(line)
    while i < n:
        ch = line[i]
        if state == "str":
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == '"':
                state = None
            i += 1
            continue
        if isinstance(state, tuple):
            hashes = state[1]
            if ch == '"' and line[i + 1:i + 1 + hashes] == "#" * hashes:
                state = None
                i += 1 + hashes
                continue
            i += 1
            continue
        if ch == "/" and i + 1 < n and line[i + 1] == "/":
            break
        if ch == "r" and (
            i == 0
            or not (line[i - 1].isalnum() or line[i - 1] == "_")
            or (
                line[i - 1] in "bc"
                and (i == 1 or not (line[i - 2].isalnum() or line[i - 2] == "_"))
            )
        ):
            j = i + 1
            while j < n and line[j] == "#":
                j += 1
            if j < n and line[j] == '"':
                state = ("raw", j - (i + 1))
                i = j + 1
                continue
        if ch == '"':
            state = "str"
            i += 1
            continue
        if ch == "'" and i + 2 < n:
            if line[i + 1] == "\\":
                end = line.find("'", i + 3)
                if end != -1:
                    i = end + 1
                    continue
            elif line[i + 2] == "'":
                i += 3
                continue
        out.append(ch)
        i += 1
    return "".join(out), state


def brackets(code):
    """How far `code`, a line's, opens brackets of any kind, less how far it closes them."""
    return sum(code.count(opening) for opening in "([{") - sum(code.count(c) for c in ")]}")


def outside_tests(lines, tests=("test",)):
    """Each of `lines`, numbered from 1, but those the rules leave to tests: a file's test module
    and what follows it; a test module within another module (board 6105: migration.rs's), to its
    closing brace, at its own indent; and any other item or statement built only in `tests`, to
    where its brackets close (board 6908: a function of tests', a statement of theirs, a
    `compile_error!(..)`). A test module is one built only in `tests`."""
    closing = None
    attributed = False
    depth = 0
    attr_depth = 0
    str_state = None
    for number, line in enumerate(lines, 1):
        if closing is not None:
            if line.startswith(closing + "}"):
                closing = None
            continue
        if attributed:
            was_in_str = str_state is not None
            code, str_state = _strip_strings_and_comments(line, str_state)
            if not was_in_str and depth == 0 and attr_depth == 0 and (
                not code.strip() or line.lstrip().startswith("#[")
            ):
                attr_depth = brackets(code)
                continue
            if attr_depth > 0:
                attr_depth += brackets(code)
                continue
            if was_in_str and depth == 0 and not code.strip():
                continue
            depth += brackets(code)
            if depth <= 0 and str_state is None:
                attributed, depth, attr_depth = False, 0, 0
            continue
        if starts_tests(lines, number, tests):
            indent = line[:len(line) - len(line.lstrip())]
            # A file's tests, at its top: they and what follows them. A harness of tests among
            # its items (`any(test, feature = "testing")`): to its closing brace.
            if not indent and starts_tests(lines, number):
                return
            closing = indent
            continue
        if built_only_in_tests(lines, number, tests):
            attributed = True
            continue
        yield number, line


def outside_the_seam(path, text):
    """A thread started, a runtime built or a thread blocked on a future in cladefsd's code, other
    than through its seam (cladefsd::run), which stops the simulation's one thread under madsim
    (doc-24, TASK-685.3): each goes through the seam, or a comment on it or the few lines above says
    why it is outside the simulation (the VM socket, FUSE, metrics, signals, clients). Its tests
    aside, a file's test module and what follows it among them."""
    posix = path.as_posix()
    if "crates/cladefsd/src/" not in posix or built_only_in(path, ("test",)) or posix.endswith(("/run.rs", "/tests.rs", "/fuse_control.rs", "/testing_control.rs")) \
            or "/tests/" in posix:
        return
    lines = text.splitlines()
    for number, line in outside_tests(lines):
        if not UNSEAMED.search(line.split("//", 1)[0]):
            continue
        above = lines[max(0, number - 1 - UNSEAMED_REASON_LINES):number]
        if any("outside the simulation" in near or "the daemon's seam" in near for near in above):
            continue
        yield Match(path, number, "outside-the-seam",
                    "a thread, a runtime or a blocking wait of the daemon's outside its seam "
                    "(cladefsd::run), which under madsim stops the simulation: go through the seam, "
                    "or say why it is outside the simulation (doc-24, TASK-685.3)")


# The host's file system, other than through host_fs: std::fs, tokio::fs, its extension traits,
# and what `Path` asks the file system itself.
OFF_HOST_FS = re.compile(
    r"\b(?:std|tokio)::fs\b|\bstd::os::unix::fs::(FileExt|MetadataExt|OpenOptionsExt)\b|"
    r"\.(exists|canonicalize|try_exists|symlink_metadata|read_link)\(\)"
)
# The files whose reading or writing of the host's file system is outside the simulation as a
# whole (doc-24): the image an import reads, a file bucket, CLI binaries, and test-only modules.
# Daemon/core modules (VM sockets, procfs, cgroups, userfaultfd, memory backend) justify
# each individual use with an `outside the simulation` comment instead of whole-file exemptions.
OFF_HOST_FS_FILES = (
    "/import.rs", "/import/", "/bucket_cell/src/local.rs", "/src/bin/", "/testing.rs",
)


def off_host_fs(path, text):
    """The host's disk read or written by cladefsd's code other than through host_fs, which under
    madsim is each simulated host's disk in memory, crashed as the host is (doc-24, TASK-685.4):
    std::fs, its extension traits, or `Path::exists` and `Path::canonicalize`, which go to the real
    file system there; unless a comment on it or the few lines above says why it is outside the
    simulation, or its file is (OFF_HOST_FS_FILES). Its tests aside, a file's test module and what
    follows it among them."""
    posix = path.as_posix()
    crate = re.search(r"crates/([^/]+)/src/", posix)
    # host_fs itself implements the disk seam.
    if crate is None or crate[1] == "host_fs" or crate[1] not in simulated_crates() \
            or any(file in posix for file in OFF_HOST_FS_FILES) \
            or posix.endswith("/tests.rs") or "/tests/" in posix:
        return
    lines = text.splitlines()
    for number, line in outside_tests(lines):
        if not OFF_HOST_FS.search(line.split("//", 1)[0]):
            continue
        above = lines[max(0, number - 1 - UNSEAMED_REASON_LINES):number]
        if any("outside the simulation" in near for near in above):
            continue
        yield Match(path, number, "off-host-fs",
                    "the host's disk outside host_fs, which under madsim is each simulated host's "
                    "disk in memory: go through host_fs, or say why it is outside the simulation "
                    "(doc-24, TASK-685.4)")


# Synchronous host_fs operations disallowed by default across all simulated crates (board 17174):
# allows host_fs::aio, host_fs::blocking_async, host_fs::faults, metadata types, etc.
SYNC_HOST_FS = re.compile(
    r"\bhost_fs::(?:File\b|FileExt\b|Flock\b|OpenOptions\b|DirEntry\b|ReadDir\b|"
    r"read\b|read_to_string\b|write\b|metadata\b|symlink_metadata\b|exists\b|is_dir\b|is_file\b|"
    r"read_dir\b|create_dir\b|create_dir_all\b|create_dir_all_durably\b|remove_file\b|remove_dir\b|"
    r"remove_dir_all\b|rename\b|hard_link\b|copy\b|canonicalize\b|sync_dir\b|sync_with\b|"
    r"punch_hole\b|data_ranges\b|allocated\b|blocking\b|may_block\b)"
)
USE_STMT_START = re.compile(r"\b(?:pub(?:\([^)]*\))?\s+)?use\s+")
HOST_FS_PREFIX = re.compile(r"^(?:::)?host_fs\b")
# Items from `host_fs::` that are async or pure metadata/type definitions and may be imported
# freely in simulated crates. Everything else (`File`, `Flock`, `read`, `self`, `*`, module
# aliases, etc.) is rejected so grouped/aliased imports cannot bypass the deny-by-default ratchet.
ASYNC_HOST_FS_ALLOWED_IMPORTS = frozenset({
    "aio",
    "blocking_async",
    "faults",
    "without_block_in_place",
    "FileType",
    "Metadata",
    "MetadataExt",
    "OpenOptionsExt",
    "Permissions",
    "PermissionsExt",
})
# Shrink-only allowlist of legacy files in simulated crates not yet migrated from synchronous
# `host_fs::*` to per-syscall `host_fs::aio` (board 17174). Every other file in `simulated_crates()`
# — including any newly added file — is denied synchronous `host_fs` by default. Never add files
# here (guarded by `scripts/test-weakening.py`); remove entries as each legacy file migrates.
SYNC_HOST_FS_LEGACY_FILES = (
    "/local_cell/src/deferral.rs",
    "/local_cell/src/dir.rs",
    "/local_cell/src/footprint.rs",
    "/local_cell/src/host.rs",
)


def _split_top_level_commas(group):
    """Split a Rust `use { ... }` group by commas at brace depth 0."""
    parts = []
    depth = 0
    start = 0
    for idx, ch in enumerate(group):
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth = max(0, depth - 1)
        elif ch == "," and depth == 0:
            part = group[start:idx].strip()
            if part:
                parts.append(part)
            start = idx + 1
    tail = group[start:].strip()
    if tail:
        parts.append(tail)
    return parts


def _bad_host_fs_tree(tree):
    """Return disallowed imported items from a Rust use-tree fragment."""
    tree = tree.strip()
    if not tree:
        return []
    if tree.startswith("::{") and tree.endswith("}"):
        tree = tree[2:]
    if tree.startswith("{") and tree.endswith("}"):
        bad = []
        for branch in _split_top_level_commas(tree[1:-1]):
            bad.extend(_bad_host_fs_tree(branch))
        return bad
    match = HOST_FS_PREFIX.match(tree)
    if match is None:
        return []
    rest = tree[match.end():].strip()
    if not rest.startswith("::"):
        # `use host_fs;` or `use host_fs as alias;`
        return ["host_fs"]
    rest = rest[2:].strip()
    if rest.startswith("{") and rest.endswith("}"):
        items = _split_top_level_commas(rest[1:-1])
    else:
        items = [rest]
    bad = []
    for item in items:
        if not item:
            continue
        if item == "*":
            bad.append("*")
            continue
        head = re.split(r"::|\s+as\b|\{", item, maxsplit=1)[0].strip()
        if head not in ASYNC_HOST_FS_ALLOWED_IMPORTS:
            bad.append(head or item)
    return bad


def _bad_host_fs_imports(use_stmt):
    """Return disallowed imported items from a `use ...;` statement."""
    if "host_fs" not in use_stmt:
        return []
    match = USE_STMT_START.search(use_stmt)
    if match is None:
        return []
    rest = use_stmt[match.end():].strip()
    if rest.endswith(";"):
        rest = rest[:-1].strip()
    return _bad_host_fs_tree(rest)


def async_host_fs(path, text):
    """Synchronous `host_fs::*` disk calls or imports in simulated crates: each syscall must go
    through `host_fs::aio` so MadSim can simulate per-syscall latency, task interleavings, and
    mid-protocol crashes (board 17174). Enforced by default across all `simulated_crates()` except
    the shrink-only `SYNC_HOST_FS_LEGACY_FILES` allowlist; add a justifying `sync host_fs:` comment
    only when an individual call is genuinely synchronous (e.g., an unavoidable Drop path)."""
    posix = path.as_posix()
    crate = re.search(r"crates/([^/]+)/src/", posix)
    if crate is None or crate[1] == "host_fs" or crate[1] not in simulated_crates() \
            or posix.endswith("/tests.rs") or "/tests/" in posix or posix.endswith("_tests.rs") \
            or "/src/bin/" in posix or posix.endswith("/testing.rs") \
            or any(posix.endswith(suffix) for suffix in SYNC_HOST_FS_LEGACY_FILES):
        return
    lines = text.splitlines()
    pending_use = None  # (start_line, chunks)
    for number, line in outside_tests(lines):
        code = line.split("//", 1)[0]
        if pending_use is not None:
            start_line, chunks = pending_use
            if ";" in code:
                before, code = code.split(";", 1)
                chunks.append(before)
                stmt = " ".join(chunks)
                pending_use = None
                bad = _bad_host_fs_imports(stmt)
                if bad:
                    above = lines[max(0, start_line - 1 - UNSEAMED_REASON_LINES):number]
                    if not any("sync host_fs:" in near for near in above):
                        yield Match(
                            path, start_line, "async-host-fs",
                            f"synchronous `host_fs` import ({', '.join(bad)}) in a module migrated "
                            "to `host_fs::aio`: import from `host_fs::aio` instead, "
                            "or justify with a `sync host_fs:` comment")
            else:
                chunks.append(code)
                continue
        if USE_STMT_START.search(code):
            if ";" in code:
                use_part, code = code.split(";", 1)
                bad = _bad_host_fs_imports(use_part)
                if bad:
                    above = lines[max(0, number - 1 - UNSEAMED_REASON_LINES):number]
                    if not any("sync host_fs:" in near for near in above):
                        yield Match(
                            path, number, "async-host-fs",
                            f"synchronous `host_fs` import ({', '.join(bad)}) in a module migrated "
                            "to `host_fs::aio`: import from `host_fs::aio` instead, "
                            "or justify with a `sync host_fs:` comment")
            else:
                pending_use = (number, [code])
                continue
        hit = SYNC_HOST_FS.search(code)
        if hit is None:
            continue
        above = lines[max(0, number - 1 - UNSEAMED_REASON_LINES):number]
        if any("sync host_fs:" in near for near in above):
            continue
        yield Match(path, number, "async-host-fs",
                    f"`{hit.group(0)}` is synchronous in a module migrated to `host_fs::aio`: "
                    "use `host_fs::aio` so MadSim can interleave and crash between syscalls, "
                    "or justify with a `sync host_fs:` comment")


# An error dropped: a pattern of any `Err`, its error unnamed; a `Result` made an `Option`; a
# closure given the error that ignores it; a `Result` awaited and made a value at once.
DROPPED = re.compile(r"\bErr\((?:_|\.\.)\)|\.ok\(\)|\.unwrap_or_else\(\|_\||"
                     r"\.await\s*\.unwrap_or(?:_default|_else)?\(")
# A `let _ =` on anything but bindings, which drops what it is: a call's `Result`, a task's answer
# awaited (a panic within it among them). Not `write!` into a String, which can't fail, nor
# arguments a default method leaves unused, a binding or a tuple of them, borrowed or not.
BINDING = r"&?(?:(?!\.await\b)[\w.:])+"
BINDINGS = rf"{BINDING}|\((?:\s*{BINDING}\s*,?)+\)"
LET_DROPPED = re.compile(rf"\blet _ =(?!\s*(?:write!|writeln!|(?:{BINDINGS})\s*;))")
# What makes a dropped error no fallback, right after it on its line: an `Err` arm giving an
# error on, or panicking; a closure given the error making another of it.
PROPAGATED = re.compile(r"\s*(?:\|[\w, ]*\|\s*)?(?:=>\s*)?(?:return\s+)?(?:Err\(|Some\(Err\(|panic!|unreachable!|"
                        r"anyhow::bail!|bail!)")
# A line continuing the statement above it: a method chained, a closing bracket, a `?`, a
# condition's next term.
CONTINUES = re.compile(r"^\s*(?:\.|\?|\)|\]|&&|\|\|)")
# Methods that keep an `Option`'s None a None; and those whose closure or argument, an `Option`,
# a None leaves None (not `map`, whose closure's None is a Some).
KEEPS_NONE = ("and_then", "map", "zip", "filter")
PASSES_NONE_OUT = ("and_then", "zip")
# A string or char literal, escapes within it.
LITERAL = re.compile(r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])\'')
# How many lines a statement the rule reads whole may run to.
STATEMENT_LINES = 12


def statement_on(lines, number, column):
    """The code of the statement that line `number` of `lines`, from 1, is in, from `column` of
    that line to its `;` or the end of its block's opening (comments aside), on at most
    STATEMENT_LINES lines."""
    code = lines[number - 1].split("//", 1)[0][column:]
    depth = brackets(code)
    for following in lines[number:number - 1 + STATEMENT_LINES]:
        if depth <= 0 and code.rstrip().endswith((";", "{", "}")):
            break
        following = following.split("//", 1)[0]
        code += " " + following.strip()
        depth += brackets(following)
    return code.strip()


def closing(code, start):
    """Where the bracket opened just before `start` in `code` closes, just past it; None if it
    doesn't."""
    depth = 1
    for at in range(start, len(code)):
        depth += {"(": 1, "[": 1, "{": 1, ")": -1, "]": -1, "}": -1}.get(code[at], 0)
        if depth == 0:
            return at + 1
    return None


def unclosed_call(code):
    """The method whose call `code` ends within, its arguments not closed: `and_then` of
    `x.and_then(|n| f(n`; None if not a method's."""
    depth = 0
    for at in range(len(code) - 1, -1, -1):
        depth += {")": 1, "]": 1, "}": 1, "(": -1, "[": -1, "{": -1}.get(code[at], 0)
        if depth < 0:
            method = re.search(r"\.(\w+)\s*$", code[:at]) if code[at] == "(" else None
            return method.group(1) if method else None
    return None


def erred_again(before, after):
    """Whether the `Option` an `.ok()` makes, `before` the code before it on its line and `after`
    its statement after it, is made an error again and given on: through methods that keep a None
    a None, out of the closure or argument of one that passes it out (`and_then`, `zip`) at most
    once, to an `.ok_or(..)` or `.ok_or_else(..)` and a `?` (board 16113: the checked conversions
    of untrusted offsets, `.and_then(|n| usize::try_from(n).ok()).ok_or_else(|| corrupt(..))?`)."""
    # Literals' brackets aren't the code's: blanked, quotes kept, so that none ends a call early.
    before, after = (LITERAL.sub(lambda found: '""' if found.group().startswith('"') else "''", side)
                     for side in (before, after))
    rest, out = after, False
    while True:
        rest = rest.lstrip()
        if rest.startswith(")") and not out and unclosed_call(before) in PASSES_NONE_OUT:
            rest, out = rest[1:], True
            continue
        method = re.match(r"\.(\w+)\s*\(", rest)
        end = method and closing(rest, method.end())
        if not end:
            return False
        if method.group(1) in ("ok_or", "ok_or_else"):
            return re.match(r"\s*\?", rest[end:]) is not None
        if method.group(1) not in KEEPS_NONE:
            return False
        rest = rest[end:]


def parent_module(path):
    """The file declaring `path`'s module, and the name it declares it by: None for a crate's root,
    a binary's or a file outside a crate's src/."""
    parts = path.parts
    if "src" not in parts:
        return None
    src = len(parts) - 1 - parts[::-1].index("src")
    inner = parts[src + 1:]
    if inner in (("lib.rs",), ("main.rs",)) or inner[:1] == ("bin",):
        return None
    name = path.parent.name if path.name == "mod.rs" else path.stem
    directory = path.parent.parent if path.name == "mod.rs" else path.parent
    if directory == Path(*parts[:src + 1]):
        candidates = [directory / "lib.rs", directory / "main.rs"]
    else:
        candidates = [directory.with_suffix(".rs"), directory / "mod.rs"]
    for candidate in candidates:
        if candidate.is_file():
            return candidate, name
    return None


def built_only_in(path, tests):
    """Whether `path`'s module is built only in `tests`: its declaration, or an ancestor's, under a
    cfg that holds only there, or within a test module of the file declaring it."""
    declared = parent_module(path)
    if declared is None:
        return False
    parent, name = declared
    lines = parent.read_text(errors="replace").splitlines()
    declaration = re.compile(rf"^\s*(pub(\([\w:]+\))? )?mod {re.escape(name)};")
    built = {number for number, _ in outside_tests(lines, tests)}
    for number, line in enumerate(lines, 1):
        if not declaration.match(line):
            continue
        if number not in built:
            return True
        above = number - 1
        while above >= 1 and lines[above - 1].strip().startswith("#["):
            cfg = CFG.match(lines[above - 1].strip())
            if cfg and only_in_tests(cfg_tree(cfg.group(1)), tests):
                return True
            above -= 1
        return built_only_in(parent, tests)
    return False


def explained(lines, number):
    """Whether line `number` of `lines`, from 1, has a comment on it, or the statement it belongs
    to a comment just above it: the lines of comment right over its first line."""
    if "//" in lines[number - 1]:
        return True
    start = number
    while start > 1 and (CONTINUES.match(lines[start - 1])
                         or lines[start - 2].split("//", 1)[0].rstrip().endswith(("=", "("))):
        start -= 1
        if "//" in lines[start - 1]:
            return True
    return start > 1 and lines[start - 2].lstrip().startswith("//")


def silent_fallback(path, text):
    """An error dropped without a word: an `Err(_)` arm carrying on, a `.ok()`, an
    `.unwrap_or_else(|_| ..)`, a `Result` awaited and defaulted, a `let _ =` on a call, in
    cladefs's own crates' code. Each is a failure the code goes on past as though it had been an
    answer, and some such answers stick: a bucket's default slot count kept for good (board 5534),
    a member's failed LIST taken for an empty one (board 5526), a spool's failure ignored until a
    flush asserted (board 5424). Each says why on its line, or in the comment over its statement,
    or fails (board 6908). Tests aside: their files, modules and harnesses."""
    posix = path.as_posix()
    crate = re.search(r"crates/([^/]+)/src/", posix)
    if crate is None or "/tests/" in posix \
            or posix.endswith(("/tests.rs", "_tests.rs", "/testing.rs")) \
            or built_only_in(path, TESTS_AND_HARNESSES):
        return
    lines = text.splitlines()
    for number, line in outside_tests(lines, TESTS_AND_HARNESSES):
        code = line.split("//", 1)[0]
        # What follows a dropped error ending its line, `{` or `=> {`, goes on on the next.
        following = lines[number].split("//", 1)[0] if number < len(lines) else ""
        dropped = any(not (PROPAGATED.match(code, found.end()) or
                           re.fullmatch(r"\s*(?:\|[\w, ]*\|\s*)?(?:=>\s*)?\{\s*",
                                        code[found.end():]) and
                           PROPAGATED.match(following) or
                           found.group().startswith("Err") and "matches!(" in code or
                           found.group() == ".ok()" and
                           erred_again(code[:found.start()], statement_on(lines, number, found.end())))
                      for found in DROPPED.finditer(code))
        follows_await = re.match(r"\s*\.unwrap_or(?:_default|_else)?\(", code) and number > 1 \
            and lines[number - 2].split("//", 1)[0].rstrip().endswith(".await")
        # A `let _ =` its value on the line after.
        let = LET_DROPPED.search(code) and LET_DROPPED.search(f"{code} {following}")
        if not (dropped or follows_await or let) or explained(lines, number):
            continue
        yield Match(path, number, "silent-fallback",
                    "an error dropped, carried on past as an answer: say why on its line or over "
                    "its statement, or let it fail (board 6908)")


@lru_cache(maxsize=1)
def simulated_crates():
    """Use Bazel's transitive graph, including new libraries introduced by a split.
    In a Bazel test, genquery supplies the same labels without a nested Bazel invocation.
    """
    if "TEST_SRCDIR" in os.environ:
        generated = (Path(os.environ["TEST_SRCDIR"]) / os.environ["TEST_WORKSPACE"]
                     / "scripts/tests/madsim_libraries")
        labels = generated.read_text()
        crates = set(re.findall(r"^@{0,2}//crates/([^:/]+):", labels, re.MULTILINE))
    else:
        # Query only //crates/... and //tools/bazel/... instead of deps(madsim_test) so Bazel
        # does not load 680+ external crate packages on a cold CI server; walk the same transitive
        # rule-input closure in Python.
        document = bazel_graph.query(ROOT, "//crates/... + //tools/bazel/...")
        rules = bazel_graph.rules(document)
        seen = bazel_graph.closure(rules, "//crates/cladefs:madsim_test")
        crates = set()
        for label in seen:
            entry = rules.get(label)
            if entry and entry[0] in ("rust_library", "rust_proc_macro"):
                match = re.match(r"^@{0,2}//crates/([^:/]+):", label)
                if match:
                    crates.add(match.group(1))
    # `fuzz_engine` is the host-side fuzz/coverage harness driver (real host corpus/crash I/O,
    # wall-clock watchdog, SanCov table reader), not a simulated daemon/storage crate.
    crates.discard("fuzz_engine")
    if "cladefsd" not in crates:
        raise ValueError("madsim_test no longer links the daemon")
    return crates


# A static's declaration: its name and type.
STATIC = re.compile(r"^\s*(?:pub(?:\([\w:]+\))? )?static (?:mut )?([A-Z_0-9]+)\s*:\s*(.*)")
# A static's type that holds nothing that changes: a string, a slice or array of plain values, a
# number, a flag.
PLAIN_TYPE = re.compile(r"(?:&'static |&)(?:str|\[)|\[&|\[?(?:u|i)(?:8|16|32|64|128|size)\b|bool\b|"
                        r"f(?:32|64)\b|char\b")
# A block of statics: task_local's, one per task, each a node's; thread_local's, one per thread,
# which the simulation's one thread gives every node alike.
STATICS_BLOCK = re.compile(r"\b(task_local|thread_local)!\s*\{")
# What says a static is the process's, or per node: its comment's words, or a cfg that leaves it
# out of the simulation.
PROCESS_WIDE = ("process", "node", "per thread", "outside the simulation", "not(madsim)")


def said_above(lines, number, words):
    """Whether line `number` of `lines`, from 1, or the comments and attributes right over it,
    say one of `words`."""
    said = lines[number - 1].split("//", 1)[1] if "//" in lines[number - 1] else ""
    above = number - 1
    while above >= 1 and lines[above - 1].lstrip().startswith(("//", "#[")):
        said += lines[above - 1]
        above -= 1
    return any(word in said.lower() for word in words)


def process_wide_static(path, text):
    """A static of a daemon's that every simulated host shares: madsim runs them all in one
    process, on one thread, so a mutable static, a thread_local's among them, is one for every
    host, and a host's state kept in one leaks to the others and outlives its kill (board 5450:
    a part cache all hosts shared; board 7451: a lost host's replicator, on the process's
    runtime, went on). Keep per-host state on a Host/Daemon context instead (board 10962), or say
    on its line or in the comments over it why it is the process's or that it is per node (board
    7583). Tests aside: their files, modules and harnesses."""
    posix = path.as_posix()
    crate = re.search(r"crates/([^/]+)/src/", posix)
    if crate is None or crate.group(1) not in simulated_crates() or "/tests/" in posix \
            or "/src/bin/" in posix \
            or posix.endswith(("/tests.rs", "_tests.rs", "/testing.rs")) \
            or built_only_in(path, TESTS_AND_HARNESSES):
        return
    lines = text.splitlines()
    depth, block = 0, None
    for number, line in outside_tests(lines, TESTS_AND_HARNESSES):
        code = line.split("//", 1)[0]
        opened = STATICS_BLOCK.search(code)
        if block is None and opened:
            block, depth = opened.group(1), 0
        in_block = block
        if block is not None:
            depth += brackets(code)
            if depth <= 0:
                block = None
        declared = STATIC.match(code)
        if declared is None or in_block == "task_local" \
                or PLAIN_TYPE.match(declared.group(2)) or said_above(lines, number, PROCESS_WIDE):
            continue
        yield Match(path, number, "process-wide-static",
                    f"`{declared.group(1)}` is one for every host the simulation runs: keep "
                    "per-host state on a Host/Daemon instead, or say why it is the process's "
                    "(board 7583, board 10962)")


# A child process started by hand: std's `Command`, which hands the child the parent's whole
# environment and every descriptor it left open across `exec`.
UNCONFINED_SPAWN = re.compile(r"\bCommand::new\(")
# The processes a tenant's input reaches beside the daemon's crates (the madsim world's): the
# gofer and the helpers' host.
CONFINED_PROCESS_CRATES = {"cladefs_gofer", "unkernel_host"}
# The servers that run inside a guest, whose children (its `mkfs`) are the guest's.
GUEST_CRATES = {"cladefs_lisafs_guest", "cladefs_9p_guest", "cladefs_nfs_guest"}


def unconfined_spawn(path, text):
    """A child process started other than through `confine::spawn::Spawn` in the crates the
    daemon, the gofer and the helpers are built of (board 17799): `Command` alone hands the child
    the parent's environment (the daemon's bucket and KMS credentials) and every descriptor open
    across `exec`, and leaves it running when the parent dies, as the daemon's import tools
    (`mke2fs` reading a tar of a tenant's files) were given its credentials. `confine` itself,
    command-line binaries, tests and their harnesses aside."""
    posix = path.as_posix()
    crate = re.search(r"crates/([^/]+)/src/", posix)
    if crate is None or crate.group(1) in GUEST_CRATES | {"confine"} or "/tests/" in posix \
            or "/src/bin/" in posix or posix.endswith(("/tests.rs", "_tests.rs", "/testing.rs")) \
            or built_only_in(path, TESTS_AND_HARNESSES) \
            or crate.group(1) not in simulated_crates() | CONFINED_PROCESS_CRATES:
        return
    for number, line in outside_tests(text.splitlines(), TESTS_AND_HARNESSES):
        if UNCONFINED_SPAWN.search(line.split("//", 1)[0]):
            yield Match(path, number, "unconfined-spawn",
                        "a child given this process's environment (its credentials) and open "
                        "descriptors, outliving it: spawn it with confine::spawn::Spawn "
                        "(board 17799)")


UNSEEDED_RAND = re.compile(r"(?<!madsim::)\brand::(?:random|thread_rng|rng)\b|\bSystemTime::now\b")
UNSEEDED_RAND_OK = ("outside the simulation", "shuttle", "not(madsim)", "virtual clock")


def unseeded_rand(path, text):
    """Unseeded draws and wall time break replay in the madsim world (board 12982). Draw deterministic
    values from `Bucket::random_u64()` or a seeded RNG instead, or explain on the line / comment
    above why the call is outside the simulation."""
    posix = path.as_posix()
    crate = re.search(r"crates/([^/]+)/src/", posix)
    if crate is None or crate.group(1) not in simulated_crates() or "/tests/" in posix \
            or "/src/bin/" in posix or "/sim/" in posix \
            or posix.endswith(("/tests.rs", "_tests.rs", "/testing.rs")) \
            or built_only_in(path, TESTS_AND_HARNESSES):
        return
    lines = text.splitlines()
    for number, line in outside_tests(lines, TESTS_AND_HARNESSES):
        code = line.split("//", 1)[0]
        # The fallback executes only outside the simulator. Still check other draws on the line.
        code = code.replace("node_local::sim_random_u64().unwrap_or_else(rand::random)", "")
        hit = UNSEEDED_RAND.search(code)
        if hit is None or said_above(lines, number, UNSEEDED_RAND_OK):
            continue
        yield Match(path, number, "unseeded-rand",
                    f"`{hit.group(0)}` in simulation code: use the seeded RNG or virtual clock, "
                    "or explain why it is outside the simulation (board 12982)")


MADSIM_TEMPFILE = re.compile(r"\btempfile::")
UNBIASED_SELECT = re.compile(r"\b(?:(tokio|futures|futures_util)::)?select!")
MADSIM_OK = ("outside the simulation", "not(madsim)")
# Exclude unit/shuttle/loom test cfgs, while keeping `#[cfg(madsim)]` and `feature = "testing"`
# code scanned because `madsim_test` links `*_testing` / `feature = "testing"` helpers.
NON_MADSIM_TESTS = ("test", 'feature="shuttle"', 'feature="loom"')
MADSIM_TEST_SRCS = re.compile(
    r"crates/[^/]+/tests/madsim(?:_fuzz)?(?:/|\.rs$)|crates/cladefs/tests/sim/|crates/cladefs/tests/common/budgets\.rs$"
)


def _madsim_scanned(path, text):
    """Lines of `path` that run under madsim (simulated crates' non-unit-test code plus madsim
    tests), yielding `(number, code, lines)` with `//` comments stripped from `code`."""
    posix = path.as_posix()
    in_madsim_test = bool(MADSIM_TEST_SRCS.search(posix))
    crate = re.search(r"crates/([^/]+)/src/", posix)
    in_sim_src = (
        crate is not None
        and crate.group(1) in simulated_crates()
        and "/tests/" not in posix
        and "/src/bin/" not in posix
        and "/sim/" not in posix
        and not posix.endswith(("/tests.rs", "_tests.rs"))
        and not built_only_in(path, NON_MADSIM_TESTS)
    )
    if not (in_madsim_test or in_sim_src):
        return
    lines = text.splitlines()
    scan = enumerate(lines, 1) if in_madsim_test else outside_tests(lines, NON_MADSIM_TESTS)
    for number, line in scan:
        yield number, line.split("//", 1)[0], lines


def _select_is_biased(lines, number, after_bang):
    """Whether a `select!` at 1-based `number`, column `after_bang` (just past `!`) opens a
    block whose first non-comment token is `biased;`."""
    opened = False
    tail = [lines[number - 1][after_bang:]] + lines[number:]
    for raw in tail:
        code = re.sub(r"/\*.*?\*/", "", raw.split("//", 1)[0]).strip()
        if not code:
            continue
        if not opened:
            if code[0] not in "{([":
                return True
            opened = True
            code = code[1:].strip()
            if not code:
                continue
        return bool(re.match(r"biased\s*;", code))
    return False


def unbiased_select(path, text):
    """Unbiased `tokio::select!` (and `futures::select!`) picks a random starting branch using
    Tokio/futures' OS-seeded thread-local RNG instead of madsim's `GlobalRng` (board 16572). That
    perturbs poll order and `madsim`'s `BinaryHeap` timer layout across replays of the same seed,
    breaking `MADSIM_TEST_CHECK_DETERMINISM=1`. Require `biased;` (or `futures::select_biased!`)
    in simulated crates and madsim tests, or explain why the call is outside the simulation."""
    for number, code, lines in _madsim_scanned(path, text):
        for match in UNBIASED_SELECT.finditer(code):
            if said_above(lines, number, MADSIM_OK):
                continue
            if match.group(1) in ("futures", "futures_util"):
                yield Match(path, number, "unbiased-select",
                            f"`{match.group(1)}::select!` draws OS-seeded randomness outside "
                            "madsim: use `select_biased!` instead (board 16572)")
                continue
            if not _select_is_biased(lines, number, match.end()):
                yield Match(path, number, "unbiased-select",
                            "unbiased `select!` draws OS-seeded RNG outside madsim, breaking "
                            "deterministic replay: add `biased;` (or use `select_biased!` for "
                            "futures), or explain why it is outside the simulation (board 16572)")


def madsim_tempfile(path, text):
    """`tempfile` seeds `fastrand` from `Instant::now()` (simulated `0ns` under madsim) and
    `ThreadId`, so concurrent madsim processes collide in `TMPDIR` and trigger `tempfile`'s
    `getrandom::u64()` re-seed — which madsim interposes onto `GlobalRng`, breaking
    `MADSIM_TEST_CHECK_DETERMINISM=1` (board 14617). Forbid `tempfile::` in madsim tests and in
    non-test, `#[cfg(madsim)]`, and `feature = "testing"` code of simulated crates."""
    for number, code, lines in _madsim_scanned(path, text):
        if not MADSIM_TEMPFILE.search(code) or said_above(lines, number, MADSIM_OK):
            continue
        yield Match(path, number, "madsim-tempfile",
                    "`tempfile::` under madsim collides across concurrent runs and calls "
                    "interposed `getrandom`, breaking determinism (board 14617); use a "
                    "PID/slot-based directory without `tempfile`/`fastrand`/`getrandom`")


FLAT_REFS_LIST_CALL = re.compile(r"(?:\bbucket::list(?:_any)?|\.list(?:_any)?)\s*\(")
REFS_PREFIX_EXPR = re.compile(r"\blayout::(?:origin|references)\s*\(")
REFS_LET_BIND = re.compile(r"\blet\s+(?:mut\s+)?(\w+)\s*=")
AT_PREFIX_ARG = re.compile(r"\bat_prefix\b")


def flat_refs_list(path, text):
    """Flat key-by-key listing under `<C>refs/` or `<C>refs/<at>/` outside tests: ephemeral
    migration, ephemeral promotion, and mirror-pin handoffs write the new key under `<C>refs/<at>/`
    before retiring the old key, so a multi-page flat listing can miss both (boards 18881, 18894;
    TLA+ `writerPrefixes` / `passPrefixes`). Use `bucket_cell::refs::{list, list_bounded, has_any}`
    (delimiter listing of `<C>refs/`) instead, or explain why a flat listing is safe with a
    `flat-refs-list:` comment on the line or above."""
    posix = path.as_posix()
    if "/src/" not in posix or "/tests/" in posix or "/src/bin/" in posix \
            or posix.endswith(("/tests.rs", "_tests.rs", "/testing.rs")) \
            or built_only_in(path, TESTS_AND_HARNESSES):
        return
    lines = text.splitlines()
    # Track recent local bindings initialized from `layout::origin(...)` or `layout::references(...)`.
    recent_vars = {}
    for number, line in outside_tests(lines, TESTS_AND_HARNESSES):
        code = line.split("//", 1)[0]
        bind = REFS_LET_BIND.search(code)
        if bind and REFS_PREFIX_EXPR.search(statement_on(lines, number, bind.start())):
            recent_vars[bind.group(1)] = number
        for call in FLAT_REFS_LIST_CALL.finditer(code):
            stmt = statement_on(lines, number, call.start())
            hits_direct = bool(REFS_PREFIX_EXPR.search(stmt) or AT_PREFIX_ARG.search(stmt))
            hits_var = any(
                number - bound_line <= 20 and re.search(rf"\b{re.escape(var)}\b", stmt)
                for var, bound_line in recent_vars.items()
            )
            if not (hits_direct or hits_var):
                continue
            if said_above(lines, number, ("flat-refs-list:",)):
                continue
            yield Match(
                path, number, "flat-refs-list",
                "flat key-by-key listing under `refs/` or `refs/<at>/` can miss a migrating or "
                "promoting keeper across pages (boards 18881, 18894): use `bucket_cell::refs` "
                "delimiter listing, or justify with a `flat-refs-list:` comment")


SIM_DEFAULT_REQ = re.compile(r"\.\.\s*(?:[A-Za-z0-9_:]*Request|Default)::default\(\)")


def sim_no_default_request(path, text):
    """Unified simulator code (`crates/cladefs/tests/sim/`) must construct every control-API
    request field explicitly (no `..Default::default()` or `..*Request::default()`), so newly added
    proto fields force a compile-time decision in the simulator instead of silently defaulting."""
    posix = path.as_posix()
    if "crates/cladefs/tests/sim/" not in posix:
        return
    for number, line in enumerate(text.splitlines(), 1):
        code = line.split("//", 1)[0]
        if SIM_DEFAULT_REQ.search(code):
            yield Match(
                path, number, "sim-no-default-request",
                "construct proto request fields explicitly in `tests/sim/` (via `sim/rpc.rs`) "
                "instead of using `..Default::default()` / `..*Request::default()`")


# Each rule, and the mutants of the bugs it is from.
RULES = [
    (outside_the_seam, []),
    (off_host_fs, []),
    (async_host_fs, []),
    (silent_fallback, []),
    (process_wide_static, []),
    (unseeded_rand, []),
    (madsim_tempfile, []),
    (unbiased_select, []),
    (sim_no_default_request, []),
    (flat_refs_list, [
        "writer-cleanup-flat-lists-refs",
        "collector-stale-pin-relist-flat-lists-refs",
        "collector-needing-flat-lists-refs",
    ]),
    (unconfined_spawn, []),
    (mixed_orderings, [
        "occurrence-happens-relaxed", "occurrence-listens-relaxed", "answers-release-no-capacity",
        "capacities-read-relaxed",
    ]),
    (pattern_rule(
        "unbounded-semaphore", r"Semaphore::MAX_PERMITS",
        "a semaphore of every permit bounds nothing: as page-ins of every fault at once, the "
        "daemon's memory past its budget (TASK-149.17)"),
     ["page-ins-of-every-fault-at-once"]),
    (pattern_rule(
        "bytes-copied", r"\bBytes::copy_from_slice\b",
        "copies a buffer Bytes::clone would share: as each upload's retry copied its segment "
        "(TASK-330); copy only what must outlive a borrow, and say so with to_vec"),
     ["uploads-copied-each-try"]),
]


def check(paths):
    """Every rule's matches in `paths`."""
    return [match for path in paths for file in rust_files(path)
            for text in [file.read_text(errors="replace")]
            for rule, _ in RULES for match in rule(file, text)]


def with_mutant(rule, patch):
    """What rule matches in a copy of the files patch changes, or why it can't."""
    def prepare(tree, touched):
        for path in touched:
            (tree / path).parent.mkdir(parents=True, exist_ok=True)
            (tree / path).write_bytes((ROOT / path).read_bytes())

    def matches(rule, tree, touched):
        files = [tree / path for path in touched if path.endswith(".rs")]
        return [match for file in files for match in rule(file, file.read_text())]

    return mutant_rules.with_mutant(rule, patch, prepare, matches)


def check_mutants():
    patches = mutant_patches()
    reasons = mutant_rules.unruled(UNRULED)
    rules = ((rule.__name__, rule, mutants) for rule, mutants in RULES)
    return mutant_rules.check_mutants(rules, patches, patches.get, with_mutant, reasons,
                                      "scripts/rust-rules/unruled")


def main():
    if not sys.argv[1:] and not any((ROOT / "crates").glob("*/src/**/*.rs")):
        sys.exit("rust-rules: no workspace sources")
    if sys.argv[1:] == ["--mutants"]:
        failures = check_mutants()
    else:
        failures = check([Path(path) for path in sys.argv[1:]] or [ROOT / "crates"])
    print("".join(f"{failure}\n" for failure in failures), end="")
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
