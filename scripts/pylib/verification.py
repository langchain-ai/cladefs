# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

"""Strict and historical readers of the subsystem verification map."""

import re

MAP = "scripts/subsystem-verification"
KINDS = {"madsim", "shuttle", "hostile", "transient", "fuzz", "e2e"}


def entries(text):
    for number, line in enumerate(text.splitlines(), 1):
        words = line.split("#", 1)[0].split()
        if words:
            yield number, line.startswith(" "), words


def registry(text):
    roles, files, cases = {}, {}, {}
    crate = case = None
    for number, indented, words in entries(text):
        if words[0] == "crate":
            _, crate, role = words
            if crate in roles or role not in {"production", "harness", "examples"}:
                raise ValueError(f"{MAP}:{number}: duplicate crate or unknown role")
            roles[crate] = role
            case = None
        elif words[0] in KINDS and crate:
            kind, target, source, name, *only = words
            if not re.fullmatch(r"//crates/[\w-]+:[\w-]+", target):
                raise ValueError(f"{MAP}:{number}: expected a single Bazel label")
            # The OS a schedule alone is built on, which the Shuttle runner's check of a binary
            # reads (tools/bazel/run_isolated_rust_test.py); no other kind's runner checks one.
            if only and (kind != "shuttle" or only != ["linux"]):
                raise ValueError(f"{MAP}:{number}: only a shuttle schedule names its OS, linux")
            case = (kind, target, source, name)
            cases[case] = number
        elif case and indented:
            for module in words:
                path = f"{crate}/src/{module}"
                if path in files:
                    raise ValueError(f"{MAP}:{number}: duplicate {path}")
                files[path] = case
        else:
            raise ValueError(f"{MAP}:{number}: expected a crate, test or module")
    if not cases or set(cases) != set(files.values()):
        raise ValueError(f"{MAP}: empty map or test without modules")
    return roles, files


def registered(text):
    """Read historical entries by indentation, without enforcing today's kinds or roles."""
    crate = None
    case = ()
    paths = set()
    for _, indented, fields in entries(text or ""):
        if fields[0] == "crate":
            crate, case = fields[1], ()
        elif crate and indented:
            paths.update((f"crates/{crate}/src/{name}", case) for name in fields)
        else:
            case = tuple(fields)
    return paths
