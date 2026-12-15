#!/usr/bin/env python3
# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.
"""Check the workspace's verification map against source files and Bazel's actual graph.

One stanza per crate. The role is explicit, and each test line owns the exact modules
following it, relative to src/. No wildcards: splitting a module requires a decision.
A named case guards against a test target left empty by a trim. This checks wiring,
not runtime line coverage (in particular for platform-specific branches).
"""

import re
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MAP = "scripts/subsystem-verification"
KINDS = {"madsim", "shuttle", "hostile", "transient", "fuzz", "e2e"}


def registry(text):
    roles, files, cases = {}, {}, {}
    crate = case = None
    for number, line in enumerate(text.splitlines(), 1):
        words = line.split("#", 1)[0].split()
        if not words:
            continue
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
        elif case and line.startswith(" "):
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


def inventory(root, roles, files):
    members = {p.parent.name for p in (root / "crates").glob("*/Cargo.toml")}
    module = (root / "MODULE.bazel").read_text()
    manifests = re.search(r"(?ms)^_MEMBER_MANIFESTS\s*=\s*\[(.*?)^\]", module)
    if not manifests:
        raise ValueError("cannot find _MEMBER_MANIFESTS in MODULE.bazel")
    bazel = set(re.findall(r'"//crates/([^/"]+):Cargo.toml"', manifests[1]))
    if not members or members != bazel or members != set(roles):
        raise ValueError(f"workspace mismatch: MODULE.bazel {sorted(members ^ bazel)}, "
                         f"roles {sorted(members ^ set(roles))}")
    sources = {str(p.relative_to(root / "crates")) for p in (root / "crates").glob("*/src/**/*.rs")
               if roles[p.relative_to(root / "crates").parts[0]] != "examples"}
    if sources != set(files):
        raise ValueError(f"unregistered modules {sorted(sources - files.keys())}, "
                         f"stale modules {sorted(files.keys() - sources)}")
    for crate, role in roles.items():
        if role == "examples":
            if crate != "cladefs-examples":
                raise ValueError(f"{crate} cannot opt out of production checks")
        elif not any(p.startswith(crate + "/") for p in files):
            raise ValueError(f"{crate} has no registered modules")


def check_schedules(document, targets):
    """The source closure survives disabling a feature or narrowing an isolated test filter."""
    rules = {r.get("name"): r for r in document.findall("rule")}
    for target in targets:
        wrapper = rules.get(target)
        binary = rules.get(target + "_bin")
        if wrapper is None or binary is None:
            raise ValueError(f"{target} needs a live isolated test and its binary")
        features = {entry.get("value") for entry in binary.findall("list[@name='crate_features']/string")}
        filters = [entry.get("value") for entry in wrapper.findall("list[@name='args']/string")][1:]
        if "shuttle" not in features or filters != ["shuttle_tests::"]:
            raise ValueError(f"{target} must enable shuttle and run all shuttle_tests:: cases")


def graph(targets, schedules):
    # Query //crates/... directly instead of deps(set(...)): closure() only follows //crates/
    # edges, so avoiding deps() skips loading //gpl, //vendor, and 680+ external crate packages
    # (saving ~6 min and ~2.7 GiB of repo fetches in test (scripts) and dropping submodules: true)
    # while still seeing the union of select() branches, including Apple Silicon tests on Linux.
    xml = subprocess.check_output(["bazel", "query", "--noimplicit_deps", "--output=xml",
                                   "//crates/..."], cwd=ROOT)
    document = ET.fromstring(xml)
    check_schedules(document, schedules)
    return {rule.attrib["name"]: (rule.attrib["class"],
            {child.attrib["name"] for child in rule.findall("rule-input")},
            [arg.attrib["value"] for arg in rule.findall("list[@name='args']/string")])
            for rule in document.findall("rule")}


def closure(rules, target):
    if not rules.get(target, ("",))[0].endswith("_test"):
        raise ValueError(f"{target} is not a live test rule")
    seen, todo = set(), [target]
    while todo:
        label = todo.pop()
        if label not in seen:
            seen.add(label)
            if label in rules:
                todo.extend(rules[label][1])
    return seen


def verify(root, files, rules):
    dependencies = {case[1]: closure(rules, case[1]) for case in set(files.values())}
    for kind, target, source, name in set(files.values()):
        inputs = dependencies[target]
        if "//crates/" + source.replace("/", ":", 1) not in inputs:
            raise ValueError(f"{source} is not built by {target}")
        body = (root / "crates" / source).read_text()
        test = r"(?m)^\s*#\[(?:[\w:]+::)?test(?:\(.*\))?\]\s*"
        # A dedicated guest test selects one otherwise ignored case. Require the
        # full libtest path and exact selection so an empty run cannot count.
        if "::" in name:
            args = rules[target][2]
            if [arg for arg in args if arg != "--nocapture"] != ["--ignored", "--exact", name]:
                raise ValueError(f"{target}: must select ignored case {name} exactly")
            test += r"#\[ignore(?:\s*=\s*[^\]]+)?\]\s*"
        test += r"(?:async\s+)?fn\s+"
        match = re.search(test + re.escape(name.split("::")[-1]) + r"\s*\(", body)
        if not match or re.search(r"#\[ignore[^\]]*\]\s*$", body[:match.start()]):
            raise ValueError(f"{target}: missing {kind} case {source}::{name}")
    for module, (_, target, _, _) in files.items():
        crate, path = module.split("/", 1)
        inputs = dependencies[target]
        if f"//crates/{crate}:{path}" not in inputs:
            raise ValueError(f"{module} is outside {target}'s dependency closure")


def main():
    roles, files = registry((ROOT / MAP).read_text())
    inventory(ROOT, roles, files)
    rules = graph({case[1] for case in files.values()},
                  {case[1] for case in files.values() if case[0] == "shuttle"})
    verify(ROOT, files, rules)


if __name__ == "__main__":
    try:
        main()
    except ValueError as error:
        sys.exit(f"subsystem-verification: {error}")
