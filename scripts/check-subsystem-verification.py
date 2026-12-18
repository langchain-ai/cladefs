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

import argparse
import re
import sys

from pylib import bazel_graph
from pylib.repo import ROOT
from pylib.verification import MAP, registry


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
    document = bazel_graph.query(ROOT, "//crates/...")
    check_schedules(document, schedules)
    return bazel_graph.rules(document, include_args=True)


def closure(rules, target):
    if not rules.get(target, ("",))[0].endswith("_test"):
        raise ValueError(f"{target} is not a live test rule")
    return bazel_graph.closure(rules, target)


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


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inventory-only", action="store_true",
                        help="check the registry and workspace sources without querying Bazel")
    args = parser.parse_args(argv)
    roles, files = registry((ROOT / MAP).read_text())
    inventory(ROOT, roles, files)
    if args.inventory_only:
        return
    rules = graph({case[1] for case in files.values()},
                  {case[1] for case in files.values() if case[0] == "shuttle"})
    verify(ROOT, files, rules)


if __name__ == "__main__":
    try:
        main()
    except ValueError as error:
        sys.exit(f"subsystem-verification: {error}")
