# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

"""Apply hand mutants in temporary trees and check rule coverage."""

import re
import subprocess
import tempfile
from pathlib import Path


def unruled(path):
    """Each mutant no rule finds, and why."""
    reasons = {}
    for line in path.read_text().splitlines():
        if line and not line.startswith("#"):
            name, _, why = line.partition(": ")
            reasons[name] = why
    return reasons


def with_mutant(rule, patch, prepare, matches, *, validate=None):
    """Ask the caller which sources to copy and how to match them in the patched tree."""
    touched = re.findall(r"^\+\+\+ b/(\S+)", patch.read_text(), re.MULTILINE)
    if validate:
        problem = validate(touched)
        if problem:
            return None, problem
    with tempfile.TemporaryDirectory() as copy:
        tree = Path(copy)
        prepare(tree, touched)
        applied = subprocess.run(["patch", "-s", "-F0", "-p1", "-d", copy], input=patch.read_text(),
                                 capture_output=True, text=True)
        if applied.returncode != 0:
            return None, f"doesn't apply: {applied.stdout}{applied.stderr}"
        return matches(rule, tree, touched), None


def check_mutants(rules, patches, patch_for, check, reasons, inventory):
    """Each rule's mutants it matches, and each mutant a rule's or unruled: the failures."""
    failures = []
    ruled = {}
    for name, rule, mutants in rules:
        for mutant in mutants:
            ruled[mutant] = name
            patch = patch_for(mutant)
            if patch is None:
                failures.append(f"{name}: no mutant {mutant}")
                continue
            found, why_not = check(rule, patch)
            if why_not:
                failures.append(f"{name}: {mutant} {why_not}")
            elif not found:
                failures.append(f"{name}: matches nothing with {mutant} in")
    for mutant in patches:
        if mutant not in ruled and mutant not in reasons:
            failures.append(f"{mutant}: no rule names it, nor {inventory}")
    for mutant, why in reasons.items():
        if mutant in ruled:
            failures.append(f"{mutant}: named by {ruled[mutant]}, and unruled too")
        elif patch_for(mutant) is None:
            failures.append(f"{inventory}: no mutant {mutant}")
        elif not why:
            failures.append(f"{inventory}: {mutant} says no why")
    return failures
