# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

"""Revision selection, staged messages and reporting for the commit gates."""

import argparse


def commits(git, revisions, *, merges):
    """Visit oldest first. Only the format gate checks merges and needs their parents."""
    options = ("--reverse", "--parents") if merges else ("--no-merges", "--reverse")
    listed = git("rev-list", *options, revisions)
    for line in (listed.splitlines() if merges else listed.split()):
        sha, *parents = line.split()
        if merges and not parents:
            continue
        yield sha, parents


def message(git, sha):
    return git("log", "-1", "--format=%B", sha)


def run(doc, staged, history, trailer, *, issue, accepted, refused, advice):
    parser = argparse.ArgumentParser(description=doc.split("\n\n")[0])
    parser.add_argument("range", nargs="?", help="the commits to check, as git rev-list takes")
    parser.add_argument("--staged", action="store_true", help="check what is staged")
    parser.add_argument("--message", help="the commit message's file, with --staged")
    args = parser.parse_args()
    if args.staged == bool(args.range):
        parser.error("give a range or --staged")
    if args.staged:
        message = open(args.message).read() if args.message else ""
        checked = [("staged", staged(), message)]
    else:
        checked = history(args.range)

    status = 0
    for name, found, message in checked:
        if not found:
            continue
        said = trailer.search(message)
        print(f"{name}: {issue}, " + (accepted if said else refused))
        for flag in found:
            print(f"  {flag}")
        if not said:
            print(advice)
            status = 1
    return status
