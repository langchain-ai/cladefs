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


def fork_point(git, base, head):
    """Where `head` left `base`: what a pull request's squash lands its whole change on."""
    return git("merge-base", base, head).strip()


def run(doc, staged, history, squashed, trailer, *, issue, accepted, refused, advice):
    """`squashed(base, head)` is what `head`'s change since it left `base` does as one commit: a
    pull request's squash merge, the only merge main takes, whose message is the request's title
    and description, not its commits' (board 19010)."""
    parser = argparse.ArgumentParser(description=doc.split("\n\n")[0])
    parser.add_argument("range", nargs="?", help="the commits to check, as git rev-list takes")
    parser.add_argument("--staged", action="store_true", help="check what is staged")
    parser.add_argument("--squash", metavar="BASE...HEAD",
                        help="check HEAD's change since it left BASE as one commit, as a squash "
                             "merge lands it, its message --message's")
    parser.add_argument("--message", help="the commit message's file, with --staged or --squash")
    args = parser.parse_args()
    if sum((args.staged, bool(args.range), bool(args.squash))) != 1:
        parser.error("give a range, --squash or --staged")
    if args.squash:
        base, dots, head = args.squash.partition("...")
        if not (base and dots and head):
            parser.error("--squash takes BASE...HEAD")
        if not args.message:
            parser.error("--squash needs --message: the squash commit's")
        checked = [("squash", squashed(base, head), open(args.message).read())]
    elif args.staged:
        message = open(args.message).read() if args.message else ""
        checked = [("staged", staged(), message)]
    else:
        if args.message:
            parser.error("a range's commits have their own messages")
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
