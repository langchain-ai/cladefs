# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

"""Read the last counts per kind from an extent daemon stats file."""


def fields(path, *, kinds=None):
    """Keep raw values for guest results, decimal counts only for budgets."""
    kept = {}
    for line in path.read_text(errors="replace").splitlines():
        kind, _, counts = line.partition(": ")
        if kinds is None:
            kept[kind] = {name: int(count) for name, _, count in
                          (word.partition("=") for word in counts.split()) if count.isdigit()}
        elif kind in kinds:
            kept[kind] = dict(word.split("=", 1) for word in counts.split() if "=" in word)
    return kept
