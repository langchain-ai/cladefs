# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

"""Print the TLX search budget in MiB for one concurrent Bazel action."""

import os
from pathlib import Path


def limits(root, groups):
    # A process can see the worker's entire RAM even in a smaller cgroup.
    # Check ancestors too, including the root of a private cgroup namespace.
    for line in groups.splitlines():
        _, controllers, group = line.split(":", 2)
        if not controllers:
            base, files = root, ("memory.max", "memory.high")
        elif "memory" in controllers.split(","):
            base, files = root / "memory", ("memory.limit_in_bytes",)
        else:
            continue
        directory = base / group.lstrip("/")
        if ".." in directory.parts:
            directory = base
        while True:
            for name in files:
                try:
                    value = (directory / name).read_text().strip()
                except FileNotFoundError:
                    continue
                if value != "max":
                    yield int(value)
            if directory == base:
                break
            directory = directory.parent


def budget(memory, root, groups):
    # Hotbed allows one action per 2 GiB. Leave half for Bazel, codegen
    # and TLX's soft-limit overshoot. Two actions can share a 4 GiB run.
    available = min([memory, *limits(root, groups)])
    mib = min(1024, available // (4 << 20))
    if mib < 1:
        raise ValueError("too little memory for a TLX search")
    return mib


if __name__ == "__main__":
    memory = os.sysconf("SC_PHYS_PAGES") * os.sysconf("SC_PAGE_SIZE")
    if os.environ.get("HOTBED_MEMORY_BYTES"):
        memory = min(memory, int(os.environ["HOTBED_MEMORY_BYTES"]))
    groups = Path("/proc/self/cgroup")
    print(budget(memory, Path("/sys/fs/cgroup"), groups.read_text() if groups.exists() else ""))
