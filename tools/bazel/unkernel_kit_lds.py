# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

"""Places a fused guest program's data before the kernel's `_end` in a unikernel kit's linker script.

`unkernel`'s `kernel/build.sh unikernel-base` does the same edit: a program linked into the kernel
brings `.tdata`, `.tbss`, `.data.*` and `.bss.*` sections of its own, and unless they land before
`_end`, Linux's memblock hands their pages out as free memory.

Usage: unkernel_kit_lds.py IN OUT
"""

import sys

_NEEDLE = " _end = .;"
_PROGRAM_SECTIONS = (
    " . = ALIGN(16); .tdata : AT(ADDR(.tdata) - 0) { *(.tdata .tdata.*) }\n"
    " . = ALIGN(16); .uk.data : AT(ADDR(.uk.data) - 0) { *(.data.*) *(.sdata .sdata.*) *(.PyRuntime) }\n"
    " . = ALIGN(16); .tbss : AT(ADDR(.tbss) - 0) { *(.tbss .tbss.*) }\n"
    " . = ALIGN(16); .uk.bss : AT(ADDR(.uk.bss) - 0) { *(.bss.*) }\n"
    " . = ALIGN(4096);\n"
)


def main(src: str, dst: str) -> None:
    with open(src, encoding="utf-8") as f:
        text = f.read()
    if text.count(_NEEDLE) != 1:
        raise SystemExit(f"{src}: expected exactly one {_NEEDLE.strip()!r}")
    with open(dst, "w", encoding="utf-8") as f:
        f.write(text.replace(_NEEDLE, _PROGRAM_SECTIONS + _NEEDLE, 1))


if __name__ == "__main__":
    if len(sys.argv) != 3:
        raise SystemExit(__doc__)
    main(sys.argv[1], sys.argv[2])
