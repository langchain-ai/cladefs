# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

"""The guest servers make raw system calls through their typed wrappers alone
(cladefs_lisafs_guest::sys), never `libc::syscall` directly, and pass wide (`c_long` or pointer)
arguments to variadic `libc::ioctl` / `libc::fcntl`: on wasm64, musl reads `va_arg(ap, unsigned
long)` / `va_arg(ap, void *)`, so passing a 32-bit `int` leaves the upper 32 bits uninitialized
(or shifts later `syscall()` arguments out of place)."""

import re
import unittest
from pathlib import Path

CRATES = Path(__file__).resolve().parent.parent.parent / "crates"
GUESTS = ("cladefs_lisafs_guest", "cladefs_9p_guest", "cladefs_nfs_guest", "cladefs_guest")
# The wrappers, which pass every argument as a long.
WRAPPERS = {"cladefs_lisafs_guest/src/sys.rs"}
RAW = re.compile(r"\blibc::syscall\s*\(")
# Variadic `libc::ioctl(fd, req, arg)` / `libc::fcntl(fd, cmd, arg)` with a 3rd argument.
# The 3rd argument must be a pointer (`&...`, `*_ptr`, `.as_ptr()`, `.as_mut_ptr()`, `null*`) or an
# explicit `c_long` (`c_long::from(...)`, `as libc::c_long`, `as c_long`).
VARARG_CALL = re.compile(r"\blibc::(ioctl|fcntl)\s*\(([^;]*)\)")
WIDE_ARG = re.compile(
    r"(^&|\b(?:libc::)?c_long::from\s*\(|\bas\s+(?:libc::)?c_long\b"
    r"|\.as_(?:mut_)?ptr\s*\(|\bptr::null(?:_mut)?\s*\(|_ptr\b)"
)


def _split_top_level_args(text):
    args = []
    depth = 0
    start = 0
    for i, ch in enumerate(text):
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            if depth == 0:
                args.append(text[start:i].strip())
                return args
            depth -= 1
        elif ch == "," and depth == 0:
            args.append(text[start:i].strip())
            start = i + 1
    if text[start:].strip():
        args.append(text[start:].strip())
    return args


def raw_calls():
    for crate in GUESTS:
        for path in sorted((CRATES / crate / "src").rglob("*.rs")):
            rel = str(path.relative_to(CRATES))
            if rel in WRAPPERS:
                continue
            for number, line in enumerate(path.read_text().splitlines(), 1):
                if RAW.search(line) and not line.lstrip().startswith("//"):
                    yield f"crates/{rel}:{number}: {line.strip()}"


def narrow_vararg_calls():
    for crate in GUESTS:
        for path in sorted((CRATES / crate / "src").rglob("*.rs")):
            rel = str(path.relative_to(CRATES))
            text = path.read_text()
            for m in VARARG_CALL.finditer(text):
                line_start = text.rfind("\n", 0, m.start()) + 1
                if text[line_start:m.start()].lstrip().startswith("//"):
                    continue
                args = _split_top_level_args(m.group(2))
                if len(args) >= 3 and not WIDE_ARG.search(args[2]):
                    lineno = text.count("\n", 0, m.start()) + 1
                    yield f"crates/{rel}:{lineno}: libc::{m.group(1)} 3rd arg `{args[2]}` is not c_long/pointer"


class GuestSyscalls(unittest.TestCase):
    def test_raw_syscalls_go_through_the_wrappers(self):
        self.assertEqual(list(raw_calls()), [])

    def test_variadic_ioctl_and_fcntl_pass_wide_args(self):
        self.assertEqual(list(narrow_vararg_calls()), [])

    def test_a_raw_call_is_found(self):
        self.assertTrue(RAW.search("    unsafe { libc::syscall(libc::SYS_statx, fd, path) }"))
        self.assertFalse(RAW.search("    crate::sys::statx(fd, path, 0, 0, buf)"))

    def test_narrow_fcntl_arg_is_caught(self):
        m = VARARG_CALL.search("unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) }")
        self.assertIsNotNone(m)
        args = _split_top_level_args(m.group(2))
        self.assertFalse(WIDE_ARG.search(args[2]))
        m_ok = VARARG_CALL.search("unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0 as libc::c_long) }")
        self.assertTrue(WIDE_ARG.search(_split_top_level_args(m_ok.group(2))[2]))


if __name__ == "__main__":
    unittest.main()
