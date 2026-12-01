# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

"""Tests for scripts/xfs-image.py (Bookworm mkfs.xfs protofile generation from tar/cpio)."""

import io
import shutil
import stat
import tarfile
import tempfile
import unittest
from pathlib import Path

import script

xfs_image = script.load("xfs-image")


def build_newc_cpio(entries):
    """Build an SVR4 newc ('070701') cpio archive from (name, mode, data, major, minor) tuples."""
    buf = bytearray()
    for ino, (name, mode, data, major, minor) in enumerate(entries, start=1):
        name_bytes = name.encode("utf-8") + b"\x00"
        header = (
            f"070701{ino:08X}{mode:08X}{0:08X}{0:08X}{1:08X}{0:08X}{len(data):08X}"
            f"{0:08X}{0:08X}{major:08X}{minor:08X}{len(name_bytes):08X}{0:08X}"
        ).encode("ascii")
        buf.extend(header)
        buf.extend(name_bytes)
        while len(buf) % 4:
            buf.append(0)
        buf.extend(data)
        while len(buf) % 4:
            buf.append(0)
    trailer = b"TRAILER!!!\x00"
    buf.extend(
        f"070701{0:08X}{0:08X}{0:08X}{0:08X}{1:08X}{0:08X}{0:08X}"
        f"{0:08X}{0:08X}{0:08X}{0:08X}{len(trailer):08X}{0:08X}".encode("ascii")
    )
    buf.extend(trailer)
    while len(buf) % 4:
        buf.append(0)
    return bytes(buf)


def has_xfs_tools():
    try:
        xfs_image.find_tool("mkfs.xfs")
        xfs_image.find_tool("xfs_db")
        return True
    except FileNotFoundError:
        return False


class XfsImageTests(unittest.TestCase):
    def test_cpio_with_dev_console_produces_valid_protofile_without_mknod(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            cpio_path = td / "initramfs.cpio"
            cpio_path.write_bytes(build_newc_cpio([
                ("init", stat.S_IFREG | 0o755, b"#!/bin/sh\n", 0, 0),
                ("sbin", stat.S_IFDIR | 0o755, b"", 0, 0),
                ("sbin/libmachine-agent", stat.S_IFREG | 0o755, b"ELF", 0, 0),
                ("dev", stat.S_IFDIR | 0o755, b"", 0, 0),
                ("dev/console", stat.S_IFCHR | 0o600, b"", 5, 1),
                ("bin", stat.S_IFDIR | 0o755, b"", 0, 0),
                ("bin/sh", stat.S_IFLNK | 0o777, b"/bin/busybox", 0, 0),
            ]))
            files_dir = td / "files"
            files_dir.mkdir()
            root = xfs_image.load_cpio_newc(cpio_path, files_dir)
            proto = td / "xfs.proto"
            xfs_image.write_protofile(root, proto)
            text = proto.read_text()
            self.assertTrue(text.startswith("/\n0 0\nd--755 0 0\n"))
            self.assertIn("console c--600 0 0 5 1\n", text)
            self.assertIn("sh l--777 0 0 /bin/busybox\n", text)
            self.assertIn("init ---755 0 0 ", text)
            self.assertIn("libmachine-agent ---755 0 0 ", text)
            if has_xfs_tools():
                out = td / "rootfs.img"
                xfs_image.build_image(
                    cpio_path=cpio_path,
                    size_bytes=320 << 20,
                    out_path=out,
                    verify_paths=["init", "sbin/libmachine-agent", "dev/console"],
                )
                self.assertEqual(out.stat().st_size, 320 << 20)

    def test_tar_with_hardlinks_and_symlinks_produces_valid_protofile(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            tar_path = td / "rootfs.tar"
            with tarfile.open(tar_path, "w") as tf:
                payload = b"#!/bin/sh\necho hi\n"
                info = tarfile.TarInfo("sbin/libmachine-init")
                info.size = len(payload)
                info.mode = 0o755
                tf.addfile(info, io.BytesIO(payload))

                hl = tarfile.TarInfo("sbin/init-link")
                hl.type = tarfile.LNKTYPE
                hl.linkname = "sbin/libmachine-init"
                tf.addfile(hl)

                sym = tarfile.TarInfo("init")
                sym.type = tarfile.SYMTYPE
                sym.linkname = "sbin/libmachine-init"
                tf.addfile(sym)

            files_dir = td / "files"
            files_dir.mkdir()
            root = xfs_image.load_tar(tar_path, files_dir)
            proto = td / "xfs.proto"
            xfs_image.write_protofile(root, proto)
            text = proto.read_text()
            self.assertIn("libmachine-init ---755 0 0 ", text)
            self.assertIn("init-link ---755 0 0 ", text)
            self.assertIn("init l--777 0 0 sbin/libmachine-init\n", text)
            if has_xfs_tools():
                out = td / "rootfs.img"
                xfs_image.build_image(
                    tar_path=tar_path,
                    size_bytes=320 << 20,
                    out_path=out,
                    verify_paths=["sbin/libmachine-init", "sbin/init-link", "init"],
                )
                self.assertEqual(out.stat().st_size, 320 << 20)


if __name__ == "__main__":
    unittest.main()
