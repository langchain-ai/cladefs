# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

"""Tests for scripts/xfs-image.py (Bookworm mkfs.xfs protofile & verification)."""

import io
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
    def test_cpio_preserves_dev_console_and_tmp_sticky_bit_without_mknod(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            cpio_path = td / "initramfs.cpio"
            cpio_path.write_bytes(build_newc_cpio([
                ("init", stat.S_IFREG | 0o755, b"#!/bin/sh\n", 0, 0),
                ("sbin", stat.S_IFDIR | 0o755, b"", 0, 0),
                ("sbin/libmachine-agent", stat.S_IFREG | 0o755, b"ELF", 0, 0),
                ("dev", stat.S_IFDIR | 0o755, b"", 0, 0),
                ("dev/console", stat.S_IFCHR | 0o600, b"", 5, 1),
                ("tmp", stat.S_IFDIR | 0o1777, b"", 0, 0),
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
            self.assertEqual(
                xfs_image.collect_sticky_nodes(root),
                [("/tmp", stat.S_IFDIR | 0o1777)],
            )
            if has_xfs_tools():
                out = td / "rootfs.img"
                xfs_image.build_image(
                    cpio_path=cpio_path,
                    size_bytes=320 << 20,
                    out_path=out,
                    verify_paths=["init", "sbin/libmachine-agent", "dev/console", "tmp"],
                )
                self.assertEqual(out.stat().st_size, 320 << 20)
                xfs_db = xfs_image.find_tool("xfs_db")
                mode, _ = xfs_image._xfs_db_stat(xfs_db, out, "/tmp")
                self.assertEqual(mode, stat.S_IFDIR | 0o1777)

                # Verify modern reflink=1 default (XFS_SB_FEAT_RO_COMPAT_REFLINK = 0x4)
                # and metadir=0 (XFS_SB_FEAT_INCOMPAT_METADIR = 0x100).
                import re
                import subprocess

                sb = subprocess.run(
                    [xfs_db, "-r", "-c", "sb 0", "-c", "print features_ro_compat features_incompat", str(out)],
                    capture_output=True,
                    text=True,
                    check=True,
                )
                ro_compat = int(re.search(r"features_ro_compat\s*=\s*(0x[0-9a-fA-F]+)", sb.stdout).group(1), 16)
                incompat = int(re.search(r"features_incompat\s*=\s*(0x[0-9a-fA-F]+)", sb.stdout).group(1), 16)
                self.assertNotEqual(ro_compat & 0x4, 0, f"expected reflink=1 in features_ro_compat=0x{ro_compat:x}")
                self.assertEqual(incompat & 0x100, 0, f"expected metadir=0 in features_incompat=0x{incompat:x}")

    def test_verify_traverses_merged_usr_sbin_symlink(self):
        """Hotbed review 305 #1777: merged-/usr `/sbin -> usr/sbin` must resolve cleanly."""
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            cpio_path = td / "merged.cpio"
            cpio_path.write_bytes(build_newc_cpio([
                ("sbin", stat.S_IFLNK | 0o777, b"usr/sbin", 0, 0),
                ("usr", stat.S_IFDIR | 0o755, b"", 0, 0),
                ("usr/sbin", stat.S_IFDIR | 0o755, b"", 0, 0),
                ("usr/sbin/libmachine-init", stat.S_IFREG | 0o755, b"ELF", 0, 0),
            ]))
            if has_xfs_tools():
                out = td / "merged.img"
                xfs_image.build_image(
                    cpio_path=cpio_path,
                    size_bytes=320 << 20,
                    out_path=out,
                    verify_paths=["sbin/libmachine-init"],
                )
                with self.assertRaises(RuntimeError):
                    xfs_image.verify_xfs_paths(out, ["sbin/nonexistent"])

    def test_unprivileged_tar_rejects_hardlinks_instead_of_duplicating(self):
        """Hotbed review 305 #1779: protofile mode must not silently duplicate hard links."""
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            tar_path = td / "hardlink.tar"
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

            files_dir = td / "files"
            files_dir.mkdir()
            with self.assertRaisesRegex(ValueError, "hard link"):
                xfs_image.load_tar(tar_path, files_dir)

    def test_parse_xfs_db_ls_handles_spaces_in_filenames(self):
        """Hotbed review 307 #1799 & review 309 #1810: inode-based xfs_db ls parsing preserves
        leading, internal, and trailing spaces verbatim."""
        sample = (
            b"8          128                directory      0x0000002e   1 . (good)\n"
            b"10         128                directory      0x0000172e   2 .. (good)\n"
            b"12         131                directory      0xf16f98da  14 dir with space (good)\n"
            b"16         132                regular        0x09130f74   9 two words (good)\n"
            b"20         133                regular        0x12345678   5  data (good)\n"
            b"24         134                regular        0x87654321   6 trail  (good)\n"
        )
        entries = xfs_image._parse_xfs_db_ls(sample)
        self.assertEqual(entries["dir with space"], 131)
        self.assertEqual(entries["two words"], 132)
        self.assertEqual(entries[" data"], 133)
        self.assertNotIn("data ", entries)
        self.assertEqual(entries["trail "], 134)


if __name__ == "__main__":
    unittest.main()
