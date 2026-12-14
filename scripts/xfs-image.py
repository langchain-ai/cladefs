#!/usr/bin/env python3
# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

"""Build a sparse DAX-compatible XFS disk image from a tar or newc cpio archive.

- For `--cpio` (used unprivileged by `arm64-guest.sh`), builds a Bookworm-compatible
  textual protofile (`mkfs.xfs -p <protofile>`) so neither root privileges nor
  `CAP_MKNOD` are required (character/block device nodes such as `/dev/console` are
  encoded directly in the protofile), and restores any sticky bits (`0o1000`, e.g.
  `/tmp`) via `xfs_db -x`.
- For `--tar` when running as root (e.g. inside `docker run --privileged` in
  `linux-test-env.sh`), formats an empty DAX-compatible XFS image and populates it
  via a loopback mount so filenames with spaces, hard links, sticky bits, and xattrs
  are preserved with full POSIX fidelity. Unprivileged `--tar` uses the protofile path
  and rejects hard links or whitespace names rather than duplicating or dropping them.
- Uses `-b size=4096` (keeping XFS's modern `reflink=1` default, plus `-m metadir=0` when
  supported by `mkfs.xfs` for Linux < 6.13 host/guest compatibility) so the resulting XFS image
  mounts with `-o dax=always` on cladefs guest kernels, and verifies every `--verify PATH` via
  `xfs_db` (following intermediate symlinks such as merged-`/usr` `/sbin -> usr/sbin`).

Usage:
  scripts/xfs-image.py --tar ROOTFS.tar --size 32G [--verify PATH ...] OUT.img
  scripts/xfs-image.py --cpio INITRAMFS.cpio --size 320M [--verify PATH ...] OUT.img
"""

import argparse
import os
import posixpath
import re
import shutil
import stat
import subprocess
import tarfile
import tempfile
from pathlib import Path

BLOCK_SIZE = 4096
MIN_XFS_BYTES = 300 << 20

IFMT_BY_KIND = {
    "d": stat.S_IFDIR,
    "-": stat.S_IFREG,
    "l": stat.S_IFLNK,
    "c": stat.S_IFCHR,
    "b": stat.S_IFBLK,
    "p": stat.S_IFIFO,
}


def parse_size(text):
    """Parse a byte size with optional K/M/G/T binary suffix."""
    text = text.strip()
    if not text:
        raise ValueError("empty size")
    suffixes = {"K": 1 << 10, "M": 1 << 20, "G": 1 << 30, "T": 1 << 40}
    mult = suffixes.get(text[-1].upper())
    num = text[:-1] if mult else text
    val = int(num) * (mult or 1)
    if val < MIN_XFS_BYTES or val % BLOCK_SIZE != 0:
        raise ValueError(
            f"XFS image size {val} must be a {BLOCK_SIZE}-byte multiple >= {MIN_XFS_BYTES}"
        )
    return val


def proto_mode(kind_char, perm):
    """Format the 6-character XFS protofile mode string (e.g. 'd--755', '-u-755')."""
    suid = "u" if (perm & 0o4000) else "-"
    sgid = "g" if (perm & 0o2000) else "-"
    return f"{kind_char}{suid}{sgid}{perm & 0o777:03o}"


def normalize_path(raw):
    """Return tuple of path components, rejecting '..' traversal."""
    parts = []
    for part in raw.lstrip("/").split("/"):
        if not part or part == ".":
            continue
        if part == "..":
            raise ValueError(f"path escapes root: {raw!r}")
        parts.append(part)
    return tuple(parts)


class Node:
    """In-memory filesystem tree entry."""

    def __init__(self, kind, perm=0o755, uid=0, gid=0, *, data_path=None,
                 target=None, major=0, minor=0):
        self.kind = kind  # 'd', '-', 'l', 'c', 'b', 'p'
        self.perm = perm
        self.uid = uid
        self.gid = gid
        self.data_path = data_path
        self.target = target
        self.major = major
        self.minor = minor
        self.children = {} if kind == "d" else None


def ensure_parent(root, parts):
    cur = root
    for comp in parts[:-1]:
        child = cur.children.get(comp)
        if child is None or child.kind != "d":
            child = Node("d", 0o755, 0, 0)
            cur.children[comp] = child
        cur = child
    return cur


def load_cpio_newc(cpio_path, files_dir):
    """Read an SVR4 newc ('070701'/'070702') cpio archive without calling mknod."""
    root = Node("d", 0o755, 0, 0)
    data = Path(cpio_path).read_bytes()
    off = 0
    file_idx = 0
    while off + 110 <= len(data):
        magic = data[off:off + 6]
        if magic not in (b"070701", b"070702"):
            raise ValueError(f"unsupported cpio magic {magic!r} at offset {off}")
        fields = [int(data[off + 6 + 8 * i:off + 14 + 8 * i], 16) for i in range(13)]
        (
            _ino, mode, uid, gid, _nlink, _mtime, filesize,
            _devmajor, _devminor, rdevmajor, rdevminor, namesize, _check,
        ) = fields
        name_start = off + 110
        name_end = name_start + namesize
        if name_end > len(data):
            raise ValueError(f"truncated cpio entry name at offset {off}")
        raw_name = data[name_start:name_end].rstrip(b"\x00").decode("utf-8")
        data_start = (name_end + 3) & ~3
        data_end = data_start + filesize
        if data_end > len(data):
            raise ValueError(f"truncated cpio entry data for {raw_name!r}")
        payload = data[data_start:data_end]
        off = (data_end + 3) & ~3

        if raw_name == "TRAILER!!!":
            break
        parts = normalize_path(raw_name)
        if not parts:
            root.perm = stat.S_IMODE(mode)
            root.uid = uid
            root.gid = gid
            continue
        parent = ensure_parent(root, parts)
        ftype = stat.S_IFMT(mode)
        perm = stat.S_IMODE(mode)
        if ftype == stat.S_IFDIR:
            existing = parent.children.get(parts[-1])
            if existing is not None and existing.kind == "d":
                existing.perm, existing.uid, existing.gid = perm, uid, gid
            else:
                parent.children[parts[-1]] = Node("d", perm, uid, gid)
        elif ftype == stat.S_IFREG:
            staged = files_dir / f"f{file_idx}"
            file_idx += 1
            staged.write_bytes(payload)
            parent.children[parts[-1]] = Node("-", perm, uid, gid, data_path=staged)
        elif ftype == stat.S_IFLNK:
            parent.children[parts[-1]] = Node(
                "l", 0o777, uid, gid, target=payload.decode("utf-8")
            )
        elif ftype == stat.S_IFCHR:
            parent.children[parts[-1]] = Node(
                "c", perm, uid, gid, major=rdevmajor, minor=rdevminor
            )
        elif ftype == stat.S_IFBLK:
            parent.children[parts[-1]] = Node(
                "b", perm, uid, gid, major=rdevmajor, minor=rdevminor
            )
        elif ftype == stat.S_IFIFO:
            parent.children[parts[-1]] = Node("p", perm, uid, gid)
        else:
            raise ValueError(f"unsupported cpio mode {mode:#o} for {raw_name!r}")
    return root


def load_tar(tar_path, files_dir):
    """Read a tar archive into a Node tree for unprivileged protofile mode.

    Refuses tar hard links (`LNKTYPE`) because `mkfs.xfs -p` cannot preserve shared
    inodes; root callers should populate via loopback mount instead.
    """
    root = Node("d", 0o755, 0, 0)
    file_idx = 0
    with tarfile.open(tar_path, "r:*") as tf:
        for member in tf:
            parts = normalize_path(member.name)
            perm = member.mode & 0o7777
            if not parts:
                root.perm, root.uid, root.gid = perm, member.uid, member.gid
                continue
            parent = ensure_parent(root, parts)
            if member.isdir():
                existing = parent.children.get(parts[-1])
                if existing is not None and existing.kind == "d":
                    existing.perm, existing.uid, existing.gid = perm, member.uid, member.gid
                else:
                    parent.children[parts[-1]] = Node("d", perm, member.uid, member.gid)
            elif member.isreg():
                staged = files_dir / f"f{file_idx}"
                file_idx += 1
                src = tf.extractfile(member)
                with staged.open("wb") as dst:
                    if src is not None:
                        shutil.copyfileobj(src, dst, 1 << 20)
                parent.children[parts[-1]] = Node(
                    "-", perm, member.uid, member.gid, data_path=staged
                )
            elif member.issym():
                parent.children[parts[-1]] = Node(
                    "l", 0o777, member.uid, member.gid, target=member.linkname
                )
            elif member.islnk():
                raise ValueError(
                    f"unprivileged XFS protofile mode cannot preserve hard link "
                    f"{member.name!r} -> {member.linkname!r}; run as root with loopback mount"
                )
            elif member.ischr():
                parent.children[parts[-1]] = Node(
                    "c", perm, member.uid, member.gid,
                    major=member.devmajor, minor=member.devminor,
                )
            elif member.isblk():
                parent.children[parts[-1]] = Node(
                    "b", perm, member.uid, member.gid,
                    major=member.devmajor, minor=member.devminor,
                )
            elif member.isfifo():
                parent.children[parts[-1]] = Node("p", perm, member.uid, member.gid)
    return root


def has_proto_incompatible_chars(root):
    """Return offending string if any name or symlink target contains whitespace/controls."""
    stack = [("", root)]
    while stack:
        prefix, node = stack.pop()
        for name, child in node.children.items():
            if any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in name):
                return f"{prefix}/{name}"
            if child.kind == "l" and any(
                ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in child.target
            ):
                return f"{prefix}/{name} -> {child.target!r}"
            if child.kind == "d":
                stack.append((f"{prefix}/{name}", child))
    return None


def collect_sticky_nodes(root):
    """Return list of (abs_path, full_mode) for every node carrying sticky bit 0o1000."""
    sticky = []
    if root.perm & 0o1000:
        sticky.append(("/", IFMT_BY_KIND["d"] | (root.perm & 0o7777)))

    def walk(prefix, node):
        for name in sorted(node.children):
            child = node.children[name]
            path = f"{prefix}/{name}"
            if child.perm & 0o1000:
                sticky.append((path, IFMT_BY_KIND[child.kind] | (child.perm & 0o7777)))
            if child.kind == "d":
                walk(path, child)

    walk("", root)
    return sticky


def write_protofile(root, proto_path):
    """Serialize Node tree into a Bookworm-compatible mkfs.xfs textual protofile."""
    bad = has_proto_incompatible_chars(root)
    if bad is not None:
        raise ValueError(
            f"XFS protofile cannot encode whitespace/control chars in {bad!r}"
        )
    lines = ["/", "0 0", f"{proto_mode('d', root.perm)} {root.uid} {root.gid}"]

    def emit(node):
        for name in sorted(node.children):
            child = node.children[name]
            if child.kind == "d":
                lines.append(f"{name} {proto_mode('d', child.perm)} {child.uid} {child.gid}")
                emit(child)
                lines.append("$")
            elif child.kind == "-":
                lines.append(
                    f"{name} {proto_mode('-', child.perm)} {child.uid} {child.gid} "
                    f"{child.data_path}"
                )
            elif child.kind == "l":
                lines.append(
                    f"{name} {proto_mode('l', 0o777)} {child.uid} {child.gid} {child.target}"
                )
            elif child.kind in ("c", "b"):
                lines.append(
                    f"{name} {proto_mode(child.kind, child.perm)} {child.uid} {child.gid} "
                    f"{child.major} {child.minor}"
                )
            elif child.kind == "p":
                lines.append(f"{name} {proto_mode('p', child.perm)} {child.uid} {child.gid}")

    emit(root)
    lines.append("$")
    Path(proto_path).write_text("\n".join(lines) + "\n", encoding="utf-8")


def patch_sticky_bits(image_path, sticky_nodes):
    """Restore sticky bits (0o1000, omitted by mkfs.xfs -p) via batched xfs_db -x."""
    if not sticky_nodes:
        return
    xfs_db = find_tool("xfs_db")
    cmds = "".join(f"path {path}\nwrite core.mode 0{mode:o}\n" for path, mode in sticky_nodes)
    proc = subprocess.run(
        [xfs_db, "-x", str(image_path)],
        input=cmds,
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0 or proc.stderr.strip():
        raise RuntimeError(
            f"xfs_db sticky-bit patch failed on {image_path} ({proc.returncode}): "
            f"{proc.stderr.strip()}"
        )


def find_tool(name):
    found = shutil.which(name)
    if found:
        return found
    for directory in ("/usr/sbin", "/sbin", "/usr/bin", "/bin"):
        candidate = Path(directory) / name
        if candidate.is_file():
            return str(candidate)
    raise FileNotFoundError(f"required tool {name!r} not found in PATH or /usr/sbin:/sbin")


def xfs_m_flag(mkfs_xfs):
    """Return 'metadir=0' when mkfs.xfs supports it, else None.

    Leaves reflink at XFS's modern reflink=1 default (DAX-compatible since Linux 6.2) while
    preventing newer xfsprogs from enabling XFS_SB_FEAT_INCOMPAT_METADIR (0x100), which breaks
    loopback mounts on hosts running Linux < 6.13.
    """
    probe = subprocess.run(
        [mkfs_xfs, "-m", "metadir=0"],
        capture_output=True,
        text=True,
    )
    stderr = probe.stderr or ""
    if "unknown option" not in stderr and (
        "metadir=0|1" in stderr or "No device name specified" in stderr
    ):
        return "metadir=0"
    return None


_XFS_LS_RE = re.compile(rb"^\s*(\d+)\s+(\d+)\s+(\S+)\s+0x[0-9a-fA-F]+\s+(\d+) (.*)$")


def _xfs_db_rootino(xfs_db, image_path):
    """Return the root directory inode number of image_path."""
    proc = subprocess.run(
        [xfs_db, "-r", str(image_path)],
        input="sb 0\nprint rootino\n",
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"xfs_db sb 0 failed on {image_path}: {proc.stderr.strip()}")
    match = re.search(r"rootino\s*=\s*(\d+)", proc.stdout)
    if not match:
        raise RuntimeError(f"xfs_db sb 0 returned no rootino for {image_path}: {proc.stdout!r}")
    return int(match.group(1))


def _parse_xfs_db_ls(raw_stdout):
    """Parse `xfs_db` `ls` output into {entry_name: inode_number}.

    Matches only the single column-separator space after `<namelen>` and slices exact byte length
    `<namelen>` so filenames with leading, internal, or trailing whitespace are preserved verbatim
    (hotbed review 307 #1799, review 309 #1810).
    """
    entries = {}
    for line in raw_stdout.splitlines():
        match = _XFS_LS_RE.match(line.rstrip(b"\r\n"))
        if not match:
            continue
        ino = int(match.group(2))
        namelen = int(match.group(4))
        rest = match.group(5)
        name = rest[:namelen].decode("utf-8", errors="surrogateescape")
        entries[name] = ino
    return entries


def _xfs_db_dir_entries(xfs_db, image_path, dir_ino):
    """Return {name: child_ino} for directory inode dir_ino via `inode <ino>; ls`."""
    proc = subprocess.run(
        [xfs_db, "-r", str(image_path)],
        input=f"inode {dir_ino}\nls\n".encode("ascii"),
        capture_output=True,
    )
    if proc.returncode != 0:
        return None
    return _parse_xfs_db_ls(proc.stdout)


def _xfs_db_inode_stat(xfs_db, image_path, ino):
    """Return (mode_int, symlink_target_or_None) for inode `ino`, or None on failure."""
    proc = subprocess.run(
        [xfs_db, "-r", str(image_path)],
        input=f"inode {ino}\nprint core.mode\n",
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        return None
    mode_match = re.search(r"core\.mode\s*=\s*(0[0-7]+)", proc.stdout)
    if not mode_match:
        return None
    mode = int(mode_match.group(1), 8)
    target = None
    if stat.S_ISLNK(mode):
        sym_proc = subprocess.run(
            [xfs_db, "-r", str(image_path)],
            input=f"inode {ino}\nprint u3.symlink\n",
            capture_output=True,
            text=True,
        )
        if sym_proc.returncode == 0:
            sym_match = re.search(r'u3\.symlink\s*=\s*"([^"]*)"', sym_proc.stdout)
            if sym_match:
                target = sym_match.group(1)
    return mode, target


def _xfs_db_lookup(xfs_db, image_path, rel_path):
    """Walk `rel_path` from rootino using inode-based `ls` lookups (whitespace-safe) and
    symlink resolution; return (ino, mode, target) or raise RuntimeError if missing."""
    root_ino = _xfs_db_rootino(xfs_db, image_path)
    remaining = list(normalize_path(rel_path))
    cur_ino = root_ino
    cur_path = "/"
    hops = 0
    if not remaining:
        info = _xfs_db_inode_stat(xfs_db, image_path, root_ino)
        if info is None:
            raise RuntimeError(f"cannot stat root inode {root_ino} in {image_path}")
        return root_ino, info[0], info[1]
    while remaining:
        comp = remaining.pop(0)
        entries = _xfs_db_dir_entries(xfs_db, image_path, cur_ino)
        if entries is None or comp not in entries:
            candidate = posixpath.normpath(posixpath.join(cur_path, comp))
            raise RuntimeError(
                f"formatted XFS image {image_path} is missing required path /{rel_path} "
                f"(component {candidate!r} not found)"
            )
        child_ino = entries[comp]
        info = _xfs_db_inode_stat(xfs_db, image_path, child_ino)
        if info is None:
            candidate = posixpath.normpath(posixpath.join(cur_path, comp))
            raise RuntimeError(
                f"formatted XFS image {image_path}: cannot stat inode {child_ino} for {candidate!r}"
            )
        mode, target = info
        candidate = posixpath.normpath(posixpath.join(cur_path, comp))
        if stat.S_ISLNK(mode) and remaining:
            if target is None:
                raise RuntimeError(
                    f"cannot resolve intermediate symlink {candidate!r} while verifying /{rel_path}"
                )
            hops += 1
            if hops > 40:
                raise RuntimeError(f"symlink loop while verifying /{rel_path}")
            base = "/" if target.startswith("/") else cur_path
            resolved = posixpath.normpath(posixpath.join(base, target))
            remaining = list(normalize_path(resolved)) + remaining
            cur_ino = root_ino
            cur_path = "/"
        elif remaining and not stat.S_ISDIR(mode):
            raise RuntimeError(
                f"formatted XFS image {image_path}: {candidate!r} is not a directory while "
                f"verifying /{rel_path}"
            )
        else:
            cur_ino = child_ino
            cur_path = candidate
    return cur_ino, mode, target


def _xfs_db_stat(xfs_db, image_path, abs_path):
    """Return (mode_int, symlink_target_or_None) for abs_path in image_path, or None if missing."""
    try:
        _, mode, target = _xfs_db_lookup(xfs_db, image_path, abs_path)
    except RuntimeError:
        return None
    return mode, target


def verify_xfs_paths(image_path, verify_paths):
    """Verify each required path exists in the formatted XFS image via xfs_db.

    Walks directory inodes via `inode <ino>; ls` using explicit entry lengths so filenames
    containing whitespace (review 307 #1799) and intermediate symlinks such as merged-`/usr`
    `/sbin -> usr/sbin` (review 305 #1777) both resolve cleanly without root privileges.
    """
    if not verify_paths:
        return
    xfs_db = find_tool("xfs_db")
    for rel in verify_paths:
        _xfs_db_lookup(xfs_db, image_path, rel)


def build_image(*, tar_path=None, cpio_path=None, size_bytes, out_path, verify_paths=()):
    mkfs_xfs = find_tool("mkfs.xfs")
    m_flag = xfs_m_flag(mkfs_xfs)
    m_args = ["-m", m_flag] if m_flag is not None else []
    out = Path(out_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    if out.exists():
        out.unlink()
    with out.open("wb") as f:
        f.truncate(size_bytes)

    with tempfile.TemporaryDirectory(prefix="xfs-image-") as tmp:
        tmp_path = Path(tmp)
        if tar_path is not None and os.geteuid() == 0:
            # Root `--tar` path (e.g. `docker run --privileged` in linux-test-env.sh): populate
            # via loopback mount so hard links, filenames with spaces, sticky bits, and xattrs
            # are preserved natively.
            subprocess.run(
                [mkfs_xfs, "-f", "-q", "-b", f"size={BLOCK_SIZE}", *m_args, str(out)],
                check=True,
            )
            mnt = tmp_path / "mnt"
            mnt.mkdir()
            subprocess.run(["mount", "-o", "loop", str(out), str(mnt)], check=True)
            try:
                subprocess.run(
                    [
                        "tar",
                        "--numeric-owner",
                        "-p",
                        "--xattrs",
                        "--xattrs-include=*",
                        "-C",
                        str(mnt),
                        "-xf",
                        str(tar_path),
                    ],
                    check=True,
                )
                subprocess.run(["sync"], check=True)
            finally:
                subprocess.run(["umount", str(mnt)], check=True)
        else:
            files_dir = tmp_path / "files"
            files_dir.mkdir()
            if cpio_path is not None:
                root = load_cpio_newc(cpio_path, files_dir)
            elif tar_path is not None:
                root = load_tar(tar_path, files_dir)
            else:
                raise ValueError("one of --tar or --cpio is required")
            proto = tmp_path / "xfs.proto"
            write_protofile(root, proto)
            subprocess.run(
                [
                    mkfs_xfs, "-f", "-q",
                    "-b", f"size={BLOCK_SIZE}",
                    *m_args,
                    "-p", str(proto),
                    str(out),
                ],
                check=True,
            )
            patch_sticky_bits(out, collect_sticky_nodes(root))

    verify_xfs_paths(out, verify_paths)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    src = parser.add_mutually_exclusive_group(required=True)
    src.add_argument("--tar", help="Input tar archive (plain or compressed)")
    src.add_argument("--cpio", help="Input SVR4 newc cpio archive")
    parser.add_argument("--size", required=True, help="Sparse XFS image size (e.g. 320M, 32G)")
    parser.add_argument(
        "--verify", action="append", default=[],
        help="Path inside the formatted XFS image that must exist (checked via xfs_db)",
    )
    parser.add_argument("output", help="Output sparse XFS image file path")
    args = parser.parse_args(argv)
    build_image(
        tar_path=args.tar,
        cpio_path=args.cpio,
        size_bytes=parse_size(args.size),
        out_path=args.output,
        verify_paths=args.verify,
    )


if __name__ == "__main__":
    main()
