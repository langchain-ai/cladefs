#!/usr/bin/env python3
# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.
"""Bounds Bazel --disk_cache and --repository_cache directories so per-job GitHub Actions caches
fit within the repository's 10 GiB cache quota without evicting sibling jobs or shared caches.

- Disk cache mode (default): matches Bazel 9's DiskCacheGarbageCollector order, skipping top-level
  `tmp` and `gc` directories and evicting oldest regular files by (mtime_ns, relative_path) — so
  `ac/` entries sort before `cas/` entries of equal timestamp — down to `--target-bytes` whenever
  total size exceeds `--max-bytes`.
- Repository cache mode (`--repo-cache`): removes any stray `contents/` directory (unpacked repo
  contents cache disabled in CI via `--repo_contents_cache=`) and evicts whole
  `content_addressable/<algo>/<hash>/` entry directories by their `file` mtime (which Bazel's
  `DownloadCache.findCacheValue` touches on every cache hit) down to `--target-bytes` whenever
  total size exceeds `--max-bytes`.

Invoked both before Bazel starts and in a post-job action (`.github/actions/bazel-prune`) that
runs after Bazel exits and before `actions/cache`'s post-job tar step, so saved caches are always
strictly bounded with zero race against Bazel's idle GC.
"""

import argparse
import os
import shutil
import stat
from pathlib import Path

EXCLUDED_DISK_TOP_LEVEL = {"tmp", "gc"}
DEFAULT_DISK_MAX_BYTES = 896 * 1024 * 1024    # 896 MiB uncompressed (~300-380 MiB compressed)
DEFAULT_DISK_TARGET_BYTES = 768 * 1024 * 1024  # 768 MiB uncompressed (~250-330 MiB compressed)
DEFAULT_REPO_MAX_BYTES = 640 * 1024 * 1024    # 640 MiB compressed archives
DEFAULT_REPO_TARGET_BYTES = 512 * 1024 * 1024  # 512 MiB compressed archives


def prune_disk_cache(root: Path, max_bytes: int, target_bytes: int) -> tuple[int, int, int]:
    """Prunes `root` when total bytes exceed `max_bytes` down to `target_bytes`.

    Returns `(initial_bytes, deleted_count, final_bytes)`.
    """
    if max_bytes <= 0 or target_bytes < 0 or target_bytes > max_bytes:
        raise ValueError(f"invalid bounds: max_bytes={max_bytes}, target_bytes={target_bytes}")
    if not root.is_dir():
        return (0, 0, 0)

    entries: list[tuple[int, str, int, Path]] = []
    total = 0
    for dirpath, dirnames, filenames in os.walk(root):
        rel_dir = os.path.relpath(dirpath, root)
        if rel_dir == ".":
            dirnames[:] = [d for d in dirnames if d not in EXCLUDED_DISK_TOP_LEVEL]
            rel_prefix = ""
        else:
            rel_prefix = rel_dir.replace(os.sep, "/") + "/"
        for name in filenames:
            path = Path(dirpath) / name
            try:
                st = path.lstat()
            except FileNotFoundError:
                continue
            if not stat.S_ISREG(st.st_mode):
                continue
            entries.append((st.st_mtime_ns, rel_prefix + name, st.st_size, path))
            total += st.st_size

    if total <= max_bytes:
        return (total, 0, total)

    entries.sort(key=lambda item: (item[0], item[1]))
    deleted = 0
    remaining = total
    for _, _, size, path in entries:
        if remaining <= target_bytes:
            break
        try:
            path.unlink()
            remaining -= size
            deleted += 1
        except FileNotFoundError:
            pass
    return (total, deleted, remaining)


def prune_repo_cache(root: Path, max_bytes: int, target_bytes: int) -> tuple[int, int, int]:
    """Removes any extracted `contents/` cache under `root` and prunes
    `content_addressable/<algo>/<hash>/` entry directories oldest-first when total size exceeds
    `max_bytes`, down to `target_bytes`.

    Returns `(initial_bytes, deleted_entries, final_bytes)`.
    """
    if max_bytes <= 0 or target_bytes < 0 or target_bytes > max_bytes:
        raise ValueError(f"invalid bounds: max_bytes={max_bytes}, target_bytes={target_bytes}")
    if not root.is_dir():
        return (0, 0, 0)

    contents_dir = root / "contents"
    if contents_dir.exists() and not contents_dir.is_symlink():
        shutil.rmtree(contents_dir, ignore_errors=True)

    ca_dir = root / "content_addressable"
    if not ca_dir.is_dir():
        return (0, 0, 0)

    entries: list[tuple[int, str, int, Path]] = []
    total = 0
    for algo_dir in sorted(ca_dir.iterdir()):
        if not algo_dir.is_dir() or algo_dir.is_symlink():
            continue
        for entry_dir in algo_dir.iterdir():
            if not entry_dir.is_dir() or entry_dir.is_symlink():
                continue
            entry_size = 0
            mtime_ns = None
            file_mtime_ns = None
            for dirpath, _, filenames in os.walk(entry_dir):
                for name in filenames:
                    path = Path(dirpath) / name
                    try:
                        st = path.lstat()
                    except FileNotFoundError:
                        continue
                    if not stat.S_ISREG(st.st_mode):
                        continue
                    entry_size += st.st_size
                    if path == entry_dir / "file":
                        file_mtime_ns = st.st_mtime_ns
                    if mtime_ns is None or st.st_mtime_ns > mtime_ns:
                        mtime_ns = st.st_mtime_ns
            effective_mtime = file_mtime_ns if file_mtime_ns is not None else (mtime_ns or 0)
            rel = f"{algo_dir.name}/{entry_dir.name}"
            entries.append((effective_mtime, rel, entry_size, entry_dir))
            total += entry_size

    if total <= max_bytes:
        return (total, 0, total)

    entries.sort(key=lambda item: (item[0], item[1]))
    deleted = 0
    remaining = total
    for _, _, size, entry_dir in entries:
        if remaining <= target_bytes:
            break
        shutil.rmtree(entry_dir, ignore_errors=True)
        remaining -= size
        deleted += 1
    return (total, deleted, remaining)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("cache_dir", type=Path)
    parser.add_argument("--repo-cache", action="store_true",
                        help="prune a Bazel --repository_cache directory instead of --disk_cache")
    parser.add_argument("--max-bytes", type=int, default=None)
    parser.add_argument("--target-bytes", type=int, default=None)
    args = parser.parse_args(argv)

    if args.repo_cache:
        max_bytes = DEFAULT_REPO_MAX_BYTES if args.max_bytes is None else args.max_bytes
        target_bytes = DEFAULT_REPO_TARGET_BYTES if args.target_bytes is None else args.target_bytes
        initial, deleted, final = prune_repo_cache(args.cache_dir, max_bytes, target_bytes)
        kind = "repository"
    else:
        max_bytes = DEFAULT_DISK_MAX_BYTES if args.max_bytes is None else args.max_bytes
        target_bytes = DEFAULT_DISK_TARGET_BYTES if args.target_bytes is None else args.target_bytes
        initial, deleted, final = prune_disk_cache(args.cache_dir, max_bytes, target_bytes)
        kind = "disk"

    if deleted:
        mib = 1024 * 1024
        print(
            f"Pruned Bazel {kind} cache {args.cache_dir}: removed {deleted} entries "
            f"({initial // mib} MiB -> {final // mib} MiB)"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
