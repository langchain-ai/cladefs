#!/usr/bin/env python3
# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.
"""Bounds Bazel --disk_cache and --repository_cache directories so per-job GitHub Actions caches
fit within the repository's 10 GiB cache quota without evicting sibling jobs or shared caches.

- Disk cache mode (default): above the high watermark, keep whole action results and
  their output blobs up to the target, excluding Bazel's tmp and gc directories.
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
import hashlib
import os
import shutil
import stat
from pathlib import Path

EXCLUDED_DISK_TOP_LEVEL = {"tmp", "gc"}
DEFAULT_DISK_MAX_BYTES = 896 * 1024 * 1024    # 896 MiB uncompressed (~300-380 MiB compressed)
DEFAULT_DISK_TARGET_BYTES = 768 * 1024 * 1024  # 768 MiB uncompressed (~250-330 MiB compressed)
DEFAULT_REPO_MAX_BYTES = 640 * 1024 * 1024    # 640 MiB compressed archives
DEFAULT_REPO_TARGET_BYTES = 512 * 1024 * 1024  # 512 MiB compressed archives


def metadata(path: Path):
    # Only ActionResults and Tree messages are read. Bound a malformed reference
    # to a large binary and leave unusually large trees out of the archive.
    limit = 16 * 1024 * 1024
    if path.stat().st_size > limit:
        raise ValueError("oversized cache metadata")
    return path.read_bytes()


def messages(data: bytes, *numbers: int, scalars=False):
    """Selected length-delimited fields, or varints for Timestamp components."""
    pos = 0

    def varint():
        nonlocal pos
        value = 0
        for shift in range(0, 70, 7):
            if pos >= len(data):
                break
            byte = data[pos]
            pos += 1
            value |= (byte & 127) << shift
            if byte < 128:
                return value
        raise ValueError("invalid varint")

    while pos < len(data):
        tag = varint()
        number, wire = divmod(tag, 8)
        if not number:
            raise ValueError("invalid tag")
        if wire == 0:
            value = varint()
            if scalars and number in numbers:
                yield number, value
            continue
        if wire == 2:
            size = varint()
        elif wire in (1, 5):
            size = 8 if wire == 1 else 4
        else:
            raise ValueError("unsupported wire type")
        end = pos + size
        if end > len(data):
            raise ValueError("truncated field")
        if wire == 2 and not scalars and number in numbers:
            yield number, data[pos:end]
        pos = end


def execution_ms(data: bytes) -> int:
    """Bazel UploadManifest records wall time in ExecutedActionMetadata fields 7 and 8."""
    def timestamp(raw):
        parts = dict(messages(raw, 1, 2, scalars=True))
        return parts.get(1, 0) * 1000 + parts.get(2, 0) // 1_000_000

    times = dict(messages(data, 7, 8))
    if 7 not in times or 8 not in times:
        return 0
    return max(0, timestamp(times[8]) - timestamp(times[7]))


def action_details(action: Path, cas: dict[str, Path]) -> tuple[set[Path], int]:
    """Resolve ActionResult outputs, stdout and stderr against the indexed CAS."""
    blobs = set()
    elapsed = 0

    def resolve(digest):
        hashes = [value for _, value in messages(digest, 1)]
        if len(hashes) != 1:
            raise ValueError("missing or duplicate hash")
        key = hashes[0].decode("ascii")
        # Bazel omits empty blobs, including the usual stdout and stderr.
        if key == hashlib.sha256(b"").hexdigest():
            return None
        path = cas[key]
        blobs.add(path)
        return path

    def output_file(output):
        for _, digest in messages(output, 2):
            resolve(digest)

    for field, output in messages(metadata(action), 2, 3, 6, 8, 9):
        if field == 2:
            output_file(output)
        elif field == 3:
            # OutputDirectory.tree_digest points to a Tree. Its root and children
            # are inline Directories, only their FileNodes need separate blobs.
            trees = [d for _, d in messages(output, 3)]
            if len(trees) != 1:
                raise ValueError("expected a Tree")
            tree = resolve(trees[0])
            if tree is None:
                continue
            for _, directory in messages(metadata(tree), 1, 2):
                for _, node in messages(directory, 1):
                    output_file(node)
        elif field == 9:
            elapsed = execution_ms(output)
        else:
            resolve(output)
    return blobs, elapsed


def select_actions(entries, budget):
    """Prefer saved execution time per byte. Charge shared blobs once."""
    sizes = {path: size for _, _, size, path in entries}
    cas = {path.name: path for _, rel, _, path in entries if rel.startswith("cas/")}
    candidates = []
    incomplete = 0
    # Bazel touches AC hits. Give this build priority over stale small outputs
    # from earlier daily snapshots so obsolete dependencies cannot accumulate.
    recent = max(mtime for mtime, _, _, _ in entries) - 12 * 3600 * 10**9
    for mtime, rel, size, path in entries:
        if not rel.startswith("ac/"):
            continue
        try:
            blobs, elapsed = action_details(path, cas)
        except (KeyError, ValueError):
            # Missing CAS entry or unreadable metadata cannot give a cache hit.
            incomplete += 1
            continue
        cost = size + sum(sizes[p] for p in blobs)
        # Allow 100 ms per hit for avoiding process setup, so cheap or
        # untimed actions still compete and ties favor smaller results.
        candidates.append((mtime < recent, cost / (elapsed + 100), -mtime, path, blobs))

    keep = set()
    count = 0
    for _, _, _, path, blobs in sorted(candidates):
        extra = blobs - keep
        cost = sizes[path] + sum(sizes[p] for p in extra)
        if cost <= budget:
            budget -= cost
            keep.add(path)
            keep.update(extra)
            count += 1
    print(f"Bazel disk cache: kept {count} of {len(candidates)} complete actions, "
          f"discarded {incomplete} incomplete actions")
    return keep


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

    keep = select_actions(entries, target_bytes)
    deleted = 0
    remaining = total
    for _, _, size, path in entries:
        if path in keep:
            continue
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
