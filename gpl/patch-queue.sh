#!/usr/bin/env bash
# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.
#
# Manage gpl/patches/0*.patch as a normal git branch over the pinned Linux + unkernel tree
# so patches are edited as real C/Kconfig source files and exported cleanly by git (never
# hand-edited unified diffs).
#
# Usage:
#   ./gpl/patch-queue.sh import [--dir DIR] [--linux-tar PATH] [--skip-failed]
#   ./gpl/patch-queue.sh export [--dir DIR]
#   ./gpl/patch-queue.sh check  [--dir DIR]

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PATCH_DIR="$REPO_ROOT/gpl/patches"
UNKERNEL_LINUX_PATCH_DIR="$REPO_ROOT/gpl/unkernel/kernel/patches/linux"
DEFAULT_WORK_DIR="$REPO_ROOT/.gpl-patch-queue"

usage() {
    cat >&2 <<'EOF'
Usage:
  gpl/patch-queue.sh import [--dir DIR] [--linux-tar PATH] [--full] [--allow-fuzz]
      Unpack pinned Linux + gpl/unkernel series into a local git repo (default: .gpl-patch-queue),
      tag the base as 'unkernel-base', and commit every gpl/patches/0*.patch on top.
      By default extracts only the files touched by the unkernel + cladefs patch series (~2s);
      pass --full to unpack the entire 85k-file Linux tree.

  gpl/patch-queue.sh add [--dir DIR] [--linux-tar PATH] <linux/rel/path>...
      Extract additional untouched Linux files from kernel.tar into an existing sparse patch queue
      (amending unkernel-base cleanly is unnecessary: adds the file to the working tree so your
      next commit diffs cleanly against Linux).

  gpl/patch-queue.sh export [--dir DIR]
      Regenerate gpl/patches/0*.patch from commits in unkernel-base..HEAD using git diff,
      and verify every exported patch passes hunk-count + patch -p1 --fuzz=0 checks.

  gpl/patch-queue.sh check [--dir DIR]
      Verify all gpl/patches/0*.patch pass hunk-count + patch -p1 --fuzz=0 against unkernel-base.
EOF
    exit 2
}

find_linux_tar() {
    local explicit="${1:-}"
    if [[ -n "$explicit" ]]; then
        [[ -f "$explicit" ]] || { echo "error: --linux-tar not found: $explicit" >&2; exit 1; }
        echo "$explicit"
        return 0
    fi
    local out_base
    out_base="$(cd "$REPO_ROOT" && bazel info output_base)"
    local found
    found="$(find "$out_base/external" -maxdepth 2 -name kernel.tar -path '*unkernel_linux*' 2>/dev/null | head -n 1 || true)"
    if [[ -z "$found" ]]; then
        echo "Fetching @unkernel_linux//:kernel.tar via Bazel..." >&2
        (cd "$REPO_ROOT" && bazel fetch @unkernel_linux//:kernel.tar)
        found="$(find "$out_base/external" -maxdepth 2 -name kernel.tar -path '*unkernel_linux*' 2>/dev/null | head -n 1 || true)"
    fi
    if [[ -z "$found" || ! -f "$found" ]]; then
        echo "error: could not locate @unkernel_linux//:kernel.tar (pass --linux-tar PATH)" >&2
        exit 1
    fi
    echo "$found"
}

validate_hunks() {
    python3 - "$@" <<'PY'
import re, sys

for path in sys.argv[1:]:
    lines = open(path, "r", encoding="utf-8").read().splitlines()
    i = 0
    hunks = 0
    while i < len(lines):
        m = re.match(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@", lines[i])
        if not m:
            i += 1
            continue
        hunks += 1
        want_old = int(m.group(2)) if m.group(2) is not None else 1
        want_new = int(m.group(4)) if m.group(4) is not None else 1
        got_old = got_new = 0
        i += 1
        while i < len(lines) and not lines[i].startswith(("@@ ", "diff --git ", "--- ")):
            line = lines[i]
            if line.startswith("+"):
                got_new += 1
            elif line.startswith("-"):
                got_old += 1
            elif line.startswith(" ") or line == "":
                got_old += 1
                got_new += 1
            elif line.startswith("\\ No newline"):
                pass
            else:
                raise SystemExit(f"{path}:{i+1}: unexpected hunk line: {line!r}")
            i += 1
        if (got_old, got_new) != (want_old, want_new):
            raise SystemExit(
                f"{path}: hunk #{hunks} line count mismatch: "
                f"header (-{want_old}, +{want_new}) != body (-{got_old}, +{got_new})"
            )
    if hunks == 0:
        raise SystemExit(f"{path}: no unified diff hunks found")
PY
}

verify_series_against_base() {
    local work_dir="$1"
    shopt -s nullglob
    local patches=("$PATCH_DIR"/0*.patch)
    shopt -u nullglob
    if [[ ${#patches[@]} -eq 0 ]]; then
        echo "error: no patches found in $PATCH_DIR" >&2
        exit 1
    fi

    validate_hunks "${patches[@]}"

    local tmp
    tmp="$(mktemp -d)"

    # Extract only the files touched by the series from unkernel-base (fast: <0.2s).
    if ! python3 - "$work_dir" "$tmp" "${patches[@]}" <<'PY'
import os, re, subprocess, sys

work_dir, tmp = sys.argv[1], sys.argv[2]
patches = sys.argv[3:]
paths = set()
for p in patches:
    for line in open(p, "r", encoding="utf-8"):
        m = re.match(r"^(?:---|\+\+\+) [ab]/(.+?)(?:\t.*)?$", line.rstrip("\n"))
        if m and m.group(1) != "/dev/null":
            paths.add(m.group(1))

existing = []
for rel in sorted(paths):
    res = subprocess.run(
        ["git", "-C", work_dir, "cat-file", "-e", f"unkernel-base:{rel}"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    if res.returncode == 0:
        existing.append(rel)

if existing:
    arc = subprocess.run(
        ["git", "-C", work_dir, "archive", "unkernel-base", "--", *existing],
        check=True, stdout=subprocess.PIPE,
    )
    subprocess.run(["tar", "-xf", "-", "-C", tmp], input=arc.stdout, check=True)
PY
    then
        rm -rf "$tmp"
        return 1
    fi

    local p
    for p in "${patches[@]}"; do
        if ! patch -d "$tmp" -p1 -s --no-backup-if-mismatch --fuzz=0 < "$p"; then
            rm -rf "$tmp"
            return 1
        fi
    done
    rm -rf "$tmp"
    echo "Verified ${#patches[@]} patches cleanly with --fuzz=0 against unkernel-base."
}

cmd_import() {
    local work_dir="$DEFAULT_WORK_DIR"
    local linux_tar=""
    local full=0
    local allow_fuzz=0
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --dir) work_dir="$2"; shift 2 ;;
            --linux-tar) linux_tar="$2"; shift 2 ;;
            --full) full=1; shift ;;
            --allow-fuzz) allow_fuzz=1; shift ;;
            -h|--help) usage ;;
            *) echo "unknown option: $1" >&2; usage ;;
        esac
    done

    if [[ ! -f "$UNKERNEL_LINUX_PATCH_DIR/series" ]]; then
        echo "error: missing $UNKERNEL_LINUX_PATCH_DIR/series (run: git submodule update --init gpl/unkernel)" >&2
        exit 1
    fi

    linux_tar="$(find_linux_tar "$linux_tar")"
    echo "Using Linux tarball: $linux_tar"

    if [[ -e "$work_dir" ]]; then
        if [[ ! -d "$work_dir/.git" ]] || ! git -C "$work_dir" rev-parse -q --verify refs/tags/unkernel-base >/dev/null 2>&1; then
            echo "error: refusing to remove existing path that is not a patch-queue checkout: $work_dir" >&2
            exit 1
        fi
        rm -rf "$work_dir"
    fi
    mkdir -p "$work_dir"
    if [[ "$full" -eq 1 ]]; then
        tar -xf "$linux_tar" -C "$work_dir"
    else
        python3 - "$linux_tar" "$work_dir" "$UNKERNEL_LINUX_PATCH_DIR" "$PATCH_DIR" <<'PY'
import glob, os, re, subprocess, sys, tarfile

linux_tar, work_dir, unkernel_dir, patch_dir = sys.argv[1:5]
patch_files = []
with open(os.path.join(unkernel_dir, "series"), "r", encoding="utf-8") as f:
    for line in f:
        s = line.strip()
        if s and not s.startswith("#"):
            patch_files.append(os.path.join(unkernel_dir, s))
patch_files.extend(sorted(glob.glob(os.path.join(patch_dir, "0*.patch"))))

wanted = set()
for pf in patch_files:
    with open(pf, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            m = re.match(r"^(?:---|\+\+\+) [ab]/(.+?)(?:\t.*)?$", line.rstrip("\n"))
            if m and m.group(1) != "/dev/null":
                wanted.add(m.group(1))
            m2 = re.match(r"^diff --git a/(.+?) b/(.+?)$", line.rstrip("\n"))
            if m2:
                wanted.add(m2.group(1))
                wanted.add(m2.group(2))

# Extract matching files directly via Python tarfile (fast single pass, handles missing new files).
extracted = 0
with tarfile.open(linux_tar, "r:*") as tf:
    extract_kw = {"filter": "data"} if hasattr(tarfile, "data_filter") else {}
    for member in tf:
        name = member.name.lstrip("./")
        if name in wanted:
            member.name = name
            tf.extract(member, path=work_dir, **extract_kw)
            extracted += 1
print(f"Extracted {extracted} Linux files touched by the patch series.")
PY
    fi

    while IFS= read -r p; do
        [[ -z "$p" || "$p" == "#"* ]] && continue
        patch -d "$work_dir" -p1 -s --no-backup-if-mismatch < "$UNKERNEL_LINUX_PATCH_DIR/$p"
    done < "$UNKERNEL_LINUX_PATCH_DIR/series"

    git -C "$work_dir" init -q -b patches
    git -C "$work_dir" config user.name "cladefs Authors"
    git -C "$work_dir" config user.email "cladefs@semistrict.com"
    git -C "$work_dir" add -A
    git -C "$work_dir" commit -q -m "base: Linux + unkernel series"
    git -C "$work_dir" tag -f unkernel-base

    shopt -s nullglob
    local patches=("$PATCH_DIR"/0*.patch)
    shopt -u nullglob

    local fuzz_flag=(--fuzz=0)
    if [[ "$allow_fuzz" -eq 1 ]]; then
        fuzz_flag=()
    fi

    for p in "${patches[@]}"; do
        local base
        base="$(basename "$p")"
        echo "Importing $base ..."
        if ! patch -d "$work_dir" -p1 -s --no-backup-if-mismatch "${fuzz_flag[@]}" < "$p"; then
            echo "error: failed to apply $base (work tree left at $work_dir for inspection)" >&2
            exit 1
        fi
        local msg_file
        msg_file="$(mktemp)"
        python3 - "$p" "$base" > "$msg_file" <<'PY'
import re, sys

path, base = sys.argv[1], sys.argv[2]
text = open(path, "r", encoding="utf-8").read()
slug = re.sub(r"^\d+-", "", re.sub(r"\.patch$", "", base))

subject = ""
body_lines = []
in_body = False
for line in text.splitlines():
    if line == "---" or line.startswith("diff --git ") or line.startswith("--- a/"):
        break
    if not in_body:
        if line.startswith("#") or line.startswith("From:") or line.startswith("Date:"):
            continue
        m = re.match(r"^Subject:\s*(?:\[PATCH[^\]]*\]\s*)?(.*)$", line)
        if m:
            subject = m.group(1).strip()
            in_body = True
            continue
    else:
        body_lines.append(line)

while body_lines and body_lines[0] == "":
    body_lines.pop(0)
while body_lines and body_lines[-1] == "":
    body_lines.pop()

if not subject:
    subject = slug.replace("-", " ")

print(subject)
print()
if body_lines:
    print("\n".join(body_lines))
    print()
print(f"Patch-Slug: {slug}")
PY
        git -C "$work_dir" add -A
        git -C "$work_dir" commit -q -F "$msg_file"
        rm -f "$msg_file"
    done

    echo ""
    echo "Patch queue ready in: $work_dir"
    echo "Edit real source files there, commit / git rebase -i, then run:"
    echo "  ./gpl/patch-queue.sh export --dir $work_dir"
}

cmd_export() {
    local work_dir="$DEFAULT_WORK_DIR"
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --dir) work_dir="$2"; shift 2 ;;
            -h|--help) usage ;;
            *) echo "unknown option: $1" >&2; usage ;;
        esac
    done

    if [[ ! -d "$work_dir/.git" ]]; then
        echo "error: no git patch-queue in $work_dir (run import first)" >&2
        exit 1
    fi
    if [[ -n "$(git -C "$work_dir" status --porcelain)" ]]; then
        echo "error: uncommitted changes in $work_dir; commit or stash before exporting" >&2
        git -C "$work_dir" status --short >&2
        exit 1
    fi

    python3 - "$work_dir" "$PATCH_DIR" <<'PY'
import glob, os, re, subprocess, sys

work_dir, patch_dir = sys.argv[1], sys.argv[2]

revs = subprocess.check_output(
    ["git", "-C", work_dir, "rev-list", "--reverse", "unkernel-base..HEAD"],
    text=True,
).splitlines()

if not revs:
    raise SystemExit("error: no commits in unkernel-base..HEAD")

def slugify(subject: str) -> str:
    s = re.sub(r"[^A-Za-z0-9]+", "-", subject).strip("-")
    return s[:64] or "patch"

out_files = []
for idx, rev in enumerate(revs, start=1):
    raw_msg = subprocess.check_output(
        ["git", "-C", work_dir, "log", "-1", "--format=%B", rev],
        text=True,
    )
    lines = raw_msg.splitlines()
    subject = lines[0].strip() if lines else f"patch {idx}"
    body_lines = lines[1:]
    slug = None
    cleaned_body = []
    for line in body_lines:
        m = re.match(r"^Patch-Slug:\s*(\S+)\s*$", line)
        if m:
            slug = m.group(1)
            continue
        cleaned_body.append(line)
    while cleaned_body and cleaned_body[0] == "":
        cleaned_body.pop(0)
    while cleaned_body and cleaned_body[-1] == "":
        cleaned_body.pop()
    if not slug:
        slug = slugify(subject)

    stat = subprocess.check_output(
        ["git", "-C", work_dir, "diff", "--no-renames", "--stat", f"{rev}^", rev],
        text=True,
    )
    diff = subprocess.check_output(
        ["git", "-C", work_dir, "diff", "--no-renames", "--no-ext-diff", f"{rev}^", rev],
        text=True,
    )
    if not diff.strip():
        raise SystemExit(f"error: commit {rev[:12]} ({subject!r}) has an empty diff")

    filename = f"{idx:04d}-{slug}.patch"
    out_path = os.path.join(patch_dir, filename)
    parts = [
        "# SPDX-License-Identifier: GPL-2.0",
        "# Copyright 2026 The cladefs Authors.",
        "From: cladefs Authors <cladefs@semistrict.com>",
        f"Subject: [PATCH] {subject}",
        "",
    ]
    if cleaned_body:
        parts.extend(cleaned_body)
        parts.append("")
    parts.append("---")
    parts.append(stat.rstrip("\n"))
    parts.append("")
    content = "\n".join(parts) + "\n" + diff
    out_files.append((out_path, content))

for old in glob.glob(os.path.join(patch_dir, "0*.patch")):
    os.remove(old)

for out_path, content in out_files:
    with open(out_path, "w", encoding="utf-8", newline="\n") as f:
        f.write(content)
    print(f"Exported {os.path.basename(out_path)}")
PY

    verify_series_against_base "$work_dir"
}

cmd_check() {
    local work_dir="$DEFAULT_WORK_DIR"
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --dir) work_dir="$2"; shift 2 ;;
            -h|--help) usage ;;
            *) echo "unknown option: $1" >&2; usage ;;
        esac
    done
    if [[ ! -d "$work_dir/.git" ]]; then
        echo "error: no git patch-queue in $work_dir (run import first)" >&2
        exit 1
    fi
    verify_series_against_base "$work_dir"
}

cmd_add() {
    local work_dir="$DEFAULT_WORK_DIR"
    local linux_tar=""
    local files=()
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --dir) work_dir="$2"; shift 2 ;;
            --linux-tar) linux_tar="$2"; shift 2 ;;
            -h|--help) usage ;;
            -*) echo "unknown option: $1" >&2; usage ;;
            *) files+=("$1"); shift ;;
        esac
    done
    [[ ${#files[@]} -gt 0 ]] || usage
    if [[ ! -d "$work_dir/.git" ]]; then
        echo "error: no git patch-queue in $work_dir (run import first)" >&2
        exit 1
    fi
    if [[ -n "$(git -C "$work_dir" status --porcelain)" ]]; then
        echo "error: uncommitted changes in $work_dir; commit or stash before adding files" >&2
        exit 1
    fi
    linux_tar="$(find_linux_tar "$linux_tar")"
    local prev_branch
    prev_branch="$(git -C "$work_dir" rev-parse --abbrev-ref HEAD)"
    git -C "$work_dir" checkout -q -B _pq_base unkernel-base
    python3 - "$linux_tar" "$work_dir" "${files[@]}" <<'PY'
import sys, tarfile
linux_tar, work_dir = sys.argv[1], sys.argv[2]
wanted = set(sys.argv[3:])
found = set()
with tarfile.open(linux_tar, "r:*") as tf:
    extract_kw = {"filter": "data"} if hasattr(tarfile, "data_filter") else {}
    for member in tf:
        name = member.name.lstrip("./")
        if name in wanted:
            member.name = name
            tf.extract(member, path=work_dir, **extract_kw)
            found.add(name)
missing = wanted - found
if missing:
    raise SystemExit(f"error: not found in kernel.tar: {', '.join(sorted(missing))}")
PY
    git -C "$work_dir" add -A
    git -C "$work_dir" commit -q --amend --no-edit
    git -C "$work_dir" tag -f unkernel-base
    git -C "$work_dir" checkout -q "$prev_branch"
    git -C "$work_dir" rebase -q unkernel-base
    git -C "$work_dir" branch -q -D _pq_base
    echo "Added ${#files[@]} file(s) to unkernel-base and rebased $prev_branch."
}

[[ $# -ge 1 ]] || usage
sub="$1"
shift
case "$sub" in
    import) cmd_import "$@" ;;
    add)    cmd_add "$@" ;;
    export) cmd_export "$@" ;;
    check)  cmd_check "$@" ;;
    -h|--help) usage ;;
    *) echo "unknown command: $sub" >&2; usage ;;
esac
