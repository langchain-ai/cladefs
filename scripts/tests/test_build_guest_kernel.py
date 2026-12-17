# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

"""Tests of scripts/build-guest-kernel.sh and guest/linux/patches/README.md."""

import re
import subprocess
import tempfile
import unittest
from pathlib import Path

from script import SCRIPTS

RELEASE = SCRIPTS / "lib" / "guest-kernel-release.sh"
# The commit the release's tag must name, and one it might be moved to.
PINNED = re.search(r"^kernel_commit=([0-9a-f]{40})$", RELEASE.read_text(), re.MULTILINE).group(1)
MOVED = "f" * 40
TAG = re.search(r"^kernel_tag=(\S+)$", RELEASE.read_text(), re.MULTILINE).group(1)
TOOLS = {
    "git": """\
if [[ $1 == -C ]]; then shift 2; fi
case $1 in
    clone) echo "$@" >> "$FAKE/clones"; mkdir -p "${@: -1}" ;;
    format-patch) while [[ $1 != -o ]]; do shift; done; mkdir -p "$2" ;;
    rev-parse)
        if [[ ${@: -1} == *'^{commit}' ]]; then
            [[ -s $FAKE/tag-commit ]] || exit 1
            cat "$FAKE/tag-commit"
        else
            echo 0123456789abcdef0123456789abcdef01234567
        fi
        ;;
    hash-object | write-tree) echo 0123456789abcdef0123456789abcdef01234567 ;;
    commit-tree) cat > /dev/null; echo 0123456789abcdef0123456789abcdef01234567 ;;
esac
""",
    "make": """\
src=$2
echo "$@" >> "$FAKE/make"
if [[ ${@: -1} == olddefconfig && -n $DROP_OPTION ]]; then
    sed "/^CONFIG_$DROP_OPTION=/d" "$src/.config" > "$src/resolved"
    mv "$src/resolved" "$src/.config"
fi
if [[ ${@: -1} == vmlinux ]]; then
    : > "$src/vmlinux"
fi
""",
    "nproc": "echo 8\n",
}


class GuestKernelBuild(unittest.TestCase):
    def build(self, env=None, tag_commit=PINNED, cloned=False):
        self.directory = Path(tempfile.mkdtemp())
        fake, tree, bin_ = self.directory / "fake", self.directory / "tree", self.directory / "bin"
        for directory in [fake, tree / "scripts" / "lib", bin_]:
            directory.mkdir(parents=True)
        (fake / "tag-commit").write_text(tag_commit)
        for name in ["make", "clones"]:
            (fake / name).write_text("")
        (tree / "guest").symlink_to(SCRIPTS.parent / "guest")
        for name in ["build-guest-kernel.sh", "build-commit.sh", "lib/guest-kernel-release.sh"]:
            (tree / "scripts" / name).symlink_to(SCRIPTS / name)
        for name, script in TOOLS.items():
            path = bin_ / name
            path.write_text("#!/bin/bash\n" + script)
            path.chmod(0o755)
        self.work = self.directory / "work"
        if cloned:
            (self.work / f"{TAG}-x86_64").mkdir(parents=True)
        done = subprocess.run(
            ["/bin/bash", tree / "scripts" / "build-guest-kernel.sh", "x86_64"],
            env={
                "PATH": f"{bin_}:/usr/bin:/bin",
                "HOME": str(self.directory),
                "FAKE": str(fake),
                "CLADEFS_GUEST_KERNEL_WORK": str(self.work),
                **(env or {}),
            },
            capture_output=True,
            text=True,
        )
        return done.returncode, done.stdout, done.stderr

    def built(self):
        return (self.work / "out" / "x86_64" / "vmlinux").exists()

    def test_the_kernel_is_built(self):
        self.assertEqual(
            self.build(),
            (0, f"{self.work / 'out' / 'x86_64' / 'vmlinux'}\n", ""),
        )
        self.assertTrue(self.built())
        calls = (self.directory / "fake" / "make").read_text().splitlines()
        self.assertEqual([call.split()[-1] for call in calls], ["olddefconfig", "vmlinux"])
        for call in calls:
            self.assertIn("LD=ld.lld", call.split())

    def test_refuses_a_kernel_that_loses_podman_networking(self):
        # A base change can make olddefconfig discard an overlay option.
        for option in ["NF_TABLES_INET", "NFT_MASQ", "NFT_FIB_INET"]:
            with self.subTest(option=option):
                status, _, errors = self.build(env={"DROP_OPTION": option})
                self.assertNotEqual(status, 0)
                self.assertIn(f"CONFIG_{option}=y", errors)
                self.assertFalse(self.built())

    def test_the_kernel_is_built_with_the_commit_the_tree_is_of(self):
        self.build(env={"CLADEFS_BUILD_COMMIT": "0123abcd-dirty"})
        builds = [line for line in (self.directory / "fake" / "make").read_text().splitlines()
                  if line.endswith(" vmlinux")]
        self.assertEqual(len(builds), 1, builds)
        self.assertIn(" CLADEFS_BUILD_COMMIT=0123abcd-dirty vmlinux", builds[0])

    def test_the_kernel_is_built_with_as_many_jobs_as_asked(self):
        """TASK-276.6: CLADEFS_GUEST_KERNEL_JOBS, on a host others share; the CPUs otherwise."""
        for env, jobs in [({}, "-j8"), ({"CLADEFS_GUEST_KERNEL_JOBS": "4"}, "-j4")]:
            with self.subTest(env):
                self.build(env=env)
                builds = [line for line in (self.directory / "fake" / "make").read_text()
                          .splitlines() if line.endswith(" vmlinux")]
                self.assertEqual(len(builds), 1, builds)
                self.assertIn(f" {jobs} ", builds[0])

    def test_sources_whose_tag_names_another_commit_are_refused(self):
        """Board 8601: a tag moved, or a tree kept from before that has it otherwise, is never
        built, whether cloned now or before."""
        for cloned in [False, True]:
            for tag_commit, named in [(MOVED, MOVED), ("", "no commit")]:
                with self.subTest(cloned=cloned, named=named):
                    status, output, errors = self.build(tag_commit=tag_commit, cloned=cloned)
                    src = self.work / f"{TAG}-x86_64"
                    self.assertEqual((status, output, errors), (1, "", (
                        f"{src}: {TAG} names {named}, not {PINNED}: refused "
                        "(scripts/lib/guest-kernel-release.sh)\n")))
                    fake = self.directory / "fake"
                    self.assertEqual(len((fake / "clones").read_text().splitlines()),
                                     0 if cloned else 1)
                    self.assertEqual((fake / "make").read_text(), "")
                    self.assertFalse(self.built())

    def test_kept_sources_whose_tag_names_the_release_are_built_again(self):
        self.assertEqual(self.build(cloned=True)[0], 0)
        self.assertEqual((self.directory / "fake" / "clones").read_text(), "")
        self.assertTrue(self.built())

    def test_the_kernel_is_stamped_with_the_releases_date_not_the_builds(self):
        """Board 8601: the version banner says KBUILD_BUILD_TIMESTAMP, the build's time unless
        set, and two builds of one commit differed by it."""
        self.build()
        builds = [line for line in (self.directory / "fake" / "make").read_text().splitlines()
                  if line.endswith(" vmlinux")]
        self.assertEqual(len(builds), 1, builds)
        self.assertIn(" KBUILD_BUILD_TIMESTAMP=2026-10-17T00:00:00Z ", builds[0])


class GuestKernelPatchIndex(unittest.TestCase):
    """guest/linux/patches/README.md indexes every guest kernel patch with its origin and stays in
    sync with the patch files on disk, scripts/build-guest-kernel.sh, and
    tools/bazel/guest_kernel.bzl."""

    ORIGINS = {"project", "cladefs-generic", "upstream"}

    def test_patch_index_matches_disk_and_build_lists(self):
        root = SCRIPTS.parent
        patches_dir = root / "guest" / "linux" / "patches"
        on_disk = sorted(p.name for p in patches_dir.glob("*.patch"))

        readme_rows = re.findall(
            r"^\|\s*`([^`]+\.patch)`\s*\|\s*`([^`]+)`\s*\|",
            (patches_dir / "README.md").read_text(),
            re.MULTILINE,
        )
        indexed = [name for name, _ in readme_rows]
        self.assertEqual(indexed, on_disk)
        for name, origin in readme_rows:
            self.assertIn(origin, self.ORIGINS, f"{name}: unexpected origin {origin!r}")

        build_sh = re.findall(
            r"^commit\s+(\S+\.patch)\b",
            (SCRIPTS / "build-guest-kernel.sh").read_text(),
            re.MULTILINE,
        )
        self.assertEqual(build_sh, indexed)

        bzl_text = (root / "tools" / "bazel" / "guest_kernel.bzl").read_text()
        bzl_block = re.search(r"for patch in \\(.*?); do", bzl_text, re.DOTALL)
        self.assertIsNotNone(bzl_block, "patch loop not found in tools/bazel/guest_kernel.bzl")
        bzl_patches = re.findall(r"\b(\d{4}-[^\s\\]+\.patch)\b", bzl_block.group(1))
        self.assertEqual(bzl_patches, indexed)


if __name__ == "__main__":
    unittest.main()
