# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

"""Tests for scripts/build-musl.sh and its CI wiring."""

import os
import re
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

from script import SCRIPTS

ROOT = SCRIPTS.parent
SCRIPT = SCRIPTS / "build-musl.sh"
CI = ROOT / ".github" / "workflows" / "ci.yml"
RELEASE = ROOT / ".github" / "workflows" / "release.yml"


def write_exec(path: Path, content: str) -> None:
    path.write_text(content)
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


class BuildMusl(unittest.TestCase):
    def make_env(self, *, arch="x86_64", sysname="Linux",
                 readelf_interp=False, readelf_dynamic=False,
                 readelf_needed=False, readelf_debug_line=True):
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp)
        bin_dir = tmp / "bin"
        bin_dir.mkdir()
        target_dir = tmp / "target"
        bazel_out = tmp / "bazel-bin"
        log_file = tmp / "bazel.log"

        write_exec(bin_dir / "uname", f"""#!/bin/bash
if [[ "$1" == "-m" ]]; then echo "{arch}"; else echo "{sysname}"; fi
""")

        write_exec(bin_dir / "bazel", f"""#!/bin/bash
set -euo pipefail
echo "ARGS: $*" >> "{log_file}"
cmd="$1"
shift
cfg=""
label=""
for arg in "$@"; do
    case "$arg" in
        --config=*) cfg="${{arg#--config=}}" ;;
        //*) label="$arg" ;;
    esac
done
dir="{bazel_out}/$cfg"
mkdir -p "$dir"
if [[ "$cmd" == "build" ]]; then
    for b in cladefsd cladefsctl cladefs-gc machined; do
        printf '#!/bin/sh\\n' > "$dir/$b"
        chmod +x "$dir/$b"
    done
elif [[ "$cmd" == "cquery" ]]; then
    name="${{label##*:}}"
    echo "$dir/$name"
fi
""")

        interp_line = "  INTERP  0x000000\n" if readelf_interp else ""
        dynamic_line = "  DYNAMIC 0x000000\n" if readelf_dynamic else ""
        needed_line = " 0x0000000000000001 (NEEDED) Shared library: [libc.so.6]\n" if readelf_needed else ""
        debug_line = "  [22] .debug_line PROGBITS\n" if readelf_debug_line else ""
        write_exec(bin_dir / "readelf", f"""#!/bin/bash
if [[ "$1" == "-l" ]]; then
    printf '  LOAD 0x000000\\n{interp_line}{dynamic_line}'
elif [[ "$1" == "-d" ]]; then
    printf ' 0x000000006ffffffb (FLAGS_1) Flags: PIE\\n{needed_line}'
elif [[ "$1" == "-S" ]]; then
    printf '  [1] .text PROGBITS\\n{debug_line}'
fi
""")

        for util in ("bash", "chmod", "cp", "dirname", "env", "grep", "head", "mkdir", "printf", "sort", "tr"):
            found = shutil.which(util)
            if found and not (bin_dir / util).exists():
                (bin_dir / util).symlink_to(found)

        env = {
            "PATH": str(bin_dir),
            "CARGO_TARGET_DIR": str(target_dir),
        }
        return tmp, target_dir, log_file, env

    def test_native_build_invokes_bazel_and_copies_out(self):
        tmp, _, log_file, env = self.make_env(arch="x86_64")
        out_dir = tmp / "dist"
        done = subprocess.run(
            ["/bin/bash", str(SCRIPT), "--out", str(out_dir)],
            env=env, capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stderr)
        log = log_file.read_text()
        self.assertIn("ARGS: build --config=musl-x86_64 //:release_bins", log)
        for label in ("//crates/cladefs:cladefsd", "//crates/cladefs:cladefsctl",
                      "//crates/bucket_cell:cladefs-gc", "//crates/machined:machined"):
            self.assertIn(f"ARGS: cquery --config=musl-x86_64 --output=files {label}", log)
        for name in ("cladefsd", "cladefsctl", "cladefs-gc", "machined"):
            self.assertTrue((out_dir / name).is_file(), name)

    def test_cross_build_uses_hermetic_bazel_musl_config(self):
        _, target_dir, log_file, env = self.make_env(arch="x86_64")
        done = subprocess.run(
            ["/bin/bash", str(SCRIPT), "--target", "aarch64-unknown-linux-musl"],
            env=env, capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stderr)
        log = log_file.read_text()
        self.assertIn("ARGS: build --config=musl-aarch64 //:release_bins", log)
        default_dir = target_dir / "aarch64-unknown-linux-musl" / "release"
        for name in ("cladefsd", "cladefsctl", "cladefs-gc", "machined"):
            self.assertTrue((default_dir / name).is_file(), name)

    def test_refuses_unsupported_target(self):
        _, _, _, env = self.make_env()
        done = subprocess.run(
            ["/bin/bash", str(SCRIPT), "--target", "x86_64-unknown-linux-gnu"],
            env=env, capture_output=True, text=True)
        self.assertEqual(done.returncode, 2)
        self.assertIn("unsupported target", done.stderr)

    def test_accepts_static_pie_without_interp_or_needed(self):
        _, _, _, env = self.make_env(readelf_dynamic=True, readelf_interp=False, readelf_needed=False)
        done = subprocess.run(
            ["/bin/bash", str(SCRIPT)],
            env=env, capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stderr)

    def test_refuses_dynamically_linked_binary(self):
        _, _, _, env = self.make_env(readelf_interp=True)
        done = subprocess.run(
            ["/bin/bash", str(SCRIPT)],
            env=env, capture_output=True, text=True)
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("PT_INTERP", done.stderr)

    def test_refuses_dt_needed_shared_library(self):
        _, _, _, env = self.make_env(readelf_dynamic=True, readelf_needed=True)
        done = subprocess.run(
            ["/bin/bash", str(SCRIPT)],
            env=env, capture_output=True, text=True)
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("DT_NEEDED", done.stderr)

    def test_refuses_missing_debug_line(self):
        _, _, _, env = self.make_env(readelf_debug_line=False)
        done = subprocess.run(
            ["/bin/bash", str(SCRIPT)],
            env=env, capture_output=True, text=True)
        self.assertNotEqual(done.returncode, 0)
        self.assertIn(".debug_line", done.stderr)

    def check_release_build(self, job):
        self.assertIn("linux-libc-dev-arm64-cross", job)
        self.assertIn("bash scripts/release-musl.sh", job)
        script = (SCRIPTS / "release-musl.sh").read_text()
        self.assertIn("//:release_bins //:vmm_bins", script)
        self.assertIn("musl_verify_static --require-debug-line", script)
        self.assertIn("readelf -h", script)
        self.assertIn("//vendor:firecracker", script)
        self.assertIn('"$fc_bin" --version', script)

    def test_ci_builds_both_musl_targets(self):
        text = CI.read_text()
        match = re.search(r"^  musl-release:\n(.*?)(?=^  \S|\Z)", text, re.MULTILINE | re.DOTALL)
        self.assertIsNotNone(match, "ci.yml missing musl-release job")
        job = match.group(1)
        self.assertIn("runs-on: ubuntu-24.04\n", job)
        self.assertNotIn("ubuntu-24.04-arm", job)
        self.assertIn("x86_64-unknown-linux-musl", job)
        self.assertIn("aarch64-unknown-linux-musl", job)
        self.assertIn("musl-x86_64", job)
        self.assertIn("musl-aarch64", job)
        self.assertIn("qemu-user-static", job)
        self.assertIn("qemu-aarch64-static", job)
        self.check_release_build(job)

    def test_release_binaries_cross_build_both_musl_targets_on_amd64(self):
        text = RELEASE.read_text()
        match = re.search(r"^  binaries:\n(.*?)(?=^  \S|\Z)", text, re.MULTILINE | re.DOTALL)
        self.assertIsNotNone(match, "release.yml missing binaries job")
        job = match.group(1)
        self.assertIn("runs-on: ubuntu-24.04\n", job)
        self.assertNotIn("ubuntu-24.04-arm", job)
        self.assertIn("musl-x86_64", job)
        self.assertIn("musl-aarch64", job)
        self.assertIn("qemu-user-static", job)
        self.assertIn("qemu-aarch64-static", job)
        self.check_release_build(job)


if __name__ == "__main__":
    unittest.main()
