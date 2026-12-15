# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

"""Tests for scripts/test-host-mm.sh (Linux host kselftests/mm smoke suite)."""

import os
import subprocess
import unittest
from pathlib import Path

from script import SCRIPTS

HOST_MM = SCRIPTS / "test-host-mm.sh"
KERNEL_RELEASE = SCRIPTS / "lib" / "guest-kernel-release.sh"


def run_host_mm(*args, env=None):
    merged = os.environ.copy()
    if env:
        merged.update(env)
    return subprocess.run(
        [str(HOST_MM), *args],
        capture_output=True,
        text=True,
        env=merged,
    )


class TestHostMm(unittest.TestCase):
    def test_list_enumerates_required_kselftests(self):
        done = run_host_mm("--list")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(
            done.stdout.splitlines(),
            ["uffd-unit-tests", "uffd-stress", "pagemap_ioctl", "mremap_test"],
        )

    def test_dry_run_resolves_pinned_kernel_commit_and_selected_tests(self):
        release_text = KERNEL_RELEASE.read_text()
        done = run_host_mm(
            "--dry-run",
            "--only",
            "uffd-unit-tests",
            "--only",
            "pagemap_ioctl",
            env={
                "CLADEFS_KERNEL_SRC": "/tmp/custom-linux",
                "CLADEFS_UFFD_STRESS_MIB": "32",
                "CLADEFS_UFFD_BOUNCES": "8",
            },
        )
        self.assertEqual(done.returncode, 0, done.stderr)
        kv = dict(line.split("=", 1) for line in done.stdout.splitlines() if "=" in line)
        self.assertIn(f"kernel_tag={kv['kernel_tag']}\n", release_text)
        self.assertIn(f"kernel_commit={kv['kernel_commit']}\n", release_text)
        self.assertEqual(kv["src"], "/tmp/custom-linux")
        self.assertEqual(kv["tests"], "uffd-unit-tests pagemap_ioctl")
        self.assertEqual(kv["uffd_stress"], "32MiB x 8 bounces")

    def test_rejects_unknown_test_and_invalid_stress_settings(self):
        bad_test = run_host_mm("--dry-run", "--only", "not-a-test")
        self.assertEqual(bad_test.returncode, 2)
        self.assertIn("unknown test 'not-a-test'", bad_test.stderr)

        bad_arg = run_host_mm("--bogus-flag")
        self.assertEqual(bad_arg.returncode, 2)

        bad_mib = run_host_mm("--dry-run", env={"CLADEFS_UFFD_STRESS_MIB": "0"})
        self.assertEqual(bad_mib.returncode, 2)
        self.assertIn("CLADEFS_UFFD_STRESS_MIB", bad_mib.stderr)


if __name__ == "__main__":
    unittest.main()
