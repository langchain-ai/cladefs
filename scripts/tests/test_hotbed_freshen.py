# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

import os
import subprocess
import tempfile
import unittest
from pathlib import Path

SETUP = Path(__file__).absolute().parents[2] / ".hotbed"


class Freshen(unittest.TestCase):
    @unittest.skipUnless(hasattr(os, "sched_getaffinity"), "Linux Hotbed launcher")
    def test_workspace_launcher(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # Exercise the actual cgroup read even on runners without cgroup v2.
            setup = root / ".hotbed"
            setup.mkdir()
            (setup / "steps").symlink_to(SETUP / "steps")
            limit = root / "memory.max"
            resources = (SETUP / "build-resources.sh").read_text()
            (setup / "build-resources.sh").write_text(
                resources.replace("/sys/fs/cgroup/memory.max", str(limit))
            )
            env = dict(os.environ, HOTBED_BIN=tmp, XDG_CACHE_HOME=f"{tmp}/cache", HOTBED_CI="false")
            fake = root / "bazelisk"
            fake.write_text("""#!/bin/bash
nproc
for arg do
    case $arg in
        --bazelrc=*) cat "${arg#*=}" ;;
        *) echo "$arg" ;;
    esac
done
""")
            fake.chmod(0o755)
            subprocess.run(["bash", ".hotbed/steps/150-bazelisk.sh"], cwd=root, env=env, check=True)

            def launch(*args, memory=24, cgroup="max", **extra):
                limit.write_text(f"{cgroup}\n")
                return subprocess.check_output(
                    [root / "bazel", *args], cwd="/", text=True,
                    env=dict(env, HOTBED_MEMORY_BYTES=str(memory << 30)) | extra,
                ).splitlines()

            cpus = int(launch("--version")[0])
            for memory, ceiling in [(6, 1), (24, 2), (128, 2)]:
                jobs = min(cpus, ceiling)
                args = ["--batch", "test", "//:target", "--", "--jobs=8"]
                lines = launch(*args, memory=memory)
                self.assertEqual(int(lines[0]), jobs)
                self.assertIn(f"build --jobs={jobs}", lines)
                self.assertIn("startup --host_jvm_args=-Xmx2g", lines)
                self.assertIn(f"--output_user_root={tmp}/cache/bazel", lines)
                self.assertEqual(lines[-len(args):], args)

            self.assertIn("build --jobs=1", launch("build", cgroup=6 << 30))
            for override in [["--jobs=5"], ["--jobs", "5"], ["-j", "5"]]:
                args = ["--output_base=/tmp/custom", "--host_jvm_args=-Xmx3g", "build", *override]
                lines = launch(*args)
                self.assertEqual(int(lines[0]), cpus)
                self.assertEqual(lines[-len(args):], args)
                self.assertFalse(any("--output_user_root" in line for line in lines))
            for bypass in [dict(HOTBED_CI="true"), dict(CLADEFS_BAZEL_RESOURCES_SET="1")]:
                self.assertEqual(launch("build", **bypass),
                                 [str(cpus), f"--output_user_root={tmp}/cache/bazel", "build"])

    def test_freshen_reuses_one_server_and_stops_on_failure(self):
        # Exercise the actual step without a nested Bazel server. A failed
        # configuration must survive cleanup and prevent subsequent builds.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "MODULE.bazel").touch()
            (root / ".hotbed").symlink_to(SETUP)
            script = """
                git() { return 0; }
                nproc() { echo 16; }
                # Keep a smaller test runner's memory.max out of the VM fixture.
                read() { limit=max; }
                bazel() {
                    if [[ $OSTYPE == linux* ]]; then
                        python3 -c 'import os; print("cpus", len(os.sched_getaffinity(0)))'
                    fi
                    echo "call $*"
                    if [[ $* == *"$FAIL_ON"* ]]; then return 42; fi
                }
                source .hotbed/steps/160-bazel-build.sh
            """
            grpc = "--repo=@org_golang_google_grpc"
            # Cover the one-job floor, the second job threshold and ubu2's
            # actual budget (board 17822), including cleanup after failure.
            cases = [
                (4 << 30, 1, "none", 0),
                ((8 << 30) - 1, 1, "none", 0),
                (8 << 30, 2, "none", 0),
                (8_661_237_760, 2, "none", 0),
                (24 << 30, 10, "none", 0),  # Setup keeps its own budget outside CI.
                (4 << 30, 1, grpc, 42),
                (4 << 30, 1, "--config=madsim", 42),
                (4 << 30, 1, "shutdown", 42),
            ]
            for memory, jobs, fail_on, code in cases:
                with self.subTest(memory=memory, fail_on=fail_on):
                    result = subprocess.run(
                        ["bash", "-c", script], cwd=root, capture_output=True, text=True,
                        env=dict(os.environ, HOTBED_MEMORY_BYTES=str(memory), FAIL_ON=fail_on),
                    )
                    self.assertEqual(result.returncode, code, result.stderr)
                    calls = [line.split()[1:] for line in result.stdout.splitlines()
                             if line.startswith("call ")]
                    if hasattr(os, "sched_getaffinity"):
                        counts = [int(line.split()[1]) for line in result.stdout.splitlines()
                                  if line.startswith("cpus ")]
                        self.assertEqual(counts, [min(jobs, len(os.sched_getaffinity(0)))] * len(calls))
                    self.assertEqual(sum("shutdown" in args for args in calls), 1)
                    self.assertEqual(calls[-1][-1], "shutdown")
                    startup = calls[-1][:-1]
                    self.assertTrue(startup)
                    for args in calls[:-1]:
                        self.assertEqual(args[:len(startup)], startup)
                        self.assertIn(f"--jobs={jobs}", args)
                    expected = [
                        ["fetch", grpc],
                        ["build", "//vendor:sashiko_opt", "//:release_bins", "//crates/...",
                         "//go/...", "//guest/tests/...", "//scripts/tests:all"],
                        ["test", "//crates/spec_models:placed_parts_spec_test"],
                        ["build", "--config=madsim", "//:madsim_tests"],
                        ["build", "--config=sim", "//crates/local_cell:shuttle_test",
                         "//crates/local_cell:local_cell_sim_test"],
                    ]
                    if fail_on == grpc:
                        expected = expected[:1]
                    elif fail_on == "--config=madsim":
                        expected.pop()
                    self.assertEqual([[a for a in args[len(startup):] if not a.startswith("--jobs=")]
                                      for args in calls[:-1]], expected)


if __name__ == "__main__":
    unittest.main()
