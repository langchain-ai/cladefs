# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

"""Tests of .github/workflows/ci.yml's test job: each part installs what its tests run, and no part
what only another's does. Every part fetching Coccinelle and its OCaml, three quarters of the
downloads, a slow mirror took 40 minutes of the workspace part's 90, which its tests then outran
(run 42089880804, TASK-172)."""

import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

import script

ROOT = Path(__file__).resolve().parent.parent.parent
CI = ROOT / ".github" / "workflows" / "ci.yml"
NIGHTLY = ROOT / ".github" / "workflows" / "nightly.yml"
APT_INSTALL = ROOT / ".github" / "actions" / "apt-install" / "action.yml"
CI_MATRIX = script.load("ci-matrix")
# GitHub's ubuntu-24.04 image's /etc/apt/apt-mirrors.txt (probe run 43052221835).
IMAGE_MIRRORS = ("http://azure.archive.ubuntu.com/ubuntu/\tpriority:1\n"
                 "https://archive.ubuntu.com/ubuntu/\tpriority:2\n"
                 "https://security.ubuntu.com/ubuntu/\tpriority:3\n")
UBUNTU_COM = ["azure.archive.ubuntu.com", "archive.ubuntu.com", "security.ubuntu.com"]
FALLBACKS = ["mirrors.edge.kernel.org", "mirrors.mit.edu"]
TEST_SH = ROOT / "scripts" / "test.sh"
# The packages only some parts' tests run, and the parts: Coccinelle's spatch, which the scripts'
# tests run (test_cocci_guest.py); mkfs.xfs, which the guest tests' own do; libclang, which the
# VMM's build needs (userfaultfd-sys's bindgen); elfutils/sqlite3 for workspace/unit/worker; lld
# for every Bazel Linux job.
OWN = {"coccinelle": {"scripts"}, "xfsprogs": {"guest"}, "libclang-dev": {"firecracker"}}


def job():
    """The test job's text."""
    text = CI.read_text()
    return re.search(r"^  test:\n(.*?)^  \S", text, re.MULTILINE | re.DOTALL).group(1)


def workflow_job(text, name):
    """The text of the job `name` of a workflow's `text`."""
    match = re.search(rf"^  {re.escape(name)}:\n(.*?)(?=^  \S|\Z)", text, re.MULTILINE | re.DOTALL)
    return match.group(1)


def parts():
    """The unique Linux parts the full (push) matrix runs."""
    return list(dict.fromkeys(entry["parts"] for entry in CI_MATRIX.compute("push", [])["linux"]))


def packages():
    """Each Linux part's packages on a full (push) run."""
    result = {}
    for entry in CI_MATRIX.compute("push", [])["linux"]:
        result[entry["parts"]] = set(entry["packages"].split())
    return result


class Ci(unittest.TestCase):
    def test_each_part_installs_its_own_tools_alone(self):
        installed = packages()
        self.assertEqual(sorted(installed), sorted(["workspace", "sim", "madsim", "shuttle",
                                                    "clippy", "scripts", "guest", "go",
                                                    "firecracker", "worker"]))
        for package, users in OWN.items():
            self.assertEqual({part for part, has in installed.items() if package in has}, users,
                             package)
        # musl-tools is no longer needed anywhere in CI: Bazel uses hermetic toolchains_musl + lld.
        for part, has in installed.items():
            self.assertNotIn("musl-tools", has, part)

    def test_every_part_installs_what_the_builds_need(self):
        entries = {e["parts"]: e for e in CI_MATRIX.compute("push", [])["linux"]}
        for part, has in packages().items():
            if part == "scripts":
                continue
            if entries[part]["use_bazel"]:
                self.assertIn("lld", has, part)
            if part in ("workspace", "unit", "worker"):
                self.assertLessEqual({"elfutils", "sqlite3"}, has, part)
            if part in ("firecracker", "worker"):
                self.assertLessEqual({"clang", "libseccomp-dev"}, has, part)

    def test_pr_matrix_is_fast_and_path_filtered(self):
        # Pure docs PRs spawn no Linux or macOS runners.
        for non_code_files in (
            ["docs/README.md"],
            ["AGENTS.md", "crates/cladefs/README.md"],
        ):
            res = CI_MATRIX.compute("pull_request", non_code_files)
            self.assertEqual(res["linux"], [], non_code_files)
            self.assertEqual(res["macos"], [], non_code_files)
            self.assertFalse(res["run_soak"])
            self.assertFalse(res["run_object_stores"])
            self.assertFalse(res["run_musl_release"])

        # Bazel core or crate BUILD edits trigger Bazel CI jobs on PRs.
        bazel_pr = CI_MATRIX.compute("pull_request", [".bazelrc"])
        bazel_names = {e["name"] for e in bazel_pr["linux"]}
        self.assertLessEqual(
            {"unit (core)", "unit (daemon)", "unit (cladefs)", "clippy (core)", "clippy (extra)",
             "madsim (1/2)", "madsim (2/2)", "shuttle", "guest", "go", "firecracker"},
            bazel_names,
        )
        for entry in bazel_pr["linux"]:
            if entry["parts"] != "scripts":
                self.assertTrue(entry["use_bazel"], entry["name"])
                self.assertEqual(entry["workspaces"], "", entry["name"])

        crate_bazel_pr = CI_MATRIX.compute("pull_request", ["crates/v8_wasm/BUILD.bazel"])
        self.assertIn("unit (core)", {e["name"] for e in crate_bazel_pr["linux"]})

        # Mutant-only edits under crates/ run scripts alone (not heavy Rust/madsim jobs).
        mutant_pr = CI_MATRIX.compute("pull_request", ["crates/cladefs/mutants/foo.patch"])
        self.assertEqual([e["name"] for e in mutant_pr["linux"]], ["scripts"])
        self.assertEqual(mutant_pr["macos"], [])

        # Typical Rust PR: package-sharded Bazel unit (FUSE skipped), 2-way Bazel clippy, 2-way
        # Bazel madsim (20 fresh seeds, no searches), Bazel shuttle, fast scripts without
        # coccinelle or redundant firecracker-lock; no macOS, soak, sim, musl, or object-stores.
        rust_pr = CI_MATRIX.compute("pull_request", ["crates/local_cell/src/lib.rs"])
        linux_by_name = {e["name"]: e for e in rust_pr["linux"]}
        self.assertIn("unit (core)", linux_by_name)
        self.assertIn("unit (daemon)", linux_by_name)
        self.assertIn("unit (cladefs)", linux_by_name)
        self.assertEqual(linux_by_name["unit (core)"]["parts"], "unit")
        self.assertEqual(linux_by_name["unit (daemon)"]["parts"], "unit")
        self.assertEqual(linux_by_name["unit (cladefs)"]["parts"], "unit")
        self.assertTrue(linux_by_name["unit (core)"]["use_bazel"])
        self.assertTrue(linux_by_name["unit (daemon)"]["use_bazel"])
        self.assertTrue(linux_by_name["unit (cladefs)"]["use_bazel"])
        self.assertTrue(linux_by_name["unit (core)"]["skip_fuse"])
        self.assertTrue(linux_by_name["unit (daemon)"]["skip_fuse"])
        self.assertTrue(linux_by_name["unit (cladefs)"]["skip_fuse"])
        self.assertIn("//crates/... -//crates/", linux_by_name["unit (core)"]["unit_targets"])
        self.assertIn("//crates/cladefsd/...", linux_by_name["unit (daemon)"]["unit_targets"])
        self.assertEqual(linux_by_name["unit (cladefs)"]["unit_targets"], "//crates/cladefs/...")
        self.assertNotIn("workspace (1/2)", linux_by_name)
        self.assertNotIn("workspace (2/2)", linux_by_name)
        self.assertIn("clippy (core)", linux_by_name)
        self.assertIn("clippy (extra)", linux_by_name)
        self.assertTrue(linux_by_name["clippy (core)"]["use_bazel"])
        self.assertTrue(linux_by_name["clippy (extra)"]["use_bazel"])
        self.assertEqual(linux_by_name["clippy (core)"]["clippy_part"], "core")
        self.assertEqual(linux_by_name["clippy (extra)"]["clippy_part"], "extra")
        self.assertIn("madsim (1/2)", linux_by_name)
        self.assertIn("madsim (2/2)", linux_by_name)
        self.assertEqual(linux_by_name["madsim (1/2)"]["madsim_seeds"], 20)
        self.assertEqual(linux_by_name["madsim (1/2)"]["madsim_searches"], 0)
        self.assertEqual(linux_by_name["madsim (1/2)"]["madsim_shard"], "1/2")
        self.assertEqual(linux_by_name["madsim (2/2)"]["madsim_shard"], "2/2")
        self.assertFalse(linux_by_name["madsim (1/2)"]["free_disk"])
        self.assertIn("shuttle", linux_by_name)
        self.assertTrue(linux_by_name["shuttle"]["use_bazel"])
        self.assertTrue(linux_by_name["scripts"]["skip_cocci"])
        self.assertTrue(linux_by_name["scripts"]["skip_firecracker_lock"])
        self.assertFalse(linux_by_name["scripts"]["submodules"])
        self.assertFalse(linux_by_name["scripts"]["use_bazel"])
        self.assertEqual(linux_by_name["scripts"]["packages"], "")
        self.assertNotIn("sim", linux_by_name)
        self.assertNotIn("guest", linux_by_name)
        self.assertNotIn("go", linux_by_name)
        self.assertNotIn("worker", linux_by_name)
        self.assertEqual(rust_pr["macos"], [])

        # Guest C PR installs coccinelle and runs guest, still no macOS.
        guest_pr = CI_MATRIX.compute("pull_request", ["guest/linux/drivers/virtio_extent/driver.c"])
        guest_by_name = {e["name"]: e for e in guest_pr["linux"]}
        self.assertIn("guest", guest_by_name)
        self.assertTrue(guest_by_name["guest"]["use_bazel"])
        self.assertEqual(guest_by_name["scripts"]["packages"], "coccinelle")
        self.assertFalse(guest_by_name["scripts"]["skip_cocci"])
        self.assertEqual(guest_pr["macos"], [])

        # Full push to main runs full 2-way Bazel workspace (with FUSE unit tests), 2-way clippy,
        # 200 madsim seeds + searches, sim, object-stores, soak, musl-release, and full macOS.
        main_push = CI_MATRIX.compute("push", [])
        main_by_name = {e["name"]: e for e in main_push["linux"]}
        self.assertIn("workspace (1/2)", main_by_name)
        self.assertIn("workspace (2/2)", main_by_name)
        self.assertTrue(main_by_name["workspace (1/2)"]["use_bazel"])
        self.assertFalse(main_by_name["workspace (1/2)"]["skip_fuse"])
        self.assertIn("clippy (core)", main_by_name)
        self.assertIn("clippy (extra)", main_by_name)
        self.assertIn("sim", main_by_name)
        self.assertEqual(main_by_name["madsim"]["madsim_seeds"], 200)
        self.assertEqual(main_by_name["madsim"]["madsim_searches"], 1)
        self.assertEqual(main_by_name["madsim"]["madsim_shard"], "")
        self.assertTrue(main_by_name["firecracker"]["submodules"])
        self.assertTrue(main_by_name["firecracker"]["use_bazel"])
        self.assertFalse(main_by_name["workspace (1/2)"]["submodules"])
        self.assertTrue(main_push["run_soak"])
        self.assertTrue(main_push["run_object_stores"])
        self.assertTrue(main_push["run_musl_release"])

    def test_pr_ci_drops_fuse3_and_optimizes_scripts_and_disk_cleanup(self):
        for pkg_set in packages().values():
            self.assertNotIn("fuse3", pkg_set)
        test_job = job()
        self.assertNotIn("fuse3", test_job)
        self.assertIn("if: matrix.parts == 'worker'\n        run: rustup toolchain install", test_job)
        self.assertIn("if: matrix.use_bazel\n        uses: ./.github/actions/bazel", test_job)
        self.assertNotIn("tool: cargo-nextest", test_job)
        self.assertIn("if (( avail_gb >= 50 )); then", test_job)

    def test_unit_skip_fuse_filters_fuse_tests_in_bazel(self):
        """CLADEFS_SKIP_FUSE=1 skips both Bazel `fuse`-tagged targets and `fuse::*` unit tests
        inside isolated Rust test runners."""
        script = TEST_SH.read_text()
        body = re.search(r"^if part unit; then\n(.*?)^fi$", script,
                         re.MULTILINE | re.DOTALL).group(1)
        self.assertIn('tag_filters+=",-fuse"', body)
        self.assertIn("unit_bazel_args+=(--test_env=CLADEFS_SKIP_FUSE=1)", body)

        # Verify run_isolated_rust_test.py actually filters out fuse::* when CLADEFS_SKIP_FUSE=1.
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp)
        ran_log = tmp / "ran.txt"
        fake_bin = tmp / "fake_test"
        fake_bin.write_text(
            "#!/usr/bin/env bash\n"
            "if [[ $1 == --list ]]; then\n"
            "  printf 'fuse::mount_works: test\\ncells::open_works: test\\n'\n"
            "  exit 0\n"
            "fi\n"
            'printf "%s\\n" "${!#}" >> "$RAN_LOG"\n'
        )
        fake_bin.chmod(0o755)
        runner = ROOT / "tools" / "bazel" / "run_isolated_rust_test.py"
        done = subprocess.run(
            ["python3", str(runner), str(fake_bin)],
            env={"PATH": os.environ["PATH"], "CLADEFS_SKIP_FUSE": "1", "RAN_LOG": str(ran_log)},
            capture_output=True, text=True,
        )
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(ran_log.read_text().splitlines(), ["cells::open_works"])

    def test_unit_profile_filter_timeout_and_args_check(self):
        """Linux Bazel `unit` applies .config/nextest.toml's [profile.unit] filter and slow-timeout,
        and rejects unrecognized extra args instead of silently ignoring them."""
        script = TEST_SH.read_text()
        body = re.search(r"^if part unit; then\n(.*?)^fi$", script,
                         re.MULTILINE | re.DOTALL).group(1)
        self.assertIn("-slow", body)
        self.assertIn("--test_env=CLADEFS_UNIT_PROFILE=1", body)

        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp)
        runner = ROOT / "tools" / "bazel" / "run_isolated_rust_test.py"
        nextest_toml = ROOT / ".config" / "nextest.toml"

        # 1) Filter real [profile.unit] entries for package(cladefs_core) and binary_id(cladefs::cas).
        ran_log = tmp / "ran_core.txt"
        fake_core = tmp / "fake_core"
        fake_core.write_text(
            "#!/usr/bin/env bash\n"
            "if [[ $1 == --list ]]; then\n"
            "  printf 'bucket::fork_faults::fail_step: test\\n"
            "open_cell::tests::holding_follows_the_extents: test\\n"
            "open_cell::tests::fast_unit: test\\n'\n"
            "  exit 0\n"
            "fi\n"
            'printf "%s\\n" "${!#}" >> "$RAN_LOG"\n'
        )
        fake_core.chmod(0o755)
        done = subprocess.run(
            ["python3", str(runner), str(fake_core)],
            env={
                "PATH": os.environ["PATH"],
                "CLADEFS_UNIT_PROFILE": "1",
                "CLADEFS_TEST_PACKAGE": "cladefs_core",
                "CLADEFS_TEST_BINARY": "cladefs_core",
                "CLADEFS_NEXTEST_TOML": str(nextest_toml),
                "RAN_LOG": str(ran_log),
            },
            capture_output=True, text=True,
        )
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(ran_log.read_text().splitlines(), ["open_cell::tests::fast_unit"])

        ran_cas = tmp / "ran_cas.txt"
        fake_cas = tmp / "fake_cas"
        fake_cas.write_text(
            "#!/usr/bin/env bash\n"
            "if [[ $1 == --list ]]; then\n"
            "  printf 'large_blob_past_48mib_streams_peer_first_and_from_bucket: test\\n"
            "small_blob: test\\n'\n"
            "  exit 0\n"
            "fi\n"
            'printf "%s\\n" "${!#}" >> "$RAN_LOG"\n'
        )
        fake_cas.chmod(0o755)
        done = subprocess.run(
            ["python3", str(runner), str(fake_cas)],
            env={
                "PATH": os.environ["PATH"],
                "CLADEFS_UNIT_PROFILE": "1",
                "CLADEFS_TEST_PACKAGE": "cladefs",
                "CLADEFS_TEST_BINARY": "cas",
                "CLADEFS_NEXTEST_TOML": str(nextest_toml),
                "RAN_LOG": str(ran_cas),
            },
            capture_output=True, text=True,
        )
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(ran_cas.read_text().splitlines(), ["small_blob"])

        # 2) Enforce per-test slow-timeout and kill the test's whole process group.
        short_toml = tmp / "nextest.toml"
        short_toml.write_text(
            '[profile.unit]\n'
            'slow-timeout = { period = "1s", terminate-after = 1 }\n'
            'default-filter = """not (package(none))"""\n'
        )
        child_pid_file = tmp / "child.pid"
        fake_hang = tmp / "fake_hang"
        fake_hang.write_text(
            "#!/usr/bin/env bash\n"
            "if [[ $1 == --list ]]; then\n"
            "  printf 'hangs: test\\n'\n"
            "  exit 0\n"
            "fi\n"
            'sleep 30 &\n'
            'echo $! > "$CHILD_PID_FILE"\n'
            'wait\n'
        )
        fake_hang.chmod(0o755)
        done = subprocess.run(
            ["python3", str(runner), str(fake_hang)],
            env={
                "PATH": os.environ["PATH"],
                "CLADEFS_UNIT_PROFILE": "1",
                "CLADEFS_TEST_PACKAGE": "demo",
                "CLADEFS_TEST_BINARY": "demo",
                "CLADEFS_NEXTEST_TOML": str(short_toml),
                "CHILD_PID_FILE": str(child_pid_file),
            },
            capture_output=True, text=True,
        )
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("TIMEOUT", done.stderr)
        if child_pid_file.is_file():
            child_pid = int(child_pid_file.read_text().strip())
            with self.assertRaises(ProcessLookupError):
                os.kill(child_pid, 0)

        # 3) bazel_check_test_args accepts --no-fail-fast and rejects unknown filters.
        helper = ROOT / "scripts" / "lib" / "bazel-test.sh"
        ok = subprocess.run(
            ["bash", "-c", f'source "{helper}" && bazel_check_test_args test --no-fail-fast'],
            capture_output=True, text=True,
        )
        self.assertEqual(ok.returncode, 0, ok.stderr)
        bad = subprocess.run(
            ["bash", "-c", f'source "{helper}" && bazel_check_test_args test -E "test(foo)"'],
            capture_output=True, text=True,
        )
        self.assertEqual(bad.returncode, 2)
        self.assertIn("unexpected argument", bad.stderr)

    def test_no_build_needs_protoc_or_libclang(self):
        """What lets the job install neither but in the firecracker part: the gRPC API compiled by
        protox, not protoc, and no bindgen, which loads libclang, in cladefs's workspace or the guest
        tests'. One that comes needs them back. The VMM's has it, its part's own libclang's why.
        cladefs: protox's descriptors generated from, its tonic-build told to run no protoc: in
        every crate that compiles a .proto, cladefs's APIs' (cladefs_proto, since the crate split),
        machined's (board 13467) and Cloud Storage's (gcs_proto, board 16529)."""
        for crate in ["cladefs_proto", "machined", "gcs_proto"]:
            build = (ROOT / "crates" / crate / "build.rs").read_text()
            self.assertIn("protox::Compiler", build, crate)
            self.assertIn(".skip_protoc_run()", build, crate)
        for lock in [ROOT / "Cargo.lock", ROOT / "guest/tests/Cargo.lock"]:
            self.assertNotIn('name = "bindgen"', lock.read_text(), lock)
        self.assertIn('name = "bindgen"', (ROOT / "vendor/firecracker.lock").read_text())

    def test_each_part_is_one_test_sh_runs(self):
        """Each part of the matrix is one scripts/test.sh runs (`part NAME`): a part it hasn't runs
        nothing, and passes. One a job: test.sh stops at a part's first failure, so a part sharing
        a job runs only while those before it pass (clippy hid the scripts' tests, board 14999)."""
        script = TEST_SH.read_text()
        for part in parts():
            self.assertRegex(part, r"^[a-z]+$")
            self.assertIn(f"if part {part}; then", script, part)

    def test_the_worker_part_runs_what_the_worker_runs(self):
        """Board 14524: the worker part builds gc_wasm for wasm32 as the Worker deploys it and runs
        the Worker's checks, tests and build, installed by its lockfile; CI gives it wasm-bindgen at
        Cargo.lock's version, and pnpm as the Worker's package.json pins it."""
        script = TEST_SH.read_text()
        body = re.search(r"^if part worker; then\n(.*?)^fi$", script,
                         re.MULTILINE | re.DOTALL).group(1)
        self.assertIn('"$root/workers/cladefs-gc/scripts/wasm.sh"', body)
        for step in ["pnpm install --frozen-lockfile", "pnpm run check", "pnpm test --run",
                     "pnpm run build"]:
            self.assertIn(step, body)
        wasm = (ROOT / "workers/cladefs-gc/scripts/wasm.sh").read_text()
        self.assertIn("--target wasm32-unknown-unknown --release", wasm)
        self.assertIn("cargo build --locked", wasm)
        self.assertIn('[[ $have == "$want" ]]', wasm)
        self.assertIn('echo "tool=wasm-bindgen@$version"', job())
        self.assertIn("package_json_file: workers/cladefs-gc/package.json", job())
        self.assertIn("cache-dependency-path: workers/cladefs-gc/pnpm-lock.yaml", job())
        package = (ROOT / "workers/cladefs-gc/package.json").read_text()
        self.assertRegex(package, r'"packageManager": "pnpm@\d+\.\d+\.\d+"')

    def test_clippy_checks_every_cladefs_crate_and_non_test_targets(self):
        """Board 8607: every crate under crates/ has a BUILD.bazel and is covered by Bazel clippy
        (`--config=clippy` for copied Fuchsia crates, `--config=clippy-strict` for libmachine* and
        machined, `--config=clippy-cladefs` for cladefs's own crates + shuttle/loom, and
        `--config=madsim-clippy` for madsim) plus `--config=rustfmt`."""
        script = TEST_SH.read_text()
        body = re.search(r"^if part clippy; then\n(.*?)^fi$", script,
                         re.MULTILINE | re.DOTALL).group(1)
        fuchsia_block = re.search(r"fuchsia_targets=\((.*?)\)", body, re.DOTALL)
        self.assertIsNotNone(fuchsia_block, "scripts/test.sh clippy part missing fuchsia_targets")
        fuchsia_listed = re.findall(r"//crates/([A-Za-z0-9_-]+)/\.\.\.", fuchsia_block.group(1))
        libmachine_block = re.search(r"libmachine_targets=\((.*?)\)", body, re.DOTALL)
        self.assertIsNotNone(libmachine_block, "scripts/test.sh clippy part missing libmachine_targets")
        libmachine_listed = re.findall(r"//crates/([A-Za-z0-9_-]+)/\.\.\.", libmachine_block.group(1))

        expected_fuchsia = []
        for path in sorted((ROOT / "crates").iterdir()):
            manifest = path / "Cargo.toml"
            if not manifest.is_file():
                continue
            self.assertTrue((path / "BUILD.bazel").is_file(), f"missing BUILD.bazel for {path.name}")
            head = "\n".join(manifest.read_text().splitlines()[:8])
            if re.search(r"Fuchsia's `(?:src|zircon)/", head) or path.name == "fxfs-unicode-gen":
                expected_fuchsia.append(path.name)
        self.assertEqual(sorted(fuchsia_listed), expected_fuchsia)
        self.assertEqual(
            sorted(libmachine_listed),
            ["libmachine", "libmachine-agent", "libmachine-firecracker", "machine_net", "machined"],
        )

        bazelrc = (ROOT / ".bazelrc").read_text()
        self.assertIn("-A,clippy::all,-D,clippy::correctness,-D,clippy::suspicious,-D,clippy::disallowed_methods,-D,warnings", bazelrc)
        self.assertIn("build:clippy-strict --@rules_rust//rust/settings:clippy_flags=-D,clippy::disallowed_methods,-D,warnings", bazelrc)
        for required in [
            "bazel build --keep_going --config=rustfmt //crates/...",
            'bazel build --keep_going --config=clippy "${fuchsia_targets[@]}"',
            "bazel build --keep_going --config=clippy-cladefs --",
            "//crates/local_cell:shuttle_test",
            "//crates/cladefs_core:cladefs_core_loom_test",
            "//crates/virtio_extent:virtio_extent_loom_test",
            'bazel build --keep_going --config=clippy-strict "${libmachine_targets[@]}"',
            "bazel build --keep_going --config=madsim-clippy //:madsim_tests",
        ]:
            self.assertIn(required, body)

    def test_the_vmms_own_tests_run_with_a_bucket(self):
        """TASK-220: the firecracker part runs the VMM's extent device's tests and its vCPUs'
        exits' via Bazel (`//:firecracker_tests`), with a bucket in memory for extent tests."""
        script = TEST_SH.read_text()
        body = re.search(r"^if part firecracker; then\n(.*?)^fi$", script,
                         re.MULTILINE | re.DOTALL).group(1)
        self.assertIn("bazel build //:firecracker_tests", body)
        self.assertIn("CLADEFSD_BUCKET=memory:///", body)
        self.assertIn("CLADEFSD_TOKEN=1", body)
        self.assertIn("//vendor:vmm_test", body)
        self.assertIn("//vendor:jailer_test", body)
        self.assertIn("//vendor:firecracker_test", body)
        self.assertIn("extent::", body)
        e2e = (ROOT / "scripts" / "test-e2e.sh").read_text()
        self.assertIn('test_parts="guest firecracker"', e2e)
        # Quoted, as env takes it: unquoted, it split "guest firecracker" and env ran
        # `firecracker` (board 14548).
        self.assertIn('env -u CLADEFS_SEED -u CLADEFS_RANDOM_OPS_DROP '
                      '"CLADEFS_TEST_PARTS=$test_parts" "$root/scripts/test.sh"\n', e2e)

    def test_no_comment_says_vms_need_gce(self):
        """TASK-284: VMs boot on GitHub's runners, which have KVM; no GCP anywhere (the user,
        2026-11-11). ci.yml's header said they ran on GCE."""
        for name in ["ci.yml", "nightly.yml"]:
            text = (ROOT / ".github" / "workflows" / name).read_text()
            self.assertNotRegex(text, r"(?i)\bgce\b|gcloud|google", name)
        self.assertIn("Guest\n# kernels and VMs boot on GitHub's runners too, as they have KVM",
                      CI.read_text())

    def test_macos_runs_what_compiles_for_macos(self):
        """TASK-149.20.2: macOS is skipped on pull_request, runs full workspace + guest on push to
        main and workflow_dispatch, and madsim + shuttle nightly in nightly.yml."""
        text = CI.read_text()
        macos = re.search(r"^  macos:\n(.*?)^  \S", text, re.MULTILINE | re.DOTALL).group(1)
        self.assertIn("runs-on: macos-15", macos)
        self.assertIn("CLADEFS_TEST_PARTS: ${{ matrix.parts }}", macos)
        self.assertIn("run: scripts/test.sh --no-fail-fast", macos)
        self.assertIn("submodules: true", macos)
        self.assertEqual(CI_MATRIX.compute("pull_request", ["crates/local_cell/src/lib.rs", "scripts/macos-link.sh"])["macos"], [])
        self.assertEqual([e["parts"] for e in CI_MATRIX.compute("push", [])["macos"]],
                         ["workspace", "guest"])
        self.assertEqual([e["parts"] for e in CI_MATRIX.compute("workflow_dispatch", [])["macos"]],
                         ["workspace", "guest"])
        nightly_macos = workflow_job(NIGHTLY.read_text(), "macos-sim")
        self.assertIn("runs-on: macos-15", nightly_macos)
        self.assertIn("parts: [shuttle, madsim]", nightly_macos)

    def test_firecracker_lock_gates_slow_jobs(self):
        """Board 10216: a fast job checks vendor/firecracker.lock before slow Rust/Firecracker
        builds spin up, so a stale lock fails in under a minute instead of mid-suite."""
        text = CI.read_text()
        gate = workflow_job(text, "firecracker-lock")
        self.assertIn("submodules: true", gate)
        self.assertIn("scripts/firecracker-cargo.sh --check", gate)
        self.assertNotIn("apt-install", gate)
        for slow in ["test", "macos", "object-stores", "soak", "musl-release"]:
            self.assertRegex(workflow_job(text, slow), r"    needs: .*firecracker-lock", slow)


class Concurrency(unittest.TestCase):
    """On main, one run at a time goes to its end (board 16231); on pull requests, superseded
    pushes cancel immediately so obsolete commits don't hold runners."""

    def test_a_run_goes_to_its_end_on_main_and_cancels_superseded_prs(self):
        text = CI.read_text()
        # The whole mapping, to the next top-level key: blank or comment lines don't end it.
        body = re.search(r"^concurrency:\n(.*?)(?=^\S)", text, re.MULTILINE | re.DOTALL).group(1)
        entries = [line for line in body.splitlines()
                   if line.strip() and not line.lstrip().startswith("#")]
        self.assertEqual(entries, ["  group: ci-${{ github.ref }}",
                                   "  cancel-in-progress: ${{ github.event_name == 'pull_request' }}"])


class Nightly(unittest.TestCase):
    """TASK-284: the nightly's guest suites, on GitHub's runners, as production runs them, with no
    GCP: every night they failed at GCP's authentication, its secrets never set, so they never ran.
    """

    def setUp(self):
        self.text = (ROOT / ".github" / "workflows" / "nightly.yml").read_text()

    def test_it_uses_no_gcp(self):
        for gcp in ["google-github-actions", "gcloud", "GCE", "GCP", "gs://", "id-token",
                    "test-gce.sh", "secrets."]:
            self.assertNotIn(gcp, self.text)

    def test_the_suite_is_built_once_for_its_parts(self):
        build = workflow_job(self.text, "guest-build")
        self.assertIn("uses: ./.github/actions/guest-host", build)
        self.assertIn("uses: ./.github/actions/guest-kernel", build)
        self.assertIn('CLADEFS_E2E_BUILD_ONLY="$HOME/guest/artifacts" scripts/test-e2e.sh', build)
        self.assertIn("submodules: true", build)
        self.assertIn("name: guest-artifacts", build)

    def test_its_parts_run_the_suite_as_production_runs_it(self):
        suites = workflow_job(self.text, "guest-suites")
        self.assertIn("needs: guest-build", suites)
        parts = re.search(r"^        part: \[(.*)\]$", suites, re.MULTILINE).group(1)
        count = len(parts.split(","))
        self.assertEqual([int(part) for part in parts.split(",")], list(range(1, count + 1)))
        self.assertIn("SHARD: ${{ matrix.part }}/${{ strategy.job-total }}", suites)
        self.assertIn("fail-fast: false", suites)
        # Where the jailed VMs' user reaches, binding their sockets beside the cases' logs: in the
        # runner's home, its user's alone, every case with one failed, EACCES (run 42981086953).
        self.assertIn("      WORK: /mnt/nightly\n", suites)
        self.assertIn('chmod 1777 "$WORK/tmp"', suites)
        self.assertIn('"TMPDIR=$WORK/tmp"', suites)
        self.assertNotIn("$HOME/nightly", suites)
        run = re.search(r"- name: The guest suites, part .*?\n(.*?)\n      # ", suites,
                        re.DOTALL).group(1)
        for want in ["CLADEFS_FIRECRACKER_JAIL=1", "CLADEFS_FIRECRACKER_SECCOMP=real",
                     '"CLADEFS_E2E_PREBUILT=$WORK/artifacts"', '"CLADEFS_GUEST_KERNEL=$WORK/vmlinux"',
                     '"CLADEFS_E2E_RESULTS=$WORK/results"', "sudo --preserve-env",
                     'scripts/test-e2e-rustfs.sh --tag nightly --shard "$SHARD"']:
            self.assertIn(want, run)
        # Its results uploaded however it ends, the run's step stopped in time for that.
        step = int(re.search(r"^        timeout-minutes: (\d+)$", suites, re.MULTILINE).group(1))
        job = int(re.search(r"^    timeout-minutes: (\d+)$", suites, re.MULTILINE).group(1))
        self.assertLess(step, job)
        self.assertLessEqual(job, 360)
        self.assertRegex(suites, r"      - uses: actions/upload-artifact@[0-9a-f]{40} # v7[.0-9]*\n"
                                 r"        if: always\(\)\n")
        self.assertIn("name: guest-suites-${{ matrix.part }}", suites)

    def test_the_bucket_is_rustfs_on_the_runner(self):
        script = (ROOT / "scripts" / "test-e2e-rustfs.sh").read_text()
        self.assertIn('CLADEFSD_BUCKET=s3://cladefs/e2e "$root/scripts/test-e2e.sh" "$@"',
                      script)
        self.assertIn("rustfs_start", script)


class AptInstall(unittest.TestCase):
    """Every job installs Ubuntu's packages through .github/actions/apt-install, which reaches mirrors
    outside ubuntu.com when its names don't resolve, as for hours on 2026-11-11 (TASK-360)."""

    def test_every_workflow_and_action_installs_through_it(self):
        github = ROOT / ".github"
        users = []
        for path in sorted([*github.glob("workflows/*.yml"), *github.glob("actions/*/action.yml")]):
            if path == APT_INSTALL:
                continue
            text = path.read_text()
            self.assertNotIn("apt-get", text, path)
            self.assertNotRegex(text, r"\bapt (install|update)\b", path)
            if "actions/apt-install" in text:
                users.append(path.relative_to(github).as_posix())
        self.assertEqual(users, ["actions/e2fsprogs/action.yml",
                                 "actions/guest-host/action.yml", "workflows/ci.yml",
                                 "workflows/hunt.yml", "workflows/nightly.yml",
                                 "workflows/release.yml"])

    def install(self, resolves, sources=None, update_status=0):
        """Runs apt-install.sh for clang and lld on the image's mirror list, with the names in
        `resolves` alone resolving, `sources` for ubuntu.sources, and apt-get's update ending with
        `update_status`: its status and output, the mirror list it leaves, and what apt-get was
        asked, a line a call."""
        directory = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, directory)
        bin_ = directory / "bin"
        bin_.mkdir()
        mirrors, ubuntu_sources = directory / "apt-mirrors.txt", directory / "ubuntu.sources"
        mirrors.write_text(IMAGE_MIRRORS)
        ubuntu_sources.write_text(sources or f"Types: deb\nURIs: mirror+file:{mirrors}\n")
        (directory / "resolves").write_text("".join(f"{name}\n" for name in resolves))
        for name, script in {
            "sudo": '"$@"\n',
            "getent": 'grep -qx "$2" "$FAKE/resolves"\n',
            "apt-get": 'echo "$*" >> "$FAKE/apt-get"\n[ "$1" != update ] || exit "$UPDATE"\n',
        }.items():
            (bin_ / name).write_text("#!/bin/bash\n" + script)
            (bin_ / name).chmod(0o755)
        done = subprocess.run(
            ["/bin/bash", APT_INSTALL.parent / "apt-install.sh", "clang", "lld"],
            env={"PATH": f"{bin_}:/usr/bin:/bin", "FAKE": str(directory), "UPDATE": str(update_status),
                 "CLADEFS_APT_MIRRORS": str(mirrors), "CLADEFS_APT_SOURCES": str(ubuntu_sources)},
            capture_output=True, text=True)
        asked = directory / "apt-get"
        return (done.returncode, done.stdout, mirrors.read_text(),
                asked.read_text() if asked.exists() else "")

    def test_ubuntu_coms_mirrors_first_when_they_resolve(self):
        status, _, mirrors, asked = self.install(UBUNTU_COM + FALLBACKS)
        self.assertEqual(status, 0)
        self.assertEqual(sorted(mirrors.splitlines()), sorted([
            "http://azure.archive.ubuntu.com/ubuntu/\tpriority:1",
            "https://archive.ubuntu.com/ubuntu/\tpriority:2",
            "https://security.ubuntu.com/ubuntu/\tpriority:3",
            "https://mirrors.edge.kernel.org/ubuntu/\tpriority:10",
            "https://mirrors.mit.edu/ubuntu/\tpriority:11",
        ]))
        self.assertEqual(asked, "update -o APT::Update::Error-Mode=any\ninstall -y clang lld\n")

    def test_names_that_dont_resolve_are_dropped_so_apt_waits_on_none(self):
        """2026-11-11: no ubuntu.com name resolved on GitHub's runners for hours."""
        status, out, mirrors, asked = self.install(FALLBACKS)
        self.assertEqual(status, 0)
        self.assertEqual(sorted(mirrors.splitlines()), [
            "https://mirrors.edge.kernel.org/ubuntu/\tpriority:10",
            "https://mirrors.mit.edu/ubuntu/\tpriority:11",
        ])
        for name in UBUNTU_COM:
            self.assertIn(f"::warning::{name} doesn't resolve: apt won't try it\n", out)
        self.assertEqual(asked, "update -o APT::Update::Error-Mode=any\ninstall -y clang lld\n")

    def test_no_name_resolving_fails_before_apt(self):
        status, out, mirrors, asked = self.install([])
        self.assertEqual((status, mirrors, asked), (1, IMAGE_MIRRORS, ""))
        self.assertIn("::error::none of the Ubuntu mirrors' names resolve\n", out)

    def test_an_image_whose_apt_lists_no_mirror_file_fails(self):
        """Mirrors listed where apt never looks would protect nothing."""
        status, out, mirrors, asked = self.install(
            UBUNTU_COM, sources="URIs: http://archive.ubuntu.com/ubuntu/\n")
        self.assertEqual((status, mirrors, asked), (1, IMAGE_MIRRORS, ""))
        self.assertIn("::error::the runner's apt doesn't fetch through", out)

    def test_an_update_failing_fails_the_install(self):
        """apt's update's failure, an index no mirror served, is the action's."""
        status, _, _, asked = self.install(UBUNTU_COM + FALLBACKS, update_status=100)
        self.assertEqual((status, asked), (100, "update -o APT::Update::Error-Mode=any\n"))

    def test_arm64_ports_uses_ports_when_it_resolves(self):
        """ubuntu-24.04-arm fetches from ports.ubuntu.com directly instead of mirror+file."""
        status, _, _, asked = self.install(
            ["ports.ubuntu.com"],
            sources="Types: deb\nURIs: http://ports.ubuntu.com/ubuntu-ports/\n",
        )
        self.assertEqual(status, 0)
        self.assertEqual(asked, "update -o APT::Update::Error-Mode=any\ninstall -y clang lld\n")

    def test_arm64_ports_falls_back_when_ports_does_not_resolve(self):
        status, out, _, asked = self.install(
            ["mirrors.edge.kernel.org"],
            sources="Types: deb\nURIs: http://ports.ubuntu.com/ubuntu-ports/\n",
        )
        self.assertEqual(status, 0)
        self.assertIn("::warning::ports.ubuntu.com doesn't resolve", out)
        self.assertEqual(asked, "update -o APT::Update::Error-Mode=any\ninstall -y clang lld\n")
