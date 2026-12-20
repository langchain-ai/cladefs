# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

"""Tests of .github/workflows/ci.yml's test job: each part installs what its tests run, and no part
what only another's does. Every part fetching Coccinelle and its OCaml, three quarters of the
downloads, a slow mirror took 40 minutes of the workspace part's 90, which its tests then outran
(run 42089880804, TASK-172)."""

import hashlib
import os
import re
import shutil
import subprocess
import sys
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
# What apt-install.sh asks apt-get, for clang and lld: Ubuntu's archive alone, ubuntu.sources, never
# the image's sources.list.d, which holds third-party sources (board 17457).
UBUNTU_ONLY = ("-o Dir::Etc::SourceList=ubuntu.sources -o Dir::Etc::SourceParts=- "
               "-o APT::Get::List-Cleanup=0")
ASKED_UPDATE = f"{UBUNTU_ONLY} update -o APT::Update::Error-Mode=any\n"
ASKED_INSTALL = f"{UBUNTU_ONLY} install -y clang lld\n"
UBUNTU_COM = ["azure.archive.ubuntu.com", "archive.ubuntu.com", "security.ubuntu.com"]
FALLBACKS = ["mirrors.edge.kernel.org", "mirrors.mit.edu"]
TEST_SH = ROOT / "scripts" / "test.sh"
# The packages only some parts' tests run, and the parts: Coccinelle's spatch, which the scripts'
# tests run (test_cocci_guest.py); mkfs.xfs, which the guest tests' own do; libclang, which the
# VMM's build needs (userfaultfd-sys's bindgen); elfutils/sqlite3 for workspace/unit/worker. lld,
# which every Bazel Linux job's exec links need, is ./.github/actions/bazel's alone.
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
                                                    "clippy", "fuzz", "scripts", "guest", "go",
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
            self.assertTrue(entries[part]["use_bazel"], part)
            self.assertNotIn("lld", has, part)
            if part in ("workspace", "unit"):
                self.assertLessEqual({"elfutils", "sqlite3"}, has, part)
            if part == "firecracker":
                self.assertLessEqual({"clang", "libseccomp-dev"}, has, part)

    def test_pr_matrix_is_fast_and_path_filtered(self):
        # Pure docs PRs spawn no Linux/macOS runners and skip all heavy top-level auxiliary jobs.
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
            self.assertFalse(res["run_firecracker_lock"])
            self.assertFalse(res["run_deny"])
            self.assertFalse(res["run_proto_compat"])
            self.assertFalse(res["run_ops_examples"])
            self.assertFalse(res["run_firecracker_series"])

        # Bazel core or unknown tools/bazel files trigger all Bazel CI jobs on PRs (fail-safe).
        for core_file in (".bazelrc", "tools/bazel/rust.bzl", "tools/bazel/new_rule.bzl"):
            bazel_pr = CI_MATRIX.compute("pull_request", [core_file])
            bazel_names = {e["name"] for e in bazel_pr["linux"]}
            self.assertLessEqual(
                {"unit", "clippy", "fuzz", "madsim", "shuttle", "guest", "go",
                 "firecracker", "worker"},
                bazel_names,
                core_file,
            )
            for entry in bazel_pr["linux"]:
                if entry["parts"] != "scripts":
                    self.assertTrue(entry["use_bazel"], entry["name"])
                    self.assertNotIn("workspaces", entry, entry["name"])

        # Subsystem-scoped tools/bazel/* files route only to their owning subsystem (PR #109).
        pr109 = CI_MATRIX.compute("pull_request", [
            "guest/linux/patches/0017-dax-flush.patch",
            "scripts/build-guest-kernel.sh",
            "tools/bazel/guest_kernel.bzl",
            "guest/tests/test_cases/src/dax.rs",
        ])
        self.assertEqual(sorted(e["name"] for e in pr109["linux"]), ["guest", "scripts"])
        self.assertFalse(pr109["run_firecracker_lock"])
        self.assertFalse(pr109["run_deny"])
        self.assertFalse(pr109["run_proto_compat"])
        self.assertFalse(pr109["run_ops_examples"])
        self.assertFalse(pr109["run_firecracker_series"])
        self.assertFalse(pr109["run_soak"])

        # A PR changing what the soak checks runs it (board 17466: #89 unbounded the upload lag
        # with no soak run, red on main for 13 pushes); other crates' code doesn't.
        for soaked in (
            "crates/local_cell/src/upload.rs",
            "crates/local_cell/src/upload/encrypted.rs",
            "crates/local_cell/src/uploads.rs",
            "crates/local_cell/src/pages.rs",
            "crates/bucket_cell/src/faults.rs",
            "crates/bucket_cell/src/host_disk.rs",
            "crates/cladefsd/src/cells.rs",
            "crates/cladefsd/src/tests.rs",
            "crates/cladefsd/src/tests/soak.rs",
        ):
            self.assertTrue(CI_MATRIX.compute("pull_request", [soaked])["run_soak"], soaked)
        for unsoaked in (
            "crates/local_cell/src/sim/world.rs",
            "crates/libmachine/src/agent.rs",
            "crates/cladefsd/src/tests/transient.rs",
            # Matched by the group, dropped as no code (NON_CODE_IN_CRATES).
            "crates/local_cell/src/upload/NOTES.md",
        ):
            self.assertFalse(CI_MATRIX.compute("pull_request", [unsoaked])["run_soak"], unsoaked)

        self.assertEqual(
            [e["name"] for e in CI_MATRIX.compute("pull_request", ["tools/bazel/wasm.bzl"])["linux"]],
            ["worker"],
        )
        self.assertEqual(
            [e["name"] for e in CI_MATRIX.compute("pull_request", ["tools/bazel/firecracker_seccomp_build.rs"])["linux"]],
            ["firecracker"],
        )
        self.assertEqual(
            [e["name"] for e in CI_MATRIX.compute("pull_request", ["tools/bazel/run_py_with_rust.sh"])["linux"]],
            ["scripts"],
        )

        crate_bazel_pr = CI_MATRIX.compute("pull_request", ["crates/unkernel_host/BUILD.bazel"])
        self.assertIn("unit", {e["name"] for e in crate_bazel_pr["linux"]})
        self.assertIn("madsim", {e["name"] for e in crate_bazel_pr["linux"]})

        # Mutant-only edits under crates/ run scripts alone (not heavy Rust/madsim jobs).
        mutant_pr = CI_MATRIX.compute("pull_request", ["crates/cladefs/mutants/foo.patch"])
        self.assertEqual([e["name"] for e in mutant_pr["linux"]], ["scripts"])
        self.assertEqual(mutant_pr["macos"], [])

        # Typical Rust .rs-only PR: unified Bazel unit (FUSE skipped), unified Bazel clippy,
        # unsharded Bazel madsim (20 fresh seeds, no searches), fuzz, shuttle, and scripts
        # with only unkernel, no coccinelle or redundant firecracker-lock; no auxiliary lock/deny/proto/
        # ops-examples/firecracker-series jobs, and no macOS, soak, sim, musl, or object-stores.
        rust_pr = CI_MATRIX.compute("pull_request", ["crates/local_cell/src/lib.rs"])
        linux_by_name = {e["name"]: e for e in rust_pr["linux"]}
        self.assertEqual(
            sorted(linux_by_name),
            ["RPC latency", "clippy", "fuzz", "madsim", "scripts", "shuttle", "unit"],
        )
        self.assertEqual(linux_by_name["unit"]["parts"], "unit")
        self.assertTrue(linux_by_name["unit"]["use_bazel"])
        self.assertTrue(linux_by_name["unit"]["skip_fuse"])
        latency = "//crates/cladefs:latency_budget_test"
        self.assertEqual(linux_by_name["unit"]["unit_targets"], f"//crates/... -{latency}")
        self.assertEqual(linux_by_name["RPC latency"]["parts"], "unit")
        self.assertEqual(linux_by_name["RPC latency"]["unit_targets"], latency)
        self.assertNotIn("workspace", [e["parts"] for e in rust_pr["linux"]])
        self.assertEqual(linux_by_name["clippy"]["parts"], "clippy")
        self.assertTrue(linux_by_name["clippy"]["use_bazel"])
        self.assertEqual(linux_by_name["clippy"]["clippy_part"], "all")
        self.assertEqual(linux_by_name["fuzz"]["parts"], "fuzz")
        self.assertEqual(linux_by_name["fuzz"]["fuzz_secs"], "2")
        self.assertTrue(linux_by_name["fuzz"]["use_bazel"])
        self.assertEqual(linux_by_name["madsim"]["madsim_seeds"], 20)
        self.assertEqual(linux_by_name["madsim"]["madsim_searches"], 0)
        self.assertEqual(linux_by_name["madsim"]["madsim_shard"], "")
        self.assertFalse(linux_by_name["madsim"]["free_disk"])
        self.assertTrue(linux_by_name["shuttle"]["use_bazel"])
        self.assertTrue(linux_by_name["scripts"]["skip_cocci"])
        self.assertTrue(linux_by_name["scripts"]["skip_firecracker_lock"])
        self.assertFalse(linux_by_name["scripts"]["submodules"])
        self.assertTrue(linux_by_name["scripts"]["use_bazel"])
        self.assertEqual(linux_by_name["scripts"]["packages"], "")
        self.assertEqual(rust_pr["macos"], [])
        self.assertFalse(rust_pr["run_firecracker_lock"])
        self.assertFalse(rust_pr["run_deny"])
        self.assertFalse(rust_pr["run_proto_compat"])
        self.assertFalse(rust_pr["run_ops_examples"])
        self.assertFalse(rust_pr["run_firecracker_series"])

        # Auxiliary top-level jobs activate precisely when their inputs change on PRs.
        cargo_pr = CI_MATRIX.compute("pull_request", ["crates/cladefs/Cargo.toml"])
        self.assertTrue(cargo_pr["run_firecracker_lock"])
        self.assertTrue(cargo_pr["run_deny"])
        self.assertFalse(cargo_pr["run_proto_compat"])
        self.assertFalse(cargo_pr["run_ops_examples"])

        deny_pr = CI_MATRIX.compute("pull_request", ["deny.toml"])
        self.assertTrue(deny_pr["run_deny"])
        self.assertFalse(deny_pr["run_firecracker_lock"])

        proto_pr = CI_MATRIX.compute("pull_request", ["crates/cladefs_proto/proto/cladefsd.proto"])
        self.assertTrue(proto_pr["run_proto_compat"])
        self.assertFalse(proto_pr["run_ops_examples"])

        alerts_pr = CI_MATRIX.compute("pull_request", ["docs/examples/cladefsd-alerts.yml"])
        self.assertTrue(alerts_pr["run_ops_examples"])
        self.assertEqual(alerts_pr["linux"], [])

        fc_pr = CI_MATRIX.compute("pull_request", ["vendor/firecracker"])
        self.assertTrue(fc_pr["run_firecracker_series"])
        self.assertTrue(fc_pr["run_firecracker_lock"])
        self.assertTrue(fc_pr["run_deny"])

        # Guest C PR installs coccinelle and runs guest, still no macOS.
        guest_pr = CI_MATRIX.compute("pull_request", ["guest/linux/drivers/virtio_extent/driver.c"])
        guest_by_name = {e["name"]: e for e in guest_pr["linux"]}
        self.assertIn("guest", guest_by_name)
        self.assertTrue(guest_by_name["guest"]["use_bazel"])
        self.assertEqual(guest_by_name["scripts"]["packages"], "coccinelle")
        self.assertFalse(guest_by_name["scripts"]["skip_cocci"])
        self.assertEqual(guest_pr["macos"], [])

        # Full push to main runs full Bazel workspace (with FUSE unit tests), unified clippy,
        # 200 madsim seeds + searches, sim, object-stores, soak, musl-release, auxiliary checks,
        # and full macOS; firecracker-series runs only when vendor/firecracker moved (or dispatch).
        main_push = CI_MATRIX.compute("push", [])
        main_by_name = {e["name"]: e for e in main_push["linux"]}
        self.assertEqual(
            [(e["name"], e["workspace_targets"], e["cache_key"]) for e in main_push["linux"]
             if e["parts"] == "workspace" or e["cache_key"] == "workspace"],
            [("workspace", f"//crates/... -{latency}", "workspace"), ("RPC latency", latency, "latency")],
        )
        self.assertTrue(main_by_name["workspace"]["use_bazel"])
        self.assertFalse(main_by_name["workspace"]["skip_fuse"])
        # Check before grouping by name, which would hide duplicate jobs.
        for matrix, part in [(rust_pr, "unit"), (main_push, "workspace")]:
            self.assertEqual(
                [e["name"] for e in matrix["linux"] if e[f"{part}_targets"] == latency],
                ["RPC latency"],
            )
        self.assertEqual(main_by_name["RPC latency"]["parts"], "workspace")
        self.assertEqual(main_by_name["RPC latency"]["workspace_targets"], latency)
        self.assertIn("clippy", main_by_name)
        self.assertEqual(main_by_name["clippy"]["clippy_part"], "all")
        self.assertIn("fuzz", main_by_name)
        self.assertEqual(main_by_name["fuzz"]["fuzz_secs"], "5")
        self.assertIn("sim", main_by_name)
        self.assertEqual(main_by_name["madsim"]["madsim_seeds"], 200)
        self.assertEqual(main_by_name["madsim"]["madsim_searches"], 1)
        self.assertEqual(main_by_name["madsim"]["madsim_shard"], "")
        self.assertTrue(main_by_name["firecracker"]["submodules"])
        self.assertFalse(main_by_name["scripts"]["submodules"])
        self.assertTrue(main_by_name["firecracker"]["use_bazel"])
        self.assertFalse(main_by_name["workspace"]["submodules"])
        self.assertTrue(main_push["run_soak"])
        self.assertTrue(main_push["run_object_stores"])
        self.assertTrue(main_push["run_musl_release"])
        self.assertTrue(main_push["run_firecracker_lock"])
        self.assertTrue(main_push["run_deny"])
        self.assertTrue(main_push["run_proto_compat"])
        self.assertTrue(main_push["run_ops_examples"])
        self.assertFalse(main_push["run_firecracker_series"])
        self.assertTrue(CI_MATRIX.compute("push", [], firecracker_moved=True)["run_firecracker_series"])
        self.assertTrue(CI_MATRIX.compute("workflow_dispatch", [])["run_firecracker_series"])
        self.assertFalse(CI_MATRIX.compute("workflow_dispatch", [])["run_proto_compat"])

    def test_every_check_runs_nightly_in_full(self):
        """The user, 2026-12-15: every check a pull request's or a push's CI runs, nightly too, on
        main as it is, so that what rots without a push shows within a day."""
        text = CI.read_text()
        on = re.search(r"^on:\n((?:  .*\n)+)", text, re.MULTILINE).group(1)
        self.assertRegex(on, r"  schedule:\n    - cron: '[^']+'\n")
        nightly = CI_MATRIX.compute("schedule", [])
        self.assertEqual(nightly, CI_MATRIX.compute("workflow_dispatch", []))
        push = CI_MATRIX.compute("push", [])
        self.assertEqual(nightly["linux"], push["linux"])
        self.assertEqual(nightly["macos"], push["macos"])
        # Every gated job but proto compat, which checks a push's commits against the build before
        # them, and a whole-tree run has none.
        gated = {key: value for key, value in nightly.items() if key.startswith("run_")}
        self.assertEqual({key for key, value in gated.items() if not value}, {"run_proto_compat"})
        # The commit-range checks run where there are commits to check.
        for step in ("Commits that weaken checks say why",
                     "Commits that break frozen formats name the user's agreement"):
            self.assertIn(f"- name: {step}\n        if: github.event_name == 'push' || "
                          "github.event_name == 'pull_request'\n", text)

    def test_pr_ci_drops_fuse3_and_optimizes_scripts_and_disk_cleanup(self):
        for pkg_set in packages().values():
            self.assertNotIn("fuse3", pkg_set)
        test_job = job()
        self.assertNotIn("fuse3", test_job)
        self.assertNotIn("rustup toolchain install", test_job)
        self.assertNotIn("Swatinem/rust-cache", test_job)
        self.assertIn("if: matrix.use_bazel\n        uses: ./.github/actions/bazel", test_job)
        self.assertNotIn("tool: cargo-nextest", test_job)
        self.assertIn("if (( avail_gb >= 50 )); then", workflow_job(CI.read_text(), "test-heavy"))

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

    def test_isolated_shuttle_runner_rejects_a_partial_or_empty_listing(self):
        runner = ROOT / "tools/bazel/run_isolated_rust_test.py"
        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory)
            target = "//crates/demo:demo_shuttle_test"
            registry = tmp / "registry"
            # Board 17459: a schedule built on another OS alone (the map's fifth word) is not
            # required of this one's binary; one built on this OS alone is.
            registry.write_text(f"shuttle {target} demo/src/lib.rs drains\n"
                                f"shuttle {target} demo/src/lib.rs claims {sys.platform}\n"
                                f"shuttle {target} demo/src/lib.rs elsewhere not-{sys.platform}\n")
            binary = tmp / "binary"
            binary.write_text('#!/bin/sh\nif [ "$1" = --list ]; then cat "$LIST"; fi\n')
            binary.chmod(0o755)
            listing = tmp / "listing"
            env = dict(os.environ, TEST_TARGET=target, CLADEFS_SHUTTLE_MAP=str(registry),
                       LIST=str(listing), TESTBRIDGE_TEST_ONLY="drains")
            for cases in [[], ["drains"], ["drains", "claims"]]:
                listing.write_text("".join(f"work::shuttle_tests::{case}: test\n" for case in cases))
                done = subprocess.run(["python3", str(runner), str(binary), "shuttle_tests::"],
                                      env=env, capture_output=True, text=True)
                if len(cases) == 2:
                    self.assertEqual(done.returncode, 0, done.stderr)
                else:
                    self.assertNotEqual(done.returncode, 0)
                    self.assertIn("missing Shuttle schedules", done.stderr)

    def test_hotbed_unit_builds_the_selected_tests_before_running_them(self):
        with tempfile.TemporaryDirectory() as tmp:
            bazel = Path(tmp) / "bazel"
            bazel.write_text('#!/bin/bash\necho "$@" >> "$CALLS"\n')
            bazel.chmod(0o755)
            calls = Path(tmp) / "calls"
            targets = "//crates/... -//crates/cladefs:latency_budget_test"
            env = dict(os.environ, PATH=f"{tmp}:{os.environ['PATH']}", CALLS=str(calls),
                       CLADEFS_TEST_PARTS="unit", CLADEFS_UNIT_TARGETS=targets,
                       CLADEFS_SKIP_FUSE="1")
            for hotbed in ("false", "true"):
                calls.write_text("")
                subprocess.run(["bash", str(TEST_SH)], env=dict(env, HOTBED_CI=hotbed), check=True)
                commands = [line.split() for line in calls.read_text().splitlines()]
                expected = ["build", "test"] if hotbed == "true" else ["test"]
                self.assertEqual([cmd[0] for cmd in commands], expected)
                for cmd in commands:
                    self.assertEqual(cmd[cmd.index("--") + 1:], targets.split())
                    self.assertIn("--test_tag_filters=-madsim,-shuttle,-loom,-sim,-slow,-hvf,-fuse", cmd)
                if hotbed == "true":
                    self.assertIn("--build_tests_only", commands[0])
                    self.assertIn("--config=hotbed-unit", commands[1])
                self.assertIn("--test_env=CLADEFS_UNIT_PROFILE=1", commands[-1])

    def test_unit_profile_filter_timeout_and_args_check(self):
        """Linux Bazel `unit` applies .config/nextest.toml's [profile.unit] filter and slow-timeout,
        and rejects unrecognized extra args instead of silently ignoring them."""
        body = re.search(r"^if part unit; then\n(.*?)^fi$", TEST_SH.read_text(),
                         re.MULTILINE | re.DOTALL).group(1)
        self.assertIn("-slow", body)
        self.assertIn("--test_env=CLADEFS_UNIT_PROFILE=1", body)

        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp)
        runner = ROOT / "tools" / "bazel" / "run_isolated_rust_test.py"
        nextest_toml = ROOT / ".config" / "nextest.toml"

        # 1) Filter real [profile.unit] entries for package(cladefs_core) and binary_id(cladefs::cells).
        ran_log = tmp / "ran_core.txt"
        fake_core = tmp / "fake_core"
        fake_core.write_text(
            "#!/usr/bin/env bash\n"
            "if [[ $1 == --list ]]; then\n"
            "  printf 'bucket::write_budgets::fail_step: test\\n"
            "open_cell::tests::serves_whatever_a_guest_asks: test\\n"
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

        ran_cells = tmp / "ran_cells.txt"
        fake_cells = tmp / "fake_cells"
        fake_cells.write_text(
            "#!/usr/bin/env bash\n"
            "if [[ $1 == --list ]]; then\n"
            "  printf 'forks_and_takes_cells: test\\n"
            "fast_cell_test: test\\n'\n"
            "  exit 0\n"
            "fi\n"
            'printf "%s\\n" "${!#}" >> "$RAN_LOG"\n'
        )
        fake_cells.chmod(0o755)
        done = subprocess.run(
            ["python3", str(runner), str(fake_cells)],
            env={
                "PATH": os.environ["PATH"],
                "CLADEFS_UNIT_PROFILE": "1",
                "CLADEFS_TEST_PACKAGE": "cladefs",
                "CLADEFS_TEST_BINARY": "cells",
                "CLADEFS_NEXTEST_TOML": str(nextest_toml),
                "RAN_LOG": str(ran_cells),
            },
            capture_output=True, text=True,
        )
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(ran_cells.read_text().splitlines(), ["fast_cell_test"])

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
            # A surviving child must not hold the runner's capture pipes open.
            'sleep 30 >/dev/null 2>&1 &\n'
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
            # Fail before sleep can exit naturally even if the runner misses its deadline.
            capture_output=True, text=True, timeout=10,
        )
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("TIMEOUT", done.stderr)
        script.wait_for_exit(int(child_pid_file.read_text()))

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
        """Board 14524: the worker part builds gc_wasm for wasm32 via Bazel (hermetic wasm-bindgen
        pinned to Cargo.lock's exact wasm-bindgen version) and runs the Worker's checks, tests, and
        production bundle through Bazel (`//:worker_tests` + `//workers/cladefs-gc:dist`)."""
        script = TEST_SH.read_text()
        body = re.search(r"^if part worker; then\n(.*?)^fi$", script,
                         re.MULTILINE | re.DOTALL).group(1)
        self.assertIn("bazel test --keep_going //:worker_tests", body)
        self.assertIn("bazel build //workers/cladefs-gc:dist", body)
        wasm = (ROOT / "workers/cladefs-gc/scripts/wasm.sh").read_text()
        self.assertIn("bazel build //workers/cladefs-gc:wasm", wasm)
        # Hermetic wasm-bindgen-cli in MODULE.bazel must match Cargo.lock's wasm-bindgen version.
        lock = (ROOT / "Cargo.lock").read_text()
        lock_m = re.search(r'name = "wasm-bindgen"\nversion = "([^"]+)"', lock)
        self.assertIsNotNone(lock_m, "Cargo.lock missing wasm-bindgen")
        module = (ROOT / "MODULE.bazel").read_text()
        mod_m = re.search(
            r'package = "wasm-bindgen-cli",\s*repositories = \["wasm_bindgen_crates"\],\s*version = "=([^"]+)"',
            module,
        )
        self.assertIsNotNone(mod_m, "MODULE.bazel missing wasm-bindgen-cli spec")
        self.assertEqual(mod_m.group(1), lock_m.group(1))
        package = (ROOT / "workers/cladefs-gc/package.json").read_text()
        self.assertRegex(package, r'"packageManager": "pnpm@\d+\.\d+\.\d+"')

    def test_clippy_checks_every_cladefs_crate_and_non_test_targets(self):
        """Board 8607: every crate under crates/ has a BUILD.bazel and is covered by Bazel clippy
        (`--config=clippy-strict` for libmachine* and machined, `--config=clippy-cladefs` for
        cladefs's own crates + shuttle/loom, and `--config=madsim-clippy` for madsim) plus
        `--config=rustfmt`."""
        script = TEST_SH.read_text()
        body = re.search(r"^if part clippy; then\n(.*?)^fi$", script,
                         re.MULTILINE | re.DOTALL).group(1)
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
        self.assertEqual(expected_fuchsia, [], "no copied Fuchsia crates should remain under crates/")
        self.assertEqual(
            sorted(libmachine_listed),
            ["libmachine", "libmachine_agent", "libmachine_firecracker", "machine_net", "machined"],
        )

        bazelrc = (ROOT / ".bazelrc").read_text()
        self.assertIn("-A,clippy::all,-D,clippy::correctness,-D,clippy::suspicious,-D,clippy::disallowed_methods,-D,warnings", bazelrc)
        self.assertIn("build:clippy-strict --@rules_rust//rust/settings:clippy_flags=-D,clippy::disallowed_methods,-D,warnings", bazelrc)
        for required in [
            "bazel build --keep_going --config=rustfmt //crates/...",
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

    def test_opt_in_macos_compile_follows_rust_pr_paths_only(self):
        for files, expected in [
            (["crates/cladefs_wire/src/wire.rs"], True),
            (["crates/cladefsd/src/tests/soak.rs", "crates/cladefsd/BUILD.bazel"], True),
            (["crates/cladefsd/src/memory_backend/shuttle_tests.rs"], True),
            (["Cargo.lock"], True),
            (["tools/bazel/rust.bzl"], True),
            (["crates/local_cell/README.md", "crates/local_cell/mutants.sh"], False),
            (["guest/linux/config", "go/go.mod"], False),
        ]:
            with self.subTest(files=files):
                default = CI_MATRIX.compute("pull_request", files)
                enabled = CI_MATRIX.compute("pull_request", files, macos_compile=True)
                self.assertEqual(enabled.pop("macos"), [
                    {"name": "compile", "parts": "macos-compile", "cache_key": "macos-compile"}
                ] if expected else [])
                self.assertEqual(default.pop("macos"), [])
                self.assertEqual(enabled, default)
        for event in ("push", "schedule", "workflow_dispatch"):
            self.assertEqual(CI_MATRIX.compute(event, [], macos_compile=True),
                             CI_MATRIX.compute(event, []))

    def test_macos_runs_what_compiles_for_macos(self):
        """TASK-149.20.2: macOS is skipped on pull_request, runs full Bazel workspace + guest on
        push to main and workflow_dispatch, and madsim + shuttle nightly in nightly.yml."""
        text = CI.read_text()
        macos = re.search(r"^  macos:\n(.*?)^  \S", text, re.MULTILINE | re.DOTALL).group(1)
        self.assertIn("runs-on: macos-15", macos)
        self.assertIn("CLADEFS_TEST_PARTS: ${{ matrix.parts }}", macos)
        self.assertIn("uses: ./.github/actions/bazel", macos)
        self.assertNotIn("rustup toolchain install", macos)
        self.assertNotIn("cargo-nextest", macos)
        self.assertIn("run: scripts/test.sh --no-fail-fast", macos)
        self.assertNotIn("cargo nextest", TEST_SH.read_text())
        self.assertEqual(CI_MATRIX.compute("pull_request", ["crates/local_cell/src/lib.rs", "scripts/macos-link.sh"])["macos"], [])
        self.assertEqual([e["parts"] for e in CI_MATRIX.compute("push", [])["macos"]],
                         ["workspace", "guest"])
        self.assertEqual([e["parts"] for e in CI_MATRIX.compute("workflow_dispatch", [])["macos"]],
                         ["workspace", "guest"])
        nightly_macos = workflow_job(NIGHTLY.read_text(), "macos-sim")
        self.assertIn("runs-on: macos-15", nightly_macos)
        self.assertIn("parts: [shuttle, madsim]", nightly_macos)

    def test_firecracker_lock_and_fast_checks_do_not_stall_unrelated_jobs(self):
        """Board 10216 + CI latency fix: `changes` runs fast checks (source inventory, test-weakening,
        format-freeze, firecracker-forward) in one checkout, while heavy auxiliary checks
        (firecracker-lock, deny, formats, ops-examples, firecracker-series) are gated on `changes`
        outputs and never serialize unrelated `test` jobs on the critical path."""
        text = CI.read_text()
        changes = workflow_job(text, "changes")
        self.assertIn("run: scripts/check-subsystem-verification.py --inventory-only", changes)
        self.assertRegex(TEST_SH.read_text(), r'(?m)^ +"\$root/scripts/check-subsystem-verification.py"$')
        self.assertIn('scripts/test-weakening.py "$BEFORE..$AFTER"', changes)
        self.assertIn('scripts/format-freeze.py "$BEFORE..$AFTER"', changes)
        self.assertIn('scripts/firecracker-forward.sh "$BEFORE" "$GITHUB_SHA"', changes)
        self.assertIn('git rev-parse "$GITHUB_SHA:vendor/firecracker"', changes)
        self.assertIn('AFTER=$PR_HEAD', changes)
        self.assertIn('git diff --name-only "$BEFORE...$AFTER"', changes)

        gate = workflow_job(text, "firecracker-lock")
        self.assertIn("needs: [changes]", gate)
        self.assertIn("if: needs.changes.outputs.run_firecracker_lock == 'true'", gate)
        self.assertIn("submodules: true", gate)
        self.assertIn("scripts/firecracker-cargo.sh --check", gate)
        self.assertNotIn("apt-install", gate)

        for gated, flag in [
            ("deny", "run_deny"),
            ("ops-examples", "run_ops_examples"),
            ("formats", "run_proto_compat"),
            ("firecracker-series", "run_firecracker_series"),
        ]:
            body = workflow_job(text, gated)
            self.assertIn("needs: [changes]", body, gated)
            self.assertIn(f"if: needs.changes.outputs.{flag} == 'true'", body, gated)

        for downstream in ["test", "macos", "object-stores", "soak", "musl-release"]:
            body = workflow_job(text, downstream)
            self.assertIn("needs: [changes]", body, downstream)
            self.assertNotRegex(body, r"    needs: .*firecracker-lock", downstream)

        # Go module caching uses explicit actions/cache + setup-go cache: false so both GHA and
        # Hotbed CI cache buf/Go modules without @actions/cache service warnings.
        for go_job in ("formats", "test"):
            body = workflow_job(text, go_job)
            self.assertIn("cache: false", body, go_job)
            self.assertIn("~/.cache/cladefs-go/mod", body, go_job)
            self.assertNotIn("cache-dependency-path:", body, go_job)


class Concurrency(unittest.TestCase):
    """On main, one run at a time goes to its end (board 16231); on pull requests, superseded
    pushes cancel immediately so obsolete commits don't hold runners. The nightly run has a group
    of its own, as a push queued behind it in main's would replace it (a group keeps one pending
    run)."""

    def test_a_run_goes_to_its_end_on_main_and_cancels_superseded_prs(self):
        text = CI.read_text()
        # The whole mapping, to the next top-level key: blank or comment lines don't end it.
        body = re.search(r"^concurrency:\n(.*?)(?=^\S)", text, re.MULTILINE | re.DOTALL).group(1)
        entries = [line for line in body.splitlines()
                   if line.strip() and not line.lstrip().startswith("#")]
        self.assertEqual(entries, ["  group: ci-${{ github.event_name == 'schedule' && 'nightly' "
                                   "|| github.ref }}",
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
        self.assertEqual(users, ["actions/bazel/action.yml", "actions/e2fsprogs/action.yml",
                                 "actions/guest-host/action.yml", "workflows/ci.yml",
                                 "workflows/hunt.yml", "workflows/nightly.yml",
                                 "workflows/release.yml"])

    def install(self, resolves, sources=None, update_status=0, *,
                packages=("clang", "lld"), tools=None, env=None):
        """Runs apt-install.sh for the given packages on the image's mirror list, with the names in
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
            **(tools or {}),
            "sudo": '"$@"\n',
            "getent": 'grep -qx "$2" "$FAKE/resolves"\n',
            "apt-get": 'echo "$*" >> "$FAKE/apt-get"\n'
                       'case " $* " in *" update "*) exit "$UPDATE" ;; esac\n',
        }.items():
            (bin_ / name).write_text("#!/bin/bash\n" + script)
            (bin_ / name).chmod(0o755)
        done = subprocess.run(
            ["/bin/bash", APT_INSTALL.parent / "apt-install.sh", *packages],
            env={"PATH": f"{bin_}:/usr/bin:/bin", "FAKE": str(directory), "UPDATE": str(update_status),
                 "CLADEFS_APT_MIRRORS": str(mirrors), "CLADEFS_APT_SOURCES": str(ubuntu_sources), **(env or {})},
            capture_output=True, text=True)
        asked = directory / "apt-get"
        return (done.returncode, done.stdout, mirrors.read_text(),
                asked.read_text().replace(str(ubuntu_sources), "ubuntu.sources")
                if asked.exists() else "")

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
        self.assertEqual(asked, ASKED_UPDATE + ASKED_INSTALL)

    def test_guest_checks_install_only_spatch_dependencies(self):
        for path in ("guest/linux/driver.c", ".github/actions/apt-install/apt-install.sh"):
            with self.subTest(path=path):
                matrix = CI_MATRIX.compute("pull_request", [path])
                scripts = next(job for job in matrix["linux"] if job["name"] == "scripts")
                self.assertFalse(scripts["skip_cocci"])
                status, _, _, asked = self.install(UBUNTU_COM, packages=scripts["packages"].split())
                self.assertEqual(status, 0)
                self.assertEqual(asked, ASKED_UPDATE +
                                 f"{UBUNTU_ONLY} install -y --no-install-recommends coccinelle\n")

        status, _, _, asked = self.install(UBUNTU_COM, packages=("coccinelle", "clang"))
        self.assertEqual(status, 0)
        self.assertEqual(asked, ASKED_UPDATE + f"{UBUNTU_ONLY} install -y coccinelle clang\n")

        # A warm image can reduce a mixed request to just Coccinelle.
        status, _, _, asked = self.install(
            UBUNTU_COM, packages=("coccinelle", "clang"),
            tools={"dpkg-query": '[[ $3 == clang ]] && echo "install ok installed"'},
            env={"CLADEFS_APT_CHECK_INSTALLED": "1"})
        self.assertEqual(status, 0)
        self.assertEqual(asked, ASKED_UPDATE + f"{UBUNTU_ONLY} install -y coccinelle\n")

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
        self.assertEqual(asked, ASKED_UPDATE + ASKED_INSTALL)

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
        self.assertEqual((status, asked), (100, ASKED_UPDATE))

    def test_arm64_ports_uses_ports_when_it_resolves(self):
        """ubuntu-24.04-arm fetches from ports.ubuntu.com directly instead of mirror+file."""
        status, _, _, asked = self.install(
            ["ports.ubuntu.com"],
            sources="Types: deb\nURIs: http://ports.ubuntu.com/ubuntu-ports/\n",
        )
        self.assertEqual(status, 0)
        self.assertEqual(asked, ASKED_UPDATE + ASKED_INSTALL)

    def test_arm64_ports_falls_back_when_ports_does_not_resolve(self):
        status, out, _, asked = self.install(
            ["mirrors.edge.kernel.org"],
            sources="Types: deb\nURIs: http://ports.ubuntu.com/ubuntu-ports/\n",
        )
        self.assertEqual(status, 0)
        self.assertIn("::warning::ports.ubuntu.com doesn't resolve", out)
        self.assertEqual(asked, ASKED_UPDATE + ASKED_INSTALL)

    def test_only_hotbed_bindgen_can_use_a_working_runtime_without_headers(self):
        for hotbed, bindgen, clang, library, missing in [
            ("true", "true", 0, 0, ""),
            ("true", "true", 1, 0, "libclang-dev"),
            ("true", "true", 0, 1, "libclang-dev"),
            ("true", "false", 0, 0, "libclang-dev"),
            ("false", "true", 0, 0, "libclang-dev"),
            ("true", "true", 0, 0, "libseccomp-dev"),
        ]:
            with self.subTest(hotbed=hotbed, bindgen=bindgen, clang=clang,
                              library=library, missing=missing):
                status, _, _, asked = self.install(
                    UBUNTU_COM, packages=("clang", "libclang-dev", "libseccomp-dev"),
                    tools={
                        "dpkg-query": '[[ $3 != libclang-dev && $3 != "$MISSING" ]] && echo "install ok installed"',
                        "clang": f"exit {clang}",
                        "python3": f"exit {library}",
                    },
                    env={"CLADEFS_APT_CHECK_INSTALLED": "1", "HOTBED_CI": hotbed,
                         "CLADEFS_LIBCLANG_FOR_BINDGEN": bindgen, "MISSING": missing})
                self.assertEqual(status, 0)
                self.assertEqual(asked, ASKED_UPDATE + f"{UBUNTU_ONLY} install -y {missing}\n"
                                 if missing else "")

    def test_skips_apt_get_when_all_requested_packages_are_already_installed(self):
        directory = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, directory)
        bin_ = directory / "bin"
        bin_.mkdir()
        (bin_ / "dpkg-query").write_text("#!/bin/bash\necho 'install ok installed'\n")
        (bin_ / "dpkg-query").chmod(0o755)
        (bin_ / "apt-get").write_text("#!/bin/bash\necho should-not-run >&2\nexit 99\n")
        (bin_ / "apt-get").chmod(0o755)
        done = subprocess.run(
            ["/bin/bash", APT_INSTALL.parent / "apt-install.sh", "lld", "xfsprogs"],
            env={
                "PATH": f"{bin_}:/usr/bin:/bin",
                "CLADEFS_APT_CHECK_INSTALLED": "1",
                "CLADEFS_APT_MIRRORS": str(directory / "unused"),
            },
            capture_output=True, text=True,
        )
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("already installed", done.stdout)


# A Bazel command a job runs (its comments aside).
RUNS_BAZEL = re.compile(r"^[^#\n]*\bbazel\s+(?:build|test|run|query|cquery|aquery|coverage)\b",
                        re.MULTILINE)


def named_files(text):
    """The texts of the scripts and local actions `text` names (not those they name in turn)."""
    non_comments = "\n".join(
        line for line in text.splitlines() if not line.lstrip().startswith("#")
    )
    for name in dict.fromkeys(re.findall(r"(scripts/[\w./-]+\.(?:sh|py)|\.github/actions/[\w-]+)",
                                         non_comments)):
        path = ROOT / name
        path = path / "action.yml" if path.is_dir() else path
        if path.is_file():
            yield path.read_text()


def package_lists():
    """Each `packages:` or `extra_packages:` of .github's YAML, folded (`>-`) ones too: (path,
    its words)."""
    for path in sorted((ROOT / ".github").rglob("*.yml")):
        lines = path.read_text().splitlines()
        for i, line in enumerate(lines):
            key = re.match(r"^(\s*)(?:- )?(?:packages|extra_packages):\s*(.*)$", line)
            if not key:
                continue
            value = key.group(2)
            if value in (">-", ">", "|", "|-"):
                block = []
                for following in lines[i + 1:]:
                    if len(following) - len(following.lstrip()) <= len(key.group(1)):
                        break
                    block.append(following.strip())
                value = " ".join(block)
            yield path.relative_to(ROOT).as_posix(), value.strip('"').split()


class BazelAction(unittest.TestCase):
    """Resilient Bazel fetches and bounded split caches (.github/actions/bazel, .bazelrc):
    - BCR module downloads try Cloudflare's mirror first and retry transient 502/503/504/429
      responses across an extended backoff window (PR #26 504 flake on bazel-lib-v3.1.0.tar.gz).
    - Repository+Bazelisk cache is shared per (OS, arch, repo-group) and excludes `.bazelrc` from
      its key, while disk caches stay per-job without cross-job fallback and are pruned before
      Bazel starts so jobs stay within GitHub's 10 GiB cache quota.
    - Every curl download in .github/actions and .hotbed/steps/150-bazelisk.sh retries all
      transient transport/HTTP errors (`--retry-all-errors`, Run 48550152988 curl exit 35)."""

    def test_bazelrc_configures_bcr_mirror_and_http_retries(self):
        bazelrc = (ROOT / ".bazelrc").read_text()
        for required in [
            "common --module_mirrors=https://bcr.cloudflaremirrors.com",
            "common --http_connector_attempts=10",
            "common --http_connector_retry_max_timeout=15s",
            "common --experimental_repository_downloader_retries=8",
            "common --http_timeout_scaling=2.0",
            "common --repo_env=CARGO_BAZEL_TIMEOUT=1800",
        ]:
            self.assertIn(required, bazelrc)

        for step in [
            ROOT / ".hotbed" / "steps" / "150-bazelisk.sh",
            ROOT / ".hotbed" / "steps" / "160-bazel-build.sh",
        ]:
            text = step.read_text()
            self.assertIn('CARGO_BAZEL_ISOLATED="${CARGO_BAZEL_ISOLATED:-false}"', text, step.name)
            self.assertIn('CARGO_BAZEL_TIMEOUT="${CARGO_BAZEL_TIMEOUT:-1800}"', text, step.name)

    def test_every_linux_bazel_job_links_with_the_actions_lld_alone(self):
        """.bazelrc's Linux exec links (rules_rust's process_wrapper, proc-macros, build scripts)
        take the system's lld, `--host_linkopt=-fuse-ld=lld`: the action every Bazel job runs
        installs it on Linux. Standalone guest kernel builds also need lld. Nightly's
        hand-mutants did, and failed every night at its first link (board 17457)."""
        self.assertIn("build:linux --host_linkopt=-fuse-ld=lld", (ROOT / ".bazelrc").read_text())
        action = (ROOT / ".github" / "actions" / "bazel" / "action.yml").read_text()
        step = re.search(r"^    - name: Install lld for Bazel's exec-platform links\n(.*?)(?=^    - )",
                         action, re.MULTILINE | re.DOTALL)
        self.assertIsNotNone(step)
        self.assertEqual(step.group(1), (
            "      if: runner.os == 'Linux' && steps.cache-meta.outputs.query-only != 'true'\n"
            "      uses: ./.github/actions/apt-install\n"
            "      with:\n"
            "        packages: lld\n"))
        # The step comes before Bazelisk can run anything.
        self.assertLess(step.start(), action.index("install-bazelisk.sh"))
        # Query-only is `scripts`, the job that runs `bazel query` alone, and no other.
        self.assertIn('if [[ $CACHE_KEY == scripts ]]; then\n          query_only=true', action)
        kernel_tools = []
        listed = []
        for path, words in package_lists():
            if "dwarves" in words:
                self.assertIn("lld", words, path)
                kernel_tools.append(path)
            elif "lld" in words:
                listed.append((path, words))
        self.assertEqual(kernel_tools, [
            ".github/actions/guest-host/action.yml",
            ".github/workflows/release.yml",
        ])
        self.assertEqual(listed, [(".github/actions/bazel/action.yml", ["lld"])])
        for event in ("push", "pull_request"):
            for entry in CI_MATRIX.compute(event, ["crates/cladefs/src/lib.rs"])["linux"]:
                self.assertNotIn("lld", entry["packages"].split(), entry["name"])

    def test_every_linux_job_running_bazel_sets_it_up_through_the_action(self):
        """The runner's image has a `bazel` of its own on PATH, so a job could run Bazel without
        the action, and without its lld: each Linux job whose steps, or a script or local action
        they name, run Bazel uses ./.github/actions/bazel (board 17457)."""
        bypassing = []
        for workflow in sorted((ROOT / ".github" / "workflows").glob("*.yml")):
            jobs = re.search(r"^jobs:\n(.*)", workflow.read_text(), re.MULTILINE | re.DOTALL)
            for name, body in re.findall(r"^  ([\w-]+):\n(.*?)(?=^  [\w-]+:\n|\Z)", jobs.group(1),
                                         re.MULTILINE | re.DOTALL):
                if not re.search(r"^    runs-on: ubuntu", body, re.MULTILINE):
                    continue
                if re.search(r"^\s*(?:- )?uses: \./\.github/actions/bazel$", body, re.MULTILINE):
                    continue
                # A madsim soak shard runs the binaries its run's madsim-build job built, and
                # madsim-seeds.py's prebuilt mode builds nothing (board 17468).
                if re.search(r'^\s*run: CLADEFS_MADSIM_PREBUILT="[^"]+" ', body, re.MULTILINE):
                    continue
                if any(RUNS_BAZEL.search(text) for text in [body, *named_files(body)]):
                    bypassing.append(f"{workflow.name}:{name}")
        self.assertEqual(bypassing, [])
        # The check sees a job's script: hand-mutants' runs Bazel in scripts/check-hand-mutants.sh.
        self.assertTrue(any(RUNS_BAZEL.search(text)
                            for text in named_files("run: scripts/check-hand-mutants.sh")))

    def test_bazel_action_splits_repo_and_disk_caches_and_reuses_bazelisk(self):
        action = (ROOT / ".github" / "actions" / "bazel" / "action.yml").read_text()
        repo_pos = action.index("bazel-repo-v3-")
        disk_pos = action.index("bazel-disk-v3-")
        post_prune_pos = action.index("uses: ./.github/actions/bazel-prune")
        install_pos = action.index("install-bazelisk.sh")
        prune_pos = action.index("prune-disk-cache.py")
        # Repo cache restores before install-bazelisk.sh so warm jobs skip downloading Bazelisk;
        # bazel-prune registers AFTER both actions/cache steps so its post hook runs in LIFO order
        # AFTER Bazel finishes and BEFORE actions/cache tars and uploads the caches.
        self.assertLess(repo_pos, install_pos)
        self.assertLess(repo_pos, post_prune_pos)
        self.assertLess(disk_pos, post_prune_pos)
        self.assertLess(disk_pos, prune_pos)
        self.assertIn("common --repo_contents_cache=\n", action)
        # Pin BAZELISK_HOME to ~/.cache/bazelisk so Bazelisk matches actions/cache even when
        # XDG_CACHE_HOME points elsewhere (Hotbed CI) or on macOS (~/Library/Caches).
        self.assertIn('echo "BAZELISK_HOME=$HOME/.cache/bazelisk" >> "$GITHUB_ENV"', action)
        # Skip redundant per-job bazel-disk-v3 tarball restore/save when a worker-level
        # --remote_cache is already configured (Hotbed CI).
        self.assertIn("if: steps.cache-meta.outputs.use-disk-cache == 'true'", action)
        self.assertIn("if [[ $USE_DISK_CACHE == true ]]; then", action)

        # Separate repo groups prevent fast subset jobs from locking out musl/firecracker/go/guest,
        # and on Linux only clippy writes the shared workspace repo cache (other workspace
        # jobs restore read-only via actions/cache/restore so they never lock out madsim/shuttle).
        for group_case in ["go) repo_group=go", "guest) repo_group=guest",
                           "firecracker) repo_group=firecracker",
                           "musl-release-*|release-*) repo_group=musl",
                           "repo_group=workspace",
                           "if [[ $RUNNER_OS == Linux && $CACHE_KEY != clippy ]]; then",
                           "if [[ $CACHE_KEY == scripts ]]; then",
                           "uses: actions/cache/restore@"]:
            self.assertIn(group_case, action)

        repo_key = re.search(r"key: (bazel-repo-v3-.+)", action).group(1)
        self.assertNotIn(".bazelrc", repo_key)
        self.assertNotIn("tools/bazel/**", repo_key)
        self.assertIn("tools/bazel/cargo_manifests.bzl", repo_key)
        self.assertIn("go/go.mod", repo_key)
        self.assertIn("vendor/firecracker.lock", repo_key)

        disk_block = re.search(
            r"key: (bazel-disk-v3-.+?)\n\s+restore-keys:\s*\|\n((?:\s+bazel-disk-v3-.+\n)+)",
            action,
        )
        self.assertIsNotNone(disk_block)
        disk_restore_keys = [line.strip() for line in disk_block.group(2).splitlines() if line.strip()]
        # Never fall back across unrelated jobs (which restored 3 GiB musl caches into madsim).
        job = "bazel-disk-v3-${{ runner.os }}-${{ runner.arch }}-${{ inputs.cache-key }}-"
        config = job + "${{ hashFiles('.bazelversion', '.bazelrc', 'MODULE.bazel', " \
            "'MODULE.bazel.lock', 'Cargo.lock', 'tools/bazel/**') }}-"
        self.assertEqual(disk_restore_keys, [config, job])
        self.assertEqual(disk_block.group(1), config + "${{ steps.cache-meta.outputs.disk-day }}")
        self.assertIn('echo "disk-day=$(date -u +%Y%m%d)" >> "$GITHUB_OUTPUT"', action)

        # Post-job pruner action runs on node24 with post-if: success() and matches pruner defaults.
        prune_action = (ROOT / ".github" / "actions" / "bazel-prune" / "action.yml").read_text()
        self.assertIn("using: node24", prune_action)
        self.assertIn("post: post.js", prune_action)
        self.assertIn("post-if: success()", prune_action)
        for default_val in ["'939524096'", "'805306368'", "'671088640'", "'536870912'"]:
            self.assertIn(default_val, prune_action)

    def test_ci_curl_downloads_retry_all_errors_with_timeouts(self):
        for rel in [
            ".github/actions/bazel/install-bazelisk.sh",
            ".github/actions/e2fsprogs/build.sh",
            ".hotbed/steps/150-bazelisk.sh",
        ]:
            text = (ROOT / rel).read_text()
            curls = re.findall(r"^\s*curl [^\n]+(?:\\\n[^\n]+)*", text, re.MULTILINE)
            self.assertTrue(curls, rel)
            for cmd in curls:
                for flag in ["--retry ", "--retry-all-errors", "--retry-max-time ",
                             "--connect-timeout ", "--max-time "]:
                    self.assertIn(flag, cmd, f"{rel}: {cmd}")
                # Do not pass --retry-delay: it disables curl's exponential backoff and gave up
                # after 10s during a 50s GitHub Releases 502/503/504 outage (run 48580225422).
                self.assertNotIn("--retry-delay", cmd, f"{rel}: {cmd}")

    def test_install_bazelisk_reuses_verified_cache_and_recovers_from_corruption(self):
        import hashlib

        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp)
        fake_bin = tmp / "fake-bin"
        fake_bin.mkdir()
        curl_log = tmp / "curl.log"
        payload = b"#!/bin/sh\necho fake-bazelisk\n"
        good_sha = hashlib.sha256(payload).hexdigest()
        payload_path = tmp / "payload"
        payload_path.write_bytes(payload)

        fake_curl = fake_bin / "curl"
        fake_curl.write_text(
            "#!/usr/bin/env bash\n"
            'printf "%s\\n" "$*" >> "$CURL_LOG"\n'
            'out=""\n'
            'while [[ $# -gt 0 ]]; do\n'
            '  if [[ $1 == -o ]]; then out="$2"; shift 2; else shift; fi\n'
            'done\n'
            'cp "$FAKE_PAYLOAD" "$out"\n'
        )
        fake_curl.chmod(0o755)

        cache_dir = tmp / "cache"
        bin_dir = tmp / "bin"
        github_path = tmp / "github_path"
        installer = ROOT / ".github" / "actions" / "bazel" / "install-bazelisk.sh"
        base_env = {
            "PATH": f"{fake_bin}:{os.environ['PATH']}",
            "CURL_LOG": str(curl_log),
            "FAKE_PAYLOAD": str(payload_path),
            "CLADEFS_BAZELISK_CACHE_DIR": str(cache_dir),
            "CLADEFS_BAZELISK_BIN_DIR": str(bin_dir),
            "CLADEFS_BAZELISK_OS": "linux",
            "CLADEFS_BAZELISK_ARCH": "x86_64",
            "CLADEFS_BAZELISK_SHA256": good_sha,
            "GITHUB_PATH": str(github_path),
        }

        # 1) Cold cache downloads once with retry flags and populates both cache and bin_dir.
        done = subprocess.run(["/bin/bash", str(installer)], env=base_env, capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertTrue((bin_dir / "bazel").is_file())
        self.assertEqual(len(curl_log.read_text().splitlines()), 1)
        self.assertIn("--retry-all-errors", curl_log.read_text())
        self.assertEqual(github_path.read_text().strip(), str(bin_dir))

        # 2) Warm cache (even with bin_dir wiped, as on a fresh CI runner) makes zero curl calls.
        shutil.rmtree(bin_dir)
        done = subprocess.run(["/bin/bash", str(installer)], env=base_env, capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertTrue((bin_dir / "bazel").is_file())
        self.assertEqual(len(curl_log.read_text().splitlines()), 1)

        # Hotbed CI starts Bazel from a later step. A limit applied only
        # to the installer leaves LLVM free to use the whole VM (board 17873).
        if hasattr(os, "sched_getaffinity"):
            home = tmp / "home"
            warm = home / "cache" / "bazel"
            warm.mkdir(parents=True)
            rc = home / ".bazelrc"
            env = dict(base_env, HOTBED_CI="true", HOME=str(home), XDG_CACHE_HOME=str(warm.parent))
            probe = (b"#!/usr/bin/env python3\nimport os, sys\n"
                     b"print(len(os.sched_getaffinity(0)))\n"
                     b"print(*sys.argv[1:], sep='\\n')\n")
            cached = cache_dir / "bin" / "bazelisk-v1.30.0-linux-amd64"
            cached.write_bytes(probe)
            env["CLADEFS_BAZELISK_SHA256"] = hashlib.sha256(probe).hexdigest()
            # Model the guest independently of the test runner's cgroup. The
            # launcher itself still runs with the real allowed CPU set.
            install = 'read() { limit=max; }; nproc() { echo 32; }; source "$0"'
            args = ["build", "//:target", "--", "two words"]
            for memory, jobs, heap in [(4 << 30, 1, 2), (8 << 30, 2, 2), (179890552832, 2, 4)]:
                with self.subTest(memory=memory):
                    rc.write_text("build --remote_cache=http://worker\n")
                    env["HOTBED_MEMORY_BYTES"] = str(memory)
                    subprocess.run(["bash", "-c", install, str(installer)], env=env, check=True)
                    output = subprocess.check_output([bin_dir / "bazel", *args], env=env, text=True)
                    cpus = min(jobs, len(os.sched_getaffinity(0)))
                    self.assertEqual(output.splitlines(), [str(cpus), *args])
                    flags = rc.read_text().splitlines()
                    self.assertIn("build --remote_cache=http://worker", flags)
                    self.assertIn(f"build --jobs={jobs}", flags)
                    self.assertIn(f"startup --host_jvm_args=-Xmx{heap}g", flags)
                    self.assertIn(f"startup --output_user_root={warm}", flags)

        # 3) Corrupted cached binary triggers a fresh verified download.
        cached = cache_dir / "bin" / "bazelisk-v1.30.0-linux-amd64"
        cached.write_bytes(b"corrupted")
        shutil.rmtree(bin_dir)
        done = subprocess.run(["/bin/bash", str(installer)], env=base_env, capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(len(curl_log.read_text().splitlines()), 2)
        self.assertEqual(cached.read_bytes(), payload)

        # 4) Bad checksum on downloaded payload fails hard and does not install bazel.
        shutil.rmtree(bin_dir)
        shutil.rmtree(cache_dir)
        bad_env = dict(base_env, CLADEFS_BAZELISK_SHA256="0" * 64)
        done = subprocess.run(["/bin/bash", str(installer)], env=bad_env, capture_output=True, text=True)
        self.assertNotEqual(done.returncode, 0)
        self.assertFalse((bin_dir / "bazel").exists())

    def test_prune_disk_cache_keeps_complete_actions_with_shared_and_tree_outputs(self):
        root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, root)
        pruner = ROOT / ".github/actions/bazel/prune-disk-cache.py"

        def write(kind, data, time):
            key = hashlib.sha256(data).hexdigest()
            path = root / kind / key[:2] / key
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
            os.utime(path, (time, time))
            return path

        def field(number, data):
            size = len(data)
            length = bytes([size]) if size < 128 else bytes([128 | (size % 128), size >> 7])
            return bytes([number * 8 + 2]) + length + data

        def digest(path):
            return field(1, path.name.encode())

        def output(path):
            return field(2, digest(path))

        # REAPI ActionResults. Empty stdout has no blob. Two small actions
        # share an old blob, one via a Tree child, the other as a file.
        shared = write("cas", b"s" * 1024, 1)
        tree = write("cas", field(2, field(1, output(shared))), 2)
        stderr = write("cas", b"warning", 3)
        empty = field(1, hashlib.sha256(b"").hexdigest().encode())
        first = write("ac", field(2, output(shared)) + field(6, empty), 4)
        second = write("ac", field(3, field(3, digest(tree))) + field(8, digest(stderr)), 5)
        keep = [shared, tree, stderr, first, second]
        target = sum(p.stat().st_size for p in keep)
        large = write("cas", b"L" * (target + 1), 6)
        link = write("ac", field(2, output(large)), 7)
        missing = write("cas", b"missing", 8)
        broken = write("ac", field(2, output(shared)) + field(8, digest(missing)), 9)
        missing.unlink()
        discard = [large, link, broken, write("cas", b"orphan", 10), write("ac", b"\\x12\\xff", 11)]
        excluded = [write(kind, b"x" * 5000, 1) for kind in ("tmp", "gc")]

        def prune(limit):
            subprocess.run(["python3", str(pruner), str(root), "--max-bytes", str(limit),
                            "--target-bytes", str(target)], check=True)

        prune(sum(p.stat().st_size for p in keep + discard))
        self.assertTrue(all(p.exists() for p in keep + discard + excluded))
        prune(target + 1)
        self.assertTrue(all(p.exists() for p in keep + excluded))
        self.assertFalse(any(p.exists() for p in discard))
        # At equal cost, the more recently used result wins.
        other = write("ac", field(2, output(shared)) + field(8, empty), 20)
        target = other.stat().st_size + shared.stat().st_size
        prune(target + 1)
        self.assertFalse(first.exists())
        self.assertTrue(other.exists())
        self.assertTrue(shared.exists())
        self.assertFalse(second.exists())
        self.assertFalse(tree.exists())

        # Bazel records execution timestamps in ActionResult.execution_metadata.
        # With room for one result, prefer more work saved per byte, even over
        # a smaller file or a slower but disproportionately large link.
        def timed_action(byte, size, seconds):
            blob = write("cas", byte * size, 30)
            start = field(7, bytes([8, 10]))
            end = field(8, bytes([8, 10 + seconds]))
            return write("ac", field(2, output(blob)) + field(9, start + end), 30), blob

        cheap = timed_action(b"a", 3000, 1)
        compile_action = timed_action(b"b", 4000, 20)
        link_action = timed_action(b"c", 6000, 22)
        target = sum(p.stat().st_size for p in link_action)
        prune(target + 1)
        self.assertTrue(all(p.exists() for p in compile_action))
        self.assertFalse(any(p.exists() for p in cheap + link_action))

    def test_prune_repo_cache_removes_contents_dir_and_evicts_oldest_entries_whole(self):
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp)
        pruner = ROOT / ".github" / "actions" / "bazel" / "prune-disk-cache.py"

        # Stray unpacked Bazel 9 repo contents cache must always be removed.
        stray_contents = tmp / "contents" / "some_repo" / "big"
        stray_contents.parent.mkdir(parents=True)
        stray_contents.write_bytes(b"z" * 1000)

        def write_repo_entry(digest, size, file_mtime, id_mtime=1):
            d = tmp / "content_addressable" / "sha256" / digest
            d.mkdir(parents=True, exist_ok=True)
            f = d / "file"
            f.write_bytes(b"a" * size)
            os.utime(f, (file_mtime, file_mtime))
            marker = d / "id-canonical"
            marker.write_bytes(b"")
            os.utime(marker, (id_mtime, id_mtime))
            return d

        old_entry = write_repo_entry("aaaa", 50, file_mtime=100, id_mtime=999)
        mid_entry = write_repo_entry("bbbb", 50, file_mtime=200, id_mtime=1)
        new_entry = write_repo_entry("cccc", 50, file_mtime=300, id_mtime=1)

        # Total 150 > 120, target 100: evict whole old_entry directory (keyed by `file` mtime,
        # not id-canonical's mtime) and delete stray contents/.
        done = subprocess.run(
            ["python3", str(pruner), "--repo-cache", str(tmp),
             "--max-bytes", "120", "--target-bytes", "100"],
            capture_output=True, text=True,
        )
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertFalse((tmp / "contents").exists())
        self.assertFalse(old_entry.exists())
        self.assertTrue((mid_entry / "file").exists())
        self.assertTrue((mid_entry / "id-canonical").exists())
        self.assertTrue((new_entry / "file").exists())

        # Verify bazel-prune/post.js invokes the pruner on both disk and repo caches.
        if shutil.which("node"):
            disk = tmp / "disk"
            d_old = disk / "cas" / "old"
            key = hashlib.sha256(b"d" * 60).hexdigest()
            d_new = disk / "cas" / key
            action = disk / "ac" / "result"
            action.parent.mkdir(parents=True)
            action.write_bytes(b"\x12\x44\x12\x42\x0a\x40" + key.encode())
            d_old.parent.mkdir(parents=True)
            d_old.write_bytes(b"d" * 60)
            d_new.write_bytes(b"d" * 60)
            os.utime(d_old, (10, 10))
            os.utime(d_new, (20, 20))
            post_js = ROOT / ".github" / "actions" / "bazel-prune" / "post.js"
            done = subprocess.run(
                ["node", str(post_js)],
                env={
                    "PATH": os.environ["PATH"],
                    "INPUT_DISK_CACHE": str(disk),
                    "INPUT_DISK_MAX_BYTES": "150",
                    "INPUT_DISK_TARGET_BYTES": "130",
                    "INPUT_REPO_CACHE": str(tmp),
                    "INPUT_REPO_MAX_BYTES": "80",
                    "INPUT_REPO_TARGET_BYTES": "50",
                },
                capture_output=True, text=True,
            )
            self.assertEqual(done.returncode, 0, done.stderr)
            self.assertFalse(d_old.exists())
            self.assertTrue(d_new.exists())
            self.assertTrue(action.exists())
            self.assertFalse(mid_entry.exists())
            self.assertTrue(new_entry.exists())
