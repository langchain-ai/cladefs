# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

"""Tests of .github/workflows/ci.yml's test job: each part installs what its tests run, and no part
what only another's does. Every part fetching Coccinelle and its OCaml, three quarters of the
downloads, a slow mirror took 40 minutes of the workspace part's 90, which its tests then outran
(run 42089880804, TASK-172)."""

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
# tests run (test_cocci_guest.py); mkfs.xfs, which the guest tests' own do; musl-tools, which the
# go part's static musl cladefsd build needs; libclang, which the VMM's build needs
# (userfaultfd-sys's bindgen).
OWN = {"coccinelle": {"scripts"}, "xfsprogs": {"guest"}, "musl-tools": {"go"},
       "libclang-dev": {"firecracker"}, "lld": {"madsim"}}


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
    common = set(CI_MATRIX.COMMON_PACKAGES.split())
    result = {}
    for entry in CI_MATRIX.compute("push", [])["linux"]:
        part = entry["parts"]
        own = set(entry["packages"].split())
        result[part] = own if part in ("scripts", "madsim") else (common | own)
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

    def test_every_part_installs_what_the_builds_need(self):
        for part, has in packages().items():
            if part in ("scripts", "madsim"):
                continue
            self.assertLessEqual({"clang", "elfutils", "sqlite3", "libseccomp-dev"}, has, part)

    def test_pr_matrix_is_fast_and_path_filtered(self):
        # Pure docs PR and non-madsim Bazel/doc-only edits spawn no Linux or macOS runners.
        for non_rust_files in (
            ["docs/README.md"],
            ["AGENTS.md", "crates/v8_wasm/BUILD.bazel", "crates/cladefs/README.md"],
            ["crates/BUILD.bazel", "crates/cladefs/README.md", "crates/v8_wasm/rules.bzl"],
        ):
            res = CI_MATRIX.compute("pull_request", non_rust_files)
            self.assertEqual(res["linux"], [], non_rust_files)
            self.assertEqual(res["macos"], [], non_rust_files)
            self.assertFalse(res["run_soak"])
            self.assertFalse(res["run_object_stores"])
            self.assertFalse(res["run_musl_release"])

        # Bazel core or madsim-crate BUILD edits trigger Bazel-built madsim shards on PRs.
        for bazel_files in ([".bazelrc"], ["crates/cladefs/BUILD.bazel"]):
            bazel_pr = CI_MATRIX.compute("pull_request", bazel_files)
            self.assertEqual([e["name"] for e in bazel_pr["linux"]], ["madsim (1/2)", "madsim (2/2)"], bazel_files)
            self.assertEqual(bazel_pr["linux"][0]["workspaces"], "")

        # Mutant-only edits under crates/ run scripts alone (not heavy Rust/madsim jobs).
        mutant_pr = CI_MATRIX.compute("pull_request", ["crates/cladefs/mutants/foo.patch"])
        self.assertEqual([e["name"] for e in mutant_pr["linux"]], ["scripts"])
        self.assertEqual(mutant_pr["macos"], [])

        # Typical Rust PR: package-sharded unit (FUSE skipped), 2-way clippy, 2-way slim madsim
        # (20 fresh seeds, no searches), shuttle, fast scripts without coccinelle or redundant
        # firecracker-lock; no macOS, soak, sim, musl, or object-stores.
        rust_pr = CI_MATRIX.compute("pull_request", ["crates/local_cell/src/lib.rs"])
        linux_by_name = {e["name"]: e for e in rust_pr["linux"]}
        self.assertIn("unit (core)", linux_by_name)
        self.assertIn("unit (daemon)", linux_by_name)
        self.assertIn("unit (cladefs)", linux_by_name)
        self.assertEqual(linux_by_name["unit (core)"]["parts"], "unit")
        self.assertEqual(linux_by_name["unit (daemon)"]["parts"], "unit")
        self.assertEqual(linux_by_name["unit (cladefs)"]["parts"], "unit")
        self.assertTrue(linux_by_name["unit (core)"]["skip_fuse"])
        self.assertTrue(linux_by_name["unit (daemon)"]["skip_fuse"])
        self.assertTrue(linux_by_name["unit (cladefs)"]["skip_fuse"])
        self.assertIn("--workspace --exclude ", linux_by_name["unit (core)"]["unit_packages"])
        self.assertIn("-p cladefsd ", linux_by_name["unit (daemon)"]["unit_packages"])
        self.assertEqual(linux_by_name["unit (cladefs)"]["unit_packages"], "-p cladefs")
        self.assertNotIn("workspace (1/2)", linux_by_name)
        self.assertNotIn("workspace (2/2)", linux_by_name)
        self.assertIn("clippy (core)", linux_by_name)
        self.assertIn("clippy (extra)", linux_by_name)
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
        self.assertTrue(linux_by_name["scripts"]["skip_cocci"])
        self.assertTrue(linux_by_name["scripts"]["skip_firecracker_lock"])
        self.assertFalse(linux_by_name["scripts"]["submodules"])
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
        self.assertEqual(guest_by_name["scripts"]["packages"], "coccinelle")
        self.assertFalse(guest_by_name["scripts"]["skip_cocci"])
        self.assertEqual(guest_pr["macos"], [])

        # Full push to main runs full 2-way workspace (with FUSE unit tests), 2-way clippy,
        # 200 madsim seeds + searches, sim, object-stores, soak, musl-release, and full macOS.
        main_push = CI_MATRIX.compute("push", [])
        main_by_name = {e["name"]: e for e in main_push["linux"]}
        self.assertIn("workspace (1/2)", main_by_name)
        self.assertIn("workspace (2/2)", main_by_name)
        self.assertFalse(main_by_name["workspace (1/2)"]["skip_fuse"])
        self.assertIn("clippy (core)", main_by_name)
        self.assertIn("clippy (extra)", main_by_name)
        self.assertIn("sim", main_by_name)
        self.assertEqual(main_by_name["madsim"]["madsim_seeds"], 200)
        self.assertEqual(main_by_name["madsim"]["madsim_searches"], 1)
        self.assertEqual(main_by_name["madsim"]["madsim_shard"], "")
        self.assertTrue(main_by_name["firecracker"]["submodules"])
        self.assertFalse(main_by_name["workspace (1/2)"]["submodules"])
        self.assertTrue(main_push["run_soak"])
        self.assertTrue(main_push["run_object_stores"])
        self.assertTrue(main_push["run_musl_release"])

    def test_pr_ci_drops_fuse3_and_optimizes_scripts_and_disk_cleanup(self):
        self.assertNotIn("fuse3", CI_MATRIX.COMMON_PACKAGES.split())
        test_job = job()
        self.assertNotIn("fuse3", test_job)
        self.assertIn("if: matrix.parts != 'scripts' && matrix.parts != 'madsim'\n        run: rustup toolchain install", test_job)
        self.assertIn("if: matrix.parts == 'madsim'\n        uses: ./.github/actions/bazel", test_job)
        self.assertIn("if (( avail_gb >= 50 )); then", test_job)

    def test_unit_skip_fuse_intersects_caller_filtersets(self):
        """Hotbed review #951 finding 5474: CLADEFS_SKIP_FUSE=1 must intersect caller-supplied
        nextest -E/--filterset/--filter-expr filters with the FUSE exclusion instead of letting
        nextest union multiple -E flags."""
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp)
        bin_dir = tmp / "bin"
        bin_dir.mkdir()
        log = tmp / "args.txt"
        fake_cargo = bin_dir / "cargo"
        fake_cargo.write_text('#!/usr/bin/env bash\nprintf "%s\\n" "$@" >> "$FAKE_CARGO_LOG"\nprintf -- "---\\n" >> "$FAKE_CARGO_LOG"\n')
        fake_cargo.chmod(0o755)

        def run_parts(parts_env, *args):
            log.unlink(missing_ok=True)
            env = {
                "PATH": f"{bin_dir}:/usr/bin:/bin",
                "FAKE_CARGO_LOG": str(log),
                "CLADEFS_TEST_PARTS": parts_env,
                "CLADEFS_SKIP_FUSE": "1",
                "CLADEFS_UNIT_PACKAGES": "-p cladefs -p cladefsd",
            }
            done = subprocess.run(["/bin/bash", str(TEST_SH), *args], env=env,
                                  capture_output=True, text=True)
            self.assertEqual(done.returncode, 0, done.stderr)
            calls = []
            current = []
            for line in log.read_text().splitlines():
                if line == "---":
                    calls.append(current)
                    current = []
                else:
                    current.append(line)
            return calls

        # Finding 5479: empty extra arguments and single-filter invocations must not fail under
        # macOS Bash 3.2 `set -u`.
        [bare] = run_parts("unit")
        self.assertEqual(bare.count("-E"), 1)
        self.assertEqual(
            bare[bare.index("-E") + 1],
            "default() & not ((package(cladefsd) & test(/^fuse::/)) | binary_id(cladefs::fuse))",
        )

        [single_filter] = run_parts("unit", "-E", "test(/^fuse::/)")
        self.assertEqual(single_filter.count("-E"), 1)
        self.assertEqual(
            single_filter[single_filter.index("-E") + 1],
            "((test(/^fuse::/))) & not ((package(cladefsd) & test(/^fuse::/)) | binary_id(cladefs::fuse))",
        )

        [no_filter] = run_parts("unit", "--no-fail-fast")
        self.assertEqual(no_filter.count("-E"), 1)
        self.assertEqual(
            no_filter[no_filter.index("-E") + 1],
            "default() & not ((package(cladefsd) & test(/^fuse::/)) | binary_id(cladefs::fuse))",
        )
        self.assertIn("--no-fail-fast", no_filter)

        [with_filters] = run_parts("unit", "--no-fail-fast", "-E", "test(/^fuse::/)", "--filterset=package(cladefsd)")
        self.assertEqual(with_filters.count("-E"), 1)
        self.assertEqual(
            with_filters[with_filters.index("-E") + 1],
            "((test(/^fuse::/)) | (package(cladefsd))) & not ((package(cladefsd) & test(/^fuse::/)) | binary_id(cladefs::fuse))",
        )
        self.assertIn("--no-fail-fast", with_filters)

        # Finding 5480: parsing unit args must not clobber "$@" for later parts (e.g. unit + sim).
        unit_call, sim_call = run_parts("unit sim", "--no-fail-fast")
        self.assertIn("--no-fail-fast", unit_call)
        self.assertIn("--no-fail-fast", sim_call)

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
        """Board 8607: cladefs's own crates (not copied Fuchsia crates or generated Fuchsia tables)
        all run with `-D clippy::correctness -D clippy::suspicious` across plain (tests, examples,
        and non-test lib/bins — board 10489), shuttle, loom and madsim builds."""
        script = TEST_SH.read_text()
        body = re.search(r"^if part clippy; then\n(.*?)^fi$", script,
                         re.MULTILINE | re.DOTALL).group(1)
        fuchsia_block = re.search(r"fuchsia_crates=\((.*?)\)", body, re.DOTALL)
        self.assertIsNotNone(fuchsia_block, "scripts/test.sh clippy part missing fuchsia_crates")
        fuchsia_listed = re.findall(r"-p\s+([A-Za-z0-9_-]+)", fuchsia_block.group(1))
        crates_block = re.search(r"cladefs_crates=\(\n(.*?)\n    \)", body, re.DOTALL)
        self.assertIsNotNone(crates_block, "scripts/test.sh clippy part missing cladefs_crates")
        listed = re.findall(r"-p\s+([A-Za-z0-9_-]+)", crates_block.group(1))
        # libmachine's and machined's crates under clippy's default lints, their own line (board
        # 13054), not cladefs_lints.
        libmachine_block = re.search(r"libmachine_crates=\((.*?)\)", body, re.DOTALL)
        self.assertIsNotNone(libmachine_block, "scripts/test.sh clippy part missing libmachine_crates")
        listed += re.findall(r"-p\s+([A-Za-z0-9_-]+)", libmachine_block.group(1))
        self.assertIn('"${libmachine_crates[@]}" \\\n            --all-targets -- -D clippy::disallowed_methods -D warnings', body)
        expected = []
        expected_fuchsia = []
        for path in sorted((ROOT / "crates").iterdir()):
            manifest = path / "Cargo.toml"
            if not manifest.is_file():
                continue
            head = "\n".join(manifest.read_text().splitlines()[:8])
            if re.search(r"Fuchsia's `(?:src|zircon)/", head) or path.name == "fxfs-unicode-gen":
                expected_fuchsia.append(path.name)
                continue
            expected.append(path.name)
        self.assertEqual(sorted(listed), expected)
        self.assertEqual(sorted(fuchsia_listed), expected_fuchsia)
        lints_block = re.search(r"cladefs_lints=\(\n(.*?)\n    \)", body, re.DOTALL)
        self.assertIsNotNone(lints_block, "scripts/test.sh clippy part missing cladefs_lints")
        lints = " ".join(lints_block.group(1).split())
        self.assertIn("-A clippy::all -D clippy::correctness -D clippy::suspicious", lints)
        self.assertIn("-D clippy::disallowed_methods -D warnings", lints)
        for required in [
            '--no-deps "${fuchsia_crates[@]}" --tests -- \\\n            -A clippy::all -D clippy::disallowed_methods -D warnings',
            '--no-deps \\\n            "${cladefs_crates[@]}" --tests --examples -- "${cladefs_lints[@]}"',
            '--no-deps \\\n            "${cladefs_crates[@]}" --lib --bins -- "${cladefs_lints[@]}"',
            '--no-deps -p local_cell -p cladefs_core \\\n            --features shuttle --tests -- "${cladefs_lints[@]}"',
            '--no-deps -p cladefs_core -p virtio_extent \\\n            --features loom --tests -- "${cladefs_lints[@]}"',
            '--no-deps -p node_local -p host_fs \\\n            -p bucket_cell -p local_cell -p cladefs_core -p cladefs_fs -p cladefs_wire -p cladefsd -p cladefs -p libcladefs --lib --test madsim -- "${cladefs_lints[@]}"',
        ]:
            self.assertIn(required, body)

    def test_the_vmms_own_tests_run_with_a_bucket(self):
        """TASK-220: the firecracker part runs the VMM's extent device's tests and its vCPUs'
        exits', from vendor/firecracker as cladefs builds it (scripts/firecracker-cargo.sh, TASK-269),
        each extent test's daemon a host's, its cells' branches in a bucket in memory: with none
        named, every cell's opening fails EIO, which 8 of its 21 did, run by nothing but
        scripts/test-e2e.sh on GCE. And the cache keeps its builds, in target/firecracker."""
        script = TEST_SH.read_text()
        body = re.search(r"^if part firecracker; then\n(.*?)^fi$", script,
                         re.MULTILINE | re.DOTALL).group(1)
        self.assertIn('"$root/scripts/firecracker-cargo.sh" nextest run -p vmm --lib', body)
        self.assertIn("CLADEFSD_BUCKET=memory:///", body)
        self.assertIn("CLADEFSD_TOKEN=1", body)
        self.assertIn("--features cladefs", body)
        self.assertIn("test(/extent::/)", body)
        self.assertIn("target/firecracker/build/cargo_target", job())
        self.assertIn("'vendor/firecracker.lock'", job())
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
