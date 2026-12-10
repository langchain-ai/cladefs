#!/usr/bin/env python3
# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.
"""Computes the CI job matrices and job flags for .github/workflows/ci.yml.

All Linux Rust, Go, guest-test, Firecracker, madsim, shuttle/loom, sim, clippy, soak,
object-stores, guide, and musl-release CI jobs build and test via Bazel (`./.github/actions/bazel`
with `lld`). Only `worker` (`workers/cladefs-gc`), `scripts` (fast Python runner), `deny`,
`firecracker-lock`/`firecracker-series`, and `macos` (Hypervisor.framework `libmachine`) stay
outside Bazel.

On `push` (main) and `workflow_dispatch`, every Linux part (full 2-way workspace, 2-way clippy,
sim, 200-seed madsim + rule searches, shuttle, scripts with Coccinelle, guest, go, firecracker,
worker), full macOS suite (workspace + guest), object-stores, soak, and musl-release run in full.

On `pull_request`, PR feedback stays under 10 minutes wall-clock across all PR-triggered checks:
- `macos` is skipped on PRs (full macOS workspace + guest run on `push: main` / `workflow_dispatch`,
  and `macos (shuttle)` / `macos (madsim)` run in `nightly.yml`).
- FUSE is dropped from PR CI (`fuse3` is not installed and FUSE tests are excluded from PR `unit`
  runs; `cladefsd` pure-Rust FUSE unit tests still run in `workspace` on `push: main`, and root
  FUSE disk tests run via `scripts/test-fuse-disks.sh`).
- `soak`, `musl-release`, `test (sim)` (frozen legacy simulator), and `object-stores` are skipped
  on PRs and run on `push: main` / nightly (`hunt.yml` already runs soak 30m/night).
- Rust PRs run Bazel `unit` split by package group (`unit (core)` + `unit (daemon)` +
  `unit (cladefs)`) so each shard builds and runs only its slice of `//crates/...`.
- `clippy` runs in two parallel Bazel `.rmeta`-only shards (`clippy (core)` and `clippy (extra)`).
- `test (madsim)` runs all regression seeds + 20 fresh seeds + `cold_base` sharded 2-way
  (`madsim (1/2)`, `madsim (2/2)`) and skips the `*_needs_*` rule searches on PRs
  (200 seeds + rule searches run on `push: main`; 2,000 seeds run nightly).
- `test (scripts)` skips `coccinelle` unless guest C / cocci paths changed, skips installing
  `rustup`, and skips the redundant `firecracker-cargo.sh --check` (already gated by
  `firecracker-lock`).
- `guest`, `go`, `firecracker`, `worker`, `shuttle`, `madsim`, `clippy`, and `unit` are
  path-filtered on PRs, ignoring Markdown docs and hand-mutants under `crates/`.
"""

import argparse
import json
import re
import sys

# Minimal apt packages per Linux CI job class (no fuse3: nothing in ci.yml mounts FUSE).
TEST_RUNTIME_PACKAGES = "lld elfutils sqlite3"
BAZEL_LLD_PACKAGES = "lld"
WORKER_PACKAGES = "clang elfutils sqlite3 libseccomp-dev"

# Bazel package groups that disjointly partition `//crates/...`:
# `unit (core)` excludes the six top-level daemon/facade/adapter crates (so every newly added
# crate is automatically covered by `unit (core)`), `unit (daemon)` tests the daemon and adapter
# crates, and `unit (cladefs)` tests `//crates/cladefs/...`.
DAEMON_UNIT_CRATES = ("cladefsd", "libcladefs", "sqlite_cladefs", "sqlite_cladefs_ext", "virtio_extent")
CLADEFS_UNIT_CRATES = ("cladefs",)
UNIT_CORE_TARGETS = "//crates/... " + " ".join(
    f"-//crates/{c}/..." for c in (*CLADEFS_UNIT_CRATES, *DAEMON_UNIT_CRATES)
)
UNIT_DAEMON_TARGETS = " ".join(f"//crates/{c}/..." for c in DAEMON_UNIT_CRATES)
UNIT_CLADEFS_TARGETS = " ".join(f"//crates/{c}/..." for c in CLADEFS_UNIT_CRATES)
WORKSPACE_SHARD_1_TARGETS = UNIT_CORE_TARGETS
WORKSPACE_SHARD_2_TARGETS = f"{UNIT_DAEMON_TARGETS} {UNIT_CLADEFS_TARGETS}"

# Files under crates/ that do not affect Bazel or Cargo builds (docs and hand-mutants only;
# BUILD.bazel and *.bzl DO affect Bazel CI jobs).
NON_CODE_IN_CRATES = re.compile(
    r"^crates/(?:.*/)?(?:[^/]+\.md$|mutants(?:\.sh|/.*)$)"
)
# Files under crates/ that do not affect the non-Bazel Cargo `worker` job.
NON_CARGO_IN_CRATES = re.compile(
    r"^crates/(?:.*/)?(?:BUILD\.bazel$|[^/]+\.bzl$|[^/]+\.md$|mutants(?:\.sh|/.*)$)"
)

# Path patterns that trigger each subsystem on pull_request.
# Always include .github/workflows/ci.yml and scripts/ci-matrix.py so CI changes self-test.
CI_SELF = r"(\.github/workflows/ci\.yml$|scripts/ci-matrix\.py$)"
RUST_CORE = r"(Cargo\.(toml|lock)$|\.cargo/|rust-toolchain\.toml$|\.config/nextest\.toml$|scripts/(test\.sh|lib/bazel-test\.sh)$)"
BAZEL_CORE = r"(\.bazelrc$|\.bazelversion$|MODULE\.bazel(\.lock)?$|^BUILD\.bazel$|tools/(bazel|platforms)/|\.github/actions/bazel/)"

PATTERNS = {
    "rust": re.compile(
        rf"^(crates/|formats/|clippy\.toml$|rustfmt\.toml$|{BAZEL_CORE}|{RUST_CORE}|{CI_SELF})"
    ),
    "madsim": re.compile(
        r"^(crates/(node_local|host_fs|bucket_cell|local_cell|cladefs_core|cladefs_fs|"
        r"cladefs_wire|cladefsd|cladefs|libcladefs|extent_frame|extent_keys|formats|"
        r"formats_macros|base32_id|extent_device|block_device|cladefs_config|cladefs_proto|"
        rf"gcs_proto|fault_injection)/|scripts/madsim-seeds\.py$|{BAZEL_CORE}|{RUST_CORE}|{CI_SELF})"
    ),
    "shuttle": re.compile(
        r"^(crates/(local_cell|cladefs_core|virtio_extent|host_fs|bucket_cell|"
        rf"extent_frame|extent_keys|formats|formats_macros|base32_id|extent_device|block_device)/|{BAZEL_CORE}|{RUST_CORE}|{CI_SELF})"
    ),
    "guest": re.compile(
        r"^(guest/|crates/(virtio_extent|libmachine|libmachine-agent|"
        rf"libmachine-firecracker|machined)/|Cargo\.lock$|{BAZEL_CORE}|scripts/(test\.sh|lib/bazel-test\.sh)$|{CI_SELF})"
    ),
    "go": re.compile(
        rf"^(go/|crates/(cladefs/proto|cladefs_proto)/|{BAZEL_CORE}|scripts/test\.sh$|{CI_SELF})"
    ),
    "firecracker": re.compile(
        r"^(vendor/(firecracker|BUILD\.bazel)|crates/(virtio_extent|cladefs_wire)/|"
        rf"Cargo\.lock$|{BAZEL_CORE}|scripts/(firecracker-cargo\.sh|test\.sh|lib/bazel-test\.sh)$|{CI_SELF})"
    ),
    "worker": re.compile(
        rf"^(workers/|crates/gc_wasm/|Cargo\.lock$|scripts/test\.sh$|{CI_SELF})"
    ),
    "cocci": re.compile(
        rf"^(guest/|scripts/cocci|scripts/tests/test_cocci_guest\.py$|{CI_SELF})"
    ),
    "scripts": re.compile(
        rf"^(scripts/|crates/.*/mutants|vendor/firecracker\.lock$|{CI_SELF})"
    ),
}


def matches_any(files, key):
    pat = PATTERNS[key]
    if key == "scripts":
        candidates = files
    elif key == "worker":
        candidates = [path for path in files if not NON_CARGO_IN_CRATES.search(path)]
    else:
        candidates = [path for path in files if not NON_CODE_IN_CRATES.search(path)]
    return any(pat.search(path) for path in candidates)


def linux_entry(name, parts, **overrides):
    entry = {
        "name": name,
        "parts": parts,
        "packages": BAZEL_LLD_PACKAGES,
        "extra_args": "",
        "use_bazel": True,
        "workspaces": "",
        "cache_key": parts,
        "free_disk": False,
        "submodules": False,
        "skip_cocci": False,
        "skip_firecracker_lock": False,
        "skip_fuse": False,
        "unit_targets": "",
        "workspace_targets": "",
        "clippy_part": "",
        "madsim_seeds": 20,
        "madsim_searches": 0,
        "madsim_shard": "",
    }
    entry.update(overrides)
    return entry


def compute(event, files):
    full = event != "pull_request"

    def want(key):
        return full or matches_any(files, key)

    linux = []
    if want("rust"):
        if full:
            linux.append(linux_entry(
                "workspace (1/2)",
                "workspace",
                packages=TEST_RUNTIME_PACKAGES,
                workspace_targets=WORKSPACE_SHARD_1_TARGETS,
                cache_key="workspace",
                free_disk=True,
            ))
            linux.append(linux_entry(
                "workspace (2/2)",
                "workspace",
                packages=TEST_RUNTIME_PACKAGES,
                workspace_targets=WORKSPACE_SHARD_2_TARGETS,
                cache_key="workspace",
                free_disk=True,
            ))
        else:
            linux.append(linux_entry(
                "unit (core)",
                "unit",
                packages=TEST_RUNTIME_PACKAGES,
                cache_key="unit-core",
                free_disk=True,
                skip_fuse=True,
                unit_targets=UNIT_CORE_TARGETS,
            ))
            linux.append(linux_entry(
                "unit (daemon)",
                "unit",
                packages=TEST_RUNTIME_PACKAGES,
                cache_key="unit-daemon",
                free_disk=True,
                skip_fuse=True,
                unit_targets=UNIT_DAEMON_TARGETS,
            ))
            linux.append(linux_entry(
                "unit (cladefs)",
                "unit",
                packages=TEST_RUNTIME_PACKAGES,
                cache_key="unit-cladefs",
                free_disk=True,
                skip_fuse=True,
                unit_targets=UNIT_CLADEFS_TARGETS,
            ))
        linux.append(linux_entry(
            "clippy (core)",
            "clippy",
            cache_key="clippy-core",
            clippy_part="core",
        ))
        linux.append(linux_entry(
            "clippy (extra)",
            "clippy",
            cache_key="clippy-extra",
            clippy_part="extra",
        ))

    if full:
        linux.append(linux_entry("sim", "sim"))

    if want("madsim"):
        if full:
            linux.append(linux_entry(
                "madsim",
                "madsim",
                madsim_seeds=200,
                madsim_searches=1,
            ))
        else:
            for shard in (1, 2):
                linux.append(linux_entry(
                    f"madsim ({shard}/2)",
                    "madsim",
                    madsim_seeds=20,
                    madsim_searches=0,
                    madsim_shard=f"{shard}/2",
                ))

    if want("shuttle"):
        linux.append(linux_entry("shuttle", "shuttle"))

    # Always run scripts when scripts/rust/guest/cocci changed, or on full runs.
    if full or want("scripts") or want("rust") or want("cocci"):
        need_cocci = want("cocci")
        linux.append(linux_entry(
            "scripts",
            "scripts",
            packages="coccinelle" if need_cocci else "",
            use_bazel=False,
            cache_key="",
            skip_cocci=not need_cocci,
            skip_firecracker_lock=True,
        ))

    if want("guest"):
        linux.append(linux_entry(
            "guest",
            "guest",
            packages=f"{BAZEL_LLD_PACKAGES} xfsprogs",
        ))

    if want("go"):
        linux.append(linux_entry("go", "go"))

    if want("firecracker"):
        linux.append(linux_entry(
            "firecracker",
            "firecracker",
            packages=f"{BAZEL_LLD_PACKAGES} clang libclang-dev libseccomp-dev",
            submodules=True,
        ))

    if want("worker"):
        linux.append(linux_entry(
            "worker",
            "worker",
            packages=WORKER_PACKAGES,
            use_bazel=False,
            workspaces=".",
        ))

    # macOS runs full workspace + guest on push to main and workflow_dispatch (plus madsim/shuttle
    # in nightly.yml), and is skipped on pull_request to keep PR wall-clock under 10 minutes.
    macos = []
    if full:
        macos.append({
            "name": "workspace",
            "parts": "workspace",
            "workspaces": ".",
            "cache_key": "macos-workspace",
        })
        macos.append({
            "name": "guest",
            "parts": "guest",
            "workspaces": "guest/tests -> target",
            "cache_key": "macos-guest",
        })

    return {
        "linux": linux,
        "macos": macos,
        "run_object_stores": full,
        "run_soak": full,
        "run_musl_release": full,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--event", required=True)
    parser.add_argument("--github-output", help="write GitHub Actions step outputs to this file")
    args = parser.parse_args(argv)

    files = []
    if args.event == "pull_request":
        files = [line.strip() for line in sys.stdin if line.strip()]

    result = compute(args.event, files)
    outputs = {
        "linux": json.dumps(result["linux"], separators=(",", ":")),
        "has_linux": "true" if result["linux"] else "false",
        "macos": json.dumps(result["macos"], separators=(",", ":")),
        "has_macos": "true" if result["macos"] else "false",
        "run_object_stores": "true" if result["run_object_stores"] else "false",
        "run_soak": "true" if result["run_soak"] else "false",
        "run_musl_release": "true" if result["run_musl_release"] else "false",
    }
    if args.github_output:
        with open(args.github_output, "a", encoding="utf-8") as fh:
            for key, value in outputs.items():
                fh.write(f"{key}={value}\n")
    else:
        print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
