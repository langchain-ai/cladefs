#!/usr/bin/env python3
# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.
"""Computes the CI job matrices and job flags for .github/workflows/ci.yml.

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
- Rust PRs run the fast `[profile.unit]` suite (~90% of workspace tests) split by package group
  (`unit (core)` + `unit (daemon)` + `unit (cladefs)`) so each shard compiles and runs only its
  slice of the workspace in ~5-7 minutes; slow fault/crash/density/stress integration tests run in
  full `workspace` on `push: main`.
- `clippy` runs in two parallel shards (`clippy (core)` and `clippy (extra)`) with full lint
  coverage.
- `test (madsim)` runs all regression seeds + 20 fresh seeds + `cold_base` sharded 2-way
  (`madsim (1/2)`, `madsim (2/2)`) and skips the 6-minute `*_needs_*` rule searches on PRs
  (200 seeds + rule searches run on `push: main`; 2,000 seeds run nightly).
- `test (scripts)` skips `coccinelle` unless guest C / cocci paths changed, skips installing
  `rustup`, and skips the redundant `firecracker-cargo.sh --check` (already gated by
  `firecracker-lock`).
- `guest`, `go`, `firecracker`, `worker`, `shuttle`, `madsim`, `clippy`, and `unit` are
  path-filtered on PRs, ignoring Bazel files, Markdown docs, and hand-mutants under `crates/`.
"""

import argparse
import json
import re
import sys

# Base apt packages required by Linux Rust test jobs (no fuse3: nothing in ci.yml mounts FUSE).
COMMON_PACKAGES = "clang elfutils sqlite3 libseccomp-dev"

# Crate groups that disjointly partition `--workspace` for PR `unit` sharding:
# `unit (core)` excludes the six top-level daemon/facade/adapter crates (so every newly added
# crate is automatically covered by `unit (core)`), `unit (daemon)` builds and tests the daemon
# and adapter crates, and `unit (cladefs)` builds and tests the `cladefs` integration suite alone
# (splitting `cladefs`'s ~28 integration binaries from `cladefsd`'s unit test binary keeps every
# shard well under 10 minutes).
DAEMON_UNIT_CRATES = ("cladefsd", "libcladefs", "sqlite_cladefs", "sqlite_cladefs_ext", "virtio_extent")
CLADEFS_UNIT_CRATES = ("cladefs",)
UNIT_CORE_PACKAGES = "--workspace " + " ".join(
    f"--exclude {c}" for c in (*CLADEFS_UNIT_CRATES, *DAEMON_UNIT_CRATES)
)
UNIT_DAEMON_PACKAGES = " ".join(f"-p {c}" for c in DAEMON_UNIT_CRATES)
UNIT_CLADEFS_PACKAGES = " ".join(f"-p {c}" for c in CLADEFS_UNIT_CRATES)

# Files under crates/ that do not affect Cargo builds or Rust/subsystem test runs:
# Bazel build files, Markdown docs, and hand-mutant patches/runners (which `scripts` checks).
NON_CARGO_IN_CRATES = re.compile(
    r"^crates/(?:.*/)?(?:BUILD\.bazel$|[^/]+\.bzl$|[^/]+\.md$|mutants(?:\.sh|/.*)$)"
)
# Files under crates/ that do not affect Bazel madsim builds (docs and hand-mutants only;
# BUILD.bazel and *.bzl DO affect madsim).
NON_MADSIM_IN_CRATES = re.compile(
    r"^crates/(?:.*/)?(?:[^/]+\.md$|mutants(?:\.sh|/.*)$)"
)

# Path patterns that trigger each subsystem on pull_request.
# Always include .github/workflows/ci.yml and scripts/ci-matrix.py so CI changes self-test.
CI_SELF = r"(\.github/workflows/ci\.yml$|scripts/ci-matrix\.py$)"
RUST_CORE = r"(Cargo\.(toml|lock)$|\.cargo/|rust-toolchain\.toml$|\.config/nextest\.toml$|scripts/test\.sh$)"
BAZEL_CORE = r"(\.bazelrc$|\.bazelversion$|MODULE\.bazel(\.lock)?$|^BUILD\.bazel$|tools/(bazel|platforms)/|\.github/actions/bazel/)"

PATTERNS = {
    "rust": re.compile(
        rf"^(crates/|formats/|clippy\.toml$|rustfmt\.toml$|{RUST_CORE}|{CI_SELF})"
    ),
    "madsim": re.compile(
        r"^(crates/(node_local|host_fs|bucket_cell|local_cell|cladefs_core|cladefs_fs|"
        r"cladefs_wire|cladefsd|cladefs|libcladefs|extent_frame|extent_keys|formats|"
        r"base32_id|storage_xts|storage_device|block_device|cladefs_config|cladefs_proto|"
        rf"gcs_proto|fault_injection)/|scripts/madsim-seeds\.py$|{BAZEL_CORE}|{RUST_CORE}|{CI_SELF})"
    ),
    "shuttle": re.compile(
        r"^(crates/(local_cell|cladefs_core|virtio_extent|host_fs|bucket_cell|"
        rf"extent_frame|extent_keys|formats|base32_id|storage_xts|storage_device|block_device)/|{RUST_CORE}|{CI_SELF})"
    ),
    "guest": re.compile(
        r"^(guest/|crates/(virtio_extent|libmachine|libmachine-agent|"
        rf"libmachine-firecracker|machined)/|Cargo\.lock$|scripts/test\.sh$|{CI_SELF})"
    ),
    "go": re.compile(
        rf"^(go/|crates/(cladefs/proto|cladefs_proto)/|scripts/test\.sh$|{CI_SELF})"
    ),
    "firecracker": re.compile(
        r"^(vendor/firecracker|crates/(virtio_extent|cladefs_wire)/|"
        rf"Cargo\.lock$|scripts/(firecracker-cargo\.sh|test\.sh)$|{CI_SELF})"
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
    elif key == "madsim":
        candidates = [path for path in files if not NON_MADSIM_IN_CRATES.search(path)]
    else:
        candidates = [path for path in files if not NON_CARGO_IN_CRATES.search(path)]
    return any(pat.search(path) for path in candidates)


def linux_entry(name, parts, **overrides):
    entry = {
        "name": name,
        "parts": parts,
        "packages": "",
        "extra_args": "",
        "workspaces": ".",
        "cache_key": parts,
        "free_disk": False,
        "submodules": False,
        "skip_cocci": False,
        "skip_firecracker_lock": False,
        "skip_fuse": False,
        "unit_packages": "",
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
            for shard in (1, 2):
                linux.append(linux_entry(
                    f"workspace ({shard}/2)",
                    "workspace",
                    extra_args=f"--partition hash:{shard}/2",
                    cache_key="workspace",
                    free_disk=True,
                ))
        else:
            linux.append(linux_entry(
                "unit (core)",
                "unit",
                cache_key="workspace",
                free_disk=True,
                skip_fuse=True,
                unit_packages=UNIT_CORE_PACKAGES,
            ))
            linux.append(linux_entry(
                "unit (daemon)",
                "unit",
                cache_key="workspace",
                free_disk=True,
                skip_fuse=True,
                unit_packages=UNIT_DAEMON_PACKAGES,
            ))
            linux.append(linux_entry(
                "unit (cladefs)",
                "unit",
                cache_key="workspace",
                free_disk=True,
                skip_fuse=True,
                unit_packages=UNIT_CLADEFS_PACKAGES,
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
            workspaces=".\n. -> target/madsim",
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
                packages="lld",
                workspaces="",
                madsim_seeds=200,
                madsim_searches=1,
            ))
        else:
            for shard in (1, 2):
                linux.append(linux_entry(
                    f"madsim ({shard}/2)",
                    "madsim",
                    packages="lld",
                    workspaces="",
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
            workspaces="",
            cache_key="",
            skip_cocci=not need_cocci,
            skip_firecracker_lock=True,
        ))

    if want("guest"):
        linux.append(linux_entry(
            "guest",
            "guest",
            packages="xfsprogs",
            workspaces="guest/tests -> target",
        ))

    if want("go"):
        linux.append(linux_entry(
            "go",
            "go",
            packages="musl-tools",
        ))

    if want("firecracker"):
        linux.append(linux_entry(
            "firecracker",
            "firecracker",
            packages="libclang-dev",
            workspaces="",
            submodules=True,
        ))

    if want("worker"):
        linux.append(linux_entry("worker", "worker"))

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

    files = [line.strip() for line in sys.stdin if line.strip()] if args.event == "pull_request" else []
    result = compute(args.event, files)

    if args.github_output:
        with open(args.github_output, "a") as out:
            out.write(f"linux={json.dumps(result['linux'])}\n")
            out.write(f"has_linux={'true' if result['linux'] else 'false'}\n")
            out.write(f"macos={json.dumps(result['macos'])}\n")
            out.write(f"has_macos={'true' if result['macos'] else 'false'}\n")
            out.write(f"run_object_stores={'true' if result['run_object_stores'] else 'false'}\n")
            out.write(f"run_soak={'true' if result['run_soak'] else 'false'}\n")
            out.write(f"run_musl_release={'true' if result['run_musl_release'] else 'false'}\n")
    else:
        print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
