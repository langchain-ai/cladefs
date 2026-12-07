#!/usr/bin/env python3
# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.
"""Computes the CI job matrices and job flags for .github/workflows/ci.yml.

On `push` (main) and `workflow_dispatch`, every Linux part, full macOS suite (workspace + guest),
object-stores, soak, and musl-release run in full (200 madsim seeds + rule searches, Coccinelle).

On `pull_request`, only fast, path-relevant checks run so PR feedback completes in ~10-18 minutes
instead of 70-125 minutes:
- `soak`, `musl-release`, `test (sim)` (frozen legacy simulator), and `object-stores` are skipped
  on PRs and run on `push: main` / nightly (`hunt.yml` already runs soak 30m/night).
- `macos` runs a single `unit` job on PRs when macOS-relevant paths change (avoiding 4-job macOS
  runner queues); full `workspace` + `guest` run on `push: main`, and `macos (madsim)`/`macos
  (shuttle)` run in `nightly.yml`.
- `test (workspace)` is partitioned 2-way (`hash:1/2`, `hash:2/2`) so all workspace tests still run
  on PRs in half the wall-clock time.
- `test (madsim)` runs regression seeds + 20 fresh seeds and skips the 6-minute `*_needs_*` rule
  searches on PRs (200 seeds + rule searches run on `push: main`; 2,000 seeds run nightly).
- `test (scripts)` skips installing `coccinelle` unless guest C / cocci paths changed.
- `guest`, `go`, `firecracker`, `worker`, `shuttle`, `madsim`, `clippy`, `workspace`, and `macos`
  are path-filtered on PRs.
"""

import argparse
import json
import re
import sys

# Base apt packages required by Linux Rust test jobs.
COMMON_PACKAGES = "clang elfutils sqlite3 fuse3 libseccomp-dev"

# Path patterns that trigger each subsystem on pull_request.
# Always include .github/workflows/ci.yml and scripts/ci-matrix.py so CI changes self-test.
CI_SELF = r"(\.github/workflows/ci\.yml$|scripts/ci-matrix\.py$)"
RUST_CORE = r"(Cargo\.(toml|lock)$|\.cargo/|rust-toolchain\.toml$|\.config/nextest\.toml$|scripts/test\.sh$)"

PATTERNS = {
    "rust": re.compile(
        rf"^(crates/|formats/|clippy\.toml$|rustfmt\.toml$|{RUST_CORE}|{CI_SELF})"
    ),
    "madsim": re.compile(
        r"^(crates/(node_local|host_fs|bucket_cell|local_cell|cladefs_core|cladefs_fs|"
        r"cladefs_wire|cladefsd|cladefs|libcladefs|extent_frame|extent_keys|formats|"
        r"base32_id|storage_xts|storage_device|block_device|cladefs_config|cladefs_proto|"
        rf"gcs_proto|fault_injection)/|scripts/madsim-seeds\.py$|{RUST_CORE}|{CI_SELF})"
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
    "macos": re.compile(
        rf"^(crates/|formats/|scripts/macos-link\.sh$|{RUST_CORE}|{CI_SELF})"
    ),
}


def matches_any(files, key):
    pat = PATTERNS[key]
    return any(pat.search(path) for path in files)


def compute(event, files):
    full = event != "pull_request"

    def want(key):
        return full or matches_any(files, key)

    linux = []
    if want("rust"):
        for shard in (1, 2):
            linux.append({
                "name": f"workspace ({shard}/2)",
                "parts": "workspace",
                "packages": "",
                "extra_args": f"--partition hash:{shard}/2",
                "workspaces": ".",
                "cache_key": "workspace",
                "free_disk": True,
                "skip_cocci": False,
                "madsim_seeds": 20,
                "madsim_searches": 0,
            })
        linux.append({
            "name": "clippy",
            "parts": "clippy",
            "packages": "",
            "extra_args": "",
            "workspaces": ".",
            "cache_key": "clippy",
            "free_disk": False,
            "skip_cocci": False,
            "madsim_seeds": 20,
            "madsim_searches": 0,
        })

    if full:
        linux.append({
            "name": "sim",
            "parts": "sim",
            "packages": "",
            "extra_args": "",
            "workspaces": ".",
            "cache_key": "sim",
            "free_disk": False,
            "skip_cocci": False,
            "madsim_seeds": 20,
            "madsim_searches": 0,
        })

    if want("madsim"):
        linux.append({
            "name": "madsim",
            "parts": "madsim",
            "packages": "",
            "extra_args": "",
            "workspaces": ". -> target/madsim",
            "cache_key": "madsim",
            "free_disk": True,
            "skip_cocci": False,
            "madsim_seeds": 200 if full else 20,
            "madsim_searches": 1 if full else 0,
        })

    if want("shuttle"):
        linux.append({
            "name": "shuttle",
            "parts": "shuttle",
            "packages": "",
            "extra_args": "",
            "workspaces": ".",
            "cache_key": "shuttle",
            "free_disk": False,
            "skip_cocci": False,
            "madsim_seeds": 20,
            "madsim_searches": 0,
        })

    # Always run scripts when scripts/rust/guest/cocci changed, or on full runs.
    if full or want("scripts") or want("rust") or want("cocci"):
        need_cocci = want("cocci")
        linux.append({
            "name": "scripts",
            "parts": "scripts",
            "packages": "coccinelle" if need_cocci else "",
            "extra_args": "",
            "workspaces": "",
            "cache_key": "",
            "free_disk": False,
            "skip_cocci": not need_cocci,
            "madsim_seeds": 20,
            "madsim_searches": 0,
        })

    if want("guest"):
        linux.append({
            "name": "guest",
            "parts": "guest",
            "packages": "xfsprogs",
            "extra_args": "",
            "workspaces": "guest/tests -> target",
            "cache_key": "guest",
            "free_disk": False,
            "skip_cocci": False,
            "madsim_seeds": 20,
            "madsim_searches": 0,
        })

    if want("go"):
        linux.append({
            "name": "go",
            "parts": "go",
            "packages": "musl-tools",
            "extra_args": "",
            "workspaces": ".",
            "cache_key": "go",
            "free_disk": False,
            "skip_cocci": False,
            "madsim_seeds": 20,
            "madsim_searches": 0,
        })

    if want("firecracker"):
        linux.append({
            "name": "firecracker",
            "parts": "firecracker",
            "packages": "libclang-dev",
            "extra_args": "",
            "workspaces": "",
            "cache_key": "firecracker",
            "free_disk": False,
            "skip_cocci": False,
            "madsim_seeds": 20,
            "madsim_searches": 0,
        })

    if want("worker"):
        linux.append({
            "name": "worker",
            "parts": "worker",
            "packages": "",
            "extra_args": "",
            "workspaces": ".",
            "cache_key": "worker",
            "free_disk": False,
            "skip_cocci": False,
            "madsim_seeds": 20,
            "madsim_searches": 0,
        })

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
    elif want("macos"):
        macos.append({
            "name": "unit",
            "parts": "unit",
            "workspaces": ".",
            "cache_key": "macos-workspace",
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
