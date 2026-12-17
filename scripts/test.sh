#!/usr/bin/env bash
# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

# Run clippy's rules (clippy.toml), the test suite, the simulation of the bucket's protocol, the concurrency
# tests under Shuttle and the models of memory orderings under loom, the scripts' tests
# (scripts/tests) and the mutant runners' checks, the Go client's (go/), the guest tests' own tests
# (guest/tests), and on Linux the VMM's own that cladefs adds to (vendor/firecracker): what CI runs,
# a part a job; on an arm64 Mac, libmachine's, its Firecracker-compatible VMM's and machined's with
# their guests on Hypervisor.framework (the part hvf). All Rust, Go, guest, Firecracker, macOS, and
# Cloudflare Worker parts build and run via Bazel.
# CLADEFS_TEST_PARTS names the parts to run, separated by spaces (default: all of clippy, workspace,
# sim, madsim, shuttle, scripts, go, and guest and firecracker on Linux, hvf and guest on an arm64
# Mac). The part unit, in no default, runs the workspace's unit tests alone, about a minute: the
# workspace part's tests minus the slow ones the unit profile leaves out (.config/nextest.toml). The
# part worker, in no default, builds the Cloudflare Worker collector (workers/cladefs-gc) for wasm32
# via Bazel (hermetic wasm-bindgen + Node/pnpm) and runs its checks, tests, and production bundle.
#
# The workspace part's ext4 disk imports need e2fsprogs 1.47.1 or later (with libarchive) installed
# in /usr/local/{sbin,bin} or /usr/sbin (Bazel tests use a hermetic PATH without custom user dirs),
# whose mke2fs reads the tar they stream it (`mke2fs -d -`; docs/operating.md, board 16112):
# on an older one they fail, refused with ENOTSUP. CI's runner builds one
# (.github/actions/e2fsprogs).
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"

# glibc's fatal errors (a heap found corrupted, a stack smashed) on standard error, which the tests
# keep, rather than the terminal they have none of: an abort said nothing else (TASK-100).
export LIBC_FATAL_STDERR_=1

parts="clippy workspace sim madsim shuttle scripts go"
[[ $(uname) != Linux ]] || parts+=" guest firecracker"
[[ $(uname -sm) != "Darwin arm64" ]] || parts+=" hvf guest"
parts=${CLADEFS_TEST_PARTS:-$parts}
part() { # name: whether CLADEFS_TEST_PARTS has it
    [[ " $parts " == *" $1 "* ]]
}
# Every part but the scripts' compiles, which a measurement (hotbed run --bench) refuses to (TASK-368).
source "$root/scripts/lib/measurement.sh"
read -ra listed <<< "$parts"
if [[ ${listed[*]} != scripts ]]; then
    measurement_refuses "scripts/test.sh's parts ${listed[*]}"
fi

# Compile the macOS cfg arms without running tests (boards 17473, 18660).
# The isolated and HVF wrappers in tools/bazel/rust.bzl hide manual Rust
# targets from //crates/... and the Clippy aspect doesn't check the wrappers.
if part macos-compile; then
    (
        cd "$root"
        if [[ $(uname -sm) != "Darwin arm64" ]]; then
            echo "macos-compile requires an Apple Silicon Mac" >&2
            exit 1
        fi
        # A plain query also finds Linux-only tests. Asking for them by
        # label makes Bazel reject the entire build on macOS (review 1366).
        wrapped=$(bazel cquery 'filter("(_bin|_unsigned)$", kind("rust_(test|binary) rule", //crates/...))' \
            --output=starlark \
            --starlark:expr='"" if "IncompatiblePlatformProvider" in providers(target) else "//%s:%s" % (target.label.package, target.label.name)' |
            grep -v '^$')
        # Don't let a changed wrapper convention silently drop the daemon's
        # ordinary or Shuttle tests, which both broke on macOS (board 17459).
        for daemon_test in cladefsd_test_bin cladefsd_shuttle_test_bin; do
            if ! grep -Fxq "//crates/cladefsd:$daemon_test" <<< "$wrapped"; then
                echo "macos-compile: missing $daemon_test" >&2
                exit 1
            fi
        done
        targets=()
        while IFS= read -r target; do
            targets+=("$target")
        done <<< "$wrapped"
        bazel build --keep_going --config=clippy-cladefs //crates/... "${targets[@]}"
    )
fi

# Clippy's rules the code keeps (clippy.toml) and rustfmt's (rustfmt.toml), run via Bazel's
# .rmeta-only clippy/rustfmt aspects (board 16820).
if part clippy; then
    clippy_part=${CLADEFS_CLIPPY_PART:-all}
    case "$clippy_part" in
        all|core|extra) ;;
        *) echo "scripts/test.sh: unknown CLADEFS_CLIPPY_PART=$clippy_part (expected all, core, or extra)" >&2; exit 2 ;;
    esac
    libmachine_targets=(
        //crates/libmachine/...
        //crates/libmachine-agent/...
        //crates/libmachine-firecracker/...
        //crates/machine_net/...
        //crates/machined/...
    )
    shuttle_loom_targets=(
        //crates/local_cell:local_cell_shuttle_lib_test
        //crates/local_cell:shuttle_test
        //crates/cladefs_core:cladefs_core_shuttle_test
        //crates/cladefsd:cladefsd_shuttle_test
        //crates/cladefs_core:cladefs_core_loom_test
        //crates/virtio_extent:virtio_extent_loom_test
    )
    if [[ $clippy_part == all ]]; then
        (
            cd "$root"
            bazel build --keep_going --config=rustfmt //crates/...
            # cladefs's own crates plus shuttle/loom targets in one --config=clippy-cladefs build
            # so Bazel reuses one Skyframe analysis pass and shared .rmeta artifacts (board 8607).
            bazel build --keep_going --config=clippy-cladefs -- \
                //crates/... \
                "${shuttle_loom_targets[@]}" \
                -//crates/libmachine/... -//crates/libmachine-agent/... \
                -//crates/libmachine-firecracker/... -//crates/machine_net/... -//crates/machined/...
            # libmachine's crates (doc-30) and machined's: all of clippy's default lints, including
            # the manual `*_unsigned` rust_test targets behind `hvf_entitlement` wrappers.
            bazel build --keep_going --config=clippy-strict "${libmachine_targets[@]}" \
                //crates/libmachine:libmachine_test_unsigned \
                //crates/libmachine-firecracker:libmachine_firecracker_test_unsigned \
                //crates/machined:machined_unit_test_unsigned
            # The madsim build's (doc-24, board 5652): .rmeta-only clippy under --cfg=madsim.
            bazel build --keep_going --config=madsim-clippy //:madsim_tests //:madsim_fuzz_tests
        )
    elif [[ $clippy_part == core ]]; then
        (
            cd "$root"
            bazel build --keep_going --config=rustfmt //crates/...
            bazel build --keep_going --config=clippy-cladefs -- \
                //crates/... \
                -//crates/libmachine/... -//crates/libmachine-agent/... \
                -//crates/libmachine-firecracker/... -//crates/machine_net/... -//crates/machined/...
        )
    elif [[ $clippy_part == extra ]]; then
        (
            cd "$root"
            bazel build --keep_going --config=clippy-cladefs "${shuttle_loom_targets[@]}"
            bazel build --keep_going --config=clippy-strict "${libmachine_targets[@]}" \
                //crates/libmachine:libmachine_test_unsigned \
                //crates/libmachine-firecracker:libmachine_firecracker_test_unsigned \
                //crates/machined:machined_unit_test_unsigned
            bazel build --keep_going --config=madsim-clippy //:madsim_tests //:madsim_fuzz_tests
        )
    fi
fi
# The simulation of bucket_cell's protocol over local_cell's extent stores (TASK-88): its profiles'
# soaks, and its rules' seed searches, each until a seed with the rule off finds what the rule
# prevents, up to 20,000. Its own part, built with --config=sim, optimized with a debug build's
# checks (TASK-188).
if part workspace; then
    source "$root/scripts/lib/bazel-test.sh"
    bazel_check_test_args "scripts/test.sh (workspace)" "$@"
    workspace_targets=(//crates/...)
    if [[ -n ${CLADEFS_WORKSPACE_TARGETS:-} ]]; then
        read -ra workspace_targets <<< "$CLADEFS_WORKSPACE_TARGETS"
    fi
    (cd "$root" && bazel test --keep_going --test_tag_filters=-madsim,-shuttle,-loom,-sim,-hvf -- "${workspace_targets[@]}")
fi
if part unit; then
    source "$root/scripts/lib/bazel-test.sh"
    bazel_check_test_args "scripts/test.sh (unit)" "$@"
    unit_targets=(//crates/...)
    if [[ -n ${CLADEFS_UNIT_TARGETS:-} ]]; then
        read -ra unit_targets <<< "$CLADEFS_UNIT_TARGETS"
    fi
    tag_filters="-madsim,-shuttle,-loom,-sim,-slow,-hvf"
    unit_bazel_args=(--test_env=CLADEFS_UNIT_PROFILE=1)
    if [[ ${CLADEFS_SKIP_FUSE:-0} == 1 ]]; then
        tag_filters+=",-fuse"
        unit_bazel_args+=(--test_env=CLADEFS_SKIP_FUSE=1)
    fi
    (
        cd "$root"
        selection=("--test_tag_filters=$tag_filters" -- "${unit_targets[@]}")
        if [[ ${HOTBED_CI:-} == true ]]; then
            # Keep rustc and linking out of the per-case deadline, including
            # on cold workers. Build only the tests this job will run.
            bazel build --keep_going --build_tests_only "${unit_bazel_args[@]}" "${selection[@]}"
            unit_bazel_args+=(--config=hotbed-unit)
        fi
        bazel test --keep_going "${unit_bazel_args[@]}" "${selection[@]}"
    )
fi
if part sim; then
    source "$root/scripts/lib/bazel-test.sh"
    bazel_check_test_args "scripts/test.sh (sim)" "$@"
    (cd "$root" && bazel test --keep_going --config=sim //crates/local_cell:local_cell_sim_test)
fi
# Bazel-native coverage-guided fuzzing (LLVM SanCov 8-bit counters + CmpLog on stable rustc).
if part fuzz; then
    source "$root/scripts/lib/bazel-test.sh"
    bazel_check_test_args "scripts/test.sh (fuzz)" "$@"
    fuzz_env_args=()
    for var in CLADEFS_FUZZ_SECS CLADEFS_FUZZ_ITERS CLADEFS_FUZZ_SEED CLADEFS_FUZZ_CORPUS_DIR CLADEFS_FUZZ_ARTIFACT_DIR; do
        if [[ -n ${!var:-} ]]; then
            fuzz_env_args+=(--test_env="$var=${!var}")
        fi
    done
    (
        cd "$root"
        bazel test --keep_going --config=fuzz \
            ${fuzz_env_args[@]+"${fuzz_env_args[@]}"} //:fuzz_tests
        bazel test --keep_going --config=madsim-fuzz \
            ${fuzz_env_args[@]+"${fuzz_env_args[@]}"} //:madsim_fuzz_tests
    )
fi
# The Cloudflare Worker collector (workers/cladefs-gc, board 14524): gc_wasm built for wasm32 via
# Bazel (hermetic wasm-bindgen at Cargo.lock's version), binding types generated, type-checked,
# linted and formatted (`check_test`), tested against Miniflare's R2 and wasm collector
# (`vitest_test`), and bundled (`dist`).
if part worker; then
    source "$root/scripts/lib/bazel-test.sh"
    bazel_check_test_args "scripts/test.sh (worker)" "$@"
    (
        cd "$root"
        bazel test --keep_going //:worker_tests
        bazel build //workers/cladefs-gc:dist
    )
fi
# The build under madsim, the daemon's deterministic simulation (doc-24, TASK-685.12): built via
# Bazel (--config=madsim: host glibc + lld on Linux, native on macOS) and run across seeds by
# scripts/madsim-seeds.py.
if part madsim; then
    # Each test over CLADEFS_MADSIM_SEEDS seeds, 20 unless said, from MADSIM_TEST_SEED's, 1 unless
    # said, after the regression seeds, those that once failed (crates/cladefs/tests/madsim-seeds,
    # TASK-685.8): each test in a process of its own, as what a simulation's hosts held in memory,
    # leaked as their node-local values are, stays in its process (their physical memory's mappings
    # and descriptors let go as each ends, board 2890). Every seed runs; failures of open bugs
    # (crates/cladefs/tests/madsim-known) are said as known, and any other fails the part
    # (scripts/madsim-seeds.py, board 2912). Then cold_base once, and each rule search, `*_needs_*`,
    # once (skipped when CLADEFS_MADSIM_SEARCHES=0, e.g. on PRs), its failure held to the same list
    # (board 16476). On macOS as on Linux.
    madsim_flags=()
    if [[ ${CLADEFS_MADSIM_SEARCHES:-1} == 0 ]]; then
        madsim_flags+=(--no-searches)
    fi
    if [[ -n ${CLADEFS_MADSIM_SHARD:-} ]]; then
        madsim_flags+=(--shard "$CLADEFS_MADSIM_SHARD")
    fi
    "$root/scripts/madsim-seeds.py" --first "${MADSIM_TEST_SEED:-1}" \
        --count "${CLADEFS_MADSIM_SEEDS:-20}" ${madsim_flags[@]+"${madsim_flags[@]}"} "$@"
fi
# The concurrency tests under Shuttle and loom (TASK-44, docs/memory-ordering.md, TASK-444.2):
# local_cell's 300-round concurrent crash integration suite (`shuttle_test`) runs under `--config=sim`
# (optimized with debug assertions and overflow checks), and the unit shuttle/loom suites run via
# `//:shuttle_loom_unit_tests`.
if part shuttle; then
    (
        cd "$root"
        bazel test --keep_going --config=sim //crates/local_cell:shuttle_test
        bazel test --keep_going //:shuttle_loom_unit_tests
    )
fi
# The scripts' own tests, and that each hand mutant's patch or edits apply as they are: one that
# stopped applying would test nothing.
if part scripts; then
    "$root/scripts/check-subsystem-verification.py"
    "$root/scripts/rust-rules.py"
    "$root/scripts/rust-rules.py" --mutants
    python3 - "$root/scripts/tests" "${CLADEFS_SKIP_COCCI:-0}" <<'PY'
import concurrent.futures, os, re, subprocess, sys, time
from pathlib import Path

tests_dir = Path(sys.argv[1])
skip_cocci = sys.argv[2] == "1"
files = sorted(
    p.name for p in tests_dir.glob("test_*.py")
    if not (skip_cocci and p.name == "test_cocci_guest.py")
)

def run_file(name):
    done = subprocess.run(
        [sys.executable, "-m", "unittest", "discover", "-s", str(tests_dir), "-p", name],
        capture_output=True, text=True,
    )
    output = done.stdout + done.stderr
    match = re.search(r"Ran (\d+) tests?", output)
    count = int(match.group(1)) if match else 0
    return name, count, done.returncode == 0, output

t0 = time.monotonic()
total_tests = 0
failed = []
workers = min(len(files), max(1, os.cpu_count() or 1))
with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
    for name, count, ok, output in pool.map(run_file, files):
        total_tests += count
        if not ok:
            failed.append((name, output))
elapsed = time.monotonic() - t0
for name, output in failed:
    sys.stderr.write(f"=== FAILED: {name} ===\n{output}\n")
sys.stderr.write(f"Ran {total_tests} tests across {len(files)} files in {elapsed:.3f}s\n")
if failed:
    sys.exit(1)
PY
    # What the tests leave out says why, and a why naming a task names one open (TASK-149.20).
    "$root/scripts/check-exclusions.py"
    # Each source file carries the license header its origin needs.
    "$root/scripts/license-headers.py"
    "$root/crates/cladefs/mutants.sh" --check
    "$root/crates/bucket_cell/mutants.sh" --check
    "$root/crates/extent_frame/mutants.sh" --check
    "$root/scripts/loom-mutants.sh" --check
    if [[ ${CLADEFS_SKIP_FIRECRACKER_LOCK:-0} != 1 ]]; then
        # Firecracker's lock as Cargo resolves it with cladefs's crates, which only Linux builds: a
        # dependency added to them went unnoticed on macOS (TASK-395).
        git -C "$root" submodule update --init vendor/firecracker
        "$root/scripts/firecracker-cargo.sh" --check
    fi
fi
# The Go client of the daemon's control API (TASK-219): its generated code as the .proto generates
# it, its formatting, and its Bazel tests (on Linux including daemon_test against Bazel-built
# //crates/cladefs:cladefsd).
if part go; then
    "$root/go/generate.sh" --check
    unformatted=$(gofmt -l "$root/go")
    [[ -z $unformatted ]] || { echo "not gofmt'd: $unformatted" >&2; exit 1; }
    if [[ $(uname) == Linux ]]; then
        (cd "$root" && bazel test --keep_going //go/cladefsd/v1:cladefsdv1_test //go/cladefsd/v1:cladefsdv1_fuzz_test //go/cladefsd/v1:daemon_test //go/cas/v1:casv1_fuzz_test //go/machined/v1:machinedv1_fuzz_test)
    else
        (cd "$root" && bazel test --keep_going //go/cladefsd/v1:cladefsdv1_test //go/cladefsd/v1:cladefsdv1_fuzz_test //go/cas/v1:casv1_fuzz_test //go/machined/v1:machinedv1_fuzz_test)
    fi
fi
# The guest tests' own tests, the host's half and the guest's: built and tested via Bazel on Linux
# (including cross-compiling test_cases for static x86_64 musl). Loop-mount tests (`#[ignore]`)
# run under root when EUID == 0 or CLADEFS_GUEST_SUDO=1 (keeping Bazel itself unprivileged so
# Bazel's cache never acquires root-owned files).
if part guest; then
    if [[ $(uname) == Linux ]]; then
        source "$root/scripts/lib/bazel-test.sh"
        (
            cd "$root"
            bazel build --config=musl-x86_64 //guest/tests/test_cases:test_cases_guest_test
            bazel test --keep_going \
                //guest/tests/test_cases:test_cases_host_test \
                //guest/tests/test_cases:test_cases_guest_test \
                //guest/tests/runner:runner_test \
                //guest/tests/guest-agent:guest_agent_test
            if (( EUID == 0 )) || [[ ${CLADEFS_GUEST_SUDO:-0} == 1 ]]; then
                sudo_flag=()
                if (( EUID != 0 )); then
                    sudo_flag=(--sudo)
                fi
                bazel_run_filtered_tests --ignored-only --allow-empty ${sudo_flag[@]+"${sudo_flag[@]}"} '.' \
                    //guest/tests/test_cases:test_cases_host_test \
                    //guest/tests/test_cases:test_cases_guest_test \
                    //guest/tests/runner:runner_test \
                    //guest/tests/guest-agent:guest_agent_test
            else
                echo "scripts/test.sh: the guest part's tests that loop-mount a filesystem need root, and are left out: run as root or with CLADEFS_GUEST_SUDO=1 to include them" >&2
            fi
        )
    else
        source "$root/scripts/lib/bazel-test.sh"
        bazel_check_test_args "scripts/test.sh (guest)" "$@"
        (
            cd "$root"
            bazel test --keep_going \
                //guest/tests/test_cases:test_cases_host_test \
                //guest/tests/runner:runner_test
        )
    fi
fi
# On an arm64 Mac, libmachine's, libmachine-firecracker's and machined's tests on
# Hypervisor.framework (board 13063), with
# cladefs's arm64 kernel and the test initramfs, which are Linux's to build:
# crates/libmachine/scripts/arm64-guest.sh builds them on hotbed and fetches them into
# target/arm64-guest. Niced, as the Mac is the user's (the one local build). A test that
# skipped itself, its guest missing, fails the part.
if part hvf; then
    source "$root/scripts/lib/bazel-test.sh"
    bazel_check_test_args "scripts/test.sh (hvf)" "$@"
    arm64_guest=${LIBMACHINE_GUEST_DIR:-$root/target/arm64-guest}
    [[ -f $arm64_guest/initramfs.cpio && -f ${CLADEFS_GUEST_KERNEL:-$arm64_guest/Image} ]] ||
        { echo "scripts/test.sh: no arm64 guest in $arm64_guest: run crates/libmachine/scripts/arm64-guest.sh" >&2; exit 1; }
    hvf_log=$(mktemp)
    (
        cd "$root"
        nice -n 19 bazel test --keep_going --nocache_test_results --test_output=all \
            --test_env=CLADEFS_ISOLATED_NOCAPTURE=1 \
            --test_env=CLADEFS_TEST_NICE=19 \
            --test_env="LIBMACHINE_GUEST_DIR=$arm64_guest" \
            --test_env="CLADEFS_GUEST_KERNEL=${CLADEFS_GUEST_KERNEL:-$arm64_guest/Image}" \
            //crates/libmachine/... //crates/libmachine-agent/... \
            //crates/libmachine-firecracker/... //crates/machined/...
    ) 2>&1 | tee "$hvf_log"
    if grep -q "skipping:" "$hvf_log"; then
        grep "skipping:" "$hvf_log" | sort | uniq -c >&2
        echo "scripts/test.sh: libmachine's or machined's tests above skipped themselves" >&2
        exit 1
    fi
    rm "$hvf_log"
fi
# The VMM's own tests that cladefs adds to, which no other suite reaches: its extent device's
# (TASK-79.102), its vCPUs' exits' (TASK-187) and the PCI transport's shared memory BAR's and device
# IDs' (TASK-267), on Linux alone, which the VMM builds for, with no KVM. With its cladefs feature, as
# cladefs builds it (scripts/firecracker-cargo.sh), and those its feature gates: the extent
# device's, its vCPUs' exits', its features pages' and its signal handlers'. Each extent test serves its cell from a daemon in its process, a host's:
# its cells in a bucket in memory, as of placement 1, which without
# CLADEFSD_BUCKET and CLADEFSD_TOKEN fails EIO opening it (TASK-220). userfaultfd-sys's
# bindgen needs libclang to build it.
if part firecracker; then
    source "$root/scripts/lib/bazel-test.sh"
    vmm_regex='(extent::|memory_backend::|vcpu::tests::(efaults_|test_exit_code_)|device::tests::test_features_|block::vhost_user::device::tests::|transport::mmio::tests::test_ack_features_by_page$|vsock::device::tests::(test_virtio_device|test_prepare_save_|test_kick_signals_)|vsock::csm::connection::tests::|vsock::unix::muxer::tests::|signal_handler::|persist::legacy_v12::|snapshot::tests::|transport::pci::device::tests::test_(shm_bar|pci_device_ids)$)'
    (
        cd "$root"
        bazel build //:firecracker_tests
        CLADEFSD_BUCKET=memory:///vmm CLADEFSD_TOKEN=1 \
            bazel_run_filtered_tests "$vmm_regex" //vendor:vmm_test
        # The jailer's /proc/misc parsing tests (no KVM or root needed).
        bazel_run_filtered_tests 'test_(parse_)?misc_dev_minor' //vendor:jailer_test
        # The API's parsing of the device's configuration, PUT /cladefs/{id} (TASK-503), and snapshots.
        bazel_run_filtered_tests '(request::(cladefs|snapshot)::|parsed_request::)' //vendor:firecracker_test
        # Where KVM is, as on the test host: PCI transport and device manager persistence tests
        # run sequentially (`--sequential`, sharing host resources such as tap device `hostname`).
        if [[ -w /dev/kvm ]]; then
            if [[ ${CLADEFS_FIRECRACKER_TESTS:-} == all ]]; then
                CLADEFSD_BUCKET=memory:///vmm CLADEFSD_TOKEN=1 \
                    bazel_run_filtered_tests --sequential '.' //vendor:vmm_test
            else
                # Exercise pmem slot teardown and restore address checks alongside PCI.
                kvm_regex='(transport::pci::|device_manager::(pci_mngr|persist)::|pmem::|builder::tests::test_(pmem_|restore_rejects_pmem))'
                tap=/sys/class/net/hostname/owner
                if (( EUID != 0 )) && ! [[ -r $tap && $(< "$tap") == "$EUID" ]]; then
                    kvm_regex='^(?!.*::test_device_manager_persistence$).*'"$kvm_regex"
                    echo "scripts/test.sh: the VMM's persistence tests open the tap device hostname, which needs root or one of this user's (ip tuntap add dev hostname mode tap user $(id -un)), and are left out" >&2
                fi
                bazel_run_filtered_tests --sequential "$kvm_regex" //vendor:vmm_test
            fi
        fi
    )
fi
