# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

"""Shared Bazel macros for cladefs Rust targets."""

load("@rules_python//python:defs.bzl", "py_test")
load(
    "@rules_rust//rust:defs.bzl",
    "rust_binary",
    "rust_library",
    "rust_proc_macro",
    "rust_shared_library",
    "rust_test",
)
load("//tools/bazel:macos_sign.bzl", "macos_entitled_binary")

# Default test environment matching .cargo/config.toml so daemons started by tests
# leave zero memory headroom (board 5662) and use the test mutual-TLS credentials (board 8437).
CLADEFS_TEST_ENV = {
    "CLADEFSD_HEADROOM": "0",
    "CLADEFSD_PEER_TLS": "crates/cladefs/tests/peer-tls",
    # A call a confined process's allowlist refuses kills it in a test, rather than failing with
    # EPERM: every test running one checks its allowlist (crates/confine, board 17799).
    "CLADEFS_CONFINE_STRICT": "1",
}

# Maps @crates//:madsim-tokio to the `tokio` crate name for crates that use workspace tokio
# (see //tools/bazel:cargo_manifests.bzl).
MADSIM_TOKIO_ALIAS = {
    "@crates//:madsim-tokio": "tokio",
}

def with_madsim_tokio(base_aliases = None):
    merged = dict(MADSIM_TOKIO_ALIAS)
    if base_aliases:
        merged.update(base_aliases)
    return merged

_REWIND_PROBES_FLAGS = select({
    "//tools/bazel:rewind_cov_enabled": [
        "--cfg=rewind_cov",
    ],
    "//conditions:default": [],
})

_REWIND_SANCOV_FLAGS = select({
    "//tools/bazel:rewind_sancov_enabled": [
        "-Cpasses=sancov-module",
        "-Cllvm-args=-sanitizer-coverage-level=3",
        "-Cllvm-args=-sanitizer-coverage-inline-8bit-counters",
        "-Cllvm-args=-sanitizer-coverage-pc-table",
    ],
    "//conditions:default": [],
})

_FUZZ_CFG_FLAGS = select({
    "//tools/bazel:fuzz_enabled": [
        "--cfg=fuzz",
    ],
    "//conditions:default": [],
})

_FUZZ_SANCOV_FLAGS = select({
    # Structured MadSim schedules (`--config=madsim`) use 8-bit SanCov edge counters + protocol
    # `StateTrace` / `MaxFrontier` rather than raw byte-level CmpLog; omitting `trace-compares`
    # removes ~20% external comparison-hook overhead across Tokio/Tonic/MadSim/cladefs while
    # preserving 100% of edge coverage.
    "//tools/bazel:fuzz_with_madsim": [
        "--cfg=fuzz",
        "-Cpasses=sancov-module",
        "-Cllvm-args=-sanitizer-coverage-level=3",
        "-Cllvm-args=-sanitizer-coverage-inline-8bit-counters",
        "-Cllvm-args=-sanitizer-coverage-pc-table",
    ],
    # Non-madsim parser/wire fuzz targets (`--config=fuzz`) keep full CmpLog (`trace-compares`).
    "//tools/bazel:fuzz_without_madsim": [
        "--cfg=fuzz",
        "-Cpasses=sancov-module",
        "-Cllvm-args=-sanitizer-coverage-level=3",
        "-Cllvm-args=-sanitizer-coverage-inline-8bit-counters",
        "-Cllvm-args=-sanitizer-coverage-pc-table",
        "-Cllvm-args=-sanitizer-coverage-trace-compares",
    ],
    "//conditions:default": [],
})

# Link every Linux Rust target (glibc, static musl x86_64/aarch64, madsim, rewind, rewind-sancov)
# with the hermetic lld bundled inside Bazel's rules_rust toolchain (gcc-ld/ld.lld).
# Why lld everywhere on Linux (instead of GNU ld.bfd or mold):
#   - GNU ld.bfd is single-threaded and takes >60s and 2-3 GiB private RSS on large Rust links
#     (board 16820), OOM-killing constrained hosts.
#   - mold does not support SECTIONS linker scripts, which --config=rewind-sancov requires
#     (tools/bazel/rewind-cov.ld: `SECTIONS { ... } INSERT AFTER .data;`).
#   - lld is fast, supports both glibc and static musl cross-links (x86_64 and aarch64), supports
#     rewind-cov.ld and SHF_COMPRESSED zlib debug info (crates/cladefs/build.rs),
#     and ships hermetically inside @rules_rust (works on Linux x86_64/aarch64, REAPI workers,
#     and macOS -> Linux musl cross-builds without host lld).
# macOS targets stay on Apple ld.
LINUX_LLD_LINK_DEPS = select({
    "//tools/bazel:is_linux": ["//tools/bazel:rust_lld"],
    "//conditions:default": [],
})

_REWIND_COV_LIB_FLAGS = _REWIND_PROBES_FLAGS + _REWIND_SANCOV_FLAGS

_REWIND_COV_BIN_FLAGS = _REWIND_PROBES_FLAGS + _REWIND_SANCOV_FLAGS + select({
    "//tools/bazel:rewind_sancov_enabled": [
        "-Clink-arg=-Wl,-T,$(location //tools/bazel:rewind-cov.ld)",
    ],
    "//conditions:default": [],
})

_REWIND_COV_BIN_DATA = select({
    "//tools/bazel:rewind_sancov_enabled": ["//tools/bazel:rewind-cov.ld"],
    "//conditions:default": [],
})

_FUZZ_SANCOV_RT_DEP = select({
    "//tools/bazel:fuzz_enabled": ["//crates/fuzz_engine:sancov_rt"],
    "//conditions:default": [],
})

def cladefs_rust_library(
        name,
        edition = "2024",
        link_deps = None,
        rustc_env = None,
        rustc_flags = None,
        sancov = True,
        **kwargs):
    merged_rustc_env = {"CARGO_MANIFEST_DIR": native.package_name()}
    if rustc_env:
        merged_rustc_env.update(rustc_env)
    fuzz_flags = _FUZZ_SANCOV_FLAGS if sancov else _FUZZ_CFG_FLAGS
    cov_flags = _REWIND_COV_LIB_FLAGS + fuzz_flags
    merged_rustc_flags = (rustc_flags + cov_flags) if rustc_flags != None else cov_flags
    if sancov:
        if link_deps == None:
            merged_link_deps = _FUZZ_SANCOV_RT_DEP
        else:
            merged_link_deps = link_deps + _FUZZ_SANCOV_RT_DEP
        kwargs = dict(kwargs, link_deps = merged_link_deps)
    elif link_deps != None:
        kwargs = dict(kwargs, link_deps = link_deps)
    rust_library(
        name = name,
        edition = edition,
        rustc_env = merged_rustc_env,
        rustc_flags = merged_rustc_flags,
        **kwargs
    )

def cladefs_rust_proc_macro(
        name,
        edition = "2024",
        **kwargs):
    rust_proc_macro(
        name = name,
        edition = edition,
        **kwargs
    )

def cladefs_rust_binary(
        name,
        edition = "2024",
        rustc_env = None,
        rustc_flags = None,
        compile_data = None,
        link_deps = None,
        hvf_entitlement = False,
        tags = None,
        target_compatible_with = None,
        **kwargs):
    merged_rustc_env = {"CARGO_MANIFEST_DIR": native.package_name()}
    if rustc_env:
        merged_rustc_env.update(rustc_env)
    merged_rustc_flags = (rustc_flags + _REWIND_COV_BIN_FLAGS) if rustc_flags != None else _REWIND_COV_BIN_FLAGS
    merged_compile_data = (compile_data + _REWIND_COV_BIN_DATA) if compile_data != None else _REWIND_COV_BIN_DATA
    merged_link_deps = (link_deps + LINUX_LLD_LINK_DEPS) if link_deps != None else LINUX_LLD_LINK_DEPS
    if hvf_entitlement:
        unsigned_name = name + "_unsigned"
        signed_name = name + "_signed"
        internal_tags = list(tags) if tags else []
        if "manual" not in internal_tags:
            internal_tags.append("manual")
        rust_binary(
            name = unsigned_name,
            edition = edition,
            rustc_env = merged_rustc_env,
            rustc_flags = merged_rustc_flags,
            compile_data = merged_compile_data,
            link_deps = merged_link_deps,
            tags = internal_tags,
            target_compatible_with = target_compatible_with,
            **kwargs
        )
        macos_entitled_binary(
            name = signed_name,
            binary = ":" + unsigned_name,
            entitlements = "//crates/libmachine:hvf.entitlements",
            out_path = "signed/" + name,
            tags = internal_tags,
            target_compatible_with = ["@platforms//os:macos"],
        )
        native.alias(
            name = name,
            actual = select({
                "//tools/bazel:is_macos": ":" + signed_name,
                "//conditions:default": ":" + unsigned_name,
            }),
            tags = tags,
            target_compatible_with = target_compatible_with,
        )
        return
    extra = {}
    if tags != None:
        extra["tags"] = tags
    if target_compatible_with != None:
        extra["target_compatible_with"] = target_compatible_with
    rust_binary(
        name = name,
        edition = edition,
        rustc_env = merged_rustc_env,
        rustc_flags = merged_rustc_flags,
        compile_data = merged_compile_data,
        link_deps = merged_link_deps,
        **dict(kwargs, **extra)
    )

def cladefs_rust_shared_library(
        name,
        edition = "2024",
        rustc_env = None,
        rustc_flags = None,
        compile_data = None,
        link_deps = None,
        **kwargs):
    """A C shared library (`cdylib`), linked as cladefs's binaries are."""
    merged_rustc_env = {"CARGO_MANIFEST_DIR": native.package_name()}
    if rustc_env:
        merged_rustc_env.update(rustc_env)
    merged_rustc_flags = (rustc_flags + _REWIND_COV_BIN_FLAGS) if rustc_flags != None else _REWIND_COV_BIN_FLAGS
    merged_compile_data = (compile_data + _REWIND_COV_BIN_DATA) if compile_data != None else _REWIND_COV_BIN_DATA
    merged_link_deps = (link_deps + LINUX_LLD_LINK_DEPS) if link_deps != None else LINUX_LLD_LINK_DEPS
    rust_shared_library(
        name = name,
        edition = edition,
        rustc_env = merged_rustc_env,
        rustc_flags = merged_rustc_flags,
        compile_data = merged_compile_data,
        link_deps = merged_link_deps,
        **kwargs
    )

def cladefs_rust_test(
        name,
        edition = "2024",
        env = None,
        data = None,
        rustc_env = None,
        rustc_flags = None,
        link_deps = None,
        isolated = False,
        hvf_entitlement = False,
        args = None,
        shard_count = None,
        timeout = None,
        tags = None,
        target_compatible_with = None,
        **kwargs):
    merged_env = dict(CLADEFS_TEST_ENV)
    if env:
        merged_env.update(env)
    merged_data = list(data) if data else []
    if (
        "//crates/cladefs:peer_tls_testdata" not in merged_data and
        ":peer_tls_testdata" not in merged_data
    ):
        merged_data.append("//crates/cladefs:peer_tls_testdata")
    merged_rustc_env = {
        "CARGO_MANIFEST_DIR": native.package_name(),
        "CARGO_TARGET_TMPDIR": "/tmp",
    }
    if rustc_env:
        merged_rustc_env.update(rustc_env)
    merged_rustc_flags = (rustc_flags + _FUZZ_CFG_FLAGS) if rustc_flags != None else _FUZZ_CFG_FLAGS
    merged_link_deps = (link_deps + LINUX_LLD_LINK_DEPS) if link_deps != None else LINUX_LLD_LINK_DEPS

    if isolated or hvf_entitlement:
        raw_bin_name = name + ("_unsigned" if hvf_entitlement else "_bin")
        bin_name = name + "_bin"
        bin_tags = list(tags) if tags else []
        if "manual" not in bin_tags:
            bin_tags.append("manual")
        bin_kwargs = {}
        if args != None:
            bin_kwargs["args"] = args
        rust_test(
            name = raw_bin_name,
            edition = edition,
            env = merged_env,
            data = merged_data,
            rustc_env = merged_rustc_env,
            rustc_flags = merged_rustc_flags,
            link_deps = merged_link_deps,
            tags = bin_tags,
            target_compatible_with = target_compatible_with,
            **dict(kwargs, **bin_kwargs)
        )
        if hvf_entitlement:
            signed_name = name + "_signed"
            macos_entitled_binary(
                name = signed_name,
                binary = ":" + raw_bin_name,
                entitlements = "//crates/libmachine:hvf.entitlements",
                out_path = "signed/" + bin_name,
                tags = bin_tags,
                target_compatible_with = ["@platforms//os:macos"],
                testonly = True,
            )
            native.alias(
                name = bin_name,
                actual = select({
                    "//tools/bazel:is_macos": ":" + signed_name,
                    "//conditions:default": ":" + raw_bin_name,
                }),
                tags = bin_tags,
                target_compatible_with = target_compatible_with,
                testonly = True,
            )
        py_kwargs = {}
        if shard_count != None:
            py_kwargs["shard_count"] = shard_count
        if timeout != None:
            py_kwargs["timeout"] = timeout
        if tags != None:
            py_kwargs["tags"] = tags
        if target_compatible_with != None:
            py_kwargs["target_compatible_with"] = target_compatible_with
        py_env = dict(merged_env)
        pkg_name = native.package_name().split("/")[-1]
        bin_short = name[:-len("_test")] if name.endswith("_test") else name
        py_env["CLADEFS_TEST_PACKAGE"] = pkg_name
        py_env["CLADEFS_TEST_BINARY"] = bin_short
        py_env["CLADEFS_NEXTEST_TOML"] = "$(rootpath //:.config/nextest.toml)"
        py_test(
            name = name,
            srcs = ["//tools/bazel:run_isolated_rust_test.py"],
            main = "//tools/bazel:run_isolated_rust_test.py",
            args = ["$(rootpath :{})".format(bin_name)] + (list(args) if args else []),
            data = [":" + bin_name, "//:.config/nextest.toml"] + merged_data,
            env = py_env,
            **py_kwargs
        )
        return

    extra = {}
    if args != None:
        extra["args"] = args
    if shard_count != None:
        extra["shard_count"] = shard_count
    if timeout != None:
        extra["timeout"] = timeout
    if tags != None:
        extra["tags"] = tags
    if target_compatible_with != None:
        extra["target_compatible_with"] = target_compatible_with
    rust_test(
        name = name,
        edition = edition,
        env = merged_env,
        data = merged_data,
        rustc_env = merged_rustc_env,
        rustc_flags = merged_rustc_flags,
        link_deps = merged_link_deps,
        **dict(kwargs, **extra)
    )

def cladefs_rust_fuzz_test(
        name,
        deps = None,
        tags = None,
        args = None,
        rustc_flags = None,
        **kwargs):
    """A Bazel-native coverage-guided fuzz test backed by `//crates/fuzz_engine`.

    Runs fast seed replay + smoke mutations under ordinary `bazel test`, and full LLVM SanCov
    8-bit edge + CmpLog coverage-guided fuzzing under `bazel test --config=fuzz`.
    Defaults to `--test-threads=1` so multiple fuzz functions in one binary do not contend on
    process-wide SanCov counters, CmpLog, or `BoundedAlloc` heap limits.
    """
    if deps == None:
        merged_deps = ["//crates/fuzz_engine"]
    elif type(deps) == "list":
        merged_deps = list(deps)
        if "//crates/fuzz_engine" not in merged_deps and "//crates/fuzz_engine:fuzz_engine" not in merged_deps:
            merged_deps.append("//crates/fuzz_engine")
    else:
        merged_deps = deps + ["//crates/fuzz_engine"]
    merged_tags = list(tags) if tags else []
    if "fuzz" not in merged_tags:
        merged_tags.append("fuzz")
    merged_args = list(args) if args else []
    if "--test-threads=1" not in merged_args:
        merged_args.append("--test-threads=1")
    # libtest loses captured stderr when BoundedAlloc aborts. Let Bazel keep
    # the diagnostic in test.log even when the test never returns.
    if "--nocapture" not in merged_args:
        merged_args.append("--nocapture")
    cladefs_rust_test(
        name = name,
        deps = merged_deps,
        tags = merged_tags,
        args = merged_args,
        rustc_flags = rustc_flags,
        **kwargs
    )
