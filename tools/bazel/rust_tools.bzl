# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

"""Exposes Bazel's hermetic Rust toolchain binaries (cargo, rustc, rust-lld) to rules and tests."""

load("@rules_cc//cc/common:cc_common.bzl", "cc_common")
load("@rules_cc//cc/common:cc_info.bzl", "CcInfo")

def _rust_host_toolchain_files_impl(ctx):
    rust_tc = ctx.toolchains["@rules_rust//rust:toolchain_type"]
    cargo_tc = ctx.toolchains["@rules_rust//cargo:toolchain_type"]
    files = depset(
        direct = [cargo_tc.cargo, rust_tc.rustc],
        transitive = [rust_tc.all_files],
    )
    return [
        DefaultInfo(
            files = files,
            runfiles = ctx.runfiles(transitive_files = files),
        ),
        platform_common.TemplateVariableInfo({
            "HERMETIC_CARGO": cargo_tc.cargo.short_path,
            "HERMETIC_RUSTC": rust_tc.rustc.short_path,
        }),
    ]

rust_host_toolchain_files = rule(
    implementation = _rust_host_toolchain_files_impl,
    toolchains = [
        "@rules_rust//rust:toolchain_type",
        "@rules_rust//cargo:toolchain_type",
    ],
    doc = "Collects hermetic cargo, rustc, and sysroot files from the active rules_rust toolchains.",
)

def _rust_lld_link_dep_impl(ctx):
    rust_tc = ctx.toolchains["@rules_rust//rust:toolchain_type"]
    ld_lld = [
        f
        for f in rust_tc.all_files.to_list()
        if f.path.endswith("/gcc-ld/ld.lld")
    ]
    if not ld_lld:
        fail("rules_rust toolchain ({}) does not provide bin/gcc-ld/ld.lld".format(rust_tc.exec_triple))
    gcc_ld_dir = ld_lld[0].dirname
    linking_context = cc_common.create_linking_context(
        linker_inputs = depset([
            cc_common.create_linker_input(
                owner = ctx.label,
                user_link_flags = [
                    "-B" + gcc_ld_dir,
                    "-fuse-ld=lld",
                ],
                additional_inputs = rust_tc.all_files,
            ),
        ]),
    )
    return [CcInfo(linking_context = linking_context)]

rust_lld_link_dep = rule(
    implementation = _rust_lld_link_dep_impl,
    toolchains = ["@rules_rust//rust:toolchain_type"],
    doc = """Exposes the active rules_rust toolchain's hermetic gcc-ld/ld.lld to Linux C/C++ linker drivers (host glibc gcc/clang and toolchains_musl cross-GCC alike) via -B<gcc-ld> -fuse-ld=lld so every Linux binary, test, and cdylib links with LLD instead of GNU ld.bfd.""",
)
