# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

"""Repository rule that downloads V8 14.3.127.18, its minimal third_party
headers/sources for @v8//:noicu/v8, and applies cladefs's memory64 DAX and
WasmJitPool patches."""

_V8_VERSION = "14.3.127.18"
_V8_URL = "https://github.com/v8/v8/archive/refs/tags/{}.tar.gz".format(_V8_VERSION)
_V8_SHA256 = "57f6e488ef7c396ef18af3eee2e6c3e60cb9dfcd88d6220a3ed256c3b36071ea"

# Exact commits from V8 14.3.127.18 DEPS (dragonbox, fp16, fast_float) and
# singleheader release for simdutf.
_DRAGONBOX_COMMIT = "6c7c925b571d54486b9ffae8d9d18a822801cbda"
_DRAGONBOX_URL = "https://github.com/jk-jeon/dragonbox/archive/{}.tar.gz".format(_DRAGONBOX_COMMIT)
_DRAGONBOX_SHA256 = "71f2ed97cf89cc6b05c0aefb349bd137f521eca4e27f0fe985b1a815a77889a6"

_FP16_COMMIT = "782eea126dc5c755827be751a099eb01826175cf"
_FP16_URL = "https://github.com/Maratyszcza/FP16/archive/{}.tar.gz".format(_FP16_COMMIT)
_FP16_SHA256 = "6ca2e8bdb337c80984a3fa2d4900e6957bba4f2a1c15e7a40cc74dce38040741"

_FAST_FLOAT_COMMIT = "cb1d42aaa1e14b09e1452cfdef373d051b8c02a4"
_FAST_FLOAT_URL = "https://github.com/fastfloat/fast_float/archive/{}.tar.gz".format(_FAST_FLOAT_COMMIT)
_FAST_FLOAT_SHA256 = "68faac8220af2d346bc76c71a6baad4a0e692640d9a595606a745219757fccdc"

_SIMDUTF_URL = "https://github.com/simdutf/simdutf/releases/download/v7.5.0/singleheader.zip"
_SIMDUTF_SHA256 = "9cd17adbd2fb5fbdc0716ddf525bdc1df0c12ab765bfce51aaa646f2dc3fa869"

_FAST_FLOAT_BUILD_BAZEL = """\
load("@rules_cc//cc:cc_library.bzl", "cc_library")

cc_library(
    name = "fast_float",
    hdrs = glob(["include/fast_float/*.h"]),
    strip_include_prefix = "include",
    visibility = ["//visibility:public"],
)
"""

def _v8_archive_impl(ctx):
    ctx.report_progress("Downloading V8 {}".format(_V8_VERSION))
    ctx.download_and_extract(
        url = _V8_URL,
        sha256 = _V8_SHA256,
        stripPrefix = "v8-" + _V8_VERSION,
    )

    ctx.report_progress("Populating V8 third_party dependencies")
    ctx.download_and_extract(
        url = _DRAGONBOX_URL,
        sha256 = _DRAGONBOX_SHA256,
        stripPrefix = "dragonbox-" + _DRAGONBOX_COMMIT,
        output = "third_party/dragonbox/src",
    )
    ctx.download_and_extract(
        url = _FP16_URL,
        sha256 = _FP16_SHA256,
        stripPrefix = "FP16-" + _FP16_COMMIT,
        output = "third_party/fp16/src",
    )
    ctx.download_and_extract(
        url = _FAST_FLOAT_URL,
        sha256 = _FAST_FLOAT_SHA256,
        stripPrefix = "fast_float-" + _FAST_FLOAT_COMMIT,
        output = "third_party/fast_float/src",
    )
    # Bazel 9 requires explicit rules_cc load for cc_library.
    ctx.file("third_party/fast_float/src/BUILD.bazel", _FAST_FLOAT_BUILD_BAZEL, executable = False)

    ctx.download_and_extract(
        url = _SIMDUTF_URL,
        sha256 = _SIMDUTF_SHA256,
        output = "third_party/simdutf",
    )

    # Remove unneeded -latomic (fails on systems without libatomic.so) and replace -Werror with
    # -Wno-invalid-offsetof so GCC 14+ builds V8 cleanly in both target and exec configurations.
    defs_path = ctx.path("bazel/defs.bzl")
    defs_src = ctx.read(defs_path)
    defs_new = defs_src.replace(
        '"-Wl,--no-as-needed -ldl -latomic -pthread"',
        '"-Wl,--no-as-needed -ldl -pthread"',
    ).replace(
        '"-Werror",',
        '"-Wno-invalid-offsetof",',
    )
    if defs_new != defs_src:
        ctx.file("bazel/defs.bzl", defs_new, executable = False)

    ctx.report_progress("Applying cladefs V8 DAX/JIT patches")
    for patch in ctx.attr.patches:
        ctx.patch(patch, strip = 1)

    # GCC 14 resolves unqualified `SetForNonWrapper<...>` / `SetForWrapper<...>` inside the
    # identically named member functions to the member instead of the namespace-scope template.
    wasm_obj_path = ctx.path("src/wasm/wasm-objects.cc")
    wasm_obj_src = ctx.read(wasm_obj_path)
    wasm_obj_new = wasm_obj_src.replace(
        "return SetForNonWrapper<",
        "return v8::internal::SetForNonWrapper<",
    ).replace(
        "return SetForWrapper<",
        "return v8::internal::SetForWrapper<",
    )
    if wasm_obj_new != wasm_obj_src:
        ctx.file("src/wasm/wasm-objects.cc", wasm_obj_new, executable = False)

    # Patch 0004 adds `jit_generation` to `UnpublishedWasmCode`; update the `#if DEBUG`
    # structured binding in `module-compiler.cc` so non-opt/debug builds also compile cleanly.
    mc_path = ctx.path("src/wasm/module-compiler.cc")
    mc_src = ctx.read(mc_path)
    mc_new = mc_src.replace(
        "for (const auto& [code, assumptions] : unpublished_code) {",
        "for (const auto& [code, assumptions, jit_generation] : unpublished_code) {",
    )
    if mc_new != mc_src:
        ctx.file("src/wasm/module-compiler.cc", mc_new, executable = False)

    return ctx.repo_metadata(reproducible = True)

v8_archive = repository_rule(
    implementation = _v8_archive_impl,
    attrs = {
        "patches": attr.label_list(allow_files = [".patch"]),
    },
)
