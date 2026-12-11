# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

"""Hermetic wasm32-unknown-unknown + wasm-bindgen (--target web) Bazel rule."""

def _wasm32_opt_transition_impl(_settings, _attr):
    return {
        "//command_line_option:compilation_mode": "opt",
        "//command_line_option:platforms": "@rules_rust//rust/platform:wasm32",
        # Match Cargo.toml [profile.release] overflow-checks = true (board 8597) and override any
        # caller-supplied extra_rustc_flags (e.g. -Cpanic=unwind from --config=release).
        "@rules_rust//rust/settings:extra_rustc_flags": [
            "-Coverflow-checks=yes",
        ],
        "@rules_rust//rust/settings:per_crate_rustc_flag": [],
        "//tools/bazel:failpoints": False,
        "//tools/bazel:madsim": False,
    }

_wasm32_opt_transition = transition(
    implementation = _wasm32_opt_transition_impl,
    inputs = [],
    outputs = [
        "//command_line_option:compilation_mode",
        "//command_line_option:platforms",
        "@rules_rust//rust/settings:extra_rustc_flags",
        "@rules_rust//rust/settings:per_crate_rustc_flag",
        "//tools/bazel:failpoints",
        "//tools/bazel:madsim",
    ],
)

def _rust_wasm_bindgen_web_impl(ctx):
    wasm_target = ctx.attr.wasm[0]
    wasm_files = [f for f in wasm_target[DefaultInfo].files.to_list() if f.extension == "wasm"]
    if len(wasm_files) != 1:
        fail("expected exactly one .wasm output from {}, got {}".format(wasm_target.label, wasm_files))
    wasm_in = wasm_files[0]

    out_prefix = ctx.attr.out_dir
    stem = ctx.attr.crate_name
    outs = [
        ctx.actions.declare_file("{}/{}.js".format(out_prefix, stem)),
        ctx.actions.declare_file("{}/{}.d.ts".format(out_prefix, stem)),
        ctx.actions.declare_file("{}/{}_bg.wasm".format(out_prefix, stem)),
        ctx.actions.declare_file("{}/{}_bg.wasm.d.ts".format(out_prefix, stem)),
    ]
    out_dir_path = outs[0].dirname

    args = ctx.actions.args()
    args.add("--target", "web")
    args.add("--out-name", stem)
    args.add("--out-dir", out_dir_path)
    args.add(wasm_in)

    ctx.actions.run(
        executable = ctx.executable._wasm_bindgen,
        arguments = [args],
        inputs = [wasm_in],
        outputs = outs,
        mnemonic = "WasmBindgen",
        progress_message = "Running wasm-bindgen (--target web) on %{input}",
    )

    return [DefaultInfo(files = depset(outs))]

rust_wasm_bindgen_web = rule(
    implementation = _rust_wasm_bindgen_web_impl,
    attrs = {
        "crate_name": attr.string(
            mandatory = True,
            doc = "Output filename stem (matches Cargo crate name, e.g. gc_wasm).",
        ),
        "out_dir": attr.string(
            default = "src/wasm",
            doc = "Package-relative directory under bazel-bin where wasm-bindgen writes its outputs.",
        ),
        "wasm": attr.label(
            cfg = _wasm32_opt_transition,
            mandatory = True,
            doc = "Rust wasm32 cdylib target to build in opt mode and bind with wasm-bindgen.",
        ),
        "_wasm_bindgen": attr.label(
            cfg = "exec",
            default = Label("@wasm_bindgen_crates//:wasm-bindgen-cli__wasm-bindgen"),
            executable = True,
        ),
    },
    doc = "Compiles a Rust crate to optimized wasm32-unknown-unknown and runs hermetic wasm-bindgen --target web.",
)
