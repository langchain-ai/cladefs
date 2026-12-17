# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

"""Native Bazel rules for building tlx optimized and running TLA+ model checking against specs/."""

load("@rules_shell//shell:sh_test.bzl", "sh_test")

def _opt_transition_impl(_settings, _attr):
    return {"//command_line_option:compilation_mode": "opt"}

_opt_transition = transition(
    implementation = _opt_transition_impl,
    inputs = [],
    outputs = ["//command_line_option:compilation_mode"],
)

def _opt_binary_impl(ctx):
    # A transition on an attr produces a list of targets (len 1 for a single-output transition).
    target = ctx.attr.src[0]
    exe = target[DefaultInfo].files_to_run.executable
    out = ctx.actions.declare_file(ctx.label.name)
    ctx.actions.symlink(
        output = out,
        target_file = exe,
        is_executable = True,
    )
    runfiles = ctx.runfiles(files = [out]).merge(target[DefaultInfo].default_runfiles)
    return [
        DefaultInfo(
            files = depset([out]),
            executable = out,
            runfiles = runfiles,
        ),
    ]

opt_binary = rule(
    implementation = _opt_binary_impl,
    executable = True,
    attrs = {
        "src": attr.label(
            mandatory = True,
            executable = True,
            cfg = _opt_transition,
        ),
        "_allowlist_function_transition": attr.label(
            default = "@bazel_tools//tools/allowlists/function_transition_allowlist",
        ),
    },
    doc = """Wraps an executable target with a compilation_mode=opt transition so the binary and all of its transitive dependencies (Rust + C/C++) always compile optimized even in fastbuild test invocations.""",
)

def tla_spec_test(
        name,
        spec_dir,
        srcs,
        models = None,
        tags = None,
        timeout = "long"):
    """Runs scripts/check-tla.sh using Bazel-built optimized tlx (or $TLX if set)."""
    if models:
        spec_args = models
    else:
        # Derive SPEC/NAME model arguments from every .cfg in srcs (excluding deep models).
        spec_args = []
        for s in srcs:
            if s.endswith(".cfg"):
                base = s.rsplit("/", 1)[-1][:-4]
                spec_args.append("{}/{}".format(spec_dir, base))
    sh_test(
        name = name,
        srcs = ["//tools/bazel:run_tla.sh"],
        args = spec_args,
        data = srcs + [
            "//scripts:check-tla.sh",
            "//scripts:tla-budget.py",
            "//scripts:lib/user-cache.sh",
            "//vendor:tlx_opt",
        ],
        env = {
            "TLX_BIN": "$(rootpath //vendor:tlx_opt)",
        },
        env_inherit = [
            "HOME",
            "HOTBED_MEMORY_BYTES",
            "XDG_CACHE_HOME",
            "PATH",
            "TLX",
            "TLX_SRC",
            "TLX_CACHE",
        ],
        local = True,
        tags = (tags or []) + ["tla"],
        timeout = timeout,
    )
