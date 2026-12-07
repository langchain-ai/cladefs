# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

"""Bazel tests running TLA+ model checking (tlx, through scripts/check-tla.sh) against specs/."""

load("@rules_shell//shell:sh_test.bzl", "sh_test")

# The cores each model's test reserves (Bazel's `cpu:N`) and its TLC workers take (TLA_WORKERS,
# which check-tla.sh caps at the cores it may run on): a host runs about as many models at once as
# it has this many cores for (board 16748). Bazel admits a test while 0.6 of its request is free,
# so models may overlap by up to that much, not each running on as many workers as all of them.
_WORKERS = 16

def _model(cfg):
    """A configuration's model name: specs/SPEC/[mutations/]NAME.cfg's NAME."""
    return cfg.rsplit("/", 1)[-1][:-len(".cfg")]

def tla_spec(spec):
    """A test per model of specs/<spec> and a suite of them all.

    Each model, its configuration specs/<spec>/NAME.cfg or specs/<spec>/mutations/NAME.cfg, is the
    test <spec>_NAME_tla_test (dashes in <spec> as underscores), with its own timeout: one spec's
    models run in sequence summed past any one test's (board 16748). The suite <spec>_tla_test
    runs them all. Each test's runfiles hold the spec and its own configuration only, so editing one
    model's configuration runs that model again, and editing the spec runs them all.

    Args:
      spec: the spec's directory under specs/.
    """
    prefix = spec.replace("-", "_")
    tla = native.glob([spec + "/**/*.tla"])
    tests = []
    for cfg in native.glob([spec + "/*.cfg", spec + "/mutations/*.cfg"]):
        name = "{}_{}_tla_test".format(prefix, _model(cfg))
        sh_test(
            name = name,
            srcs = ["//tools/bazel:run_tla.sh"],
            args = ["{}/{}".format(spec, _model(cfg))],
            data = tla + [
                cfg,
                "//scripts:check-tla.sh",
                "//scripts:lib/user-cache.sh",
            ],
            env = {"TLA_WORKERS": str(_WORKERS)},
            env_inherit = [
                "HOME",
                "XDG_CACHE_HOME",
                "CARGO_HOME",
                "RUSTUP_HOME",
                "PATH",
                "TLX",
                "TLX_SRC",
                "TLX_CACHE",
            ],
            local = True,
            tags = [
                "cpu:{}".format(_WORKERS),
                "manual",
                "tla",
            ],
            timeout = "long",
        )
        tests.append(":" + name)
    native.test_suite(
        name = prefix + "_tla_test",
        tags = ["manual"],
        tests = tests,
    )
