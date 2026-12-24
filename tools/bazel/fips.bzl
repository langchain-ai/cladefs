# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

"""What a crate of cladefs's own takes of --config=fips (//tools/bazel:fips)."""

# The `fips` crate feature, under the flag alone.
FIPS_FEATURES = select({
    "//tools/bazel:fips_enabled": ["fips"],
    "//conditions:default": [],
})

def with_fips_aliases(aliases):
    """`aliases`, and under the flag aws-lc-fips-sys under aws-lc-sys's name, which a crate that
    calls aws-lc-sys itself (extent_keys) takes in its place (//tools/bazel:aws_lc_sys_lib)."""
    fips = dict(aliases)
    fips["@aws_lc_fips_crates//:aws-lc-fips-sys"] = "aws_lc_sys"
    return select({
        "//tools/bazel:fips_enabled": fips,
        "//conditions:default": aliases,
    })
