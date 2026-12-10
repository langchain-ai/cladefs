# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

"""Allows static Linux musl test binaries to run on matching Linux execution platforms."""

def _musl_test_toolchain_impl(_ctx):
    return [platform_common.ToolchainInfo()]

musl_test_toolchain = rule(
    implementation = _musl_test_toolchain_impl,
)
