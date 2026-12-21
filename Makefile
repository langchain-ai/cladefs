# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

# Checks of the repo beyond its tests (scripts/test.sh runs those).

.PHONY: check-license-headers fix-license-headers check-specs build-musl

# Each source file carries the license header its origin needs: Fuchsia's copyright, and any
# other its Fuchsia sources carry, on what was copied or adapted from Fuchsia, cladefs's on its own
# code, under the license of what it comes from (scripts/license-headers.py). Reads the Fuchsia
# checkout ($FUCHSIA, by default ~/src/fuchsia).
check-license-headers:
	scripts/license-headers.py

# Adds the headers missing.
fix-license-headers:
	scripts/license-headers.py --fix

# Model-checks the Stateright protocol models (crates/spec_models/), their rule-removal mutations,
# reachability witnesses, and liveness properties.
check-specs:
	bazel test //crates/spec_models:all_specs

# Builds fully static musl release binaries (cladefsd, cladefsctl, cladefs-gc)
# for the host's Linux architecture (or TARGET=x86_64-unknown-linux-musl / aarch64-unknown-linux-musl).
build-musl:
	scripts/build-musl.sh $(if $(TARGET),--target $(TARGET),) $(if $(OUT),--out $(OUT),)
