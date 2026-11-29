# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.
# hotbed: every-pull
cd vendor/firecracker
# vendor/firecracker/rust-toolchain.toml pins its own toolchain, profile minimal: clippy and
# rustfmt for scripts/firecracker-series-check.sh and firecracker-cargo.sh clippy (board 8499).
if [ -f rust-toolchain.toml ]; then rustup toolchain install && rustup component add clippy rustfmt; fi
