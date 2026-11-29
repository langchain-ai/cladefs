# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.
# hotbed: every-pull
# The Rust rust-toolchain.toml pins (board 8603), installed before anything builds with it.
if [ -f rust-toolchain.toml ]; then rustup toolchain install; fi
