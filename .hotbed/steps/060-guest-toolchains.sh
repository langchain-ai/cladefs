# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.
rustup target add "$(uname -m)-unknown-linux-musl" && case "$(uname -m)" in x86_64) gt=x86_64-unknown-none ;; aarch64) gt=aarch64-unknown-none-softfloat ;; esac && rustup toolchain install --no-self-update nightly-2026-10-12 --profile minimal -c rust-src -t "$gt"
