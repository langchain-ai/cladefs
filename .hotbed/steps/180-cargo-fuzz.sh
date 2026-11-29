# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.
set -euo pipefail
# cargo-fuzz (MIT OR Apache-2.0), for crates/fxfs/fuzz's libFuzzer targets on nightly.
mkdir -p "$HOTBED_BIN"
if ! command -v cargo-fuzz >/dev/null 2>&1; then
  cargo install --locked --version 0.12.0 --root "$(dirname "$HOTBED_BIN")" cargo-fuzz
fi
cargo fuzz --version
