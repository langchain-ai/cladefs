# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.
set -euo pipefail
mkdir -p "$HOTBED_BIN"
arch="$(uname -m)"
if ! command -v cargo-nextest >/dev/null 2>&1; then
  curl -fsSL "https://github.com/nextest-rs/nextest/releases/download/cargo-nextest-0.9.152/cargo-nextest-0.9.152-${arch}-unknown-linux-gnu.tar.gz" | tar -xz -C "$HOTBED_BIN"
fi
if ! command -v cargo-mutants >/dev/null 2>&1; then
  if [ "$arch" = "x86_64" ]; then
    curl -fsSL "https://github.com/sourcefrog/cargo-mutants/releases/download/v27.1.0/cargo-mutants-x86_64-unknown-linux-gnu.tar.gz" | tar -xz -C "$HOTBED_BIN"
  else
    cargo install --locked --version 27.1.0 --root "$(dirname "$HOTBED_BIN")" cargo-mutants
  fi
fi
cargo nextest --version
cargo mutants --version
