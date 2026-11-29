# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.
set -euo pipefail
# cargo-deny (MIT OR Apache-2.0), the dependency audit scripts/audit.sh runs (board 8605): its
# release binary, checked by the digest its release publishes.
mkdir -p "$HOTBED_BIN"
v=0.22.0
case "$(uname -m)" in
  x86_64) arch=x86_64 sum=98c56e6a408bfa5c3c60744b6015aaa6aa08f743fdeb88386d06fca035bb1786 ;;
  aarch64) arch=aarch64 sum=4818d44cdcac285776336504fca722493ab634d3377b94a462e98aad3f41484a ;;
esac
if ! cargo-deny --version 2>/dev/null | grep -q " $v\$"; then
  dir=$(mktemp -d)
  name=cargo-deny-$v-$arch-unknown-linux-musl
  curl -fsSL -o "$dir/$name.tar.gz" "https://github.com/EmbarkStudios/cargo-deny/releases/download/$v/$name.tar.gz"
  echo "$sum  $dir/$name.tar.gz" | sha256sum -c -
  tar -xzf "$dir/$name.tar.gz" -C "$dir"
  install -m 0755 "$dir/$name/cargo-deny" "$HOTBED_BIN/cargo-deny"
  rm -r "$dir"
fi
cargo-deny --version
