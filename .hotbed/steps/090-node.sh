# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.
set -euo pipefail
# Node and pnpm for guide/ (its package.json: node >=24, its packageManager's pnpm), as its CI job
# has them: Node from nodejs.org's release, pnpm by corepack, into the workspace.
v=24.22.3
case $(uname -m) in x86_64) arch=x64 ;; aarch64) arch=arm64 ;; *) echo "no node for $(uname -m)" >&2; exit 1 ;; esac
dir=$XDG_DATA_HOME/node-v$v-$arch
if [ ! -x "$dir/bin/node" ]; then
  mkdir -p "$dir.part"
  curl -sSfL "https://nodejs.org/dist/v$v/node-v$v-linux-$arch.tar.xz" | tar -xJ -C "$dir.part" --strip-components=1
  rm -rf "$dir"
  mv "$dir.part" "$dir"
fi
mkdir -p "$HOTBED_BIN"
for tool in node npm npx corepack; do ln -sf "$dir/bin/$tool" "$HOTBED_BIN/$tool"; done
COREPACK_ENABLE_DOWNLOAD_PROMPT=0 corepack enable --install-directory "$HOTBED_BIN" pnpm
cd guide && COREPACK_ENABLE_DOWNLOAD_PROMPT=0 pnpm --version
node --version
