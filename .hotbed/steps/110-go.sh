# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.
set -euo pipefail
# Go for go/ (the control API's Go client, go/generate.sh, and scripts/test.sh's go part), as its
# CI job has it: Go from go.dev's release, into the workspace, its modules downloaded. 1.26.11:
# go/generate.sh's buf needs 1.26.7 or later.
v=1.26.11
case $(uname -m) in x86_64) arch=amd64 ;; aarch64) arch=arm64 ;; *) echo "no go for $(uname -m)" >&2; exit 1 ;; esac
dir=$XDG_DATA_HOME/go$v-$arch
if [ ! -x "$dir/bin/go" ]; then
  rm -rf "$dir.part"
  mkdir -p "$dir.part"
  curl -sSfL "https://go.dev/dl/go$v.linux-$arch.tar.gz" | tar -xz -C "$dir.part" --strip-components=1
  rm -rf "$dir"
  mv "$dir.part" "$dir"
fi
mkdir -p "$HOTBED_BIN"
for tool in go gofmt; do ln -sf "$dir/bin/$tool" "$HOTBED_BIN/$tool"; done
cd go && GOTOOLCHAIN=local go mod download
go version
