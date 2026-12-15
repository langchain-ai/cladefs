# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.
set -euo pipefail
mkdir -p "$HOTBED_BIN"
case "$(uname -m)" in
  x86_64) arch=amd64 ;;
  aarch64|arm64) arch=arm64 ;;
  *) echo "unsupported arch: $(uname -m)" >&2; exit 1 ;;
esac
version=v1.30.0
if [ ! -x "$HOTBED_BIN/bazelisk" ] || ! "$HOTBED_BIN/bazelisk" --version >/dev/null 2>&1; then
  tmp="$(mktemp -d)"
  trap 'rm -rf "$tmp"' EXIT
  curl -fsSL --retry 7 --retry-all-errors --retry-max-time 180 --connect-timeout 15 --max-time 120 \
    "https://github.com/bazelbuild/bazelisk/releases/download/${version}/bazelisk-linux-${arch}" -o "$tmp/bazelisk"
  curl -fsSL --retry 7 --retry-all-errors --retry-max-time 180 --connect-timeout 15 --max-time 120 \
    "https://github.com/bazelbuild/bazelisk/releases/download/${version}/bazelisk-linux-${arch}.sha256" -o "$tmp/bazelisk.sha256"
  expected="$(awk '{print $1}' "$tmp/bazelisk.sha256")"
  echo "${expected}  $tmp/bazelisk" | sha256sum -c -
  install -m 0755 "$tmp/bazelisk" "$HOTBED_BIN/bazelisk"
fi
# Route Bazel's output_user_root into $XDG_CACHE_HOME/bazel (inside /work) so warm base builds
# and caches persist across forked hotbed workspaces without touching the repo tree.
rm -f "$HOTBED_BIN/bazel"
cat > "$HOTBED_BIN/bazel" <<'WRAPPER'
#!/usr/bin/env bash
set -euo pipefail
cache_root="${XDG_CACHE_HOME:-/work/.hotbed/cache}/bazel"
mkdir -p "$cache_root"
# Reuse Hotbed's persistent $CARGO_HOME (/work/.hotbed/cargo) during rules_rust's cargo-bazel
# splice instead of creating a fresh empty .cargo_home inside modextwd (which re-downloads and
# unpacks ~800 MiB of crates on every Cargo.lock/manifest edit and timed out on mac arm64 VMs;
# board 17067).
export CARGO_BAZEL_ISOLATED="${CARGO_BAZEL_ISOLATED:-false}"
export CARGO_BAZEL_TIMEOUT="${CARGO_BAZEL_TIMEOUT:-1800}"
if [ "$#" -eq 0 ] || [ "$1" = "--version" ] || [ "$1" = "-v" ] || [ "$1" = "--help" ] || [ "$1" = "-h" ]; then
  exec "${HOTBED_BIN:-/work/.hotbed/bin}/bazelisk" "$@"
fi
# Share step 110's module downloads and keep compiled Go packages across
# Gazelle repository regeneration, including builds in forked workspaces.
export GO_REPOSITORY_USE_HOST_CACHE=1
has_root=0
for arg in "$@"; do
  case "$arg" in
    --output_user_root|--output_user_root=*|--output_base|--output_base=*) has_root=1; break ;;
    --) break ;;
  esac
done
if [ "$has_root" -eq 0 ]; then
  exec "${HOTBED_BIN:-/work/.hotbed/bin}/bazelisk" "--output_user_root=${cache_root}" "$@"
fi
exec "${HOTBED_BIN:-/work/.hotbed/bin}/bazelisk" "$@"
WRAPPER
chmod 0755 "$HOTBED_BIN/bazel"
if [ -f .bazelversion ]; then
  "$HOTBED_BIN/bazel" --version
fi
