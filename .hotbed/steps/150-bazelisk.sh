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
# Install immutable defaults beside the launcher. Forks can have different
# memory and CPU limits from the base, so select the file at invocation.
install -m 0644 .hotbed/build-resources.sh "$HOTBED_BIN/build-resources.sh"
for jobs in 1 2; do
  cat > "$HOTBED_BIN/workspace-$jobs.bazelrc" <<EOF
startup --host_jvm_args=-Xmx2g
startup --host_jvm_args=-XX:ActiveProcessorCount=$jobs
build --jobs=$jobs
EOF
done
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
has_jobs=0
for arg in "$@"; do
  case "$arg" in
    --output_user_root|--output_user_root=*|--output_base|--output_base=*) has_root=1 ;;
    --jobs|--jobs=*|-j|-j[0-9]*) has_jobs=1 ;;
    --) break ;;
  esac
done
bin=${HOTBED_BIN:-/work/.hotbed/bin}
if [[ $OSTYPE == linux* && ${HOTBED_CI:-} != true && -z ${CLADEFS_BAZEL_RESOURCES_SET:-} ]]; then
  if (( has_jobs )); then
    # Explicit parallelism also opts out of CPU pinning. Keep the heap
    # default before caller startup flags so an explicit -Xmx wins.
    set -- --host_jvm_args=-Xmx2g "$@"
  else
    source "$bin/build-resources.sh"
    bazel_resources 2 workspace >&2
    # ActiveProcessorCount also makes Bazel restart a server that was
    # started with different affinity (including an explicit jobs override).
    set -- "--bazelrc=$bin/workspace-$jobs.bazelrc" "$@"
  fi
fi
if [ "$has_root" -eq 0 ]; then
  set -- "--output_user_root=${cache_root}" "$@"
fi
exec "$bin/bazelisk" "$@"
WRAPPER
chmod 0755 "$HOTBED_BIN/bazel"
if [ -f .bazelversion ]; then
  "$HOTBED_BIN/bazel" --version
fi
