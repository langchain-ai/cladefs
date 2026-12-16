#!/usr/bin/env bash
# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

# Installs pinned Bazelisk v1.30.0 (verified by SHA-256), reusing the copy kept inside
# ~/.cache/bazelisk when its checksum matches so warm CI jobs make zero GitHub release downloads,
# and retrying transient HTTP/TLS failures on cold caches.
set -euo pipefail

version=v1.30.0
os="${CLADEFS_BAZELISK_OS:-$(uname -s | tr '[:upper:]' '[:lower:]')}"
raw_arch="${CLADEFS_BAZELISK_ARCH:-$(uname -m)}"
case "$raw_arch" in
  x86_64|amd64) arch=amd64 ;;
  aarch64|arm64) arch=arm64 ;;
  *) echo "unsupported arch: $raw_arch" >&2; exit 1 ;;
esac

if [[ -n ${CLADEFS_BAZELISK_SHA256:-} ]]; then
  expected="$CLADEFS_BAZELISK_SHA256"
else
  case "${os}-${arch}" in
    linux-amd64)  expected=a248ae2b2b62b5baebb748f6fba7203bff1a27e5d01b55399a8406744cb539e8 ;;
    linux-arm64)  expected=b2bcc040c213b44586b121bda6d983c35df121b917c3a7a66fb16f2fa0df1a4f ;;
    darwin-arm64) expected=555d2ff912ccd336d0060bdb5251ef2f62629c6f8fbadb59005a45d5625793ec ;;
    darwin-amd64) expected=a0e6468b0c6b812f782d8cbfb05824121f6980c0bd70aaa1774fb8272bb7b2ad ;;
    *) echo "unsupported platform: ${os}-${arch}" >&2; exit 1 ;;
  esac
fi

verify_sha256() {
  local file="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    echo "${expected}  ${file}" | sha256sum -c -
  else
    echo "${expected}  ${file}" | shasum -a 256 -c -
  fi
}

cache_dir="${CLADEFS_BAZELISK_CACHE_DIR:-$HOME/.cache/bazelisk}"
bin_dir="${CLADEFS_BAZELISK_BIN_DIR:-$HOME/.local/bin}"
cached_bin="${cache_dir}/bin/bazelisk-${version}-${os}-${arch}"

mkdir -p "${cache_dir}/bin" "$bin_dir"

if [[ -x "$cached_bin" ]] && verify_sha256 "$cached_bin" >/dev/null 2>&1; then
  install -m 0755 "$cached_bin" "$bin_dir/bazel"
elif [[ ! -x "$bin_dir/bazel" ]] || ! verify_sha256 "$bin_dir/bazel" >/dev/null 2>&1; then
  tmp=$(mktemp -d)
  trap 'rm -rf "$tmp"' EXIT
  url="${CLADEFS_BAZELISK_URL:-https://github.com/bazelbuild/bazelisk/releases/download/${version}/bazelisk-${os}-${arch}}"
  # Omit --retry-delay so curl uses exponential backoff (1, 2, 4, 8, 16, 32, 64s = 127s)
  # rather than a fixed short interval that exhausts retries during a ~60s GitHub 502/503/504 blip.
  curl -fsSL --retry 7 --retry-all-errors --retry-max-time 180 --connect-timeout 15 --max-time 120 \
    "$url" -o "$tmp/bazelisk"
  verify_sha256 "$tmp/bazelisk"
  install -m 0755 "$tmp/bazelisk" "$cached_bin"
  install -m 0755 "$cached_bin" "$bin_dir/bazel"
else
  install -m 0755 "$bin_dir/bazel" "$cached_bin"
fi

# Hotbed CI installs this binary ahead of step 150's wrapper. Reuse its
# output tree even on retries without the worker action cache (board 17873).
if [[ ${HOTBED_CI:-} == true && $OSTYPE == linux* ]]; then
  source "$(dirname "$0")/../../../.hotbed/build-resources.sh"
  # CI guests can each see the whole worker (board 18592). At 15 builds
  # on 48 cores and 167.5 GiB, each share is 3.2 cores and 11.2 GiB.
  # After 4 GiB heap and 2 GiB overhead, two 2 GiB actions fit.
  bazel_resources 2
  {
    echo "startup --host_jvm_args=-Xmx${heap_gib}g"
    echo "build --jobs=$jobs"
    if [[ -n ${XDG_CACHE_HOME:-} && -d $XDG_CACHE_HOME/bazel ]]; then
      echo "startup --output_user_root=$XDG_CACHE_HOME/bazel"
    fi
  } >> "$HOME/.bazelrc"

  # Later steps start new shells. Carry this shell's allowed CPUs into
  # every Bazel server they start, including after a shutdown.
  if (( jobs < ncpu )); then
    cpus=$(awk '/^Cpus_allowed_list:/ {print $2}' /proc/self/status)
    mv "$bin_dir/bazel" "$bin_dir/bazelisk"
    cat > "$bin_dir/bazel" <<EOF
#!/usr/bin/env bash
exec taskset -c "$cpus" "\${0%/*}/bazelisk" "\$@"
EOF
    chmod +x "$bin_dir/bazel"
  fi
fi

if [[ -n ${GITHUB_PATH:-} ]]; then
  echo "$bin_dir" >> "$GITHUB_PATH"
fi
