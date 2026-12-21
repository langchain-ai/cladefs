# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.
set -euo pipefail
if [[ $OSTYPE != linux* ]] || [ ! -f MODULE.bazel ]; then exit 0; fi
git submodule update --init gpl/unkernel gpl/wabt
source .hotbed/build-resources.sh
bazel_resources
export CARGO_BAZEL_ISOLATED="${CARGO_BAZEL_ISOLATED:-false}"
export CARGO_BAZEL_TIMEOUT="${CARGO_BAZEL_TIMEOUT:-1800}"

# Pre-build unkernel's patched LLVM wasm-ld (~22 min cold) and patched wasm2c so
# fresh workspaces start with both tools warm in Bazel's persistent cache.
bazel_cmd=(bazel --local_startup_timeout_secs=300 "--host_jvm_args=-Xmx${heap_gib}g")
trap '"${bazel_cmd[@]}" shutdown' EXIT
"${bazel_cmd[@]}" build --jobs="$jobs" \
  //gpl:unkernel_wasm_ld \
  //gpl:wasm2c
