# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.
# hotbed: every-pull
set -euo pipefail
if [ ! -f MODULE.bazel ]; then exit 0; fi
git submodule update --init vendor/firecracker vendor/sashiko
source .hotbed/build-resources.sh
bazel_resources
export CARGO_BAZEL_ISOLATED="${CARGO_BAZEL_ISOLATED:-false}"
export CARGO_BAZEL_TIMEOUT="${CARGO_BAZEL_TIMEOUT:-1800}"

# Start once, even on a cold VM where the first JVM can take over 120s.
# Keep the wrapper's persistent output root and let Bazel validate every
# pull, including the commit embedded in cladefs_core.
bazel_cmd=(bazel --local_startup_timeout_secs=300 "--host_jvm_args=-Xmx${heap_gib}g")
trap '"${bazel_cmd[@]}" shutdown' EXIT

# Fetch one go_repository to build Gazelle's tools before Rust repositories
# compete for I/O outside --jobs (board 17781). Fetch by repo so protobuf
# toolchains and the client graph wait for the grouped build (board 17981).
"${bazel_cmd[@]}" fetch --jobs="$jobs" --repo=@org_golang_google_grpc
"${bazel_cmd[@]}" build --jobs="$jobs" \
  //vendor:sashiko_opt \
  //:release_bins \
  //crates/... \
  //go/... \
  //guest/tests/... \
  //scripts/tests:all
# Exercise the optimized Stateright model checker on the smallest model.
"${bazel_cmd[@]}" test --jobs="$jobs" //crates/spec_models:placed_parts_spec_test
"${bazel_cmd[@]}" build --jobs="$jobs" --config=madsim //:madsim_tests
"${bazel_cmd[@]}" build --jobs="$jobs" --config=sim \
  //crates/local_cell:shuttle_test \
  //crates/local_cell:local_cell_sim_test
