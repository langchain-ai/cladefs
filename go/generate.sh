#!/usr/bin/env bash
# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

# Generate the Go packages cladefsdv1 (go/cladefsd/v1) from the extent daemon's .proto
# (crates/cladefs_proto/proto/cladefs/cladefsd/v1/cladefsd.proto, TASK-219) and machinedv1 (go/machined/v1)
# from machined's (crates/machined/proto/machined/v1/machined.proto, board 13467), as buf.gen.yaml
# says: into go/, or with --check, into a scratch directory, failing if what is checked in differs
# from it. machined's .proto is linted first (crates/machined/proto/buf.yaml).
#
#   go/generate.sh [--check]
#
# buf compiles the .proto, in Go, as protox does for the Rust side: no protoc, whose version
# would be in every generated file. Its version is pinned by go/buf.sh; the generators' by go.mod;
# and GOTOOLCHAIN is pinned here so `protoc-gen-go`'s `go/format.Source` formats doc-comment lists
# identically across hosts with different installed Go versions (board 16464).
set -euo pipefail

export GOTOOLCHAIN=go1.27.4

dir=$(cd "$(dirname "$0")" && pwd)
cd "$dir"

"$dir/buf.sh" lint ../crates/machined/proto
case ${1:-} in
"")
    "$dir/buf.sh" generate
    ;;
--check)
    scratch=$(mktemp -d)
    trap 'rm -r "$scratch"' EXIT
    "$dir/buf.sh" generate --output "$scratch"
    # Every generated file checked in as generated, and none checked in that nothing generates.
    status=0
    for generated in $(cd "$scratch" && find . -name '*.pb.go'); do
        diff -u "$generated" "$scratch/$generated" || status=1
    done
    for checked_in in $(find . -name '*.pb.go'); do
        [[ -e $scratch/$checked_in ]] || { echo "$checked_in: generated from no .proto" >&2; status=1; }
    done
    [[ $status == 0 ]] || echo "go/: generated code out of date with the .proto: run go/generate.sh" >&2
    exit "$status"
    ;;
*)
    echo "usage: $0 [--check]" >&2
    exit 2
    ;;
esac
