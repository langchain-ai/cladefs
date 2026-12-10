#!/usr/bin/env bash
# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

# Run the cells' tests against Azurite, Azure Blob Storage's emulator
# (github.com/Azure/Azurite, MIT), on this machine (TASK-46): start it in a
# container (docker, or podman: scripts/lib/containers.sh), create a container of
# blobs with a request signed with the emulator's well-known key, run the Azure
# tests (ignored in the workspace's run), and stop it. CI's object-stores job runs
# it (TASK-149.20).
#
# CLADEFS_AZURITE_IMAGE names its image (by default Microsoft's,
# mcr.microsoft.com/azure-storage/azurite, at the version tested).
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
source "$root/scripts/lib/bazel-test.sh"
bazel_check_test_args "$0" "$@"
image="${CLADEFS_AZURITE_IMAGE:-mcr.microsoft.com/azure-storage/azurite:3.37.0}"
source "$root/scripts/lib/containers.sh"
engine="$(container_engine)"

# On the emulator's own port, which clients configured for the emulator reach (object_store's
# AZURE_STORAGE_USE_EMULATOR names no other).
port=10000
# With CLADEFS_AZURITE_DEBUG naming a directory, Azurite's debug log, of every request, goes there.
debug=()
if [[ -n ${CLADEFS_AZURITE_DEBUG:-} ]]; then
    debug=(-v "$CLADEFS_AZURITE_DEBUG:/debug")
fi
# Ready once it listens, inside the container, which it does once it has started, as its log says
# (TASK-239: a probe from here, which the engine's port forwarding answers before Azurite does,
# retried all errors into /dev/null, and curl's truncation of it failed, exiting 23).
server="$(healthy_container "$engine" 'nc -z 127.0.0.1 10000' \
    -p "127.0.0.1:$port:10000" ${debug[@]+"${debug[@]}"} "$image" \
    azurite-blob --blobHost 0.0.0.0 --blobPort 10000 --loose \
    ${CLADEFS_AZURITE_DEBUG:+--debug /debug/azurite.log})"
trap '"$engine" stop "$server" >/dev/null' EXIT

# The emulator's account, whose key is public, and its endpoint.
account=devstoreaccount1
key='Eby8vdM02xNOcqFlqUwJPLlmEtlCDXJ1OUzFT50uSRZ6IFsuFq2UVErCz4I6tq/K1SZFPTOtr/KBHBeksoGMGw=='
endpoint="http://127.0.0.1:$port/$account"
export AZURE_STORAGE_USE_EMULATOR=true AZURE_STORAGE_ACCOUNT_NAME="$account"
export AZURE_STORAGE_ACCOUNT_KEY="$key"

# The container, made with a request signed as Shared Key authorization signs it.
container=cladefs
date="$(LC_ALL=C date -u '+%a, %d %b %Y %H:%M:%S GMT')"
version=2021-08-06
string="PUT\n\n\n\n\n\n\n\n\n\n\n\nx-ms-date:$date\nx-ms-version:$version\n/$account/$account/$container\nrestype:container"
hex_key="$(printf '%s' "$key" | base64 -d | od -An -vtx1 | tr -d ' \n')"
signature="$(printf '%b' "$string" | openssl dgst -sha256 -mac HMAC -macopt "hexkey:$hex_key" -binary | base64)"
curl -fsS -X PUT -H "x-ms-date: $date" -H "x-ms-version: $version" -H 'Content-Length: 0' \
    -H "Authorization: SharedKey $account:$signature" "$endpoint/$container?restype=container"

(
    cd "$root"
    CLADEFS_AZURE_URL="az://$container/test" \
        bazel_run_filtered_tests --ignored-only 'azurite' \
        //crates/bucket_cell:bucket_cell_test_bin
)
