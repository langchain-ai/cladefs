#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
# Copyright 2026 The cladefs Authors. All rights reserved.

# Check the resolved config in both kernel builds. Kconfig silently drops
# options when a prerequisite disappears from a Firecracker base config.
set -euo pipefail
for option in NET_NS VETH BRIDGE NF_TABLES_INET NFT_CT NFT_NAT NFT_MASQ NFT_FIB_INET; do
    if ! grep -Fxq "CONFIG_$option=y" "$1"; then
        echo "Podman bridge networking requires CONFIG_$option=y in $1" >&2
        exit 1
    fi
done
