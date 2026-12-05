// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

import { cloudflareTest } from "@cloudflare/vitest-plugin";
import { defineConfig } from "vite-plus";

// Deterministic 32-byte test master key (64 hex chars).
const TEST_MASTER_KEY = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";

export default defineConfig({
	plugins: [
		cloudflareTest({
			config: true,
			miniflare: {
				bindings: {
					CLADEFS_GATEWAY_TOKEN: "test-gateway-admin-token",
					CLADEFS_SIGNING_SECRET: "test-gateway-signing-secret",
					CLADEFS_MASTER_KEY: TEST_MASTER_KEY,
					CLADEFS_CORP: "same-origin",
				},
			},
		}),
	],
});
