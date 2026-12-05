// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

import { bindings, defineConfig, exports } from "cf/config";
import * as entrypoint from "./src/index.ts" with { type: "cf-worker" };

export default defineConfig({
	worker: {
		name: "cladefs-gateway",
		workersDev: true,
		compatibilityDate: "2026-11-19",
		compatibilityFlags: ["nodejs_compat"],
		entrypoint,
		limits: {
			cpuMs: 30_000,
		},
		exports: {
			CellFenceCoordinator: exports.durableObject({ storage: "sqlite" }),
		},
		env: {
			BUCKET: bindings.r2({ name: "hotbed-cladefs" }),
			CELL_FENCE: bindings.durableObject({
				worker: "cladefs-gateway",
				exportName: "CellFenceCoordinator",
			}),
			CLADEFS_GATEWAY_TOKEN: bindings.secret(),
			CLADEFS_SIGNING_SECRET: bindings.secret(),
			CLADEFS_MASTER_KEY: bindings.secret(),
			CLADEFS_CORP: bindings.text("same-origin"),
		},
		observability: {
			enabled: true,
			logs: {
				enabled: true,
			},
			traces: {
				enabled: true,
			},
		},
	},
});
