// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

import { CellFenceCoordinator } from "./fence-do.ts";
import { handleGatewayRequest, type GatewayEnv } from "./gateway.ts";

export { CellFenceCoordinator };
export { mintScopedToken, type AuthContext, type ScopedTokenClaims } from "./auth.ts";
export {
	BATCH_CONTENT_TYPE,
	coalesceBoundedRanges,
	decodeBatchResponse,
	encodeBatchResponse,
	type BatchRequest,
	type BatchRequestItem,
	type BatchResponseItem,
} from "./batch.ts";
export type {
	ClaimRequest,
	ClaimResponse,
	FenceState,
	HeartbeatRequest,
	HeartbeatResponse,
	ReleaseRequest,
} from "./fence-do.ts";
export { handleGatewayRequest, type GatewayEnv, type HeadSummary } from "./gateway.ts";
export { BucketClock, createR2Bridge, type BucketBridge } from "./r2-bridge.ts";

export default {
	async fetch(request: Request, env: GatewayEnv): Promise<Response> {
		return handleGatewayRequest(request, env);
	},
} satisfies ExportedHandler<GatewayEnv>;
