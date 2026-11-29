// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

import {
	collectBatch,
	handle,
	jsonResponse,
	sweep,
	type CellMessage,
	type CollectorEnv,
} from "./collector.ts";

export type * from "./collector.ts";

/** The collector's own Worker: its HTTP API behind a bearer token. */
export interface Env extends CollectorEnv {
	GC_TOKEN?: string;
}

function constantTimeEqual(a: string, b: string): boolean {
	const enc = new TextEncoder();
	const ba = enc.encode(a);
	const bb = enc.encode(b);
	if (ba.length !== bb.length) return false;
	let diff = 0;
	for (let i = 0; i < ba.length; i++) {
		diff |= ba[i] ^ bb[i];
	}
	return diff === 0;
}

function isAuthorized(request: Request, env: Env): boolean {
	const expected = env.GC_TOKEN;
	if (!expected) return false;
	const header = request.headers.get("authorization");
	if (!header?.startsWith("Bearer ")) return false;
	return constantTimeEqual(header.slice("Bearer ".length), expected);
}

export default {
	async scheduled(_controller: ScheduledController, env: Env): Promise<void> {
		await sweep(env);
	},

	queue: collectBatch,

	async fetch(request: Request, env: Env): Promise<Response> {
		if (request.method === "GET" && new URL(request.url).pathname === "/healthz") {
			return jsonResponse({ ok: true, worker: "cladefs-gc" });
		}
		if (!isAuthorized(request, env)) {
			return jsonResponse({ error: "unauthorized" }, 401);
		}
		return handle(request, env);
	},
} satisfies ExportedHandler<Env, CellMessage>;
