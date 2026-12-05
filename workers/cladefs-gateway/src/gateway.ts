// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

import {
	authenticate,
	authorizeCell,
	authorizeListPrefix,
	authorizeObject,
	type AuthContext,
	type AuthEnv,
	type KeyClassification,
} from "./auth.ts";
import {
	BATCH_CONTENT_TYPE,
	encodeBatchResponse,
	executeBatch,
	type BatchRequest,
} from "./batch.ts";
import type { ClaimResponse, HeartbeatResponse } from "./fence-do.ts";
import { createR2Bridge, putOptions, toMeta } from "./r2-bridge.ts";
import {
	classifyKey,
	ensureWasmSync,
	headKey,
	inspectHead,
	kmsUnwrap,
	kmsWrap,
} from "./wasm-loader.ts";

export interface GatewayEnv extends AuthEnv {
	BUCKET: R2Bucket;
	CELL_FENCE?: DurableObjectNamespace;
	CLADEFS_MASTER_KEY?: string;
	/** Cross-Origin-Resource-Policy value ("same-origin" | "cross-origin"), default "same-origin". */
	CLADEFS_CORP?: string;
	/** Optional Access-Control-Allow-Origin override, default "*". */
	CLADEFS_CORS_ORIGIN?: string;
}

export interface HeadSummary {
	cell: string;
	format: number;
	kind?: string;
	epoch: string;
	holder: string;
	token: string;
	end: number;
	swaps: number;
	deleted: boolean;
	shredded: boolean;
	originParent?: string;
	originAt?: number;
	originEpoch?: number;
	versions: Array<{ id: string; at: number; epoch: number; shared: boolean }>;
}

const IMMUTABLE_CACHE_CONTROL = "public, max-age=31536000, immutable";
const MUTABLE_CACHE_CONTROL = "no-store";

function baseHeaders(env: GatewayEnv, extra?: Record<string, string>): Headers {
	const h = new Headers(extra);
	h.set("cross-origin-resource-policy", env.CLADEFS_CORP || "same-origin");
	h.set("access-control-allow-origin", env.CLADEFS_CORS_ORIGIN || "*");
	h.set("access-control-allow-methods", "GET, HEAD, PUT, POST, DELETE, OPTIONS");
	h.set(
		"access-control-allow-headers",
		"authorization, content-type, range, if-match, if-none-match",
	);
	h.set(
		"access-control-expose-headers",
		"etag, content-length, content-range, x-cladefs-modified-ms, x-cladefs-immutable, x-cladefs-batch-fetches, x-cladefs-batch-coalesced",
	);
	return h;
}

export function jsonResponse(env: GatewayEnv, body: unknown, status = 200): Response {
	const headers = baseHeaders(env, {
		"content-type": "application/json",
		"cache-control": MUTABLE_CACHE_CONTROL,
	});
	return new Response(JSON.stringify(body), { status, headers });
}

function classify(key: string): KeyClassification {
	ensureWasmSync();
	return JSON.parse(classifyKey(key)) as KeyClassification;
}

function decodeBase64(b64: string): Uint8Array {
	const binary = atob(b64);
	const out = new Uint8Array(binary.length);
	for (let i = 0; i < binary.length; i++) {
		out[i] = binary.charCodeAt(i);
	}
	return out;
}

function encodeBase64(bytes: Uint8Array): string {
	let binary = "";
	for (let i = 0; i < bytes.length; i++) {
		binary += String.fromCharCode(bytes[i]);
	}
	return btoa(binary);
}

type ParsedRange =
	| { kind: "bounded"; start: number; endInclusive: number }
	| { kind: "suffix"; suffix: number }
	| { kind: "open"; start: number };

function parseHttpRange(header: string): ParsedRange | null {
	const m = /^bytes=(\d*)-(\d*)$/.exec(header.trim());
	if (!m) return null;
	const [, a, b] = m;
	if (a === "" && b === "") return null;
	if (a === "") {
		const suffix = Number(b);
		if (!Number.isSafeInteger(suffix) || suffix < 0) return null;
		return { kind: "suffix", suffix };
	}
	const start = Number(a);
	if (!Number.isSafeInteger(start) || start < 0) return null;
	if (b === "") return { kind: "open", start };
	const endInclusive = Number(b);
	if (!Number.isSafeInteger(endInclusive) || endInclusive < start) return null;
	return { kind: "bounded", start, endInclusive };
}

function stripEtagQuotes(raw: string): string {
	const t = raw.trim();
	if (t.startsWith('W/"') && t.endsWith('"')) return t.slice(3, -1);
	if (t.startsWith('"') && t.endsWith('"')) return t.slice(1, -1);
	return t;
}

function decodeObjectKey(rawSuffix: string): string | null {
	try {
		const key = decodeURIComponent(rawSuffix);
		if (key.length === 0 || key.startsWith("/") || key.includes("..") || key.includes("\0")) {
			return null;
		}
		return key;
	} catch {
		return null;
	}
}

async function readHeadSummary(
	bucket: R2Bucket,
	tenant: string,
	cell: string,
): Promise<{ head: HeadSummary; etag: string | null; modifiedMs: number } | null> {
	ensureWasmSync();
	const cellId = `${tenant}/${cell}`;
	const key = headKey(cellId);
	const obj = await bucket.get(key);
	if (!obj) return null;
	const bytes = new Uint8Array(await obj.arrayBuffer());
	const head = JSON.parse(inspectHead(cellId, bytes)) as HeadSummary;
	return { head, etag: obj.etag ?? null, modifiedMs: obj.uploaded.getTime() };
}

async function handleObject(
	request: Request,
	env: GatewayEnv,
	auth: AuthContext,
	key: string,
): Promise<Response> {
	const classified = classify(key);

	if (request.method === "GET" || request.method === "HEAD") {
		if (!authorizeObject(auth, key, classified, "read")) {
			return jsonResponse(env, { error: "forbidden", kind: classified.kind }, 403);
		}
		const cacheControl = classified.immutable ? IMMUTABLE_CACHE_CONTROL : MUTABLE_CACHE_CONTROL;

		if (request.method === "HEAD") {
			const meta = await env.BUCKET.head(key);
			if (!meta) return jsonResponse(env, { error: "not found" }, 404);
			const headers = baseHeaders(env, {
				"cache-control": cacheControl,
				"content-length": String(meta.size),
				"x-cladefs-modified-ms": String(meta.uploaded.getTime()),
				"x-cladefs-immutable": classified.immutable ? "1" : "0",
			});
			if (meta.etag) headers.set("etag", meta.etag);
			return new Response(null, { status: 200, headers });
		}

		const rangeHeader = request.headers.get("range");
		if (rangeHeader) {
			const parsed = parseHttpRange(rangeHeader);
			if (!parsed) {
				return jsonResponse(env, { error: "invalid range header" }, 416);
			}
			let r2Range: R2Range;
			if (parsed.kind === "suffix") {
				if (parsed.suffix === 0) {
					const meta = await env.BUCKET.head(key);
					if (!meta) return jsonResponse(env, { error: "not found" }, 404);
					const headers = baseHeaders(env, {
						"cache-control": cacheControl,
						"content-type": "application/octet-stream",
						"content-length": "0",
						"x-cladefs-modified-ms": String(meta.uploaded.getTime()),
						"x-cladefs-immutable": classified.immutable ? "1" : "0",
					});
					if (meta.etag) headers.set("etag", meta.etag);
					return new Response(new Uint8Array(0), { status: 206, headers });
				}
				r2Range = { suffix: parsed.suffix };
			} else if (parsed.kind === "open") {
				r2Range = { offset: parsed.start };
			} else {
				r2Range = { offset: parsed.start, length: parsed.endInclusive - parsed.start + 1 };
			}

			const obj = await env.BUCKET.get(key, { range: r2Range });
			if (!obj) return jsonResponse(env, { error: "not found" }, 404);
			const bytes = obj.body ? new Uint8Array(await obj.arrayBuffer()) : new Uint8Array(0);
			const headers = baseHeaders(env, {
				"cache-control": cacheControl,
				"content-type": "application/octet-stream",
				"content-length": String(bytes.byteLength),
				"x-cladefs-modified-ms": String(obj.uploaded.getTime()),
				"x-cladefs-immutable": classified.immutable ? "1" : "0",
			});
			if (obj.etag) headers.set("etag", obj.etag);
			if (parsed.kind === "bounded" && bytes.byteLength > 0) {
				headers.set(
					"content-range",
					`bytes ${parsed.start}-${parsed.start + bytes.byteLength - 1}/${obj.size}`,
				);
			}
			return new Response(bytes, { status: 206, headers });
		}

		const obj = await env.BUCKET.get(key);
		if (!obj) return jsonResponse(env, { error: "not found" }, 404);
		const bytes = new Uint8Array(await obj.arrayBuffer());
		const headers = baseHeaders(env, {
			"cache-control": cacheControl,
			"content-type": "application/octet-stream",
			"content-length": String(bytes.byteLength),
			"x-cladefs-modified-ms": String(obj.uploaded.getTime()),
			"x-cladefs-immutable": classified.immutable ? "1" : "0",
		});
		if (obj.etag) headers.set("etag", obj.etag);
		return new Response(bytes, { status: 200, headers });
	}

	if (request.method === "PUT") {
		if (!authorizeObject(auth, key, classified, "write")) {
			return jsonResponse(env, { error: "forbidden", kind: classified.kind }, 403);
		}
		const ifNoneMatch = request.headers.get("if-none-match");
		const ifMatch = request.headers.get("if-match");

		let mode: "overwrite" | "create" | "update" = "overwrite";
		let etag: string | undefined;
		if (ifNoneMatch?.trim() === "*") {
			mode = "create";
		} else if (ifMatch) {
			mode = "update";
			etag = stripEtagQuotes(ifMatch);
		} else if (classified.createOnly) {
			// Immutable objects (segments, extents, checkpoints, evidence, references) can never be
			// silently overwritten — enforce create-only even if the caller forgot If-None-Match.
			mode = "create";
		}

		if (classified.createOnly && mode !== "create") {
			return jsonResponse(env, { error: "immutable object requires create-only write" }, 400);
		}

		const bytes = new Uint8Array(await request.arrayBuffer());
		const putRes = await env.BUCKET.put(key, bytes, putOptions(key, mode, etag));
		if (!putRes) {
			const status = mode === "create" ? 409 : 412;
			return jsonResponse(
				env,
				{ error: mode === "create" ? "already exists" : "precondition failed" },
				status,
			);
		}
		const headers = baseHeaders(env, {
			"content-type": "application/json",
			"cache-control": MUTABLE_CACHE_CONTROL,
			"x-cladefs-modified-ms": String(putRes.uploaded.getTime()),
		});
		if (putRes.etag) headers.set("etag", putRes.etag);
		return new Response(
			JSON.stringify({
				key: putRes.key,
				etag: putRes.etag ?? null,
				version: putRes.version ?? null,
				size: putRes.size,
				modifiedMs: putRes.uploaded.getTime(),
			}),
			{ status: 200, headers },
		);
	}

	if (request.method === "DELETE") {
		if (!authorizeObject(auth, key, classified, "delete")) {
			return jsonResponse(env, { error: "forbidden" }, 403);
		}
		await env.BUCKET.delete(key);
		return jsonResponse(env, { deleted: key }, 200);
	}

	return jsonResponse(env, { error: "method not allowed" }, 405);
}

async function handleList(request: Request, env: GatewayEnv, auth: AuthContext): Promise<Response> {
	const url = new URL(request.url);
	const prefix = url.searchParams.get("prefix") ?? "";
	if (!authorizeListPrefix(auth, prefix)) {
		return jsonResponse(env, { error: "forbidden prefix" }, 403);
	}
	const delimiter = url.searchParams.get("delimiter") ?? undefined;
	const cursor = url.searchParams.get("after") ?? undefined;
	const maxRaw = Number(url.searchParams.get("max") ?? "1000");
	const limit = Number.isFinite(maxRaw) ? Math.max(1, Math.min(1000, Math.floor(maxRaw))) : 1000;

	if (delimiter) {
		const page = await env.BUCKET.list({ prefix, delimiter, cursor, limit });
		return jsonResponse(env, {
			prefixes: [...page.delimitedPrefixes],
			objects: page.objects.map(toMeta),
			next: page.truncated ? page.cursor : null,
		});
	}

	const objects = [];
	let cur = cursor;
	for (;;) {
		const page = await env.BUCKET.list({ prefix, cursor: cur, limit });
		for (const obj of page.objects) {
			objects.push(toMeta(obj));
		}
		if (!page.truncated || objects.length >= limit) {
			return jsonResponse(env, {
				prefixes: [],
				objects,
				next: page.truncated ? page.cursor : null,
			});
		}
		cur = page.cursor;
	}
}

async function handleBatchRoute(
	request: Request,
	env: GatewayEnv,
	auth: AuthContext,
): Promise<Response> {
	let body: BatchRequest;
	try {
		body = (await request.json()) as BatchRequest;
	} catch {
		return jsonResponse(env, { error: "invalid JSON body" }, 400);
	}
	try {
		const result = await executeBatch(env.BUCKET, auth, body, classify);
		const payload = encodeBatchResponse(result.items);
		const headers = baseHeaders(env, {
			"content-type": BATCH_CONTENT_TYPE,
			"cache-control": MUTABLE_CACHE_CONTROL,
			"content-length": String(payload.byteLength),
			"x-cladefs-batch-fetches": String(result.r2Fetches),
			"x-cladefs-batch-coalesced": String(result.coalescedGroups),
		});
		return new Response(payload, { status: 200, headers });
	} catch (err: unknown) {
		const message = err instanceof Error ? err.message : String(err);
		return jsonResponse(env, { error: message }, 400);
	}
}

function parseCellPair(cellId: string): { tenant: string; cell: string } | null {
	const parts = cellId.split("/");
	if (parts.length !== 2 || !parts[0] || !parts[1]) return null;
	return { tenant: parts[0], cell: parts[1] };
}

async function handleKms(
	request: Request,
	env: GatewayEnv,
	auth: AuthContext,
	op: "wrap" | "unwrap",
): Promise<Response> {
	if (!env.CLADEFS_MASTER_KEY) {
		return jsonResponse(env, { error: "KMS master key is not configured on gateway" }, 503);
	}
	let body: { cell?: string; keyB64?: string; wrappedB64?: string };
	try {
		body = (await request.json()) as { cell?: string; keyB64?: string; wrappedB64?: string };
	} catch {
		return jsonResponse(env, { error: "invalid JSON body" }, 400);
	}
	if (typeof body.cell !== "string") {
		return jsonResponse(env, { error: "missing cell" }, 400);
	}
	const pair = parseCellPair(body.cell);
	if (!pair) {
		return jsonResponse(env, { error: "invalid cell id" }, 400);
	}
	if (!authorizeCell(auth, pair.tenant, body.cell, op === "wrap" ? "write" : "read")) {
		return jsonResponse(env, { error: "forbidden cell KMS operation" }, 403);
	}

	ensureWasmSync();
	const bridge = createR2Bridge(env.BUCKET);
	try {
		if (op === "wrap") {
			if (typeof body.keyB64 !== "string") {
				return jsonResponse(env, { error: "missing keyB64" }, 400);
			}
			const rawKey = decodeBase64(body.keyB64);
			const wrapped = await kmsWrap(bridge, env.CLADEFS_MASTER_KEY, pair.tenant, rawKey);
			return jsonResponse(env, { wrappedB64: encodeBase64(wrapped) }, 200);
		}
		if (typeof body.wrappedB64 !== "string") {
			return jsonResponse(env, { error: "missing wrappedB64" }, 400);
		}
		const wrapped = decodeBase64(body.wrappedB64);
		const rawKey = await kmsUnwrap(bridge, env.CLADEFS_MASTER_KEY, pair.tenant, wrapped);
		return jsonResponse(env, { keyB64: encodeBase64(rawKey) }, 200);
	} catch (err: unknown) {
		const message = err instanceof Error ? err.message : String(err);
		return jsonResponse(env, { error: message }, 400);
	}
}

async function handleCellAction(
	request: Request,
	env: GatewayEnv,
	auth: AuthContext,
	tenant: string,
	cell: string,
	action: string,
): Promise<Response> {
	const cellId = `${tenant}/${cell}`;

	if (action === "head" && request.method === "GET") {
		if (!authorizeCell(auth, tenant, cellId, "read")) {
			return jsonResponse(env, { error: "forbidden" }, 403);
		}
		const summary = await readHeadSummary(env.BUCKET, tenant, cell);
		if (!summary) return jsonResponse(env, { error: "not found" }, 404);
		return jsonResponse(env, summary, 200);
	}

	if (request.method !== "POST") {
		return jsonResponse(env, { error: "method not allowed" }, 405);
	}
	if (!authorizeCell(auth, tenant, cellId, "write")) {
		return jsonResponse(env, { error: "forbidden" }, 403);
	}

	let body: Record<string, unknown>;
	try {
		body = (await request.json()) as Record<string, unknown>;
	} catch {
		return jsonResponse(env, { error: "invalid JSON body" }, 400);
	}

	// Read current R2 head so browser <-> Linux cladefsd handoffs always see the latest head.token.
	const headInfo = await readHeadSummary(env.BUCKET, tenant, cell);
	const observedHeadToken = headInfo?.head.token;
	const observedHeadHolder = headInfo?.head.holder;

	if (env.CELL_FENCE) {
		const stub = env.CELL_FENCE.get(env.CELL_FENCE.idFromName(cellId));
		const forwarded = {
			...body,
			observedHeadToken,
			observedHeadHolder,
		};
		const doResp = await stub.fetch(`https://fence.internal/${action}`, {
			method: "POST",
			headers: { "content-type": "application/json" },
			body: JSON.stringify(forwarded),
		});
		const text = await doResp.text();
		return new Response(text, {
			status: doResp.status,
			headers: baseHeaders(env, {
				"content-type": "application/json",
				"cache-control": MUTABLE_CACHE_CONTROL,
			}),
		});
	}

	// Stateless R2-only fallback when no Durable Object binding is configured.
	if (action === "claim") {
		const holder = typeof body.holder === "string" ? body.holder : "";
		if (!/^\d+$/.test(holder)) return jsonResponse(env, { error: "invalid holder" }, 400);
		const token = (BigInt(observedHeadToken ?? "0") + 1n).toString();
		const resp: ClaimResponse = {
			holder,
			token,
			previousHolder: observedHeadHolder ?? null,
			previousToken: observedHeadToken ?? null,
			displaced: Boolean(observedHeadHolder && observedHeadHolder !== holder),
			expiresAtMs: Date.now() + 15_000,
		};
		return jsonResponse(env, resp, 200);
	}
	if (action === "heartbeat") {
		const holder = typeof body.holder === "string" ? body.holder : "";
		const token = typeof body.token === "string" ? body.token : "";
		if (!/^\d+$/.test(holder) || !/^\d+$/.test(token)) {
			return jsonResponse(env, { error: "invalid holder or token" }, 400);
		}
		const fenced =
			observedHeadToken !== undefined &&
			(BigInt(observedHeadToken) > BigInt(token) ||
				(BigInt(observedHeadToken) === BigInt(token) && observedHeadHolder !== holder));
		const resp: HeartbeatResponse = {
			alive: !fenced,
			fenced,
			currentHolder: observedHeadHolder ?? holder,
			currentToken: observedHeadToken ?? token,
			expiresAtMs: Date.now() + 15_000,
		};
		return jsonResponse(env, resp, 200);
	}
	if (action === "release") {
		return jsonResponse(env, { released: true }, 200);
	}
	return jsonResponse(env, { error: "unknown cell action" }, 404);
}

/** Main HTTP request handler for the `cladefs` browser gateway Worker. */
export async function handleGatewayRequest(request: Request, env: GatewayEnv): Promise<Response> {
	const url = new URL(request.url);

	if (request.method === "OPTIONS") {
		return new Response(null, { status: 204, headers: baseHeaders(env) });
	}

	if (request.method === "GET" && url.pathname === "/healthz") {
		return jsonResponse(env, { ok: true, worker: "cladefs-gateway" }, 200);
	}

	const auth = await authenticate(request, env);
	if (!auth) {
		return jsonResponse(env, { error: "unauthorized" }, 401);
	}

	if (url.pathname.startsWith("/v1/objects/")) {
		const key = decodeObjectKey(url.pathname.slice("/v1/objects/".length));
		if (!key) return jsonResponse(env, { error: "invalid object key" }, 400);
		return handleObject(request, env, auth, key);
	}

	if (request.method === "GET" && url.pathname === "/v1/list") {
		return handleList(request, env, auth);
	}

	if (request.method === "POST" && url.pathname === "/v1/batch") {
		return handleBatchRoute(request, env, auth);
	}

	if (request.method === "POST" && url.pathname === "/v1/kms/wrap") {
		return handleKms(request, env, auth, "wrap");
	}

	if (request.method === "POST" && url.pathname === "/v1/kms/unwrap") {
		return handleKms(request, env, auth, "unwrap");
	}

	const cellMatch = /^\/v1\/cells\/([^/]+)\/([^/]+)\/(head|claim|heartbeat|release)$/.exec(
		url.pathname,
	);
	if (cellMatch) {
		const [, tenant, cell, action] = cellMatch;
		return handleCellAction(request, env, auth, tenant, cell, action);
	}

	return jsonResponse(env, { error: "not found" }, 404);
}
