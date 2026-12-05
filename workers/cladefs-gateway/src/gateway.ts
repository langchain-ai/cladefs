// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

import {
	authenticate,
	authorizeForeignSharedRead,
	authorizeForeignSharedWrite,
	authorizeOwnCell,
	canProbeForeignSharedBase,
	parseListPrefixCell,
	type AuthContext,
	type AuthEnv,
	type HeadAuthSummary,
	type KeyClassification,
} from "./auth.ts";
import {
	BATCH_CONTENT_TYPE,
	encodeBatchResponse,
	executeBatch,
	type BatchRequest,
} from "./batch.ts";
import { createR2Bridge, putOptions, toMeta } from "./r2-bridge.ts";
import {
	canonicalCellId,
	classifyKey,
	ensureWasmSync,
	headKey,
	inspectHead,
	kmsUnwrap,
	kmsWrap,
	materializeSharedCheckpoint,
	validateHeadTransition,
	verifyHeadKek,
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

export interface HeadSummary extends HeadAuthSummary {
	format: number;
	kind?: string;
	epoch: string;
	holder: string;
	token: string;
	swaps: number;
	originParent?: string;
	originAt?: number;
	originEpoch?: number;
}

interface KekHeadCheck {
	cell: string;
	present: boolean;
	deleted: boolean;
	shredded: boolean;
	forking: boolean;
	promoting: boolean;
	defaultTenant: boolean;
	hasSharedVersions: boolean;
}

interface HeadTransition {
	cell: string;
	isCreate: boolean;
	isTakeover: boolean;
	isForkFinalize: boolean;
	prevToken: string;
	nextToken: string;
	prevHolder: string;
	nextHolder: string;
	prevEpoch: string;
	nextEpoch: string;
	addedKeks: string[];
}

// Keep authenticated immutable objects credential-isolated so shared intermediaries never serve
// one tenant's object to another (review 514 #3252).
const IMMUTABLE_CACHE_CONTROL = "private, max-age=31536000, immutable";
const MUTABLE_CACHE_CONTROL = "no-store";

// Bounded body limits to prevent Worker isolate memory exhaustion (review 514 #3280).
const MAX_JSON_BODY_BYTES = 256 * 1024;
const MAX_HEAD_BYTES = 1024 * 1024;
const MAX_OBJECT_UPLOAD_BYTES = 128 * 1024 * 1024;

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
	h.set("vary", "Authorization");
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

function canonicalizeCell(rawCellId: string): string | null {
	ensureWasmSync();
	try {
		return canonicalCellId(rawCellId);
	} catch {
		return null;
	}
}

function decodeBase64(b64: string): Uint8Array | null {
	try {
		const binary = atob(b64);
		const out = new Uint8Array(binary.length);
		for (let i = 0; i < binary.length; i++) {
			out[i] = binary.charCodeAt(i);
		}
		return out;
	} catch {
		return null;
	}
}

function encodeBase64(bytes: Uint8Array): string {
	let binary = "";
	for (let i = 0; i < bytes.length; i++) {
		binary += String.fromCharCode(bytes[i]);
	}
	return btoa(binary);
}

function encodeHex(bytes: Uint8Array): string {
	let hex = "";
	for (let i = 0; i < bytes.length; i++) {
		hex += bytes[i].toString(16).padStart(2, "0");
	}
	return hex;
}

async function readBoundedBytes(
	request: Request,
	maxBytes: number,
): Promise<{ ok: true; bytes: Uint8Array } | { ok: false; status: number; error: string }> {
	const clHeader = request.headers.get("content-length");
	if (clHeader !== null) {
		const cl = Number(clHeader);
		if (!Number.isInteger(cl) || cl < 0) {
			return { ok: false, status: 400, error: "invalid content-length" };
		}
		if (cl > maxBytes) {
			return { ok: false, status: 413, error: `request body exceeds limit (${maxBytes} bytes)` };
		}
	}
	if (!request.body) {
		return { ok: true, bytes: new Uint8Array(0) };
	}
	const reader = request.body.getReader();
	const chunks: Uint8Array[] = [];
	let total = 0;
	try {
		for (;;) {
			const { done, value } = await reader.read();
			if (done) break;
			if (!value) continue;
			total += value.byteLength;
			if (total > maxBytes) {
				await reader.cancel();
				return {
					ok: false,
					status: 413,
					error: `request body exceeds limit (${maxBytes} bytes)`,
				};
			}
			chunks.push(value);
		}
	} finally {
		reader.releaseLock();
	}
	const out = new Uint8Array(total);
	let offset = 0;
	for (const chunk of chunks) {
		out.set(chunk, offset);
		offset += chunk.byteLength;
	}
	return { ok: true, bytes: out };
}

async function readBoundedJson<T>(
	request: Request,
	maxBytes: number = MAX_JSON_BODY_BYTES,
): Promise<{ ok: true; value: T } | { ok: false; status: number; error: string }> {
	const raw = await readBoundedBytes(request, maxBytes);
	if (!raw.ok) return raw;
	try {
		const parsed = JSON.parse(new TextDecoder().decode(raw.bytes)) as T;
		return { ok: true, value: parsed };
	} catch {
		return { ok: false, status: 400, error: "invalid JSON body" };
	}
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

async function readHeadSummaryByCanonicalCell(
	bucket: R2Bucket,
	canonicalCell: string,
	cache?: Map<string, HeadSummary | null>,
): Promise<{ head: HeadSummary; etag: string | null; modifiedMs: number } | null> {
	if (cache?.has(canonicalCell)) {
		const cached = cache.get(canonicalCell) ?? null;
		return cached ? { head: cached, etag: null, modifiedMs: 0 } : null;
	}
	ensureWasmSync();
	const key = headKey(canonicalCell);
	const obj = await bucket.get(key);
	if (!obj) {
		cache?.set(canonicalCell, null);
		return null;
	}
	const bytes = new Uint8Array(await obj.arrayBuffer());
	const head = JSON.parse(inspectHead(canonicalCell, bytes)) as HeadSummary;
	cache?.set(canonicalCell, head);
	return { head, etag: obj.etag ?? null, modifiedMs: obj.uploaded.getTime() };
}

/**
 * Authorizes an object key access asynchronously, verifying foreign shared-base access against
 * the target cell's authoritative R2 `head` so private foreign cells are NEVER exposed (review
 * 514 #3248, #3250).
 */
async function authorizeObjectAsync(
	env: GatewayEnv,
	auth: AuthContext,
	classified: KeyClassification,
	access: "read" | "write" | "delete",
	headCache?: Map<string, HeadSummary | null>,
): Promise<boolean> {
	if (access === "delete") {
		return auth.admin && classified.browserReadable;
	}
	if (access === "read") {
		if (!classified.browserReadable) return false;
		if (!classified.tenant || !classified.cell) {
			// Bucket-wide readable metadata (`formats`, `identity`, `buckets`).
			return true;
		}
		if (authorizeOwnCell(auth, classified.tenant, classified.cell, "read")) {
			return true;
		}
		if (!canProbeForeignSharedBase(auth, classified.cell)) {
			return false;
		}
		const headInfo = await readHeadSummaryByCanonicalCell(env.BUCKET, classified.cell, headCache);
		return authorizeForeignSharedRead(auth, headInfo?.head ?? null, classified);
	}

	// Write access.
	if (!classified.browserWritable) return false;
	if (!classified.tenant || !classified.cell) return false;
	if (authorizeOwnCell(auth, classified.tenant, classified.cell, "write")) {
		return true;
	}
	// Scoped foreign shared-base writes: ONLY evidence and fork references against a verified
	// shared (or default-tenant) parent version at the exact segment `at` (review 514 #3250).
	if (
		(classified.kind === "evidence" || classified.kind === "reference") &&
		auth.write &&
		auth.readPublicBases &&
		canProbeForeignSharedBase(auth, classified.cell)
	) {
		const parentHead = await readHeadSummaryByCanonicalCell(env.BUCKET, classified.cell, headCache);
		return authorizeForeignSharedWrite(auth, classified, parentHead?.head ?? null);
	}
	return false;
}

async function handleHeadPut(
	request: Request,
	env: GatewayEnv,
	key: string,
	classified: KeyClassification,
): Promise<Response> {
	const ifNoneMatch = request.headers.get("if-none-match");
	const ifMatch = request.headers.get("if-match");

	let mode: "create" | "update";
	let etag: string | undefined;
	if (ifNoneMatch?.trim() === "*") {
		mode = "create";
	} else if (ifMatch) {
		mode = "update";
		etag = stripEtagQuotes(ifMatch);
		if (etag.length === 0) {
			return jsonResponse(env, { error: "empty If-Match header" }, 400);
		}
	} else {
		// Unconditional head overwrites are never allowed (review 514 #3251).
		return jsonResponse(
			env,
			{ error: "head write requires If-None-Match: * or If-Match precondition" },
			400,
		);
	}

	if (!env.CELL_FENCE) {
		return jsonResponse(
			env,
			{ error: "CELL_FENCE coordinator binding is required for head mutations" },
			503,
		);
	}

	const canonicalCell = classified.cell ? canonicalizeCell(classified.cell) : null;
	if (!canonicalCell) {
		return jsonResponse(env, { error: "invalid cell head key" }, 400);
	}

	const bodyRes = await readBoundedBytes(request, MAX_HEAD_BYTES);
	if (!bodyRes.ok) {
		return jsonResponse(env, { error: bodyRes.error }, bodyRes.status);
	}
	const nextBytes = bodyRes.bytes;

	// Read authoritative current R2 head to validate monotonic transition and fencing (review 514
	// #3249, #3251).
	const prevObj = await env.BUCKET.get(key);
	if (mode === "create" && prevObj !== null) {
		return jsonResponse(env, { error: "already exists" }, 409);
	}
	if (mode === "update") {
		if (!prevObj) {
			return jsonResponse(env, { error: "precondition failed" }, 412);
		}
		if (prevObj.etag && stripEtagQuotes(prevObj.etag) !== etag) {
			return jsonResponse(env, { error: "precondition failed" }, 412);
		}
	}
	const prevBytes = prevObj ? new Uint8Array(await prevObj.arrayBuffer()) : undefined;

	ensureWasmSync();
	let transition: HeadTransition;
	try {
		transition = JSON.parse(
			validateHeadTransition(canonicalCell, prevBytes, nextBytes),
		) as HeadTransition;
	} catch (err: unknown) {
		const message = err instanceof Error ? err.message : String(err);
		const lower = message.toLowerCase();
		const status =
			lower.includes("stale") || lower.includes("fenced") || lower.includes("deleted") ? 409 : 400;
		return jsonResponse(env, { error: message }, status);
	}

	// Enforce KEK registration and active writer fencing via the canonical cell's DO (review 514
	// #3249, #3251, #3268).
	const stub = env.CELL_FENCE.get(env.CELL_FENCE.idFromName(canonicalCell));
	const checkResp = await stub.fetch("https://fence.internal/check-write", {
		method: "POST",
		headers: { "content-type": "application/json" },
		body: JSON.stringify({
			nextToken: transition.nextToken,
			nextHolder: transition.nextHolder,
			isCreate: transition.isCreate,
			isTakeover: transition.isTakeover,
			isForkFinalize: transition.isForkFinalize,
			addedKeks: transition.addedKeks,
			observedHeadToken: transition.isCreate ? undefined : transition.prevToken,
			observedHeadHolder: transition.isCreate ? undefined : transition.prevHolder,
		}),
	});
	if (!checkResp.ok) {
		const text = await checkResp.text();
		return new Response(text, {
			status: checkResp.status,
			headers: baseHeaders(env, {
				"content-type": "application/json",
				"cache-control": MUTABLE_CACHE_CONTROL,
			}),
		});
	}

	const putRes = await env.BUCKET.put(key, nextBytes, putOptions(key, mode, etag));
	if (!putRes) {
		const status = mode === "create" ? 409 : 412;
		return jsonResponse(
			env,
			{ error: mode === "create" ? "already exists" : "precondition failed" },
			status,
		);
	}

	// If this CAS established a new active writer epoch in R2, promote the DO active holder
	// immediately so displaced tabs see fencing right away (review 514 #3278).
	if (transition.isTakeover && transition.nextHolder !== "0") {
		await stub.fetch("https://fence.internal/activate", {
			method: "POST",
			headers: { "content-type": "application/json" },
			body: JSON.stringify({
				holder: transition.nextHolder,
				token: transition.nextToken,
				observedHeadToken: transition.nextToken,
				observedHeadHolder: transition.nextHolder,
			}),
		});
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

async function handleObject(
	request: Request,
	env: GatewayEnv,
	auth: AuthContext,
	key: string,
): Promise<Response> {
	const classified = classify(key);

	if (request.method === "GET" || request.method === "HEAD") {
		if (!(await authorizeObjectAsync(env, auth, classified, "read"))) {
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

			let rangeLen = 0;
			let rangeStart = 0;
			if (parsed.kind === "suffix") {
				rangeLen = Math.min(parsed.suffix, obj.size);
				rangeStart = obj.size - rangeLen;
			} else if (parsed.kind === "open") {
				rangeStart = Math.min(parsed.start, obj.size);
				rangeLen = Math.max(0, obj.size - rangeStart);
			} else {
				rangeStart = Math.min(parsed.start, obj.size);
				const clampedEnd = Math.min(parsed.endInclusive, obj.size - 1);
				rangeLen = clampedEnd >= rangeStart ? clampedEnd - rangeStart + 1 : 0;
			}

			// Stream R2 range body directly without buffering into Worker memory (review 514 #3280).
			const headers = baseHeaders(env, {
				"cache-control": cacheControl,
				"content-type": "application/octet-stream",
				"content-length": String(rangeLen),
				"x-cladefs-modified-ms": String(obj.uploaded.getTime()),
				"x-cladefs-immutable": classified.immutable ? "1" : "0",
			});
			if (obj.etag) headers.set("etag", obj.etag);
			if (rangeLen > 0) {
				headers.set(
					"content-range",
					`bytes ${rangeStart}-${rangeStart + rangeLen - 1}/${obj.size}`,
				);
			}
			return new Response(obj.body, { status: 206, headers });
		}

		const obj = await env.BUCKET.get(key);
		if (!obj) return jsonResponse(env, { error: "not found" }, 404);
		// Stream R2 full object body directly without buffering (review 514 #3280).
		const headers = baseHeaders(env, {
			"cache-control": cacheControl,
			"content-type": "application/octet-stream",
			"content-length": String(obj.size),
			"x-cladefs-modified-ms": String(obj.uploaded.getTime()),
			"x-cladefs-immutable": classified.immutable ? "1" : "0",
		});
		if (obj.etag) headers.set("etag", obj.etag);
		return new Response(obj.body, { status: 200, headers });
	}

	if (request.method === "PUT") {
		if (!(await authorizeObjectAsync(env, auth, classified, "write"))) {
			return jsonResponse(env, { error: "forbidden", kind: classified.kind }, 403);
		}
		if (classified.kind === "head") {
			return handleHeadPut(request, env, key, classified);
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
			mode = "create";
		}

		if (classified.createOnly && mode !== "create") {
			return jsonResponse(env, { error: "immutable object requires create-only write" }, 400);
		}

		// Stream non-head PUT body directly to R2 when Content-Length is known, otherwise read with
		// a hard size bound (review 514 #3280).
		const clHeader = request.headers.get("content-length");
		let bodyToPut: ReadableStream | Uint8Array;
		if (clHeader !== null && request.body) {
			const cl = Number(clHeader);
			if (!Number.isInteger(cl) || cl < 0) {
				return jsonResponse(env, { error: "invalid content-length" }, 400);
			}
			if (cl > MAX_OBJECT_UPLOAD_BYTES) {
				return jsonResponse(
					env,
					{ error: `object upload exceeds limit (${MAX_OBJECT_UPLOAD_BYTES} bytes)` },
					413,
				);
			}
			bodyToPut = request.body;
		} else {
			const bodyRes = await readBoundedBytes(request, MAX_OBJECT_UPLOAD_BYTES);
			if (!bodyRes.ok) {
				return jsonResponse(env, { error: bodyRes.error }, bodyRes.status);
			}
			bodyToPut = bodyRes.bytes;
		}

		const putRes = await env.BUCKET.put(key, bodyToPut, putOptions(key, mode, etag));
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
		if (!(await authorizeObjectAsync(env, auth, classified, "delete"))) {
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
	const headCache = new Map<string, HeadSummary | null>();
	let foreignScoped = false;

	if (!auth.admin) {
		const parsed = parseListPrefixCell(prefix);
		if (!parsed) {
			return jsonResponse(env, { error: "forbidden prefix" }, 403);
		}
		if (!authorizeOwnCell(auth, parsed.tenant, parsed.cellId, "read")) {
			if (!canProbeForeignSharedBase(auth, parsed.cellId)) {
				return jsonResponse(env, { error: "forbidden prefix" }, 403);
			}
			const canonical = canonicalizeCell(parsed.cellId);
			if (!canonical) {
				return jsonResponse(env, { error: "forbidden prefix" }, 403);
			}
			const headInfo = await readHeadSummaryByCanonicalCell(env.BUCKET, canonical, headCache);
			if (!authorizeForeignSharedRead(auth, headInfo?.head ?? null)) {
				return jsonResponse(env, { error: "forbidden prefix" }, 403);
			}
			// Foreign shared-base readers must never list private fork references.
			if (parsed.subpath.startsWith("refs/")) {
				return jsonResponse(env, { error: "forbidden prefix" }, 403);
			}
			foreignScoped = true;
		}
	}

	const delimiter = url.searchParams.get("delimiter") ?? undefined;
	const cursor = url.searchParams.get("after") ?? undefined;
	const maxRaw = Number(url.searchParams.get("max") ?? "1000");
	const limit = Number.isFinite(maxRaw) ? Math.max(1, Math.min(1000, Math.floor(maxRaw))) : 1000;

	const filterObjects = async (rawObjects: R2Object[]) => {
		if (!foreignScoped) return rawObjects.map(toMeta);
		const allowed = [];
		for (const obj of rawObjects) {
			const c = classify(obj.key);
			if (await authorizeObjectAsync(env, auth, c, "read", headCache)) {
				allowed.push(toMeta(obj));
			}
		}
		return allowed;
	};

	if (delimiter) {
		const page = await env.BUCKET.list({ prefix, delimiter, cursor, limit });
		const prefixes = foreignScoped
			? [...page.delimitedPrefixes].filter((p) => !p.includes("/refs/"))
			: [...page.delimitedPrefixes];
		return jsonResponse(env, {
			prefixes,
			objects: await filterObjects(page.objects),
			next: page.truncated ? page.cursor : null,
		});
	}

	const objects = [];
	let cur = cursor;
	for (;;) {
		const page = await env.BUCKET.list({ prefix, cursor: cur, limit });
		objects.push(...(await filterObjects(page.objects)));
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
	const parsed = await readBoundedJson<BatchRequest>(request);
	if (!parsed.ok) {
		return jsonResponse(env, { error: parsed.error }, parsed.status);
	}
	const headCache = new Map<string, HeadSummary | null>();
	try {
		const result = await executeBatch(env.BUCKET, parsed.value, classify, (key, classified) =>
			authorizeObjectAsync(env, auth, classified, "read", headCache),
		);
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
		const status = message.includes("maximum total bytes") ? 413 : 400;
		return jsonResponse(env, { error: message }, status);
	}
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
	const parsed = await readBoundedJson<{
		cell?: string;
		keyB64?: string;
		wrappedB64?: string;
	}>(request);
	if (!parsed.ok) {
		return jsonResponse(env, { error: parsed.error }, parsed.status);
	}
	const body = parsed.value;
	if (typeof body.cell !== "string") {
		return jsonResponse(env, { error: "missing cell" }, 400);
	}
	const canonicalCell = canonicalizeCell(body.cell);
	if (!canonicalCell) {
		return jsonResponse(env, { error: "invalid cell id" }, 400);
	}
	const [tenant] = canonicalCell.split("/");

	ensureWasmSync();
	const bridge = createR2Bridge(env.BUCKET);

	if (op === "wrap") {
		if (!authorizeOwnCell(auth, tenant, canonicalCell, "write")) {
			return jsonResponse(env, { error: "forbidden cell KMS wrap" }, 403);
		}
		if (!env.CELL_FENCE) {
			return jsonResponse(
				env,
				{ error: "CELL_FENCE coordinator binding is required for KMS wrap registration" },
				503,
			);
		}
		if (typeof body.keyB64 !== "string") {
			return jsonResponse(env, { error: "missing keyB64" }, 400);
		}
		const rawKey = decodeBase64(body.keyB64);
		if (!rawKey) {
			return jsonResponse(env, { error: "invalid keyB64" }, 400);
		}
		try {
			const wrapped = await kmsWrap(bridge, env.CLADEFS_MASTER_KEY, tenant, rawKey);
			// Register wrapped KEK with this canonical cell's DO so raw head writes can only
			// install KEKs minted for this cell (review 514 #3249).
			const stub = env.CELL_FENCE.get(env.CELL_FENCE.idFromName(canonicalCell));
			const regResp = await stub.fetch("https://fence.internal/register-kek", {
				method: "POST",
				headers: { "content-type": "application/json" },
				body: JSON.stringify({ wrappedHex: encodeHex(wrapped) }),
			});
			if (!regResp.ok) {
				return jsonResponse(env, { error: "failed to register wrapped KEK" }, 500);
			}
			return jsonResponse(env, { wrappedB64: encodeBase64(wrapped) }, 200);
		} catch (err: unknown) {
			const message = err instanceof Error ? err.message : String(err);
			return jsonResponse(env, { error: message }, 400);
		} finally {
			rawKey.fill(0);
		}
	}

	// op === "unwrap": verify cell authorization AND verify wrapped KEK actually belongs to this
	// cell's live, unshredded R2 head (review 514 #3248, #3249).
	const isOwnOrAdmin = authorizeOwnCell(auth, tenant, canonicalCell, "read");
	if (!isOwnOrAdmin && !canProbeForeignSharedBase(auth, canonicalCell)) {
		return jsonResponse(env, { error: "forbidden cell KMS unwrap" }, 403);
	}
	if (typeof body.wrappedB64 !== "string") {
		return jsonResponse(env, { error: "missing wrappedB64" }, 400);
	}
	const wrapped = decodeBase64(body.wrappedB64);
	if (!wrapped) {
		return jsonResponse(env, { error: "invalid wrappedB64" }, 400);
	}

	const hKey = headKey(canonicalCell);
	const headObj = await env.BUCKET.get(hKey);
	if (!headObj) {
		return jsonResponse(env, { error: "cell head not found" }, 404);
	}
	const headBytes = new Uint8Array(await headObj.arrayBuffer());
	let check: KekHeadCheck;
	try {
		check = JSON.parse(verifyHeadKek(canonicalCell, headBytes, wrapped)) as KekHeadCheck;
	} catch (err: unknown) {
		const message = err instanceof Error ? err.message : String(err);
		return jsonResponse(env, { error: message }, 400);
	}

	if (check.deleted || check.shredded) {
		return jsonResponse(env, { error: "cell head is deleted or shredded" }, 403);
	}
	if (check.forking || check.promoting) {
		return jsonResponse(env, { error: "cell head is not active yet" }, 403);
	}
	if (!check.present) {
		return jsonResponse(env, { error: "wrapped KEK is not present on target cell head" }, 403);
	}
	if (!isOwnOrAdmin && !check.defaultTenant && !check.hasSharedVersions) {
		return jsonResponse(env, { error: "foreign cell has no shared versions" }, 403);
	}

	try {
		const rawKey = await kmsUnwrap(bridge, env.CLADEFS_MASTER_KEY, tenant, wrapped);
		try {
			const keyB64 = encodeBase64(rawKey);
			return jsonResponse(env, { keyB64 }, 200);
		} finally {
			// Zero plaintext KEK scratch buffer immediately after encoding (review 514 #3285).
			rawKey.fill(0);
		}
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
	// Always canonicalize cellId BEFORE deriving headKey or DO idFromName (review 514 #3268).
	const canonicalCell = canonicalizeCell(`${tenant}/${cell}`);
	if (!canonicalCell) {
		return jsonResponse(env, { error: "invalid cell id" }, 400);
	}
	const [canonicalTenant] = canonicalCell.split("/");

	if (action === "head" && request.method === "GET") {
		const isOwn = authorizeOwnCell(auth, canonicalTenant, canonicalCell, "read");
		if (!isOwn && !canProbeForeignSharedBase(auth, canonicalCell)) {
			return jsonResponse(env, { error: "forbidden" }, 403);
		}
		const summary = await readHeadSummaryByCanonicalCell(env.BUCKET, canonicalCell);
		if (!summary) return jsonResponse(env, { error: "not found" }, 404);
		if (!isOwn && !authorizeForeignSharedRead(auth, summary.head)) {
			return jsonResponse(env, { error: "forbidden" }, 403);
		}
		return jsonResponse(env, summary, 200);
	}

	if (request.method !== "POST") {
		return jsonResponse(env, { error: "method not allowed" }, 405);
	}

	// Server-side shared-version checkpoint materialization so scoped foreign callers can fork
	// shared Linux versions without parent checkpoint write permissions (review 514 #3277).
	if (action === "checkpoint") {
		if (!env.CLADEFS_MASTER_KEY) {
			return jsonResponse(env, { error: "KMS master key is not configured on gateway" }, 503);
		}
		const isOwn = authorizeOwnCell(auth, canonicalTenant, canonicalCell, "read");
		if (!isOwn && !canProbeForeignSharedBase(auth, canonicalCell)) {
			return jsonResponse(env, { error: "forbidden" }, 403);
		}
		const parsed = await readBoundedJson<{ versionId?: string }>(request);
		if (!parsed.ok) {
			return jsonResponse(env, { error: parsed.error }, parsed.status);
		}
		if (typeof parsed.value.versionId !== "string" || parsed.value.versionId.length === 0) {
			return jsonResponse(env, { error: "missing versionId" }, 400);
		}
		ensureWasmSync();
		const bridge = createR2Bridge(env.BUCKET);
		try {
			const raw = await materializeSharedCheckpoint(
				bridge,
				env.CLADEFS_MASTER_KEY,
				canonicalCell,
				parsed.value.versionId,
				isOwn,
			);
			return jsonResponse(env, JSON.parse(raw), 200);
		} catch (err: unknown) {
			const message = err instanceof Error ? err.message : String(err);
			const status = message.includes("not shared") ? 403 : 400;
			return jsonResponse(env, { error: message }, status);
		}
	}

	if (!authorizeOwnCell(auth, canonicalTenant, canonicalCell, "write")) {
		return jsonResponse(env, { error: "forbidden" }, 403);
	}

	// Require Durable Object coordinator for fencing claims/activations/heartbeats/releases — no
	// unreserved R2-only fallback (review 514 #3271).
	if (!env.CELL_FENCE) {
		return jsonResponse(
			env,
			{ error: "CELL_FENCE coordinator binding is required for cell fencing" },
			503,
		);
	}

	const parsed = await readBoundedJson<Record<string, unknown>>(request);
	if (!parsed.ok) {
		return jsonResponse(env, { error: parsed.error }, parsed.status);
	}

	const headInfo = await readHeadSummaryByCanonicalCell(env.BUCKET, canonicalCell);
	const observedHeadToken = headInfo?.head.token;
	const observedHeadHolder = headInfo?.head.holder;

	const stub = env.CELL_FENCE.get(env.CELL_FENCE.idFromName(canonicalCell));
	const forwarded = {
		...parsed.value,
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

	const cellMatch =
		/^\/v1\/cells\/([^/]+)\/([^/]+)\/(head|claim|activate|heartbeat|release|checkpoint)$/.exec(
			url.pathname,
		);
	if (cellMatch) {
		const [, tenant, cell, action] = cellMatch;
		return handleCellAction(request, env, auth, tenant, cell, action);
	}

	return jsonResponse(env, { error: "not found" }, 404);
}
