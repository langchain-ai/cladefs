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
	type ByteSpan,
	type ForeignReadScope,
	type HeadAuthSummary,
	type KeyClassification,
	type LiveObjectScope,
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
	checkpointKey,
	classifyKey,
	ensureWasmSync,
	headKey,
	inspectAuthenticatedCheckpointScope,
	inspectHead,
	kmsUnwrap,
	kmsWrap,
	materializeSharedCheckpoint,
	referenceKey,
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
	kekGeneration?: number;
	allowedForShared: boolean;
	deleted: boolean;
	shredded: boolean;
	forking: boolean;
	promoting: boolean;
	defaultTenant: boolean;
	hasSharedVersions: boolean;
}

interface CheckpointScope {
	through: number;
	maxLiveDekGen?: number;
	liveKeys: string[];
	liveObjects: LiveObjectScope[];
}

interface ForkOriginCheck {
	parent: string;
	at: number;
	epoch: number;
	versionId: string;
	referenceKey: string;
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
	forkCheck?: ForkOriginCheck;
}

// Keep authenticated immutable objects credential-isolated so shared intermediaries never serve
// one tenant's object to another (review 514 #3252).
const IMMUTABLE_CACHE_CONTROL = "private, max-age=31536000, immutable";
const MUTABLE_CACHE_CONTROL = "no-store";

// Bounded body limits to prevent Worker isolate memory exhaustion (review 514 #3280; review 522 #3357).
const MAX_JSON_BODY_BYTES = 256 * 1024;
const MAX_HEAD_BYTES = 1024 * 1024;
const MAX_OBJECT_UPLOAD_BYTES = 128 * 1024 * 1024;
const MAX_UNKNOWN_LENGTH_UPLOAD_BYTES = 4 * 1024 * 1024;
const MAX_FORK_LINEAGE_DEPTH = 8;

function baseHeaders(env: GatewayEnv, extra?: Record<string, string>): Headers {
	const h = new Headers(extra);
	h.set("cross-origin-resource-policy", env.CLADEFS_CORP || "same-origin");
	h.set("access-control-allow-origin", env.CLADEFS_CORS_ORIGIN || "*");
	h.set("access-control-allow-methods", "GET, HEAD, PUT, POST, DELETE, OPTIONS");
	h.set(
		"access-control-allow-headers",
		"authorization, content-type, range, if-match, if-none-match, x-cladefs-claim-secret, x-cladefs-fork-cell",
	);
	h.set(
		"access-control-expose-headers",
		"etag, content-length, content-range, x-cladefs-modified-ms, x-cladefs-immutable, x-cladefs-batch-fetches, x-cladefs-batch-coalesced, x-cladefs-fenced",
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

interface ForkHop {
	parent: string;
	at: number;
	epoch: number;
}

interface VerifiedForkLineage {
	/** Every hop from the caller's child up to `targetCell` (inclusive), for hop-by-hop intersection (#3431). */
	hops: ForkHop[];
	/** Matched hop pointing directly at `targetCell`. */
	targetAt: number;
	targetEpoch: number;
	isDirectParent: boolean;
}

/**
 * Verifies whether `forkCellHeader` names a live, caller-authorized completed fork cell whose
 * durable lineage (with verified R2 `refs/<at>/<child>` objects at every hop) reaches `targetCell`
 * (review 522 #3335, #3363; review 533 #3409; review 535 #3431).
 */
async function resolveForkLineage(
	env: GatewayEnv,
	auth: AuthContext,
	targetCell: string,
	forkCellHeader: string | null | undefined,
	access: "read" | "write",
	headCache?: Map<string, HeadSummary | null>,
): Promise<VerifiedForkLineage | null> {
	if (!forkCellHeader) return null;
	const canonicalFork = canonicalizeCell(forkCellHeader.trim());
	if (!canonicalFork || canonicalFork === targetCell) return null;
	const [forkTenant] = canonicalFork.split("/");
	if (!authorizeOwnCell(auth, forkTenant, canonicalFork, access)) {
		return null;
	}

	let cur = canonicalFork;
	const visited = new Set<string>([cur]);
	const hops: ForkHop[] = [];
	for (let depth = 0; depth < MAX_FORK_LINEAGE_DEPTH; depth++) {
		const info = await readHeadSummaryByCanonicalCell(env.BUCKET, cur, headCache);
		const h = info?.head;
		if (!h || h.deleted || h.shredded || h.forking || h.promoting) return null;
		if (!h.originParent || h.originAt === undefined || h.originEpoch === undefined) {
			return null;
		}
		// Every hop must have a durable clone reference in R2 keeping parent data alive.
		ensureWasmSync();
		const refKey = referenceKey(h.originParent, h.originAt, cur);
		const refMeta = await env.BUCKET.head(refKey);
		if (!refMeta) return null;

		hops.push({ parent: h.originParent, at: h.originAt, epoch: h.originEpoch });
		if (h.originParent === targetCell) {
			return {
				hops,
				targetAt: h.originAt,
				targetEpoch: h.originEpoch,
				isDirectParent: depth === 0,
			};
		}
		if (access === "write") {
			// Evidence writes only target the child's direct parent origin.
			return null;
		}
		if (visited.has(h.originParent)) return null;
		visited.add(h.originParent);
		cur = h.originParent;
	}
	return null;
}

function intersectByteSpans(a: readonly ByteSpan[], b: readonly ByteSpan[]): ByteSpan[] {
	const out: ByteSpan[] = [];
	let i = 0;
	let j = 0;
	while (i < a.length && j < b.length) {
		const start = Math.max(a[i].start, b[j].start);
		const end = Math.min(a[i].end, b[j].end);
		if (end > start) {
			out.push({ start, end });
		}
		if (a[i].end < b[j].end) i++;
		else j++;
	}
	return out;
}

function mergeByteSpans(a: ByteSpan[], b: ByteSpan[]): ByteSpan[] {
	const all = [...a, ...b].sort((x, y) => x.start - y.start || x.end - y.end);
	const out: ByteSpan[] = [];
	for (const s of all) {
		if (s.end <= s.start) continue;
		const last = out[out.length - 1];
		if (last && s.start <= last.end) {
			last.end = Math.max(last.end, s.end);
		} else {
			out.push({ start: s.start, end: s.end });
		}
	}
	return out;
}

function isRangeCoveredBySpans(
	start: number,
	endExclusive: number,
	spans: readonly ByteSpan[],
): boolean {
	if (endExclusive <= start) return true;
	let covered = start;
	for (const s of spans) {
		if (s.end <= covered) continue;
		if (s.start > covered) return false;
		covered = Math.max(covered, s.end);
		if (covered >= endExclusive) return true;
	}
	return covered >= endExclusive;
}

function addLiveObjectScope(
	liveKeys: Set<string>,
	liveObjects: Map<string, LiveObjectScope>,
	item: LiveObjectScope,
): void {
	liveKeys.add(item.key);
	const prev = liveObjects.get(item.key);
	if (!prev) {
		liveObjects.set(item.key, {
			...item,
			allowedRanges: item.allowedRanges.map((r) => ({ ...r })),
		});
		return;
	}
	prev.fullObject = prev.fullObject || item.fullObject;
	prev.allowedRanges = mergeByteSpans(prev.allowedRanges, item.allowedRanges);
}

/**
 * Resolves the MAC-authenticated live object keys, per-object stored byte ranges, authorized
 * `(at, epoch)` points, and live data DEK generation cap for foreign reads of `targetCell`
 * (review 522 #3334, #3335, #3336; review 533 #3408, #3409, #3410, #3411).
 */
async function resolveForeignReadScope(
	env: GatewayEnv,
	auth: AuthContext,
	targetCell: string,
	targetHead: HeadSummary,
	forkCellHeader: string | null | undefined,
	headCache?: Map<string, HeadSummary | null>,
	scopeCache?: Map<string, ForeignReadScope>,
	onlyKey?: string,
	needDekCap = false,
): Promise<ForeignReadScope> {
	const cacheKey = `${targetCell}|${forkCellHeader ?? ""}|${onlyKey ?? "*"}|${needDekCap ? "1" : "0"}`;
	const cached = scopeCache?.get(cacheKey);
	if (cached) return cached;

	const forkLineage = await resolveForkLineage(
		env,
		auth,
		targetCell,
		forkCellHeader,
		"read",
		headCache,
	);
	const hasAuthorizedFork = forkLineage !== null;
	const canPublic = canProbeForeignSharedBase(auth, targetCell);

	const pointMap = new Map<string, { at: number; epoch: number }>();
	if (forkLineage?.isDirectParent) {
		pointMap.set(`${forkLineage.targetAt}:${forkLineage.targetEpoch}`, {
			at: forkLineage.targetAt,
			epoch: forkLineage.targetEpoch,
		});
	}
	if (canPublic) {
		for (const v of targetHead.versions) {
			if (targetHead.defaultTenant || v.shared) {
				pointMap.set(`${v.at}:${v.epoch}`, { at: v.at, epoch: v.epoch });
			}
		}
	}

	const authorizedPoints = [...pointMap.values()];
	const liveKeys = new Set<string>();
	const liveObjects = new Map<string, LiveObjectScope>();
	let maxDekGen: number | null = null;

	// MAC-authenticate checkpoints under `CLADEFS_MASTER_KEY` with O(1) bounded R2 subrequests
	// (`onlyKey` restricts tail inspection to the single requested object; review 533 #3408-#3411;
	// review 535 #3431, #3435, #3436).
	if (env.CLADEFS_MASTER_KEY && (!targetHead.defaultTenant || !canPublic)) {
		ensureWasmSync();
		const bridge = createR2Bridge(env.BUCKET);

		// 1. Direct checkpoints on `targetCell` (shared versions + direct fork cut).
		for (const p of authorizedPoints) {
			const cKey = checkpointKey(targetCell, p.at, p.epoch);
			const obj = await env.BUCKET.get(cKey);
			if (!obj) continue;
			try {
				const bytes = new Uint8Array(await obj.arrayBuffer());
				const parsed = JSON.parse(
					await inspectAuthenticatedCheckpointScope(
						bridge,
						env.CLADEFS_MASTER_KEY,
						targetCell,
						p.at,
						bytes,
						onlyKey,
						needDekCap,
					),
				) as CheckpointScope;
				for (const k of parsed.liveKeys) {
					liveKeys.add(k);
				}
				for (const item of parsed.liveObjects) {
					addLiveObjectScope(liveKeys, liveObjects, item);
				}
				if (parsed.maxLiveDekGen !== undefined) {
					maxDekGen =
						maxDekGen === null ? parsed.maxLiveDekGen : Math.max(maxDekGen, parsed.maxLiveDekGen);
				}
			} catch {
				// Fail closed on unauthenticated or mismatched checkpoints (#3410).
			}
		}

		// 2. Nested fork (`child -> mid -> ... -> targetCell`): intersect BOTH live keys AND per-
		//    object byte spans across EVERY hop's MAC-authenticated checkpoint so neither an
		//    intermediate signer nor an earlier ancestor cut can widen grants (review 533 #3409;
		//    review 535 #3431).
		if (forkLineage && !forkLineage.isDirectParent) {
			let intersectedKeys: Set<string> | null = null;
			let intersectedObj: LiveObjectScope | null = null;
			let hopFailed = false;

			for (const hop of forkLineage.hops) {
				const hopCkptKey = checkpointKey(hop.parent, hop.at, hop.epoch);
				const obj = await env.BUCKET.get(hopCkptKey);
				if (!obj) {
					hopFailed = true;
					break;
				}
				try {
					const bytes = new Uint8Array(await obj.arrayBuffer());
					const parsed = JSON.parse(
						await inspectAuthenticatedCheckpointScope(
							bridge,
							env.CLADEFS_MASTER_KEY,
							hop.parent,
							hop.at,
							bytes,
							onlyKey,
							false,
						),
					) as CheckpointScope;
					const hopKeys = new Set<string>(
						parsed.liveKeys.filter((k) => classify(k).cell === targetCell),
					);
					if (intersectedKeys === null) {
						intersectedKeys = hopKeys;
					} else {
						for (const k of intersectedKeys) {
							if (!hopKeys.has(k)) intersectedKeys.delete(k);
						}
					}
					if (onlyKey) {
						const matched = parsed.liveObjects.find((item) => item.key === onlyKey) ?? null;
						if (!matched) {
							intersectedObj = null;
							hopFailed = true;
							break;
						}
						if (intersectedObj === null) {
							intersectedObj = {
								...matched,
								allowedRanges: matched.allowedRanges.map((r) => ({ ...r })),
							};
						} else {
							intersectedObj = {
								key: matched.key,
								fullObject: intersectedObj.fullObject && matched.fullObject,
								tailStart: matched.tailStart,
								tailEnd: matched.tailEnd,
								allowedRanges: intersectByteSpans(
									intersectedObj.allowedRanges,
									matched.allowedRanges,
								),
							};
						}
					}
				} catch {
					hopFailed = true;
					break;
				}
			}

			if (!hopFailed && intersectedKeys) {
				for (const k of intersectedKeys) {
					liveKeys.add(k);
				}
				if (intersectedObj && intersectedObj.allowedRanges.length > 0) {
					addLiveObjectScope(liveKeys, liveObjects, intersectedObj);
				}
			}
		}
	}

	const scope: ForeignReadScope = {
		liveKeys,
		liveObjects,
		authorizedPoints,
		hasAuthorizedFork,
		maxDekGen,
	};
	scopeCache?.set(cacheKey, scope);
	return scope;
}

/**
 * Authorizes an object key access asynchronously, verifying foreign shared-base and completed-fork
 * access against MAC-authenticated R2 `head` + checkpoint live object scopes (review 514 #3248,
 * #3250; review 522 #3334, #3335, #3363; review 533 #3408, #3409, #3410, #3416).
 */
async function authorizeObjectWithScope(
	env: GatewayEnv,
	auth: AuthContext,
	classified: KeyClassification,
	objectKey: string,
	access: "read" | "write" | "delete",
	forkCellHeader?: string | null,
	headCache?: Map<string, HeadSummary | null>,
	scopeCache?: Map<string, ForeignReadScope>,
): Promise<{ allowed: boolean; foreignLiveObject?: LiveObjectScope }> {
	if (access === "delete") {
		return { allowed: auth.admin && classified.browserReadable };
	}
	if (access === "read") {
		if (!classified.browserReadable) return { allowed: false };
		if (!classified.tenant || !classified.cell) {
			// Bucket-wide readable metadata (`formats`, `identity`, `buckets`).
			return { allowed: true };
		}
		if (authorizeOwnCell(auth, classified.tenant, classified.cell, "read")) {
			return { allowed: true };
		}
		if (!forkCellHeader && !canProbeForeignSharedBase(auth, classified.cell)) {
			// Still allow a caller to read back its OWN writable child's reference during fork
			// retry (`409 AlreadyExists` confirmation; review 533 #3416).
			if (classified.kind !== "reference") {
				return { allowed: false };
			}
		}
		const headInfo = await readHeadSummaryByCanonicalCell(env.BUCKET, classified.cell, headCache);
		if (!headInfo) return { allowed: false };
		const onlyKey =
			classified.kind === "segment" || classified.kind === "extent" ? objectKey : undefined;
		const scope = await resolveForeignReadScope(
			env,
			auth,
			classified.cell,
			headInfo.head,
			forkCellHeader,
			headCache,
			scopeCache,
			onlyKey,
			false,
		);
		const allowed = authorizeForeignSharedRead(auth, headInfo.head, classified, objectKey, scope);
		if (!allowed) return { allowed: false };
		const foreignLiveObject =
			classified.kind === "segment" || classified.kind === "extent"
				? scope.liveObjects.get(objectKey)
				: undefined;
		return { allowed: true, foreignLiveObject };
	}

	// Write access.
	if (!classified.browserWritable) return { allowed: false };
	if (!classified.tenant || !classified.cell) return { allowed: false };
	if (authorizeOwnCell(auth, classified.tenant, classified.cell, "write")) {
		return { allowed: true };
	}
	// Scoped foreign shared-base writes: ONLY evidence (tied to a writable fork child or explicit
	// writeEvidence grant) and fork references against a verified shared/default parent version at
	// the exact segment `at` (review 514 #3250; review 522 #3363).
	if ((classified.kind === "evidence" || classified.kind === "reference") && auth.write) {
		if (
			classified.kind === "reference" &&
			(!auth.readPublicBases || !canProbeForeignSharedBase(auth, classified.cell))
		) {
			return { allowed: false };
		}
		const parentHead = await readHeadSummaryByCanonicalCell(env.BUCKET, classified.cell, headCache);
		const writableFork =
			classified.kind === "evidence"
				? await resolveForkLineage(env, auth, classified.cell, forkCellHeader, "write", headCache)
				: null;
		return {
			allowed: authorizeForeignSharedWrite(
				auth,
				classified,
				parentHead?.head ?? null,
				writableFork?.targetAt ?? null,
			),
		};
	}
	return { allowed: false };
}

async function authorizeObjectAsync(
	env: GatewayEnv,
	auth: AuthContext,
	classified: KeyClassification,
	objectKey: string,
	access: "read" | "write" | "delete",
	forkCellHeader?: string | null,
	headCache?: Map<string, HeadSummary | null>,
	scopeCache?: Map<string, ForeignReadScope>,
): Promise<boolean> {
	const res = await authorizeObjectWithScope(
		env,
		auth,
		classified,
		objectKey,
		access,
		forkCellHeader,
		headCache,
		scopeCache,
	);
	return res.allowed;
}

async function handleHeadPut(
	request: Request,
	env: GatewayEnv,
	auth: AuthContext,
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

	// Read authoritative current R2 head AND bucket `formats` ratchet (review 514 #3249, #3251;
	// review 522 #3339, #3340, #3341).
	const [prevObj, formatsObj] = await Promise.all([env.BUCKET.get(key), env.BUCKET.get("formats")]);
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
	const formatsBytes = formatsObj ? new Uint8Array(await formatsObj.arrayBuffer()) : undefined;

	ensureWasmSync();
	let transition: HeadTransition;
	try {
		transition = JSON.parse(
			validateHeadTransition(canonicalCell, formatsBytes, prevBytes, nextBytes),
		) as HeadTransition;
	} catch (err: unknown) {
		const message = err instanceof Error ? err.message : String(err);
		const lower = message.toLowerCase();
		const status =
			lower.includes("stale") || lower.includes("fenced") || lower.includes("deleted") ? 409 : 400;
		return jsonResponse(env, { error: message }, status);
	}

	// Enforce native fork protocol server-side on `Made::Forking` birth and `Forking -> Clone`
	// finalization (parent existence, exact shared/default version, caller authorization, and
	// durable clone reference in R2; review 522 #3340).
	if (transition.forkCheck) {
		const fc = transition.forkCheck;
		const parentInfo = await readHeadSummaryByCanonicalCell(env.BUCKET, fc.parent);
		const parentHead = parentInfo?.head;
		if (
			!parentHead ||
			parentHead.deleted ||
			parentHead.shredded ||
			parentHead.forking ||
			parentHead.promoting
		) {
			return jsonResponse(env, { error: "fork parent head is missing or unavailable" }, 403);
		}
		const matchedVer = parentHead.versions.find(
			(v) => v.id === fc.versionId && v.at === fc.at && v.epoch === fc.epoch,
		);
		if (!matchedVer) {
			return jsonResponse(env, { error: "fork parent version does not match head" }, 403);
		}
		const [parentTenant] = fc.parent.split("/");
		const isOwnParent = authorizeOwnCell(auth, parentTenant, fc.parent, "read");
		if (!isOwnParent) {
			if (
				!canProbeForeignSharedBase(auth, fc.parent) ||
				(!parentHead.defaultTenant && !matchedVer.shared)
			) {
				return jsonResponse(env, { error: "forbidden fork of unshared parent version" }, 403);
			}
		}
		if (transition.isForkFinalize) {
			const refMeta = await env.BUCKET.head(fc.referenceKey);
			if (!refMeta) {
				return jsonResponse(
					env,
					{ error: "cannot finalize fork before durable parent reference exists" },
					409,
				);
			}
		}
	}

	// Enforce KEK registration, active writer fencing, and per-claim secret binding via the
	// canonical cell's DO (review 514 #3249, #3251, #3268; review 522 #3338).
	const claimSecret = request.headers.get("x-cladefs-claim-secret");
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
			claimSecret,
			isAdmin: auth.admin,
			addedKeks: transition.addedKeks,
			observedHeadToken: transition.isCreate ? undefined : transition.prevToken,
			observedHeadHolder: transition.isCreate ? undefined : transition.prevHolder,
		}),
	});
	if (!checkResp.ok) {
		const text = await checkResp.text();
		// Map fencing rejections on CAS updates (`mode === "update"`) to 412 Precondition Failed
		// with `x-cladefs-fenced: 1` so `bucket::update` surfaces terminal `Precondition` ->
		// `Error::Fenced` instead of retrying `AlreadyExists` forever (review 522 #3358).
		const respStatus = mode === "update" && checkResp.status === 409 ? 412 : checkResp.status;
		const extra: Record<string, string> = {
			"content-type": "application/json",
			"cache-control": MUTABLE_CACHE_CONTROL,
		};
		if (checkResp.status === 409) {
			extra["x-cladefs-fenced"] = "1";
		}
		return new Response(text, {
			status: respStatus,
			headers: baseHeaders(env, extra),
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

	// If this CAS established a new active writer epoch in R2, promote the DO active holder via
	// the server-only `/internal-activate` endpoint so public `/activate` can never forge this
	// privilege (review 514 #3278; review 522 #3337; review 535 #3429).
	if (transition.isTakeover && transition.nextHolder !== "0") {
		await stub.fetch("https://fence.internal/internal-activate", {
			method: "POST",
			headers: { "content-type": "application/json" },
			body: JSON.stringify({
				holder: transition.nextHolder,
				token: transition.nextToken,
				claimSecret: claimSecret ?? undefined,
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
	const forkCellHeader = request.headers.get("x-cladefs-fork-cell");

	if (request.method === "GET" || request.method === "HEAD") {
		const authz = await authorizeObjectWithScope(
			env,
			auth,
			classified,
			key,
			"read",
			forkCellHeader,
		);
		if (!authz.allowed) {
			return jsonResponse(env, { error: "forbidden", kind: classified.kind }, 403);
		}
		const liveObj = authz.foreignLiveObject;
		const partialSegment = liveObj !== undefined && !liveObj.fullObject;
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
			// On partially-live packed foreign segments, reject open-ended ranges, oversized
			// suffix reads, or bounded ranges outside live part/tail spans (review 533 #3408).
			if (partialSegment) {
				if (parsed.kind === "open") {
					return jsonResponse(
						env,
						{ error: "open-ended range forbidden on partially-live shared segment" },
						403,
					);
				}
				if (parsed.kind === "suffix" && parsed.suffix > 256 * 1024) {
					return jsonResponse(
						env,
						{ error: "oversized suffix read forbidden on partially-live shared segment" },
						403,
					);
				}
				if (
					parsed.kind === "bounded" &&
					!isRangeCoveredBySpans(parsed.start, parsed.endInclusive + 1, liveObj.allowedRanges)
				) {
					return jsonResponse(
						env,
						{ error: "requested byte range includes discarded extents" },
						403,
					);
				}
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

			// For suffix tail reads (`object::tail`, `bytes=-65536`) on a partially-live packed
			// segment, zero-mask any bytes outside `liveObj.allowedRanges` so discarded ciphertext
			// parts preceding the tail are never sent over the wire while preserving `frame.size()`
			// alignment for `object::tail` (review 533 #3408).
			let responseBody: ReadableStream | Uint8Array | null = obj.body;
			if (partialSegment && parsed.kind === "suffix") {
				if (rangeLen > 256 * 1024) {
					return jsonResponse(
						env,
						{ error: "oversized suffix read forbidden on partially-live shared segment" },
						403,
					);
				}
				const raw = new Uint8Array(await obj.arrayBuffer());
				const masked = new Uint8Array(raw.byteLength);
				for (const span of liveObj.allowedRanges) {
					const s = Math.max(span.start, rangeStart);
					const e = Math.min(span.end, rangeStart + raw.byteLength);
					if (e > s) {
						masked.set(raw.subarray(s - rangeStart, e - rangeStart), s - rangeStart);
					}
				}
				responseBody = masked;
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
			return new Response(responseBody, { status: 206, headers });
		}

		// Disallow whole-object GET on partially-live packed foreign segments so discarded parts
		// are never served (review 533 #3408).
		if (partialSegment) {
			return jsonResponse(
				env,
				{ error: "full-object read forbidden on partially-live shared segment" },
				403,
			);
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
		if (!(await authorizeObjectAsync(env, auth, classified, key, "write", forkCellHeader))) {
			return jsonResponse(env, { error: "forbidden", kind: classified.kind }, 403);
		}
		if (classified.kind === "head") {
			return handleHeadPut(request, env, auth, key, classified);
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

		// Stream non-head PUT body directly to R2 when Content-Length is known. Unknown-length
		// uploads are capped to MAX_UNKNOWN_LENGTH_UPLOAD_BYTES (4 MiB) so chunked uploads can
		// never blow the Worker isolate's 128 MiB memory budget (review 514 #3280; review 522 #3357).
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
			const bodyRes = await readBoundedBytes(request, MAX_UNKNOWN_LENGTH_UPLOAD_BYTES);
			if (!bodyRes.ok) {
				const status = bodyRes.status === 413 ? 411 : bodyRes.status;
				const error =
					status === 411
						? `Content-Length header is required for uploads exceeding ${MAX_UNKNOWN_LENGTH_UPLOAD_BYTES} bytes`
						: bodyRes.error;
				return jsonResponse(env, { error }, status);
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
		if (!(await authorizeObjectAsync(env, auth, classified, key, "delete", forkCellHeader))) {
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
	const forkCellHeader = request.headers.get("x-cladefs-fork-cell");
	const headCache = new Map<string, HeadSummary | null>();
	const scopeCache = new Map<string, ForeignReadScope>();
	let foreignScoped = false;

	if (!auth.admin) {
		const parsed = parseListPrefixCell(prefix);
		if (!parsed) {
			return jsonResponse(env, { error: "forbidden prefix" }, 403);
		}
		if (!authorizeOwnCell(auth, parsed.tenant, parsed.cellId, "read")) {
			if (!forkCellHeader && !canProbeForeignSharedBase(auth, parsed.cellId)) {
				return jsonResponse(env, { error: "forbidden prefix" }, 403);
			}
			const canonical = canonicalizeCell(parsed.cellId);
			if (!canonical) {
				return jsonResponse(env, { error: "forbidden prefix" }, 403);
			}
			const headInfo = await readHeadSummaryByCanonicalCell(env.BUCKET, canonical, headCache);
			if (!headInfo) {
				return jsonResponse(env, { error: "forbidden prefix" }, 403);
			}
			const scope = await resolveForeignReadScope(
				env,
				auth,
				canonical,
				headInfo.head,
				forkCellHeader,
				headCache,
				scopeCache,
			);
			if (!authorizeForeignSharedRead(auth, headInfo.head, undefined, undefined, scope)) {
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
			if (
				await authorizeObjectAsync(
					env,
					auth,
					c,
					obj.key,
					"read",
					forkCellHeader,
					headCache,
					scopeCache,
				)
			) {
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
	const forkCellHeader = request.headers.get("x-cladefs-fork-cell");
	const headCache = new Map<string, HeadSummary | null>();
	const scopeCache = new Map<string, ForeignReadScope>();
	try {
		const result = await executeBatch(
			env.BUCKET,
			parsed.value,
			classify,
			async (key, classified, item) => {
				const authz = await authorizeObjectWithScope(
					env,
					auth,
					classified,
					key,
					"read",
					forkCellHeader,
					headCache,
					scopeCache,
				);
				if (!authz.allowed) return false;
				const liveObj = authz.foreignLiveObject;
				if (liveObj && !liveObj.fullObject) {
					// On partially-live packed segments, batch items MUST be bounded ranges inside
					// live part/tail spans (review 533 #3408).
					if (item.start === undefined || item.end === undefined || item.suffix !== undefined) {
						return false;
					}
					return isRangeCoveredBySpans(item.start, item.end, liveObj.allowedRanges);
				}
				return true;
			},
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

	// op === "unwrap": verify cell authorization, live/unshredded R2 head presence, AND for
	// foreign callers cap KEK unwraps to the exact DEK generations signing the authorized shared
	// version / completed fork checkpoint (review 514 #3248, #3249; review 522 #3335, #3336).
	const forkCellHeader = request.headers.get("x-cladefs-fork-cell");
	const isOwnOrAdmin = authorizeOwnCell(auth, tenant, canonicalCell, "read");
	if (!isOwnOrAdmin && !forkCellHeader && !canProbeForeignSharedBase(auth, canonicalCell)) {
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

	let maxSharedDekGen: number | undefined;
	let foreignScope: ForeignReadScope | null = null;
	if (!isOwnOrAdmin) {
		let headSummary: HeadSummary;
		try {
			headSummary = JSON.parse(inspectHead(canonicalCell, headBytes)) as HeadSummary;
		} catch (err: unknown) {
			const message = err instanceof Error ? err.message : String(err);
			return jsonResponse(env, { error: message }, 400);
		}
		foreignScope = await resolveForeignReadScope(
			env,
			auth,
			canonicalCell,
			headSummary,
			forkCellHeader,
			undefined,
			undefined,
			undefined,
			true,
		);
		if (!authorizeForeignSharedRead(auth, headSummary, undefined, undefined, foreignScope)) {
			return jsonResponse(env, { error: "foreign cell has no authorized shared versions" }, 403);
		}
		const canPublic = canProbeForeignSharedBase(auth, canonicalCell);
		if (!headSummary.defaultTenant || !canPublic) {
			if (foreignScope.maxDekGen === null) {
				return jsonResponse(
					env,
					{
						error: "shared version checkpoint must be materialized before foreign KMS unwrap",
					},
					403,
				);
			}
			maxSharedDekGen = foreignScope.maxDekGen;
		}
	}

	let check: KekHeadCheck;
	try {
		check = JSON.parse(
			verifyHeadKek(canonicalCell, headBytes, wrapped, maxSharedDekGen),
		) as KekHeadCheck;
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
	if (!isOwnOrAdmin && !check.allowedForShared) {
		return jsonResponse(
			env,
			{ error: "wrapped KEK is outside authorized shared version scope" },
			403,
		);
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
		const forkCellHeader = request.headers.get("x-cladefs-fork-cell");
		const isOwn = authorizeOwnCell(auth, canonicalTenant, canonicalCell, "read");
		if (!isOwn && !forkCellHeader && !canProbeForeignSharedBase(auth, canonicalCell)) {
			return jsonResponse(env, { error: "forbidden" }, 403);
		}
		const summary = await readHeadSummaryByCanonicalCell(env.BUCKET, canonicalCell);
		if (!summary) return jsonResponse(env, { error: "not found" }, 404);
		if (!isOwn) {
			const scope = await resolveForeignReadScope(
				env,
				auth,
				canonicalCell,
				summary.head,
				forkCellHeader,
			);
			if (!authorizeForeignSharedRead(auth, summary.head, undefined, undefined, scope)) {
				return jsonResponse(env, { error: "forbidden" }, 403);
			}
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

	// Strictly allowlist public request fields forwarded to `CELL_FENCE` so callers can NEVER
	// smuggle privileged flags (`isAdmin`, `internalFromHeadPut`, `observedHead*`; review 535
	// #3429).
	const stub = env.CELL_FENCE.get(env.CELL_FENCE.idFromName(canonicalCell));
	const claimSecret =
		typeof parsed.value.claimSecret === "string"
			? parsed.value.claimSecret
			: (request.headers.get("x-cladefs-claim-secret") ?? undefined);
	const forwarded = {
		holder: parsed.value.holder,
		token: parsed.value.token,
		softTtlMs: parsed.value.softTtlMs,
		force: parsed.value.force,
		claimSecret,
		isAdmin: auth.admin,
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
