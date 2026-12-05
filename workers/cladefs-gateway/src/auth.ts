// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

export interface KeyClassification {
	kind: string;
	immutable: boolean;
	browserReadable: boolean;
	browserWritable: boolean;
	createOnly: boolean;
	tenant?: string;
	cell?: string;
}

export interface ScopedTokenClaims {
	/** Tenant ID in cladefs base32 short form (e.g. "2"). */
	tenant: string;
	/** Optional allowlist of cell IDs (`<tenant>/<cell>`). Undefined means all cells of `tenant`. */
	cells?: string[];
	/** Allow reading (and KMS-unwrapping) shared base cells owned by other tenants. */
	readPublicBases?: boolean;
	/** Allow mutating operations (PUT objects, KMS wrap, fencing claims). */
	write?: boolean;
	/** Optional Unix epoch expiration in milliseconds. */
	expMs?: number;
}

export interface AuthContext {
	admin: boolean;
	tenant: string | null;
	cells: ReadonlySet<string> | null;
	readPublicBases: boolean;
	write: boolean;
}

export interface AuthEnv {
	CLADEFS_GATEWAY_TOKEN?: string;
	CLADEFS_SIGNING_SECRET?: string;
}

function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
	if (a.length !== b.length) return false;
	let diff = 0;
	for (let i = 0; i < a.length; i++) {
		diff |= a[i] ^ b[i];
	}
	return diff === 0;
}

function toBase64Url(bytes: Uint8Array): string {
	let binary = "";
	for (let i = 0; i < bytes.length; i++) {
		binary += String.fromCharCode(bytes[i]);
	}
	return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function fromBase64Url(str: string): Uint8Array | null {
	try {
		const padded =
			str.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (str.length % 4)) % 4);
		const binary = atob(padded);
		const out = new Uint8Array(binary.length);
		for (let i = 0; i < binary.length; i++) {
			out[i] = binary.charCodeAt(i);
		}
		return out;
	} catch {
		return null;
	}
}

async function importHmacKey(secret: string): Promise<CryptoKey> {
	return crypto.subtle.importKey(
		"raw",
		new TextEncoder().encode(secret),
		{ name: "HMAC", hash: "SHA-256" },
		false,
		["sign", "verify"],
	);
}

/**
 * Mints a signed, cell-scoped bearer token (`v1.<payload>.<sig>`) that a control plane (e.g.
 * Dockyard 7) hands to a browser `unkernel` session so the browser never holds admin or KMS master
 * credentials.
 */
export async function mintScopedToken(
	claims: ScopedTokenClaims,
	signingSecret: string,
): Promise<string> {
	const payload = toBase64Url(new TextEncoder().encode(JSON.stringify(claims)));
	const key = await importHmacKey(signingSecret);
	const sig = new Uint8Array(
		await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(`v1.${payload}`)),
	);
	return `v1.${payload}.${toBase64Url(sig)}`;
}

async function verifyScopedToken(
	token: string,
	signingSecret: string,
	nowMs: number,
): Promise<AuthContext | null> {
	const parts = token.split(".");
	if (parts.length !== 3 || parts[0] !== "v1") return null;
	const [, payloadB64, sigB64] = parts;
	const sig = fromBase64Url(sigB64);
	const payloadBytes = fromBase64Url(payloadB64);
	if (!sig || !payloadBytes) return null;

	const key = await importHmacKey(signingSecret);
	const expected = new Uint8Array(
		await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(`v1.${payloadB64}`)),
	);
	if (!constantTimeEqual(sig, expected)) return null;

	let raw: unknown;
	try {
		raw = JSON.parse(new TextDecoder().decode(payloadBytes));
	} catch {
		return null;
	}
	if (!raw || typeof raw !== "object") return null;
	const claims = raw as Partial<ScopedTokenClaims>;
	if (typeof claims.tenant !== "string" || claims.tenant.length === 0) return null;
	if (claims.expMs !== undefined) {
		if (
			typeof claims.expMs !== "number" ||
			!Number.isFinite(claims.expMs) ||
			nowMs > claims.expMs
		) {
			return null;
		}
	}
	const cells = Array.isArray(claims.cells)
		? new Set(claims.cells.filter((c): c is string => typeof c === "string"))
		: null;
	return {
		admin: false,
		tenant: claims.tenant,
		cells,
		readPublicBases: Boolean(claims.readPublicBases),
		write: Boolean(claims.write),
	};
}

/** Authenticates an incoming HTTP request from its `Authorization: Bearer ...` header. */
export async function authenticate(
	request: Request,
	env: AuthEnv,
	nowMs: number = Date.now(),
): Promise<AuthContext | null> {
	const header = request.headers.get("authorization");
	if (!header?.startsWith("Bearer ")) return null;
	const token = header.slice("Bearer ".length).trim();
	if (token.length === 0) return null;

	const enc = new TextEncoder();
	if (
		env.CLADEFS_GATEWAY_TOKEN &&
		constantTimeEqual(enc.encode(token), enc.encode(env.CLADEFS_GATEWAY_TOKEN))
	) {
		return {
			admin: true,
			tenant: null,
			cells: null,
			readPublicBases: true,
			write: true,
		};
	}

	if (env.CLADEFS_SIGNING_SECRET && token.startsWith("v1.")) {
		return verifyScopedToken(token, env.CLADEFS_SIGNING_SECRET, nowMs);
	}

	return null;
}

function normalizeShortId(id: string): string {
	const stripped = id.replace(/^0+/, "");
	return stripped.length === 0 ? "0" : stripped;
}

function normalizeCellId(cellId: string): string {
	const parts = cellId.split("/");
	if (parts.length !== 2) return cellId;
	return `${normalizeShortId(parts[0])}/${normalizeShortId(parts[1])}`;
}

/** Checks whether `auth` may access a cell (`<tenant>/<cell>`) for read or write operations. */
export function authorizeCell(
	auth: AuthContext,
	tenant: string,
	cellId: string,
	access: "read" | "write",
): boolean {
	if (auth.admin) return true;
	const normTenant = normalizeShortId(tenant);
	const normCell = normalizeCellId(cellId);
	const authTenant = auth.tenant ? normalizeShortId(auth.tenant) : null;
	if (access === "write") {
		if (!auth.write) return false;
		if (authTenant !== normTenant) return false;
		return auth.cells === null || auth.cells.has(normCell);
	}
	// Read access: own tenant/cell or shared base cells when readPublicBases is granted.
	if (authTenant === normTenant) {
		return auth.cells === null || auth.cells.has(normCell);
	}
	return auth.readPublicBases;
}

/**
 * Authorizes an object key access using `cladefs_wasm`'s authoritative {@link KeyClassification}.
 * Never exposes `kek`, `gc/*`, `hosts/*`, or unknown keys over HTTP, even for authenticated callers.
 */
export function authorizeObject(
	auth: AuthContext,
	key: string,
	classified: KeyClassification,
	access: "read" | "write" | "delete",
): boolean {
	if (access === "delete") {
		// Browsers never delete cell data directly; GC handles reclamation safely.
		return auth.admin && classified.browserReadable;
	}
	if (access === "read") {
		if (!classified.browserReadable) return false;
		if (!classified.tenant || !classified.cell) {
			// Bucket-wide readable metadata (`formats`, `identity`, `buckets`).
			return true;
		}
		return authorizeCell(auth, classified.tenant, classified.cell, "read");
	}
	// Write access.
	if (!classified.browserWritable) return false;
	if (!classified.tenant || !classified.cell) return false;
	if (authorizeCell(auth, classified.tenant, classified.cell, "write")) {
		return true;
	}
	// Allow a tenant with `readPublicBases` + `write` to publish its own read-evidence object
	// under a shared base cell: `tenants/<P>/cells/<C>/reads/<at>/<T>/<id>`.
	if (classified.kind === "evidence" && auth.write && auth.readPublicBases && auth.tenant) {
		const segments = key.split("/");
		if (
			segments.length === 8 &&
			segments[4] === "reads" &&
			normalizeShortId(segments[6]) === normalizeShortId(auth.tenant)
		) {
			return true;
		}
	}
	// Allow a tenant with `readPublicBases` + `write` to create its own O(1) fork reference
	// under a shared base cell: `tenants/<P>/cells/<C>/refs/<at>/<ChildTenant>.<ChildCell>`.
	if (classified.kind === "reference" && auth.write && auth.readPublicBases && auth.tenant) {
		const segments = key.split("/");
		if (segments.length === 7 && segments[4] === "refs") {
			const childParts = segments[6].split(".");
			if (childParts.length === 2) {
				const childTenant = normalizeShortId(childParts[0]);
				const childCell = normalizeShortId(childParts[1]);
				return authorizeCell(auth, childTenant, `${childTenant}/${childCell}`, "write");
			}
		}
	}
	return false;
}

/** Authorizes a prefix listing request (`GET /v1/list?prefix=...`). */
export function authorizeListPrefix(auth: AuthContext, prefix: string): boolean {
	if (auth.admin) return true;
	// Expect `tenants/<PaddedT>/cells/<PaddedC>/...`
	const match = /^tenants\/([^/]+)\/cells\/([^/]+)\//.exec(prefix);
	if (!match) return false;
	const tenant = normalizeShortId(match[1]);
	const cell = normalizeShortId(match[2]);
	return authorizeCell(auth, tenant, `${tenant}/${cell}`, "read");
}
