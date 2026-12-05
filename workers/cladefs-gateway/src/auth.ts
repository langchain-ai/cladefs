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
	defaultTenant: boolean;
	segment?: number;
	epoch?: number;
	referenceChild?: string;
	evidenceTenant?: string;
}

export interface HeadVersionSummary {
	id: string;
	at: number;
	epoch: number;
	shared: boolean;
}

export interface HeadAuthSummary {
	cell: string;
	deleted: boolean;
	shredded: boolean;
	forking: boolean;
	promoting: boolean;
	defaultTenant: boolean;
	end: number;
	versions: HeadVersionSummary[];
}

export interface ScopedTokenClaims {
	/** Tenant ID in cladefs base32 short form (e.g. "2"). */
	tenant: string;
	/** Optional allowlist of own-tenant cell IDs (`<tenant>/<cell>`). Undefined means all cells of `tenant`. */
	cells?: string[];
	/** Allow reading (and KMS-unwrapping) shared base versions owned by other tenants. */
	readPublicBases?: boolean;
	/** Optional allowlist of foreign shared base cell IDs (`<tenant>/<cell>`) when `readPublicBases` is true. */
	sharedBases?: string[];
	/** Allow mutating operations (PUT objects, KMS wrap, fencing claims). */
	write?: boolean;
	/**
	 * Explicit grant allowing read-evidence uploads against foreign shared base versions even
	 * without a writable fork child association (review 522 #3363).
	 */
	writeEvidence?: boolean;
	/** Optional Unix epoch expiration in milliseconds. */
	expMs?: number;
}

export interface AuthContext {
	admin: boolean;
	tenant: string | null;
	cells: ReadonlySet<string> | null;
	readPublicBases: boolean;
	sharedBases: ReadonlySet<string> | null;
	write: boolean;
	writeEvidence: boolean;
}

export interface ByteSpan {
	start: number;
	end: number;
}

export interface LiveObjectScope {
	key: string;
	fullObject: boolean;
	tailStart: number;
	tailEnd: number;
	allowedRanges: ByteSpan[];
}

export interface ForeignReadScope {
	/** Exact R2 object keys live in the authorized shared version(s) / fork checkpoint(s). */
	liveKeys: ReadonlySet<string>;
	/** Per-object stored byte range scope for packed segments (review 533 #3408). */
	liveObjects: ReadonlyMap<string, LiveObjectScope>;
	/** Exact (at, epoch) version points authorized for checkpoints and read evidence. */
	authorizedPoints: ReadonlyArray<{ at: number; epoch: number }>;
	/** True when caller holds a verified completed fork referencing this parent (survives unshare). */
	hasAuthorizedFork: boolean;
	/** Highest live data DEK generation across authorized checkpoints, or null if none materialized. */
	maxDekGen: number | null;
}

export interface AuthEnv {
	CLADEFS_GATEWAY_TOKEN?: string;
	CLADEFS_SIGNING_SECRET?: string;
}

// Exact cladefs `base32_id` Crockford alphabet (digits + lowercase excluding i, l, o, u), 1..13
// chars, bounded to `u64::MAX` (`fzzzzzzzzzzzz`; review 522 #3364).
const BASE32_DIGITS = "0123456789abcdefghjkmnpqrstvwxyz";
const MAX_U64 = 18446744073709551615n;

export function normalizeShortId(id: string): string | null {
	if (id.length === 0 || id.length > 13) return null;
	let value = 0n;
	for (let i = 0; i < id.length; i++) {
		const digit = BASE32_DIGITS.indexOf(id[i]);
		if (digit < 0) return null;
		value = value * 32n + BigInt(digit);
		if (value > MAX_U64) return null;
	}
	const stripped = id.replace(/^0+/, "");
	return stripped.length === 0 ? "0" : stripped;
}

export function normalizeCellId(cellId: string): string | null {
	const parts = cellId.split("/");
	if (parts.length !== 2) return null;
	const tenant = normalizeShortId(parts[0]);
	const cell = normalizeShortId(parts[1]);
	if (!tenant || !cell) return null;
	return `${tenant}/${cell}`;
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
 * Strictly validates and canonicalizes scoped token claims on both mint and verify so malformed
 * claims can never broaden access (review 514 #3283).
 */
function parseAndValidateClaims(
	raw: unknown,
	nowMs?: number,
): {
	canonical: ScopedTokenClaims;
	auth: AuthContext;
} | null {
	if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
	const obj = raw as Record<string, unknown>;

	if (typeof obj.tenant !== "string") return null;
	const tenant = normalizeShortId(obj.tenant);
	if (!tenant) return null;

	let cells: Set<string> | null = null;
	let canonicalCells: string[] | undefined;
	if (obj.cells !== undefined) {
		if (!Array.isArray(obj.cells)) return null;
		cells = new Set<string>();
		canonicalCells = [];
		for (const item of obj.cells) {
			if (typeof item !== "string") return null;
			const norm = normalizeCellId(item);
			if (!norm) return null;
			if (!cells.has(norm)) {
				cells.add(norm);
				canonicalCells.push(norm);
			}
		}
	}

	let sharedBases: Set<string> | null = null;
	let canonicalSharedBases: string[] | undefined;
	if (obj.sharedBases !== undefined) {
		if (!Array.isArray(obj.sharedBases)) return null;
		sharedBases = new Set<string>();
		canonicalSharedBases = [];
		for (const item of obj.sharedBases) {
			if (typeof item !== "string") return null;
			const norm = normalizeCellId(item);
			if (!norm) return null;
			if (!sharedBases.has(norm)) {
				sharedBases.add(norm);
				canonicalSharedBases.push(norm);
			}
		}
	}

	let readPublicBases = false;
	if (obj.readPublicBases !== undefined) {
		if (typeof obj.readPublicBases !== "boolean") return null;
		readPublicBases = obj.readPublicBases;
	}

	let write = false;
	if (obj.write !== undefined) {
		if (typeof obj.write !== "boolean") return null;
		write = obj.write;
	}

	let writeEvidence = false;
	if (obj.writeEvidence !== undefined) {
		if (typeof obj.writeEvidence !== "boolean") return null;
		writeEvidence = obj.writeEvidence;
	}

	let expMs: number | undefined;
	if (obj.expMs !== undefined) {
		if (typeof obj.expMs !== "number" || !Number.isFinite(obj.expMs) || obj.expMs < 0) {
			return null;
		}
		if (nowMs !== undefined && nowMs > obj.expMs) return null;
		expMs = obj.expMs;
	}

	const canonical: ScopedTokenClaims = {
		tenant,
		...(canonicalCells !== undefined ? { cells: canonicalCells } : {}),
		...(readPublicBases ? { readPublicBases } : {}),
		...(canonicalSharedBases !== undefined ? { sharedBases: canonicalSharedBases } : {}),
		...(write ? { write } : {}),
		...(writeEvidence ? { writeEvidence } : {}),
		...(expMs !== undefined ? { expMs } : {}),
	};

	const auth: AuthContext = {
		admin: false,
		tenant,
		cells,
		readPublicBases,
		sharedBases,
		write,
		writeEvidence,
	};

	return { canonical, auth };
}

/**
 * Mints a signed, cell-scoped bearer token (`v1.<payload>.<sig>`) that a control plane (e.g.
 * Dockyard 7) hands to a browser `unkernel` session so the browser never holds admin or KMS master
 * credentials. Rejects malformed claims up front (review 514 #3283).
 */
export async function mintScopedToken(
	claims: ScopedTokenClaims,
	signingSecret: string,
): Promise<string> {
	const validated = parseAndValidateClaims(claims);
	if (!validated) {
		throw new Error("invalid scoped token claims");
	}
	const payload = toBase64Url(new TextEncoder().encode(JSON.stringify(validated.canonical)));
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
	const validated = parseAndValidateClaims(raw, nowMs);
	return validated ? validated.auth : null;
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
			sharedBases: null,
			write: true,
			writeEvidence: true,
		};
	}

	if (env.CLADEFS_SIGNING_SECRET && token.startsWith("v1.")) {
		return verifyScopedToken(token, env.CLADEFS_SIGNING_SECRET, nowMs);
	}

	return null;
}

/**
 * Checks whether `auth` directly owns `cellId` (own tenant + `cells` allowlist, or admin).
 * Never grants access to another tenant's cells — foreign shared bases MUST be verified against
 * their authoritative R2 `head` via {@link authorizeForeignSharedRead} /
 * {@link authorizeForeignSharedWrite} (review 514 #3248, #3250).
 */
export function authorizeOwnCell(
	auth: AuthContext,
	tenant: string,
	cellId: string,
	access: "read" | "write",
): boolean {
	if (auth.admin) return true;
	const normTenant = normalizeShortId(tenant);
	const normCell = normalizeCellId(cellId);
	if (!normTenant || !normCell || !auth.tenant) return false;
	if (access === "write" && !auth.write) return false;
	if (auth.tenant !== normTenant) return false;
	return auth.cells === null || auth.cells.has(normCell);
}

/**
 * Checks whether a token is even eligible to probe a foreign cell as a shared base before reading
 * its R2 `head`.
 */
export function canProbeForeignSharedBase(auth: AuthContext, cellId: string): boolean {
	if (auth.admin) return true;
	if (!auth.readPublicBases) return false;
	const normCell = normalizeCellId(cellId);
	if (!normCell) return false;
	return auth.sharedBases === null || auth.sharedBases.has(normCell);
}

/**
 * Authorizes a foreign-tenant read of `cellId` (and optionally a specific classified object key)
 * against the cell's authoritative R2 `head` AND exact checkpoint scope (review 514 #3248; review
 * 522 #3334, #3335).
 *
 * - A foreign cell is readable ONLY if it is live (not deleted, shredded, forking, or promoting)
 *   AND either the caller holds an authorized completed fork referencing it (`scope.hasAuthorizedFork`,
 *   which survives parent unshare per doc-7) OR `canProbeForeignSharedBase` holds AND the parent
 *   is in `DEFAULT_TENANT` or has at least one `shared: true` version.
 * - For non-default-tenant foreign reads, `segment` and `extent` objects are allowed ONLY when
 *   their exact key is present in `scope.liveKeys` (decoded from the authorized version/fork
 *   checkpoint), so overwritten or freed pre-share segments are never exposed.
 * - `checkpoint` and `evidence` objects are allowed ONLY at exact `(at, epoch)` / `at` points
 *   present in `scope.authorizedPoints`.
 */
export function authorizeForeignSharedRead(
	auth: AuthContext,
	head: HeadAuthSummary | null,
	classified?: KeyClassification,
	objectKey?: string,
	scope?: ForeignReadScope | null,
): boolean {
	if (auth.admin) return true;
	if (!head) return false;
	if (head.deleted || head.shredded || head.forking || head.promoting) return false;

	const hasAuthorizedFork = scope?.hasAuthorizedFork === true;
	const sharedVersions = head.versions.filter((v) => v.shared);
	const hasPublicAccess =
		canProbeForeignSharedBase(auth, head.cell) && (head.defaultTenant || sharedVersions.length > 0);
	if (!hasAuthorizedFork && !hasPublicAccess) {
		return false;
	}

	if (!classified) return true;

	// Never expose another tenant's private fork references to foreign readers, EXCEPT allow a
	// caller to read back its OWN writable child's reference so interrupted fork retries can
	// confirm a prior reference write on `409 AlreadyExists` (review 533 #3416).
	if (classified.kind === "reference") {
		if (!classified.referenceChild) return false;
		const normChild = normalizeCellId(classified.referenceChild);
		if (!normChild) return false;
		const [childTenant] = normChild.split("/");
		return authorizeOwnCell(auth, childTenant, normChild, "write");
	}

	if (classified.kind === "head") {
		return true;
	}

	if (head.defaultTenant && hasPublicAccess) {
		return true;
	}

	const points =
		scope?.authorizedPoints ?? sharedVersions.map((v) => ({ at: v.at, epoch: v.epoch }));
	if (classified.kind === "evidence") {
		return classified.segment !== undefined && points.some((p) => p.at === classified.segment);
	}
	if (classified.kind === "checkpoint") {
		return (
			classified.segment !== undefined &&
			classified.epoch !== undefined &&
			points.some((p) => p.at === classified.segment && p.epoch === classified.epoch)
		);
	}
	if (classified.kind === "segment" || classified.kind === "extent") {
		return (
			objectKey !== undefined &&
			scope !== undefined &&
			scope !== null &&
			scope.liveKeys.has(objectKey)
		);
	}
	return false;
}

/**
 * Authorizes a foreign-tenant write of a `reference` or `evidence` object under a shared parent
 * cell, verifying BOTH that the parent's R2 `head` exposes a shared (or default-tenant) version
 * at the exact requested segment `at` AND that the submitting tenant/child obeys the caller's
 * allowlist (review 514 #3250; review 522 #3363).
 */
export function authorizeForeignSharedWrite(
	auth: AuthContext,
	classified: KeyClassification,
	parentHead: HeadAuthSummary | null,
	authorizedWritableForkAt?: number | null,
): boolean {
	if (auth.admin) return true;
	if (!auth.write || !auth.tenant) return false;
	if (!parentHead || !classified.cell) return false;
	if (parentHead.deleted || parentHead.shredded || parentHead.forking || parentHead.promoting) {
		return false;
	}
	if (classified.segment === undefined) return false;

	if (classified.kind === "evidence") {
		// Submitting tenant in the evidence key must match the authenticated tenant.
		if (
			classified.evidenceTenant === undefined ||
			normalizeShortId(classified.evidenceTenant) !== auth.tenant
		) {
			return false;
		}
		// Require either a verified writable fork child originating at this exact segment (which
		// also works after parent unshare) OR an explicit `writeEvidence` grant on a non-empty
		// cell scope against a currently shared/default version (review 522 #3363).
		if (authorizedWritableForkAt !== undefined && authorizedWritableForkAt === classified.segment) {
			return true;
		}
		if (
			!auth.writeEvidence ||
			!auth.readPublicBases ||
			!canProbeForeignSharedBase(auth, parentHead.cell)
		) {
			return false;
		}
		if (auth.cells !== null && auth.cells.size === 0) {
			return false;
		}
		return parentHead.versions.some(
			(v) => v.at === classified.segment && (parentHead.defaultTenant || v.shared),
		);
	}

	if (!auth.readPublicBases || !canProbeForeignSharedBase(auth, parentHead.cell)) return false;

	// Parent must actually have a version at `classified.segment` that is shared (or default tenant).
	const matchingVersion = parentHead.versions.find(
		(v) => v.at === classified.segment && (parentHead.defaultTenant || v.shared),
	);
	if (!matchingVersion) return false;

	if (classified.kind === "reference") {
		if (!classified.referenceChild) return false;
		const normChild = normalizeCellId(classified.referenceChild);
		if (!normChild) return false;
		const [childTenant] = normChild.split("/");
		return authorizeOwnCell(auth, childTenant, normChild, "write");
	}

	return false;
}

/** Parses `tenants/<PaddedT>/cells/<PaddedC>/...` prefix for listing authorization. */
export function parseListPrefixCell(prefix: string): {
	tenant: string;
	cellId: string;
	subpath: string;
} | null {
	const match = /^tenants\/([^/]+)\/cells\/([^/]+)\/(.*)$/.exec(prefix);
	if (!match) return null;
	const tenant = normalizeShortId(match[1]);
	const cell = normalizeShortId(match[2]);
	if (!tenant || !cell) return null;
	return { tenant, cellId: `${tenant}/${cell}`, subpath: match[3] };
}
