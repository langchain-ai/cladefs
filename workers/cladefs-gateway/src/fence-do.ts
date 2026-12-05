// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

import { DurableObject } from "cloudflare:workers";

const STATE_KEY = "fence_state";
const DEFAULT_SOFT_TTL_MS = 15_000;
const MIN_SOFT_TTL_MS = 2_000;
const MAX_SOFT_TTL_MS = 120_000;
const MAX_U64 = 18446744073709551615n;
const MAX_REGISTERED_KEKS = 128;

export interface PendingClaim {
	holder: string;
	token: string;
	softTtlMs: number;
	reservedAtMs: number;
	/** Per-claim secret authenticating head writes/activations for this reservation (review 522 #3338). */
	claimSecret: string;
}

export interface FenceState {
	/** Strictly monotonic decimal u64 fencing token counter. */
	nextToken: string;
	/** Currently active (head-confirmed) writer's decimal u64 holder ID, if any. */
	activeHolder: string | null;
	/** Currently active (head-confirmed) writer's decimal u64 fencing token, if any. */
	activeToken: string | null;
	/** Active browser writer's secret credential (null if taken over externally by Linux). */
	activeClaimSecret?: string | null;
	/** Last cleanly released (holder, token) pair so R2 reconciliation never reactivates it (review 522 #3342). */
	releasedHolder?: string | null;
	releasedToken?: string | null;
	/** Last heartbeat timestamp (Unix ms). */
	lastHeartbeatMs: number;
	/** Soft liveness window in ms for clean handoff / tab-close detection. */
	softTtlMs: number;
	/** Provisional reservation minted by /claim before R2 head takeover succeeds (review 514 #3278). */
	pending?: PendingClaim | null;
	/** Hex-encoded wrapped KEKs minted by /v1/kms/wrap for this exact cell (review 514 #3249). */
	registeredKeks?: string[];
}

export interface ClaimRequest {
	holder: string;
	/** Latest `head.token` observed in R2 (catches Linux `cladefsd` takes!). */
	observedHeadToken?: string;
	observedHeadHolder?: string;
	softTtlMs?: number;
	/**
	 * When false, refuses to displace an actively heartbeating holder with 409 Conflict.
	 * Defaults to true (takeover, matching `cladefs` `head::take` semantics).
	 */
	force?: boolean;
}

export interface ClaimResponse {
	holder: string;
	token: string;
	/** Opaque per-claim credential bound to this writer handle (review 522 #3338). */
	claimSecret: string;
	previousHolder: string | null;
	previousToken: string | null;
	displaced: boolean;
	expiresAtMs: number;
}

export interface ActivateRequest {
	holder: string;
	token: string;
	claimSecret?: string;
	isAdmin?: boolean;
	internalFromHeadPut?: boolean;
	softTtlMs?: number;
	observedHeadToken?: string;
	observedHeadHolder?: string;
}

export interface ActivateResponse {
	activated: boolean;
	holder: string;
	token: string;
	previousHolder: string | null;
	previousToken: string | null;
	displaced: boolean;
	expiresAtMs: number;
}

export interface HeartbeatRequest {
	holder: string;
	token: string;
	claimSecret?: string;
	isAdmin?: boolean;
	/** Latest `head.token` observed in R2, if probed by the gateway. */
	observedHeadToken?: string;
	observedHeadHolder?: string;
}

export interface HeartbeatResponse {
	alive: boolean;
	fenced: boolean;
	currentHolder: string | null;
	currentToken: string | null;
	expiresAtMs: number;
}

export interface ReleaseRequest {
	holder: string;
	token: string;
	claimSecret?: string;
	isAdmin?: boolean;
}

export interface CheckWriteRequest {
	nextToken: string;
	nextHolder: string;
	isCreate: boolean;
	isTakeover: boolean;
	isForkFinalize: boolean;
	claimSecret?: string | null;
	isAdmin?: boolean;
	addedKeks?: string[];
	observedHeadToken?: string;
	observedHeadHolder?: string;
}

function generateClaimSecret(): string {
	const bytes = new Uint8Array(32);
	crypto.getRandomValues(bytes);
	let hex = "";
	for (let i = 0; i < bytes.length; i++) {
		hex += bytes[i].toString(16).padStart(2, "0");
	}
	return hex;
}

function constantTimeEqualStr(a: string | null | undefined, b: string | null | undefined): boolean {
	if (typeof a !== "string" || typeof b !== "string" || a.length === 0 || a.length !== b.length) {
		return false;
	}
	let diff = 0;
	for (let i = 0; i < a.length; i++) {
		diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
	}
	return diff === 0;
}

function parseU64Decimal(raw: unknown, fallback: bigint | null = null): bigint | null {
	if (typeof raw !== "string" || !/^\d+$/.test(raw)) return fallback;
	const v = BigInt(raw);
	if (v < 0n || v > MAX_U64) return fallback;
	return v;
}

function clampSoftTtl(raw: unknown): number {
	if (typeof raw !== "number" || !Number.isFinite(raw)) return DEFAULT_SOFT_TTL_MS;
	return Math.max(MIN_SOFT_TTL_MS, Math.min(MAX_SOFT_TTL_MS, Math.floor(raw)));
}

function json(body: unknown, status = 200): Response {
	return new Response(JSON.stringify(body), {
		status,
		headers: {
			"content-type": "application/json",
			"cache-control": "no-store",
		},
	});
}

/**
 * Per-cell Durable Object coordinating browser-tab and cloud-worker writer fencing tokens and
 * trusted KEK registration on top of `cladefs`'s real bucket `head` CAS fencing.
 *
 * - Separates `/claim` (provisional token reservation) from `/activate` (promoting active holder
 *   after R2 `head` succeeds) so failed opens never fence a healthy current writer (review 514
 *   #3278).
 * - Detects both strictly-higher-token AND equal-token Linux `cladefsd` takeovers via
 *   `observedHeadHolder` reconciliation (review 514 #3269).
 * - Refuses token exhaustion at `u64::MAX` before persisting (review 514 #3270).
 * - Enforces active writer fencing and KEK registration on `PUT .../head` via `/check-write` and
 *   `/register-kek` (review 514 #3249, #3251).
 */
export class CellFenceCoordinator extends DurableObject {
	async #load(): Promise<FenceState> {
		const stored = await this.ctx.storage.get<FenceState>(STATE_KEY);
		if (stored) {
			if (stored.pending === undefined) stored.pending = null;
			if (stored.activeClaimSecret === undefined) stored.activeClaimSecret = null;
			if (stored.releasedHolder === undefined) stored.releasedHolder = null;
			if (stored.releasedToken === undefined) stored.releasedToken = null;
			if (!Array.isArray(stored.registeredKeks)) stored.registeredKeks = [];
			return stored;
		}
		return {
			nextToken: "0",
			activeHolder: null,
			activeToken: null,
			activeClaimSecret: null,
			releasedHolder: null,
			releasedToken: null,
			lastHeartbeatMs: 0,
			softTtlMs: DEFAULT_SOFT_TTL_MS,
			pending: null,
			registeredKeks: [],
		};
	}

	async #save(state: FenceState): Promise<void> {
		await this.ctx.storage.put(STATE_KEY, state);
	}

	/**
	 * Reconciles DO state with authoritative R2 `head` (`observedHeadToken`, `observedHeadHolder`),
	 * catching both strictly-higher-token and equal-token Linux `cladefsd` takeovers (review 514
	 * #3269). Returns `true` if `state` changed.
	 */
	#reconcileObserved(
		state: FenceState,
		observedTokenRaw: unknown,
		observedHolderRaw: unknown,
		now: number,
	): boolean {
		const observedToken = parseU64Decimal(observedTokenRaw, null);
		if (observedToken === null) return false;
		const observedHolder =
			typeof observedHolderRaw === "string" && /^\d+$/.test(observedHolderRaw)
				? observedHolderRaw
				: null;

		const curNext = parseU64Decimal(state.nextToken, 0n) ?? 0n;
		const curActiveToken = parseU64Decimal(state.activeToken, null);
		let changed = false;

		if (observedToken > curNext) {
			state.nextToken = observedToken.toString();
			changed = true;
		}

		// Do not reactivate a holder/token pair that already cleanly released its lease while
		// its historical holder remains recorded on the R2 head (review 522 #3342).
		if (
			observedHolder !== null &&
			state.releasedHolder === observedHolder &&
			state.releasedToken === observedToken.toString()
		) {
			return changed;
		}

		// Strictly newer token in R2 supersedes our active writer.
		if (
			observedToken > 0n &&
			(curActiveToken === null || observedToken > curActiveToken) &&
			observedHolder !== null &&
			observedHolder !== "0"
		) {
			const matchedPending =
				state.pending &&
				state.pending.holder === observedHolder &&
				state.pending.token === observedToken.toString()
					? state.pending
					: null;
			state.activeHolder = observedHolder;
			state.activeToken = observedToken.toString();
			state.activeClaimSecret = matchedPending ? matchedPending.claimSecret : null;
			state.releasedHolder = null;
			state.releasedToken = null;
			state.lastHeartbeatMs = now;
			if (state.pending && BigInt(state.pending.token) <= observedToken) {
				state.pending = null;
			}
			changed = true;
			return changed;
		}

		// Equal-token takeover: Linux `head::check_takeable` allows taking with `token == head.token`
		// under a fresh holder ID (review 514 #3269).
		if (
			curActiveToken !== null &&
			observedToken === curActiveToken &&
			observedHolder !== null &&
			observedHolder !== "0" &&
			state.activeHolder !== null &&
			observedHolder !== state.activeHolder
		) {
			state.activeHolder = observedHolder;
			state.activeClaimSecret = null;
			state.releasedHolder = null;
			state.releasedToken = null;
			state.lastHeartbeatMs = now;
			changed = true;
		}

		return changed;
	}

	override async fetch(request: Request): Promise<Response> {
		const url = new URL(request.url);
		const now = Date.now();

		if (request.method === "GET" && url.pathname === "/status") {
			const state = await this.#load();
			const active = state.activeHolder !== null && now - state.lastHeartbeatMs < state.softTtlMs;
			return json({
				nextToken: state.nextToken,
				activeHolder: state.activeHolder,
				activeToken: state.activeToken,
				lastHeartbeatMs: state.lastHeartbeatMs,
				softTtlMs: state.softTtlMs,
				pending: state.pending
					? {
							holder: state.pending.holder,
							token: state.pending.token,
							softTtlMs: state.pending.softTtlMs,
							reservedAtMs: state.pending.reservedAtMs,
						}
					: null,
				active,
				expiresAtMs: state.lastHeartbeatMs + state.softTtlMs,
			});
		}

		if (request.method === "POST" && url.pathname === "/register-kek") {
			const body = (await request.json()) as { wrappedHex?: unknown };
			if (typeof body.wrappedHex !== "string" || !/^[0-9a-f]{32,512}$/.test(body.wrappedHex)) {
				return json({ error: "invalid wrappedHex" }, 400);
			}
			const state = await this.#load();
			const list = state.registeredKeks ?? [];
			if (!list.includes(body.wrappedHex)) {
				list.push(body.wrappedHex);
				if (list.length > MAX_REGISTERED_KEKS) {
					list.splice(0, list.length - MAX_REGISTERED_KEKS);
				}
				state.registeredKeks = list;
				await this.#save(state);
			}
			return json({ registered: true }, 200);
		}

		if (request.method === "POST" && url.pathname === "/check-write") {
			const body = (await request.json()) as Partial<CheckWriteRequest>;
			const nextToken = parseU64Decimal(body.nextToken);
			const nextHolder = parseU64Decimal(body.nextHolder);
			if (nextToken === null || nextHolder === null) {
				return json({ error: "invalid nextToken or nextHolder" }, 400);
			}
			const state = await this.#load();
			if (this.#reconcileObserved(state, body.observedHeadToken, body.observedHeadHolder, now)) {
				await this.#save(state);
			}

			// Enforce KEK registration for any newly added cell KEK (review 514 #3249).
			const addedKeks = Array.isArray(body.addedKeks) ? body.addedKeks : [];
			const registered = new Set(state.registeredKeks ?? []);
			for (const hex of addedKeks) {
				if (typeof hex !== "string" || !registered.has(hex)) {
					return json(
						{ error: "head introduces an unregistered cell KEK not minted for this cell" },
						403,
					);
				}
			}

			// Enforce active writer fencing AND per-claim credential binding on head mutations
			// (review 514 #3251; review 522 #3338).
			if (!body.isCreate && !body.isForkFinalize) {
				const isAdmin = body.isAdmin === true;
				if (body.isTakeover) {
					if (!isAdmin) {
						const pendingMatches =
							state.pending !== null &&
							state.pending !== undefined &&
							state.pending.holder === nextHolder.toString() &&
							state.pending.token === nextToken.toString() &&
							constantTimeEqualStr(body.claimSecret, state.pending.claimSecret);
						if (!pendingMatches) {
							return json(
								{
									error: "fenced: head takeover requires a matching writer claim credential",
									currentHolder: state.activeHolder,
									currentToken: state.activeToken,
								},
								409,
							);
						}
					} else if (state.activeToken !== null) {
						const activeToken = parseU64Decimal(state.activeToken, 0n) ?? 0n;
						if (nextToken < activeToken) {
							return json(
								{
									error: "fenced: head write token is older than active writer",
									currentHolder: state.activeHolder,
									currentToken: state.activeToken,
								},
								409,
							);
						}
					}
				} else {
					// Same-epoch swap (flush, version, share): must match the active writer and
					// its claim secret (unless admin).
					if (state.activeToken === null || state.activeHolder === null) {
						if (!isAdmin) {
							return json(
								{
									error: "fenced: no active writer claim for head swap",
									currentHolder: state.activeHolder,
									currentToken: state.activeToken,
								},
								409,
							);
						}
					} else {
						const activeToken = parseU64Decimal(state.activeToken, 0n) ?? 0n;
						if (
							nextToken !== activeToken ||
							(nextHolder !== 0n && nextHolder.toString() !== state.activeHolder)
						) {
							return json(
								{
									error: "fenced: head write does not match active writer",
									currentHolder: state.activeHolder,
									currentToken: state.activeToken,
								},
								409,
							);
						}
						if (
							!isAdmin &&
							(!state.activeClaimSecret ||
								!constantTimeEqualStr(body.claimSecret, state.activeClaimSecret))
						) {
							return json(
								{
									error: "fenced: head write missing or invalid active writer claim credential",
									currentHolder: state.activeHolder,
									currentToken: state.activeToken,
								},
								409,
							);
						}
					}
				}
			}

			return json({ allowed: true }, 200);
		}

		if (request.method === "POST" && url.pathname === "/claim") {
			const body = (await request.json()) as Partial<ClaimRequest>;
			const holder = parseU64Decimal(body.holder);
			if (holder === null || holder === 0n) {
				return json({ error: "invalid non-zero decimal u64 holder" }, 400);
			}
			const observed = parseU64Decimal(body.observedHeadToken, 0n) ?? 0n;
			const force = body.force !== false;
			const softTtlMs = clampSoftTtl(body.softTtlMs);

			const state = await this.#load();
			const reconciled = this.#reconcileObserved(
				state,
				body.observedHeadToken,
				body.observedHeadHolder,
				now,
			);

			const prevActive =
				state.activeHolder !== null &&
				state.activeHolder !== holder.toString() &&
				now - state.lastHeartbeatMs < state.softTtlMs;

			if (prevActive && !force) {
				if (reconciled) {
					await this.#save(state);
				}
				return json(
					{
						error: "cell currently held by active writer",
						currentHolder: state.activeHolder,
						currentToken: state.activeToken,
						expiresAtMs: state.lastHeartbeatMs + state.softTtlMs,
					},
					409,
				);
			}

			const curNext = parseU64Decimal(state.nextToken, 0n) ?? 0n;
			const base = observed > curNext ? observed : curNext;
			// Refuse token exhaustion before incrementing past u64::MAX (review 514 #3270).
			if (base >= MAX_U64) {
				return json({ error: "fencing token space exhausted (u64::MAX)" }, 409);
			}
			const minted = base + 1n;
			const claimSecret = generateClaimSecret();

			const previousHolder = state.activeHolder;
			const previousToken = state.activeToken;

			// Record provisional reservation WITHOUT displacing activeHolder until R2 head takeover
			// succeeds and /activate is called (review 514 #3278; review 522 #3338).
			state.nextToken = minted.toString();
			state.pending = {
				holder: holder.toString(),
				token: minted.toString(),
				softTtlMs,
				reservedAtMs: now,
				claimSecret,
			};
			await this.#save(state);

			const resp: ClaimResponse = {
				holder: holder.toString(),
				token: minted.toString(),
				claimSecret,
				previousHolder,
				previousToken,
				displaced: false,
				expiresAtMs: now + softTtlMs,
			};
			return json(resp, 200);
		}

		if (
			request.method === "POST" &&
			(url.pathname === "/activate" || url.pathname === "/internal-activate")
		) {
			const isInternal = url.pathname === "/internal-activate";
			const body = (await request.json()) as Partial<ActivateRequest>;
			const holder = parseU64Decimal(body.holder);
			const token = parseU64Decimal(body.token);
			if (holder === null || holder === 0n || token === null) {
				return json({ error: "invalid holder or token" }, 400);
			}

			const state = await this.#load();
			const reconciled = this.#reconcileObserved(
				state,
				body.observedHeadToken,
				body.observedHeadHolder,
				now,
			);

			// Require authoritative R2 `head` to confirm the exact (holder, token) being activated
			// so a delayed activation can NEVER displace a Linux or newer browser takeover (review
			// 522 #3337).
			if (
				body.observedHeadHolder !== holder.toString() ||
				body.observedHeadToken !== token.toString()
			) {
				if (reconciled) {
					await this.#save(state);
				}
				return json(
					{
						error: "R2 head does not confirm requested (holder, token) for activation",
						observedHeadHolder: body.observedHeadHolder ?? null,
						observedHeadToken: body.observedHeadToken ?? null,
						currentHolder: state.activeHolder,
						currentToken: state.activeToken,
					},
					409,
				);
			}

			const pendingMatch =
				state.pending &&
				state.pending.holder === holder.toString() &&
				state.pending.token === token.toString()
					? state.pending
					: null;
			// Only the server-only `/internal-activate` path (called exclusively after a validated
			// `PUT .../head` takeover) or an authenticated admin may bypass claimSecret verification
			// (review 533 #3413; review 535 #3429).
			const isAdminOrInternal = body.isAdmin === true || isInternal;
			if (!isAdminOrInternal) {
				// Non-admin activation MUST authenticate against either an active pending claim OR
				// the already-active writer's claim secret; never reactivate a released (holder,
				// token) pair that still sits on the R2 head (review 533 #3413).
				if (pendingMatch) {
					if (!constantTimeEqualStr(body.claimSecret, pendingMatch.claimSecret)) {
						return json({ error: "invalid claimSecret for activation" }, 403);
					}
				} else if (
					state.activeHolder === holder.toString() &&
					state.activeToken === token.toString() &&
					state.activeClaimSecret &&
					constantTimeEqualStr(body.claimSecret, state.activeClaimSecret)
				) {
					// Idempotent re-activation by the already-active authenticated browser holder.
				} else {
					return json(
						{
							error: "cannot activate without a matching pending or active writer claim",
							currentHolder: state.activeHolder,
							currentToken: state.activeToken,
						},
						409,
					);
				}
			}

			const curActiveToken = parseU64Decimal(state.activeToken, null);
			if (curActiveToken !== null && token < curActiveToken) {
				if (reconciled) {
					await this.#save(state);
				}
				return json(
					{
						error: "activation token superseded by newer writer",
						currentHolder: state.activeHolder,
						currentToken: state.activeToken,
					},
					409,
				);
			}

			const curNext = parseU64Decimal(state.nextToken, 0n) ?? 0n;
			if (token > curNext) {
				state.nextToken = token.toString();
			}

			const previousHolder = state.activeHolder;
			const previousToken = state.activeToken;
			const displaced = previousHolder !== null && previousHolder !== holder.toString();
			const softTtlMs =
				body.softTtlMs !== undefined
					? clampSoftTtl(body.softTtlMs)
					: pendingMatch
						? pendingMatch.softTtlMs
						: state.softTtlMs;

			state.activeHolder = holder.toString();
			state.activeToken = token.toString();
			if (pendingMatch) {
				state.activeClaimSecret = pendingMatch.claimSecret;
			} else if (previousHolder !== holder.toString() || previousToken !== token.toString()) {
				state.activeClaimSecret =
					typeof body.claimSecret === "string" && body.claimSecret.length > 0
						? body.claimSecret
						: null;
			}
			state.releasedHolder = null;
			state.releasedToken = null;
			state.lastHeartbeatMs = now;
			state.softTtlMs = softTtlMs;
			if (state.pending && BigInt(state.pending.token) <= token) {
				state.pending = null;
			}
			await this.#save(state);

			const resp: ActivateResponse = {
				activated: true,
				holder: state.activeHolder,
				token: state.activeToken,
				previousHolder,
				previousToken,
				displaced,
				expiresAtMs: now + softTtlMs,
			};
			return json(resp, 200);
		}

		if (request.method === "POST" && url.pathname === "/heartbeat") {
			const body = (await request.json()) as Partial<HeartbeatRequest>;
			const holder = parseU64Decimal(body.holder);
			const token = parseU64Decimal(body.token);
			if (holder === null || token === null) {
				return json({ error: "invalid holder or token" }, 400);
			}
			const state = await this.#load();

			if (this.#reconcileObserved(state, body.observedHeadToken, body.observedHeadHolder, now)) {
				await this.#save(state);
			}

			// If this caller holds a pending reservation that R2 already reflects, auto-activate.
			if (
				state.activeHolder === null &&
				state.pending &&
				state.pending.holder === holder.toString() &&
				state.pending.token === token.toString() &&
				body.observedHeadHolder === holder.toString() &&
				body.observedHeadToken === token.toString() &&
				(body.isAdmin === true || constantTimeEqualStr(body.claimSecret, state.pending.claimSecret))
			) {
				state.activeHolder = holder.toString();
				state.activeToken = token.toString();
				state.activeClaimSecret = state.pending.claimSecret;
				state.releasedHolder = null;
				state.releasedToken = null;
				state.softTtlMs = state.pending.softTtlMs;
				state.lastHeartbeatMs = now;
				state.pending = null;
				await this.#save(state);
			}

			const matches =
				state.activeHolder === holder.toString() &&
				state.activeToken === token.toString() &&
				(body.isAdmin === true ||
					!state.activeClaimSecret ||
					constantTimeEqualStr(body.claimSecret, state.activeClaimSecret));
			if (!matches) {
				const resp: HeartbeatResponse = {
					alive: false,
					fenced: true,
					currentHolder: state.activeHolder,
					currentToken: state.activeToken,
					expiresAtMs: state.lastHeartbeatMs + state.softTtlMs,
				};
				return json(resp, 200);
			}

			state.lastHeartbeatMs = now;
			await this.#save(state);
			const resp: HeartbeatResponse = {
				alive: true,
				fenced: false,
				currentHolder: state.activeHolder,
				currentToken: state.activeToken,
				expiresAtMs: now + state.softTtlMs,
			};
			return json(resp, 200);
		}

		if (request.method === "POST" && url.pathname === "/release") {
			const body = (await request.json()) as Partial<ReleaseRequest>;
			const holder = parseU64Decimal(body.holder);
			const token = parseU64Decimal(body.token);
			if (holder === null || token === null) {
				return json({ error: "invalid holder or token" }, 400);
			}
			const state = await this.#load();
			let released = false;
			if (state.activeHolder === holder.toString() && state.activeToken === token.toString()) {
				if (
					body.isAdmin !== true &&
					state.activeClaimSecret &&
					!constantTimeEqualStr(body.claimSecret, state.activeClaimSecret)
				) {
					return json({ error: "invalid claimSecret for release" }, 403);
				}
				state.activeHolder = null;
				state.activeToken = null;
				state.activeClaimSecret = null;
				state.releasedHolder = holder.toString();
				state.releasedToken = token.toString();
				state.lastHeartbeatMs = 0;
				released = true;
			}
			if (
				state.pending &&
				state.pending.holder === holder.toString() &&
				state.pending.token === token.toString()
			) {
				if (
					body.isAdmin !== true &&
					!constantTimeEqualStr(body.claimSecret, state.pending.claimSecret)
				) {
					return json({ error: "invalid claimSecret for pending release" }, 403);
				}
				state.pending = null;
				released = true;
			}
			if (released) {
				await this.#save(state);
			}
			return json({ released }, 200);
		}

		return json({ error: "not found" }, 404);
	}
}
