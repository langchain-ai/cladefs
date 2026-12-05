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
}

export interface FenceState {
	/** Strictly monotonic decimal u64 fencing token counter. */
	nextToken: string;
	/** Currently active (head-confirmed) writer's decimal u64 holder ID, if any. */
	activeHolder: string | null;
	/** Currently active (head-confirmed) writer's decimal u64 fencing token, if any. */
	activeToken: string | null;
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
	previousHolder: string | null;
	previousToken: string | null;
	displaced: boolean;
	expiresAtMs: number;
}

export interface ActivateRequest {
	holder: string;
	token: string;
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
}

export interface CheckWriteRequest {
	nextToken: string;
	nextHolder: string;
	isCreate: boolean;
	isTakeover: boolean;
	isForkFinalize: boolean;
	addedKeks?: string[];
	observedHeadToken?: string;
	observedHeadHolder?: string;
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
			if (!Array.isArray(stored.registeredKeks)) stored.registeredKeks = [];
			return stored;
		}
		return {
			nextToken: "0",
			activeHolder: null,
			activeToken: null,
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

		// Strictly newer token in R2 supersedes our active writer.
		if (
			observedToken > 0n &&
			(curActiveToken === null || observedToken > curActiveToken) &&
			observedHolder !== null &&
			observedHolder !== "0"
		) {
			state.activeHolder = observedHolder;
			state.activeToken = observedToken.toString();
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
				...state,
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

			// Enforce active writer fencing server-side on head mutations (review 514 #3251).
			if (!body.isCreate && !body.isForkFinalize && state.activeToken !== null) {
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
				if (
					nextToken === activeToken &&
					state.activeHolder !== null &&
					nextHolder !== 0n &&
					nextHolder.toString() !== state.activeHolder
				) {
					return json(
						{
							error: "fenced: head write holder does not match active writer at token",
							currentHolder: state.activeHolder,
							currentToken: state.activeToken,
						},
						409,
					);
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
			this.#reconcileObserved(state, body.observedHeadToken, body.observedHeadHolder, now);

			const prevActive =
				state.activeHolder !== null &&
				state.activeHolder !== holder.toString() &&
				now - state.lastHeartbeatMs < state.softTtlMs;

			if (prevActive && !force) {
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

			const previousHolder = state.activeHolder;
			const previousToken = state.activeToken;

			// Record provisional reservation WITHOUT displacing activeHolder until R2 head takeover
			// succeeds and /activate is called (review 514 #3278).
			state.nextToken = minted.toString();
			state.pending = {
				holder: holder.toString(),
				token: minted.toString(),
				softTtlMs,
				reservedAtMs: now,
			};
			await this.#save(state);

			const resp: ClaimResponse = {
				holder: holder.toString(),
				token: minted.toString(),
				previousHolder,
				previousToken,
				displaced: false,
				expiresAtMs: now + softTtlMs,
			};
			return json(resp, 200);
		}

		if (request.method === "POST" && url.pathname === "/activate") {
			const body = (await request.json()) as Partial<ActivateRequest>;
			const holder = parseU64Decimal(body.holder);
			const token = parseU64Decimal(body.token);
			if (holder === null || holder === 0n || token === null) {
				return json({ error: "invalid holder or token" }, 400);
			}

			const state = await this.#load();
			this.#reconcileObserved(state, body.observedHeadToken, body.observedHeadHolder, now);

			const curActiveToken = parseU64Decimal(state.activeToken, null);
			if (curActiveToken !== null && token < curActiveToken) {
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
					: state.pending &&
						  state.pending.holder === holder.toString() &&
						  state.pending.token === token.toString()
						? state.pending.softTtlMs
						: state.softTtlMs;

			state.activeHolder = holder.toString();
			state.activeToken = token.toString();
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
				body.observedHeadToken === token.toString()
			) {
				state.activeHolder = holder.toString();
				state.activeToken = token.toString();
				state.softTtlMs = state.pending.softTtlMs;
				state.lastHeartbeatMs = now;
				state.pending = null;
				await this.#save(state);
			}

			const matches =
				state.activeHolder === holder.toString() && state.activeToken === token.toString();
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
				state.activeHolder = null;
				state.activeToken = null;
				state.lastHeartbeatMs = 0;
				released = true;
			}
			if (
				state.pending &&
				state.pending.holder === holder.toString() &&
				state.pending.token === token.toString()
			) {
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
