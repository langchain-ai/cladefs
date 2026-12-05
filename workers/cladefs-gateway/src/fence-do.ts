// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

import { DurableObject } from "cloudflare:workers";

const STATE_KEY = "fence_state";
const DEFAULT_SOFT_TTL_MS = 15_000;
const MIN_SOFT_TTL_MS = 2_000;
const MAX_SOFT_TTL_MS = 120_000;

export interface FenceState {
	/** Strictly monotonic decimal u64 fencing token counter. */
	nextToken: string;
	/** Currently active writer's decimal u64 holder ID, if any. */
	activeHolder: string | null;
	/** Currently active writer's decimal u64 fencing token, if any. */
	activeToken: string | null;
	/** Last heartbeat timestamp (Unix ms). */
	lastHeartbeatMs: number;
	/** Soft liveness window in ms for clean handoff / tab-close detection. */
	softTtlMs: number;
}

export interface ClaimRequest {
	holder: string;
	/** Latest `head.token` observed in R2 (catches Linux `cladefsd` takes!). */
	observedHeadToken?: string;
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

function parseU64Decimal(raw: unknown, fallback: bigint | null = null): bigint | null {
	if (typeof raw !== "string" || !/^\d+$/.test(raw)) return fallback;
	const v = BigInt(raw);
	if (v < 0n || v > 18446744073709551615n) return fallback;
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
 * Per-cell Durable Object coordinating browser-tab and cloud-worker writer fencing tokens on top
 * of `cladefs`'s real bucket `head` CAS fencing (`head::take` / `head::swap`).
 *
 * Correctness never relies on this DO alone — `cladefs` enforces single-writer safety via R2
 * conditional `head` writes (`token` + `etag`). This DO adds:
 * 1. Strictly monotonic `u64` fencing token minting seeded above any R2 `head.token` (including
 *    tokens minted by Linux `cladefsd` hosts), so browser ↔ browser and browser ↔ cloud handoffs
 *    never collide on stale tokens.
 * 2. Fast soft-TTL heartbeat liveness so a displaced browser tab detects fencing immediately
 *    without waiting for its next flush.
 */
export class CellFenceCoordinator extends DurableObject {
	async #load(): Promise<FenceState> {
		const stored = await this.ctx.storage.get<FenceState>(STATE_KEY);
		if (stored) return stored;
		return {
			nextToken: "0",
			activeHolder: null,
			activeToken: null,
			lastHeartbeatMs: 0,
			softTtlMs: DEFAULT_SOFT_TTL_MS,
		};
	}

	async #save(state: FenceState): Promise<void> {
		await this.ctx.storage.put(STATE_KEY, state);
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

		if (request.method === "POST" && url.pathname === "/claim") {
			const body = (await request.json()) as Partial<ClaimRequest>;
			const holder = parseU64Decimal(body.holder);
			if (holder === null) {
				return json({ error: "invalid decimal u64 holder" }, 400);
			}
			const observed = parseU64Decimal(body.observedHeadToken, 0n) ?? 0n;
			const force = body.force !== false;
			const softTtlMs = clampSoftTtl(body.softTtlMs);

			const state = await this.#load();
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
			const minted = base + 1n;

			const previousHolder = state.activeHolder;
			const previousToken = state.activeToken;
			const displaced = previousHolder !== null && previousHolder !== holder.toString();

			const nextState: FenceState = {
				nextToken: minted.toString(),
				activeHolder: holder.toString(),
				activeToken: minted.toString(),
				lastHeartbeatMs: now,
				softTtlMs,
			};
			await this.#save(nextState);

			const resp: ClaimResponse = {
				holder: nextState.activeHolder!,
				token: nextState.activeToken!,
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
			const observedToken = parseU64Decimal(body.observedHeadToken, 0n) ?? 0n;
			const state = await this.#load();

			// If a Linux `cladefsd` host took the cell directly in R2, its `head.token` exceeds
			// our recorded token — advance DO state immediately and fence this browser tab!
			const curNext = parseU64Decimal(state.nextToken, 0n) ?? 0n;
			if (observedToken > curNext) {
				state.nextToken = observedToken.toString();
				state.activeHolder = body.observedHeadHolder ?? null;
				state.activeToken = observedToken.toString();
				state.lastHeartbeatMs = now;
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
			const released =
				state.activeHolder === holder.toString() && state.activeToken === token.toString();
			if (released) {
				state.activeHolder = null;
				state.activeToken = null;
				state.lastHeartbeatMs = 0;
				await this.#save(state);
			}
			return json({ released }, 200);
		}

		return json({ error: "not found" }, 404);
	}
}
