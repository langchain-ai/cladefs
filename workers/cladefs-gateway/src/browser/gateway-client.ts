// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

import { decodeBatchResponse, type BatchRequestItem, type BatchResponseItem } from "../batch.ts";
import type { ActivateResponse, ClaimResponse, HeartbeatResponse } from "../fence-do.ts";
import type { HeadSummary } from "../gateway.ts";
import {
	makeCodedError,
	type BucketBridge,
	type BucketGetResult,
	type BucketListing,
	type BucketMeta,
	type BucketVersion,
} from "../r2-bridge.ts";
import type { KmsProxyBridge } from "./types.ts";

export type FetchLike = (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>;

export interface GatewayClientOptions {
	/** Gateway base URL (e.g. "https://cladefs.example.com"). */
	baseUrl: string;
	/** Bearer token (either a scoped session token or dev/admin token). */
	token?: string;
	/** Optional custom `fetch` implementation (e.g. `SELF.fetch.bind(SELF)` in tests). */
	fetchImpl?: FetchLike;
	/** Optional clock override in ms (defaults to `Date.now`). */
	nowMs?: () => number;
	/** Optional per-claim secret bound to an active writer handle (review 522 #3338). */
	claimSecret?: string;
	/** Optional child fork cell ID forwarded via `X-Cladefs-Fork-Cell` (review 522 #3335). */
	forkCell?: string;
}

function encodeBase64(bytes: Uint8Array): string {
	let binary = "";
	for (let i = 0; i < bytes.length; i++) {
		binary += String.fromCharCode(bytes[i]);
	}
	return btoa(binary);
}

function decodeBase64(b64: string): Uint8Array {
	const binary = atob(b64);
	const out = new Uint8Array(binary.length);
	for (let i = 0; i < binary.length; i++) {
		out[i] = binary.charCodeAt(i);
	}
	return out;
}

function encodeObjectPath(key: string): string {
	return key
		.split("/")
		.map((seg) => encodeURIComponent(seg))
		.join("/");
}

function mapHttpError(status: number, text: string): Error {
	if (status === 404) return makeCodedError("NotFound", text || "not found");
	if (status === 409) return makeCodedError("AlreadyExists", text || "already exists");
	if (status === 412) return makeCodedError("Precondition", text || "precondition failed");
	if (status === 401 || status === 403) return makeCodedError("Denied", text || "denied");
	if (status >= 400 && status < 500) return makeCodedError("Refused", text || `HTTP ${status}`);
	return makeCodedError("Unavailable", text || `HTTP ${status}`);
}

/**
 * Browser/Worker HTTP client talking to `cladefs-gateway`.
 * Implements both `BucketBridge` and `KmsProxyBridge` directly for `cladefs_wasm`, plus batched
 * multi-range reads (`POST /v1/batch`) and cell fencing token coordination.
 */
export class GatewayBucketClient implements BucketBridge, KmsProxyBridge {
	readonly #baseUrl: string;
	readonly #token?: string;
	readonly #fetch: FetchLike;
	readonly #nowMs: () => number;
	readonly #claimSecret?: string;
	readonly #forkCell?: string;

	constructor(options: GatewayClientOptions) {
		this.#baseUrl = options.baseUrl.replace(/\/+$/, "");
		this.#token = options.token;
		this.#fetch = options.fetchImpl ?? globalThis.fetch.bind(globalThis);
		this.#nowMs = options.nowMs ?? Date.now;
		this.#claimSecret = options.claimSecret;
		this.#forkCell = options.forkCell;
	}

	/**
	 * Returns a lightweight scoped view of this client attaching `X-Cladefs-Claim-Secret` and/or
	 * `X-Cladefs-Fork-Cell` without mutating any shared client instance (review 522 #3335, #3338).
	 */
	withScope(scope: { claimSecret?: string; forkCell?: string }): GatewayBucketClient {
		return new GatewayBucketClient({
			baseUrl: this.#baseUrl,
			token: this.#token,
			fetchImpl: this.#fetch,
			nowMs: this.#nowMs,
			claimSecret: scope.claimSecret ?? this.#claimSecret,
			forkCell: scope.forkCell ?? this.#forkCell,
		});
	}

	#headers(extra?: Record<string, string>): Headers {
		const h = new Headers(extra);
		if (this.#token) {
			h.set("authorization", `Bearer ${this.#token}`);
		}
		if (this.#claimSecret) {
			h.set("x-cladefs-claim-secret", this.#claimSecret);
		}
		if (this.#forkCell) {
			h.set("x-cladefs-fork-cell", this.#forkCell);
		}
		return h;
	}

	#url(path: string): string {
		return `${this.#baseUrl}${path}`;
	}

	async get(key: string): Promise<BucketGetResult | null> {
		const resp = await this.#fetch(this.#url(`/v1/objects/${encodeObjectPath(key)}`), {
			method: "GET",
			headers: this.#headers(),
		});
		if (resp.status === 404) return null;
		if (!resp.ok) throw mapHttpError(resp.status, await resp.text());
		const bytes = new Uint8Array(await resp.arrayBuffer());
		return {
			key,
			etag: resp.headers.get("etag"),
			version: null,
			size: bytes.byteLength,
			modifiedMs: Number(resp.headers.get("x-cladefs-modified-ms") ?? "0") || 0,
			bytes,
		};
	}

	async getRange(
		key: string,
		start: number | undefined,
		end: number | undefined,
		suffix: number | undefined,
	): Promise<Uint8Array | null> {
		let rangeHeader: string;
		if (suffix !== undefined && suffix !== null) {
			if (suffix <= 0) {
				const meta = await this.head(key);
				return meta ? new Uint8Array(0) : null;
			}
			rangeHeader = `bytes=-${Math.floor(suffix)}`;
		} else {
			const from = Math.floor(start ?? 0);
			const to = Math.floor(end ?? from);
			if (to <= from) {
				const meta = await this.head(key);
				return meta ? new Uint8Array(0) : null;
			}
			// HTTP Range is inclusive on the end byte; Bucket::get_range is exclusive.
			rangeHeader = `bytes=${from}-${to - 1}`;
		}
		const resp = await this.#fetch(this.#url(`/v1/objects/${encodeObjectPath(key)}`), {
			method: "GET",
			headers: this.#headers({ range: rangeHeader }),
		});
		if (resp.status === 404) return null;
		if (!resp.ok) throw mapHttpError(resp.status, await resp.text());
		return new Uint8Array(await resp.arrayBuffer());
	}

	async head(key: string): Promise<BucketMeta | null> {
		const resp = await this.#fetch(this.#url(`/v1/objects/${encodeObjectPath(key)}`), {
			method: "HEAD",
			headers: this.#headers(),
		});
		if (resp.status === 404) return null;
		if (!resp.ok) throw mapHttpError(resp.status, await resp.text());
		return {
			key,
			etag: resp.headers.get("etag"),
			version: null,
			size: Number(resp.headers.get("content-length") ?? "0") || 0,
			modifiedMs: Number(resp.headers.get("x-cladefs-modified-ms") ?? "0") || 0,
		};
	}

	async list(prefix: string): Promise<BucketMeta[]> {
		const out: BucketMeta[] = [];
		let after: string | null = null;
		for (;;) {
			const params = new URLSearchParams({ prefix, max: "1000" });
			if (after) params.set("after", after);
			const resp = await this.#fetch(this.#url(`/v1/list?${params.toString()}`), {
				method: "GET",
				headers: this.#headers(),
			});
			if (!resp.ok) throw mapHttpError(resp.status, await resp.text());
			const page = (await resp.json()) as BucketListing;
			out.push(...page.objects);
			if (!page.next) break;
			after = page.next;
		}
		out.sort((a, b) => (a.key < b.key ? -1 : a.key > b.key ? 1 : 0));
		return out;
	}

	async listDelimited(
		prefix: string,
		after: string | undefined,
		max: number,
	): Promise<BucketListing> {
		const params = new URLSearchParams({
			prefix,
			delimiter: "/",
			max: String(Math.max(1, Math.min(1000, Math.floor(max)))),
		});
		if (after) params.set("after", after);
		const resp = await this.#fetch(this.#url(`/v1/list?${params.toString()}`), {
			method: "GET",
			headers: this.#headers(),
		});
		if (!resp.ok) throw mapHttpError(resp.status, await resp.text());
		return (await resp.json()) as BucketListing;
	}

	async put(
		key: string,
		bytes: Uint8Array,
		mode: "overwrite" | "create" | "update",
		etag: string | undefined,
	): Promise<BucketVersion | null> {
		const headers = this.#headers({ "content-type": "application/octet-stream" });
		if (mode === "create") {
			headers.set("if-none-match", "*");
		} else if (mode === "update") {
			if (!etag) throw makeCodedError("Precondition", `missing etag for update of ${key}`);
			headers.set("if-match", etag);
		}
		const resp = await this.#fetch(this.#url(`/v1/objects/${encodeObjectPath(key)}`), {
			method: "PUT",
			headers,
			body: bytes,
		});
		// Explicit coordinator fencing refusal is terminal (`Denied` -> non-retryable refusal) so
		// `bucket::update` surfaces fencing immediately instead of looping (review 522 #3358).
		if (resp.headers.get("x-cladefs-fenced") === "1") {
			throw makeCodedError("Denied", (await resp.text()) || "fenced by coordinator");
		}
		if (resp.status === 409 && mode === "create") return null;
		if (resp.status === 412 && mode === "update") return null;
		if (!resp.ok) throw mapHttpError(resp.status, await resp.text());
		const body = (await resp.json()) as { etag: string | null; version: string | null };
		return { etag: body.etag, version: body.version };
	}

	async delete(key: string): Promise<void> {
		const resp = await this.#fetch(this.#url(`/v1/objects/${encodeObjectPath(key)}`), {
			method: "DELETE",
			headers: this.#headers(),
		});
		if (resp.status === 404) return;
		if (!resp.ok) throw mapHttpError(resp.status, await resp.text());
	}

	async deleteBatch(keys: string[]): Promise<void> {
		await Promise.all(keys.map((k) => this.delete(k)));
	}

	now(): number {
		return this.#nowMs();
	}

	sleep(ms: number): Promise<void> {
		return new Promise((resolve) => setTimeout(resolve, ms));
	}

	/** Batched, range-coalesced multi-range fetch (`POST /v1/batch`) with binary `CLB1` framing. */
	async fetchBatch(items: readonly BatchRequestItem[]): Promise<{
		items: BatchResponseItem[];
		r2Fetches: number;
		coalescedGroups: number;
	}> {
		const resp = await this.#fetch(this.#url("/v1/batch"), {
			method: "POST",
			headers: this.#headers({ "content-type": "application/json" }),
			body: JSON.stringify({ items }),
		});
		if (!resp.ok) throw mapHttpError(resp.status, await resp.text());
		const buf = new Uint8Array(await resp.arrayBuffer());
		return {
			items: decodeBatchResponse(buf),
			r2Fetches: Number(resp.headers.get("x-cladefs-batch-fetches") ?? "0") || 0,
			coalescedGroups: Number(resp.headers.get("x-cladefs-batch-coalesced") ?? "0") || 0,
		};
	}

	async wrapKek(cellId: string, key: Uint8Array): Promise<Uint8Array> {
		const resp = await this.#fetch(this.#url("/v1/kms/wrap"), {
			method: "POST",
			headers: this.#headers({ "content-type": "application/json" }),
			body: JSON.stringify({ cell: cellId, keyB64: encodeBase64(key) }),
		});
		if (!resp.ok) throw mapHttpError(resp.status, await resp.text());
		const body = (await resp.json()) as { wrappedB64: string };
		return decodeBase64(body.wrappedB64);
	}

	async unwrapKek(cellId: string, wrapped: Uint8Array): Promise<Uint8Array> {
		const resp = await this.#fetch(this.#url("/v1/kms/unwrap"), {
			method: "POST",
			headers: this.#headers({ "content-type": "application/json" }),
			body: JSON.stringify({ cell: cellId, wrappedB64: encodeBase64(wrapped) }),
		});
		if (!resp.ok) throw mapHttpError(resp.status, await resp.text());
		const body = (await resp.json()) as { keyB64: string };
		return decodeBase64(body.keyB64);
	}

	async inspectHead(
		cellId: string,
	): Promise<{ head: HeadSummary; etag: string | null; modifiedMs: number } | null> {
		const [tenant, cell] = cellId.split("/");
		const resp = await this.#fetch(
			this.#url(`/v1/cells/${encodeURIComponent(tenant)}/${encodeURIComponent(cell)}/head`),
			{ method: "GET", headers: this.#headers() },
		);
		if (resp.status === 404) return null;
		if (!resp.ok) throw mapHttpError(resp.status, await resp.text());
		return (await resp.json()) as { head: HeadSummary; etag: string | null; modifiedMs: number };
	}

	async claimCell(
		cellId: string,
		holder: string,
		options?: { softTtlMs?: number; force?: boolean },
	): Promise<ClaimResponse> {
		const [tenant, cell] = cellId.split("/");
		const resp = await this.#fetch(
			this.#url(`/v1/cells/${encodeURIComponent(tenant)}/${encodeURIComponent(cell)}/claim`),
			{
				method: "POST",
				headers: this.#headers({ "content-type": "application/json" }),
				body: JSON.stringify({
					holder,
					softTtlMs: options?.softTtlMs,
					force: options?.force,
				}),
			},
		);
		if (!resp.ok) throw mapHttpError(resp.status, await resp.text());
		return (await resp.json()) as ClaimResponse;
	}

	async activateCell(
		cellId: string,
		holder: string,
		token: string,
		options?: { softTtlMs?: number; claimSecret?: string },
	): Promise<ActivateResponse> {
		const [tenant, cell] = cellId.split("/");
		const resp = await this.#fetch(
			this.#url(`/v1/cells/${encodeURIComponent(tenant)}/${encodeURIComponent(cell)}/activate`),
			{
				method: "POST",
				headers: this.#headers({ "content-type": "application/json" }),
				body: JSON.stringify({
					holder,
					token,
					claimSecret: options?.claimSecret ?? this.#claimSecret,
					softTtlMs: options?.softTtlMs,
				}),
			},
		);
		if (!resp.ok) throw mapHttpError(resp.status, await resp.text());
		return (await resp.json()) as ActivateResponse;
	}

	async materializeCheckpoint(
		parentCellId: string,
		versionId: string,
	): Promise<{ key: string; created: boolean; at: number; epoch: number }> {
		const [tenant, cell] = parentCellId.split("/");
		const resp = await this.#fetch(
			this.#url(`/v1/cells/${encodeURIComponent(tenant)}/${encodeURIComponent(cell)}/checkpoint`),
			{
				method: "POST",
				headers: this.#headers({ "content-type": "application/json" }),
				body: JSON.stringify({ versionId }),
			},
		);
		if (!resp.ok) throw mapHttpError(resp.status, await resp.text());
		return (await resp.json()) as { key: string; created: boolean; at: number; epoch: number };
	}

	async heartbeatCell(
		cellId: string,
		holder: string,
		token: string,
		claimSecret?: string,
	): Promise<HeartbeatResponse> {
		const [tenant, cell] = cellId.split("/");
		const resp = await this.#fetch(
			this.#url(`/v1/cells/${encodeURIComponent(tenant)}/${encodeURIComponent(cell)}/heartbeat`),
			{
				method: "POST",
				headers: this.#headers({ "content-type": "application/json" }),
				body: JSON.stringify({ holder, token, claimSecret: claimSecret ?? this.#claimSecret }),
			},
		);
		if (!resp.ok) throw mapHttpError(resp.status, await resp.text());
		return (await resp.json()) as HeartbeatResponse;
	}

	async releaseCell(
		cellId: string,
		holder: string,
		token: string,
		claimSecret?: string,
	): Promise<boolean> {
		const [tenant, cell] = cellId.split("/");
		const resp = await this.#fetch(
			this.#url(`/v1/cells/${encodeURIComponent(tenant)}/${encodeURIComponent(cell)}/release`),
			{
				method: "POST",
				headers: this.#headers({ "content-type": "application/json" }),
				body: JSON.stringify({ holder, token, claimSecret: claimSecret ?? this.#claimSecret }),
			},
		);
		if (!resp.ok) throw mapHttpError(resp.status, await resp.text());
		const body = (await resp.json()) as { released: boolean };
		return body.released;
	}
}
