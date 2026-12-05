// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

export interface BucketMeta {
	key: string;
	etag: string | null;
	version: string | null;
	size: number;
	modifiedMs: number;
}

export interface BucketGetResult extends BucketMeta {
	bytes: Uint8Array;
}

export interface BucketVersion {
	etag: string | null;
	version: string | null;
}

export interface BucketListing {
	prefixes: string[];
	objects: BucketMeta[];
	next: string | null;
}

/**
 * Duck-typed bridge consumed by `crates/cladefs_wasm` implementing `bucket_cell::Bucket`.
 * Implemented both on the Worker side (over `R2Bucket`) and in the browser SDK (over HTTP `fetch`).
 */
export interface BucketBridge {
	get(key: string): Promise<BucketGetResult | null>;
	getRange(
		key: string,
		start: number | undefined,
		end: number | undefined,
		suffix: number | undefined,
	): Promise<Uint8Array | null>;
	head(key: string): Promise<BucketMeta | null>;
	list(prefix: string): Promise<BucketMeta[]>;
	listDelimited(prefix: string, after: string | undefined, max: number): Promise<BucketListing>;
	put(
		key: string,
		bytes: Uint8Array,
		mode: "overwrite" | "create" | "update",
		etag: string | undefined,
	): Promise<BucketVersion | null>;
	delete(key: string): Promise<void>;
	deleteBatch(keys: string[]): Promise<void>;
	now(): number;
	sleep(ms: number): Promise<void>;
}

/** Maximum drift rate (in ppm) matching `bucket_cell::clock::DRIFT_PPM`. */
export const DRIFT_PPM = 500;

/** Maximum skew window (in ms) matching `bucket_cell::clock::SKEW`. */
export const SKEW_MS = 10_000;

/**
 * Bucket clock anchored to R2's own `uploaded` timestamps (never drifting further than
 * `SKEW_MS` ahead of the last R2 write timestamp), matching `workers/cladefs-gc/src/r2-bridge.ts`.
 */
export class BucketClock {
	#latest: { ms: number; at: number } | null = null;

	heard(dateMs: number, at: number = performance.now()): void {
		if (!Number.isFinite(dateMs) || dateMs < 0) return;
		if (this.#latest === null || dateMs >= this.#latest.ms) {
			this.#latest = { ms: dateMs, at };
		}
	}

	now(at: number = performance.now()): number {
		if (this.#latest === null) return 0;
		const since = Math.min(Math.max(0, at - this.#latest.at), SKEW_MS);
		return Math.floor(this.#latest.ms + since - (since * DRIFT_PPM) / 1_000_000);
	}

	stale(at: number = performance.now()): boolean {
		if (this.#latest === null) return true;
		const since = at - this.#latest.at;
		return since < 0 || since >= SKEW_MS;
	}
}

export function toMeta(obj: R2Object): BucketMeta {
	return {
		key: obj.key,
		etag: obj.etag ?? null,
		version: obj.version ?? null,
		size: obj.size,
		modifiedMs: obj.uploaded.getTime(),
	};
}

export function makeCodedError(code: string, message: string): Error & { code: string } {
	const err = new Error(message) as Error & { code: string };
	err.code = code;
	return err;
}

/**
 * Conditional put options matching R2's documented `onlyIf` semantics (board 14350):
 * - `create`: `If-None-Match: *`
 * - `update`: `{ etagMatches: etag }`
 */
export function putOptions(
	key: string,
	mode: "overwrite" | "create" | "update",
	etag: string | undefined,
): R2PutOptions | undefined {
	switch (mode) {
		case "overwrite":
			return undefined;
		case "create":
			return { onlyIf: new Headers({ "If-None-Match": "*" }) };
		case "update":
			if (!etag) {
				throw makeCodedError("Precondition", `missing etag for update of ${key}`);
			}
			return { onlyIf: { etagMatches: etag } };
	}
}

export function createR2Bridge(
	bucket: R2Bucket,
	clock: BucketClock = new BucketClock(),
): BucketBridge {
	return {
		async get(key: string): Promise<BucketGetResult | null> {
			const obj = await bucket.get(key);
			if (!obj) return null;
			const bytes = new Uint8Array(await obj.arrayBuffer());
			return { ...toMeta(obj), bytes };
		},

		async getRange(
			key: string,
			start: number | undefined,
			end: number | undefined,
			suffix: number | undefined,
		): Promise<Uint8Array | null> {
			if (suffix !== undefined && suffix !== null) {
				if (suffix <= 0) {
					const meta = await bucket.head(key);
					return meta ? new Uint8Array(0) : null;
				}
				const obj = await bucket.get(key, { range: { suffix } });
				if (!obj) return null;
				if (!obj.body) return new Uint8Array(0);
				return new Uint8Array(await obj.arrayBuffer());
			}
			const from = start ?? 0;
			const to = end ?? from;
			const length = Math.max(0, to - from);
			if (length === 0) {
				const meta = await bucket.head(key);
				return meta ? new Uint8Array(0) : null;
			}
			const obj = await bucket.get(key, { range: { offset: from, length } });
			if (!obj) return null;
			if (!obj.body) return new Uint8Array(0);
			return new Uint8Array(await obj.arrayBuffer());
		},

		async head(key: string): Promise<BucketMeta | null> {
			const obj = await bucket.head(key);
			return obj ? toMeta(obj) : null;
		},

		async list(prefix: string): Promise<BucketMeta[]> {
			const out: BucketMeta[] = [];
			let cursor: string | undefined;
			for (;;) {
				const page = await bucket.list({ prefix, cursor, limit: 1000 });
				for (const obj of page.objects) {
					out.push(toMeta(obj));
				}
				if (!page.truncated) break;
				cursor = page.cursor;
			}
			out.sort((a, b) => (a.key < b.key ? -1 : a.key > b.key ? 1 : 0));
			return out;
		},

		async listDelimited(
			prefix: string,
			after: string | undefined,
			max: number,
		): Promise<BucketListing> {
			const page = await bucket.list({
				prefix,
				delimiter: "/",
				cursor: after ?? undefined,
				limit: Math.max(1, Math.min(1000, max)),
			});
			return {
				prefixes: [...page.delimitedPrefixes],
				objects: page.objects.map(toMeta),
				next: page.truncated ? page.cursor : null,
			};
		},

		async put(
			key: string,
			bytes: Uint8Array,
			mode: "overwrite" | "create" | "update",
			etag: string | undefined,
		): Promise<BucketVersion | null> {
			const res = await bucket.put(key, bytes, putOptions(key, mode, etag));
			if (!res) return null;
			clock.heard(res.uploaded.getTime());
			return { etag: res.etag ?? null, version: res.version ?? null };
		},

		async delete(key: string): Promise<void> {
			await bucket.delete(key);
		},

		async deleteBatch(keys: string[]): Promise<void> {
			for (let i = 0; i < keys.length; i += 1000) {
				await bucket.delete(keys.slice(i, i + 1000));
			}
		},

		now(): number {
			return clock.now();
		},

		sleep(ms: number): Promise<void> {
			return new Promise((resolve) => setTimeout(resolve, ms));
		},
	};
}
