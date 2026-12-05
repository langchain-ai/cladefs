// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

import type { KeyClassification } from "./auth.ts";

export const BATCH_CONTENT_TYPE = "application/vnd.cladefs.batch+bin";
const BATCH_MAGIC = new Uint8Array([0x43, 0x4c, 0x42, 0x31]); // "CLB1"

export const MAX_BATCH_ITEMS = 128;
export const MAX_BATCH_TOTAL_BYTES = 32 * 1024 * 1024;
export const COALESCE_GAP_BYTES = 64 * 1024;
export const MAX_COALESCED_SPAN_BYTES = 8 * 1024 * 1024;
export const BATCH_CONCURRENCY = 16;

export interface BatchRequestItem {
	key: string;
	/** Inclusive byte start (paired with exclusive `end`). */
	start?: number;
	/** Exclusive byte end. */
	end?: number;
	/** Suffix length (mutually exclusive with `start`/`end`). */
	suffix?: number;
}

export interface BatchRequest {
	items: BatchRequestItem[];
}

export interface BatchResponseItem {
	status: number;
	bytes: Uint8Array;
}

export interface BatchExecutionResult {
	items: BatchResponseItem[];
	r2Fetches: number;
	coalescedGroups: number;
}

/**
 * Encodes batch results into zero-base64 binary framing (`CLB1`):
 * `[magic:4][count:u32le]` followed per item by `[status:u16le][reserved:u16le][len:u32le][bytes]`.
 */
export function encodeBatchResponse(items: readonly BatchResponseItem[]): Uint8Array {
	let total = 8;
	for (const item of items) {
		total += 8 + item.bytes.byteLength;
	}
	const out = new Uint8Array(total);
	const view = new DataView(out.buffer, out.byteOffset, out.byteLength);
	out.set(BATCH_MAGIC, 0);
	view.setUint32(4, items.length, true);
	let offset = 8;
	for (const item of items) {
		view.setUint16(offset, item.status, true);
		view.setUint16(offset + 2, 0, true);
		view.setUint32(offset + 4, item.bytes.byteLength, true);
		offset += 8;
		out.set(item.bytes, offset);
		offset += item.bytes.byteLength;
	}
	return out;
}

/** Decodes a `CLB1` binary batch response returned by `POST /v1/batch`. */
export function decodeBatchResponse(buf: Uint8Array): BatchResponseItem[] {
	if (buf.byteLength < 8) {
		throw new Error("cladefs batch response truncated header");
	}
	for (let i = 0; i < 4; i++) {
		if (buf[i] !== BATCH_MAGIC[i]) {
			throw new Error("cladefs batch response bad magic");
		}
	}
	const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
	const count = view.getUint32(4, true);
	if (count > MAX_BATCH_ITEMS * 4) {
		throw new Error(`cladefs batch response unreasonable item count: ${count}`);
	}
	const items = Array.from<BatchResponseItem>({ length: count });
	let offset = 8;
	for (let i = 0; i < count; i++) {
		if (offset + 8 > buf.byteLength) {
			throw new Error("cladefs batch response truncated item header");
		}
		const status = view.getUint16(offset, true);
		const len = view.getUint32(offset + 4, true);
		offset += 8;
		if (offset + len > buf.byteLength) {
			throw new Error("cladefs batch response truncated item payload");
		}
		items[i] = { status, bytes: buf.subarray(offset, offset + len) };
		offset += len;
	}
	return items;
}

interface BoundedEntry {
	index: number;
	start: number;
	end: number;
}

interface CoalescedSpan {
	key: string;
	start: number;
	end: number;
	entries: BoundedEntry[];
}

export function coalesceBoundedRanges(
	key: string,
	entries: BoundedEntry[],
	gapBytes: number = COALESCE_GAP_BYTES,
	maxSpanBytes: number = MAX_COALESCED_SPAN_BYTES,
): CoalescedSpan[] {
	if (entries.length === 0) return [];
	const sorted = [...entries].sort((a, b) => a.start - b.start || a.end - b.end);
	const spans: CoalescedSpan[] = [];
	let cur: CoalescedSpan = {
		key,
		start: sorted[0].start,
		end: sorted[0].end,
		entries: [sorted[0]],
	};
	for (let i = 1; i < sorted.length; i++) {
		const next = sorted[i];
		const mergedEnd = Math.max(cur.end, next.end);
		if (next.start <= cur.end + gapBytes && mergedEnd - cur.start <= maxSpanBytes) {
			cur.end = mergedEnd;
			cur.entries.push(next);
		} else {
			spans.push(cur);
			cur = { key, start: next.start, end: next.end, entries: [next] };
		}
	}
	spans.push(cur);
	return spans;
}

async function runWithConcurrency<T>(
	tasks: readonly (() => Promise<T>)[],
	concurrency: number,
): Promise<T[]> {
	const results = Array.from<T>({ length: tasks.length });
	let next = 0;
	const workers = Array.from({ length: Math.min(concurrency, tasks.length) }, async () => {
		for (;;) {
			const idx = next++;
			if (idx >= tasks.length) break;
			results[idx] = await tasks[idx]();
		}
	});
	await Promise.all(workers);
	return results;
}

function isNonNegSafeInt(n: unknown): n is number {
	return typeof n === "number" && Number.isInteger(n) && n >= 0 && Number.isSafeInteger(n);
}

/**
 * Executes a bounded, range-coalesced batch read against R2 with per-item key classification,
 * authoritative async tenant/shared-version authorization (review 514 #3248), and a single shared
 * byte budget across bounded, suffix, and whole-object items (review 514 #3264).
 */
export async function executeBatch(
	bucket: R2Bucket,
	req: BatchRequest,
	classify: (key: string) => KeyClassification,
	authorizeRead: (
		key: string,
		classified: KeyClassification,
		item: BatchRequestItem,
	) => Promise<boolean>,
	maxTotalBytes: number = MAX_BATCH_TOTAL_BYTES,
): Promise<BatchExecutionResult> {
	if (!Array.isArray(req.items)) {
		throw new Error("batch request requires an items array");
	}
	if (req.items.length > MAX_BATCH_ITEMS) {
		throw new Error(`batch exceeds maximum of ${MAX_BATCH_ITEMS} items`);
	}

	const results = Array.from<BatchResponseItem>({ length: req.items.length });
	const boundedByKey = new Map<string, BoundedEntry[]>();
	const singleTasks: Array<() => Promise<void>> = [];
	// Single shared remaining-byte budget covering bounded, suffix, AND whole-object fetches
	// (review 514 #3264).
	let remainingBytes = maxTotalBytes;

	for (let i = 0; i < req.items.length; i++) {
		const item = req.items[i];
		if (!item || typeof item.key !== "string" || item.key.length === 0) {
			results[i] = { status: 400, bytes: new Uint8Array(0) };
			continue;
		}
		const classified = classify(item.key);
		if (!(await authorizeRead(item.key, classified, item))) {
			results[i] = { status: 403, bytes: new Uint8Array(0) };
			continue;
		}

		if (item.suffix !== undefined) {
			if (!isNonNegSafeInt(item.suffix)) {
				results[i] = { status: 400, bytes: new Uint8Array(0) };
				continue;
			}
			if (item.suffix > remainingBytes) {
				throw new Error(`batch exceeds maximum total bytes (${maxTotalBytes})`);
			}
			remainingBytes -= item.suffix;
			const idx = i;
			const suffix = item.suffix;
			const key = item.key;
			singleTasks.push(async () => {
				if (suffix === 0) {
					const head = await bucket.head(key);
					results[idx] = { status: head ? 206 : 404, bytes: new Uint8Array(0) };
					return;
				}
				const obj = await bucket.get(key, { range: { suffix } });
				if (!obj) {
					results[idx] = { status: 404, bytes: new Uint8Array(0) };
					return;
				}
				const bytes = obj.body ? new Uint8Array(await obj.arrayBuffer()) : new Uint8Array(0);
				results[idx] = { status: 206, bytes };
			});
			continue;
		}

		if (item.start !== undefined || item.end !== undefined) {
			if (!isNonNegSafeInt(item.start) || !isNonNegSafeInt(item.end) || item.end < item.start) {
				results[i] = { status: 400, bytes: new Uint8Array(0) };
				continue;
			}
			const len = item.end - item.start;
			if (len > remainingBytes) {
				throw new Error(`batch exceeds maximum total bytes (${maxTotalBytes})`);
			}
			remainingBytes -= len;
			if (len === 0) {
				const idx = i;
				const key = item.key;
				singleTasks.push(async () => {
					const head = await bucket.head(key);
					results[idx] = { status: head ? 206 : 404, bytes: new Uint8Array(0) };
				});
				continue;
			}
			const list = boundedByKey.get(item.key);
			if (list) {
				list.push({ index: i, start: item.start, end: item.end });
			} else {
				boundedByKey.set(item.key, [{ index: i, start: item.start, end: item.end }]);
			}
			continue;
		}

		// Whole object fetch: reserve actual object size against the shared remainingBytes budget
		// BEFORE buffering obj.arrayBuffer() into Worker memory (review 514 #3264).
		const idx = i;
		const key = item.key;
		singleTasks.push(async () => {
			const obj = await bucket.get(key);
			if (!obj) {
				results[idx] = { status: 404, bytes: new Uint8Array(0) };
				return;
			}
			if (obj.size > remainingBytes) {
				await obj.body?.cancel();
				results[idx] = { status: 413, bytes: new Uint8Array(0) };
				return;
			}
			remainingBytes -= obj.size;
			const bytes = new Uint8Array(await obj.arrayBuffer());
			results[idx] = { status: 200, bytes };
		});
	}

	const spans: CoalescedSpan[] = [];
	for (const [key, entries] of boundedByKey) {
		spans.push(...coalesceBoundedRanges(key, entries));
	}

	const allTasks: Array<() => Promise<void>> = [...singleTasks];
	for (const span of spans) {
		allTasks.push(async () => {
			const length = span.end - span.start;
			const obj = await bucket.get(span.key, {
				range: { offset: span.start, length },
			});
			if (!obj) {
				for (const entry of span.entries) {
					results[entry.index] = { status: 404, bytes: new Uint8Array(0) };
				}
				return;
			}
			const buf = obj.body ? new Uint8Array(await obj.arrayBuffer()) : new Uint8Array(0);
			for (const entry of span.entries) {
				const relStart = entry.start - span.start;
				const relEnd = Math.min(entry.end - span.start, buf.byteLength);
				if (relStart >= buf.byteLength) {
					results[entry.index] = { status: 416, bytes: new Uint8Array(0) };
				} else {
					results[entry.index] = {
						status: 206,
						bytes: buf.subarray(relStart, relEnd),
					};
				}
			}
		});
	}

	await runWithConcurrency(allTasks, BATCH_CONCURRENCY);

	return {
		items: results,
		r2Fetches: allTasks.length,
		coalescedGroups: spans.length,
	};
}
