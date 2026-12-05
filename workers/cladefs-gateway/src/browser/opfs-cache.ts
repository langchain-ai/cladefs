// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

import type { PartCacheBridge } from "./types.ts";

const ENTRY_TRAILER_MAGIC = 0x43504c43; // "CLPC" little-endian
const TRAILER_BYTES = 8;

const CRC32C_TABLE = (() => {
	const table = new Uint32Array(256);
	for (let i = 0; i < 256; i++) {
		let c = i;
		for (let j = 0; j < 8; j++) {
			c = c & 1 ? 0x82f63b78 ^ (c >>> 1) : c >>> 1;
		}
		table[i] = c >>> 0;
	}
	return table;
})();

/** Computes IEEE/Castagnoli CRC32C (matching `extent_frame::crc`). */
export function crc32c(bytes: Uint8Array): number {
	let crc = 0xffffffff;
	for (let i = 0; i < bytes.byteLength; i++) {
		crc = CRC32C_TABLE[(crc ^ bytes[i]) & 0xff] ^ (crc >>> 8);
	}
	return (crc ^ 0xffffffff) >>> 0;
}

function packWithTrailer(payload: Uint8Array): Uint8Array {
	const out = new Uint8Array(payload.byteLength + TRAILER_BYTES);
	out.set(payload, 0);
	const view = new DataView(out.buffer, out.byteOffset, out.byteLength);
	view.setUint32(payload.byteLength, ENTRY_TRAILER_MAGIC, true);
	view.setUint32(payload.byteLength + 4, crc32c(payload), true);
	return out;
}

function unpackWithTrailer(raw: Uint8Array): Uint8Array | null {
	if (raw.byteLength < TRAILER_BYTES) return null;
	const payloadLen = raw.byteLength - TRAILER_BYTES;
	const view = new DataView(raw.buffer, raw.byteOffset, raw.byteLength);
	if (view.getUint32(payloadLen, true) !== ENTRY_TRAILER_MAGIC) return null;
	const expected = view.getUint32(payloadLen + 4, true);
	const payload = raw.subarray(0, payloadLen);
	if (crc32c(payload) !== expected) return null;
	return payload;
}

/**
 * Bounded in-memory LRU `PartCacheBridge` (used in tests, non-OPFS contexts, or as a fallback
 * when OPFS is unavailable such as private-browsing tabs).
 */
export class MemoryPartCache implements PartCacheBridge {
	readonly #maxBytes: number;
	readonly #entries = new Map<string, Uint8Array>();
	#bytes = 0;
	hits = 0;
	misses = 0;

	constructor(maxBytes: number = 128 * 1024 * 1024) {
		this.#maxBytes = Math.max(0, maxBytes);
	}

	get byteLength(): number {
		return this.#bytes;
	}

	get size(): number {
		return this.#entries.size;
	}

	#get(id: string): Uint8Array | null {
		const val = this.#entries.get(id);
		if (!val) {
			this.misses++;
			return null;
		}
		this.#entries.delete(id);
		this.#entries.set(id, val);
		this.hits++;
		return val;
	}

	#put(id: string, bytes: Uint8Array): void {
		if (this.#maxBytes === 0 || bytes.byteLength > this.#maxBytes) return;
		const prev = this.#entries.get(id);
		if (prev) {
			this.#bytes -= prev.byteLength;
			this.#entries.delete(id);
		}
		const copy = new Uint8Array(bytes.byteLength);
		copy.set(bytes);
		this.#entries.set(id, copy);
		this.#bytes += copy.byteLength;
		while (this.#bytes > this.#maxBytes) {
			const oldest = this.#entries.keys().next();
			if (oldest.done) break;
			const dropped = this.#entries.get(oldest.value)!;
			this.#entries.delete(oldest.value);
			this.#bytes -= dropped.byteLength;
		}
	}

	async getTail(key: string): Promise<Uint8Array | null> {
		return this.#get(`t:${key}`);
	}

	async putTail(key: string, bytes: Uint8Array): Promise<void> {
		this.#put(`t:${key}`, bytes);
	}

	async getPart(key: string, partIndex: number): Promise<Uint8Array | null> {
		return this.#get(`p:${key}#${partIndex}`);
	}

	async putPart(key: string, partIndex: number, bytes: Uint8Array): Promise<void> {
		this.#put(`p:${key}#${partIndex}`, bytes);
	}

	async hasPart(key: string, partIndex: number): Promise<boolean> {
		return this.#entries.has(`p:${key}#${partIndex}`);
	}

	clear(): void {
		this.#entries.clear();
		this.#bytes = 0;
	}
}

// Minimal structural OPFS interfaces so this module typechecks identically in Cloudflare Workers
// (`lib: ["es2024"]` without DOM) AND browser / Web Worker builds.
export interface OpfsSyncAccessHandle {
	getSize(): number;
	read(buffer: ArrayBufferView, options?: { at?: number }): number;
	write(buffer: ArrayBufferView, options?: { at?: number }): number;
	truncate(newSize: number): void;
	flush(): void;
	close(): void;
}

export interface OpfsWritableFileStream {
	write(data: Uint8Array): Promise<void>;
	close(): Promise<void>;
}

export interface OpfsFileHandle {
	getFile(): Promise<{ size?: number; arrayBuffer(): Promise<ArrayBuffer> }>;
	createWritable?: () => Promise<OpfsWritableFileStream>;
	createSyncAccessHandle?: () => Promise<OpfsSyncAccessHandle>;
}

export interface OpfsDirectoryHandle {
	getDirectoryHandle(name: string, options?: { create?: boolean }): Promise<OpfsDirectoryHandle>;
	getFileHandle(name: string, options?: { create?: boolean }): Promise<OpfsFileHandle>;
	removeEntry(name: string): Promise<void>;
	entries?: () => AsyncIterable<[string, unknown]>;
}

interface IndexEntry {
	name: string;
	bytes: number;
	lastAccess: number;
}

async function hashId(id: string): Promise<string> {
	const digest = new Uint8Array(
		await crypto.subtle.digest("SHA-256", new TextEncoder().encode(id)),
	);
	let hex = "";
	for (let i = 0; i < digest.length; i++) {
		hex += digest[i].toString(16).padStart(2, "0");
	}
	return `${hex}.part`;
}

/**
 * OPFS-backed persistent immutable tail/part cache for browser `unkernel` workers.
 *
 * - Stores sealed ciphertext parts/tails authenticated by `cladefs_wasm` on every hit.
 * - Reconciles the persisted manifest against actual on-disk `.part` files on open and coordinates
 *   manifest/eviction updates across tabs via `navigator.locks` when available (review 514 #3279).
 * - Uses `FileSystemSyncAccessHandle` inside Dedicated Web Workers (fastest path for `unkernel`)
 *   and falls back seamlessly to async `getFile()` / `createWritable()` on the main thread.
 */
export class OpfsPartCache implements PartCacheBridge {
	readonly #dir: OpfsDirectoryHandle;
	readonly #lockName: string;
	readonly #maxBytes: number;
	readonly #index = new Map<string, IndexEntry>();
	#totalBytes = 0;
	#tick = 0;
	#localLock: Promise<void> = Promise.resolve();
	hits = 0;
	misses = 0;

	constructor(
		dir: OpfsDirectoryHandle,
		maxBytes: number = 512 * 1024 * 1024,
		lockName = "cladefs-opfs-parts-v1",
	) {
		this.#dir = dir;
		this.#maxBytes = Math.max(0, maxBytes);
		this.#lockName = lockName;
	}

	get totalBytes(): number {
		return this.#totalBytes;
	}

	/**
	 * Opens `<OPFS root>/<namespace>` (default `"cladefs-parts-v1"`), or returns a
	 * {@link MemoryPartCache} fallback if OPFS is unavailable in the current runtime.
	 */
	static async open(options?: {
		namespace?: string;
		maxBytes?: number;
		root?: OpfsDirectoryHandle;
	}): Promise<OpfsPartCache | MemoryPartCache> {
		const maxBytes = options?.maxBytes ?? 512 * 1024 * 1024;
		let root = options?.root;
		if (!root) {
			const nav = (
				globalThis as {
					navigator?: { storage?: { getDirectory?: () => Promise<OpfsDirectoryHandle> } };
				}
			).navigator;
			if (!nav?.storage?.getDirectory) {
				return new MemoryPartCache(Math.min(maxBytes, 128 * 1024 * 1024));
			}
			try {
				root = await nav.storage.getDirectory();
			} catch {
				return new MemoryPartCache(Math.min(maxBytes, 128 * 1024 * 1024));
			}
		}
		const ns = options?.namespace ?? "cladefs-parts-v1";
		const dir = await root.getDirectoryHandle(ns, { create: true });
		const cache = new OpfsPartCache(dir, maxBytes, `cladefs-opfs:${ns}`);
		await cache.#withLock(() => cache.#reconcileWithDisk());
		return cache;
	}

	async #withLock<T>(fn: () => Promise<T>): Promise<T> {
		const nav = (
			globalThis as {
				navigator?: {
					locks?: {
						request: <R>(name: string, cb: () => Promise<R>) => Promise<R>;
					};
				};
			}
		).navigator;
		const runLocal = async (): Promise<T> => {
			let release!: () => void;
			const next = new Promise<void>((r) => {
				release = r;
			});
			const prev = this.#localLock;
			this.#localLock = prev.then(() => next);
			await prev;
			try {
				return await fn();
			} finally {
				release();
			}
		};
		if (nav?.locks && typeof nav.locks.request === "function") {
			return nav.locks.request(this.#lockName, runLocal);
		}
		return runLocal();
	}

	async #readManifestIntoMap(): Promise<Map<string, IndexEntry>> {
		const map = new Map<string, IndexEntry>();
		try {
			const raw = await this.#readFile("index.json");
			if (!raw) return map;
			const parsed = JSON.parse(new TextDecoder().decode(raw)) as IndexEntry[];
			if (!Array.isArray(parsed)) return map;
			for (const entry of parsed) {
				if (
					entry &&
					typeof entry.name === "string" &&
					entry.name.endsWith(".part") &&
					typeof entry.bytes === "number" &&
					Number.isFinite(entry.bytes) &&
					entry.bytes >= 0
				) {
					map.set(entry.name, {
						name: entry.name,
						bytes: entry.bytes,
						lastAccess:
							typeof entry.lastAccess === "number" && Number.isFinite(entry.lastAccess)
								? entry.lastAccess
								: ++this.#tick,
					});
				}
			}
		} catch {
			// Rebuild from directory entries if manifest is missing or corrupt.
		}
		return map;
	}

	/**
	 * Reconciles `this.#index` with both `index.json` AND actual `.part` files present in the OPFS
	 * directory so files written by other tabs or surviving a crash are always accounted for in the
	 * byte budget (review 514 #3279).
	 */
	async #reconcileWithDisk(): Promise<void> {
		const fromManifest = await this.#readManifestIntoMap();
		const nextIndex = new Map<string, IndexEntry>();
		let total = 0;

		if (typeof this.#dir.entries === "function") {
			for await (const [name, handleUnknown] of this.#dir.entries()) {
				if (!name.endsWith(".part")) continue;
				const handle = handleUnknown as OpfsFileHandle | undefined;
				// Always read actual on-disk size instead of trusting potentially stale nonzero
				// manifest sizes after a crash or cross-tab rewrite (review 522 #3356).
				let size: number;
				try {
					const fh = handle?.getFile
						? handle
						: await this.#dir.getFileHandle(name, { create: false });
					const file = await fh.getFile();
					size = typeof file.size === "number" ? file.size : (await file.arrayBuffer()).byteLength;
				} catch {
					continue;
				}
				const prev = fromManifest.get(name);
				const lastAccess = prev ? prev.lastAccess : ++this.#tick;
				this.#tick = Math.max(this.#tick, lastAccess);
				nextIndex.set(name, { name, bytes: size, lastAccess });
				total += size;
			}
		} else {
			for (const [name, entry] of fromManifest) {
				nextIndex.set(name, entry);
				total += entry.bytes;
				this.#tick = Math.max(this.#tick, entry.lastAccess);
			}
		}

		this.#index.clear();
		for (const [k, v] of nextIndex) {
			this.#index.set(k, v);
		}
		this.#totalBytes = total;
		await this.#evictIfNeeded();
		await this.#persistIndex();
	}

	async #persistIndex(): Promise<void> {
		try {
			const data = new TextEncoder().encode(JSON.stringify([...this.#index.values()]));
			await this.#writeFile("index.json", data);
		} catch {
			// Best-effort index persistence; files remain self-validating.
		}
	}

	async #readFile(name: string): Promise<Uint8Array | null> {
		let handle: OpfsFileHandle;
		try {
			handle = await this.#dir.getFileHandle(name, { create: false });
		} catch {
			return null;
		}
		if (typeof handle.createSyncAccessHandle === "function") {
			const sync = await handle.createSyncAccessHandle();
			try {
				const size = sync.getSize();
				const buf = new Uint8Array(size);
				if (size > 0) {
					sync.read(buf, { at: 0 });
				}
				return buf;
			} finally {
				sync.close();
			}
		}
		const file = await handle.getFile();
		return new Uint8Array(await file.arrayBuffer());
	}

	async #writeFile(name: string, bytes: Uint8Array): Promise<void> {
		const handle = await this.#dir.getFileHandle(name, { create: true });
		if (typeof handle.createSyncAccessHandle === "function") {
			const sync = await handle.createSyncAccessHandle();
			try {
				sync.truncate(0);
				if (bytes.byteLength > 0) {
					sync.write(bytes, { at: 0 });
				}
				sync.flush();
				return;
			} finally {
				sync.close();
			}
		}
		if (typeof handle.createWritable === "function") {
			const writable = await handle.createWritable();
			await writable.write(bytes);
			await writable.close();
		}
	}

	async #getChecked(id: string): Promise<Uint8Array | null> {
		const name = await hashId(id);
		const raw = await this.#readFile(name);
		if (!raw) {
			this.misses++;
			return null;
		}
		const payload = unpackWithTrailer(raw);
		if (!payload) {
			this.misses++;
			await this.#withLock(async () => {
				// Reconcile authoritative manifest & disk entries under lock before removing the
				// corrupt entry so we never overwrite another tab's committed entries (review 522
				// #3356).
				await this.#reconcileBeforeWrite();
				await this.#evictName(name);
				await this.#persistIndex();
			});
			return null;
		}
		const existing = this.#index.get(name);
		if (existing) {
			existing.lastAccess = ++this.#tick;
		} else {
			this.#index.set(name, { name, bytes: raw.byteLength, lastAccess: ++this.#tick });
			this.#totalBytes += raw.byteLength;
		}
		this.hits++;
		return payload;
	}

	async #putChecked(id: string, payload: Uint8Array): Promise<void> {
		if (this.#maxBytes === 0) return;
		const packed = packWithTrailer(payload);
		if (packed.byteLength > this.#maxBytes) return;
		const name = await hashId(id);
		await this.#withLock(async () => {
			await this.#reconcileBeforeWrite();
			await this.#writeFile(name, packed);
			const prev = this.#index.get(name);
			if (prev) {
				this.#totalBytes -= prev.bytes;
			}
			this.#index.set(name, { name, bytes: packed.byteLength, lastAccess: ++this.#tick });
			this.#totalBytes += packed.byteLength;
			await this.#evictIfNeeded();
			await this.#persistIndex();
		});
	}

	/** Reconcile authoritative manifest and disk membership/sizes under lock (review 522 #3356). */
	async #reconcileBeforeWrite(): Promise<void> {
		const latest = await this.#readManifestIntoMap();
		if (typeof this.#dir.entries === "function") {
			const nextIndex = new Map<string, IndexEntry>();
			let total = 0;
			for await (const [name, handleUnknown] of this.#dir.entries()) {
				if (!name.endsWith(".part")) continue;
				const handle = handleUnknown as OpfsFileHandle | undefined;
				let size: number;
				try {
					const fh = handle?.getFile
						? handle
						: await this.#dir.getFileHandle(name, { create: false });
					const file = await fh.getFile();
					size = typeof file.size === "number" ? file.size : (await file.arrayBuffer()).byteLength;
				} catch {
					continue;
				}
				const fromManifest = latest.get(name);
				const fromLocal = this.#index.get(name);
				const lastAccess =
					Math.max(fromManifest?.lastAccess ?? 0, fromLocal?.lastAccess ?? 0) || ++this.#tick;
				this.#tick = Math.max(this.#tick, lastAccess);
				nextIndex.set(name, { name, bytes: size, lastAccess });
				total += size;
			}
			this.#index.clear();
			for (const [k, v] of nextIndex) {
				this.#index.set(k, v);
			}
			this.#totalBytes = total;
			return;
		}
		// Fallback when directory iteration is unavailable: replace membership from the latest
		// persisted manifest while preserving newer local access ticks.
		const nextIndex = new Map<string, IndexEntry>();
		let total = 0;
		for (const [name, entry] of latest) {
			const existing = this.#index.get(name);
			const lastAccess = Math.max(entry.lastAccess, existing?.lastAccess ?? 0);
			this.#tick = Math.max(this.#tick, lastAccess);
			nextIndex.set(name, { name, bytes: entry.bytes, lastAccess });
			total += entry.bytes;
		}
		this.#index.clear();
		for (const [k, v] of nextIndex) {
			this.#index.set(k, v);
		}
		this.#totalBytes = total;
	}

	async #evictName(name: string): Promise<void> {
		const entry = this.#index.get(name);
		if (entry) {
			this.#totalBytes -= entry.bytes;
			this.#index.delete(name);
		}
		try {
			await this.#dir.removeEntry(name);
		} catch {
			// Already absent.
		}
	}

	async #evictIfNeeded(): Promise<void> {
		while (this.#totalBytes > this.#maxBytes && this.#index.size > 0) {
			let victim: IndexEntry | null = null;
			for (const entry of this.#index.values()) {
				if (!victim || entry.lastAccess < victim.lastAccess) {
					victim = entry;
				}
			}
			if (!victim) break;
			await this.#evictName(victim.name);
		}
	}

	async getTail(key: string): Promise<Uint8Array | null> {
		return this.#getChecked(`t:${key}`);
	}

	async putTail(key: string, bytes: Uint8Array): Promise<void> {
		await this.#putChecked(`t:${key}`, bytes);
	}

	async getPart(key: string, partIndex: number): Promise<Uint8Array | null> {
		return this.#getChecked(`p:${key}#${partIndex}`);
	}

	async putPart(key: string, partIndex: number, bytes: Uint8Array): Promise<void> {
		await this.#putChecked(`p:${key}#${partIndex}`, bytes);
	}

	async hasPart(key: string, partIndex: number): Promise<boolean> {
		const name = await hashId(`p:${key}#${partIndex}`);
		if (this.#index.has(name)) return true;
		try {
			await this.#dir.getFileHandle(name, { create: false });
			return true;
		} catch {
			return false;
		}
	}
}
