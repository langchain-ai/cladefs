// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

import {
	createCell,
	ensureWasm,
	forkVersion,
	openCell,
	openReadOnly,
	type BrowserCellHandle,
} from "../wasm-loader.ts";
import type { GatewayBucketClient } from "./gateway-client.ts";
import {
	FencedError,
	UNKERNEL_BLK_F_DISCARD,
	UNKERNEL_BLK_F_FLUSH,
	UNKERNEL_BLK_F_RO,
	UNKERNEL_BLK_F_WRITE_ZEROES,
	isFencedErrorMessage,
	type CellInfo,
	type DiskSnapshotState,
	type HeadSummary,
	type KernelSnapshotInfo,
	type LoadedKernelSnapshot,
	type PartCacheBridge,
	type PrefetchPlan,
	type PrefetchStats,
	type UnkernelBlockDevice,
	type VersionInfo,
} from "./types.ts";

const MAX_WASM_IO_CHUNK_BYTES = 16 * 1024 * 1024;
const DEFAULT_PREFETCH_MAX_BATCH_BYTES = 24 * 1024 * 1024;
const MAX_GATEWAY_BATCH_BYTES = 32 * 1024 * 1024;

export interface OpenCellCommonOptions {
	gateway: GatewayBucketClient;
	cellId: string;
	cache?: PartCacheBridge;
	/** In-WASM L1 part cache size in bytes (default 64 MiB). */
	l1CacheBytes?: number;
	/** Optional WASM module/URL override for browser environments. */
	wasmModule?: Parameters<typeof ensureWasm>[0];
}

export interface WritableCellOptions extends OpenCellCommonOptions {
	kind?: "disk" | "memory";
	/** Decimal u64 holder ID; random 64-bit ID generated if omitted. */
	holder?: string;
	/** Optional explicit decimal u64 fencing token; minted via `/claim` if omitted. */
	token?: string;
	/** Soft TTL requested from `CellFenceCoordinator` (ms, default 15s). */
	softTtlMs?: number;
	/** If false, refuses to displace an actively heartbeating holder. Default true. */
	forceClaim?: boolean;
	/** Heartbeat interval in ms (0 disables background heartbeat; default 5000ms). */
	heartbeatIntervalMs?: number;
	/** Invoked when this tab is fenced out by another browser tab or Linux `cladefsd` host. */
	onFenced?: (err: FencedError) => void;
}

export interface CreateCellOptions extends WritableCellOptions {
	/** Initial logical disk/memory size in bytes (must be a multiple of 4096). */
	size: number;
}

export interface ReadOnlyCellOptions extends OpenCellCommonOptions {
	/** Optional base32 version ID to pin to instead of latest head. */
	versionId?: string;
	/** Optional base32 tenant ID for recording read evidence against a shared base cell. */
	evidenceTenant?: string;
}

function randomU64Decimal(): string {
	const buf = new Uint32Array(2);
	crypto.getRandomValues(buf);
	const val = (BigInt(buf[0]) << 32n) | BigInt(buf[1]);
	return (val === 0n ? 1n : val).toString();
}

interface FlushWaiter {
	after: number;
	resolve: () => void;
	reject: (err: unknown) => void;
}

/**
 * Browser-native `unkernel` `BlockDevice` speaking real `cladefs` `Kind::Disk` / `Kind::Memory`
 * cells over `cladefs-gateway`, with OPFS persistent part caching, batched boot-order prefetch,
 * `unkernel` scatter/gather I/O + durability + snapshot hooks (review 514 #3259, #3286), and
 * clean browser ↔ browser / browser ↔ Linux `cladefsd` writer fencing.
 */
export class CladefsBlockDevice implements UnkernelBlockDevice {
	readonly #handle: BrowserCellHandle;
	readonly #gateway: GatewayBucketClient;
	readonly #cellId: string;
	readonly #holder?: string;
	readonly #token?: string;
	readonly #onFenced?: (err: FencedError) => void;
	readonly persistent = true;
	#heartbeatTimer: ReturnType<typeof setInterval> | null = null;
	#fencedLocally = false;
	#closed = false;
	#size: number;
	#writeGen = 0;
	#flushSeq = 0;
	#completedFlushSeq = 0;
	#activeFlushSeq = 0;
	#activeFlush: Promise<void> | null = null;
	#flushWaiters: FlushWaiter[] = [];
	#lastStamp?: string;

	private constructor(
		handle: BrowserCellHandle,
		initialSize: number,
		gateway: GatewayBucketClient,
		cellId: string,
		holder?: string,
		token?: string,
		heartbeatIntervalMs = 0,
		onFenced?: (err: FencedError) => void,
	) {
		this.#handle = handle;
		this.#size = initialSize;
		this.#gateway = gateway;
		this.#cellId = cellId;
		this.#holder = holder;
		this.#token = token;
		this.#onFenced = onFenced;

		if (holder && token && heartbeatIntervalMs > 0) {
			this.#heartbeatTimer = setInterval(() => {
				void this.checkFence();
			}, heartbeatIntervalMs);
		}
	}

	/** Creates a new `Kind::Disk` (or `Kind::Memory`) cell and opens it for read/write access. */
	static async create(options: CreateCellOptions): Promise<CladefsBlockDevice> {
		await ensureWasm(options.wasmModule);
		const holder = options.holder ?? randomU64Decimal();
		let token = options.token;
		let reservedHere = false;
		if (!token) {
			const claim = await options.gateway.claimCell(options.cellId, holder, {
				softTtlMs: options.softTtlMs,
				force: options.forceClaim,
			});
			token = claim.token;
			reservedHere = true;
		}
		let handle: BrowserCellHandle;
		try {
			handle = await createCell(
				options.gateway,
				options.gateway,
				options.cache,
				options.cellId,
				options.kind ?? "disk",
				options.size,
				holder,
				token,
				options.l1CacheBytes,
			);
		} catch (err: unknown) {
			// Failed create must never fence a healthy current writer; release our provisional
			// reservation cleanly (review 514 #3278).
			if (reservedHere) {
				await options.gateway.releaseCell(options.cellId, holder, token).catch(() => {});
			}
			throw err;
		}
		await options.gateway.activateCell(options.cellId, holder, token, {
			softTtlMs: options.softTtlMs,
		});
		const initialSize = await handle.size();
		return new CladefsBlockDevice(
			handle,
			initialSize,
			options.gateway,
			options.cellId,
			holder,
			token,
			options.heartbeatIntervalMs ?? 5_000,
			options.onFenced,
		);
	}

	/** Opens an existing `Kind::Disk` (or `Kind::Memory`) cell for writable access (taking `head`). */
	static async open(options: WritableCellOptions): Promise<CladefsBlockDevice> {
		await ensureWasm(options.wasmModule);
		const holder = options.holder ?? randomU64Decimal();
		let token = options.token;
		let reservedHere = false;
		if (!token) {
			const claim = await options.gateway.claimCell(options.cellId, holder, {
				softTtlMs: options.softTtlMs,
				force: options.forceClaim,
			});
			token = claim.token;
			reservedHere = true;
		}
		let handle: BrowserCellHandle;
		try {
			handle = await openCell(
				options.gateway,
				options.gateway,
				options.cache,
				options.cellId,
				options.kind ?? "disk",
				holder,
				token,
				options.l1CacheBytes,
			);
		} catch (err: unknown) {
			// Failed open must never fence a healthy current writer; clear our provisional
			// reservation cleanly (review 514 #3278).
			if (reservedHere) {
				await options.gateway.releaseCell(options.cellId, holder, token).catch(() => {});
			}
			throw err;
		}
		await options.gateway.activateCell(options.cellId, holder, token, {
			softTtlMs: options.softTtlMs,
		});
		const initialSize = await handle.size();
		return new CladefsBlockDevice(
			handle,
			initialSize,
			options.gateway,
			options.cellId,
			holder,
			token,
			options.heartbeatIntervalMs ?? 5_000,
			options.onFenced,
		);
	}

	/** Opens an existing cell (or pinned base version) strictly read-only with zero `head` writes. */
	static async openReadOnly(options: ReadOnlyCellOptions): Promise<CladefsBlockDevice> {
		await ensureWasm(options.wasmModule);
		const handle = await openReadOnly(
			options.gateway,
			options.gateway,
			options.cache,
			options.cellId,
			options.versionId,
			options.evidenceTenant,
			options.l1CacheBytes,
		);
		const initialSize = await handle.size();
		return new CladefsBlockDevice(handle, initialSize, options.gateway, options.cellId);
	}

	/**
	 * Forks `parentCellId`'s `versionId` into a new `childCellId` in O(1) without copying data.
	 * Materializes any missing parent version checkpoint server-side via the gateway first so
	 * cross-tenant scoped callers can fork shared Linux versions seamlessly (review 514 #3277).
	 */
	static async forkVersion(options: {
		gateway: GatewayBucketClient;
		parentCellId: string;
		versionId: string;
		childCellId: string;
		wasmModule?: Parameters<typeof ensureWasm>[0];
	}): Promise<HeadSummary> {
		await ensureWasm(options.wasmModule);
		await options.gateway.materializeCheckpoint(options.parentCellId, options.versionId);
		const raw = await forkVersion(
			options.gateway,
			options.gateway,
			options.parentCellId,
			options.versionId,
			options.childCellId,
		);
		return JSON.parse(raw) as HeadSummary;
	}

	get cellId(): string {
		return this.#cellId;
	}

	get holder(): string | undefined {
		return this.#holder;
	}

	get token(): string | undefined {
		return this.#token;
	}

	/** Numeric logical disk size in bytes (required by `unkernel` `BlockHost` probe: `BigInt(d.size)`). */
	get size(): number {
		return this.#size;
	}

	/** `unkernel` kwblk feature flags (`F_FLUSH | F_DISCARD | F_WRITE_ZEROES [| F_RO]`). */
	get flags(): number {
		return (
			(this.readOnly ? UNKERNEL_BLK_F_RO : 0) |
			UNKERNEL_BLK_F_FLUSH |
			UNKERNEL_BLK_F_DISCARD |
			UNKERNEL_BLK_F_WRITE_ZEROES
		);
	}

	get blockSize(): number {
		return this.#handle.blockSize();
	}

	get readOnly(): boolean {
		return this.#handle.isReadOnly();
	}

	get isFenced(): boolean {
		return this.#fencedLocally || this.#handle.isFenced();
	}

	get isClosed(): boolean {
		return this.#closed;
	}

	get flushSeq(): number {
		return this.#flushSeq;
	}

	get saving(): Promise<void> | null {
		return this.#activeFlush;
	}

	/** Exposes the underlying WASM handle for diagnostics. */
	get rawHandle(): BrowserCellHandle {
		return this.#handle;
	}

	#assertOpen(): void {
		if (this.#closed) {
			throw new Error(`cell ${this.#cellId} is closed`);
		}
	}

	#assertWritableAndUnfenced(): void {
		this.#assertOpen();
		if (this.#fencedLocally || this.#handle.isFenced()) {
			throw new FencedError(
				this.#cellId,
				`cell ${this.#cellId} is fenced`,
				this.#holder,
				this.#token,
			);
		}
	}

	#wrapError(err: unknown): Error {
		if (err instanceof FencedError) return err;
		const message = err instanceof Error ? err.message : String(err);
		if (this.#handle.isFenced() || isFencedErrorMessage(message)) {
			return this.#markFenced(message);
		}
		return err instanceof Error ? err : new Error(message);
	}

	#markFenced(message: string): FencedError {
		const err = new FencedError(this.#cellId, message, this.#holder, this.#token);
		if (!this.#fencedLocally) {
			this.#fencedLocally = true;
			this.#stopHeartbeat();
			this.#onFenced?.(err);
		}
		return err;
	}

	#stopHeartbeat(): void {
		if (this.#heartbeatTimer !== null) {
			clearInterval(this.#heartbeatTimer);
			this.#heartbeatTimer = null;
		}
	}

	/**
	 * Sends an immediate fencing heartbeat to `CellFenceCoordinator` (and checks R2 `head` for
	 * Linux `cladefsd` handoffs). Returns `false` if this tab has been fenced out.
	 */
	async checkFence(): Promise<boolean> {
		if (!this.#holder || !this.#token) return true;
		if (this.#fencedLocally || this.#closed) return false;
		const resp = await this.#gateway.heartbeatCell(this.#cellId, this.#holder, this.#token);
		if (resp.fenced || !resp.alive) {
			this.#markFenced(
				`cell ${this.#cellId} fenced by holder ${resp.currentHolder ?? "unknown"} (token ${resp.currentToken ?? "unknown"})`,
			);
			return false;
		}
		return true;
	}

	async info(): Promise<CellInfo> {
		this.#assertOpen();
		const raw = await this.#handle.info();
		const parsed = JSON.parse(raw) as CellInfo;
		this.#size = parsed.size;
		if (this.#fencedLocally) parsed.fenced = true;
		return parsed;
	}

	/** Async query for the current logical size in bytes. */
	async getSize(): Promise<number> {
		this.#assertOpen();
		const sz = await this.#handle.size();
		this.#size = sz;
		return sz;
	}

	/**
	 * Vendored `unkernel` `BlockDevice.read(off, views)`: fills every `Uint8Array` view in order
	 * starting at byte offset `off` (zero-filling any bytes past EOF; review 514 #3259).
	 */
	async read(off: number, views: Uint8Array[]): Promise<void> {
		this.#assertOpen();
		let total = 0;
		for (const v of views) total += v.byteLength;
		if (total === 0) return;

		let cursor = off;
		let viewIdx = 0;
		let viewOff = 0;
		let remaining = total;
		try {
			while (remaining > 0) {
				const step = Math.min(remaining, MAX_WASM_IO_CHUNK_BYTES);
				const chunk = await this.#handle.read(cursor, step);
				let chunkPos = 0;
				let filled = 0;
				while (filled < step && viewIdx < views.length) {
					const view = views[viewIdx];
					const availInView = view.byteLength - viewOff;
					const take = Math.min(availInView, step - filled);
					if (chunkPos < chunk.byteLength) {
						const copyLen = Math.min(take, chunk.byteLength - chunkPos);
						view.set(chunk.subarray(chunkPos, chunkPos + copyLen), viewOff);
						if (copyLen < take) {
							view.fill(0, viewOff + copyLen, viewOff + take);
						}
						chunkPos += copyLen;
					} else {
						view.fill(0, viewOff, viewOff + take);
					}
					viewOff += take;
					filled += take;
					if (viewOff === view.byteLength) {
						viewIdx++;
						viewOff = 0;
					}
				}
				cursor += step;
				remaining -= step;
			}
		} catch (err: unknown) {
			throw this.#wrapError(err);
		}
	}

	/** Convenience single-buffer read helper. */
	async readBytes(offset: number, length: number): Promise<Uint8Array> {
		this.#assertOpen();
		if (length <= MAX_WASM_IO_CHUNK_BYTES) {
			try {
				return await this.#handle.read(offset, length);
			} catch (err: unknown) {
				throw this.#wrapError(err);
			}
		}
		const out = new Uint8Array(length);
		await this.read(offset, [out]);
		return out;
	}

	/**
	 * Vendored `unkernel` `BlockDevice.write(off, views)`: writes all scatter/gather views
	 * contiguously starting at byte offset `off` (review 514 #3259).
	 */
	async write(off: number, views: Uint8Array[]): Promise<void> {
		this.#assertWritableAndUnfenced();
		let total = 0;
		for (const v of views) total += v.byteLength;
		if (total === 0) return;

		this.#writeGen++;
		let cursor = off;
		try {
			for (const view of views) {
				let pos = 0;
				while (pos < view.byteLength) {
					const step = Math.min(view.byteLength - pos, MAX_WASM_IO_CHUNK_BYTES);
					await this.#handle.write(cursor, view.subarray(pos, pos + step));
					cursor += step;
					pos += step;
				}
			}
		} catch (err: unknown) {
			throw this.#wrapError(err);
		}
	}

	/** Convenience single-buffer write helper. */
	async writeBytes(offset: number, data: Uint8Array): Promise<void> {
		await this.write(offset, [data]);
	}

	async discard(offset: number, length: number): Promise<void> {
		this.#assertWritableAndUnfenced();
		this.#writeGen++;
		try {
			await this.#handle.discard(offset, length);
		} catch (err: unknown) {
			throw this.#wrapError(err);
		}
	}

	async writeZeroes(offset: number, length: number): Promise<void> {
		this.#assertWritableAndUnfenced();
		this.#writeGen++;
		try {
			await this.#handle.writeZeroes(offset, length);
		} catch (err: unknown) {
			throw this.#wrapError(err);
		}
	}

	async resize(size: number): Promise<void> {
		this.#assertWritableAndUnfenced();
		this.#writeGen++;
		try {
			await this.#handle.resize(size);
			this.#size = size;
		} catch (err: unknown) {
			throw this.#wrapError(err);
		}
	}

	async flush(): Promise<void> {
		this.#assertWritableAndUnfenced();
		const seq = ++this.#flushSeq;
		const run = (async () => {
			try {
				await this.#handle.flush();
				this.#completedFlushSeq = Math.max(this.#completedFlushSeq, seq);
				this.#lastStamp = `${this.#size}:${this.#writeGen}:${this.#completedFlushSeq}`;
				const remaining: FlushWaiter[] = [];
				for (const waiter of this.#flushWaiters) {
					if (this.#completedFlushSeq > waiter.after) {
						waiter.resolve();
					} else {
						remaining.push(waiter);
					}
				}
				this.#flushWaiters = remaining;
			} catch (err: unknown) {
				const wrapped = this.#wrapError(err);
				const remaining: FlushWaiter[] = [];
				for (const waiter of this.#flushWaiters) {
					if (seq > waiter.after) {
						waiter.reject(wrapped);
					} else {
						remaining.push(waiter);
					}
				}
				this.#flushWaiters = remaining;
				throw wrapped;
			} finally {
				if (this.#activeFlushSeq === seq) {
					this.#activeFlush = null;
				}
			}
		})();
		this.#activeFlushSeq = seq;
		this.#activeFlush = run;
		await run;
	}

	/**
	 * Vendored `unkernel` durability hook (`Kernel.requestSync()`): resolves once a flush issued
	 * after `after` has completed durably (review 514 #3286).
	 */
	whenFlushed(after: number): Promise<void> {
		if (this.#completedFlushSeq > after) {
			return Promise.resolve();
		}
		return new Promise<void>((resolve, reject) => {
			this.#flushWaiters.push({ after, resolve, reject });
		});
	}

	/** Vendored `unkernel` snapshot hook: returns this disk's stable identity and write generation (review 514 #3286). */
	snapshotState(): DiskSnapshotState {
		this.#assertOpen();
		if (this.isFenced) {
			throw new FencedError(
				this.#cellId,
				`cell ${this.#cellId} is fenced`,
				this.#holder,
				this.#token,
			);
		}
		return {
			name: this.#cellId,
			identity: `cladefs:${this.#cellId}`,
			gen: this.#writeGen,
			...(this.#lastStamp ? { stamp: this.#lastStamp } : {}),
		};
	}

	/**
	 * Vendored `unkernel` snapshot hook (`Kernel.snapshot()`): synchronously captures the current
	 * write generation, advances the next generation, and flushes durably (review 514 #3286).
	 */
	snapshotSeal(): { state: DiskSnapshotState; done: Promise<void> } {
		const state = this.snapshotState();
		if (this.readOnly) {
			return { state, done: Promise.resolve() };
		}
		this.#writeGen++;
		const done = this.flush().then(() => {
			if (this.#lastStamp) {
				state.stamp = this.#lastStamp;
			}
		});
		return { state, done };
	}

	async makeVersion(keepLast?: number): Promise<VersionInfo> {
		this.#assertWritableAndUnfenced();
		try {
			const raw = await this.#handle.makeVersion(keepLast);
			return JSON.parse(raw) as VersionInfo;
		} catch (err: unknown) {
			throw this.#wrapError(err);
		}
	}

	async shareVersion(versionId: string, shared: boolean): Promise<void> {
		this.#assertWritableAndUnfenced();
		try {
			await this.#handle.shareVersion(versionId, shared);
		} catch (err: unknown) {
			throw this.#wrapError(err);
		}
	}

	/** Routed `Kind::Memory` snapshot primitives enforcing closed + local fence checks (review 514 #3292). */
	async beginKernelSnapshot(metadataJson: string, ramLen: number): Promise<KernelSnapshotInfo> {
		this.#assertWritableAndUnfenced();
		try {
			const raw = await this.#handle.beginKernelSnapshot(metadataJson, ramLen);
			return JSON.parse(raw) as KernelSnapshotInfo;
		} catch (err: unknown) {
			throw this.#wrapError(err);
		}
	}

	async writeSnapshotChunk(guestRamOffset: number, chunk: Uint8Array): Promise<void> {
		this.#assertWritableAndUnfenced();
		try {
			await this.#handle.writeSnapshotChunk(guestRamOffset, chunk);
		} catch (err: unknown) {
			throw this.#wrapError(err);
		}
	}

	async commitKernelSnapshot(): Promise<KernelSnapshotInfo> {
		this.#assertWritableAndUnfenced();
		try {
			const raw = await this.#handle.commitKernelSnapshot();
			this.#size = await this.#handle.size();
			this.#writeGen++;
			return JSON.parse(raw) as KernelSnapshotInfo;
		} catch (err: unknown) {
			throw this.#wrapError(err);
		}
	}

	async abortKernelSnapshot(): Promise<void> {
		if (this.#closed) return;
		try {
			await this.#handle.abortKernelSnapshot();
		} catch {
			// Best-effort rollback.
		}
	}

	async loadKernelSnapshot<TMeta = unknown>(): Promise<LoadedKernelSnapshot<TMeta>> {
		this.#assertOpen();
		try {
			const raw = await this.#handle.loadKernelSnapshot();
			const parsed = JSON.parse(raw) as { info: KernelSnapshotInfo; metadataJson: string };
			return {
				info: parsed.info,
				metadataJson: parsed.metadataJson,
				metadata: JSON.parse(parsed.metadataJson) as TMeta,
			};
		} catch (err: unknown) {
			throw this.#wrapError(err);
		}
	}

	async readSnapshotRam(
		info: KernelSnapshotInfo,
		guestRamOffset: number,
		length: number,
	): Promise<Uint8Array> {
		this.#assertOpen();
		const infoJson = JSON.stringify(info);
		try {
			if (length <= MAX_WASM_IO_CHUNK_BYTES) {
				return await this.#handle.readSnapshotRam(infoJson, guestRamOffset, length);
			}
			const out = new Uint8Array(length);
			let pos = 0;
			while (pos < length) {
				const step = Math.min(length - pos, MAX_WASM_IO_CHUNK_BYTES);
				const chunk = await this.#handle.readSnapshotRam(infoJson, guestRamOffset + pos, step);
				out.set(chunk, pos);
				pos += step;
			}
			return out;
		} catch (err: unknown) {
			throw this.#wrapError(err);
		}
	}

	/** Computes the boot-order prefetch plan from `cladefs` read evidence without fetching parts. */
	async planBootPrefetch(originOverride?: {
		parentCellId: string;
		at: number;
		epoch: number;
		tenant: string;
	}): Promise<PrefetchPlan> {
		this.#assertOpen();
		const raw = await this.#handle.planBootPrefetch(
			originOverride?.parentCellId,
			originOverride?.at,
			originOverride?.epoch,
			originOverride?.tenant,
		);
		return JSON.parse(raw) as PrefetchPlan;
	}

	/**
	 * Executes boot-order prefetch using `POST /v1/batch` (with gateway-side range coalescing),
	 * partitioning chunks by BOTH item count AND cumulative stored bytes (review 514 #3265) and
	 * authenticating every fetched part inside WASM before storing it in L1/L2 caches.
	 */
	async prefetchBootOrder(options?: {
		maxBatchItems?: number;
		maxBatchBytes?: number;
		originOverride?: {
			parentCellId: string;
			at: number;
			epoch: number;
			tenant: string;
		};
	}): Promise<PrefetchStats> {
		this.#assertOpen();
		const plan = await this.planBootPrefetch(options?.originOverride);
		const maxItems = Math.max(1, Math.min(128, options?.maxBatchItems ?? 64));
		const maxBytes = Math.max(
			1,
			Math.min(MAX_GATEWAY_BATCH_BYTES, options?.maxBatchBytes ?? DEFAULT_PREFETCH_MAX_BATCH_BYTES),
		);
		let fetchedParts = 0;
		let fetchedBytes = 0;
		let batchRequests = 0;

		let idx = 0;
		while (idx < plan.items.length) {
			const chunk = [];
			let chunkBytes = 0;
			while (idx < plan.items.length && chunk.length < maxItems) {
				const item = plan.items[idx];
				if (chunk.length > 0 && chunkBytes + item.length > maxBytes) {
					break;
				}
				chunk.push(item);
				chunkBytes += item.length;
				idx++;
			}

			const batch = await this.#gateway.fetchBatch(
				chunk.map((item) => ({
					key: item.key,
					start: item.offset,
					end: item.offset + item.length,
				})),
			);
			batchRequests++;
			for (let j = 0; j < chunk.length; j++) {
				const res = batch.items[j];
				if (!res || (res.status !== 200 && res.status !== 206)) continue;
				const item = chunk[j];
				await this.#handle.ingestPrefetchedPart(item.key, item.partIndex, res.bytes);
				fetchedParts++;
				fetchedBytes += res.bytes.byteLength;
			}
		}

		return {
			recordings: plan.recordings,
			predictedUnits: plan.predictedUnits,
			alreadyCached: plan.alreadyCached,
			fetchedParts,
			fetchedBytes,
			batchRequests,
		};
	}

	/** Publishes recorded boot-order read evidence (`tenants/<P>/cells/<C>/reads/...`). */
	async flushReadEvidence(): Promise<string | null> {
		this.#assertOpen();
		const key = await this.#handle.flushReadEvidence();
		return key ?? null;
	}

	/**
	 * Flushes pending segments (if writable and not fenced), stops heartbeats, and releases the
	 * DO fence ONLY once durable close succeeds (or if already fenced; review 514 #3272).
	 */
	async close(): Promise<void> {
		if (this.#closed) return;
		if (!this.#fencedLocally && !this.#handle.isFenced()) {
			try {
				await this.#handle.close();
			} catch (err: unknown) {
				const wrapped = this.#wrapError(err);
				// Only mark closed/release if this error was actually fencing; preserve retryability
				// and the DO claim on transient flush errors (review 514 #3272).
				if (wrapped instanceof FencedError) {
					this.#closed = true;
					this.#stopHeartbeat();
				}
				throw wrapped;
			}
		}
		this.#closed = true;
		this.#stopHeartbeat();
		if (this.#holder && this.#token && !this.#fencedLocally) {
			try {
				await this.#gateway.releaseCell(this.#cellId, this.#holder, this.#token);
			} catch {
				// Best-effort release; soft TTL expires automatically.
			}
		}
	}
}
