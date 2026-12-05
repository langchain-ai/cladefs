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
	isFencedErrorMessage,
	type CellInfo,
	type HeadSummary,
	type PartCacheBridge,
	type PrefetchPlan,
	type PrefetchStats,
	type UnkernelBlockDevice,
	type VersionInfo,
} from "./types.ts";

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
	// Avoid 0 (reserved as unheld).
	const val = (BigInt(buf[0]) << 32n) | BigInt(buf[1]);
	return (val === 0n ? 1n : val).toString();
}

/**
 * Browser-native `unkernel` `BlockDevice` speaking real `cladefs` `Kind::Disk` / `Kind::Memory`
 * cells over `cladefs-gateway`, with OPFS persistent part caching, batched boot-order prefetch,
 * and clean browser ↔ browser / browser ↔ Linux `cladefsd` writer fencing.
 */
export class CladefsBlockDevice implements UnkernelBlockDevice {
	readonly #handle: BrowserCellHandle;
	readonly #gateway: GatewayBucketClient;
	readonly #cellId: string;
	readonly #holder?: string;
	readonly #token?: string;
	readonly #onFenced?: (err: FencedError) => void;
	#heartbeatTimer: ReturnType<typeof setInterval> | null = null;
	#fencedLocally = false;
	#closed = false;

	private constructor(
		handle: BrowserCellHandle,
		gateway: GatewayBucketClient,
		cellId: string,
		holder?: string,
		token?: string,
		heartbeatIntervalMs = 0,
		onFenced?: (err: FencedError) => void,
	) {
		this.#handle = handle;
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
		if (!token) {
			const claim = await options.gateway.claimCell(options.cellId, holder, {
				softTtlMs: options.softTtlMs,
				force: options.forceClaim,
			});
			token = claim.token;
		}
		const handle = await createCell(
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
		return new CladefsBlockDevice(
			handle,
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
		if (!token) {
			const claim = await options.gateway.claimCell(options.cellId, holder, {
				softTtlMs: options.softTtlMs,
				force: options.forceClaim,
			});
			token = claim.token;
		}
		const handle = await openCell(
			options.gateway,
			options.gateway,
			options.cache,
			options.cellId,
			options.kind ?? "disk",
			holder,
			token,
			options.l1CacheBytes,
		);
		return new CladefsBlockDevice(
			handle,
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
		return new CladefsBlockDevice(handle, options.gateway, options.cellId);
	}

	/** Forks `parentCellId`'s `versionId` into a new `childCellId` in O(1) without copying data. */
	static async forkVersion(options: {
		gateway: GatewayBucketClient;
		parentCellId: string;
		versionId: string;
		childCellId: string;
		wasmModule?: Parameters<typeof ensureWasm>[0];
	}): Promise<HeadSummary> {
		await ensureWasm(options.wasmModule);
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

	get blockSize(): number {
		return this.#handle.blockSize();
	}

	get readOnly(): boolean {
		return this.#handle.isReadOnly();
	}

	get isFenced(): boolean {
		return this.#fencedLocally || this.#handle.isFenced();
	}

	/** Exposes the underlying WASM handle for specialized wrappers such as `CladefsMemoryCell`. */
	get rawHandle(): BrowserCellHandle {
		return this.#handle;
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
		const raw = await this.#handle.info();
		const parsed = JSON.parse(raw) as CellInfo;
		if (this.#fencedLocally) parsed.fenced = true;
		return parsed;
	}

	async size(): Promise<number> {
		return this.#handle.size();
	}

	async read(offset: number, length: number): Promise<Uint8Array> {
		try {
			return await this.#handle.read(offset, length);
		} catch (err: unknown) {
			throw this.#wrapError(err);
		}
	}

	async write(offset: number, data: Uint8Array): Promise<void> {
		if (this.#fencedLocally) {
			throw new FencedError(
				this.#cellId,
				`cell ${this.#cellId} is fenced`,
				this.#holder,
				this.#token,
			);
		}
		try {
			await this.#handle.write(offset, data);
		} catch (err: unknown) {
			throw this.#wrapError(err);
		}
	}

	async discard(offset: number, length: number): Promise<void> {
		if (this.#fencedLocally) {
			throw new FencedError(
				this.#cellId,
				`cell ${this.#cellId} is fenced`,
				this.#holder,
				this.#token,
			);
		}
		try {
			await this.#handle.discard(offset, length);
		} catch (err: unknown) {
			throw this.#wrapError(err);
		}
	}

	async writeZeroes(offset: number, length: number): Promise<void> {
		if (this.#fencedLocally) {
			throw new FencedError(
				this.#cellId,
				`cell ${this.#cellId} is fenced`,
				this.#holder,
				this.#token,
			);
		}
		try {
			await this.#handle.writeZeroes(offset, length);
		} catch (err: unknown) {
			throw this.#wrapError(err);
		}
	}

	async resize(size: number): Promise<void> {
		if (this.#fencedLocally) {
			throw new FencedError(
				this.#cellId,
				`cell ${this.#cellId} is fenced`,
				this.#holder,
				this.#token,
			);
		}
		try {
			await this.#handle.resize(size);
		} catch (err: unknown) {
			throw this.#wrapError(err);
		}
	}

	async flush(): Promise<void> {
		if (this.#fencedLocally) {
			throw new FencedError(
				this.#cellId,
				`cell ${this.#cellId} is fenced`,
				this.#holder,
				this.#token,
			);
		}
		try {
			await this.#handle.flush();
		} catch (err: unknown) {
			throw this.#wrapError(err);
		}
	}

	async makeVersion(keepLast?: number): Promise<VersionInfo> {
		if (this.#fencedLocally) {
			throw new FencedError(
				this.#cellId,
				`cell ${this.#cellId} is fenced`,
				this.#holder,
				this.#token,
			);
		}
		try {
			const raw = await this.#handle.makeVersion(keepLast);
			return JSON.parse(raw) as VersionInfo;
		} catch (err: unknown) {
			throw this.#wrapError(err);
		}
	}

	async shareVersion(versionId: string, shared: boolean): Promise<void> {
		if (this.#fencedLocally) {
			throw new FencedError(
				this.#cellId,
				`cell ${this.#cellId} is fenced`,
				this.#holder,
				this.#token,
			);
		}
		try {
			await this.#handle.shareVersion(versionId, shared);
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
	 * authenticating every fetched part inside WASM before storing it in L1 RAM and L2 OPFS caches.
	 */
	async prefetchBootOrder(options?: {
		maxBatchItems?: number;
		originOverride?: {
			parentCellId: string;
			at: number;
			epoch: number;
			tenant: string;
		};
	}): Promise<PrefetchStats> {
		const plan = await this.planBootPrefetch(options?.originOverride);
		const chunkSize = Math.max(1, Math.min(128, options?.maxBatchItems ?? 64));
		let fetchedParts = 0;
		let fetchedBytes = 0;
		let batchRequests = 0;

		for (let i = 0; i < plan.items.length; i += chunkSize) {
			const chunk = plan.items.slice(i, i + chunkSize);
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
		const key = await this.#handle.flushReadEvidence();
		return key ?? null;
	}

	/** Flushes pending segments (if writable and not fenced), stops heartbeats, and releases the DO fence. */
	async close(): Promise<void> {
		if (this.#closed) return;
		this.#closed = true;
		this.#stopHeartbeat();
		try {
			if (!this.#fencedLocally) {
				await this.#handle.close();
			}
		} catch (err: unknown) {
			throw this.#wrapError(err);
		} finally {
			if (this.#holder && this.#token && !this.#fencedLocally) {
				try {
					await this.#gateway.releaseCell(this.#cellId, this.#holder, this.#token);
				} catch {
					// Best-effort release; soft TTL expires automatically.
				}
			}
		}
	}
}
