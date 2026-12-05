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
	/**
	 * Optional caller-supplied idempotency token so retrying a partially completed `create()`
	 * derives the same non-zero holder ID and resumes cleanly instead of colliding with
	 * `AlreadyExists` (review 522 #3353).
	 */
	operationId?: string;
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

async function deriveHolderFromOperationId(cellId: string, operationId: string): Promise<string> {
	const digest = new Uint8Array(
		await crypto.subtle.digest(
			"SHA-256",
			new TextEncoder().encode(`cladefs-create:${cellId}:${operationId}`),
		),
	);
	let val = 0n;
	for (let i = 0; i < 8; i++) {
		val = (val << 8n) | BigInt(digest[i]);
	}
	return (val === 0n ? 1n : val).toString();
}

function assertValidReadRange(label: string, offset: number, length: number, limit: number): void {
	if (!Number.isSafeInteger(offset) || offset < 0) {
		throw new RangeError(`invalid ${label} offset: expected safe non-negative integer`);
	}
	if (!Number.isSafeInteger(length) || length < 0) {
		throw new RangeError(`invalid ${label} length: expected safe non-negative integer`);
	}
	if (offset + length > limit) {
		throw new RangeError(`${label} range ${offset}..${offset + length} exceeds size ${limit}`);
	}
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
	readonly #versionId?: string;
	readonly #holder?: string;
	readonly #token?: string;
	readonly #onFenced?: (err: FencedError) => void;
	#heartbeatTimer: ReturnType<typeof setInterval> | null = null;
	#fencedLocally = false;
	#closing = false;
	#closed = false;
	#closePromise: Promise<void> | null = null;
	#inflightOps = 0;
	#drainWaiters: Array<() => void> = [];
	#size: number;
	#committedEnd: number;
	#dirtyWrites = 0;
	#writeCounter = 0;
	#flushSeq = 0;
	#completedFlushSeq = 0;
	#activeFlushSeq = 0;
	#activeFlush: Promise<void> | null = null;
	#flushWaiters: FlushWaiter[] = [];

	private constructor(
		handle: BrowserCellHandle,
		initialInfo: CellInfo,
		gateway: GatewayBucketClient,
		cellId: string,
		versionId?: string,
		holder?: string,
		token?: string,
		heartbeatIntervalMs = 0,
		onFenced?: (err: FencedError) => void,
	) {
		this.#handle = handle;
		this.#size = initialInfo.size;
		this.#committedEnd = initialInfo.end ?? 0;
		this.#gateway = gateway;
		this.#cellId = cellId;
		this.#versionId = versionId;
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
		const holder =
			options.holder ??
			(options.operationId
				? await deriveHolderFromOperationId(options.cellId, options.operationId)
				: randomU64Decimal());
		let token = options.token;
		let claimSecret: string | undefined;
		let reservedHere = false;
		if (!token) {
			const claim = await options.gateway.claimCell(options.cellId, holder, {
				softTtlMs: options.softTtlMs,
				force: options.forceClaim,
			});
			token = claim.token;
			claimSecret = claim.claimSecret;
			reservedHere = true;
		}
		const scopedGateway = options.gateway.withScope({
			claimSecret,
			forkCell: options.cellId,
		});
		let handle: BrowserCellHandle;
		try {
			handle = await createCell(
				scopedGateway,
				scopedGateway,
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
				await scopedGateway.releaseCell(options.cellId, holder, token).catch(() => {});
			}
			throw err;
		}
		await scopedGateway.activateCell(options.cellId, holder, token, {
			softTtlMs: options.softTtlMs,
		});
		const initialInfo = JSON.parse(await handle.info()) as CellInfo;
		return new CladefsBlockDevice(
			handle,
			initialInfo,
			scopedGateway,
			options.cellId,
			undefined,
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
		let claimSecret: string | undefined;
		let reservedHere = false;
		if (!token) {
			const claim = await options.gateway.claimCell(options.cellId, holder, {
				softTtlMs: options.softTtlMs,
				force: options.forceClaim,
			});
			token = claim.token;
			claimSecret = claim.claimSecret;
			reservedHere = true;
		}
		const scopedGateway = options.gateway.withScope({
			claimSecret,
			forkCell: options.cellId,
		});
		let handle: BrowserCellHandle;
		try {
			handle = await openCell(
				scopedGateway,
				scopedGateway,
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
				await scopedGateway.releaseCell(options.cellId, holder, token).catch(() => {});
			}
			throw err;
		}
		await scopedGateway.activateCell(options.cellId, holder, token, {
			softTtlMs: options.softTtlMs,
		});
		const initialInfo = JSON.parse(await handle.info()) as CellInfo;
		return new CladefsBlockDevice(
			handle,
			initialInfo,
			scopedGateway,
			options.cellId,
			undefined,
			holder,
			token,
			options.heartbeatIntervalMs ?? 5_000,
			options.onFenced,
		);
	}

	/** Opens an existing cell (or pinned base version) strictly read-only with zero `head` writes. */
	static async openReadOnly(options: ReadOnlyCellOptions): Promise<CladefsBlockDevice> {
		await ensureWasm(options.wasmModule);
		if (options.versionId) {
			// Best-effort checkpoint materialization so foreign shared-version reads always have an
			// authenticated checkpoint for exact live-key and DEK-generation scoping (review 522
			// #3334, #3336).
			await options.gateway
				.materializeCheckpoint(options.cellId, options.versionId)
				.catch(() => {});
		}
		// Always attach `X-Cladefs-Fork-Cell: options.cellId` so BOTH latest AND pinned-version
		// read-only opens of a completed fork retain inherited parent access after the parent
		// unshares (review 522 #3335; review 533 #3417).
		const scopedGateway = options.gateway.withScope({
			forkCell: options.cellId,
		});
		const handle = await openReadOnly(
			scopedGateway,
			scopedGateway,
			options.cache,
			options.cellId,
			options.versionId,
			options.evidenceTenant,
			options.l1CacheBytes,
		);
		const initialInfo = JSON.parse(await handle.info()) as CellInfo;
		return new CladefsBlockDevice(
			handle,
			initialInfo,
			scopedGateway,
			options.cellId,
			options.versionId,
		);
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

	/** Only writable cells advertise persistence so `Kernel.requestSync()` never stalls on read-only bases (review 522 #3351). */
	get persistent(): boolean {
		return !this.readOnly;
	}

	/** `unkernel` kwblk feature flags (`F_RO` for read-only; `F_FLUSH | F_DISCARD | F_WRITE_ZEROES` for writable; review 522 #3351). */
	get flags(): number {
		if (this.readOnly) {
			return UNKERNEL_BLK_F_RO;
		}
		return UNKERNEL_BLK_F_FLUSH | UNKERNEL_BLK_F_DISCARD | UNKERNEL_BLK_F_WRITE_ZEROES;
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
		if (this.#closed || this.#closing) {
			throw new Error(`cell ${this.#cellId} is closed or closing`);
		}
	}

	#beginOp(): void {
		this.#assertOpen();
		this.#inflightOps++;
	}

	#beginWritableOp(): void {
		this.#assertWritableAndUnfenced();
		this.#inflightOps++;
	}

	#endOp(): void {
		this.#inflightOps = Math.max(0, this.#inflightOps - 1);
		if (this.#inflightOps === 0 && this.#drainWaiters.length > 0) {
			const waiters = this.#drainWaiters;
			this.#drainWaiters = [];
			for (const w of waiters) w();
		}
	}

	#waitForInflightDrain(): Promise<void> {
		if (this.#inflightOps === 0) return Promise.resolve();
		return new Promise<void>((resolve) => {
			this.#drainWaiters.push(resolve);
		});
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
		this.#beginOp();
		try {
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
		} finally {
			this.#endOp();
		}
	}

	/** Convenience single-buffer read helper (validates bounds BEFORE allocating; review 522 #3359). */
	async readBytes(offset: number, length: number): Promise<Uint8Array> {
		this.#beginOp();
		try {
			assertValidReadRange("readBytes", offset, length, this.#size);
			if (length === 0) return new Uint8Array(0);
			if (length <= MAX_WASM_IO_CHUNK_BYTES) {
				try {
					return await this.#handle.read(offset, length);
				} catch (err: unknown) {
					throw this.#wrapError(err);
				}
			}
			const out = new Uint8Array(length);
			let pos = 0;
			try {
				while (pos < length) {
					const step = Math.min(length - pos, MAX_WASM_IO_CHUNK_BYTES);
					const chunk = await this.#handle.read(offset + pos, step);
					out.set(chunk, pos);
					pos += step;
				}
			} catch (err: unknown) {
				throw this.#wrapError(err);
			}
			return out;
		} finally {
			this.#endOp();
		}
	}

	/**
	 * Vendored `unkernel` `BlockDevice.write(off, views)`: writes all scatter/gather views
	 * contiguously starting at byte offset `off` (review 514 #3259).
	 */
	async write(off: number, views: Uint8Array[]): Promise<void> {
		this.#beginWritableOp();
		try {
			let total = 0;
			for (const v of views) total += v.byteLength;
			if (total === 0) return;

			this.#dirtyWrites++;
			this.#writeCounter++;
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
		} finally {
			this.#endOp();
		}
	}

	/** Convenience single-buffer write helper. */
	async writeBytes(offset: number, data: Uint8Array): Promise<void> {
		await this.write(offset, [data]);
	}

	async discard(offset: number, length: number): Promise<void> {
		this.#beginWritableOp();
		try {
			this.#dirtyWrites++;
			this.#writeCounter++;
			try {
				await this.#handle.discard(offset, length);
			} catch (err: unknown) {
				throw this.#wrapError(err);
			}
		} finally {
			this.#endOp();
		}
	}

	async writeZeroes(offset: number, length: number): Promise<void> {
		this.#beginWritableOp();
		try {
			this.#dirtyWrites++;
			this.#writeCounter++;
			try {
				await this.#handle.writeZeroes(offset, length);
			} catch (err: unknown) {
				throw this.#wrapError(err);
			}
		} finally {
			this.#endOp();
		}
	}

	async resize(size: number): Promise<void> {
		this.#beginWritableOp();
		try {
			this.#dirtyWrites++;
			this.#writeCounter++;
			try {
				await this.#handle.resize(size);
				this.#size = size;
			} catch (err: unknown) {
				throw this.#wrapError(err);
			}
		} finally {
			this.#endOp();
		}
	}

	async flush(): Promise<void> {
		if (this.readOnly) {
			this.#assertOpen();
			return;
		}
		this.#beginWritableOp();
		const seq = ++this.#flushSeq;
		const writeCounterAtStart = this.#writeCounter;
		const run = (async () => {
			try {
				await this.#handle.flush();
				const latest = JSON.parse(await this.#handle.info()) as CellInfo;
				this.#size = latest.size;
				this.#committedEnd = latest.end ?? this.#committedEnd;
				if (this.#writeCounter === writeCounterAtStart) {
					this.#dirtyWrites = 0;
				}
				this.#completedFlushSeq = Math.max(this.#completedFlushSeq, seq);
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
				this.#endOp();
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
		if (this.readOnly || this.#completedFlushSeq > after) {
			return Promise.resolve();
		}
		return new Promise<void>((resolve, reject) => {
			this.#flushWaiters.push({ after, resolve, reject });
		});
	}

	#snapshotStamp(): string {
		return this.#versionId
			? `v:${this.#versionId}:${this.#committedEnd}:${this.#size}`
			: `${this.#committedEnd}:${this.#size}`;
	}

	/**
	 * Vendored `unkernel` snapshot hook: returns a persistent content/version identity and write
	 * generation backed by R2 `head.end` + uncommitted writes so `snapshotDiskMismatch` accepts
	 * unchanged disks immediately after sealing AND across tab reloads, while rejecting any
	 * subsequent write or different read-only version (review 514 #3286; review 522 #3350).
	 */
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
			identity: this.#versionId
				? `cladefs:${this.#cellId}@${this.#versionId}`
				: `cladefs:${this.#cellId}`,
			gen: this.#committedEnd + this.#dirtyWrites,
			stamp: this.#snapshotStamp(),
		};
	}

	/**
	 * Vendored `unkernel` snapshot hook (`Kernel.snapshot()`): flushes durably and returns a
	 * `DiskSnapshotState` matching `snapshotState()` until the next write mutates the disk
	 * (review 514 #3286; review 522 #3350).
	 */
	snapshotSeal(): { state: DiskSnapshotState; done: Promise<void> } {
		const state = this.snapshotState();
		if (this.readOnly) {
			return { state, done: Promise.resolve() };
		}
		const done = this.flush().then(() => {
			state.gen = this.#committedEnd;
			state.stamp = this.#snapshotStamp();
		});
		return { state, done };
	}

	async makeVersion(keepLast?: number): Promise<VersionInfo> {
		this.#beginWritableOp();
		try {
			const raw = await this.#handle.makeVersion(keepLast);
			return JSON.parse(raw) as VersionInfo;
		} catch (err: unknown) {
			throw this.#wrapError(err);
		} finally {
			this.#endOp();
		}
	}

	async shareVersion(versionId: string, shared: boolean): Promise<void> {
		this.#beginWritableOp();
		try {
			await this.#handle.shareVersion(versionId, shared);
		} catch (err: unknown) {
			throw this.#wrapError(err);
		} finally {
			this.#endOp();
		}
	}

	/** Routed `Kind::Memory` snapshot primitives enforcing closed + local fence checks (review 514 #3292). */
	async beginKernelSnapshot(metadataJson: string, ramLen: number): Promise<KernelSnapshotInfo> {
		this.#beginWritableOp();
		try {
			const raw = await this.#handle.beginKernelSnapshot(metadataJson, ramLen);
			return JSON.parse(raw) as KernelSnapshotInfo;
		} catch (err: unknown) {
			throw this.#wrapError(err);
		} finally {
			this.#endOp();
		}
	}

	async writeSnapshotChunk(guestRamOffset: number, chunk: Uint8Array): Promise<void> {
		this.#beginWritableOp();
		try {
			await this.#handle.writeSnapshotChunk(guestRamOffset, chunk);
		} catch (err: unknown) {
			throw this.#wrapError(err);
		} finally {
			this.#endOp();
		}
	}

	async commitKernelSnapshot(): Promise<KernelSnapshotInfo> {
		this.#beginWritableOp();
		try {
			const raw = await this.#handle.commitKernelSnapshot();
			const latest = JSON.parse(await this.#handle.info()) as CellInfo;
			this.#size = latest.size;
			this.#committedEnd = latest.end ?? this.#committedEnd;
			this.#dirtyWrites = 0;
			this.#writeCounter++;
			return JSON.parse(raw) as KernelSnapshotInfo;
		} catch (err: unknown) {
			throw this.#wrapError(err);
		} finally {
			this.#endOp();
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
		this.#beginOp();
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
		} finally {
			this.#endOp();
		}
	}

	/**
	 * Reads a bounded slice of guest RAM from a loaded `KernelSnapshot`, validating safe integer
	 * bounds against `info.ramLen` BEFORE allocating (review 522 #3359).
	 */
	async readSnapshotRam(
		info: KernelSnapshotInfo,
		guestRamOffset: number,
		length: number,
	): Promise<Uint8Array> {
		this.#beginOp();
		try {
			assertValidReadRange("readSnapshotRam", guestRamOffset, length, info.ramLen);
			if (length === 0) return new Uint8Array(0);
			const infoJson = JSON.stringify(info);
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
		} finally {
			this.#endOp();
		}
	}

	/**
	 * Bounded streaming reader for large guest RAM snapshots so callers can populate a
	 * `SharedArrayBuffer` or Wasm memory page-by-page without allocating the entire RAM range at
	 * once (review 522 #3359).
	 */
	async readSnapshotRamChunks(
		info: KernelSnapshotInfo,
		guestRamOffset: number,
		length: number,
		onChunk: (offset: number, chunk: Uint8Array) => void | Promise<void>,
		chunkBytes: number = MAX_WASM_IO_CHUNK_BYTES,
	): Promise<void> {
		this.#beginOp();
		try {
			assertValidReadRange("readSnapshotRam", guestRamOffset, length, info.ramLen);
			if (length === 0) return;
			const stepMax = Math.max(4096, Math.min(MAX_WASM_IO_CHUNK_BYTES, Math.floor(chunkBytes)));
			const infoJson = JSON.stringify(info);
			let pos = 0;
			while (pos < length) {
				const step = Math.min(length - pos, stepMax);
				const chunk = await this.#handle.readSnapshotRam(infoJson, guestRamOffset + pos, step);
				await onChunk(guestRamOffset + pos, chunk);
				pos += step;
			}
		} catch (err: unknown) {
			throw this.#wrapError(err);
		} finally {
			this.#endOp();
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
	 * Enters closing state immediately (refusing new writes/I/O), drains already-admitted I/O,
	 * flushes durably (if writable and not fenced), stops heartbeats, and releases the DO fence
	 * ONLY once durable close succeeds or if already fenced (review 514 #3272; review 522 #3354).
	 */
	async close(): Promise<void> {
		if (this.#closed) return;
		if (this.#closePromise) {
			return this.#closePromise;
		}
		this.#closing = true;
		const run = (async () => {
			await this.#waitForInflightDrain();
			if (!this.#fencedLocally && !this.#handle.isFenced()) {
				try {
					await this.#handle.close();
				} catch (err: unknown) {
					const wrapped = this.#wrapError(err);
					// Only mark closed/release if this error was actually fencing; preserve
					// retryability and the DO claim on transient flush errors (review 514 #3272).
					if (wrapped instanceof FencedError) {
						this.#closed = true;
						this.#stopHeartbeat();
					} else {
						this.#closing = false;
						this.#closePromise = null;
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
		})();
		this.#closePromise = run;
		return run;
	}
}
