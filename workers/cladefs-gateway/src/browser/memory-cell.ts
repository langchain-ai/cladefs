// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

import {
	CladefsBlockDevice,
	type CreateCellOptions,
	type ReadOnlyCellOptions,
	type WritableCellOptions,
} from "./block-device.ts";
import type { GatewayBucketClient } from "./gateway-client.ts";
import type {
	CellInfo,
	HeadSummary,
	KernelSnapshotInfo,
	LoadedKernelSnapshot,
	PrefetchStats,
	UnkernelKernelSnapshot,
	VersionInfo,
} from "./types.ts";

/** Stream guest RAM into Wasm in 4 MiB chunks to bound linear memory (review 514 #3288). */
const SNAPSHOT_STREAM_CHUNK_BYTES = 4 * 1024 * 1024;

function encodeBase64(bytes: Uint8Array): string {
	let binary = "";
	for (let i = 0; i < bytes.byteLength; i++) {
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

interface SerializedUnkernelSnapshotMeta extends Omit<UnkernelKernelSnapshot, "memory" | "input"> {
	__cladefsInputB64: string;
}

/**
 * Browser/Worker handle for a `cladefs` `Kind::Memory` cell storing `unkernel` `KernelSnapshot`
 * images (metadata JSON with CRC32C integrity + typed binary fields like `input: Uint8Array` +
 * sparse guest RAM with zero-page hole punching, bounded streaming save, O(1) versioned forking,
 * and boot-order RAM prefetch; review 514 #3260, #3288, #3292).
 */
export class CladefsMemoryCell {
	readonly #device: CladefsBlockDevice;

	private constructor(device: CladefsBlockDevice) {
		this.#device = device;
	}

	static async create(options: Omit<CreateCellOptions, "kind">): Promise<CladefsMemoryCell> {
		const dev = await CladefsBlockDevice.create({ ...options, kind: "memory" });
		return new CladefsMemoryCell(dev);
	}

	static async open(options: Omit<WritableCellOptions, "kind">): Promise<CladefsMemoryCell> {
		const dev = await CladefsBlockDevice.open({ ...options, kind: "memory" });
		return new CladefsMemoryCell(dev);
	}

	static async openReadOnly(options: ReadOnlyCellOptions): Promise<CladefsMemoryCell> {
		const dev = await CladefsBlockDevice.openReadOnly(options);
		return new CladefsMemoryCell(dev);
	}

	static async forkVersion(options: {
		gateway: GatewayBucketClient;
		parentCellId: string;
		versionId: string;
		childCellId: string;
	}): Promise<HeadSummary> {
		return CladefsBlockDevice.forkVersion(options);
	}

	get device(): CladefsBlockDevice {
		return this.#device;
	}

	get cellId(): string {
		return this.#device.cellId;
	}

	get readOnly(): boolean {
		return this.#device.readOnly;
	}

	get isFenced(): boolean {
		return this.#device.isFenced;
	}

	async checkFence(): Promise<boolean> {
		return this.#device.checkFence();
	}

	async info(): Promise<CellInfo> {
		return this.#device.info();
	}

	/**
	 * Saves a `KernelSnapshot` (JSON metadata + sparse guest RAM image) into this `Kind::Memory`
	 * cell, streaming guest RAM in 4 MiB chunks through `CladefsBlockDevice`'s local fence and
	 * error handling (review 514 #3288, #3292).
	 */
	async saveKernelSnapshot(metadata: unknown, ram: Uint8Array): Promise<KernelSnapshotInfo> {
		const metadataJson = typeof metadata === "string" ? metadata : JSON.stringify(metadata);
		await this.#device.beginKernelSnapshot(metadataJson, ram.byteLength);
		try {
			for (let off = 0; off < ram.byteLength; off += SNAPSHOT_STREAM_CHUNK_BYTES) {
				const end = Math.min(off + SNAPSHOT_STREAM_CHUNK_BYTES, ram.byteLength);
				await this.#device.writeSnapshotChunk(off, ram.subarray(off, end));
			}
			return await this.#device.commitKernelSnapshot();
		} catch (err: unknown) {
			await this.#device.abortKernelSnapshot();
			throw err;
		}
	}

	/**
	 * Typed bridge for vendored `unkernel` `KernelSnapshot` (`vendor/unkernel/js/core/snapshot.ts`),
	 * preserving `input: Uint8Array` cleanly alongside `memory: Uint8Array` (review 514 #3260).
	 */
	async saveUnkernelSnapshot(snapshot: UnkernelKernelSnapshot): Promise<KernelSnapshotInfo> {
		const { memory, input, ...rest } = snapshot;
		const envelope: SerializedUnkernelSnapshotMeta = {
			...rest,
			__cladefsInputB64: encodeBase64(input),
		};
		return this.saveKernelSnapshot(envelope, memory);
	}

	/**
	 * Loads a vendored `unkernel` `KernelSnapshot` back into its exact typed shape, restoring
	 * `input: Uint8Array` and `memory: Uint8Array` (review 514 #3260).
	 */
	async loadUnkernelSnapshot(): Promise<{
		info: KernelSnapshotInfo;
		snapshot: UnkernelKernelSnapshot;
	}> {
		const loaded = await this.loadKernelSnapshot<SerializedUnkernelSnapshotMeta>();
		const { __cladefsInputB64, ...rest } = loaded.metadata;
		if (typeof __cladefsInputB64 !== "string") {
			throw new Error("stored kernel snapshot metadata is missing typed input field");
		}
		const input = decodeBase64(__cladefsInputB64);
		const memory = await this.readSnapshotRam(loaded.info, 0, loaded.info.ramLen);
		return {
			info: loaded.info,
			snapshot: {
				...rest,
				input,
				memory,
			},
		};
	}

	/**
	 * Loads and validates the `KernelSnapshot` header + CRC32C-checked JSON metadata without
	 * eagerly downloading guest RAM (allowing demand-paged restore via {@link readSnapshotRam}).
	 */
	async loadKernelSnapshot<TMeta = unknown>(): Promise<LoadedKernelSnapshot<TMeta>> {
		return this.#device.loadKernelSnapshot<TMeta>();
	}

	/** Reads a slice of guest RAM from a loaded `KernelSnapshot` (sparse zero holes read as 0s). */
	async readSnapshotRam(
		info: KernelSnapshotInfo,
		guestRamOffset: number,
		length: number,
	): Promise<Uint8Array> {
		return this.#device.readSnapshotRam(info, guestRamOffset, length);
	}

	/** Streams guest RAM from a loaded `KernelSnapshot` in bounded chunks (review 522 #3359). */
	async readSnapshotRamChunks(
		info: KernelSnapshotInfo,
		guestRamOffset: number,
		length: number,
		onChunk: (offset: number, chunk: Uint8Array) => void | Promise<void>,
		chunkBytes?: number,
	): Promise<void> {
		return this.#device.readSnapshotRamChunks(info, guestRamOffset, length, onChunk, chunkBytes);
	}

	async makeVersion(keepLast?: number): Promise<VersionInfo> {
		return this.#device.makeVersion(keepLast);
	}

	async shareVersion(versionId: string, shared: boolean): Promise<void> {
		return this.#device.shareVersion(versionId, shared);
	}

	async prefetchBootOrder(options?: {
		maxBatchItems?: number;
		maxBatchBytes?: number;
	}): Promise<PrefetchStats> {
		return this.#device.prefetchBootOrder(options);
	}

	async flushReadEvidence(): Promise<string | null> {
		return this.#device.flushReadEvidence();
	}

	async close(): Promise<void> {
		return this.#device.close();
	}
}
