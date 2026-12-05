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
	VersionInfo,
} from "./types.ts";

/**
 * Browser/Worker handle for a `cladefs` `Kind::Memory` cell storing `unkernel` `KernelSnapshot`
 * images (metadata JSON with CRC32C integrity + sparse guest RAM with zero-page hole punching,
 * O(1) versioned forking, and boot-order RAM prefetch).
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

	async info(): Promise<CellInfo> {
		return this.#device.info();
	}

	/**
	 * Saves an `unkernel` `KernelSnapshot` (JSON metadata + sparse guest RAM image) into this
	 * `Kind::Memory` cell, punching holes for all-zero 4 KiB pages and flushing to R2.
	 */
	async saveKernelSnapshot(metadata: unknown, ram: Uint8Array): Promise<KernelSnapshotInfo> {
		const metadataJson = typeof metadata === "string" ? metadata : JSON.stringify(metadata);
		const raw = await this.#device.rawHandle.saveKernelSnapshot(metadataJson, ram);
		return JSON.parse(raw) as KernelSnapshotInfo;
	}

	/**
	 * Loads and validates the `KernelSnapshot` header + CRC32C-checked JSON metadata without
	 * eagerly downloading guest RAM (allowing demand-paged restore via {@link readSnapshotRam}).
	 */
	async loadKernelSnapshot<TMeta = unknown>(): Promise<LoadedKernelSnapshot<TMeta>> {
		const raw = await this.#device.rawHandle.loadKernelSnapshot();
		const parsed = JSON.parse(raw) as { info: KernelSnapshotInfo; metadataJson: string };
		return {
			info: parsed.info,
			metadataJson: parsed.metadataJson,
			metadata: JSON.parse(parsed.metadataJson) as TMeta,
		};
	}

	/** Reads a slice of guest RAM from a loaded `KernelSnapshot` (sparse zero holes read as 0s). */
	async readSnapshotRam(
		info: KernelSnapshotInfo,
		guestRamOffset: number,
		length: number,
	): Promise<Uint8Array> {
		return this.#device.rawHandle.readSnapshotRam(JSON.stringify(info), guestRamOffset, length);
	}

	async makeVersion(keepLast?: number): Promise<VersionInfo> {
		return this.#device.makeVersion(keepLast);
	}

	async shareVersion(versionId: string, shared: boolean): Promise<void> {
		return this.#device.shareVersion(versionId, shared);
	}

	async prefetchBootOrder(options?: { maxBatchItems?: number }): Promise<PrefetchStats> {
		return this.#device.prefetchBootOrder(options);
	}

	async flushReadEvidence(): Promise<string | null> {
		return this.#device.flushReadEvidence();
	}

	async close(): Promise<void> {
		return this.#device.close();
	}
}
