// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

export type {
	BucketBridge,
	BucketGetResult,
	BucketListing,
	BucketMeta,
	BucketVersion,
} from "../r2-bridge.ts";
export type { BatchRequest, BatchRequestItem, BatchResponseItem } from "../batch.ts";
export type { ActivateResponse, ClaimResponse, HeartbeatResponse } from "../fence-do.ts";
export type { HeadSummary } from "../gateway.ts";

export type {
	BlockDevice as UnkernelBlockDevice,
	DiskSnapshotState,
} from "../../../../vendor/unkernel/js/core/block.ts";
export type {
	DeviceSnapshots as UnkernelDeviceSnapshots,
	KernelSnapshot as UnkernelKernelSnapshot,
} from "../../../../vendor/unkernel/js/core/snapshot.ts";
export type { TtySessionSnapshot as UnkernelTtySessionSnapshot } from "../../../../vendor/unkernel/js/core/tty.ts";

/** `unkernel` kwblk feature flags (`vendor/unkernel/js/core/block.ts`). */
export const UNKERNEL_BLK_F_RO = 1;
export const UNKERNEL_BLK_F_FLUSH = 2;
export const UNKERNEL_BLK_F_DISCARD = 4;
export const UNKERNEL_BLK_F_WRITE_ZEROES = 8;

/** Cell-scoped KMS bridge consumed by `cladefs_wasm`. */
export interface KmsProxyBridge {
	wrapKek(cellId: string, key: Uint8Array): Promise<Uint8Array>;
	unwrapKek(cellId: string, wrapped: Uint8Array): Promise<Uint8Array>;
}

/** L2 persistent part/tail cache bridge consumed by `cladefs_wasm` (backed by OPFS or RAM). */
export interface PartCacheBridge {
	getTail(key: string): Promise<Uint8Array | null>;
	putTail(key: string, bytes: Uint8Array): Promise<void>;
	getPart(key: string, partIndex: number): Promise<Uint8Array | null>;
	putPart(key: string, partIndex: number, bytes: Uint8Array): Promise<void>;
	hasPart(key: string, partIndex: number): Promise<boolean>;
}

export interface CellInfo {
	cell: string;
	kind: "disk" | "memory" | "sqlite";
	readOnly: boolean;
	size: number;
	blockSize: number;
	fenced: boolean;
	epoch?: string;
	token?: string;
	end?: number;
	swaps?: number;
	originParent?: string;
	originAt?: number;
}

export interface VersionInfo {
	id: string;
	/** Exact decimal u64 version ID as string so IEEE-754 never truncates random IDs (review 514 #3289). */
	rawId: string;
	at: number;
	epoch: number;
}

export interface PrefetchItem {
	key: string;
	partIndex: number;
	offset: number;
	length: number;
	firstMs: number;
}

export interface PrefetchPlan {
	recordings: number;
	predictedUnits: number;
	alreadyCached: number;
	items: PrefetchItem[];
}

export interface PrefetchStats {
	recordings: number;
	predictedUnits: number;
	alreadyCached: number;
	fetchedParts: number;
	fetchedBytes: number;
	/** Number of HTTP `POST /v1/batch` requests issued by the client. */
	batchRequests: number;
}

export interface KernelSnapshotInfo {
	formatVersion: number;
	metadataBytes: number;
	metadataCrc32c: number;
	ramOffset: number;
	ramLen: number;
	commitGen?: number;
}

export interface LoadedKernelSnapshot<TMeta = unknown> {
	info: KernelSnapshotInfo;
	metadataJson: string;
	metadata: TMeta;
}

/**
 * Thrown when this browser tab has been fenced out by another browser tab or a Linux `cladefsd`
 * worker taking the same cell with a higher fencing token.
 */
export class FencedError extends Error {
	readonly cellId: string;
	readonly holder?: string;
	readonly token?: string;

	constructor(cellId: string, message: string, holder?: string, token?: string) {
		super(message);
		this.name = "FencedError";
		this.cellId = cellId;
		this.holder = holder;
		this.token = token;
	}
}

export function isFencedErrorMessage(message: string): boolean {
	const lower = message.toLowerCase();
	return (
		lower.includes("fenced") ||
		lower.includes("stale") ||
		lower.includes("taken by another") ||
		lower.includes("token is older")
	);
}
