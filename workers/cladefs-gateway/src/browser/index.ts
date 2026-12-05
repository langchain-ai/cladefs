// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

export {
	CladefsBlockDevice,
	type CreateCellOptions,
	type OpenCellCommonOptions,
	type ReadOnlyCellOptions,
	type WritableCellOptions,
} from "./block-device.ts";
export {
	GatewayBucketClient,
	type FetchLike,
	type GatewayClientOptions,
} from "./gateway-client.ts";
export { CladefsMemoryCell } from "./memory-cell.ts";
export {
	crc32c,
	MemoryPartCache,
	OpfsPartCache,
	type OpfsDirectoryHandle,
	type OpfsFileHandle,
	type OpfsSyncAccessHandle,
	type OpfsWritableFileStream,
} from "./opfs-cache.ts";
export {
	FencedError,
	isFencedErrorMessage,
	type BatchRequest,
	type BatchRequestItem,
	type BatchResponseItem,
	type BucketBridge,
	type BucketGetResult,
	type BucketListing,
	type BucketMeta,
	type BucketVersion,
	type CellInfo,
	type ClaimResponse,
	type HeadSummary,
	type HeartbeatResponse,
	type KernelSnapshotInfo,
	type KmsProxyBridge,
	type LoadedKernelSnapshot,
	type PartCacheBridge,
	type PrefetchItem,
	type PrefetchPlan,
	type PrefetchStats,
	type UnkernelBlockDevice,
	type VersionInfo,
} from "./types.ts";
export { ensureWasm, ensureWasmSync } from "../wasm-loader.ts";
