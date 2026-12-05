// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

import { env, SELF } from "cloudflare:test";
import { describe, expect, it } from "vitest";
import {
	CladefsBlockDevice,
	CladefsMemoryCell,
	FencedError,
	GatewayBucketClient,
	MemoryPartCache,
	OpfsPartCache,
	type OpfsDirectoryHandle,
	type OpfsFileHandle,
	type OpfsSyncAccessHandle,
} from "../src/browser/index.ts";
import { mintScopedToken } from "../src/index.ts";

const ADMIN_TOKEN = "test-gateway-admin-token";
const SIGNING_SECRET = "test-gateway-signing-secret";
const BASE_URL = "https://gateway.test";

function makeClient(token: string = ADMIN_TOKEN): GatewayBucketClient {
	return new GatewayBucketClient({
		baseUrl: BASE_URL,
		token,
		fetchImpl: (input, init) => SELF.fetch(input, init),
	});
}

/** In-memory OPFS mock exercising `OpfsPartCache`'s `createSyncAccessHandle()` fast path. */
function makeMockOpfsRoot(): { root: OpfsDirectoryHandle; files: Map<string, Uint8Array> } {
	const files = new Map<string, Uint8Array>();

	const makeDir = (prefix: string): OpfsDirectoryHandle => ({
		async getDirectoryHandle(name: string): Promise<OpfsDirectoryHandle> {
			return makeDir(`${prefix}${name}/`);
		},
		async getFileHandle(name: string, options?: { create?: boolean }): Promise<OpfsFileHandle> {
			const full = `${prefix}${name}`;
			if (!files.has(full)) {
				if (!options?.create) {
					throw new Error(`NotFoundError: ${full}`);
				}
				files.set(full, new Uint8Array(0));
			}
			return {
				async getFile() {
					return {
						async arrayBuffer(): Promise<ArrayBuffer> {
							const data = files.get(full) ?? new Uint8Array(0);
							const copy = new Uint8Array(data.byteLength);
							copy.set(data);
							return copy.buffer;
						},
					};
				},
				async createSyncAccessHandle(): Promise<OpfsSyncAccessHandle> {
					return {
						getSize(): number {
							return (files.get(full) ?? new Uint8Array(0)).byteLength;
						},
						read(buffer: ArrayBufferView, opts?: { at?: number }): number {
							const src = files.get(full) ?? new Uint8Array(0);
							const at = opts?.at ?? 0;
							const dst = new Uint8Array(buffer.buffer, buffer.byteOffset, buffer.byteLength);
							const slice = src.subarray(at, at + dst.byteLength);
							dst.set(slice, 0);
							return slice.byteLength;
						},
						write(buffer: ArrayBufferView, opts?: { at?: number }): number {
							const at = opts?.at ?? 0;
							const src = new Uint8Array(buffer.buffer, buffer.byteOffset, buffer.byteLength);
							const prev = files.get(full) ?? new Uint8Array(0);
							const nextLen = Math.max(prev.byteLength, at + src.byteLength);
							const next = new Uint8Array(nextLen);
							next.set(prev, 0);
							next.set(src, at);
							files.set(full, next);
							return src.byteLength;
						},
						truncate(newSize: number): void {
							const prev = files.get(full) ?? new Uint8Array(0);
							const next = new Uint8Array(newSize);
							next.set(prev.subarray(0, Math.min(prev.byteLength, newSize)), 0);
							files.set(full, next);
						},
						flush(): void {},
						close(): void {},
					};
				},
			};
		},
		async removeEntry(name: string): Promise<void> {
			files.delete(`${prefix}${name}`);
		},
	});

	return { root: makeDir(""), files };
}

describe("cladefs-gateway HTTP, caching, auth & batch coalescing", () => {
	it("serves /healthz, enforces auth, blocks kek/gc keys, and sets immutable + CORP headers", async () => {
		const health = await SELF.fetch(`${BASE_URL}/healthz`);
		expect(health.status).toBe(200);
		expect(await health.json()).toEqual({ ok: true, worker: "cladefs-gateway" });

		// Unauthenticated requests are rejected.
		const unauth = await SELF.fetch(`${BASE_URL}/v1/objects/tenants/1/cells/1/head`);
		expect(unauth.status).toBe(401);

		// Sensitive KEK and GC keys are never exposed over HTTP even to admin tokens.
		await env.BUCKET.put("tenants/0000000000001/kek", new Uint8Array([1, 2, 3]));
		await env.BUCKET.put(
			"tenants/0000000000001/cells/0000000000001/gc/lease",
			new Uint8Array([4, 5, 6]),
		);
		const kekResp = await SELF.fetch(`${BASE_URL}/v1/objects/tenants/0000000000001/kek`, {
			headers: { authorization: `Bearer ${ADMIN_TOKEN}` },
		});
		expect(kekResp.status).toBe(403);
		const gcResp = await SELF.fetch(
			`${BASE_URL}/v1/objects/tenants/0000000000001/cells/0000000000001/gc/lease`,
			{
				headers: { authorization: `Bearer ${ADMIN_TOKEN}` },
			},
		);
		expect(gcResp.status).toBe(403);

		// Sealed segment gets immutable Cache-Control + COEP-friendly CORP header and refuses overwrite.
		const segKey = "tenants/0000000000001/cells/0000000000001/segments/0000000000001.0000000000001";
		const segBytes = new Uint8Array(4096);
		segBytes.fill(0x5a);
		const put1 = await SELF.fetch(`${BASE_URL}/v1/objects/${segKey}`, {
			method: "PUT",
			headers: {
				authorization: `Bearer ${ADMIN_TOKEN}`,
				"if-none-match": "*",
			},
			body: segBytes,
		});
		expect(put1.status).toBe(200);

		const putAgain = await SELF.fetch(`${BASE_URL}/v1/objects/${segKey}`, {
			method: "PUT",
			headers: {
				authorization: `Bearer ${ADMIN_TOKEN}`,
				"if-none-match": "*",
			},
			body: segBytes,
		});
		expect(putAgain.status).toBe(409);

		const getSeg = await SELF.fetch(`${BASE_URL}/v1/objects/${segKey}`, {
			headers: { authorization: `Bearer ${ADMIN_TOKEN}` },
		});
		expect(getSeg.status).toBe(200);
		expect(getSeg.headers.get("cache-control")).toBe("public, max-age=31536000, immutable");
		expect(getSeg.headers.get("cross-origin-resource-policy")).toBe("same-origin");
		expect(getSeg.headers.get("x-cladefs-immutable")).toBe("1");

		// Scoped token for tenant "2" cannot write tenant "1" or read it without readPublicBases.
		const tenant2Token = await mintScopedToken(
			{ tenant: "2", write: true, readPublicBases: false },
			SIGNING_SECRET,
		);
		const deniedRead = await SELF.fetch(`${BASE_URL}/v1/objects/${segKey}`, {
			headers: { authorization: `Bearer ${tenant2Token}` },
		});
		expect(deniedRead.status).toBe(403);

		// With readPublicBases, tenant "2" can read tenant "1"'s sealed segment but still cannot write it.
		const readerToken = await mintScopedToken(
			{ tenant: "2", write: true, readPublicBases: true },
			SIGNING_SECRET,
		);
		const allowedRead = await SELF.fetch(`${BASE_URL}/v1/objects/${segKey}`, {
			headers: { authorization: `Bearer ${readerToken}` },
		});
		expect(allowedRead.status).toBe(200);
		const deniedWrite = await SELF.fetch(
			`${BASE_URL}/v1/objects/tenants/0000000000001/cells/0000000000001/head`,
			{
				method: "PUT",
				headers: { authorization: `Bearer ${readerToken}` },
				body: new Uint8Array([1]),
			},
		);
		expect(deniedWrite.status).toBe(403);
	});

	it("coalesces nearby bounded ranges on POST /v1/batch into one R2 fetch", async () => {
		const segKey = "tenants/0000000000001/cells/0000000000009/segments/0000000000001.0000000000002";
		const payload = new Uint8Array(64 * 1024);
		for (let i = 0; i < payload.length; i++) {
			payload[i] = (i * 31 + 7) & 0xff;
		}
		await env.BUCKET.put(segKey, payload);

		const client = makeClient();
		const res = await client.fetchBatch([
			{ key: segKey, start: 0, end: 1024 },
			{ key: segKey, start: 2048, end: 4096 },
			{ key: segKey, start: 8192, end: 12288 },
		]);

		// All three ranges lie within the 64 KiB coalescing gap, so gateway issues a single R2 get.
		expect(res.r2Fetches).toBe(1);
		expect(res.coalescedGroups).toBe(1);
		expect(res.items.length).toBe(3);
		expect(res.items[0].status).toBe(206);
		expect(res.items[0].bytes).toEqual(payload.subarray(0, 1024));
		expect(res.items[1].bytes).toEqual(payload.subarray(2048, 4096));
		expect(res.items[2].bytes).toEqual(payload.subarray(8192, 12288));
	});
});

describe("CladefsBlockDevice (Kind::Disk) end-to-end with WASM, OPFS cache & boot prefetch", () => {
	it("creates, writes, discards, versions, shares, forks, records read evidence & prefetches via POST /v1/batch", async () => {
		const client = makeClient();
		const baseCell = "a/1";
		const forkCell = "b/2";

		// 1. Create a 2 MiB Kind::Disk base cell and write recognizable data across multiple extents.
		const base = await CladefsBlockDevice.create({
			gateway: client,
			cellId: baseCell,
			size: 2 * 1024 * 1024,
			heartbeatIntervalMs: 0,
		});
		expect(base.blockSize).toBe(4096);
		expect(base.readOnly).toBe(false);

		const pattern0 = new Uint8Array(16 * 1024);
		pattern0.fill(0x41);
		const pattern1 = new Uint8Array(16 * 1024);
		pattern1.fill(0x42);
		await base.write(0, pattern0);
		await base.write(1024 * 1024, pattern1);
		await base.discard(4096, 4096); // punch a 4 KiB hole inside pattern0
		await base.writeZeroes(8192, 4096);
		await base.flush();

		const ver = await base.makeVersion();
		await base.shareVersion(ver.id, true);
		await base.close();

		// Verify head is non-cacheable while sealed segments are immutable.
		const headResp = await SELF.fetch(
			`${BASE_URL}/v1/objects/tenants/000000000000a/cells/0000000000001/head`,
			{
				headers: { authorization: `Bearer ${ADMIN_TOKEN}` },
			},
		);
		expect(headResp.status).toBe(200);
		expect(headResp.headers.get("cache-control")).toBe("no-store");
		const inspected = await client.inspectHead(baseCell);
		expect(inspected?.head.kind).toBe("disk");

		// 2. Open the shared base strictly read-only with a tenant-scoped token and record boot reads.
		const tenantBToken = await mintScopedToken(
			{ tenant: "b", write: true, readPublicBases: true },
			SIGNING_SECRET,
		);
		const tenantBClient = makeClient(tenantBToken);

		const ro = await CladefsBlockDevice.openReadOnly({
			gateway: tenantBClient,
			cellId: baseCell,
			versionId: ver.id,
			evidenceTenant: "b",
		});
		expect(ro.readOnly).toBe(true);
		const readBack0 = await ro.read(0, 16 * 1024);
		expect(readBack0.subarray(0, 4096)).toEqual(new Uint8Array(4096).fill(0x41));
		expect(readBack0.subarray(4096, 12288)).toEqual(new Uint8Array(8192)); // discarded + zeroed
		expect(readBack0.subarray(12288, 16384)).toEqual(new Uint8Array(4096).fill(0x41));

		const readBack1 = await ro.read(1024 * 1024, 4096);
		expect(readBack1).toEqual(new Uint8Array(4096).fill(0x42));

		const evidenceKey = await ro.flushReadEvidence();
		expect(evidenceKey).toBeTruthy();
		await ro.close();

		// 3. O(1) fork into tenant "b"'s writable cell, backed by OPFS sync-handle cache.
		const forkHead = await CladefsBlockDevice.forkVersion({
			gateway: tenantBClient,
			parentCellId: baseCell,
			versionId: ver.id,
			childCellId: forkCell,
		});
		expect(forkHead.originParent).toBe(baseCell);

		const { root: opfsRoot, files: opfsFiles } = makeMockOpfsRoot();
		const opfsCache = await OpfsPartCache.open({ root: opfsRoot, maxBytes: 16 * 1024 * 1024 });

		const forked = await CladefsBlockDevice.open({
			gateway: tenantBClient,
			cellId: forkCell,
			cache: opfsCache,
			l1CacheBytes: 0, // force every cache lookup through OPFS L2 to verify OPFS caching!
			heartbeatIntervalMs: 0,
		});

		// Boot-order prefetch fetches predicted parts in one batched request & fills OPFS.
		const prefetch = await forked.prefetchBootOrder();
		expect(prefetch.recordings).toBeGreaterThanOrEqual(1);
		expect(prefetch.fetchedParts).toBeGreaterThanOrEqual(1);
		expect(prefetch.batchRequests).toBe(1);

		// Reading from forked cell now hits the OPFS cache cleanly.
		const forkRead = await forked.read(0, 4096);
		expect(forkRead).toEqual(new Uint8Array(4096).fill(0x41));
		expect(opfsCache.hits).toBeGreaterThanOrEqual(1);

		// Corrupt every cached OPFS file and verify OpfsPartCache's CRC32C trailer detects corruption
		// and self-heals by re-fetching from the gateway without surfacing corrupted plaintext.
		for (const [name, bytes] of opfsFiles) {
			if (name.endsWith(".part") && bytes.byteLength > 0) {
				const broken = new Uint8Array(bytes);
				broken[0] ^= 0xff;
				opfsFiles.set(name, broken);
			}
		}
		const healedRead = await forked.read(1024 * 1024, 4096);
		expect(healedRead).toEqual(new Uint8Array(4096).fill(0x42));

		// Local writes on the fork do not alter the parent base version.
		const forkWrite = new Uint8Array(4096).fill(0x99);
		await forked.write(0, forkWrite);
		await forked.flush();
		await forked.close();

		const verifyBase = await CladefsBlockDevice.openReadOnly({
			gateway: client,
			cellId: baseCell,
			versionId: ver.id,
		});
		expect(await verifyBase.read(0, 4096)).toEqual(new Uint8Array(4096).fill(0x41));
		await verifyBase.close();
	});
});

describe("Browser-tab & Linux cladefsd writer fencing", () => {
	it("fences displaced Tab A cleanly when Tab B takes the cell, and jumps above external R2 takes", async () => {
		const client = makeClient();
		const cellId = "c/1";
		const fencedEvents: FencedError[] = [];

		// Tab A creates and holds the cell.
		const tabA = await CladefsBlockDevice.create({
			gateway: client,
			cellId,
			size: 512 * 1024,
			holder: "101",
			heartbeatIntervalMs: 0,
			onFenced: (err) => fencedEvents.push(err),
		});
		expect(tabA.token).toBe("1");
		await tabA.write(0, new Uint8Array(4096).fill(0x11));
		await tabA.flush();
		expect(await tabA.checkFence()).toBe(true);

		// Tab B opens the same cell, receiving a strictly higher fencing token (2) and taking head.
		const tabB = await CladefsBlockDevice.open({
			gateway: client,
			cellId,
			holder: "202",
			heartbeatIntervalMs: 0,
		});
		expect(BigInt(tabB.token!)).toBeGreaterThan(BigInt(tabA.token!));
		await tabB.write(0, new Uint8Array(4096).fill(0x22));
		await tabB.flush();

		// Tab A's heartbeat immediately detects fencing and invokes onFenced.
		expect(await tabA.checkFence()).toBe(false);
		expect(tabA.isFenced).toBe(true);
		expect(fencedEvents.length).toBe(1);
		expect(fencedEvents[0]).toBeInstanceOf(FencedError);

		// Tab A cannot flush or write after being fenced.
		await expect(tabA.flush()).rejects.toBeInstanceOf(FencedError);
		await tabA.close();

		// Even if Tab C bypasses checkFence and tries to flush after Tab D takes head in R2 directly
		// (simulating a Linux `cladefsd` host taking the cell with a huge token like 500),
		// R2 CAS `head::swap` rejects the stale writer with FencedError!
		const tabC = await CladefsBlockDevice.open({
			gateway: client,
			cellId,
			holder: "303",
			heartbeatIntervalMs: 0,
		});
		await tabC.write(4096, new Uint8Array(4096).fill(0x33));

		// Simulate Linux `cladefsd` taking the cell directly with token 500 (bypassing DO `/claim`).
		const linuxWorker = await CladefsBlockDevice.open({
			gateway: client,
			cellId,
			holder: "9999",
			token: "500",
			heartbeatIntervalMs: 0,
		});
		await linuxWorker.write(0, new Uint8Array(4096).fill(0x77));
		await linuxWorker.flush();
		await linuxWorker.close();

		// Tab C's flush hits R2 CAS fencing and throws FencedError without corrupting Linux's data.
		await expect(tabC.flush()).rejects.toBeInstanceOf(FencedError);
		await tabC.close();

		// Next browser claim sees head.token=500 in R2 and mints >= 501 automatically!
		const nextBrowser = await CladefsBlockDevice.open({
			gateway: client,
			cellId,
			holder: "404",
			heartbeatIntervalMs: 0,
		});
		expect(BigInt(nextBrowser.token!)).toBeGreaterThanOrEqual(501n);
		expect(await nextBrowser.read(0, 4096)).toEqual(new Uint8Array(4096).fill(0x77));
		await nextBrowser.close();
		// Tab B was displaced by Tab C / Linux / nextBrowser; closing it reports FencedError.
		await expect(tabB.close()).rejects.toBeInstanceOf(FencedError);
	});
});

describe("CladefsMemoryCell (Kind::Memory) unkernel KernelSnapshot lifecycle", () => {
	it("saves, versions, forks, and demand-pages sparse KernelSnapshot images", async () => {
		const client = makeClient();
		const memBase = "d/1";
		const memFork = "d/2";
		const cache = new MemoryPartCache(16 * 1024 * 1024);

		// Build a 1 MiB guest RAM image with sparse non-zero pages at page 0 and page 200.
		const ram = new Uint8Array(1024 * 1024);
		ram.fill(0xaa, 0, 4096);
		ram.fill(0xbb, 200 * 4096, 201 * 4096);

		const metadata = {
			arch: "wasm32",
			kernel: "unkernel-linux-6.12",
			pc: "0x80001234",
			ramBytes: ram.byteLength,
		};

		const cell = await CladefsMemoryCell.create({
			gateway: client,
			cellId: memBase,
			size: 2 * 1024 * 1024,
			cache,
			heartbeatIntervalMs: 0,
		});
		const savedInfo = await cell.saveKernelSnapshot(metadata, ram);
		expect(savedInfo.formatVersion).toBe(1);
		expect(savedInfo.ramLen).toBe(ram.byteLength);

		const ver = await cell.makeVersion();
		await cell.shareVersion(ver.id, true);
		await cell.close();

		// O(1) fork the memory snapshot cell and verify demand-paged RAM reads.
		await CladefsMemoryCell.forkVersion({
			gateway: client,
			parentCellId: memBase,
			versionId: ver.id,
			childCellId: memFork,
		});

		const restored = await CladefsMemoryCell.openReadOnly({
			gateway: client,
			cellId: memFork,
		});
		const loaded = await restored.loadKernelSnapshot<typeof metadata>();
		expect(loaded.metadata).toEqual(metadata);

		const page0 = await restored.readSnapshotRam(loaded.info, 0, 4096);
		const sparseZeroPage = await restored.readSnapshotRam(loaded.info, 50 * 4096, 4096);
		const page200 = await restored.readSnapshotRam(loaded.info, 200 * 4096, 4096);
		expect(page0).toEqual(new Uint8Array(4096).fill(0xaa));
		expect(sparseZeroPage).toEqual(new Uint8Array(4096));
		expect(page200).toEqual(new Uint8Array(4096).fill(0xbb));
		await restored.close();
	});
});
