// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

import { env, SELF } from "cloudflare:test";
import { beforeAll, describe, expect, it } from "vitest";
import type { BlockDevice as VendoredBlockDevice } from "../../../vendor/unkernel/js/core/block.ts";
import {
	snapshotDiskMismatch,
	type KernelSnapshot as VendoredKernelSnapshot,
} from "../../../vendor/unkernel/js/core/snapshot.ts";
import {
	CladefsBlockDevice,
	CladefsMemoryCell,
	FencedError,
	GatewayBucketClient,
	MemoryPartCache,
	OpfsPartCache,
	UNKERNEL_BLK_F_DISCARD,
	UNKERNEL_BLK_F_FLUSH,
	UNKERNEL_BLK_F_RO,
	UNKERNEL_BLK_F_WRITE_ZEROES,
	ensureWasmSync,
	type OpfsDirectoryHandle,
	type OpfsFileHandle,
	type OpfsSyncAccessHandle,
	type UnkernelKernelSnapshot,
} from "../src/browser/index.ts";
import { createR2Bridge, mintScopedToken } from "../src/index.ts";
import { currentFormatsBytes, headKey, openCell } from "../src/wasm-loader.ts";

const ADMIN_TOKEN = "test-gateway-admin-token";
const SIGNING_SECRET = "test-gateway-signing-secret";
const BASE_URL = "https://gateway.test";

async function formatBucketCurrent(): Promise<void> {
	ensureWasmSync();
	await env.BUCKET.put("formats", currentFormatsBytes());
}

beforeAll(async () => {
	await formatBucketCurrent();
});

function makeClient(token: string = ADMIN_TOKEN): GatewayBucketClient {
	return new GatewayBucketClient({
		baseUrl: BASE_URL,
		token,
		fetchImpl: (input, init) => SELF.fetch(input, init),
	});
}

/** In-memory OPFS mock exercising `OpfsPartCache`'s `createSyncAccessHandle()` + `entries()` reconciliation. */
function makeMockOpfsRoot(): { root: OpfsDirectoryHandle; files: Map<string, Uint8Array> } {
	const files = new Map<string, Uint8Array>();

	const makeDir = (prefix: string): OpfsDirectoryHandle => {
		const getFileHandle = async (
			name: string,
			options?: { create?: boolean },
		): Promise<OpfsFileHandle> => {
			const full = `${prefix}${name}`;
			if (!files.has(full)) {
				if (!options?.create) {
					throw new Error(`NotFoundError: ${full}`);
				}
				files.set(full, new Uint8Array(0));
			}
			return {
				async getFile() {
					const data = files.get(full) ?? new Uint8Array(0);
					return {
						size: data.byteLength,
						async arrayBuffer(): Promise<ArrayBuffer> {
							const cur = files.get(full) ?? new Uint8Array(0);
							const copy = new Uint8Array(cur.byteLength);
							copy.set(cur);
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
		};

		return {
			async getDirectoryHandle(name: string): Promise<OpfsDirectoryHandle> {
				return makeDir(`${prefix}${name}/`);
			},
			getFileHandle,
			async removeEntry(name: string): Promise<void> {
				files.delete(`${prefix}${name}`);
			},
			async *entries(): AsyncIterable<[string, unknown]> {
				for (const full of files.keys()) {
					if (!full.startsWith(prefix)) continue;
					const rest = full.slice(prefix.length);
					if (rest.includes("/")) continue;
					yield [rest, await getFileHandle(rest, { create: false })];
				}
			},
		};
	};

	return { root: makeDir(""), files };
}

describe("cladefs-gateway HTTP, caching, auth, security & batch coalescing", () => {
	it("enforces auth, blocks kek/gc keys, sets private immutable + Vary headers, and denies private foreign cells (#3248, #3252)", async () => {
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

		// Sealed segment gets credential-isolated private immutable Cache-Control + Vary: Authorization (#3252).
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
		expect(getSeg.headers.get("cache-control")).toBe("private, max-age=31536000, immutable");
		expect(getSeg.headers.get("vary")).toContain("Authorization");
		expect(getSeg.headers.get("cross-origin-resource-policy")).toBe("same-origin");
		expect(getSeg.headers.get("x-cladefs-immutable")).toBe("1");

		// Even WITH readPublicBases: true, a foreign tenant MUST NOT read an unshared private cell (#3248).
		const readerToken = await mintScopedToken(
			{ tenant: "2", write: true, readPublicBases: true },
			SIGNING_SECRET,
		);
		const deniedPrivateForeign = await SELF.fetch(`${BASE_URL}/v1/objects/${segKey}`, {
			headers: { authorization: `Bearer ${readerToken}` },
		});
		expect(deniedPrivateForeign.status).toBe(403);

		// Unconditional PUT to head is rejected with 400 (#3251).
		const uncondHead = await SELF.fetch(
			`${BASE_URL}/v1/objects/tenants/0000000000001/cells/0000000000001/head`,
			{
				method: "PUT",
				headers: { authorization: `Bearer ${ADMIN_TOKEN}` },
				body: new Uint8Array([1, 2, 3]),
			},
		);
		expect(uncondHead.status).toBe(400);
	});

	it("rejects malformed scoped token claims on both mint and verify (#3283)", async () => {
		// Malformed claims rejected at mint time.
		await expect(
			mintScopedToken(
				{ tenant: "2", cells: "not-an-array" as unknown as string[] },
				SIGNING_SECRET,
			),
		).rejects.toThrow();
		await expect(
			mintScopedToken({ tenant: "2", write: "false" as unknown as boolean }, SIGNING_SECRET),
		).rejects.toThrow();
		await expect(mintScopedToken({ tenant: "INVALID!" }, SIGNING_SECRET)).rejects.toThrow();

		// Manually forge a validly signed v1 token with malformed claims and ensure gateway rejects it with 401.
		const enc = new TextEncoder();
		const payloadB64 = btoa(JSON.stringify({ tenant: "2", cells: "oops", write: "false" }))
			.replace(/\+/g, "-")
			.replace(/\//g, "_")
			.replace(/=+$/g, "");
		const key = await crypto.subtle.importKey(
			"raw",
			enc.encode(SIGNING_SECRET),
			{ name: "HMAC", hash: "SHA-256" },
			false,
			["sign"],
		);
		const sigBytes = new Uint8Array(
			await crypto.subtle.sign("HMAC", key, enc.encode(`v1.${payloadB64}`)),
		);
		let bin = "";
		for (const b of sigBytes) bin += String.fromCharCode(b);
		const sigB64 = btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
		const forged = `v1.${payloadB64}.${sigB64}`;

		const resp = await SELF.fetch(`${BASE_URL}/v1/objects/formats`, {
			headers: { authorization: `Bearer ${forged}` },
		});
		expect(resp.status).toBe(401);
	});

	it("coalesces nearby bounded ranges on POST /v1/batch and enforces shared whole-object byte budget (#3264)", async () => {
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

		expect(res.r2Fetches).toBe(1);
		expect(res.coalescedGroups).toBe(1);
		expect(res.items.length).toBe(3);
		expect(res.items[0].status).toBe(206);
		expect(res.items[0].bytes).toEqual(payload.subarray(0, 1024));
		expect(res.items[1].bytes).toEqual(payload.subarray(2048, 4096));
		expect(res.items[2].bytes).toEqual(payload.subarray(8192, 12288));

		// Shared byte budget: reserve almost the full 32 MiB via bounded ranges, then request a
		// whole object that overflows the remaining budget -> must return 413 for that item (#3264).
		const bigKey = "tenants/0000000000001/cells/0000000000009/segments/0000000000001.0000000000003";
		await env.BUCKET.put(bigKey, new Uint8Array(2 * 1024 * 1024));
		const overBudget = await client.fetchBatch([
			{ key: segKey, start: 0, end: 10 * 1024 * 1024 },
			{ key: segKey, start: 0, end: 10 * 1024 * 1024 },
			{ key: segKey, start: 0, end: 11 * 1024 * 1024 },
			{ key: bigKey }, // 2 MiB whole object exceeds remaining 1 MiB budget!
		]);
		expect(overBudget.items[3].status).toBe(413);
	});

	it("binds KMS unwrap to target cell head and rejects cross-cell or unshared foreign unwrap (#3249)", async () => {
		const client = makeClient();
		// Create two private cells under tenant "e": e/1 and e/2.
		const cell1 = await CladefsBlockDevice.create({
			gateway: client,
			cellId: "e/1",
			size: 64 * 1024,
			heartbeatIntervalMs: 0,
		});
		await cell1.close();
		const cell2 = await CladefsBlockDevice.create({
			gateway: client,
			cellId: "e/2",
			size: 64 * 1024,
			heartbeatIntervalMs: 0,
		});
		await cell2.close();

		// Wrap a brand-new KEK under e/2 via KMS wrap (registered only on e/2, not present on e/1's head).
		const dummyKey = new Uint8Array(32).fill(0x33);
		const wrappedForE2 = await client.wrapKek("e/2", dummyKey);

		// A token scoped ONLY to e/1 MUST NOT unwrap e/2's wrapped blob by claiming cell: "e/1" (#3249).
		const e1OnlyToken = await mintScopedToken(
			{ tenant: "e", cells: ["e/1"], write: true },
			SIGNING_SECRET,
		);
		const e1Client = makeClient(e1OnlyToken);
		await expect(e1Client.unwrapKek("e/1", wrappedForE2)).rejects.toThrow();

		// A foreign tenant with readPublicBases MUST NOT unwrap a private cell with no shared versions (#3248, #3249).
		const foreignToken = await mintScopedToken(
			{ tenant: "f", readPublicBases: true },
			SIGNING_SECRET,
		);
		const foreignClient = makeClient(foreignToken);
		await expect(foreignClient.unwrapKek("e/2", wrappedForE2)).rejects.toThrow();
	});
});

describe("CladefsBlockDevice (Kind::Disk) end-to-end with unkernel contract, OPFS & shared-base scoping", () => {
	it("implements vendored unkernel BlockDevice probe, scatter/gather, durability, snapshotSeal, server checkpoint materialization & OPFS reconciliation", async () => {
		const client = makeClient();
		const baseCell = "a/1";
		const forkCell = "b/2";

		// 1. Create a 2 MiB Kind::Disk base cell and verify vendored unkernel BlockDevice contract (#3259, #3286).
		const base = await CladefsBlockDevice.create({
			gateway: client,
			cellId: baseCell,
			size: 2 * 1024 * 1024,
			heartbeatIntervalMs: 0,
		});
		// Vendored unkernel probe checks numeric `size` via `BigInt(d.size)` and feature flags.
		expect(typeof base.size).toBe("number");
		expect(BigInt(base.size)).toBe(BigInt(2 * 1024 * 1024));
		expect(base.blockSize).toBe(4096);
		expect(base.readOnly).toBe(false);
		expect(base.persistent).toBe(true);
		expect(base.flags & UNKERNEL_BLK_F_FLUSH).toBeTruthy();
		expect(base.flags & UNKERNEL_BLK_F_DISCARD).toBeTruthy();
		expect(base.flags & UNKERNEL_BLK_F_WRITE_ZEROES).toBeTruthy();

		// Scatter/gather multi-view write (matching unkernel BlockHost).
		const partA = new Uint8Array(8192).fill(0x41);
		const partB = new Uint8Array(8192).fill(0x41);
		await base.write(0, [partA, partB]);
		await base.writeBytes(1024 * 1024, new Uint8Array(16 * 1024).fill(0x42));
		await base.discard(4096, 4096);
		await base.writeZeroes(8192, 4096);

		// Verify flushSeq / whenFlushed durability tracking (#3286).
		const beforeSeq = base.flushSeq;
		const flushDone = base.whenFlushed(beforeSeq);
		await base.flush();
		await flushDone;
		expect(base.flushSeq).toBeGreaterThan(beforeSeq);

		// Verify snapshotState / snapshotSeal matches vendored unkernel snapshotDiskMismatch (#3286, #3350).
		const snapState = base.snapshotState();
		expect(snapState.identity).toBe(`cladefs:${baseCell}`);
		const sealed = base.snapshotSeal();
		await sealed.done;
		// Unchanged disk MUST immediately match sealed state (zero premature increment #3350).
		const vendoredBase: VendoredBlockDevice = base;
		expect(snapshotDiskMismatch([sealed.state], [vendoredBase])).toBeNull();
		// A subsequent write advances generation so snapshotDiskMismatch rejects the mutated disk.
		await base.writeBytes(4096 * 4, new Uint8Array(4096).fill(0x43));
		expect(snapshotDiskMismatch([sealed.state], [vendoredBase])).not.toBeNull();
		await base.flush();

		const ver = await base.makeVersion();
		expect(typeof ver.rawId).toBe("string"); // #3289 exact decimal string
		await base.shareVersion(ver.id, true);
		await base.close();

		// Post-close I/O must be refused (#3272).
		await expect(base.readBytes(0, 4096)).rejects.toThrow(/closed/i);

		// Delete the parent checkpoint in R2 to simulate a Linux-created shared version awaiting its
		// first fork checkpoint — scoped tenant B must still fork cleanly via server-side
		// checkpoint materialization (#3277)!
		const ckpts = await env.BUCKET.list({
			prefix: "tenants/000000000000a/cells/0000000000001/checkpoints/",
		});
		for (const obj of ckpts.objects) {
			await env.BUCKET.delete(obj.key);
		}

		// 2. Open the shared base strictly read-only with a tenant-scoped token (cell-allowlisted to b/2).
		const tenantBToken = await mintScopedToken(
			{ tenant: "b", cells: [forkCell], write: true, writeEvidence: true, readPublicBases: true },
			SIGNING_SECRET,
		);
		const tenantBClient = makeClient(tenantBToken);

		// Verify shared-base write enforcement (#3250):
		// - Reference to an UNALLOWED sibling cell (b/9) is denied with 403.
		const unallowedRefKey = `tenants/000000000000a/cells/0000000000001/refs/${String(ver.at).padStart(13, "0")}/000000000000b.0000000000009`;
		const deniedRef = await SELF.fetch(`${BASE_URL}/v1/objects/${unallowedRefKey}`, {
			method: "PUT",
			headers: {
				authorization: `Bearer ${tenantBToken}`,
				"if-none-match": "*",
			},
			body: new Uint8Array([1, 2, 3]),
		});
		expect(deniedRef.status).toBe(403);

		// - Evidence targeting a non-shared segment index (ver.at + 99) is denied with 403.
		const badEvidenceKey = `tenants/000000000000a/cells/0000000000001/reads/${String(ver.at + 99).padStart(13, "0")}/000000000000b/0000000000001`;
		const deniedEv = await SELF.fetch(`${BASE_URL}/v1/objects/${badEvidenceKey}`, {
			method: "PUT",
			headers: {
				authorization: `Bearer ${tenantBToken}`,
				"if-none-match": "*",
			},
			body: new Uint8Array([1, 2, 3]),
		});
		expect(deniedEv.status).toBe(403);

		// Scatter/gather multi-view read on read-only base (#3259, #3350, #3351).
		const ro = await CladefsBlockDevice.openReadOnly({
			gateway: tenantBClient,
			cellId: baseCell,
			versionId: ver.id,
			evidenceTenant: "b",
		});
		expect(ro.readOnly).toBe(true);
		expect(ro.persistent).toBe(false);
		expect(ro.flags).toBe(UNKERNEL_BLK_F_RO);
		await expect(ro.flush()).resolves.toBeUndefined();
		expect(ro.snapshotState().identity).toBe(`cladefs:${baseCell}@${ver.id}`);
		const v0 = new Uint8Array(4096);
		const v1 = new Uint8Array(8192);
		const v2 = new Uint8Array(4096);
		await ro.read(0, [v0, v1, v2]);
		expect(v0).toEqual(new Uint8Array(4096).fill(0x41));
		expect(v1).toEqual(new Uint8Array(8192)); // discarded + zeroed
		expect(v2).toEqual(new Uint8Array(4096).fill(0x41));
		expect(await ro.readBytes(1024 * 1024, 4096)).toEqual(new Uint8Array(4096).fill(0x42));

		const evidenceKey = await ro.flushReadEvidence();
		expect(evidenceKey).toBeTruthy();
		await ro.close();

		// 3. O(1) fork into tenant "b"'s allowlisted cell (automatically materializes missing checkpoint #3277!).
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
			l1CacheBytes: 0,
			heartbeatIntervalMs: 0,
		});

		const prefetch = await forked.prefetchBootOrder();
		expect(prefetch.recordings).toBeGreaterThanOrEqual(1);
		expect(prefetch.fetchedParts).toBeGreaterThanOrEqual(1);
		expect(prefetch.batchRequests).toBe(1);

		expect(await forked.readBytes(0, 4096)).toEqual(new Uint8Array(4096).fill(0x41));
		expect(opfsCache.hits).toBeGreaterThanOrEqual(1);

		// Delete index.json and reopen OpfsPartCache with a tiny budget to verify disk reconciliation (#3279).
		opfsFiles.delete("cladefs-parts-v1/index.json");
		const reconciled = await OpfsPartCache.open({ root: opfsRoot, maxBytes: 16 * 1024 * 1024 });
		expect(reconciled).toBeInstanceOf(OpfsPartCache);
		expect((reconciled as OpfsPartCache).totalBytes).toBeGreaterThan(0);

		// Tamper cached sealed bytes in OPFS and verify frame authentication rejects and self-heals (#3258).
		for (const [name, bytes] of opfsFiles) {
			if (name.endsWith(".part") && bytes.byteLength > 0) {
				const broken = new Uint8Array(bytes);
				broken[0] ^= 0xff;
				opfsFiles.set(name, broken);
			}
		}
		expect(await forked.readBytes(1024 * 1024, 4096)).toEqual(new Uint8Array(4096).fill(0x42));

		await forked.writeBytes(0, new Uint8Array(4096).fill(0x99));
		await forked.flush();
		await forked.close();

		const verifyBase = await CladefsBlockDevice.openReadOnly({
			gateway: client,
			cellId: baseCell,
			versionId: ver.id,
		});
		expect(await verifyBase.readBytes(0, 4096)).toEqual(new Uint8Array(4096).fill(0x41));
		await verifyBase.close();
	});
});

describe("Browser-tab & Linux cladefsd writer fencing (#3251, #3268, #3269, #3270, #3278)", () => {
	it("fences displaced tabs, preserves healthy writers on failed opens, canonicalizes cell IDs, and catches equal-token Linux takeovers", async () => {
		const client = makeClient();
		const cellId = "c/1";
		const paddedCellId = "000000000000c/0000000000001";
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
		await tabA.writeBytes(0, new Uint8Array(4096).fill(0x11));
		await tabA.flush();
		expect(await tabA.checkFence()).toBe(true);

		// A failed duplicate create or wrong-kind open MUST NOT fence healthy Tab A (#3278)!
		await expect(
			CladefsBlockDevice.create({
				gateway: client,
				cellId,
				size: 512 * 1024,
				holder: "888",
				heartbeatIntervalMs: 0,
			}),
		).rejects.toThrow();
		await expect(
			CladefsBlockDevice.open({
				gateway: client,
				cellId,
				kind: "memory", // wrong kind!
				holder: "889",
				heartbeatIntervalMs: 0,
			}),
		).rejects.toThrow();
		expect(await tabA.checkFence()).toBe(true);
		expect(tabA.isFenced).toBe(false);

		// Short and zero-padded cell IDs MUST share the exact same DO coordinator (#3268).
		const tabB = await CladefsBlockDevice.open({
			gateway: client,
			cellId: paddedCellId,
			holder: "202",
			heartbeatIntervalMs: 0,
		});
		expect(BigInt(tabB.token!)).toBeGreaterThan(BigInt(tabA.token!));
		await tabB.writeBytes(0, new Uint8Array(4096).fill(0x22));
		await tabB.flush();

		// Tab A's heartbeat immediately detects fencing and invokes onFenced.
		expect(await tabA.checkFence()).toBe(false);
		expect(tabA.isFenced).toBe(true);
		expect(fencedEvents.length).toBe(1);
		expect(fencedEvents[0]).toBeInstanceOf(FencedError);
		await expect(tabA.flush()).rejects.toBeInstanceOf(FencedError);
		await tabA.close();

		// Equal-token Linux takeover directly in R2 (#3269): Linux `cladefsd` talks directly to R2
		// (bypassing the browser gateway) and retakes the cell with the SAME token as Tab B under a
		// fresh holder ID 9998; Tab B's next heartbeat must detect it and report fenced!
		const r2Direct = createR2Bridge(env.BUCKET);
		const linuxSameTokenHandle = await openCell(
			r2Direct,
			client,
			undefined,
			cellId,
			"disk",
			"9998",
			tabB.token!,
			undefined,
		);
		await linuxSameTokenHandle.close();
		expect(await tabB.checkFence()).toBe(false);
		expect(tabB.isFenced).toBe(true);
		await tabB.close();

		// Higher-token external takeover directly in R2 (token 500) fences Tab C on flush and
		// advances next browser claim >= 501.
		const tabC = await CladefsBlockDevice.open({
			gateway: client,
			cellId,
			holder: "303",
			heartbeatIntervalMs: 0,
		});
		await tabC.writeBytes(4096, new Uint8Array(4096).fill(0x33));

		const linuxWorkerHandle = await openCell(
			r2Direct,
			client,
			undefined,
			cellId,
			"disk",
			"9999",
			"500",
			undefined,
		);
		await linuxWorkerHandle.write(0, new Uint8Array(4096).fill(0x77));
		await linuxWorkerHandle.flush();
		await linuxWorkerHandle.close();

		// Tab C's flush hits gateway/R2 fencing and throws FencedError without corrupting Linux's data (#3251).
		await expect(tabC.flush()).rejects.toBeInstanceOf(FencedError);
		await tabC.close();

		const nextBrowser = await CladefsBlockDevice.open({
			gateway: client,
			cellId,
			holder: "404",
			heartbeatIntervalMs: 0,
		});
		expect(BigInt(nextBrowser.token!)).toBeGreaterThanOrEqual(501n);
		expect(await nextBrowser.readBytes(0, 4096)).toEqual(new Uint8Array(4096).fill(0x77));
		await nextBrowser.close();

		// Token exhaustion at u64::MAX must return 409 without persisting an out-of-range token (#3270).
		const exhaustStub = env.CELL_FENCE.get(env.CELL_FENCE.idFromName("z/9"));
		const maxRes = await exhaustStub.fetch("https://fence.internal/claim", {
			method: "POST",
			headers: { "content-type": "application/json" },
			body: JSON.stringify({
				holder: "1",
				observedHeadToken: "18446744073709551615",
			}),
		});
		expect(maxRes.status).toBe(409);
	});
});

describe("CladefsMemoryCell (Kind::Memory) typed unkernel KernelSnapshot & fencing (#3260, #3288, #3292)", () => {
	it("round-trips typed UnkernelKernelSnapshot preserving input: Uint8Array, streams RAM, and enforces local fence", async () => {
		const client = makeClient();
		const memBase = "d/1";
		const memFork = "d/2";
		const cache = new MemoryPartCache(16 * 1024 * 1024);

		const ram = new Uint8Array(1024 * 1024);
		ram.fill(0xaa, 0, 4096);
		ram.fill(0xbb, 200 * 4096, 201 * 4096);
		const unreadConsoleInput = new Uint8Array([0x1b, 0x5b, 0x41, 0x6c, 0x73, 0x0a]);

		const snapshot: UnkernelKernelSnapshot = {
			version: 1,
			fingerprint: "unkernel-wasm64-6.12-test",
			cpus: 2,
			memory64: true,
			memory: ram,
			freeBytes: 512 * 1024,
			monotonicMs: 42_123,
			consoleSize: (24 << 16) | 80,
			input: unreadConsoleInput,
			disks: [{ name: "a/1", identity: "cladefs:a/1", gen: 3 }],
			devices: {},
		};

		const cell = await CladefsMemoryCell.create({
			gateway: client,
			cellId: memBase,
			size: 2 * 1024 * 1024,
			holder: "701",
			cache,
			heartbeatIntervalMs: 0,
		});
		const savedInfo = await cell.saveUnkernelSnapshot(snapshot);
		expect(savedInfo.formatVersion).toBe(1);
		expect(savedInfo.ramLen).toBe(ram.byteLength);

		const ver = await cell.makeVersion();
		await cell.shareVersion(ver.id, true);

		// Displace `cell` with another holder and verify `saveUnkernelSnapshot` respects the local
		// fence (#3292).
		const rival = await CladefsMemoryCell.open({
			gateway: client,
			cellId: memBase,
			holder: "702",
			heartbeatIntervalMs: 0,
		});
		expect(await cell.checkFence()).toBe(false);
		expect(cell.isFenced).toBe(true);
		await expect(cell.saveUnkernelSnapshot(snapshot)).rejects.toBeInstanceOf(FencedError);
		await cell.close();
		await rival.close();

		// O(1) fork and restore typed KernelSnapshot preserving `input: Uint8Array` (#3260).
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
		const { info, snapshot: restoredSnap } = await restored.loadUnkernelSnapshot();
		expect(info.ramLen).toBe(ram.byteLength);
		expect(restoredSnap.fingerprint).toBe(snapshot.fingerprint);
		expect(restoredSnap.cpus).toBe(2);
		expect(restoredSnap.memory64).toBe(true);
		expect(restoredSnap.input).toBeInstanceOf(Uint8Array);
		expect(restoredSnap.input).toEqual(unreadConsoleInput);
		expect(restoredSnap.memory.subarray(0, 4096)).toEqual(new Uint8Array(4096).fill(0xaa));
		expect(restoredSnap.memory.subarray(50 * 4096, 51 * 4096)).toEqual(new Uint8Array(4096));
		expect(restoredSnap.memory.subarray(200 * 4096, 201 * 4096)).toEqual(
			new Uint8Array(4096).fill(0xbb),
		);
		await restored.close();
	});
});

describe("Review 522 security, durability, fencing & unkernel regressions (#3334-#3364)", () => {
	it("restricts foreign shared reads to checkpoint liveKeys (#3334) and keeps completed forks readable after parent unshare (#3335)", async () => {
		const admin = makeClient();
		const parentCell = "p/1";
		const forkCell = "q/10";

		const parent = await CladefsBlockDevice.create({
			gateway: admin,
			cellId: parentCell,
			size: 256 * 1024,
			heartbeatIntervalMs: 0,
		});
		// Segment 1: write sensitive pre-share data, flush so it lands in an immutable R2 segment.
		await parent.writeBytes(0, new Uint8Array(8192).fill(0xde));
		await parent.flush();

		const segsBefore = await env.BUCKET.list({
			prefix: "tenants/000000000000p/cells/0000000000001/segments/",
		});
		expect(segsBefore.objects.length).toBeGreaterThanOrEqual(1);
		const overwrittenSegKey = segsBefore.objects[0].key;

		// Segment 2: completely overwrite offset 0..8192 so segment 1 has ZERO live blocks in v1.
		await parent.writeBytes(0, new Uint8Array(8192).fill(0xaa));
		await parent.flush();

		const v1 = await parent.makeVersion();
		await parent.shareVersion(v1.id, true);
		await parent.close();

		const tenantQToken = await mintScopedToken(
			{ tenant: "q", cells: [forkCell], write: true, readPublicBases: true },
			SIGNING_SECRET,
		);
		const tenantQClient = makeClient(tenantQToken);

		// #3334: Foreign shared-version reader MUST be denied the overwritten pre-share segment!
		const deniedOldSeg = await SELF.fetch(`${BASE_URL}/v1/objects/${overwrittenSegKey}`, {
			headers: { authorization: `Bearer ${tenantQToken}` },
		});
		expect(deniedOldSeg.status).toBe(403);

		// Fork v1 into q/1 while v1 is shared.
		await CladefsBlockDevice.forkVersion({
			gateway: tenantQClient,
			parentCellId: parentCell,
			versionId: v1.id,
			childCellId: forkCell,
		});

		// Owner unshares v1 completely!
		const parentReopen = await CladefsBlockDevice.open({
			gateway: admin,
			cellId: parentCell,
			heartbeatIntervalMs: 0,
		});
		await parentReopen.shareVersion(v1.id, false);
		await parentReopen.close();

		// Direct foreign read of unshared parent is now denied.
		const deniedParentHead = await SELF.fetch(`${BASE_URL}/v1/cells/p/1/head`, {
			headers: { authorization: `Bearer ${tenantQToken}` },
		});
		expect(deniedParentHead.status).toBe(403);

		// #3335: A cold browser token scoped ONLY to its own completed fork (readPublicBases: false)
		// MUST still open and read inherited blocks after parent unshare!
		const ownForkOnlyToken = await mintScopedToken(
			{ tenant: "q", cells: [forkCell], write: true, readPublicBases: false },
			SIGNING_SECRET,
		);
		const coldFork = await CladefsBlockDevice.open({
			gateway: makeClient(ownForkOnlyToken),
			cellId: forkCell,
			heartbeatIntervalMs: 0,
		});
		expect(await coldFork.readBytes(0, 8192)).toEqual(new Uint8Array(8192).fill(0xaa));
		await coldFork.close();
	});

	it("enforces claim release (#3342), R2-confirmed activation (#3337), and claimSecret on head writes (#3338, #3358)", async () => {
		const cellId = "r/1";
		const token = await mintScopedToken(
			{ tenant: "r", cells: [cellId], write: true },
			SIGNING_SECRET,
		);
		const client = makeClient(token);

		const writer1 = await CladefsBlockDevice.create({
			gateway: client,
			cellId,
			size: 64 * 1024,
			holder: "111",
			heartbeatIntervalMs: 0,
		});
		await writer1.writeBytes(0, new Uint8Array(4096).fill(0x55));
		await writer1.flush();
		await writer1.close();

		// #3342: After clean close, a different holder claiming with force=false MUST succeed!
		const writer2 = await CladefsBlockDevice.open({
			gateway: client,
			cellId,
			holder: "222",
			forceClaim: false,
			heartbeatIntervalMs: 0,
		});
		expect(writer2.holder).toBe("222");

		// #3337: Delayed /activate for writer1's old (holder, token) MUST be rejected with 409!
		const delayedAct = await SELF.fetch(`${BASE_URL}/v1/cells/r/1/activate`, {
			method: "POST",
			headers: {
				authorization: `Bearer ${token}`,
				"content-type": "application/json",
			},
			body: JSON.stringify({ holder: "111", token: writer1.token }),
		});
		expect(delayedAct.status).toBe(409);

		// #3338 & #3358: Raw PUT .../head without matching X-Cladefs-Claim-Secret is rejected with
		// 412 + x-cladefs-fenced: 1!
		const hKey = headKey(cellId);
		const curHeadObj = await env.BUCKET.get(hKey);
		expect(curHeadObj).not.toBeNull();
		const rawHeadBytes = new Uint8Array(await curHeadObj!.arrayBuffer());
		const unauthHeadPut = await SELF.fetch(`${BASE_URL}/v1/objects/${hKey}`, {
			method: "PUT",
			headers: {
				authorization: `Bearer ${token}`,
				"if-match": curHeadObj!.etag,
				"content-type": "application/octet-stream",
			},
			body: rawHeadBytes,
		});
		expect(unauthHeadPut.status).toBe(412);
		expect(unauthHeadPut.headers.get("x-cladefs-fenced")).toBe("1");

		await writer2.close();
	});

	it("rejects incomplete chunked snapshots (#3346), out-of-range reads pre-alloc (#3359), u64-overflowing IDs (#3364), empty-cells evidence (#3363), and matches vendored KernelSnapshot types (#3352)", async () => {
		// #3364: u64 overflow in 13-char base32 tenant/cell IDs rejected on mint.
		await expect(mintScopedToken({ tenant: "g000000000000" }, SIGNING_SECRET)).rejects.toThrow();
		await expect(mintScopedToken({ tenant: "zzzzzzzzzzzzz" }, SIGNING_SECRET)).rejects.toThrow();
		await expect(
			mintScopedToken({ tenant: "fzzzzzzzzzzzz" }, SIGNING_SECRET),
		).resolves.toBeTruthy();

		// #3363: Token with empty cells allowlist cannot write foreign evidence without explicit grant.
		const emptyCellsToken = await mintScopedToken(
			{ tenant: "t", cells: [], write: true, readPublicBases: true },
			SIGNING_SECRET,
		);
		const evDenied = await SELF.fetch(
			`${BASE_URL}/v1/objects/tenants/000000000000a/cells/0000000000001/reads/0000000000001/000000000000t/0000000000001`,
			{
				method: "PUT",
				headers: {
					authorization: `Bearer ${emptyCellsToken}`,
					"if-none-match": "*",
				},
				body: new Uint8Array([1, 2, 3]),
			},
		);
		expect(evDenied.status).toBe(403);

		// #3346, #3352, #3359: Incomplete chunked snapshot refused; out-of-bounds read refused;
		// vendored KernelSnapshot type assignability verified with zero casts.
		const admin = makeClient();
		const mem = await CladefsMemoryCell.create({
			gateway: admin,
			cellId: "m/9",
			size: 128 * 1024,
			operationId: "create-m9-op-1",
			heartbeatIntervalMs: 0,
		});
		await mem.device.beginKernelSnapshot(JSON.stringify({ v: 1 }), 16 * 1024);
		await mem.device.writeSnapshotChunk(0, new Uint8Array(4096));
		await expect(mem.device.commitKernelSnapshot()).rejects.toThrow(/incomplete/i);
		await mem.device.abortKernelSnapshot();

		// #3359: RangeError before allocating absurd length.
		await expect(mem.device.readBytes(0, 1024 * 1024 * 1024)).rejects.toThrow(RangeError);

		// #3352: Exact vendored KernelSnapshot assignability with typed `devices` & `ttys` (no casts).
		const vendoredSnap: VendoredKernelSnapshot = {
			version: 1,
			fingerprint: "unkernel-wasm64-typed",
			cpus: 1,
			memory64: true,
			memory: new Uint8Array(16 * 1024),
			monotonicMs: 100,
			consoleSize: 0,
			input: new Uint8Array([1, 2, 3]),
			disks: [],
			devices: { network: { mac: [2, 0, 0, 0, 0, 1] } },
			ttys: [],
		};
		await mem.saveUnkernelSnapshot(vendoredSnap);
		const loaded = await mem.loadUnkernelSnapshot();
		const roundTripped: VendoredKernelSnapshot = loaded.snapshot;
		expect(roundTripped.devices.network?.mac).toEqual([2, 0, 0, 0, 0, 1]);
		await expect(mem.readSnapshotRam(loaded.info, 0, loaded.info.ramLen + 4096)).rejects.toThrow(
			RangeError,
		);

		// #3419: Mutating the handle after loadKernelSnapshot invalidates stale readSnapshotRam!
		await mem.device.writeBytes(0, new Uint8Array(4096));
		await expect(mem.readSnapshotRam(loaded.info, 0, 4096)).rejects.toThrow(/generation changed/i);
		// #3420: Duplicate abortKernelSnapshot when no snapshot is active must NOT discard writes!
		await mem.device.abortKernelSnapshot();
		await mem.device.writeBytes(4096, new Uint8Array(4096).fill(0x66));
		await mem.device.abortKernelSnapshot();
		expect(await mem.device.readBytes(4096, 4096)).toEqual(new Uint8Array(4096).fill(0x66));
		await mem.close();
	});

	it("covers Round 3 fixes: pinned fork reads after unshare (#3417), RO latest snapshotState gen (#3418), delayed activate after release (#3413), and own-child ref read (#3416)", async () => {
		const admin = makeClient();
		const parentCell = "p/2";
		const forkCell = "q/20";

		const parent = await CladefsBlockDevice.create({
			gateway: admin,
			cellId: parentCell,
			size: 128 * 1024,
			heartbeatIntervalMs: 0,
		});
		await parent.writeBytes(0, new Uint8Array(4096).fill(0xab));
		await parent.flush();
		const pVer = await parent.makeVersion();
		await parent.shareVersion(pVer.id, true);
		await parent.close();

		// #3418: Read-only latest open reports non-zero persistent gen advancing after writes.
		const roBefore = await CladefsBlockDevice.openReadOnly({
			gateway: admin,
			cellId: parentCell,
		});
		const stateBefore = roBefore.snapshotState();
		expect(stateBefore.gen).toBeGreaterThan(0);
		await roBefore.close();

		const parentWrite2 = await CladefsBlockDevice.open({
			gateway: admin,
			cellId: parentCell,
			heartbeatIntervalMs: 0,
		});
		await parentWrite2.writeBytes(4096, new Uint8Array(4096).fill(0xcd));
		await parentWrite2.flush();
		await parentWrite2.close();

		const roAfter = await CladefsBlockDevice.openReadOnly({
			gateway: admin,
			cellId: parentCell,
		});
		expect(roAfter.snapshotState().gen).toBeGreaterThan(stateBefore.gen);
		await roAfter.close();

		// Fork into q/2, cut a named version on q/2, then unshare parent p/2.
		const qToken = await mintScopedToken(
			{ tenant: "q", cells: [forkCell], write: true, readPublicBases: true },
			SIGNING_SECRET,
		);
		const qClient = makeClient(qToken);
		await CladefsBlockDevice.forkVersion({
			gateway: qClient,
			parentCellId: parentCell,
			versionId: pVer.id,
			childCellId: forkCell,
		});

		// #3416: Tenant q can read its OWN child's reference on parent p/2 (for retry confirmation).
		const ownRefKey = `tenants/000000000000p/cells/0000000000002/refs/${String(pVer.at).padStart(13, "0")}/000000000000q.0000000000020`;
		const ownRefResp = await SELF.fetch(`${BASE_URL}/v1/objects/${ownRefKey}`, {
			headers: { authorization: `Bearer ${qToken}` },
		});
		expect(ownRefResp.status).toBe(200);

		const childW = await CladefsBlockDevice.open({
			gateway: qClient,
			cellId: forkCell,
			heartbeatIntervalMs: 0,
		});
		const childVer = await childW.makeVersion();
		const childHolder = childW.holder!;
		const childToken = childW.token!;
		await childW.close();

		// #3413 & #3429: Delayed /activate for the just-released (holder, token) MUST fail with
		// 409 even if the caller attempts to inject `internalFromHeadPut: true` or `isAdmin: true`!
		const reactivateResp = await SELF.fetch(`${BASE_URL}/v1/cells/q/20/activate`, {
			method: "POST",
			headers: {
				authorization: `Bearer ${qToken}`,
				"content-type": "application/json",
			},
			body: JSON.stringify({
				holder: childHolder,
				token: childToken,
				internalFromHeadPut: true,
				isAdmin: true,
			}),
		});
		expect(reactivateResp.status).toBe(409);

		// Unshare parent p/2.
		const pUnshare = await CladefsBlockDevice.open({
			gateway: admin,
			cellId: parentCell,
			heartbeatIntervalMs: 0,
		});
		await pUnshare.shareVersion(pVer.id, false);
		await pUnshare.close();

		// #3417: Cold pinned read-only open of childVer STILL reads inherited parent blocks!
		const ownOnlyQ = await mintScopedToken(
			{ tenant: "q", cells: [forkCell], write: false, readPublicBases: false },
			SIGNING_SECRET,
		);
		const pinnedChild = await CladefsBlockDevice.openReadOnly({
			gateway: makeClient(ownOnlyQ),
			cellId: forkCell,
			versionId: childVer.id,
		});
		expect(await pinnedChild.readBytes(0, 4096)).toEqual(new Uint8Array(4096).fill(0xab));
		await pinnedChild.close();
	});
});
