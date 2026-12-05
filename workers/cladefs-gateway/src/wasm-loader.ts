// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

import init, { initSync } from "./wasm/cladefs_wasm.js";
import wasmModule from "./wasm/cladefs_wasm_bg.wasm";

let ready = false;
let initPromise: Promise<void> | null = null;

/**
 * Synchronously instantiates `cladefs_wasm` from the bundled `WebAssembly.Module` (Cloudflare
 * Workers / Vite + workerd environments). Safe to call multiple times.
 */
export function ensureWasmSync(): void {
	if (!ready) {
		initSync({ module: wasmModule });
		ready = true;
	}
}

/**
 * Instantiates `cladefs_wasm` in either a browser (passing a URL/BufferSource/Response/Module) or
 * a bundled Worker runtime (no argument uses the statically imported `WebAssembly.Module`).
 */
export async function ensureWasm(moduleOrPath?: Parameters<typeof init>[0]): Promise<void> {
	if (ready) return;
	if (moduleOrPath === undefined && wasmModule instanceof WebAssembly.Module) {
		ensureWasmSync();
		return;
	}
	if (!initPromise) {
		initPromise = init(moduleOrPath ?? wasmModule).then(
			() => {
				ready = true;
			},
			(err: unknown) => {
				initPromise = null;
				throw err;
			},
		);
	}
	await initPromise;
}

export * from "./wasm/cladefs_wasm.js";
