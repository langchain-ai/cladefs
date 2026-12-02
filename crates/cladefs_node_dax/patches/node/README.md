# Node.js / V8 `memory64` DAX Bounds-Check Patch Series

This directory holds the patch series against upstream `nodejs/node` that adds `memory64` DAX
bounds-check instrumentation and the native `node_wasm_dax_*` C/N-API ABI consumed by
`crates/cladefs_node_dax` (including cross-isolate SMP `COMMIT` quiesce barrier + `membarrier`,
`dirty_mutex`-serialized `dirty_list` + `state_table` overflow fallback, and GC-safe Turboshaft
safepoints).

- **Upstream base commit**: see [`BASE`](./BASE) (`f8b79a13bbc0b9b446e1f0f2ef93a97246db5c1b`)
- **Patch**: [`0001-v8-src-add-memory64-DAX-bounds-check-instrumentation.patch`](./0001-v8-src-add-memory64-DAX-bounds-check-instrumentation.patch)

## Apply & Build

```sh
BASE=$(cat BASE)
git clone https://github.com/nodejs/node.git node-wasm-dax
cd node-wasm-dax
git checkout -b feat/v8-wasm-dax-bounds-check "$BASE"
git am /path/to/cladefs/crates/cladefs_node_dax/patches/node/*.patch

./configure --ninja
ninja -C out/Release node
```

## Verify

```sh
# Node/V8 DAX unit & stress test suite
./out/Release/node test/wasm-dax/test-wasm-dax.mjs
./out/Release/node --no-liftoff --expose-gc --verify-heap --stress-compaction test/wasm-dax/test-wasm-dax.mjs

# cladefs_node_dax integration & hardening tests
./out/Release/node --expose-gc --verify-heap /path/to/cladefs/crates/cladefs_node_dax/test/test-dax.mjs
```
