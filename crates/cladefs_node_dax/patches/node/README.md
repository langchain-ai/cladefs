# Node.js / V8 `memory64` DAX Bounds-Check Patch Series

This directory holds the patch series against upstream `nodejs/node` that adds `memory64` DAX
bounds-check instrumentation and the native `node_wasm_dax_*` C/N-API ABI consumed by
`crates/cladefs_node_dax` (including cross-isolate SMP `COMMIT` quiesce barrier + `membarrier`,
`dirty_mutex`-serialized `dirty_list` + `state_table` overflow fallback, and GC-safe Turboshaft
safepoints).

- **Upstream base commit**: see [`BASE`](./BASE) (`f8b79a13bbc0b9b446e1f0f2ef93a97246db5c1b`)
- **Patches** (applied in sorted order):
  - [`0001-v8-src-add-memory64-DAX-bounds-check-instrumentation.patch`](./0001-v8-src-add-memory64-DAX-bounds-check-instrumentation.patch)
  - [`0002-v8-src-harden-DAX-shared-detach-commit-snapshot-read.patch`](./0002-v8-src-harden-DAX-shared-detach-commit-snapshot-read.patch)
  - [`0003-v8-restore-memory64-RAM-bulk-op-fast-path-and-tighte.patch`](./0003-v8-restore-memory64-RAM-bulk-op-fast-path-and-tighte.patch)
  - [`0004-v8-src-add-in-instance-WasmJitPool-with-LRU-warm-cod.patch`](./0004-v8-src-add-in-instance-WasmJitPool-with-LRU-warm-cod.patch)
  - [`0005-v8-use-precomputed-memory0_safe_limit-for-2-insn-mem.patch`](./0005-v8-use-precomputed-memory0_safe_limit-for-2-insn-mem.patch)

## In-Tree Clone, Patch & Build (Recommended)

From the `cladefs` repo root, run:

```sh
# Clones upstream BASE into gitignored target/node-wasm-dax/src, applies *.patch,
# builds with Ninja (incremental on re-runs), and prints target/node-wasm-dax/out/node.
NODE=$(scripts/build-node-wasm-dax.sh)

# Build and run Node/V8's own memory64 DAX stress tests right away:
NODE=$(scripts/build-node-wasm-dax.sh --test)

# Verify patch application without compiling:
scripts/build-node-wasm-dax.sh --patch-only
```

Once built, `libmachine::unkernel::UnkernelRuntime::from_env()` automatically discovers
`target/node-wasm-dax/out/node` (no `CLADEFS_NODE_BIN` required).

## Editing the Patch Series (Never Edit `.patch` Files by Hand)

Use `scripts/node-wasm-dax-patch.sh` to edit Node/V8 in a normal git checkout under gitignored
`target/node-wasm-dax/src`, rebuild incrementally, and export clean patches back to this directory:

```sh
# 1. Prepare target/node-wasm-dax/src at cladefs-base + current *.patch commits
scripts/node-wasm-dax-patch.sh init

# 2. Edit files normally under target/node-wasm-dax/src (deps/v8/..., src/..., test/wasm-dax/...)

# 3. Incrementally rebuild with Ninja and run Node's V8 DAX test suite (does not reset git HEAD)
scripts/node-wasm-dax-patch.sh build --test

# 4. Commit (or amend) inside target/node-wasm-dax/src
git -C target/node-wasm-dax/src add -p
git -C target/node-wasm-dax/src commit --amend --no-edit   # or `git commit` for a second patch

# 5. Export BASE..HEAD back to crates/cladefs_node_dax/patches/node/*.patch
#    (adds BSD license headers and verifies tree-identical re-application onto BASE)
scripts/node-wasm-dax-patch.sh export

# Check status or verify patches are in sync with target/node-wasm-dax/src
scripts/node-wasm-dax-patch.sh status
scripts/node-wasm-dax-patch.sh export --check
```

## Verify

```sh
NODE=$(scripts/node-wasm-dax.sh)

# Node/V8 DAX unit & stress test suite
"$NODE" target/node-wasm-dax/src/test/wasm-dax/test-wasm-dax.mjs
"$NODE" --no-liftoff --expose-gc --verify-heap --stress-compaction \
  target/node-wasm-dax/src/test/wasm-dax/test-wasm-dax.mjs

# cladefs_node_dax integration & hardening tests
"$NODE" --expose-gc --verify-heap crates/cladefs_node_dax/test/test-dax.mjs
```
