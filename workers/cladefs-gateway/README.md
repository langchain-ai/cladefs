# cladefs-gateway Cloudflare Worker & Browser `unkernel` SDK

Browser-facing Cloudflare Worker gateway and TypeScript/WASM SDK for running browser `unkernel`
VMs directly against real `cladefs` R2 buckets — sharing the exact same on-bucket cell formats
(`bucket layout` v37, `extent_frame` v3, `block_device` v2/v3, `BucketKms`, read evidence) with
Linux `cladefsd` / KVM workers for seamless browser ↔ cloud handoff (board 15939).

## Architecture

1. **Pure-Rust WASM Engine (`crates/cladefs_wasm`)**
   - Compiles `extent_keys` (`pure-crypto`), `extent_frame` (`pure-crypto` + `pure-zstd`),
     `block_device` (async API), and `bucket_cell` (`wasm-client`) to `wasm32-unknown-unknown`
     with zero C dependencies (`aws-lc-rs` / `zstd-sys` excluded).
   - Speaks real `Kind::Disk` and `Kind::Memory` cells, encrypts/decrypts `extent_frame` v3
     segments & own extents, verifies `head` chains, and computes/publishes boot-order read
     evidence (`bucket_cell::evidence::Prediction`).
2. **Cloudflare Worker Gateway (`src/gateway.ts`, `src/batch.ts`, `src/fence-do.ts`)**
   - **Immutable caching & COEP:** Uses WASM `classifyKey` to emit
     `Cache-Control: public, max-age=31536000, immutable` on sealed write-once objects
     (segments, extents, checkpoints, evidence, references), `Cache-Control: no-store` on `head`,
     and `Cross-Origin-Resource-Policy: same-origin` (configurable via `CLADEFS_CORP`) so
     `SharedArrayBuffer`-enabled `unkernel` tabs (`COOP` + `COEP`) can fetch objects cleanly.
   - **Batched, range-coalesced fetch (`POST /v1/batch`):** Coalesces adjacent/overlapping bounded
     byte ranges on the same object within 64 KiB into a single R2 range read and streams results
     back in zero-base64 `CLB1` binary framing (`application/vnd.cladefs.batch+bin`).
   - **Scoped BucketKms proxy (`POST /v1/kms/{wrap,unwrap}`):** Keeps `CLADEFS_MASTER_KEY` and
     `tenants/<T>/kek` server-side while authorizing each wrap/unwrap strictly per tenant/cell.
   - **Writer fencing coordinator (`CellFenceCoordinator` DO):** Mints strictly monotonic `u64`
     fencing tokens seeded above R2 `head.token` (including tokens written directly by Linux
     `cladefsd` hosts) and tracks soft-TTL tab heartbeats so displaced tabs detect fencing
     immediately while R2 CAS `head::swap` enforces single-writer safety.
3. **Browser `unkernel` SDK (`src/browser/`)**
   - `CladefsBlockDevice`: `unkernel`-compatible `BlockDevice` (`read`, `write`, `discard`,
     `writeZeroes`, `resize`, `flush`, read-only base mode, `makeVersion`, `shareVersion`, O(1)
     `forkVersion`, batched `prefetchBootOrder`, `flushReadEvidence`).
   - `OpfsPartCache`: Persistent OPFS tail/part cache using `FileSystemSyncAccessHandle` inside
     Dedicated Web Workers (with async fallback and `MemoryPartCache` fallback), bounded LRU
     eviction, and CRC32C self-healing trailers.
   - `CladefsMemoryCell`: `Kind::Memory` wrapper for `unkernel` `KernelSnapshot` save/version/fork
     and demand-paged restore with sparse zero-page hole punching.

## Building & Testing (via `hotbed`)

```bash
# Build crates/cladefs_wasm into workers/cladefs-gateway/src/wasm/
workers/cladefs-gateway/scripts/build-wasm.sh

# Run typecheck, lint, Miniflare Vitest suite, and bundle build on hotbed
hotbed run -- sh -c 'cd workers/cladefs-gateway && pnpm install && pnpm run check && pnpm test -- --run && pnpm run build'
```
