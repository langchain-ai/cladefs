// A/B benchmark: Stock V8 per-module JIT (new WebAssembly.Module + Instance +
// warm call + table.set) vs v8.createWasmJitPool (in-instance Wasm JIT pool).
//
// Models kwemu's exact A64 Wasm block shapes (0.5 KiB, 1.3 KiB median, 4 KiB,
// 16 KiB), 2,000-block churn (cold startup like npm/claude), cross-slot
// return_call_indirect chaining (CAP_CHAIN), and hot loop execution.

import v8 from 'node:v8';
import { performance } from 'node:perf_hooks';

function uleb(n) {
  const out = [];
  let v = BigInt(n);
  do {
    let b = Number(v & 0x7fn);
    v >>= 7n;
    if (v !== 0n) b |= 0x80;
    out.push(b);
  } while (v !== 0n);
  return out;
}

function sleb(n) {
  const out = [];
  let v = BigInt(n);
  while (true) {
    const b = Number(v & 0x7fn);
    v >>= 7n;
    const done = (v === 0n && (b & 0x40) === 0) || (v === -1n && (b & 0x40) !== 0);
    out.push(done ? b : b | 0x80);
    if (done) break;
  }
  return out;
}

function section(id, body) {
  return [id, ...uleb(body.length), ...body];
}

// Generate a realistic kwemu-style block of ~targetBytes size:
//   - early return if param0 == 0 (exact jit.ts warm-call guard)
//   - ALU + memory64 load/store sequence across 8 register locals
//   - returns computed i64
function makeRealisticBlock(targetBytes, seed) {
  const types = [
    0x02,
    0x60, 0x04, 0x7e, 0x7e, 0x7e, 0x7e, 0x01, 0x7e,
    0x60, 0x03, 0x7e, 0x7e, 0x7e, 0x01, 0x7e,
  ];
  const impSec = [
    0x02,
    0x03, 0x65, 0x6e, 0x76, 0x06, 0x6d, 0x65, 0x6d, 0x6f, 0x72, 0x79, 0x02, 0x04, 0x00,
    0x03, 0x65, 0x6e, 0x76, 0x05, 0x74, 0x61, 0x62, 0x6c, 0x65, 0x01, 0x70, 0x04, 0x00,
  ];
  const fnSec = [0x01, 0x00];
  const expSec = [0x01, 0x01, 0x66, 0x00, 0x00];

  // 8 i64 locals (indices 4..11)
  const ops = [
    // if (cpu == 0) return 0; (jit.ts warm-call guard)
    0x20, 0x00, 0x50, 0x04, 0x40, 0x42, 0x00, 0x0f, 0x0b,
    // init locals from params
    0x20, 0x00, 0x21, 0x04,
    0x20, 0x01, 0x21, 0x05,
    0x20, 0x02, 0x21, 0x06,
    0x20, 0x03, 0x21, 0x07,
  ];
  let s = seed >>> 0;
  // Each chunk is ~35 bytes of realistic ALU + memory load/store
  while (ops.length + 100 < targetBytes) {
    s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
    const r0 = 4 + (s & 3);
    const r1 = 4 + ((s >>> 2) & 3);
    const r2 = 8 + ((s >>> 4) & 3);
    const off = ((s >>> 8) & 0x7f) * 8;
    // r2 = (r0 + r1) ^ const; mem[off] = r2; r0 = mem[off] + 1
    ops.push(
      0x20, r0, 0x20, r1, 0x7c,
      0x42, ...sleb((s & 0xfff) + 1),
      0x85, // i64.xor
      0x21, r2, // local.set r2
      0x42, ...sleb(off),
      0x20, r2,
      0x37, 0x03, 0x00, // i64.store
      0x42, ...sleb(off),
      0x29, 0x03, 0x00, // i64.load
      0x42, 0x01, 0x7c,
      0x21, r0
    );
  }
  ops.push(0x20, 0x04, 0x20, 0x05, 0x7c, 0x0b);

  const fn0 = [0x01, 0x08, 0x7e, ...ops];
  const codeSec = [0x01, ...uleb(fn0.length), ...fn0];

  return new Uint8Array([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...section(0x01, types),
    ...section(0x02, impSec),
    ...section(0x03, fnSec),
    ...section(0x07, expSec),
    ...section(0x0a, codeSec),
  ]);
}

function makeChainBlock(nextSlot, isTerminal) {
  const types = [
    0x02,
    0x60, 0x04, 0x7e, 0x7e, 0x7e, 0x7e, 0x01, 0x7e,
    0x60, 0x03, 0x7e, 0x7e, 0x7e, 0x01, 0x7e,
  ];
  const impSec = [
    0x02,
    0x03, 0x65, 0x6e, 0x76, 0x06, 0x6d, 0x65, 0x6d, 0x6f, 0x72, 0x79, 0x02, 0x04, 0x00,
    0x03, 0x65, 0x6e, 0x76, 0x05, 0x74, 0x61, 0x62, 0x6c, 0x65, 0x01, 0x70, 0x04, 0x00,
  ];
  const fnSec = [0x01, 0x00];
  const expSec = [0x01, 0x01, 0x66, 0x00, 0x00];
  // (count, acc, _, _) -> if count == 0 return acc; else return_call_indirect nextSlot(count-1, acc+1, 0, 0)
  const ops = [
    0x20, 0x00, 0x50,
    0x04, 0x40,
    0x20, 0x01, 0x0f,
    0x0b,
    0x20, 0x00, 0x42, 0x01, 0x7d, // count - 1
    0x20, 0x01, 0x42, 0x01, 0x7c, // acc + 1
    0x42, 0x00,
    0x42, 0x00,
    0x42, ...sleb(nextSlot),
    0x13, 0x00, 0x00, // return_call_indirect type 0 table 0
    0x0b,
  ];
  const fn0 = [0x00, ...ops];
  return new Uint8Array([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...section(0x01, types),
    ...section(0x02, impSec),
    ...section(0x03, fnSec),
    ...section(0x07, expSec),
    ...section(0x0a, [0x01, ...uleb(fn0.length), ...fn0]),
  ]);
}

function makeHarness() {
  const types = [
    0x02,
    0x60, 0x04, 0x7e, 0x7e, 0x7e, 0x7e, 0x01, 0x7e,
    0x60, 0x05, 0x7e, 0x7e, 0x7e, 0x7e, 0x7e, 0x01, 0x7e,
  ];
  const impSec = [
    0x02,
    0x03, 0x65, 0x6e, 0x76, 0x06, 0x6d, 0x65, 0x6d, 0x6f, 0x72, 0x79, 0x02, 0x04, 0x00,
    0x03, 0x65, 0x6e, 0x76, 0x05, 0x74, 0x61, 0x62, 0x6c, 0x65, 0x01, 0x70, 0x04, 0x00,
  ];
  const fnSec = [0x02, 0x00, 0x01];
  const expSec = [
    0x02,
    0x04, ...[...'stub'].map((c) => c.charCodeAt(0)), 0x00, 0x00,
    0x08, ...[...'callSlot'].map((c) => c.charCodeAt(0)), 0x00, 0x01,
  ];
  const f0 = [0x00, 0x42, 0x00, 0x0b];
  const f1 = [
    0x00,
    0x20, 0x01, 0x20, 0x02, 0x20, 0x03, 0x20, 0x04, 0x20, 0x00,
    0x11, 0x00, 0x00,
    0x0b,
  ];
  return new Uint8Array([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...section(0x01, types),
    ...section(0x02, impSec),
    ...section(0x03, fnSec),
    ...section(0x07, expSec),
    ...section(0x0a, [0x02, ...uleb(f0.length), ...f0, ...uleb(f1.length), ...f1]),
  ]);
}

function median(arr) {
  const s = [...arr].sort((a, b) => a - b);
  return s[Math.floor(s.length / 2)];
}

const results = { compileBySize: [], churn: {}, chain: {} };

// ---------- Bench 1: Per-block compile + install latency across block sizes (UNIQUE blocks!) ----------
console.log('=== Bench 1: Per-block compile + install latency (unique blocks, no cache hits) ===');
let globalSeed = 1;
for (const size of [512, 1300, 4096, 16384]) {
  const count = size <= 4096 ? 300 : 100;
  const rounds = 3;
  // Pre-generate distinct blocks for EVERY (path, round, i) so V8 NativeModuleCache
  // NEVER returns a cached NativeModule from a prior round!
  const makeBatch = () =>
    Array.from({ length: count }, () => makeRealisticBlock(size, globalSeed++));
  const warmupBlocks = Array.from({ length: 16 }, () => makeRealisticBlock(size, globalSeed++));
  const actualBytes = warmupBlocks[0].length;

  const memory = new WebAssembly.Memory({ initial: 4n, maximum: 64n, address: 'i64' });
  const table = new WebAssembly.Table({ initial: 512n, maximum: 512n, element: 'anyfunc', address: 'i64' });
  const imports = { env: { memory, table } };
  const harness = new WebAssembly.Instance(new WebAssembly.Module(makeHarness()), imports).exports;
  for (let i = 0; i < 512; i++) table.set(BigInt(i), harness.stub);

  // Warm up both paths
  for (let i = 0; i < 16; i++) {
    const f = new WebAssembly.Instance(new WebAssembly.Module(warmupBlocks[i]), imports).exports.f;
    f(0n, 0n, 0n, 0n);
    table.set(BigInt(i), f);
  }
  for (let i = 0; i < 16; i++) table.set(BigInt(i), harness.stub);
  const pool = v8.createWasmJitPool(memory, table, { maxSlots: 512 });
  for (let i = 0; i < 16; i++) pool.compileIntoSlot(i, warmupBlocks[i]);
  for (let i = 0; i < 16; i++) pool.freeSlot(i);

  // Stock V8 (new Module + new Instance + warm call + table.set) on UNIQUE blocks
  const stockRuns = [];
  for (let r = 0; r < rounds; r++) {
    const batch = makeBatch();
    const t0 = performance.now();
    for (let i = 0; i < count; i++) {
      const f = new WebAssembly.Instance(new WebAssembly.Module(batch[i]), imports).exports.f;
      f(0n, 0n, 0n, 0n);
      table.set(BigInt(i), f);
    }
    const elapsedUs = (performance.now() - t0) * 1000;
    stockRuns.push(elapsedUs / count);
    for (let i = 0; i < count; i++) table.set(BigInt(i), harness.stub);
  }

  // WasmJitPool (fresh slot install) on UNIQUE blocks
  const poolFreshRuns = [];
  for (let r = 0; r < rounds; r++) {
    const batch = makeBatch();
    const t0 = performance.now();
    for (let i = 0; i < count; i++) {
      if (!pool.compileIntoSlot(i, batch[i])) throw new Error('compileIntoSlot failed');
    }
    const elapsedUs = (performance.now() - t0) * 1000;
    poolFreshRuns.push(elapsedUs / count);
    for (let i = 0; i < count; i++) pool.freeSlot(i);
  }

  // WasmJitPool (in-place overwrite) on UNIQUE blocks
  {
    const initBatch = makeBatch();
    for (let i = 0; i < count; i++) pool.compileIntoSlot(i, initBatch[i]);
  }
  const poolOverwriteRuns = [];
  for (let r = 0; r < rounds; r++) {
    const batch = makeBatch();
    const t0 = performance.now();
    for (let i = 0; i < count; i++) {
      if (!pool.compileIntoSlot(i, batch[i])) throw new Error('compileIntoSlot failed');
    }
    const elapsedUs = (performance.now() - t0) * 1000;
    poolOverwriteRuns.push(elapsedUs / count);
  }

  pool.destroy();
  const stockUs = median(stockRuns);
  const poolFreshUs = median(poolFreshRuns);
  const poolOverwriteUs = median(poolOverwriteRuns);
  results.compileBySize.push({
    sizeBytes: actualBytes,
    stockUs,
    poolFreshUs,
    poolOverwriteUs,
    speedupFresh: stockUs / poolFreshUs,
    speedupOverwrite: stockUs / poolOverwriteUs,
  });
  console.log(
    `  size=${String(actualBytes).padStart(5)}B | stock=${stockUs.toFixed(1).padStart(6)} us | ` +
    `pool(fresh)=${poolFreshUs.toFixed(1).padStart(5)} us (${(stockUs / poolFreshUs).toFixed(2)}x) | ` +
    `pool(overwrite)=${poolOverwriteUs.toFixed(1).padStart(5)} us (${(stockUs / poolOverwriteUs).toFixed(2)}x)`
  );
}

// ---------- Bench 2: 2,000-block churn (cold startup simulation) ----------
console.log('\n=== Bench 2: 2,000-block compile + execute + evict churn (1.3 KiB blocks) ===');
{
  const TOTAL = 2000;
  const SLOTS = 256;
  const blocks = Array.from({ length: TOTAL }, (_, i) => makeRealisticBlock(1300, i + 100));

  // Stock
  {
    const memory = new WebAssembly.Memory({ initial: 4n, maximum: 64n, address: 'i64' });
    const table = new WebAssembly.Table({ initial: BigInt(SLOTS), maximum: BigInt(SLOTS), element: 'anyfunc', address: 'i64' });
    const imports = { env: { memory, table } };
    const harness = new WebAssembly.Instance(new WebAssembly.Module(makeHarness()), imports).exports;
    for (let i = 0; i < SLOTS; i++) table.set(BigInt(i), harness.stub);

    const rss0 = process.memoryUsage().rss;
    const t0 = performance.now();
    let checksum = 0n;
    for (let i = 0; i < TOTAL; i++) {
      const slot = i % SLOTS;
      if (i >= SLOTS) table.set(BigInt(slot), harness.stub);
      const f = new WebAssembly.Instance(new WebAssembly.Module(blocks[i]), imports).exports.f;
      f(0n, 0n, 0n, 0n);
      table.set(BigInt(slot), f);
      checksum ^= harness.callSlot(BigInt(slot), 1n, 2n, 3n, 4n);
    }
    const ms = performance.now() - t0;
    const rssDeltaMiB = (process.memoryUsage().rss - rss0) / (1024 * 1024);
    results.churn.stockMs = ms;
    results.churn.stockRssMiB = rssDeltaMiB;
    console.log(`  stock: ${ms.toFixed(1)} ms (${((ms * 1000) / TOTAL).toFixed(1)} us/blk) rssDelta=${rssDeltaMiB.toFixed(1)} MiB checksum=${checksum}`);
  }

  // WasmJitPool
  {
    const memory = new WebAssembly.Memory({ initial: 4n, maximum: 64n, address: 'i64' });
    const table = new WebAssembly.Table({ initial: BigInt(SLOTS), maximum: BigInt(SLOTS), element: 'anyfunc', address: 'i64' });
    const imports = { env: { memory, table } };
    const harness = new WebAssembly.Instance(new WebAssembly.Module(makeHarness()), imports).exports;
    for (let i = 0; i < SLOTS; i++) table.set(BigInt(i), harness.stub);
    const pool = v8.createWasmJitPool(memory, table, { maxSlots: SLOTS });

    const rss0 = process.memoryUsage().rss;
    const t0 = performance.now();
    let checksum = 0n;
    for (let i = 0; i < TOTAL; i++) {
      const slot = i % SLOTS;
      if (i >= SLOTS) pool.freeSlot(slot);
      pool.compileIntoSlot(slot, blocks[i]);
      checksum ^= harness.callSlot(BigInt(slot), 1n, 2n, 3n, 4n);
    }
    const ms = performance.now() - t0;
    const rssDeltaMiB = (process.memoryUsage().rss - rss0) / (1024 * 1024);
    const stats = pool.stats();
    pool.destroy();
    results.churn.poolMs = ms;
    results.churn.poolRssMiB = rssDeltaMiB;
    results.churn.speedup = results.churn.stockMs / ms;
    console.log(
      `  pool : ${ms.toFixed(1)} ms (${((ms * 1000) / TOTAL).toFixed(1)} us/blk) ` +
      `speedup=${(results.churn.stockMs / ms).toFixed(1)}x rssDelta=${rssDeltaMiB.toFixed(1)} MiB ` +
      `codeSpace=${(stats.codeBytes / 1024).toFixed(0)} KiB checksum=${checksum}`
    );
  }
}

// ---------- Bench 3: Cross-slot return_call_indirect chain (CAP_CHAIN) ----------
console.log('\n=== Bench 3: Cross-slot return_call_indirect chain (16-slot ring, 2M hops) ===');
{
  const RING = 16;
  const HOPS = 2_000_000n;
  const chainMods = Array.from({ length: RING }, (_, i) => makeChainBlock((i + 1) % RING, false));

  // Stock: 16 separate instances
  const runChain = (usePool) => {
    const memory = new WebAssembly.Memory({ initial: 2n, maximum: 16n, address: 'i64' });
    const table = new WebAssembly.Table({ initial: 32n, maximum: 32n, element: 'anyfunc', address: 'i64' });
    const imports = { env: { memory, table } };
    const harness = new WebAssembly.Instance(new WebAssembly.Module(makeHarness()), imports).exports;
    let pool = null;
    if (usePool) {
      pool = v8.createWasmJitPool(memory, table, { maxSlots: 32 });
      for (let i = 0; i < RING; i++) pool.compileIntoSlot(i, chainMods[i]);
    } else {
      for (let i = 0; i < RING; i++) {
        table.set(BigInt(i), new WebAssembly.Instance(new WebAssembly.Module(chainMods[i]), imports).exports.f);
      }
    }
    // Warm up to let TurboFan tier up all 16 ring blocks
    for (let w = 0; w < 5; w++) harness.callSlot(0n, 500_000n, 0n, 0n, 0n);
    const runs = [];
    for (let r = 0; r < 5; r++) {
      const t0 = performance.now();
      const res = harness.callSlot(0n, HOPS, 0n, 0n, 0n);
      const nsPerHop = ((performance.now() - t0) * 1e6) / Number(HOPS);
      if (res !== HOPS) throw new Error(`bad chain result ${res}`);
      runs.push(nsPerHop);
    }
    const tierUps = pool ? pool.stats().tierUps : null;
    if (pool) pool.destroy();
    return { nsPerHop: median(runs), tierUps };
  };

  const stockChain = runChain(false);
  const poolChain = runChain(true);
  results.chain = {
    stockNsPerHop: stockChain.nsPerHop,
    poolNsPerHop: poolChain.nsPerHop,
    speedup: stockChain.nsPerHop / poolChain.nsPerHop,
    poolTierUps: poolChain.tierUps,
  };
  console.log(
    `  stock (16 instances): ${stockChain.nsPerHop.toFixed(2)} ns/hop | ` +
    `pool (1 instance, tierUps=${poolChain.tierUps}): ${poolChain.nsPerHop.toFixed(2)} ns/hop ` +
    `(${(stockChain.nsPerHop / poolChain.nsPerHop).toFixed(2)}x)`
  );
}

// ---------- Bench 4: Warm LRU code cache re-install (evict + re-install, 1.3 KiB blocks) ----------
console.log('\n=== Bench 4: Warm LRU code cache re-install (512 blocks evicted & re-installed) ===');
{
  const N = 512;
  const blocks = Array.from({ length: N }, (_, i) => makeRealisticBlock(1300, 90000 + i));
  const memory = new WebAssembly.Memory({ initial: 4n, maximum: 64n, address: 'i64' });
  const table = new WebAssembly.Table({ initial: 512n, maximum: 512n, element: 'anyfunc', address: 'i64' });
  const imports = { env: { memory, table } };
  const harness = new WebAssembly.Instance(new WebAssembly.Module(makeHarness()), imports).exports;
  for (let i = 0; i < N; i++) table.set(BigInt(i), harness.stub);

  const pool = v8.createWasmJitPool(memory, table, { maxSlots: N, cacheSlots: N });
  // Prime cache
  for (let i = 0; i < N; i++) pool.compileIntoSlot(i, blocks[i]);
  for (let i = 0; i < N; i++) pool.freeSlot(i);

  const hitRuns = [];
  for (let r = 0; r < 5; r++) {
    const t0 = performance.now();
    for (let i = 0; i < N; i++) pool.compileIntoSlot(i, blocks[i]);
    hitRuns.push(((performance.now() - t0) * 1000) / N);
    for (let i = 0; i < N; i++) pool.freeSlot(i);
  }
  const hitUs = median(hitRuns);
  const coldEntry = results.compileBySize.find((x) => x.sizeBytes > 1000 && x.sizeBytes < 2000);
  if (!coldEntry) throw new Error('missing 1.3 KiB cold baseline in Bench 1');
  const coldUs = coldEntry.stockUs;
  results.warmCache = {
    hitUs,
    stockColdUs: coldUs,
    speedupVsStock: coldUs / hitUs,
    cacheHits: pool.stats().cacheHits,
  };
  pool.destroy();
  console.log(
    `  warm cache hit: ${hitUs.toFixed(2)} us/blk vs stock cold ${coldUs.toFixed(1)} us/blk (${(coldUs / hitUs).toFixed(1)}x faster!)`
  );
}

if (process.argv.includes('--json')) {
  console.log('\nJSON_RESULTS:' + JSON.stringify(results));
}
