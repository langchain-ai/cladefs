// SPDX-License-Identifier: BSD-3-Clause
// Copyright 2026 The cladefs Authors. All rights reserved.
//
// Comprehensive V8 memory64 DAX + `cladefs_node_dax` benchmark suite.
// Measures:
//   1. V8 memory64 microbenchmarks (RAM vs DAX hot loads/stores, bulk memory.copy/fill
//      in RAM & DAX, WP fault 1->2, rearmDirty 2->1)
//   2. End-to-end `CladefsDaxDisk` workloads over BOTH embedded daemon and external
//      `cladefsd` Unix socket (`serveVmSocket` + `connectDaemon`):
//      - Cold sequential 16 MiB fault-in (zero-copy arena mmap + missingFaults)
//      - Cold random 4 KiB fault-in (512 pages)
//      - Hot sequential 16 MiB DAX scan (i64.load + memory.copy)
//      - Sequential 4 MiB write + commit breakdown (write vs commit)
//      - Random 4 KiB write + commit (64 pages x 16 rounds)
//      - Full reclaim() + cold re-fault
//      - Full-page & sub-page unmap() discard
//
// Usage:
//   $NODE crates/cladefs_node_dax/test/bench-dax.mjs [--json] [--mode both|v8|disk]

import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { performance } from 'node:perf_hooks';
import v8 from 'node:v8';

import {
  CladefsDaxDisk,
  DAX_DEFAULT_BASE,
  DAX_PAGE_SIZE,
  connectDaemon,
  disconnectDaemon,
  hostPageSize,
  serveVmSocket,
  startDaemon,
  stopDaemon,
} from '../index.mjs';

const argv = process.argv.slice(2);
const jsonOut = argv.includes('--json');
let mode = 'both';
for (let i = 0; i < argv.length; i++) {
  if (argv[i] === '--mode' && argv[i + 1]) {
    mode = argv[++i];
  } else if (argv[i].startsWith('--mode=')) {
    mode = argv[i].slice('--mode='.length);
  }
}
if (!['both', 'v8', 'disk'].includes(mode)) {
  throw new Error(`invalid --mode ${mode} (expected both|v8|disk)`);
}
const runV8 = mode === 'both' || mode === 'v8';
const runDisk = mode === 'both' || mode === 'disk';

// --- Minimal memory64 Wasm module builder ---

function uleb(v) {
  const out = [];
  let x = BigInt(v);
  do {
    let b = Number(x & 0x7fn);
    x >>= 7n;
    if (x !== 0n) b |= 0x80;
    out.push(b);
  } while (x !== 0n);
  return out;
}
function sleb(v) {
  const out = [];
  let x = BigInt(v);
  while (true) {
    const b = Number(x & 0x7fn);
    x >>= 7n;
    if ((x === 0n && (b & 0x40) === 0) || (x === -1n && (b & 0x40) !== 0)) {
      out.push(b);
      break;
    }
    out.push(b | 0x80);
  }
  return out;
}
function str(s) {
  const b = Buffer.from(s);
  return [...uleb(b.length), ...b];
}
function sec(id, body) {
  return [id, ...uleb(body.length), ...body];
}
function vec(items) {
  const o = [...uleb(items.length)];
  for (const i of items) {
    if (typeof i === 'number') o.push(i);
    else o.push(...i);
  }
  return o;
}
function funcBody(locals, code) {
  const b = [...vec(locals), ...code, 0x0b];
  return [...uleb(b.length), ...b];
}

const I32 = 0x7f;
const I64 = 0x7e;

/**
 * Exports:
 *  - sum_loop(base: i64, count: i64, stride: i64) -> i64
 *  - write_loop(base: i64, count: i64, stride: i64) -> void
 *  - copy_const64_loop(dst: i64, src: i64, iters: i64) -> void   (constant 64B memory.copy)
 *  - fill_const64_loop(dst: i64, val: i32, iters: i64) -> void   (constant 64B memory.fill)
 *  - copy_chunk_loop(dst: i64, src: i64, chunk: i64, iters: i64) -> void  (variable memory.copy, advances src by chunk)
 *  - fill_chunk_loop(dst: i64, val: i32, chunk: i64, iters: i64) -> void  (variable memory.fill, advances dst by chunk)
 */
function buildBenchModule(minPages, maxPages, shared = false) {
  const types = [
    [0x60, ...vec([I64, I64, I64]), ...vec([I64])], // 0: sum_loop
    [0x60, ...vec([I64, I64, I64]), ...vec([])], // 1: write_loop
    [0x60, ...vec([I64, I64, I64]), ...vec([])], // 2: copy_const64_loop
    [0x60, ...vec([I64, I32, I64]), ...vec([])], // 3: fill_const64_loop
    [0x60, ...vec([I64, I64, I64, I64]), ...vec([])], // 4: copy_chunk_loop
    [0x60, ...vec([I64, I32, I64, I64]), ...vec([])], // 5: fill_chunk_loop
  ];
  const memFlags = shared ? 0x07 : 0x05; // has_max(1) | shared(2) | memory64(4)
  const imports = [
    [...str('env'), ...str('memory'), 0x02, memFlags, ...uleb(minPages), ...uleb(maxPages)],
  ];
  const exports = [
    [...str('sum_loop'), 0x00, 0],
    [...str('write_loop'), 0x00, 1],
    [...str('copy_const64_loop'), 0x00, 2],
    [...str('fill_const64_loop'), 0x00, 3],
    [...str('copy_chunk_loop'), 0x00, 4],
    [...str('fill_chunk_loop'), 0x00, 5],
  ];

  // 0: sum_loop(0: base, 1: count, 2: stride) -> i64; locals: (3: acc, 4: i, 5: ptr)
  const sumBody = funcBody(
    [[3, I64]],
    [
      0x20, 0, 0x21, 5,
      0x03, 0x40,
      0x20, 3,
      0x20, 5, 0x29, 0x03, 0x00, // i64.load align=8 offset=0
      0x7c, 0x21, 3,
      0x20, 5, 0x20, 2, 0x7c, 0x21, 5,
      0x20, 4, 0x42, 1, 0x7c, 0x22, 4,
      0x20, 1, 0x53,
      0x0d, 0,
      0x0b,
      0x20, 3,
    ]
  );

  // 1: write_loop(0: base, 1: count, 2: stride); locals: (3: i, 4: ptr)
  const writeBody = funcBody(
    [[2, I64]],
    [
      0x20, 0, 0x21, 4,
      0x03, 0x40,
      0x20, 4, 0x20, 3, 0x37, 0x03, 0x00, // i64.store align=8 offset=0
      0x20, 4, 0x20, 2, 0x7c, 0x21, 4,
      0x20, 3, 0x42, 1, 0x7c, 0x22, 3,
      0x20, 1, 0x53,
      0x0d, 0,
      0x0b,
    ]
  );

  // 2: copy_const64_loop(0: dst, 1: src, 2: iters); locals: (3: i)
  const copyConst64Body = funcBody(
    [[1, I64]],
    [
      0x03, 0x40,
      0x20, 0, 0x20, 1, 0x42, ...sleb(64), // dst, src, i64.const 64
      0xfc, 0x0a, 0x00, 0x00, // memory.copy 0 0
      0x20, 3, 0x42, 1, 0x7c, 0x22, 3,
      0x20, 2, 0x53,
      0x0d, 0,
      0x0b,
    ]
  );

  // 3: fill_const64_loop(0: dst, 1: val, 2: iters); locals: (3: i)
  const fillConst64Body = funcBody(
    [[1, I64]],
    [
      0x03, 0x40,
      0x20, 0, 0x20, 1, 0x42, ...sleb(64), // dst, val, i64.const 64
      0xfc, 0x0b, 0x00, // memory.fill 0
      0x20, 3, 0x42, 1, 0x7c, 0x22, 3,
      0x20, 2, 0x53,
      0x0d, 0,
      0x0b,
    ]
  );

  // 4: copy_chunk_loop(0: dst, 1: src, 2: chunk, 3: iters); locals: (4: i, 5: curSrc)
  const copyChunkBody = funcBody(
    [[2, I64]],
    [
      0x20, 1, 0x21, 5,
      0x03, 0x40,
      0x20, 0, 0x20, 5, 0x20, 2,
      0xfc, 0x0a, 0x00, 0x00, // memory.copy 0 0
      0x20, 5, 0x20, 2, 0x7c, 0x21, 5,
      0x20, 4, 0x42, 1, 0x7c, 0x22, 4,
      0x20, 3, 0x53,
      0x0d, 0,
      0x0b,
    ]
  );

  // 5: fill_chunk_loop(0: dst, 1: val, 2: chunk, 3: iters); locals: (4: i, 5: curDst)
  const fillChunkBody = funcBody(
    [[2, I64]],
    [
      0x20, 0, 0x21, 5,
      0x03, 0x40,
      0x20, 5, 0x20, 1, 0x20, 2,
      0xfc, 0x0b, 0x00, // memory.fill 0
      0x20, 5, 0x20, 2, 0x7c, 0x21, 5,
      0x20, 4, 0x42, 1, 0x7c, 0x22, 4,
      0x20, 3, 0x53,
      0x0d, 0,
      0x0b,
    ]
  );

  return new Uint8Array([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...sec(1, vec(types)),
    ...sec(2, vec(imports)),
    ...sec(3, vec([[0], [1], [2], [3], [4], [5]])),
    ...sec(7, vec(exports)),
    ...sec(10, vec([sumBody, writeBody, copyConst64Body, fillConst64Body, copyChunkBody, fillChunkBody])),
  ]);
}

function median(arr) {
  const s = [...arr].sort((a, b) => a - b);
  return s.length % 2 ? s[(s.length - 1) >> 1] : (s[s.length / 2 - 1] + s[s.length / 2]) / 2;
}

function measureOp(ops, fn, { warmup = 5, reps = 9 } = {}) {
  for (let i = 0; i < warmup; i++) fn();
  const ms = [];
  for (let r = 0; r < reps; r++) {
    const t0 = performance.now();
    fn();
    ms.push(performance.now() - t0);
  }
  const medMs = median(ms);
  return {
    medMs,
    minMs: Math.min(...ms),
    maxMs: Math.max(...ms),
    nsPerOp: (medMs * 1e6) / ops,
    mopsPerSec: ops / (medMs / 1000) / 1e6,
  };
}

function runV8Microbench(shared = false) {
  const WASM_PAGE = 65536;
  const RAM_BYTES = 16 * 1024 * 1024;
  const DAX_BYTES = 16 * 1024 * 1024;
  const TOTAL_BYTES = RAM_BYTES + DAX_BYTES;
  const TOTAL_PAGES = TOTAL_BYTES / WASM_PAGE;
  const NUM_DAX_PAGES = DAX_BYTES / DAX_PAGE_SIZE;

  const mem = new WebAssembly.Memory({
    initial: BigInt(TOTAL_PAGES),
    maximum: BigInt(TOTAL_PAGES),
    address: 'i64',
    shared,
  });
  const mod = new WebAssembly.Module(buildBenchModule(TOTAL_PAGES, TOTAL_PAGES, shared));
  const ex = new WebAssembly.Instance(mod, { env: { memory: mem } }).exports;

  const stateTable = new Uint8Array(NUM_DAX_PAGES);
  const dirtyList = new Uint32Array(NUM_DAX_PAGES);
  const N = 1_000_000n;
  const BULK_N = 500_000n;

  const out = {};
  out.ram_load_no_dax = measureOp(Number(N), () => ex.sum_loop(0n, N, 8n));
  out.ram_store_no_dax = measureOp(Number(N), () => ex.write_loop(0n, N, 8n));
  out.ram_memcpy64_no_dax = measureOp(Number(BULK_N), () => ex.copy_const64_loop(4096n, 0n, BULK_N));
  out.ram_memset64_no_dax = measureOp(Number(BULK_N), () => ex.fill_const64_loop(4096n, 0x5a, BULK_N));

  stateTable.fill(1);
  const dax = v8.attachWasmDax(mem, { ramLimit: RAM_BYTES, stateTable, dirtyList });

  out.ram_load_with_dax = measureOp(Number(N), () => ex.sum_loop(0n, N, 8n));
  out.ram_store_with_dax = measureOp(Number(N), () => ex.write_loop(0n, N, 8n));
  out.ram_memcpy64_with_dax = measureOp(Number(BULK_N), () => ex.copy_const64_loop(4096n, 0n, BULK_N));
  out.ram_memset64_with_dax = measureOp(Number(BULK_N), () => ex.fill_const64_loop(4096n, 0x5a, BULK_N));

  out.dax_load_hot = measureOp(Number(N), () => ex.sum_loop(BigInt(RAM_BYTES), N, 8n));
  out.dax_memcpy4k_hot = measureOp(
    NUM_DAX_PAGES,
    () => ex.copy_chunk_loop(0n, BigInt(RAM_BYTES), 4096n, BigInt(NUM_DAX_PAGES))
  );

  stateTable.fill(2);
  out.dax_store_hot = measureOp(Number(N), () => ex.write_loop(BigInt(RAM_BYTES), N, 8n));
  out.dax_memset4k_hot = measureOp(
    NUM_DAX_PAGES,
    () => ex.fill_chunk_loop(BigInt(RAM_BYTES), 0x33, 4096n, BigInt(NUM_DAX_PAGES))
  );

  // Separate WP fault (1 -> 2) and rearmDirty (2 -> 1)
  const wpMs = [];
  const rearmMs = [];
  for (let r = 0; r < 15; r++) {
    stateTable.fill(1);
    const t0 = performance.now();
    ex.write_loop(BigInt(RAM_BYTES), BigInt(NUM_DAX_PAGES), BigInt(DAX_PAGE_SIZE));
    const t1 = performance.now();
    const d = dax.rearmDirty();
    const t2 = performance.now();
    if (d.length !== NUM_DAX_PAGES) throw new Error(`expected ${NUM_DAX_PAGES}, got ${d.length}`);
    if (r >= 5) {
      wpMs.push(t1 - t0);
      rearmMs.push(t2 - t1);
    }
  }
  out.dax_wp_fault_per_4k = {
    medMs: median(wpMs),
    nsPerOp: (median(wpMs) * 1e6) / NUM_DAX_PAGES,
  };
  out.dax_rearm_per_4k = {
    medMs: median(rearmMs),
    nsPerOp: (median(rearmMs) * 1e6) / NUM_DAX_PAGES,
  };

  dax.detach();
  return out;
}

function runDiskBench(modeLabel, v1, socketPath, wasmMod) {
  const RAM_BYTES = 16 * 1024 * 1024;
  const PHYS_BASE = DAX_DEFAULT_BASE;
  const WINDOW_LEN = 128 * 1024 * 1024;
  const CAPACITY = 64 * 1024 * 1024;
  const TOTAL_BYTES = PHYS_BASE + WINDOW_LEN;
  const SEED_BYTES = 16 * 1024 * 1024; // 16 MiB populated data (4096 x 4 KiB pages)
  const SEED_PAGES = SEED_BYTES / DAX_PAGE_SIZE;

  const openFork = () => {
    const disk = CladefsDaxDisk.fork({
      from: v1,
      capacity: CAPACITY,
      windowLen: WINDOW_LEN,
      physBase: PHYS_BASE,
      socket: socketPath ?? undefined,
    });
    const memory = disk.createMemory(RAM_BYTES, TOTAL_BYTES, false);
    disk.attachMemory(memory, { ramBytes: RAM_BYTES, ramLimit: PHYS_BASE, physBase: PHYS_BASE, windowLen: WINDOW_LEN, totalBytes: TOTAL_BYTES });
    const ex = new WebAssembly.Instance(wasmMod, { env: { memory } }).exports;
    return { disk, memory, ex };
  };

  const results = {};

  // 1. Cold sequential 16 MiB fault-in (touching 1 i64 per 4 KiB page)
  {
    const times = [];
    let lastStats = null;
    for (let r = 0; r < 5; r++) {
      const { disk, ex } = openFork();
      const t0 = performance.now();
      ex.sum_loop(BigInt(PHYS_BASE), BigInt(SEED_PAGES), BigInt(DAX_PAGE_SIZE));
      times.push(performance.now() - t0);
      lastStats = disk.stats();
      disk.close({ commit: false });
    }
    const medMs = median(times);
    results.cold_seq_16m_fault = {
      medMs,
      mibPerSec: (SEED_BYTES / (1024 * 1024)) / (medMs / 1000),
      missingFaults: lastStats.missingFaults,
      arenaMmapPages: lastStats.arenaMmapPages,
      readCopyPages: lastStats.readCopyPages,
    };
  }

  // 2. Cold random 4 KiB fault-in (512 deterministic pseudo-random pages across 16 MiB)
  {
    const RAND_PAGES = 512;
    const offsets = [];
    let x = 0x12345678;
    for (let i = 0; i < RAND_PAGES; i++) {
      x = (Math.imul(x, 1664525) + 1013904223) >>> 0;
      offsets.push(BigInt(PHYS_BASE + (x % SEED_PAGES) * DAX_PAGE_SIZE));
    }
    const times = [];
    let lastStats = null;
    for (let r = 0; r < 5; r++) {
      const { disk, ex } = openFork();
      const t0 = performance.now();
      let acc = 0n;
      for (let i = 0; i < RAND_PAGES; i++) {
        acc += ex.sum_loop(offsets[i], 1n, 8n);
      }
      times.push(performance.now() - t0);
      lastStats = disk.stats();
      disk.close({ commit: false });
      if (acc === -1n) console.error('unreachable');
    }
    const medMs = median(times);
    results.cold_rand_512p_fault = {
      medMs,
      usPerPage: (medMs * 1000) / RAND_PAGES,
      missingFaults: lastStats.missingFaults,
      arenaMmapPages: lastStats.arenaMmapPages,
    };
  }

  // 3. Hot sequential 16 MiB DAX scan (i64.load + memory.copy 4K) & Reclaim + Re-fault
  {
    const { disk, ex } = openFork();
    // Warm all 16 MiB
    ex.sum_loop(BigInt(PHYS_BASE), BigInt(SEED_PAGES), BigInt(DAX_PAGE_SIZE));

    const scanWords = SEED_BYTES / 8;
    const hotLoad = measureOp(scanWords, () => ex.sum_loop(BigInt(PHYS_BASE), BigInt(scanWords), 8n), { warmup: 2, reps: 5 });
    results.hot_seq_16m_i64load = {
      medMs: hotLoad.medMs,
      mibPerSec: (SEED_BYTES / (1024 * 1024)) / (hotLoad.medMs / 1000),
      nsPerOp: hotLoad.nsPerOp,
    };

    const hotCopy = measureOp(
      SEED_PAGES,
      () => ex.copy_chunk_loop(0n, BigInt(PHYS_BASE), 4096n, BigInt(SEED_PAGES)),
      { warmup: 2, reps: 5 }
    );
    results.hot_seq_16m_memcpy4k = {
      medMs: hotCopy.medMs,
      mibPerSec: (SEED_BYTES / (1024 * 1024)) / (hotCopy.medMs / 1000),
    };

    // Reclaim + re-fault 16 MiB
    const reclaimMs = [];
    const refaultMs = [];
    for (let r = 0; r < 5; r++) {
      const t0 = performance.now();
      const rec = disk.reclaim();
      const t1 = performance.now();
      ex.sum_loop(BigInt(PHYS_BASE), BigInt(SEED_PAGES), BigInt(DAX_PAGE_SIZE));
      const t2 = performance.now();
      if (rec < SEED_PAGES) throw new Error(`expected reclaim >= ${SEED_PAGES}, got ${rec}`);
      reclaimMs.push(t1 - t0);
      refaultMs.push(t2 - t1);
    }
    results.reclaim_16m = { medMs: median(reclaimMs) };
    results.refault_16m = {
      medMs: median(refaultMs),
      mibPerSec: (SEED_BYTES / (1024 * 1024)) / (median(refaultMs) / 1000),
    };

    disk.close({ commit: false });
  }

  // 4. Bulk sequential 4 MiB write + commit breakdown (1024 dirty 4 KiB pages)
  {
    const WRITE_BYTES = 4 * 1024 * 1024;
    const WRITE_PAGES = WRITE_BYTES / DAX_PAGE_SIZE;
    const writeMs = [];
    const commitMs = [];
    for (let r = 0; r < 5; r++) {
      const { disk, ex } = openFork();
      // Pre-fault the 4 MiB so we isolate write+WP+commit
      ex.sum_loop(BigInt(PHYS_BASE), BigInt(WRITE_PAGES), BigInt(DAX_PAGE_SIZE));
      const t0 = performance.now();
      ex.fill_chunk_loop(BigInt(PHYS_BASE), 0x42 + r, 4096n, BigInt(WRITE_PAGES));
      const t1 = performance.now();
      const n = disk.commit();
      const t2 = performance.now();
      if (n !== WRITE_PAGES) throw new Error(`expected ${WRITE_PAGES} dirty pages, got ${n}`);
      writeMs.push(t1 - t0);
      commitMs.push(t2 - t1);
      disk.close({ commit: false });
    }
    results.seq_write_4m = {
      writeMedMs: median(writeMs),
      commitMedMs: median(commitMs),
      commitMibPerSec: (WRITE_BYTES / (1024 * 1024)) / (median(commitMs) / 1000),
    };
  }

  // 5. Random 4 KiB write + commit (64 pages per commit x 16 rounds)
  {
    const { disk, ex } = openFork();
    ex.sum_loop(BigInt(PHYS_BASE), BigInt(SEED_PAGES), BigInt(DAX_PAGE_SIZE));
    const BATCH = 64;
    const ROUNDS = 16;
    let x = 0x9e3779b9;
    const writeMs = [];
    const commitMs = [];
    for (let r = 0; r < ROUNDS; r++) {
      const pages = new Set();
      while (pages.size < BATCH) {
        x = (Math.imul(x, 1664525) + 1013904223) >>> 0;
        pages.add(x % SEED_PAGES);
      }
      const t0 = performance.now();
      for (const p of pages) {
        ex.write_loop(BigInt(PHYS_BASE + p * DAX_PAGE_SIZE), 1n, 8n);
      }
      const t1 = performance.now();
      const n = disk.commit();
      const t2 = performance.now();
      if (n !== BATCH) throw new Error(`expected ${BATCH} dirty pages, got ${n}`);
      if (r >= 2) {
        writeMs.push(t1 - t0);
        commitMs.push(t2 - t1);
      }
    }
    results.rand_write_64p_commit = {
      writeMedMs: median(writeMs),
      commitMedMs: median(commitMs),
      usPerPageCommit: (median(commitMs) * 1000) / BATCH,
    };
    disk.close({ commit: false });
  }

  // 6. Unmap / discard (1 MiB full-page + 4 KiB partial)
  {
    const { disk, ex } = openFork();
    ex.sum_loop(BigInt(PHYS_BASE), BigInt(SEED_PAGES), BigInt(DAX_PAGE_SIZE));
    const fullMs = [];
    const partialMs = [];
    for (let r = 0; r < 8; r++) {
      const off = r * 1024 * 1024;
      const t0 = performance.now();
      disk.unmap(off, 1024 * 1024);
      fullMs.push(performance.now() - t0);
    }
    for (let r = 0; r < 16; r++) {
      const off = 8 * 1024 * 1024 + r * 65536;
      const t0 = performance.now();
      disk.unmap(off, 4096);
      partialMs.push(performance.now() - t0);
    }
    results.unmap_1m_full = { medMs: median(fullMs) };
    results.unmap_4k = {
      medMs: median(partialMs),
      partialHostPage: hostPageSize() > DAX_PAGE_SIZE,
    };
    disk.close({ commit: false });
  }

  return { mode: modeLabel, results };
}

async function main() {
  const report = {
    platform: `${process.platform}/${process.arch}`,
    hostPageSize: hostPageSize(),
  };
  if (runV8) {
    report.v8Unshared = runV8Microbench(false);
    report.v8Shared = runV8Microbench(true);
  }

  if (runDisk) {
    const workDir = mkdtempSync(join(tmpdir(), 'cladefs-dax-bench-'));
    try {
      startDaemon({
        dir: workDir,
        memoryBytes: 512 * 1024 * 1024,
        diskHeadroomBytes: 1 * 1024 * 1024,
      });
      const sockPath = join(workDir, 'cladefsd.sock');
      serveVmSocket(sockPath);

      // Seed a 32 MiB disk with 16 MiB of aligned data (8 x 2 MiB extents) and mint v1
      const baseDisk = CladefsDaxDisk.create({
        diskSize: 32 * 1024 * 1024,
        capacity: 64 * 1024 * 1024,
        windowLen: 128 * 1024 * 1024,
        physBase: DAX_DEFAULT_BASE,
      });
      const chunk = Buffer.alloc(2 * 1024 * 1024);
      for (let off = 0; off < 16 * 1024 * 1024; off += chunk.length) {
        for (let p = 0; p < chunk.length; p += DAX_PAGE_SIZE) {
          chunk.writeBigUInt64LE(0xda7a_0000_0000_0000n + BigInt(off + p), p);
        }
        baseDisk.write(off, chunk);
      }
      baseDisk.commit();
      const v1 = baseDisk.makeVersion();
      baseDisk.close();

      const totalPages = (DAX_DEFAULT_BASE + 128 * 1024 * 1024) / 65536;
      const ramPages = (16 * 1024 * 1024) / 65536;
      const wasmMod = new WebAssembly.Module(buildBenchModule(ramPages, totalPages, false));

      report.diskEmbedded = runDiskBench('embedded', v1, null, wasmMod);
      connectDaemon({ socket: sockPath });
      report.diskExternal = runDiskBench('external', v1, sockPath, wasmMod);
      disconnectDaemon();

      stopDaemon();
    } finally {
      rmSync(workDir, { recursive: true, force: true });
    }
  }

  if (jsonOut) {
    console.log(JSON.stringify(report, null, 2));
    return;
  }

  console.log(`=== DAX Benchmark (${report.platform}, hostPageSize=${report.hostPageSize}) ===\n`);
  if (runV8) {
    for (const [label, v] of [
      ['V8 memory64 (unshared)', report.v8Unshared],
      ['V8 memory64 (shared)', report.v8Shared],
    ]) {
      console.log(`-- ${label} --`);
      for (const [k, m] of Object.entries(v)) {
        const rate = m.mopsPerSec ? `  (${m.mopsPerSec.toFixed(1)} M ops/s)` : '';
        console.log(`  ${k.padEnd(28)} ${m.nsPerOp.toFixed(2).padStart(8)} ns/op  [med ${m.medMs.toFixed(2)} ms]${rate}`);
      }
      console.log('');
    }
  }
  if (runDisk) {
    for (const d of [report.diskEmbedded, report.diskExternal]) {
    console.log(`-- CladefsDaxDisk (${d.mode}) --`);
    const r = d.results;
    console.log(
      `  cold_seq_16m_fault           ${r.cold_seq_16m_fault.medMs.toFixed(2).padStart(8)} ms  (${r.cold_seq_16m_fault.mibPerSec.toFixed(0)} MiB/s, faults=${r.cold_seq_16m_fault.missingFaults}, arenaPages=${r.cold_seq_16m_fault.arenaMmapPages})`
    );
    console.log(
      `  cold_rand_512p_fault         ${r.cold_rand_512p_fault.medMs.toFixed(2).padStart(8)} ms  (${r.cold_rand_512p_fault.usPerPage.toFixed(1)} us/page, faults=${r.cold_rand_512p_fault.missingFaults})`
    );
    console.log(
      `  hot_seq_16m_i64load          ${r.hot_seq_16m_i64load.medMs.toFixed(2).padStart(8)} ms  (${r.hot_seq_16m_i64load.mibPerSec.toFixed(0)} MiB/s, ${r.hot_seq_16m_i64load.nsPerOp.toFixed(2)} ns/load)`
    );
    console.log(
      `  hot_seq_16m_memcpy4k         ${r.hot_seq_16m_memcpy4k.medMs.toFixed(2).padStart(8)} ms  (${r.hot_seq_16m_memcpy4k.mibPerSec.toFixed(0)} MiB/s)`
    );
    console.log(
      `  seq_write_4m + commit        write=${r.seq_write_4m.writeMedMs.toFixed(2)} ms, commit=${r.seq_write_4m.commitMedMs.toFixed(2)} ms (${r.seq_write_4m.commitMibPerSec.toFixed(0)} MiB/s)`
    );
    console.log(
      `  rand_write_64p + commit      write=${r.rand_write_64p_commit.writeMedMs.toFixed(2)} ms, commit=${r.rand_write_64p_commit.commitMedMs.toFixed(2)} ms (${r.rand_write_64p_commit.usPerPageCommit.toFixed(1)} us/page)`
    );
    console.log(
      `  reclaim_16m + refault_16m    reclaim=${r.reclaim_16m.medMs.toFixed(2)} ms, refault=${r.refault_16m.medMs.toFixed(2)} ms (${r.refault_16m.mibPerSec.toFixed(0)} MiB/s)`
    );
      const label4k = r.unmap_4k.partialHostPage ? '4K partial' : '4K single';
      console.log(
        `  unmap (1M full / ${label4k})`.padEnd(31) +
          `full=${r.unmap_1m_full.medMs.toFixed(3)} ms, 4k=${r.unmap_4k.medMs.toFixed(3)} ms`
      );
    console.log('');
    }
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
