// Comprehensive correctness, safety, DAX, GC, and SMP test suite for
// v8.createWasmJitPool (in-instance Wasm JIT slot pool).
//
// Run with patched Node:
//   node test-wasm-jit-pool.mjs
//   node --expose-gc --verify-heap --stress-compaction test-wasm-jit-pool.mjs
//   node --no-liftoff test-wasm-jit-pool.mjs

import assert from 'node:assert/strict';
import v8 from 'node:v8';
import { Worker, isMainThread, workerData, parentPort } from 'node:worker_threads';
import { fileURLToPath } from 'node:url';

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

// Build a kwemu-shaped single-function Wasm module:
//   type 0: (i64, i64, i64, i64) -> i64
//   type 1: (i64, i64, i64) -> i64
//   imports: env.memory (mem64, optional shared), optional env.table (table64)
//   export: "f" -> func 0
function buildKwemuBlock({
  shared = false,
  memMaxPages = 256,
  withTable = true,
  twoTypes = true,
  locals = [],
  bodyOps,
  extraFunc = false,
  extraGlobal = false,
  wrongImportName = false,
}) {
  const types = twoTypes
    ? [
        0x02,
        0x60, 0x04, 0x7e, 0x7e, 0x7e, 0x7e, 0x01, 0x7e,
        0x60, 0x03, 0x7e, 0x7e, 0x7e, 0x01, 0x7e,
      ]
    : [0x01, 0x60, 0x04, 0x7e, 0x7e, 0x7e, 0x7e, 0x01, 0x7e];

  const memName = wrongImportName ? 'mem' : 'memory';
  const memNameBytes = [...memName].map((c) => c.charCodeAt(0));
  const memLimits = shared
    ? [0x07, ...uleb(0), ...uleb(memMaxPages)]
    : [0x04, ...uleb(0)];
  const impMem = [
    0x03, 0x65, 0x6e, 0x76, // "env"
    memNameBytes.length, ...memNameBytes,
    0x02, ...memLimits,
  ];
  const impTab = [
    0x03, 0x65, 0x6e, 0x76, // "env"
    0x05, 0x74, 0x61, 0x62, 0x6c, 0x65, // "table"
    0x01, 0x70, 0x04, ...uleb(0),
  ];
  const impCount = withTable ? 2 : 1;
  const impSec = [impCount, ...impMem, ...(withTable ? impTab : [])];

  const fnTypes = extraFunc ? [0x02, 0x00, 0x00] : [0x01, 0x00];
  const globalSec = extraGlobal ? section(0x06, [0x01, 0x7f, 0x01, 0x41, 0x00, 0x0b]) : [];
  const exportSec = section(0x07, [0x01, 0x01, 0x66, 0x00, 0x00]); // export "f"

  const localDecls = [
    ...uleb(locals.length),
    ...locals.flatMap(([count, ty]) => [...uleb(count), ty]),
  ];
  const fn0 = [...localDecls, ...bodyOps, 0x0b];
  const fn1 = [0x00, 0x42, 0x00, 0x0b];
  const codeBody = extraFunc
    ? [0x02, ...uleb(fn0.length), ...fn0, ...uleb(fn1.length), ...fn1]
    : [0x01, ...uleb(fn0.length), ...fn0];

  return new Uint8Array([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...section(0x01, types),
    ...section(0x02, impSec),
    ...section(0x03, fnTypes),
    ...globalSec,
    ...exportSec,
    ...section(0x0a, codeBody),
  ]);
}

// Build a small host harness Wasm module that calls table[slot](a, b, c, d)
// via call_indirect (type 0) and provides a default stub function returning -1n.
function buildHarness({ shared = false, memMaxPages = 256 }) {
  const types = [
    0x02,
    0x60, 0x04, 0x7e, 0x7e, 0x7e, 0x7e, 0x01, 0x7e, // type 0: block
    0x60, 0x05, 0x7e, 0x7e, 0x7e, 0x7e, 0x7e, 0x01, 0x7e, // type 1: callSlot(slot, a, b, c, d) -> i64
  ];
  const memLimits = shared
    ? [0x07, ...uleb(0), ...uleb(memMaxPages)]
    : [0x04, ...uleb(0)];
  const impSec = [
    0x02,
    0x03, 0x65, 0x6e, 0x76, 0x06, 0x6d, 0x65, 0x6d, 0x6f, 0x72, 0x79, 0x02, ...memLimits,
    0x03, 0x65, 0x6e, 0x76, 0x05, 0x74, 0x61, 0x62, 0x6c, 0x65, 0x01, 0x70, 0x04, ...uleb(0),
  ];
  // func 0: stub(a,b,c,d)->i64 returns -999n
  // func 1: callSlot(slot,a,b,c,d)->i64
  // func 2: helper3(a,b,c)->i64 (type 2)
  const types3 = [
    0x03,
    0x60, 0x04, 0x7e, 0x7e, 0x7e, 0x7e, 0x01, 0x7e,
    0x60, 0x05, 0x7e, 0x7e, 0x7e, 0x7e, 0x7e, 0x01, 0x7e,
    0x60, 0x03, 0x7e, 0x7e, 0x7e, 0x01, 0x7e,
  ];
  const fnSec = [0x03, 0x00, 0x01, 0x02];
  const expSec = [
    0x03,
    0x04, ...[...'stub'].map((c) => c.charCodeAt(0)), 0x00, 0x00,
    0x08, ...[...'callSlot'].map((c) => c.charCodeAt(0)), 0x00, 0x01,
    0x07, ...[...'helper3'].map((c) => c.charCodeAt(0)), 0x00, 0x02,
  ];
  const f0 = [0x00, 0x42, ...sleb(-999), 0x0b];
  // callSlot(slot=0, a=1, b=2, c=3, d=4) -> call_indirect type 0 table 0
  const f1 = [
    0x00,
    0x20, 0x01, 0x20, 0x02, 0x20, 0x03, 0x20, 0x04, 0x20, 0x00,
    0x11, 0x00, 0x00,
    0x0b,
  ];
  // helper3(a,b,c) -> a*3 + b*5 + c
  const f2 = [
    0x00,
    0x20, 0x00, 0x42, ...sleb(3), 0x7e,
    0x20, 0x01, 0x42, ...sleb(5), 0x7e, 0x7c,
    0x20, 0x02, 0x7c,
    0x0b,
  ];
  const codeSec = [
    0x03,
    ...uleb(f0.length), ...f0,
    ...uleb(f1.length), ...f1,
    ...uleb(f2.length), ...f2,
  ];
  return new Uint8Array([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...section(0x01, types3),
    ...section(0x02, impSec),
    ...section(0x03, fnSec),
    ...section(0x07, expSec),
    ...section(0x0a, codeSec),
  ]);
}

// ---------- Worker entry for SMP test ----------
if (!isMainThread) {
  const { memory, workerId } = workerData;
  const table = new WebAssembly.Table({
    initial: 64n,
    maximum: 64n,
    element: 'anyfunc',
    address: 'i64',
  });
  const harness = new WebAssembly.Instance(
    new WebAssembly.Module(buildHarness({ shared: true, memMaxPages: 256 })),
    { env: { memory, table } }
  ).exports;
  for (let i = 0; i < 64; i++) table.set(BigInt(i), harness.stub);

  const pool = v8.createWasmJitPool(memory, table, { maxSlots: 32 });
  // Compile worker-specific blocks into the SAME table slot indices (1..16)
  // concurrently with the other worker!
  for (let iter = 0; iter < 50; iter++) {
    for (let s = 1; s <= 16; s++) {
      const k = workerId * 10000 + iter * 100 + s;
      const addr = BigInt(workerId * 4096 + s * 8);
      // store k at mem[addr], load it back, return val + a
      const modBytes = buildKwemuBlock({
        shared: true,
        memMaxPages: 256,
        bodyOps: [
          0x42, ...sleb(addr),
          0x42, ...sleb(k),
          0x37, 0x03, 0x00, // i64.store align=3 offset=0
          0x42, ...sleb(addr),
          0x29, 0x03, 0x00, // i64.load
          0x20, 0x00,
          0x7c, // i64.add
        ],
      });
      assert.equal(pool.compileIntoSlot(s, modBytes), true);
      const got = harness.callSlot(BigInt(s), 7n, 0n, 0n, 0n);
      assert.equal(got, BigInt(k + 7));
    }
    for (let s = 1; s <= 16; s++) {
      assert.equal(pool.freeSlot(s), true);
      assert.equal(harness.callSlot(BigInt(s), 0n, 0n, 0n, 0n), -999n);
    }
  }
  pool.destroy();
  parentPort.postMessage({ ok: true, workerId });
  process.exit(0);
}

// ---------- Main test suite ----------
async function main() {
  assert.equal(typeof v8.createWasmJitPool, 'function', 'v8.createWasmJitPool must exist');

  // 1. Basic memory64 + table64 compile, call, overwrite, chain, helper call, free
  {
    const memory = new WebAssembly.Memory({ initial: 4n, maximum: 64n, address: 'i64' });
    const table = new WebAssembly.Table({ initial: 128n, maximum: 128n, element: 'anyfunc', address: 'i64' });
    const harness = new WebAssembly.Instance(
      new WebAssembly.Module(buildHarness({ shared: false })),
      { env: { memory, table } }
    ).exports;
    for (let i = 0; i < 128; i++) table.set(BigInt(i), harness.stub);
    table.set(100n, harness.helper3);

    const pool = v8.createWasmJitPool(memory, table, { maxSlots: 64 });

    // 1a. Simple arithmetic + memory load/store (single-type module prefix)
    const blk1 = buildKwemuBlock({
      twoTypes: false,
      withTable: false,
      bodyOps: [
        // mem[64] = a + b; return mem[64] + c + d
        0x42, ...sleb(64),
        0x20, 0x00, 0x20, 0x01, 0x7c,
        0x37, 0x03, 0x00,
        0x42, ...sleb(64),
        0x29, 0x03, 0x00,
        0x20, 0x02, 0x7c,
        0x20, 0x03, 0x7c,
      ],
    });
    assert.equal(pool.compileIntoSlot(5, blk1), true);
    assert.equal(harness.callSlot(5n, 10n, 20n, 30n, 40n), 100n);
    assert.equal(new BigInt64Array(memory.buffer, 64, 1)[0], 30n);

    // 1b. Overwrite slot 5 with a different block
    const blk2 = buildKwemuBlock({
      bodyOps: [0x20, 0x00, 0x20, 0x01, 0x7e], // a * b
    });
    assert.equal(pool.compileIntoSlot(5, blk2), true);
    assert.equal(harness.callSlot(5n, 6n, 7n, 0n, 0n), 42n);

    // 1c. Tail-call chaining (return_call_indirect type 0) + helper call (call_indirect type 1)
    // Slot 10 calls helper3(a, b, c) at table[100], then return_call_indirect to slot 11!
    const blk11 = buildKwemuBlock({
      bodyOps: [0x20, 0x00, 0x42, ...sleb(1000), 0x7c], // a + 1000
    });
    const blk10 = buildKwemuBlock({
      bodyOps: [
        // call helper3(a, b, c) -> tmp
        0x20, 0x00, 0x20, 0x01, 0x20, 0x02,
        0x42, ...sleb(100),
        0x11, 0x01, 0x00, // call_indirect type 1 table 0
        // tail call slot 11 with (tmp, 0, 0, 0)
        0x42, 0x00, 0x42, 0x00, 0x42, 0x00,
        0x42, ...sleb(11),
        0x13, 0x00, 0x00, // return_call_indirect type 0 table 0
      ],
    });
    assert.equal(pool.compileIntoSlot(11, blk11), true);
    assert.equal(pool.compileIntoSlot(10, blk10), true);
    // helper3(2, 3, 4) = 2*3 + 3*5 + 4 = 25; blk11(25) = 1025
    assert.equal(harness.callSlot(10n, 2n, 3n, 4n, 0n), 1025n);

    // 1d. Capture stale table.get(5) BEFORE freeSlot(5), then freeSlot(5)
    const staleFn = table.get(5n);
    assert.equal(typeof staleFn, 'function');
    assert.equal(staleFn(3n, 9n, 0n, 0n), 27n);
    assert.equal(pool.freeSlot(5), true);
    assert.equal(pool.freeSlot(5), false); // already freed
    // Table slot 5 must be restored to original stub (-999n)!
    assert.equal(harness.callSlot(5n, 3n, 9n, 0n, 0n), -999n);
    // Calling staleFn must trap cleanly (unreachable), NEVER crash or UAF!
    assert.throws(() => staleFn(3n, 9n, 0n, 0n), WebAssembly.RuntimeError);

    // 1e. JS overwrites table[10] directly, then compileIntoSlot(10) re-binds cleanly
    table.set(10n, harness.stub);
    assert.equal(harness.callSlot(10n, 2n, 3n, 4n, 0n), -999n);
    assert.equal(pool.compileIntoSlot(10, blk10), true);
    assert.equal(harness.callSlot(10n, 2n, 3n, 4n, 0n), 1025n);

    pool.destroy();
    assert.equal(harness.callSlot(10n, 0n, 0n, 0n, 0n), -999n);
    assert.equal(harness.callSlot(11n, 0n, 0n, 0n, 0n), -999n);
    console.log('  [PASS] 1. Basic compile/call/overwrite/chain/helper/free/stale-ref');
  }

  // 2. Full Wasm sandbox safety: invalid bytes, unsupported shapes, OOB slot, pool exhaustion
  {
    const memory = new WebAssembly.Memory({ initial: 2n, maximum: 16n, address: 'i64' });
    const table = new WebAssembly.Table({ initial: 16n, maximum: 16n, element: 'anyfunc', address: 'i64' });
    const pool = v8.createWasmJitPool(memory, table, { maxSlots: 3 });

    // Corrupt magic -> throws CompileError
    assert.throws(() => pool.compileIntoSlot(0, new Uint8Array([1, 2, 3, 4])), WebAssembly.CompileError);
    // Invalid bytecode (stack underflow: i64.add with empty stack) -> throws CompileError
    const badBody = buildKwemuBlock({ bodyOps: [0x7c] });
    assert.throws(() => pool.compileIntoSlot(0, badBody), WebAssembly.CompileError);
    // Out of bounds table slot -> throws RangeError
    const goodBlk = buildKwemuBlock({ bodyOps: [0x42, 0x2a] });
    assert.throws(() => pool.compileIntoSlot(16, goodBlk), RangeError);

    // Unsupported shapes MUST return false (graceful fallback) without throwing
    // 2a. Multi-function (v2 region)
    assert.equal(pool.compileIntoSlot(0, buildKwemuBlock({ extraFunc: true, bodyOps: [0x42, 0x01] })), false);
    // 2b. Mutable global
    assert.equal(pool.compileIntoSlot(0, buildKwemuBlock({ extraGlobal: true, bodyOps: [0x42, 0x01] })), false);
    // 2c. Wrong import name
    assert.equal(pool.compileIntoSlot(0, buildKwemuBlock({ wrongImportName: true, bodyOps: [0x42, 0x01] })), false);
    // 2d. Direct self-call (kExprCallFunction 0) -> MUST be rejected to prevent pool slot 0 aliasing!
    assert.equal(
      pool.compileIntoSlot(0, buildKwemuBlock({ bodyOps: [0x20, 0x00, 0x20, 0x01, 0x20, 0x02, 0x20, 0x03, 0x10, 0x00] })),
      false
    );
    // 2e. Direct return_call 0 -> rejected
    assert.equal(
      pool.compileIntoSlot(0, buildKwemuBlock({ bodyOps: [0x20, 0x00, 0x20, 0x01, 0x20, 0x02, 0x20, 0x03, 0x12, 0x00] })),
      false
    );
    // 2f. ref.func 0 -> rejected (returns false via JitPoolValidationInterface)
    assert.equal(
      pool.compileIntoSlot(
        0,
        buildKwemuBlock({ bodyOps: [0xd2, 0x00, 0x1a, 0x42, 0x01] })
      ),
      false
    );

    // Pool exhaustion (maxSlots = 3): first 3 succeed, 4th returns false, freeing 1 lets 4th succeed!
    assert.equal(pool.compileIntoSlot(0, goodBlk), true);
    assert.equal(pool.compileIntoSlot(1, goodBlk), true);
    assert.equal(pool.compileIntoSlot(2, goodBlk), true);
    assert.equal(pool.compileIntoSlot(3, goodBlk), false);
    assert.equal(pool.freeSlot(1), true);
    assert.equal(pool.compileIntoSlot(3, goodBlk), true);

    pool.destroy();
    console.log('  [PASS] 2. Sandbox safety, invalid Wasm, direct-call guard, fallback & exhaustion');
  }

  // 3. Full DAX integration (attach BEFORE and AFTER pool creation, missing/WP/OOB traps)
  {
    const PAGE = 4096;
    const RAM_LIMIT = 65536; // 1 Wasm page RAM
    const TOTAL_SIZE = 65536 * 4; // 3 Wasm pages DAX (48 x 4KiB pages)
    const memory = new WebAssembly.Memory({ initial: 4n, maximum: 4n, address: 'i64' });
    const table = new WebAssembly.Table({ initial: 16n, maximum: 16n, element: 'anyfunc', address: 'i64' });
    const harness = new WebAssembly.Instance(
      new WebAssembly.Module(buildHarness({ shared: false })),
      { env: { memory, table } }
    ).exports;

    // Create pool BEFORE attachWasmDax to verify pool_instance_data receives DAX updates!
    const pool = v8.createWasmJitPool(memory, table, { maxSlots: 16 });
    const stateTable = new Uint8Array((TOTAL_SIZE - RAM_LIMIT) / PAGE);
    const dirtyList = new Uint32Array(64);
    const missingEvents = [];
    const dax = v8.attachWasmDax(memory, {
      ramLimit: RAM_LIMIT,
      totalSize: TOTAL_SIZE,
      stateTable,
      dirtyList,
      onMissing(pfn, daxOffset, accessSize, isWrite) {
        missingEvents.push({ pfn, daxOffset, accessSize, isWrite });
        const dv = new DataView(memory.buffer, RAM_LIMIT + pfn * PAGE, PAGE);
        dv.setBigInt64(0, 0x1122334455667788n + BigInt(pfn), true);
        stateTable[pfn] = 1; // clean
      },
    });

    // Pooled block: load i64 from [a], if b != 0 store b to [a], return loaded value
    const daxBlk = buildKwemuBlock({
      locals: [[1, 0x7e]], // local 4: i64
      bodyOps: [
        0x20, 0x00, 0x29, 0x03, 0x00, 0x21, 0x04, // local4 = mem[a]
        0x20, 0x01, 0x42, 0x00, 0x52, // b != 0
        0x04, 0x40, // if void
        0x20, 0x00, 0x20, 0x01, 0x37, 0x03, 0x00, // mem[a] = b
        0x0b, // end
        0x20, 0x04,
      ],
    });
    assert.equal(pool.compileIntoSlot(1, daxBlk), true);

    // RAM access (offset 0) -> no DAX fault
    new DataView(memory.buffer).setBigInt64(0, 12345n, true);
    assert.equal(harness.callSlot(1n, 0n, 0n, 0n, 0n), 12345n);
    assert.equal(missingEvents.length, 0);

    // DAX read on missing PFN 3 -> triggers onMissing, returns populated value!
    const pfn3Addr = BigInt(RAM_LIMIT + 3 * PAGE);
    assert.equal(harness.callSlot(1n, pfn3Addr, 0n, 0n, 0n), 0x1122334455667788n + 3n);
    assert.equal(missingEvents.length, 1);
    assert.equal(missingEvents[0].pfn, 3);
    assert.equal(stateTable[3], 1);

    // DAX write on clean PFN 3 -> promotes state 1 -> 2 and records dirtyList!
    assert.equal(harness.callSlot(1n, pfn3Addr, 0xdeadbeefn, 0n, 0n), 0x1122334455667788n + 3n);
    assert.equal(stateTable[3], 2);
    assert.equal(dax.dirtyCount, 1);
    assert.equal(dirtyList[0], 3);
    assert.equal(new DataView(memory.buffer).getBigInt64(Number(pfn3Addr), true), 0xdeadbeefn);

    // DAX OOB trap inside pooled block -> Runtime_TrapHandlerThrowWasmError must
    // safely inspect dynamic wire bytes and throw WebAssembly.RuntimeError!
    assert.throws(
      () => harness.callSlot(1n, BigInt(TOTAL_SIZE + 64), 0n, 0n, 0n),
      WebAssembly.RuntimeError
    );

    dax.detach();
    pool.destroy();

    // 3b. Also verify attaching DAX BEFORE creating the pool works identically
    const stateTable2 = new Uint8Array((TOTAL_SIZE - RAM_LIMIT) / PAGE);
    const dirtyList2 = new Uint32Array(64);
    let missing2 = 0;
    const dax2 = v8.attachWasmDax(memory, {
      ramLimit: RAM_LIMIT,
      totalSize: TOTAL_SIZE,
      stateTable: stateTable2,
      dirtyList: dirtyList2,
      onMissing(pfn) {
        missing2++;
        new DataView(memory.buffer, RAM_LIMIT + pfn * PAGE, PAGE).setBigInt64(
          0,
          0x2233445566778899n + BigInt(pfn),
          true
        );
        stateTable2[pfn] = 1;
      },
    });
    const pool2 = v8.createWasmJitPool(memory, table, { maxSlots: 16 });
    assert.equal(pool2.compileIntoSlot(2, daxBlk), true);
    assert.equal(
      harness.callSlot(2n, BigInt(RAM_LIMIT + 5 * PAGE), 0n, 0n, 0n),
      0x2233445566778899n + 5n
    );
    assert.equal(missing2, 1);
    dax2.detach();
    pool2.destroy();
    console.log('  [PASS] 3. DAX integration (attach before & after pool, onMissing, WP dirtyList, OOB trap)');
  }

  // 4. Background TurboFan tier-up + stale-generation discard
  {
    const memory = new WebAssembly.Memory({ initial: 2n, maximum: 16n, address: 'i64' });
    const table = new WebAssembly.Table({ initial: 32n, maximum: 32n, element: 'anyfunc', address: 'i64' });
    const harness = new WebAssembly.Instance(
      new WebAssembly.Module(buildHarness({ shared: false })),
      { env: { memory, table } }
    ).exports;

    const pool = v8.createWasmJitPool(memory, table, { maxSlots: 16 });
    // Hot loop: sum i from 0..a-1, plus b
    const hotBlk = buildKwemuBlock({
      locals: [[2, 0x7e]], // local 4 = sum, local 5 = i
      bodyOps: [
        0x03, 0x40, // loop
        0x20, 0x04, 0x20, 0x05, 0x7c, 0x21, 0x04, // sum += i
        0x20, 0x05, 0x42, 0x01, 0x7c, 0x22, 0x05, // i += 1
        0x20, 0x00, 0x53, // i < a (lt_s)
        0x0d, 0x00, // br_if 0
        0x0b, // end loop
        0x20, 0x04, 0x20, 0x01, 0x7c, // sum + b
      ],
    });
    assert.equal(pool.compileIntoSlot(2, hotBlk), true);
    let tierUpObserved = false;
    for (let i = 0; i < 200; i++) {
      assert.equal(harness.callSlot(2n, 10000n, BigInt(i), 0n, 0n), 49995000n + BigInt(i));
      if (pool.stats().tierUps > 0) {
        tierUpObserved = true;
        break;
      }
      // Give background TurboFan thread a tick to publish
      if (i % 20 === 19) await new Promise((r) => setTimeout(r, 5));
    }
    const noTierUp =
      process.execArgv.includes('--no-liftoff') ||
      process.execArgv.includes('--liftoff-only') ||
      process.execArgv.includes('--no-wasm-dynamic-tiering');
    if (!noTierUp) {
      assert.ok(tierUpObserved, `expected background TurboFan tier-up, stats=${JSON.stringify(pool.stats())}`);
    }

    // Now rapidly overwrite slot 2 while hammering it so stale TurboFan jobs get discarded safely
    for (let round = 0; round < 30; round++) {
      const k = BigInt(round * 17 + 3);
      const blk = buildKwemuBlock({
        locals: [[1, 0x7e]],
        bodyOps: [
          0x03, 0x40,
          0x20, 0x04, 0x42, 0x01, 0x7c, 0x22, 0x04,
          0x20, 0x00, 0x53,
          0x0d, 0x00,
          0x0b,
          0x20, 0x04, 0x42, ...sleb(k), 0x7c,
        ],
      });
      assert.equal(pool.compileIntoSlot(2, blk), true);
      for (let j = 0; j < 20; j++) {
        assert.equal(harness.callSlot(2n, 2000n, 0n, 0n, 0n), 2000n + k);
      }
    }
    await new Promise((r) => setTimeout(r, 20));
    // Verify final generation wasn't clobbered by any late background TurboFan publish!
    assert.equal(harness.callSlot(2n, 2000n, 0n, 0n, 0n), 2000n + BigInt(29 * 17 + 3));

    pool.destroy();
    console.log(`  [PASS] 4. Background TurboFan tier-up (observed=${tierUpObserved}) + stale-gen discard`);
  }

  // 5. 5,000-block compile/call/free churn + bounded code space & GC verification
  {
    const memory = new WebAssembly.Memory({ initial: 2n, maximum: 16n, address: 'i64' });
    const table = new WebAssembly.Table({ initial: 64n, maximum: 64n, element: 'anyfunc', address: 'i64' });
    const harness = new WebAssembly.Instance(
      new WebAssembly.Module(buildHarness({ shared: false })),
      { env: { memory, table } }
    ).exports;
    for (let i = 0; i < 64; i++) table.set(BigInt(i), harness.stub);

    const pool = v8.createWasmJitPool(memory, table, { maxSlots: 64 });
    const N = 5000;
    for (let i = 0; i < N; i++) {
      const slot = i % 64;
      if (i >= 64) assert.equal(pool.freeSlot(slot), true);
      const blk = buildKwemuBlock({
        bodyOps: [0x20, 0x00, 0x42, ...sleb(i), 0x7c],
      });
      assert.equal(pool.compileIntoSlot(slot, blk), true);
      assert.equal(harness.callSlot(BigInt(slot), 10n, 0n, 0n, 0n), BigInt(10 + i));
      if (global.gc && i % 1000 === 999) global.gc();
    }
    const stats = pool.stats();
    assert.equal(stats.compiled, N);
    assert.equal(stats.live, 64);
    assert.equal(stats.freed, N - 64);
    assert.ok(
      stats.codeBytes < 16 * 1024 * 1024,
      `expected Wasm Code GC to bound codeBytes (<16 MiB), got ${stats.codeBytes}`
    );
    pool.destroy();
    if (global.gc) global.gc();
    console.log(`  [PASS] 5. ${N}-block churn (codeBytes=${(stats.codeBytes / 1024).toFixed(1)} KiB)`);
  }

  // 6. SMP worker_threads sharing memory64 with independent tables & pools
  {
    const memory = new WebAssembly.Memory({
      initial: 8n,
      maximum: 256n,
      shared: true,
      address: 'i64',
    });
    const file = fileURLToPath(import.meta.url);
    const runWorker = (workerId) =>
      new Promise((resolve, reject) => {
        const w = new Worker(file, { workerData: { memory, workerId } });
        w.on('message', resolve);
        w.on('error', reject);
        w.on('exit', (code) => {
          if (code !== 0) reject(new Error(`worker ${workerId} exited ${code}`));
        });
      });
    const results = await Promise.all([runWorker(1), runWorker(2)]);
    assert.deepEqual(
      results.map((r) => r.ok),
      [true, true]
    );
    console.log('  [PASS] 6. SMP worker_threads independent pools on shared memory64');
  }

  // 7. Content-addressed LRU warm code cache (cacheSlots)
  {
    const memory = new WebAssembly.Memory({ initial: 2n, maximum: 16n, address: 'i64' });
    const table = new WebAssembly.Table({ initial: 32n, maximum: 32n, element: 'anyfunc', address: 'i64' });
    const harness = new WebAssembly.Instance(
      new WebAssembly.Module(buildHarness({ shared: false })),
      { env: { memory, table } }
    ).exports;
    for (let i = 0; i < 32; i++) table.set(BigInt(i), harness.stub);

    const pool = v8.createWasmJitPool(memory, table, { maxSlots: 2, cacheSlots: 3 });
    const mk = (k) =>
      buildKwemuBlock({
        bodyOps: [0x20, 0x00, 0x42, ...sleb(k), 0x7c],
      });
    const b1 = mk(101), b2 = mk(202), b3 = mk(303), b4 = mk(404), b5 = mk(505);

    assert.equal(pool.compileIntoSlot(1, b1), true);
    assert.equal(harness.callSlot(1n, 5n, 0n, 0n, 0n), 106n);
    assert.equal(pool.freeSlot(1), true);
    assert.equal(harness.callSlot(1n, 5n, 0n, 0n, 0n), -999n);
    assert.equal(pool.stats().cached, 1);

    // Re-install identical bytes into a DIFFERENT table slot (slot 7) -> instant cache hit!
    assert.equal(pool.compileIntoSlot(7, b1), true);
    assert.equal(pool.stats().cacheHits, 1);
    assert.equal(pool.stats().cached, 0);
    assert.equal(harness.callSlot(7n, 5n, 0n, 0n, 0n), 106n);

    // Fill cache to capacity (3) and verify LRU eviction + overwrite-with-cached-block stub preservation
    assert.equal(pool.compileIntoSlot(8, b2), true);
    // Pool is at maxSlots=2; 3rd active slot must return false even if bytes are cached!
    assert.equal(pool.freeSlot(7), true); // parks b1 in cache
    assert.equal(pool.compileIntoSlot(9, b3), true); // active: 8(b2), 9(b3)
    assert.equal(pool.compileIntoSlot(10, b1), false); // maxSlots=2 full -> false, b1 stays in cache!
    assert.equal(pool.stats().cached, 1);

    // Overwrite live slot 9(b3) with cached b1 -> cache hit, parks b3, preserves slot 9's original stub!
    assert.equal(pool.compileIntoSlot(9, b1), true);
    assert.equal(pool.stats().cacheHits, 2);
    assert.equal(harness.callSlot(9n, 10n, 0n, 0n, 0n), 111n);
    assert.equal(pool.freeSlot(9), true);
    assert.equal(harness.callSlot(9n, 10n, 0n, 0n, 0n), -999n); // original stub intact!

    // Evict past cacheSlots=3: park b2, b4, b5 -> oldest (b3) evicted
    assert.equal(pool.freeSlot(8), true); // cache: [b2, b1, b3]
    assert.equal(pool.compileIntoSlot(1, b4), true);
    assert.equal(pool.freeSlot(1), true); // cache: [b4, b2, b1] (b3 evicted)
    assert.equal(pool.compileIntoSlot(1, b5), true);
    assert.equal(pool.freeSlot(1), true); // cache: [b5, b4, b2] (b1 evicted)
    assert.equal(pool.stats().cached, 3);
    const hitsBefore = pool.stats().cacheHits;
    assert.equal(pool.compileIntoSlot(1, b2), true); // hit!
    assert.equal(pool.stats().cacheHits, hitsBefore + 1);
    assert.equal(pool.compileIntoSlot(2, b3), true); // miss (evicted earlier), recompiles cleanly!
    assert.equal(pool.stats().cacheHits, hitsBefore + 1);
    assert.equal(harness.callSlot(1n, 1n, 0n, 0n, 0n), 203n);
    assert.equal(harness.callSlot(2n, 1n, 0n, 0n, 0n), 304n);

    // Direct overwrite on cache miss must also park the displaced block (b2) in LRU cache!
    const b6 = mk(606);
    assert.equal(pool.compileIntoSlot(1, b6), true);
    assert.equal(harness.callSlot(1n, 1n, 0n, 0n, 0n), 607n);
    const hitsBeforeOverwriteHit = pool.stats().cacheHits;
    assert.equal(pool.compileIntoSlot(2, b2), true); // b2 was parked by overwrite -> instant hit!
    assert.equal(pool.stats().cacheHits, hitsBeforeOverwriteHit + 1);
    assert.equal(harness.callSlot(2n, 1n, 0n, 0n, 0n), 203n);

    pool.destroy();
    assert.equal(pool.stats().cached, 0);
    console.log('  [PASS] 7. Content-addressed LRU warm code cache (cacheSlots)');
  }

  // 8. Last-64 KiB memory0_safe_limit exact boundary test (RAM edge, DAX straddle, OOB, detach)
  for (const shared of [false, true]) {
    const RAM_LIMIT = 65536 + 4096;
    const TOTAL = 131072;
    const mem = new WebAssembly.Memory({
      initial: 2n,
      maximum: 4n,
      shared,
      address: 'i64',
    });
    const stateTable = new Uint8Array((TOTAL - RAM_LIMIT) / 4096);
    const dirtyList = new Uint32Array(32);
    let faults = 0;
    const dax = v8.attachWasmDax(mem, {
      ramLimit: RAM_LIMIT,
      totalSize: TOTAL,
      stateTable,
      dirtyList,
      onMissing(pfn) {
        faults++;
        stateTable[pfn] = 1;
      },
    });
    const f0 = [0x00, 0x20, 0x00, 0x29, 0x03, 0x08, 0x0b];
    const f1 = [0x00, 0x20, 0x00, 0x20, 0x01, 0x37, 0x03, 0x08, 0x0b];
    // f2: i64.load offset=0 (tests offset=0 / end_offset=8)
    const f2 = [0x00, 0x20, 0x00, 0x29, 0x03, 0x00, 0x0b];
    // f3: v128.load offset=0 -> i64x2.extract_lane 1 (tests 16-byte SIMD boundary!)
    const f3 = [0x00, 0x20, 0x00, 0xfd, 0x00, 0x04, 0x00, 0xfd, 0x1d, 0x01, 0x0b];
    // f4: i64.load offset=65536 (tests end_offset >= 65536 non-safe-limit Liftoff & Turboshaft path!)
    const f4 = [0x00, 0x20, 0x00, 0x29, 0x03, ...uleb(65536), 0x0b];
    const memLimits = shared ? [0x07, ...uleb(0), ...uleb(4)] : [0x04, ...uleb(0)];
    const modBytes = new Uint8Array([
      0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
      ...section(1, [2, 0x60, 1, 0x7e, 1, 0x7e, 0x60, 2, 0x7e, 0x7e, 0]),
      ...section(2, [1, 3, 0x65, 0x6e, 0x76, 6, 0x6d, 0x65, 0x6d, 0x6f, 0x72, 0x79, 2, ...memLimits]),
      ...section(3, [5, 0, 1, 0, 0, 0]),
      ...section(7, [
        5,
        4, 0x6c, 0x6f, 0x61, 0x64, 0, 0,
        5, 0x73, 0x74, 0x6f, 0x72, 0x65, 0, 1,
        5, 0x6c, 0x6f, 0x61, 0x64, 0x30, 0, 2,
        6, 0x6c, 0x6f, 0x61, 0x64, 0x31, 0x36, 0, 3,
        7, 0x6c, 0x6f, 0x61, 0x64, 0x36, 0x34, 0x6b, 0, 4,
      ]),
      ...section(10, [5, f0.length, ...f0, f1.length, ...f1, f2.length, ...f2, f3.length, ...f3, f4.length, ...f4]),
    ]);
    const { load, store, load0, load16, load64k } = new WebAssembly.Instance(
      new WebAssembly.Module(modBytes),
      { env: { memory: mem } }
    ).exports;

    const edgeIdx = BigInt(RAM_LIMIT - 16);
    store(edgeIdx, 0x123456789abcdef0n);
    assert.equal(load(edgeIdx), 0x123456789abcdef0n);
    assert.equal(load0(BigInt(RAM_LIMIT - 8)), 0x123456789abcdef0n);
    assert.equal(load16(BigInt(RAM_LIMIT - 16)), 0x123456789abcdef0n);
    // offset=65536 (end_offset >= 65536): RAM edge hit at index = RAM_LIMIT - 65536 - 8 = 4088
    assert.equal(load64k(BigInt(RAM_LIMIT - 65536 - 8)), 0x123456789abcdef0n);
    assert.equal(faults, 0);

    // v128 straddle into DAX at RAM_LIMIT - 8
    load16(BigInt(RAM_LIMIT - 8));
    assert.equal(faults, 1);
    assert.equal(stateTable[0], 1);

    const straddleIdx = BigInt(RAM_LIMIT - 12);
    load(straddleIdx);
    assert.equal(faults, 1);
    store(straddleIdx, 0x1122334455667788n);
    assert.equal(stateTable[0], 2);
    assert.equal(dax.dirtyCount, 1);

    assert.throws(() => load(BigInt(TOTAL - 8)), WebAssembly.RuntimeError);
    assert.throws(() => load16(BigInt(TOTAL - 8)), WebAssembly.RuntimeError);
    assert.throws(() => load64k(BigInt(TOTAL - 65536 - 4)), WebAssembly.RuntimeError);
    // offset=65536 DAX hit on pfn 0 (index = RAM_LIMIT - 65536 = 4096)
    load64k(BigInt(RAM_LIMIT - 65536));
    dax.detach();
    const pat = BigInt.asIntN(64, 0xfeedfacecafebaben);
    store(BigInt(TOTAL - 16), pat);
    assert.equal(load(BigInt(TOTAL - 16)), pat);
    assert.equal(load16(BigInt(TOTAL - 16)), pat);
    assert.throws(() => load(BigInt(TOTAL - 15)), WebAssembly.RuntimeError);

    // memory.grow across safe limit (2 pages -> 3 pages)
    mem.grow(1n);
    const grownEnd = 3 * 65536;
    store(BigInt(grownEnd - 16), 0x0102030405060708n);
    assert.equal(load(BigInt(grownEnd - 16)), 0x0102030405060708n);
    assert.throws(() => load(BigInt(grownEnd - 15)), WebAssembly.RuntimeError);

    // RAM < 64 KiB (16 KiB RAM -> safe_limit == 0): exact-RAM hit + DAX fault + OOB
    const SMALL_RAM = 16384;
    const stateSmall = new Uint8Array((grownEnd - SMALL_RAM) / 4096);
    const dirtySmall = new Uint32Array(32);
    let smallFaults = 0;
    const daxSmall = v8.attachWasmDax(mem, {
      ramLimit: SMALL_RAM,
      totalSize: grownEnd,
      stateTable: stateSmall,
      dirtyList: dirtySmall,
      onMissing(pfn) {
        smallFaults++;
        stateSmall[pfn] = 1;
      },
    });
    store(BigInt(SMALL_RAM - 16), 0x1111222233334444n);
    assert.equal(load(BigInt(SMALL_RAM - 16)), 0x1111222233334444n);
    assert.equal(smallFaults, 0);
    load(BigInt(SMALL_RAM - 12)); // straddles into DAX pfn 0
    assert.equal(smallFaults, 1);
    daxSmall.detach();
  }
  console.log('  [PASS] 8. Last-64KiB memory0_safe_limit boundary (unshared+shared, v128, grow, <64KiB RAM)');

  // 9. Lazily-initialized elem-segment table entries must be preserved across compileIntoSlot + freeSlot
  {
    const memory = new WebAssembly.Memory({ initial: 2n, maximum: 16n, address: 'i64' });
    const table = new WebAssembly.Table({ initial: 16n, maximum: 16n, element: 'anyfunc', address: 'i64' });
    // Module with active elem segment populating table[0..3] with $lazyStub (returns -777n)
    // WITHOUT ever calling table.get() from JS beforehand (so entries hold V8 Tuple2 placeholders!).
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
    const expSec = [0x01, 0x08, ...[...'callSlot'].map((c) => c.charCodeAt(0)), 0x00, 0x01];
    // Active elem segment: flags=0 (table 0), offset = i64.const 0 end, 4 x func 0
    const elemSec = [0x01, 0x00, 0x42, 0x00, 0x0b, 0x04, 0x00, 0x00, 0x00, 0x00];
    const f0 = [0x00, 0x42, ...sleb(-777), 0x0b];
    const f1 = [0x00, 0x20, 0x01, 0x20, 0x02, 0x20, 0x03, 0x20, 0x04, 0x20, 0x00, 0x11, 0x00, 0x00, 0x0b];
    const elemMod = new Uint8Array([
      0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
      ...section(0x01, types),
      ...section(0x02, impSec),
      ...section(0x03, fnSec),
      ...section(0x07, expSec),
      ...section(0x09, elemSec),
      ...section(0x0a, [0x02, ...uleb(f0.length), ...f0, ...uleb(f1.length), ...f1]),
    ]);
    const { callSlot } = new WebAssembly.Instance(
      new WebAssembly.Module(elemMod),
      { env: { memory, table } }
    ).exports;

    // Deliberately do NOT touch table.get(2n) before compileIntoSlot!
    const pool = v8.createWasmJitPool(memory, table, { maxSlots: 8, cacheSlots: 4 });
    const blk = buildKwemuBlock({ bodyOps: [0x20, 0x00, 0x42, 0x01, 0x7c] });
    assert.equal(pool.compileIntoSlot(2, blk), true);
    assert.equal(callSlot(2n, 41n, 0n, 0n, 0n), 42n);
    assert.equal(pool.freeSlot(2), true);
    // Must restore $lazyStub (-777n), NOT null!
    assert.equal(callSlot(2n, 41n, 0n, 0n, 0n), -777n);
    // Also verify cache-hit path on untouched lazy slot 3!
    assert.equal(pool.compileIntoSlot(3, blk), true);
    assert.equal(pool.stats().cacheHits, 1);
    assert.equal(callSlot(3n, 99n, 0n, 0n, 0n), 100n);
    assert.equal(pool.freeSlot(3), true);
    assert.equal(callSlot(3n, 99n, 0n, 0n, 0n), -777n);
    pool.destroy();
    console.log('  [PASS] 9. Lazy elem-segment table entry preservation (compile + cache hit + free)');
  }

  // 10. Debugger.enable must not strip live pooled JIT blocks back to lazy stubs
  {
    const { default: inspector } = await import('node:inspector');
    const memory = new WebAssembly.Memory({ initial: 2n, maximum: 4n, address: 'i64' });
    const table = new WebAssembly.Table({ initial: 16n, maximum: 16n, element: 'anyfunc', address: 'i64' });
    const pool = v8.createWasmJitPool(memory, table, { maxSlots: 8, cacheSlots: 4 });
    const blk = buildKwemuBlock({ bodyOps: [0x20, 0x00, 0x20, 0x01, 0x7c] });
    assert.equal(pool.compileIntoSlot(1, blk), true);
    assert.equal(table.get(1n)(10n, 32n, 0n, 0n), 42n);
    const sess = new inspector.Session();
    sess.connect();
    await new Promise((res, rej) => sess.post('Debugger.enable', (e) => (e ? rej(e) : res())));
    assert.equal(table.get(1n)(100n, 23n, 0n, 0n), 123n);
    sess.disconnect();
    pool.destroy();
    console.log('  [PASS] 10. Debugger.enable preserves live pooled JIT blocks');
  }

  console.log('ALL WasmJitPool tests passed!');
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
