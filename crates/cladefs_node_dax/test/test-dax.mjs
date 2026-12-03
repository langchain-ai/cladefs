// SPDX-License-Identifier: BSD-3-Clause
// Copyright 2026 The cladefs Authors. All rights reserved.
//
// End-to-end integration test on patched Node/V8 (`node_wasm_dax_*`) verifying:
// 1. Embedded `libcladefs::Daemon` startup, sparse disk seeding, commit, and immutable version v1.
// 2. Forking v1 into two concurrent `memory64` Wasm instances (VM A & VM B) with `CladefsDaxDisk`:
//    - Lazy pure-Rust `fault_cb` demand-paging (`arenaMmapPages` vs `readCopyPages`).
//    - Identical base reads, isolated COW writes (VM A writes page X, VM B writes page Y).
//    - O(dirty) `commit()`, `reclaim()` + re-fault, close, reopen VM A in a fresh `memory64` Wasm
//      instance -> full persistence verified.
//    - `unmap` (both full-host-page and sub-host-page 4 KiB discard) -> reads back zeros after
//      commit + reopen without disturbing sibling pages.
//    - `resize` (online grow), writing grown tail, persistence across reopen.
//    - Clean `detach`/`close`/GC and `stopDaemon`.

import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import {
  CladefsDaxDisk,
  DAX_DEFAULT_BASE,
  DAX_PAGE_SIZE,
  addonPath,
  connectDaemon,
  connectedDaemonSocket,
  disconnectDaemon,
  hostPageSize,
  isDaemonRunning,
  serveVmSocket,
  startDaemon,
  stopDaemon,
} from '../index.mjs';

// --- Minimal memory64 Wasm binary builder (no external tools required) ---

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

function section(id, body) {
  return [id, ...uleb(body.length), ...body];
}

function encodeStr(s) {
  const bytes = Array.from(Buffer.from(s, 'utf8'));
  return [...uleb(bytes.length), ...bytes];
}

/**
 * Builds a `memory64` Wasm module importing `env.mem` (minPages, maxPages) and exporting:
 * - `load64(addr: i64) -> i64`
 * - `store64(addr: i64, val: i64)`
 * - `load32(addr: i64) -> i32`
 * - `store32(addr: i64, val: i32)`
 * - `mem_size() -> i64`
 */
function buildMem64TestModule(minPages, maxPages) {
  const I32 = 0x7f;
  const I64 = 0x7e;

  // Type section:
  // 0: (i64) -> i64
  // 1: (i64, i64) -> ()
  // 2: (i64) -> i32
  // 3: (i64, i32) -> ()
  // 4: () -> i64
  const types = [
    5,
    0x60, 1, I64, 1, I64,
    0x60, 2, I64, I64, 0,
    0x60, 1, I64, 1, I32,
    0x60, 2, I64, I32, 0,
    0x60, 0, 1, I64,
  ];

  // Import section: env.mem (memory64 with max: flags = 0x05 = has_max(1) | memory64(4))
  const imports = [
    1,
    ...encodeStr('env'),
    ...encodeStr('mem'),
    0x02, // memory
    0x05, // memory64 + has_max
    ...uleb(minPages),
    ...uleb(maxPages),
  ];

  // Function section: 5 functions
  const funcs = [5, 0, 1, 2, 3, 4];

  // Export section
  const exports = [
    5,
    ...encodeStr('load64'), 0x00, 0,
    ...encodeStr('store64'), 0x00, 1,
    ...encodeStr('load32'), 0x00, 2,
    ...encodeStr('store32'), 0x00, 3,
    ...encodeStr('mem_size'), 0x00, 4,
  ];

  const body = (code) => [...uleb(code.length + 1), 0, ...code];
  // Code bodies:
  // load64: local.get 0; i64.load align=0 offset=0; end
  const cLoad64 = body([0x20, 0x00, 0x29, 0x00, 0x00, 0x0b]);
  // store64: local.get 0; local.get 1; i64.store align=0 offset=0; end
  const cStore64 = body([0x20, 0x00, 0x20, 0x01, 0x37, 0x00, 0x00, 0x0b]);
  // load32: local.get 0; i32.load align=0 offset=0; end
  const cLoad32 = body([0x20, 0x00, 0x28, 0x00, 0x00, 0x0b]);
  // store32: local.get 0; local.get 1; i32.store align=0 offset=0; end
  const cStore32 = body([0x20, 0x00, 0x20, 0x01, 0x36, 0x00, 0x00, 0x0b]);
  // mem_size: memory.size 0; end
  const cMemSize = body([0x3f, 0x00, 0x0b]);

  const code = [5, ...cLoad64, ...cStore64, ...cLoad32, ...cStore32, ...cMemSize];

  return new Uint8Array([
    0x00, 0x61, 0x73, 0x6d, // magic
    0x01, 0x00, 0x00, 0x00, // version
    ...section(1, types),
    ...section(2, imports),
    ...section(3, funcs),
    ...section(7, exports),
    ...section(10, code),
  ]);
}

function instantiateVm(wasmModule, disk, ramBytes, physBase, windowLen, extraOpts = {}) {
  const totalBytes = physBase + windowLen;
  const memory = disk.createMemory(ramBytes, totalBytes, false);
  // Mirrors unkernel's DaxHost.attach layout: passes both `ramBytes` and `ramLimit: physBase`.
  // `CladefsDaxDisk.attachMemory` must prefer `ramBytes` to guard `[ramBytes, physBase)`.
  disk.attachMemory(memory, {
    ramBytes,
    ramLimit: physBase,
    physBase,
    windowLen,
    totalBytes,
    ...extraOpts,
  });
  const instance = new WebAssembly.Instance(wasmModule, { env: { mem: memory } });
  return { memory, instance, ex: instance.exports };
}

async function main() {
  const workDir = mkdtempSync(join(tmpdir(), 'cladefs-node-dax-test-'));
  console.log(`[test] addon=${addonPath}`);
  console.log(`[test] workDir=${workDir}, hostPageSize=${hostPageSize()}`);

  try {
    // 1. Boot embedded libcladefs::Daemon in temp dir
    assert.equal(isDaemonRunning(), false);
    startDaemon({
      dir: workDir,
      memoryBytes: 256 * 1024 * 1024,
      diskHeadroomBytes: 1 * 1024 * 1024,
    });
    assert.equal(isDaemonRunning(), true);
    // Calling startDaemon again reuses the process daemon cleanly.
    startDaemon({ dir: workDir });

    const RAM_BYTES = 16 * 1024 * 1024; // 16 MiB guest RAM
    const PHYS_BASE = DAX_DEFAULT_BASE; // 4 GiB (unkernel layout)
    const WINDOW_LEN = 128 * 1024 * 1024; // 128 MiB DAX window
    const INITIAL_DISK_SIZE = 1 * 1024 * 1024; // 1 MiB initial sparse disk
    const CELL_CAPACITY = 16 * 1024 * 1024;
    const TOTAL_BYTES = PHYS_BASE + WINDOW_LEN;
    const RAM_WASM_PAGES = RAM_BYTES / 65536;
    const TOTAL_WASM_PAGES = TOTAL_BYTES / 65536;

    const wasmModule = new WebAssembly.Module(
      buildMem64TestModule(RAM_WASM_PAGES, TOTAL_WASM_PAGES)
    );

    // 1b. Create & seed sparse base disk cell:
    //   - 0x00000..0x20000 (128 KiB): host-page-aligned sealed extent -> zero-copy arena mmap!
    //   - 0x41000..0x42000 (4 KiB at 256 KiB + 4 KiB): unaligned on 16 KiB arm64 -> read-copy fallback!
    //   - 0x80000..0x90000: untouched sparse hole -> zero pages!
    const baseDisk = CladefsDaxDisk.create({
      diskSize: INITIAL_DISK_SIZE,
      capacity: CELL_CAPACITY,
      windowLen: WINDOW_LEN,
      physBase: PHYS_BASE,
    });

    const alignedSeed = Buffer.alloc(128 * 1024);
    for (let p = 0; p < alignedSeed.length; p += DAX_PAGE_SIZE) {
      alignedSeed.writeBigUInt64LE(0xba5e_0000_0000_0000n + BigInt(p), p);
    }
    baseDisk.write(0, alignedSeed);

    const unalignedSeed = Buffer.alloc(DAX_PAGE_SIZE);
    unalignedSeed.writeBigUInt64LE(0x0000_cafe_babe_1234n, 0);
    baseDisk.write(256 * 1024 + DAX_PAGE_SIZE, unalignedSeed);

    baseDisk.commit();
    const v1 = baseDisk.makeVersion();
    console.log(
      `[test] seeded base cell=${baseDisk.cellId.cell} version=${v1.version}`
    );
    baseDisk.close();

    // 2. Fork v1 into TWO concurrent memory64 Wasm instances (VM A & VM B)
    const diskA = CladefsDaxDisk.fork({
      from: v1,
      capacity: CELL_CAPACITY,
      windowLen: WINDOW_LEN,
      physBase: PHYS_BASE,
    });
    const diskB = CladefsDaxDisk.fork({
      from: v1,
      capacity: CELL_CAPACITY,
      windowLen: WINDOW_LEN,
      physBase: PHYS_BASE,
    });
    const cellA = diskA.cellId;
    assert.notEqual(diskA.cellId.cell, diskB.cellId.cell);

    const vmA = instantiateVm(wasmModule, diskA, RAM_BYTES, PHYS_BASE, WINDOW_LEN);
    const vmB = instantiateVm(wasmModule, diskB, RAM_BYTES, PHYS_BASE, WINDOW_LEN);
    const baseAddr = BigInt(PHYS_BASE);

    // Check memory.size reports full memory64 span & normal RAM below ramLimit works with 0 faults
    assert.equal(vmA.ex.mem_size(), BigInt(TOTAL_WASM_PAGES));
    vmA.ex.store64(0x1000n, 0x1122334455667788n);
    assert.equal(BigInt.asUintN(64, vmA.ex.load64(0x1000n)), 0x1122334455667788n);
    assert.equal(diskA.stats().missingFaults, 0, 'RAM accesses must trigger zero DAX faults');

    // 2a. Lazy demand-paged reads of aligned sealed extent on both VM A and VM B
    assert.equal(BigInt.asUintN(64, vmA.ex.load64(baseAddr + 0n)), 0xba5e_0000_0000_0000n);
    assert.equal(BigInt.asUintN(64, vmA.ex.load64(baseAddr + 65536n)), 0xba5e_0000_0001_0000n);
    assert.equal(BigInt.asUintN(64, vmB.ex.load64(baseAddr + 0n)), 0xba5e_0000_0000_0000n);
    assert.equal(BigInt.asUintN(64, vmB.ex.load64(baseAddr + 65536n)), 0xba5e_0000_0001_0000n);

    // 2b. Demand-paged read of unaligned 4 KiB extent + sparse zero hole
    assert.equal(
      BigInt.asUintN(64, vmA.ex.load64(baseAddr + BigInt(256 * 1024 + DAX_PAGE_SIZE))),
      0x0000_cafe_babe_1234n
    );
    assert.equal(BigInt.asUintN(64, vmA.ex.load64(baseAddr + BigInt(512 * 1024))), 0n);

    const statsABeforeWrite = diskA.stats();
    const statsBBeforeWrite = diskB.stats();
    console.log('[test] VM A stats after lazy reads:', statsABeforeWrite);
    console.log('[test] VM B stats after lazy reads:', statsBBeforeWrite);

    assert.ok(
      statsABeforeWrite.arenaMmapPages > 0,
      `expected VM A arenaMmapPages > 0, got ${statsABeforeWrite.arenaMmapPages}`
    );
    assert.ok(
      statsBBeforeWrite.arenaMmapPages > 0,
      `expected VM B arenaMmapPages > 0, got ${statsBBeforeWrite.arenaMmapPages}`
    );
    if (hostPageSize() > DAX_PAGE_SIZE) {
      assert.ok(
        statsABeforeWrite.readCopyPages > 0,
        `expected VM A readCopyPages > 0 for unaligned 4 KiB extent on ${hostPageSize()}-byte host pages`
      );
    }

    // 2c. Isolated COW writes: VM A writes page X (0x0000), VM B writes page Y (0x1000)
    const pageX = 0n;
    const pageY = BigInt(DAX_PAGE_SIZE);
    vmA.ex.store64(baseAddr + pageX, 0xaaaa_1111_2222_3333n);
    vmA.ex.store64(baseAddr + BigInt(3 * DAX_PAGE_SIZE), 0xaaaa_4444_5555_6666n);
    vmB.ex.store64(baseAddr + pageY, 0xbbbb_7777_8888_9999n);

    // Verify ZERO cross-contamination between VM A and VM B!
    assert.equal(BigInt.asUintN(64, vmA.ex.load64(baseAddr + pageX)), 0xaaaa_1111_2222_3333n);
    assert.equal(
      BigInt.asUintN(64, vmA.ex.load64(baseAddr + pageY)),
      0xba5e_0000_0000_1000n,
      'VM B write to page Y must NOT leak into VM A'
    );
    assert.equal(
      BigInt.asUintN(64, vmB.ex.load64(baseAddr + pageX)),
      0xba5e_0000_0000_0000n,
      'VM A write to page X must NOT leak into VM B'
    );
    assert.equal(BigInt.asUintN(64, vmB.ex.load64(baseAddr + pageY)), 0xbbbb_7777_8888_9999n);

    // 2d. O(dirty) commit on VM A (only 2 pages dirtied!)
    const dirtyCommittedA = diskA.commit();
    assert.equal(dirtyCommittedA, 2, `expected exactly 2 dirty pages committed on VM A, got ${dirtyCommittedA}`);
    assert.equal(diskA.commit(), 0, 'second commit with no new writes must commit 0 pages');

    // 2e. Reclaim cold clean pages on VM A, then re-fault and verify committed writes survive
    const reclaimedA = diskA.reclaim();
    assert.ok(reclaimedA > 0, `expected reclaim() to release clean pages, got ${reclaimedA}`);
    const arenaBeforeRefault = diskA.stats().arenaMmapPages;
    assert.equal(BigInt.asUintN(64, vmA.ex.load64(baseAddr + pageX)), 0xaaaa_1111_2222_3333n);
    assert.equal(
      BigInt.asUintN(64, vmA.ex.load64(baseAddr + BigInt(3 * DAX_PAGE_SIZE))),
      0xaaaa_4444_5555_6666n
    );
    console.log(
      `[test] VM A after reclaim(${reclaimedA}) + re-fault: arenaMmapPages ${arenaBeforeRefault} -> ${diskA.stats().arenaMmapPages}`
    );

    // 2f. Close VM A & VM B, reopen VM A's cell in a fresh memory64 Wasm instance -> verify persistence!
    diskA.close();
    diskB.close();

    const reopenedA = CladefsDaxDisk.open({
      tenant: cellA.tenant,
      cell: cellA.cell,
      windowLen: WINDOW_LEN,
      physBase: PHYS_BASE,
    });
    assert.equal(reopenedA.diskSize, INITIAL_DISK_SIZE);
    const vmA2 = instantiateVm(wasmModule, reopenedA, RAM_BYTES, PHYS_BASE, WINDOW_LEN);

    assert.equal(BigInt.asUintN(64, vmA2.ex.load64(baseAddr + pageX)), 0xaaaa_1111_2222_3333n);
    assert.equal(
      BigInt.asUintN(64, vmA2.ex.load64(baseAddr + BigInt(3 * DAX_PAGE_SIZE))),
      0xaaaa_4444_5555_6666n
    );
    assert.equal(BigInt.asUintN(64, vmA2.ex.load64(baseAddr + pageY)), 0xba5e_0000_0000_1000n);
    assert.equal(
      BigInt.asUintN(64, vmA2.ex.load64(baseAddr + BigInt(256 * 1024 + DAX_PAGE_SIZE))),
      0x0000_cafe_babe_1234n
    );

    // 2g. Test `unmap` (both sub-host-page 4 KiB discard at page 0 AND full host-page discard at 64 KiB)
    // First dirty page 0 again to verify unmapping an already-dirty page discards it cleanly!
    vmA2.ex.store64(baseAddr + 0n, 0xdead_beef_dead_beefn);
    reopenedA.unmap(0, DAX_PAGE_SIZE); // 4 KiB discard inside first 16 KiB host page
    reopenedA.unmap(64 * 1024, 64 * 1024); // full 64 KiB discard

    // Live sibling page 1 (offset 4096) and page 3 (offset 12288) must be intact!
    assert.equal(BigInt.asUintN(64, vmA2.ex.load64(baseAddr + 0n)), 0n, 'discarded page 0 must read zeros immediately');
    assert.equal(BigInt.asUintN(64, vmA2.ex.load64(baseAddr + pageY)), 0xba5e_0000_0000_1000n, 'sibling page 1 must stay intact');
    assert.equal(
      BigInt.asUintN(64, vmA2.ex.load64(baseAddr + BigInt(3 * DAX_PAGE_SIZE))),
      0xaaaa_4444_5555_6666n,
      'sibling page 3 must stay intact'
    );
    assert.equal(BigInt.asUintN(64, vmA2.ex.load64(baseAddr + 65536n)), 0n, 'discarded 64 KiB region must read zeros');

    // 2h. Test online `resize` (grow from 1 MiB -> 2 MiB) and write into newly grown region
    const GROWN_DISK_SIZE = 2 * 1024 * 1024;
    reopenedA.resize(GROWN_DISK_SIZE);
    assert.equal(reopenedA.diskSize, GROWN_DISK_SIZE);
    const grownOff = BigInt(INITIAL_DISK_SIZE + 16 * 1024);
    assert.equal(BigInt.asUintN(64, vmA2.ex.load64(baseAddr + grownOff)), 0n);
    vmA2.ex.store64(baseAddr + grownOff, 0x9988_7766_5544_3322n);

    // Commit discards + grown write, detach, close, and reopen in a third fresh Wasm instance!
    const committedA2 = reopenedA.commit();
    assert.equal(committedA2, 1, `expected only the 1 grown page dirty, got ${committedA2}`);
    console.log('[test] VM A2 final stats:', reopenedA.stats());
    reopenedA.detach();
    reopenedA.close();

    // 2i. Third fresh Wasm instance: verify unmaps stayed zero AND resized tail persisted!
    const reopenedA3 = CladefsDaxDisk.open({
      tenant: cellA.tenant,
      cell: cellA.cell,
      windowLen: WINDOW_LEN,
      physBase: PHYS_BASE,
    });
    assert.equal(reopenedA3.diskSize, GROWN_DISK_SIZE);
    const vmA3 = instantiateVm(wasmModule, reopenedA3, RAM_BYTES, PHYS_BASE, WINDOW_LEN);

    assert.equal(BigInt.asUintN(64, vmA3.ex.load64(baseAddr + 0n)), 0n, 'discarded page 0 persisted as zero');
    assert.equal(BigInt.asUintN(64, vmA3.ex.load64(baseAddr + 65536n)), 0n, 'discarded 64 KiB persisted as zero');
    assert.equal(
      BigInt.asUintN(64, vmA3.ex.load64(baseAddr + BigInt(3 * DAX_PAGE_SIZE))),
      0xaaaa_4444_5555_6666n,
      'untouched sibling page 3 persisted'
    );
    assert.equal(
      BigInt.asUintN(64, vmA3.ex.load64(baseAddr + grownOff)),
      0x9988_7766_5544_3322n,
      'online resize grown page persisted'
    );

    // Out-of-bounds access past diskSize must trap with WebAssembly.RuntimeError
    assert.throws(
      () => vmA3.ex.load64(baseAddr + BigInt(GROWN_DISK_SIZE)),
      WebAssembly.RuntimeError,
      'access past diskSize must trap OOB'
    );

    console.log('[test] VM A3 stats:', reopenedA3.stats());
    reopenedA3.close();

    // =========================================================================
    // 3. Hardening tests (ported cladefs DAX disk invariants)
    // =========================================================================

    // 3a. Untrusted Wasm access into `[ramBytes, physBase)` PROT_NONE hole must throw
    //     WebAssembly.RuntimeError (never SIGSEGV / crash Node!).
    {
      const holeDisk = CladefsDaxDisk.fork({
        from: v1,
        capacity: CELL_CAPACITY,
        windowLen: WINDOW_LEN,
        physBase: PHYS_BASE,
      });
      const holeVm = instantiateVm(wasmModule, holeDisk, RAM_BYTES, PHYS_BASE, WINDOW_LEN);
      // Last valid 8 bytes of guest RAM succeed with 0 faults
      holeVm.ex.store64(BigInt(RAM_BYTES - 8), 0xfeed_face_cafe_beefn);
      assert.equal(BigInt.asUintN(64, holeVm.ex.load64(BigInt(RAM_BYTES - 8))), 0xfeed_face_cafe_beefn);
      // Probing start, middle, and end of `[ramBytes, physBase)` PROT_NONE guard hole traps cleanly
      for (const probe of [
        BigInt(RAM_BYTES),
        BigInt(RAM_BYTES + 4096),
        BigInt(PHYS_BASE / 2),
        BigInt(PHYS_BASE - 8),
      ]) {
        assert.throws(
          () => holeVm.ex.load64(probe),
          WebAssembly.RuntimeError,
          `load64 in PROT_NONE hole at 0x${probe.toString(16)} must trap cleanly`
        );
        assert.throws(
          () => holeVm.ex.store64(probe, 0x1234n),
          WebAssembly.RuntimeError,
          `store64 in PROT_NONE hole at 0x${probe.toString(16)} must trap cleanly`
        );
      }
      // Valid DAX reads at physBase still succeed cleanly after trapped hole probes
      assert.equal(BigInt.asUintN(64, holeVm.ex.load64(baseAddr)), 0xba5e_0000_0000_0000n);
      holeDisk.close();
      console.log('[test] 3a PASS: PROT_NONE [ramBytes, physBase) guard hole traps cleanly');
    }

    // 3b. `dirty_list` overflow fallback (dirtying > dirtyCap pages before commit)
    {
      const DIRTY_CAP = 4;
      const DIRTY_PAGES = 24; // 6x dirtyCap, mix of contiguous and strided pages
      const ovDisk = CladefsDaxDisk.fork({
        from: v1,
        capacity: CELL_CAPACITY,
        windowLen: WINDOW_LEN,
        physBase: PHYS_BASE,
      });
      const ovCell = ovDisk.cellId;
      const ovVm = instantiateVm(wasmModule, ovDisk, RAM_BYTES, PHYS_BASE, WINDOW_LEN, {
        dirtyCap: DIRTY_CAP,
      });

      const targets = [];
      for (let i = 0; i < DIRTY_PAGES; i++) {
        // Mix contiguous pages (0..7) and strided pages across the disk
        const pageIdx = i < 8 ? i : 16 + (i - 8) * 3;
        const val = 0x0f10_0000_0000_0000n + BigInt(pageIdx);
        targets.push({ pageIdx, val });
        ovVm.ex.store64(baseAddr + BigInt(pageIdx * DAX_PAGE_SIZE), val);
      }

      const committed = ovDisk.commit();
      assert.equal(
        committed,
        DIRTY_PAGES,
        `dirty_list overflow fallback must commit all ${DIRTY_PAGES} pages (got ${committed})`
      );
      ovDisk.close();

      // Reopen in a fresh memory64 Wasm instance and verify 100% persistence of every page
      const ovReopen = CladefsDaxDisk.open({
        tenant: ovCell.tenant,
        cell: ovCell.cell,
        windowLen: WINDOW_LEN,
        physBase: PHYS_BASE,
      });
      const ovVm2 = instantiateVm(wasmModule, ovReopen, RAM_BYTES, PHYS_BASE, WINDOW_LEN);
      for (const { pageIdx, val } of targets) {
        assert.equal(
          BigInt.asUintN(64, ovVm2.ex.load64(baseAddr + BigInt(pageIdx * DAX_PAGE_SIZE))),
          val,
          `overflow-committed page ${pageIdx} must persist across reopen`
        );
      }
      ovReopen.close();
      console.log(`[test] 3b PASS: dirty_list overflow (dirtyCap=${DIRTY_CAP}, dirtied=${DIRTY_PAGES}) persisted 100%`);
    }

    // 3c. `privateBudgetBytes` automatic post-commit reclaim under pressure + clean re-faulting
    {
      const budgetDisk = CladefsDaxDisk.fork({
        from: v1,
        capacity: CELL_CAPACITY,
        windowLen: WINDOW_LEN,
        physBase: PHYS_BASE,
        privateBudgetBytes: 32 * 1024, // 8 x 4 KiB pages
      });
      const budgetVm = instantiateVm(wasmModule, budgetDisk, RAM_BYTES, PHYS_BASE, WINDOW_LEN);

      // Dirty 16 pages (64 KiB > 32 KiB budget) -> commit() must trigger automatic reclaim!
      for (let i = 0; i < 16; i++) {
        budgetVm.ex.store64(baseAddr + BigInt(i * DAX_PAGE_SIZE), 0xbb00_0000_0000_0000n + BigInt(i));
      }
      const committed = budgetDisk.commit();
      assert.equal(committed, 16);
      const afterCommit = budgetDisk.stats();
      assert.ok(
        afterCommit.reclaimedPages >= 16,
        `expected automatic post-commit reclaim >= 16 pages, got ${afterCommit.reclaimedPages}`
      );
      const arenaBefore = afterCommit.arenaMmapPages;

      // Re-reading all 16 pages cleanly re-faults from shared arena with exact committed bytes
      for (let i = 0; i < 16; i++) {
        assert.equal(
          BigInt.asUintN(64, budgetVm.ex.load64(baseAddr + BigInt(i * DAX_PAGE_SIZE))),
          0xbb00_0000_0000_0000n + BigInt(i)
        );
      }
      const afterRefault = budgetDisk.stats();
      assert.ok(
        afterRefault.arenaMmapPages > arenaBefore,
        `re-faulting after auto-reclaim must re-map from shared arena (${arenaBefore} -> ${afterRefault.arenaMmapPages})`
      );
      budgetDisk.close();
      console.log(
        `[test] 3c PASS: privateBudgetBytes auto-reclaimed ${afterCommit.reclaimedPages} pages, ` +
          `re-faulted arenaMmapPages ${arenaBefore} -> ${afterRefault.arenaMmapPages}`
      );
    }

    // 3d. Abrupt drop / crash simulation: uncommitted dirty writes discarded, committed state intact
    {
      const crashDisk = CladefsDaxDisk.fork({
        from: v1,
        capacity: CELL_CAPACITY,
        windowLen: WINDOW_LEN,
        physBase: PHYS_BASE,
      });
      const crashCell = crashDisk.cellId;
      const crashVm = instantiateVm(wasmModule, crashDisk, RAM_BYTES, PHYS_BASE, WINDOW_LEN);

      // Establish a durable committed state on pages 0 and 4
      crashVm.ex.store64(baseAddr + 0n, 0x1111_2222_3333_4444n);
      crashVm.ex.store64(baseAddr + BigInt(4 * DAX_PAGE_SIZE), 0x5555_6666_7777_8888n);
      assert.equal(crashDisk.commit(), 2);

      // Write uncommitted dirty modifications to pages 0, 4, and 8 WITHOUT calling commit()
      crashVm.ex.store64(baseAddr + 0n, 0xbad0_0000_0000_0001n);
      crashVm.ex.store64(baseAddr + BigInt(4 * DAX_PAGE_SIZE), 0xbad0_0000_0000_0002n);
      crashVm.ex.store64(baseAddr + BigInt(8 * DAX_PAGE_SIZE), 0xbad0_0000_0000_0003n);

      // Simulate abrupt crash / drop without committing dirty pages
      crashDisk.close({ commit: false });

      // Reopen in a fresh memory64 Wasm instance -> committed state intact, dirty writes absent
      const recovered = CladefsDaxDisk.open({
        tenant: crashCell.tenant,
        cell: crashCell.cell,
        windowLen: WINDOW_LEN,
        physBase: PHYS_BASE,
      });
      const recVm = instantiateVm(wasmModule, recovered, RAM_BYTES, PHYS_BASE, WINDOW_LEN);
      assert.equal(
        BigInt.asUintN(64, recVm.ex.load64(baseAddr + 0n)),
        0x1111_2222_3333_4444n,
        'committed page 0 must survive abrupt drop uncorrupted'
      );
      assert.equal(
        BigInt.asUintN(64, recVm.ex.load64(baseAddr + BigInt(4 * DAX_PAGE_SIZE))),
        0x5555_6666_7777_8888n,
        'committed page 4 must survive abrupt drop uncorrupted'
      );
      assert.equal(
        BigInt.asUintN(64, recVm.ex.load64(baseAddr + BigInt(8 * DAX_PAGE_SIZE))),
        0xba5e_0000_0000_8000n,
        'uncommitted write on page 8 must NOT leak across abrupt drop'
      );
      recovered.close();

      // Also verify abandoned handle finalized by GC does not commit uncommitted writes or crash
      (() => {
        const abandoned = CladefsDaxDisk.open({
          tenant: crashCell.tenant,
          cell: crashCell.cell,
          windowLen: WINDOW_LEN,
          physBase: PHYS_BASE,
        });
        const abVm = instantiateVm(wasmModule, abandoned, RAM_BYTES, PHYS_BASE, WINDOW_LEN);
        abVm.ex.store64(baseAddr + 0n, 0xdead_c0de_dead_c0den);
        // Intentionally drop `abandoned` and `abVm` without calling detach() or close().
      })();
      if (typeof globalThis.gc === 'function') {
        for (let i = 0; i < 4; i++) {
          globalThis.gc();
          await new Promise((r) => setImmediate(r));
        }
      }
      const recoveredAfterGc = CladefsDaxDisk.open({
        tenant: crashCell.tenant,
        cell: crashCell.cell,
        windowLen: WINDOW_LEN,
        physBase: PHYS_BASE,
      });
      const recGcVm = instantiateVm(wasmModule, recoveredAfterGc, RAM_BYTES, PHYS_BASE, WINDOW_LEN);
      assert.equal(
        BigInt.asUintN(64, recGcVm.ex.load64(baseAddr + 0n)),
        0x1111_2222_3333_4444n,
        'GC-abandoned uncommitted dirty write must not corrupt committed state'
      );
      recoveredAfterGc.close();
      console.log('[test] 3d PASS: abrupt drop (close({commit:false}) + GC abandon) preserves committed state');
    }

    // =========================================================================
    // 4. Shared external `cladefsd` Unix socket (`serveVmSocket` + `connectDaemon`)
    // =========================================================================
    {
      const sockPath = `/tmp/cladefs-dax-test-${process.pid}.sock`;
      rmSync(sockPath, { force: true });
      try {
        serveVmSocket(sockPath);

        // Open an embedded disk first to record the host daemon's arena inode.
        const embRef = CladefsDaxDisk.fork({
          from: v1,
          capacity: CELL_CAPACITY,
          windowLen: WINDOW_LEN,
          physBase: PHYS_BASE,
        });
        const embInos = embRef.stats().arenaInos;
        assert.ok(embInos.length > 0, 'embedded disk should report arenaInos');
        assert.equal(embRef.stats().externalDaemon, false);

        // Connect over the Unix socket (`connectDaemon`) as an external VM client (the exact path
        // an `unkernel` worker uses when sharing a single `cladefsd` with HVF or KVM VMs).
        connectDaemon({ socket: sockPath });
        assert.equal(connectedDaemonSocket(), sockPath);

        const extDisk = CladefsDaxDisk.fork({
          from: v1,
          capacity: CELL_CAPACITY,
          windowLen: WINDOW_LEN,
          physBase: PHYS_BASE,
        });
        const extCell = extDisk.cellId;
        const extVm = instantiateVm(wasmModule, extDisk, RAM_BYTES, PHYS_BASE, WINDOW_LEN);

        // Demand-fault offset 0 via external `cladefsd` `MAP_WARM` + `V8CustomStage`
        assert.equal(BigInt.asUintN(64, extVm.ex.load64(baseAddr + 0n)), 0xba5e_0000_0000_0000n);
        const sExt = extDisk.stats();
        assert.equal(sExt.externalDaemon, true);
        assert.ok(sExt.arenaMmapPages > 0, `expected external arenaMmapPages > 0, got ${sExt.arenaMmapPages}`);
        assert.ok(
          sExt.arenaInos.some((ino) => embInos.includes(ino)),
          `external arenaInos ${sExt.arenaInos} must share inode with embedded ${embInos}`
        );

        // Isolated COW write + commit + reclaim + re-fault over external socket
        extVm.ex.store64(baseAddr + 0n, 0x54a7_edca_c4e0_0001n);
        assert.equal(extDisk.commit(), 1);
        assert.ok(extDisk.reclaim() > 0);
        assert.equal(BigInt.asUintN(64, extVm.ex.load64(baseAddr + 0n)), 0x54a7_edca_c4e0_0001n);

        // External keepLast must fail explicitly rather than being silently ignored (#2537)
        assert.throws(() => extDisk.makeVersion(3), /keepLast/i);

        // External detach + reattach on the SAME disk handle must succeed cleanly (#2536)
        extDisk.detach();
        const extMem2 = CladefsDaxDisk.createMemory(RAM_BYTES, PHYS_BASE + WINDOW_LEN);
        extDisk.attachMemory(extMem2, { physBase: PHYS_BASE, windowLen: WINDOW_LEN });
        const extInst2 = new WebAssembly.Instance(wasmModule, { env: { mem: extMem2 } });
        assert.equal(BigInt.asUintN(64, extInst2.exports.load64(baseAddr + 0n)), 0x54a7_edca_c4e0_0001n);

        extDisk.close();
        embRef.close();

        // Reopen over external socket and verify persistence
        const extReopen = CladefsDaxDisk.open({
          tenant: extCell.tenant,
          cell: extCell.cell,
          windowLen: WINDOW_LEN,
          physBase: PHYS_BASE,
        });
        const extVm2 = instantiateVm(wasmModule, extReopen, RAM_BYTES, PHYS_BASE, WINDOW_LEN);
        assert.equal(BigInt.asUintN(64, extVm2.ex.load64(baseAddr + 0n)), 0x54a7_edca_c4e0_0001n);
        extReopen.close();

        disconnectDaemon();
        assert.equal(connectedDaemonSocket(), null);
        console.log('[test] 4 PASS: external cladefsd Unix socket shares arena inode & page cache:', sExt);
      } finally {
        disconnectDaemon();
        rmSync(sockPath, { force: true });
      }
    }

    // =========================================================================
    // 5. Review 412 safety & API boundary regression checks
    // =========================================================================
    {
      // 5a. Unattached write + default close() flushes cleanly (#2535)
      const unatt = CladefsDaxDisk.create({
        capacity: CELL_CAPACITY,
        diskSize: 64 * 1024,
        windowLen: WINDOW_LEN,
        physBase: PHYS_BASE,
      });
      const unattId = unatt.cellId;
      const seed = Buffer.alloc(4096, 0x5c);
      unatt.write(0, seed);
      // SharedArrayBuffer-backed TypedArray must be rejected for direct I/O (#2546)
      const sabView = new Uint8Array(new SharedArrayBuffer(4096));
      assert.throws(() => unatt.write(0, sabView), /SharedArrayBuffer/i);
      assert.throws(() => unatt.read(0, sabView), /SharedArrayBuffer/i);
      unatt.close(); // default commitDirty=true must flush unattached writes!

      const checkUnatt = CladefsDaxDisk.open({
        tenant: unattId.tenant,
        cell: unattId.cell,
        readOnly: true,
        windowLen: WINDOW_LEN,
        physBase: PHYS_BASE,
      });
      const readBack = Buffer.alloc(4096);
      assert.equal(checkUnatt.read(0, readBack), 4096);
      assert.equal(readBack[0], 0x5c);

      // 5b. ramLimit exceeding actual allocated ramBytes must be rejected (#2543),
      //     unregistered growable WebAssembly.Memory & physBase < byteLength must be rejected (#2713),
      //     and ordinary ArrayBuffer views must be bounded to RAM_BYTES (#2531).
      const unregisteredMem = new WebAssembly.Memory({ initial: 4n, maximum: 64n, address: 'i64' });
      assert.throws(
        () => checkUnatt.attachMemory(unregisteredMem, { physBase: PHYS_BASE, windowLen: WINDOW_LEN }),
        /createExternalMemory64/i
      );
      const guardMem = CladefsDaxDisk.createMemory(RAM_BYTES, PHYS_BASE + WINDOW_LEN);
      assert.equal(guardMem.buffer.byteLength, RAM_BYTES);
      assert.throws(() => new Uint8Array(guardMem.buffer, RAM_BYTES, 4096), RangeError);
      assert.throws(
        () => checkUnatt.attachMemory(guardMem, { ramLimit: PHYS_BASE, physBase: PHYS_BASE, windowLen: WINDOW_LEN }),
        /exceeds WebAssembly\.Memory RW prefix/i
      );
      assert.throws(
        () => checkUnatt.attachMemory(guardMem, { ramLimit: 0, physBase: RAM_BYTES - 65536, windowLen: WINDOW_LEN }),
        /JS-visible byteLength/i
      );

      // 5b2. makeVersion() on a read-only opened disk must succeed without writer-only flush (#2728).
      const roVer = checkUnatt.makeVersion();
      assert.ok(roVer.version >= 1n, 'readOnly makeVersion must return a valid version');

      // Attach cleanly (ramLimit auto-derived from backing store's actual RAM_BYTES!)
      checkUnatt.attachMemory(guardMem, { physBase: PHYS_BASE, windowLen: WINDOW_LEN });

      // 5c. Direct disk.read / disk.write rejected while attached (#2544)
      assert.throws(() => checkUnatt.read(0, readBack), /while attached/i);

      // 5d. Read-only DAX traps Wasm writes even after page is mapped clean (#2529)
      const roInst = new WebAssembly.Instance(wasmModule, { env: { mem: guardMem } });
      assert.equal(roInst.exports.load32(baseAddr), 0x5c5c5c5c);
      assert.throws(() => roInst.exports.store32(baseAddr, 0x12345678), WebAssembly.RuntimeError);
      assert.throws(() => roInst.exports.store64(baseAddr, 0x1122334455667788n), WebAssembly.RuntimeError);
      assert.equal(roInst.exports.load32(baseAddr), 0x5c5c5c5c);

      // 5e. Duplicate attachment of a second disk onto the same WebAssembly.Memory rejected (#2534)
      const dupDisk = CladefsDaxDisk.fork({
        from: v1,
        capacity: CELL_CAPACITY,
        windowLen: WINDOW_LEN,
        physBase: PHYS_BASE,
      });
      assert.throws(
        () => dupDisk.attachMemory(guardMem, { physBase: PHYS_BASE, windowLen: WINDOW_LEN }),
        /already has an active/i
      );
      dupDisk.close();
      checkUnatt.close();

      // 5f. After detach/close, accessing the detached DAX window traps cleanly as OOB (#2521)
      assert.throws(() => roInst.exports.load32(baseAddr), WebAssembly.RuntimeError);

      // 5g. Discard -> rewrite -> commit must persist the rewritten bytes (#2707), and a
      //     rejected resize must preserve `diskSize` (#2727).
      const rwDisk = CladefsDaxDisk.fork({
        from: v1,
        capacity: CELL_CAPACITY,
        windowLen: WINDOW_LEN,
        physBase: PHYS_BASE,
      });
      const rwCellId = rwDisk.cellId;
      const rwVm = instantiateVm(wasmModule, rwDisk, RAM_BYTES, PHYS_BASE, WINDOW_LEN);
      rwVm.ex.store64(baseAddr, 0x1111_2222_3333_4444n);
      rwDisk.unmap(0, DAX_PAGE_SIZE);
      rwVm.ex.store64(baseAddr, 0x5555_6666_7777_8888n);
      const rwCommitted = rwDisk.commit();
      assert.equal(rwCommitted, 1, 'rewritten page after discard must be committed');
      const prevDiskSize = rwDisk.diskSize;
      assert.throws(() => rwDisk.resize(WINDOW_LEN + DAX_PAGE_SIZE));
      assert.equal(rwDisk.diskSize, prevDiskSize, 'failed resize must preserve diskSize');
      rwDisk.close();

      const rwCheck = CladefsDaxDisk.open({
        tenant: rwCellId.tenant,
        cell: rwCellId.cell,
        readOnly: true,
        windowLen: WINDOW_LEN,
        physBase: PHYS_BASE,
      });
      const rwCheckBuf = Buffer.alloc(8);
      assert.equal(rwCheck.read(0, rwCheckBuf), 8);
      assert.equal(rwCheckBuf.readBigUInt64LE(0), 0x5555_6666_7777_8888n);
      rwCheck.close();

      // 5h. Direct `disk.write()` followed immediately by `attachMemory()` (without manual commit)
      //     must flush buffered writes so Wasm reads see them immediately (#2806).
      const directSeed = CladefsDaxDisk.create({
        capacity: CELL_CAPACITY,
        diskSize: 64 * 1024,
        windowLen: WINDOW_LEN,
        physBase: PHYS_BASE,
      });
      const directBuf = Buffer.alloc(4096);
      directBuf.writeBigUInt64LE(0xfeed_face_1234_5678n, 0);
      directSeed.write(0, directBuf);
      // Do NOT call directSeed.commit() — attachMemory() must flush buffered direct writes!
      const directVm = instantiateVm(wasmModule, directSeed, RAM_BYTES, PHYS_BASE, WINDOW_LEN);
      assert.equal(
        BigInt.asUintN(64, directVm.ex.load64(baseAddr)),
        0xfeed_face_1234_5678n,
        'attachMemory must flush prior direct disk.write() so Wasm sees seeded bytes'
      );
      directSeed.close();

      console.log('[test] 5 PASS: review-412 & review-434 safety/boundary checks passed');
    }

    // Trigger GC if exposed, then drain & stop daemon cleanly.
    if (typeof globalThis.gc === 'function') {
      globalThis.gc();
    }
    stopDaemon(30_000);
    assert.equal(isDaemonRunning(), false);

    console.log('[PASS] All cladefs_node_dax zero-copy shared-arena DAX & hardening tests passed!');
  } finally {
    rmSync(workDir, { recursive: true, force: true });
  }
}

main().catch((err) => {
  console.error('[FAIL]', err);
  process.exit(1);
});
