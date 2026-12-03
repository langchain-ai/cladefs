// SPDX-License-Identifier: BSD-3-Clause
// Copyright 2026 The cladefs Authors. All rights reserved.
//
// Full-stack E2E integration test:
// Two concurrent Linux 7.3 unkernel VMs (memory64 + kwdax + XFS -o dax=always,discard)
// running on patched Node/V8 (`node_wasm_dax_*`), both forked from a single immutable
// cladefs XFS cell version via `CladefsDaxDisk`, followed by online xfs_growfs,
// `/proc/kwpark`, `reclaim()` + clean re-faulting, and persistence verification in a 3rd VM.
//
// Required environment variables:
//   UNKERNEL_DIR       Path to an `unkernel` checkout (provides `js/node.ts`)
//   UNKERNEL_E2E_DIR   Directory containing `vmlinux`, `base.cpio`, `bin/`, and `test-384m.xfs`
//                      (or override individually via UNKERNEL_KERNEL, UNKERNEL_INITRD,
//                       UNKERNEL_BIN_DIR, UNKERNEL_XFS_IMAGE).

import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

import {
  CladefsDaxDisk,
  hostPageSize,
  startDaemon,
  stopDaemon,
} from "../index.mjs";

function usageAndExit(reason) {
  console.error(`Error: ${reason}\n`);
  console.error(
    "Usage:\n" +
      "  UNKERNEL_DIR=/path/to/unkernel \\\n" +
      "  UNKERNEL_E2E_DIR=/path/to/unkernel-dax-e2e \\\n" +
      "  /path/to/patched/node crates/cladefs_node_dax/test/test-unkernel-xfs-dax.mjs\n\n" +
      "Optional per-artifact overrides (instead of UNKERNEL_E2E_DIR):\n" +
      "  UNKERNEL_KERNEL     Path to arch/wasm memory64 vmlinux\n" +
      "  UNKERNEL_INITRD     Path to base.cpio initrd\n" +
      "  UNKERNEL_BIN_DIR    Directory containing guest `daxtest` helper binary\n" +
      "  UNKERNEL_XFS_IMAGE  Path to 384 MiB sparse XFS image (test-384m.xfs)"
  );
  process.exit(2);
}

function resolvePaths() {
  const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../..");
  const unkernelDir = process.env.UNKERNEL_DIR || path.join(repoRoot, "vendor", "unkernel");
  const unkernelNodeEntry = path.join(path.resolve(unkernelDir), "js", "node.ts");
  if (!fs.existsSync(unkernelNodeEntry)) {
    usageAndExit(
      `unkernel entrypoint not found: ${unkernelNodeEntry} (run \`git submodule update --init vendor/unkernel\` or set UNKERNEL_DIR)`
    );
  }

  const e2eDir = process.env.UNKERNEL_E2E_DIR ? path.resolve(process.env.UNKERNEL_E2E_DIR) : null;
  const pick = (envName, fallbackName) => {
    if (process.env[envName]) return path.resolve(process.env[envName]);
    if (e2eDir) return path.join(e2eDir, fallbackName);
    usageAndExit(`set UNKERNEL_E2E_DIR or ${envName}`);
  };

  const kernelPath = pick("UNKERNEL_KERNEL", "vmlinux");
  const initrdPath = pick("UNKERNEL_INITRD", "base.cpio");
  const binDir = pick("UNKERNEL_BIN_DIR", "bin");
  const srcXfs = pick("UNKERNEL_XFS_IMAGE", "test-384m.xfs");

  for (const [label, p] of [
    ["UNKERNEL_KERNEL", kernelPath],
    ["UNKERNEL_INITRD", initrdPath],
    ["UNKERNEL_BIN_DIR", binDir],
    ["UNKERNEL_XFS_IMAGE", srcXfs],
  ]) {
    if (!fs.existsSync(p)) {
      usageAndExit(`${label} does not exist: ${p}`);
    }
  }

  return { unkernelNodeEntry, kernelPath, initrdPath, binDir, srcXfs };
}

const DISK_384M = 384 * 1024 * 1024;
const WINDOW_512M = 512 * 1024 * 1024;
const KERNEL_TROUBLE = /WARNING|BUG|Oops|Call trace|INFO: rcu| stall|blocked for more/;

function seedSparseXfsIntoCell(disk, filePath, diskBytes) {
  const fd = fs.openSync(filePath, "r");
  const chunkSize = 1024 * 1024; // 1 MiB
  const buf = Buffer.allocUnsafe(chunkSize);
  let nonZeroBytes = 0;
  let totalBytes = 0;
  try {
    let off = 0;
    while (off < diskBytes) {
      const n = fs.readSync(fd, buf, 0, Math.min(chunkSize, diskBytes - off), off);
      if (n <= 0) break;
      // Write only non-zero 4 KiB pages (keeps the sparse XFS cell compact)
      let runStart = -1;
      for (let p = 0; p < n; p += 4096) {
        let nz = false;
        for (let i = p; i < p + 4096; i += 8) {
          if (
            buf[i] |
            buf[i + 1] |
            buf[i + 2] |
            buf[i + 3] |
            buf[i + 4] |
            buf[i + 5] |
            buf[i + 6] |
            buf[i + 7]
          ) {
            nz = true;
            break;
          }
        }
        if (nz) {
          if (runStart < 0) runStart = p;
        } else if (runStart >= 0) {
          disk.write(off + runStart, buf.subarray(runStart, p));
          nonZeroBytes += p - runStart;
          runStart = -1;
        }
      }
      if (runStart >= 0) {
        disk.write(off + runStart, buf.subarray(runStart, n));
        nonZeroBytes += n - runStart;
      }
      off += n;
      totalBytes = off;
    }
  } finally {
    fs.closeSync(fd);
  }
  return { nonZeroBytes, totalBytes };
}

function fmtStats(label, disk) {
  const s = disk.stats();
  console.log(
    `[cladefs-dax ${label}] arenaMmap=${s.arenaMmapPages} readCopy=${s.readCopyPages} zero=${s.zeroPages} ` +
      `faults=${s.missingFaults} dirtyCommitted=${s.dirtyPagesCommitted} commits=${s.commits} ` +
      `reclaimed=${s.reclaimedPages} pinnedHostPages=${s.pinnedHostPages} hostPS=${s.hostPageSize}`
  );
  return s;
}

async function main() {
  const { unkernelNodeEntry, kernelPath, initrdPath, binDir, srcXfs } = resolvePaths();
  const { createKernel, loadKernelModule, nodeFs } = await import(
    pathToFileURL(unkernelNodeEntry).href
  );

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "unkernel-cladefs-e2e-"));
  const keyFile = path.join(tmpDir, "master.key");
  fs.writeFileSync(keyFile, crypto.randomBytes(32), { mode: 0o600 });

  console.log("=== Full-Stack E2E: unkernel Linux 7.3 + XFS -o dax=always + cladefs_node_dax ===");
  console.log(`hostPageSize=${hostPageSize()}, tmpDir=${tmpDir}`);

  startDaemon({
    dir: tmpDir,
    masterKeyFile: keyFile,
    memoryBytes: 512 * 1024 * 1024,
    diskHeadroomBytes: 1 * 1024 * 1024,
  });

  try {
    const mod = await loadKernelModule(fs.readFileSync(kernelPath));
    const initrd = fs.readFileSync(initrdPath);

    // 1. Seed sparse 384 MiB XFS image into base cladefs cell & mint immutable version v1
    const tSeed0 = performance.now();
    const baseDisk = CladefsDaxDisk.create({
      capacity: WINDOW_512M,
      diskSize: DISK_384M,
      windowLen: WINDOW_512M,
    });
    const { nonZeroBytes } = seedSparseXfsIntoCell(baseDisk, srcXfs, DISK_384M);
    const v1 = baseDisk.makeVersion();
    baseDisk.close();
    console.log(
      `Seeded base XFS cell (${(nonZeroBytes / 1024).toFixed(0)} KiB non-zero of 384 MiB) -> ` +
        `version ${v1.tenant}/${v1.cell}@${v1.version} in ${(performance.now() - tSeed0).toFixed(0)} ms`
    );

    // 2. Fork v1 into TWO concurrent Linux 7.3 unkernel VMs (vmA & vmB).
    // `CladefsDaxDisk.attachMemory` automatically guards `[ramBytes, physBase)` via
    // `ramLimit = opts.ramBytes ?? opts.ramLimit ?? physBase`.
    const diskA = CladefsDaxDisk.fork({
      from: v1,
      capacity: WINDOW_512M,
      windowLen: WINDOW_512M,
    });
    const diskB = CladefsDaxDisk.fork({
      from: v1,
      capacity: WINDOW_512M,
      windowLen: WINDOW_512M,
    });

    const bootVm = (disk) =>
      createKernel({
        kernel: mod,
        initrd,
        cmdline: "console=hvc0 rdinit=/init",
        memoryMiB: 512,
        dax: [disk],
        mounts: { "/mnt/test": { fs: nodeFs(binDir), readOnly: true } },
        vsock: true,
      });

    const tBoot0 = performance.now();
    const [vmA, vmB] = await Promise.all([bootVm(diskA), bootVm(diskB)]);
    console.log(`Booted vmA & vmB concurrently in ${(performance.now() - tBoot0).toFixed(0)} ms`);

    try {
      // Mount XFS -o dax=always,discard on BOTH VMs concurrently
      const mountScript = [
        "set -e",
        "test -b /dev/kwdax0",
        "echo dax_flag=$(cat /sys/block/kwdax0/queue/dax)",
        "mkdir -p /mnt/xfs",
        "mount -t xfs -o dax=always,discard /dev/kwdax0 /mnt/xfs",
        "grep /mnt/xfs /proc/mounts",
      ].join("\n");

      const [mA, mB] = await Promise.all([
        vmA.exec("sh", ["-c", mountScript]),
        vmB.exec("sh", ["-c", mountScript]),
      ]);
      assert.equal(mA.exitCode, 0, `vmA mount failed: ${mA.stderr}`);
      assert.equal(mB.exitCode, 0, `vmB mount failed: ${mB.stderr}`);
      assert.match(mA.stdout, /dax_flag=1/);
      assert.match(mA.stdout, /dax=always/);
      assert.match(mB.stdout, /dax_flag=1/);
      assert.match(mB.stdout, /dax=always/);

      fmtStats("vmA after-mount", diskA);
      fmtStats("vmB after-mount", diskB);

      // Concurrent isolated COW writes + mmap + kwemu JIT on BOTH VMs
      const [wA, wB] = await Promise.all([
        vmA.exec("sh", [
          "-c",
          [
            "set -e",
            "/mnt/test/daxtest rw-mmap /mnt/xfs/vmA.bin",
            "echo from-vmA > /mnt/xfs/who.txt",
            "sync",
          ].join("\n"),
        ]),
        vmB.exec("sh", [
          "-c",
          [
            "set -e",
            "/mnt/test/daxtest rw-mmap /mnt/xfs/vmB.bin",
            "echo from-vmB > /mnt/xfs/who.txt",
            "sync",
          ].join("\n"),
        ]),
      ]);
      assert.equal(wA.exitCode, 0, `vmA rw-mmap failed: ${wA.stdout}\n${wA.stderr}`);
      assert.equal(wB.exitCode, 0, `vmB rw-mmap failed: ${wB.stdout}\n${wB.stderr}`);
      assert.match(wA.stdout, /statx:.*dax=1/);
      assert.match(wA.stdout, /mmap-jit: ok/);
      assert.match(wB.stdout, /statx:.*dax=1/);
      assert.match(wB.stdout, /mmap-jit: ok/);

      // Verify strict COW isolation between vmA and vmB
      const [isoA, isoB] = await Promise.all([
        vmA.exec("sh", ["-c", "cat /mnt/xfs/who.txt && test ! -e /mnt/xfs/vmB.bin && echo ISO_A_OK"]),
        vmB.exec("sh", ["-c", "cat /mnt/xfs/who.txt && test ! -e /mnt/xfs/vmA.bin && echo ISO_B_OK"]),
      ]);
      assert.equal(isoA.exitCode, 0, `vmA isolation check failed: ${isoA.stderr}`);
      assert.equal(isoB.exitCode, 0, `vmB isolation check failed: ${isoB.stderr}`);
      assert.match(isoA.stdout, /from-vmA[\s\S]*ISO_A_OK/);
      assert.match(isoB.stdout, /from-vmB[\s\S]*ISO_B_OK/);

      // Online grow vmA (384 MiB -> 512 MiB) + xfs_growfs + write + /proc/kwpark + reclaim
      vmA.dax.resize(0, WINDOW_512M);
      const growA = await vmA.exec("sh", [
        "-c",
        [
          "set -e",
          "for i in 1 2 3 4 5 6 7 8 9 10; do [ $(cat /sys/block/kwdax0/size) -eq 1048576 ] && break; sleep 0.05; done",
          "/mnt/test/daxtest growfs /mnt/xfs 131072",
          "echo vmA-grown > /mnt/xfs/grown.txt",
          "sync",
          "echo 1 > /proc/kwpark",
          "cat /proc/kwpark",
          "dmesg | grep -iE 'WARNING|BUG|Oops|Call trace|Turning off DAX' || true",
        ].join("\n"),
      ]);
      assert.equal(growA.exitCode, 0, `vmA grow/park failed: ${growA.stdout}\n${growA.stderr}`);
      assert.match(growA.stdout, /growfs: blocks 81920 -> 114688/);
      assert.match(growA.stdout, /result 0 .* blocker -/);
      assert.doesNotMatch(growA.stdout, KERNEL_TROUBLE);

      const sA = fmtStats("vmA before-reclaim", diskA);
      const sB = fmtStats("vmB after-cow", diskB);
      const reclaimed = diskA.reclaim();
      console.log(`vmA reclaimed ${reclaimed} clean 4 KiB pages`);
      assert.ok(reclaimed > 0, "expected reclaim() to free clean committed pages");

      // Re-read after reclaim to prove clean re-faulting from cladefs works
      const refaultA = await vmA.exec("sh", [
        "-c",
        "cat /mnt/xfs/who.txt && cat /mnt/xfs/grown.txt && umount /mnt/xfs",
      ]);
      assert.equal(refaultA.exitCode, 0, `vmA refault/umount failed: ${refaultA.stderr}`);
      assert.match(refaultA.stdout, /from-vmA[\s\S]*vmA-grown/);

      const umountB = await vmB.exec("sh", ["-c", "umount /mnt/xfs"]);
      assert.equal(umountB.exitCode, 0, `vmB umount failed: ${umountB.stderr}`);

      assert.ok(sA.missingFaults > 0 && sB.missingFaults > 0);
      assert.ok(sA.dirtyPagesCommitted > 0 && sB.dirtyPagesCommitted > 0);
      assert.ok(sA.arenaMmapPages > 0 && sB.arenaMmapPages > 0);
    } finally {
      await Promise.all([vmA.stop(), vmB.stop()]);
    }

    // 3. Reopen vmA's cell in a brand-new 3rd Linux VM (vmA2) and verify full persistence
    const cellA = diskA.cellId;
    const diskA2 = CladefsDaxDisk.open({
      tenant: cellA.tenant,
      cell: cellA.cell,
      windowLen: WINDOW_512M,
    });
    assert.equal(
      diskA2.diskSize,
      WINDOW_512M,
      "expected resized 512 MiB diskSize persisted in cladefs"
    );

    const vmA2 = await bootVm(diskA2);
    try {
      const verify = await vmA2.exec("sh", [
        "-c",
        [
          "set -e",
          "mkdir -p /mnt/xfs",
          "mount -t xfs -o dax=always /dev/kwdax0 /mnt/xfs",
          "cat /mnt/xfs/who.txt",
          "cat /mnt/xfs/grown.txt",
          "test -f /mnt/xfs/vmA.bin && test ! -e /mnt/xfs/vmB.bin",
          "umount /mnt/xfs",
          "echo PERSIST_OK",
        ].join("\n"),
      ]);
      assert.equal(verify.exitCode, 0, `vmA2 reopen verify failed: ${verify.stdout}\n${verify.stderr}`);
      assert.match(verify.stdout, /from-vmA[\s\S]*vmA-grown[\s\S]*PERSIST_OK/);
      fmtStats("vmA2 reopen", diskA2);
    } finally {
      await vmA2.stop();
    }

    console.log("\nALL FULL-STACK UNKERNEL + CLADEFS + V8-DAX + XFS E2E CHECKS PASSED!");
  } finally {
    stopDaemon(10_000);
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
