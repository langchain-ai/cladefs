// SPDX-License-Identifier: BSD-3-Clause
// Copyright 2026 The cladefs Authors. All rights reserved.
//
// Newline-delimited JSON-RPC worker spawned by Rust's `libmachine::unkernel::UnkernelMachine`.
// Connects `CladefsDaxDisk` directly to a shared `cladefsd` Unix socket (`connectDaemon`) so
// an `unkernel` Wasm sandbox shares the exact same host page cache (arena FDs & ExtentCache)
// as HVF (`libmachine::Machine`) or KVM (Firecracker) VMs running against that `cladefsd`.

import fs from 'node:fs';
import path from 'node:path';
import readline from 'node:readline';
import { pathToFileURL } from 'node:url';

import { CladefsDaxDisk, connectDaemon } from './index.mjs';

// Keep stdout strictly for JSON-RPC response frames; redirect any incidental logs to stderr.
const rpcOut = process.stdout;
console.log = (...args) => console.error(...args);
console.info = (...args) => console.error(...args);

function send(msg) {
  rpcOut.write(`${JSON.stringify(msg)}\n`);
}

function serializeStats(stats) {
  return {
    arenaMmapPages: stats.arenaMmapPages,
    readCopyPages: stats.readCopyPages,
    zeroPages: stats.zeroPages,
    missingFaults: stats.missingFaults,
    dirtyPagesCommitted: stats.dirtyPagesCommitted,
    commits: stats.commits,
    reclaimedPages: stats.reclaimedPages,
    evictedPages: stats.evictedPages,
    pinnedHostPages: stats.pinnedHostPages,
    hostPageSize: stats.hostPageSize,
    externalDaemon: stats.externalDaemon,
    arenaInos: (stats.arenaInos ?? []).map((ino) => ino.toString()),
  };
}

let vm = null;
let disks = [];
let vsockEnabled = true;

function openDiskSpec(spec, socketPath) {
  const common = {
    socket: socketPath,
    windowLen: spec.windowLen ?? undefined,
    physBase: spec.physBase ?? undefined,
    readOnly: !!spec.readOnly,
    privateBudgetBytes: spec.privateBudgetBytes ?? undefined,
  };
  const src = spec.source;
  if (src.kind === 'create') {
    return CladefsDaxDisk.create({
      ...common,
      tenant: BigInt(src.tenant),
      capacity: src.capacity,
      diskSize: src.diskSize,
    });
  }
  if (src.kind === 'open') {
    return CladefsDaxDisk.open({
      ...common,
      tenant: BigInt(src.tenant),
      cell: BigInt(src.cell),
    });
  }
  if (src.kind === 'fork') {
    return CladefsDaxDisk.fork({
      ...common,
      tenant: BigInt(src.tenant),
      capacity: src.capacity,
      from: {
        tenant: BigInt(src.from.tenant),
        cell: BigInt(src.from.cell),
        version: BigInt(src.from.version),
      },
    });
  }
  throw new Error(`unknown UnkernelDiskSource kind: ${String(src?.kind)}`);
}

async function handleRequest(req) {
  const { op, params = {} } = req;

  if (op === 'boot') {
    if (vm) {
      throw new Error('unkernel machine is already booted');
    }
    const unkernelDir = path.resolve(params.unkernelDir);
    const unkernelEntry = path.join(unkernelDir, 'js', 'node.ts');
    if (!fs.existsSync(unkernelEntry)) {
      throw new Error(`unkernel entrypoint not found: ${unkernelEntry}`);
    }
    const { createKernel, loadKernelModule, nodeFs } = await import(
      pathToFileURL(unkernelEntry).href
    );

    const daxSpecs = params.dax ?? [];
    if (daxSpecs.length > 1) {
      throw new Error(
        `at most 1 CladefsDaxDisk is supported per unkernel instance (got ${daxSpecs.length})`
      );
    }

    const socketPath = path.resolve(params.cladefsSocket);
    connectDaemon({ socket: socketPath });

    const openedDisks = [];
    try {
      for (const spec of daxSpecs) {
        openedDisks.push(openDiskSpec(spec, socketPath));
      }

      const mod = await loadKernelModule(fs.readFileSync(path.resolve(params.kernel)));
      const initrd = fs.readFileSync(path.resolve(params.initrd));

      const mounts = {};
      for (const m of params.mounts ?? []) {
        mounts[m.guestPath] = {
          fs: nodeFs(path.resolve(m.hostPath)),
          readOnly: !!m.readOnly,
        };
      }

      const useVsock = params.vsock !== false;
      vm = await createKernel({
        kernel: mod,
        initrd,
        cmdline: params.cmdline ?? 'console=hvc0 rdinit=/init',
        memoryMiB: params.memoryMiB ?? 512,
        dax: openedDisks,
        mounts,
        vsock: useVsock,
      });
      disks = openedDisks;
      vsockEnabled = useVsock;
    } catch (err) {
      for (const d of openedDisks) {
        try {
          d.close({ commit: false });
        } catch {
          // best-effort cleanup
        }
      }
      throw err;
    }

    return {
      disks: disks.map((d) => {
        const s = d.stats();
        return {
          tenant: d.cellId.tenant.toString(),
          cell: d.cellId.cell.toString(),
          diskSize: d.diskSize,
          arenaInos: (s.arenaInos ?? []).map((ino) => ino.toString()),
        };
      }),
    };
  }

  if (!vm) {
    throw new Error(`machine not booted before op '${op}'`);
  }

  if (op === 'exec') {
    const res = await vm.exec(params.program, params.args ?? []);
    return {
      exitCode: res.exitCode ?? null,
      signal: typeof res.signal === 'number' ? res.signal : null,
      stdout: res.stdout ?? '',
      stderr: res.stderr ?? '',
    };
  }

  if (op === 'diskStats') {
    const disk = disks[params.index ?? 0];
    if (!disk) throw new Error(`no DAX disk at index ${params.index ?? 0}`);
    return serializeStats(disk.stats());
  }

  if (op === 'commit') {
    const disk = disks[params.index ?? 0];
    if (!disk) throw new Error(`no DAX disk at index ${params.index ?? 0}`);
    const dirtyPagesCommitted = disk.commit();
    return { dirtyPagesCommitted };
  }

  if (op === 'reclaim') {
    const disk = disks[params.index ?? 0];
    if (!disk) throw new Error(`no DAX disk at index ${params.index ?? 0}`);
    const reclaimedPages = disk.reclaim(params.maxPages ?? undefined);
    return { reclaimedPages };
  }

  if (op === 'resize') {
    const idx = params.index ?? 0;
    const disk = disks[idx];
    if (!disk) throw new Error(`no DAX disk at index ${idx}`);
    const prevSize = disk.diskSize;
    try {
      vm.dax.resize(idx, params.newSize);
    } catch (err) {
      disk.diskSize = prevSize;
      throw err;
    }
    return { diskSize: disk.diskSize };
  }

  if (op === 'makeVersion') {
    const disk = disks[params.index ?? 0];
    if (!disk) throw new Error(`no DAX disk at index ${params.index ?? 0}`);
    const ver = disk.makeVersion(params.keepLast ?? undefined);
    return {
      tenant: ver.tenant.toString(),
      cell: ver.cell.toString(),
      version: ver.version.toString(),
    };
  }

  if (op === 'stop') {
    const active = vm;
    const activeDisks = disks;
    const canGuestSync = vsockEnabled;
    vm = null;
    disks = [];
    // `unkernel`'s `KernelInstance.stop()` terminates the guest immediately without flushing
    // dirty guest page-cache / filesystem metadata to DAX. Ask the running guest to run `sync`
    // before halting whenever any writable DAX disk is attached (#2807).
    let syncErr = null;
    const hasWritableDax = activeDisks.some((d) => !d.readOnly);
    if (active && hasWritableDax && !active.kernel?.result) {
      if (canGuestSync) {
        try {
          const syncRes = await active.exec('sh', ['-c', 'sync']);
          if (syncRes.exitCode !== 0 || syncRes.signal != null) {
            syncErr = new Error(
              `guest sync failed during stop (exitCode=${syncRes.exitCode}, signal=${syncRes.signal}): ${syncRes.stderr ?? ''}`
            );
          }
        } catch (err) {
          syncErr = err;
        }
      } else {
        try {
          await active.sync({ timeout: 3000 });
        } catch (err) {
          syncErr = err;
        }
      }
    }
    // `unkernel`'s `DaxHost.close()` wraps `device.close()` in a swallowing `try/catch`.
    // Intercept each disk's `close()` so any final writeback or close failure is captured and
    // surfaced to `UnkernelMachine::stop()` before acknowledging shutdown.
    const closeAttempted = new Set();
    let closeErr = null;
    for (const d of activeDisks) {
      const origClose = d.close.bind(d);
      d.close = (opts) => {
        closeAttempted.add(d);
        try {
          return origClose(opts);
        } catch (err) {
          if (!closeErr) closeErr = err;
          throw err;
        }
      };
    }
    let stopErr = null;
    if (active) {
      try {
        await active.stop();
      } catch (err) {
        stopErr = err;
      }
    }
    for (const d of activeDisks) {
      if (!closeAttempted.has(d)) {
        try {
          d.close();
        } catch {
          // Recorded in `closeErr`.
        }
      }
    }
    if (syncErr) throw syncErr;
    if (stopErr) throw stopErr;
    if (closeErr) throw closeErr;
    return { stopped: true };
  }

  throw new Error(`unknown op: ${op}`);
}

const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
let chain = Promise.resolve();

rl.on('line', (line) => {
  const trimmed = line.trim();
  if (!trimmed) return;
  chain = chain.then(async () => {
    let id = 0;
    try {
      const req = JSON.parse(trimmed);
      id = req.id ?? 0;
      const result = await handleRequest(req);
      send({ id, ok: true, result });
      if (req.op === 'stop') {
        rl.close();
        process.exit(0);
      }
    } catch (err) {
      send({ id, ok: false, error: err?.stack || err?.message || String(err) });
    }
  });
});

rl.on('close', () => {
  chain.finally(async () => {
    if (vm) {
      const active = vm;
      vm = null;
      disks = [];
      try {
        await active.stop();
      } catch {
        // best-effort shutdown on stdin EOF
      }
    }
    process.exit(0);
  });
});
