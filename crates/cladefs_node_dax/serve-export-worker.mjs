// SPDX-License-Identifier: BSD-3-Clause
// Copyright 2026 The cladefs Authors. All rights reserved.
//
// Out-of-process `unkernel` remote-export worker spawned by `cladefsd::export` (boards 16073, 16074).
//
// Connects `CladefsDaxDisk` to a cell-scoped `cladefsd` Unix socket, mounts `/dev/kwdax0` as XFS
// (`-o dax=always,discard,nodev,nosuid` for RW or `-o ro,norecovery,dax=always,nodev,nosuid` for RO),
// runs the protocol's in-guest server (`cladefs-9pd` over AF_VSOCK port 5640 for `9p`;
// `cladefs-nfsd` driving Linux `knfsd` over guest loopback TCP port 2049 for `nfs4`), and bridges
// incoming connections from a private host Unix socket into the guest.

import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import readline from 'node:readline';
import { pathToFileURL } from 'node:url';

import { CladefsDaxDisk, connectDaemon } from './index.mjs';

const rpcOut = process.stdout;
console.log = (...args) => console.error(...args);
console.info = (...args) => console.error(...args);

function send(msg) {
  rpcOut.write(`${JSON.stringify(msg)}\n`);
}

function extractErrno(err) {
  if (!err || typeof err !== 'object') return null;
  if (typeof err.code === 'string' && /^E[A-Z0-9]+$/.test(err.code)) {
    return err.code;
  }
  if (typeof err.errno === 'number' && Number.isInteger(err.errno) && err.errno > 0) {
    return err.errno;
  }
  const msg = typeof err.message === 'string' ? err.message : String(err);
  const m = msg.match(/(?:^|[\s:(])(E[A-Z0-9]+)\s*\(errno\s+\d+\)/);
  if (m) return m[1];
  return null;
}

let vm = null;
let disk = null;
let bridgeServer = null;
let bridgeSocketPath = null;
let activeProtocol = null;
let guestServerPid = null;
let readOnly = false;
let healthTimer = null;
let commitAllowed = false;
let unexpectedExitErr = null;
const activeSockets = new Set();

function shellQuote(s) {
  return `'${String(s).replace(/'/g, "'\\''")}'`;
}

async function execChecked(label, program, args) {
  const res = await vm.exec(program, args);
  if (res.exitCode !== 0 || res.signal != null) {
    throw new Error(
      `${label} failed (exitCode=${res.exitCode}, signal=${res.signal}): ${res.stderr ?? res.stdout ?? ''}`
    );
  }
  return res;
}

async function pumpVsockToSocket(conn, sock) {
  const reader = conn.readable.getReader();
  try {
    for (;;) {
      const { value, done } = await reader.read();
      if (done) {
        if (!sock.destroyed) sock.end();
        break;
      }
      if (value && value.byteLength > 0) {
        if (sock.destroyed) break;
        const ok = sock.write(Buffer.from(value.buffer, value.byteOffset, value.byteLength));
        if (!ok) {
          await new Promise((resolve) => {
            const doneWait = () => {
              sock.off('drain', doneWait);
              sock.off('close', doneWait);
              sock.off('error', doneWait);
              resolve();
            };
            sock.once('drain', doneWait);
            sock.once('close', doneWait);
            sock.once('error', doneWait);
          });
        }
      }
    }
  } catch {
    if (!sock.destroyed) sock.destroy();
  } finally {
    try {
      reader.releaseLock();
    } catch {
      // ignore
    }
  }
}

function wireBridgeSocket(sock, openGuestConn) {
  activeSockets.add(sock);
  let guestConn = null;
  let writer = null;
  let closing = false;
  let writeChain = Promise.resolve();

  const cleanup = () => {
    if (closing) return;
    closing = true;
    activeSockets.delete(sock);
    try {
      Promise.resolve(guestConn?.close?.()).catch(() => {});
    } catch {
      // ignore
    }
    if (!sock.destroyed) sock.destroy();
  };

  sock.pause();
  sock.on('error', cleanup);
  sock.on('close', cleanup);

  openGuestConn()
    .then((conn) => {
      if (closing || sock.destroyed) {
        Promise.resolve(conn.close?.()).catch(() => {});
        return;
      }
      guestConn = conn;
      writer = conn.writable.getWriter();

      sock.on('data', (chunk) => {
        sock.pause();
        const bytes = new Uint8Array(chunk.buffer, chunk.byteOffset, chunk.byteLength);
        writeChain = writeChain
          .then(() => writer.write(bytes))
          .then(() => {
            if (!closing && !sock.destroyed) sock.resume();
          })
          .catch(() => cleanup());
      });

      sock.on('end', () => {
        writeChain = writeChain
          .then(() => writer?.close?.())
          .catch(() => {});
      });

      sock.resume();
      void pumpVsockToSocket(conn, sock);
    })
    .catch((err) => {
      console.error(`[serve-export-worker] guest connect failed: ${err?.message ?? err}`);
      cleanup();
    });
}

async function waitFor9pReady(port, timeoutMs = 15_000) {
  const deadline = Date.now() + timeoutMs;
  let lastErr = null;
  while (Date.now() < deadline) {
    try {
      const probe = await vm.vsock.connect(port, { timeout: 1000 });
      probe.close();
      return;
    } catch (err) {
      lastErr = err;
      await new Promise((r) => setTimeout(r, 50));
    }
  }
  throw new Error(
    `cladefs-9pd did not become ready on vsock:${port} within ${timeoutMs}ms: ${lastErr?.message ?? lastErr}`
  );
}

async function waitForNfsReady(port, pid, timeoutMs = 15_000) {
  const deadline = Date.now() + timeoutMs;
  let lastErr = null;
  let loggedReady = false;
  while (Date.now() < deadline) {
    if (!loggedReady) {
      const check = await vm
        .exec('sh', ['-c', 'grep -q "cladefs-nfsd: ready" /tmp/cladefs-nfsd.log 2>/dev/null'])
        .catch(() => ({ exitCode: 1 }));
      if (check.exitCode === 0) {
        loggedReady = true;
      } else if (pid && /^\d+$/.test(pid)) {
        const alive = await vm.exec('sh', ['-c', `kill -0 ${pid} 2>/dev/null`]).catch(() => ({ exitCode: 1 }));
        if (alive.exitCode !== 0) {
          const log = await vm
            .exec('sh', ['-c', 'cat /tmp/cladefs-nfsd.log 2>/dev/null || true'])
            .catch(() => ({ stdout: '' }));
          throw new Error(
            `cladefs-nfsd exited prematurely before becoming ready: ${(log.stdout ?? '').trim()}`
          );
        }
      }
    }
    if (loggedReady) {
      try {
        const probe = await vm.connect(port, { timeout: 1000 });
        await Promise.resolve(probe.close?.()).catch(() => {});
        return;
      } catch (err) {
        lastErr = err;
      }
    }
    await new Promise((r) => setTimeout(r, 50));
  }
  const log = await vm
    .exec('sh', ['-c', 'cat /tmp/cladefs-nfsd.log 2>/dev/null || true'])
    .catch(() => ({ stdout: '' }));
  throw new Error(
    `cladefs-nfsd did not become ready on tcp:127.0.0.1:${port} within ${timeoutMs}ms` +
      (lastErr ? ` (${lastErr?.message ?? lastErr})` : '') +
      (log.stdout?.trim() ? `: ${log.stdout.trim()}` : '')
  );
}

async function startProtocol(params) {
  const protocol = params.protocol;
  if (protocol === '9p') {
    const guestPort = params.guestPort ?? 5640;
    const binName = path.basename(params.guest9pdBin);
    const roFlag = readOnly ? ' --read-only' : '';
    const cmd =
      `/opt/cladefs-export/${shellQuote(binName)} --root /mnt/cell --vsock ${guestPort}${roFlag} >/tmp/cladefs-9pd.log 2>&1 & echo $!`;
    const started = await execChecked('start cladefs-9pd', 'sh', ['-c', cmd]);
    guestServerPid = started.stdout.trim();
    await waitFor9pReady(guestPort);
    return () => vm.vsock.connect(guestPort, { timeout: 5000 });
  }
  if (protocol === 'nfs4') {
    if (!params.guestNfsdBin) {
      throw new Error('guestNfsdBin is required for nfs4 exports');
    }
    const guestPort = params.guestPort ?? 2049;
    const nfsThreads = params.nfsThreads ?? 4;
    const binName = path.basename(params.guestNfsdBin);
    const roFlag = readOnly ? ' --read-only' : '';
    const cmd =
      `/opt/cladefs-export/${shellQuote(binName)} --root /mnt/cell --port ${guestPort} --threads ${nfsThreads}${roFlag} >/tmp/cladefs-nfsd.log 2>&1 & echo $!`;
    const started = await execChecked('start cladefs-nfsd', 'sh', ['-c', cmd]);
    guestServerPid = started.stdout.trim();
    await waitForNfsReady(guestPort, guestServerPid);
    return () => vm.connect(guestPort, { timeout: 5000 });
  }
  throw new Error(`unsupported export protocol: ${String(protocol)}`);
}

async function waitForPidExit(pid, label) {
  // Poll `/proc/$pid` and `kill -0` because `vm.exec` runs in a separate shell that is not the
  // parent of the background server process (review 575 #3694).
  const script =
    `kill -TERM ${pid} 2>/dev/null || true; ` +
    `i=0; while kill -0 ${pid} 2>/dev/null; do ` +
    `  if [ "$i" -ge 50 ]; then break; fi; ` +
    `  i=$((i + 1)); sleep 0.1; ` +
    `done; ` +
    `if kill -0 ${pid} 2>/dev/null; then ` +
    `  kill -KILL ${pid} 2>/dev/null || true; ` +
    `  j=0; while kill -0 ${pid} 2>/dev/null; do ` +
    `    if [ "$j" -ge 20 ]; then echo "${label} pid ${pid} did not exit" >&2; exit 1; fi; ` +
    `    j=$((j + 1)); sleep 0.1; ` +
    `  done; ` +
    `fi`;
  await execChecked(`stop ${label}`, 'sh', ['-c', script]);
}

async function stopProtocol() {
  if (!vm || vm.kernel?.result) return;
  if (activeProtocol === '9p') {
    const pid = guestServerPid;
    guestServerPid = null;
    if (pid && /^\d+$/.test(pid)) {
      await waitForPidExit(pid, 'cladefs-9pd');
    } else {
      await execChecked('stop cladefs-9pd', 'sh', [
        '-c',
        'killall -TERM cladefs-9pd 2>/dev/null || true; ' +
          'i=0; while pidof cladefs-9pd >/dev/null 2>&1; do ' +
          '  if [ "$i" -ge 50 ]; then killall -KILL cladefs-9pd 2>/dev/null || true; break; fi; ' +
          '  i=$((i + 1)); sleep 0.1; ' +
          'done',
      ]);
    }
  } else if (activeProtocol === 'nfs4') {
    const pid = guestServerPid;
    guestServerPid = null;
    if (pid && /^\d+$/.test(pid)) {
      await waitForPidExit(pid, 'cladefs-nfsd');
    } else {
      await execChecked('stop cladefs-nfsd', 'sh', [
        '-c',
        'killall -TERM cladefs-nfsd 2>/dev/null || true; ' +
          'i=0; while pidof cladefs-nfsd >/dev/null 2>&1; do ' +
          '  if [ "$i" -ge 50 ]; then killall -KILL cladefs-nfsd 2>/dev/null || true; break; fi; ' +
          '  i=$((i + 1)); sleep 0.1; ' +
          'done',
      ]);
    }
    // Belt-and-suspenders: ensure knfsd threads are stopped and sunrpc export caches flushed so
    // `umount /mnt/cell` never sees EBUSY even if `cladefs-nfsd` exited abnormally. Propagate any
    // required shutdown/flush failure when `/proc/fs/nfsd/threads` is present (review 588 #3753).
    await execChecked('flush knfsd threads and caches', 'sh', [
      '-c',
      'if [ -e /proc/fs/nfsd/threads ]; then ' +
        '  err=0; ' +
        '  if ! echo 0 > /proc/fs/nfsd/threads; then err=1; fi; ' +
        '  ts=$(( $(date +%s) + 1 )); ' +
        '  for c in nfsd.export nfsd.fh auth.unix.ip; do ' +
        '    if ! echo "$ts" > "/proc/net/rpc/$c/flush"; then err=1; fi; ' +
        '  done; ' +
        '  exit "$err"; ' +
        'fi',
    ]);
  }
}

function stopHealthMonitor() {
  if (healthTimer) {
    clearInterval(healthTimer);
    healthTimer = null;
  }
}

function startHealthMonitor() {
  stopHealthMonitor();
  let checking = false;
  healthTimer = setInterval(() => {
    if (stopping || checking || !vm) return;
    if (vm.kernel?.result) {
      unexpectedExitErr =
        unexpectedExitErr ?? new Error(`guest kernel exited unexpectedly (${JSON.stringify(vm.kernel.result)})`);
      console.error(`[serve-export-worker] ${unexpectedExitErr.message}`);
      stopping = true;
      stopHealthMonitor();
      void shutdownAll(false)
        .catch(() => {})
        .finally(() => process.exit(1));
      return;
    }
    const pid = guestServerPid;
    if (!pid || !/^\d+$/.test(pid)) return;
    checking = true;
    vm.exec('sh', ['-c', `kill -0 ${pid} 2>/dev/null`])
      .then((res) => {
        if (stopping) return;
        if (res.exitCode !== 0 || res.signal != null) {
          const logFile = activeProtocol === 'nfs4' ? '/tmp/cladefs-nfsd.log' : '/tmp/cladefs-9pd.log';
          console.error(`[serve-export-worker] guest ${activeProtocol} helper pid ${pid} exited unexpectedly`);
          stopping = true;
          stopHealthMonitor();
          void vm
            ?.exec('sh', ['-c', `tail -n 20 ${logFile} 2>/dev/null || true`])
            .then((logRes) => {
              if (logRes?.stdout?.trim()) {
                console.error(`[serve-export-worker] ${logFile}:\n${logRes.stdout.trim()}`);
              }
            })
            .catch(() => {})
            .finally(() => {
              void shutdownAll(false)
                .catch(() => {})
                .finally(() => process.exit(1));
            });
        }
      })
      .catch(() => {})
      .finally(() => {
        checking = false;
      });
  }, 2000);
  healthTimer.unref?.();
}

async function handleRequest(req) {
  const { op, params = {} } = req;

  if (op === 'start') {
    if (vm) {
      throw new Error('export worker is already started');
    }
    const unkernelDir = path.resolve(params.unkernelDir);
    const unkernelEntry = path.join(unkernelDir, 'js', 'node.ts');
    if (!fs.existsSync(unkernelEntry)) {
      throw new Error(`unkernel entrypoint not found: ${unkernelEntry}`);
    }
    const { createKernel, loadKernelModule, nodeFs } = await import(
      pathToFileURL(unkernelEntry).href
    );

    const socketPath = path.resolve(params.cladefsSocket);
    bridgeSocketPath = path.resolve(params.bridgeSocket);
    activeProtocol = params.protocol ?? '9p';
    readOnly = !!params.readOnly;

    connectDaemon({ socket: socketPath });
    let openedDisk = null;
    commitAllowed = false;
    unexpectedExitErr = null;
    try {
      openedDisk = CladefsDaxDisk.open({
        socket: socketPath,
        tenant: BigInt(params.tenant),
        cell: BigInt(params.cell),
        readOnly,
      });
      // Install the close-commit latch BEFORE booting the kernel so an unexpected guest panic
      // (which triggers `kernel.exited` -> `dax.close()`) can never commit an unmounted/dirty
      // filesystem (review 588 #3749).
      const rawDiskClose = openedDisk.close.bind(openedDisk);
      let diskClosed = false;
      let diskCloseErr = null;
      openedDisk.close = (opts) => {
        if (diskClosed) {
          if (diskCloseErr) throw diskCloseErr;
          return;
        }
        diskClosed = true;
        try {
          return rawDiskClose({ commit: commitAllowed && (opts?.commit ?? true) });
        } catch (err) {
          diskCloseErr = err;
          throw err;
        }
      };

      const mod = await loadKernelModule(fs.readFileSync(path.resolve(params.kernel)));
      const initrd = fs.readFileSync(path.resolve(params.initrd));

      const mounts = {};
      const guestBin = activeProtocol === 'nfs4' ? params.guestNfsdBin : params.guest9pdBin;
      if (guestBin) {
        const binDir = path.dirname(path.resolve(guestBin));
        mounts['/opt/cladefs-export'] = { fs: nodeFs(binDir), readOnly: true };
      }

      vm = await createKernel({
        kernel: mod,
        initrd,
        cmdline: params.cmdline ?? 'console=hvc0 rdinit=/init',
        memoryMiB: params.memoryMiB ?? 512,
        dax: [openedDisk],
        mounts,
        vsock: true,
      });
      disk = openedDisk;

      // Propagate any unexpected guest kernel exit/panic immediately so `cladefsd` sees the
      // export fail instead of serving a dead guest (review 588 #3749).
      if (vm.kernel?.exited && typeof vm.kernel.exited.then === 'function') {
        void vm.kernel.exited.then((res) => {
          if (stopping) return;
          unexpectedExitErr = new Error(
            `guest kernel exited unexpectedly (${res?.reason ?? JSON.stringify(res)})`
          );
          console.error(`[serve-export-worker] ${unexpectedExitErr.message}`);
          stopping = true;
          stopHealthMonitor();
          void shutdownAll(false)
            .catch(() => {})
            .finally(() => process.exit(1));
        });
      }

      // Mount XFS with `nodev,nosuid` so guest-side special inodes never expose devices or
      // privileged bits inside the unkernel sandbox (review 575 #3686).
      const mountOpts = readOnly
        ? 'ro,norecovery,dax=always,nodev,nosuid'
        : 'dax=always,discard,nodev,nosuid';
      await execChecked('mount cell xfs', 'sh', [
        '-c',
        `mkdir -p /mnt/cell && mount -t xfs -o ${mountOpts} /dev/kwdax0 /mnt/cell`,
      ]);

      const openGuestConn = await startProtocol(params);
      startHealthMonitor();

      try {
        fs.unlinkSync(bridgeSocketPath);
      } catch {
        // ignore
      }
      bridgeServer = net.createServer((sock) => wireBridgeSocket(sock, openGuestConn));
      await new Promise((resolve, reject) => {
        bridgeServer.once('error', reject);
        bridgeServer.listen(bridgeSocketPath, () => {
          bridgeServer.off('error', reject);
          try {
            fs.chmodSync(bridgeSocketPath, 0o600);
          } catch {
            // ignore
          }
          resolve();
        });
      });

      return {
        bridgeSocket: bridgeSocketPath,
        diskSize: disk.diskSize,
      };
    } catch (err) {
      await shutdownAll(false).catch(() => {});
      if (openedDisk && openedDisk !== disk) {
        try {
          openedDisk.close({ commit: false });
        } catch {
          // ignore
        }
      }
      throw err;
    }
  }

  if (op === 'stop') {
    stopping = true;
    await shutdownAll(!readOnly);
    return { stopped: true };
  }

  throw new Error(`unknown op: ${String(op)}`);
}

async function shutdownAll(commitDisk) {
  stopHealthMonitor();
  for (const sock of activeSockets) {
    try {
      sock.destroy();
    } catch {
      // ignore
    }
  }
  activeSockets.clear();

  if (bridgeServer) {
    const srv = bridgeServer;
    bridgeServer = null;
    await new Promise((resolve) => srv.close(() => resolve()));
  }
  if (bridgeSocketPath) {
    try {
      fs.unlinkSync(bridgeSocketPath);
    } catch {
      // ignore
    }
    bridgeSocketPath = null;
  }

  let unmountErr = unexpectedExitErr;
  let cleanUnmount = false;
  if (vm && !vm.kernel?.result && !unmountErr) {
    try {
      await stopProtocol();
      // Require an ordinary non-lazy `umount /mnt/cell` (retrying briefly for transient EBUSY
      // while kernel references drain); never fall back to `umount -l` and report clean commit
      // (review 575 #3694).
      await execChecked('umount and sync cell', 'sh', [
        '-c',
        'sync; ' +
          'i=0; until umount /mnt/cell; do ' +
          '  if [ "$i" -ge 20 ]; then exit 1; fi; ' +
          '  i=$((i + 1)); sleep 0.1; ' +
          'done; ' +
          'sync',
      ]);
      cleanUnmount = true;
    } catch (err) {
      unmountErr = err;
    }
  } else if (vm && !unmountErr) {
    // Guest kernel already exited before we could cleanly stop and unmount `/mnt/cell`
    // (review 587 #3744, review 588 #3749).
    unmountErr = new Error('guest kernel exited before clean unmount of /mnt/cell');
  }

  const activeVm = vm;
  const activeDisk = disk;
  vm = null;
  disk = null;

  // Only allow committing dirty pages once the guest filesystem unmounted cleanly (#3694, #3749).
  const effectiveCommit = commitDisk && cleanUnmount && !unmountErr;
  commitAllowed = effectiveCommit;
  let closeErr = null;

  if (activeVm) {
    try {
      await activeVm.stop();
    } catch (err) {
      if (!closeErr) closeErr = err;
    }
  }

  if (activeDisk) {
    try {
      activeDisk.close({ commit: effectiveCommit });
    } catch (err) {
      if (!closeErr) closeErr = err;
    }
  }

  if (unmountErr) throw unmountErr;
  if (closeErr) throw closeErr;
}

const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
let chain = Promise.resolve();
let stopping = false;

rl.on('line', (line) => {
  const trimmed = line.trim();
  if (!trimmed) return;
  chain = chain.then(async () => {
    let id = null;
    let op = null;
    try {
      const req = JSON.parse(trimmed);
      id = req.id ?? null;
      op = req.op ?? null;
      const result = await handleRequest(req);
      send({ id, ok: true, result });
      if (op === 'stop') {
        stopping = true;
        rl.close();
        process.exit(0);
      }
    } catch (err) {
      const reply = {
        id,
        ok: false,
        error: err instanceof Error ? err.message : String(err),
      };
      const errno = extractErrno(err);
      if (errno != null) {
        reply.errno = errno;
      }
      send(reply);
      if (op === 'stop') {
        stopping = true;
        rl.close();
        process.exit(1);
      }
    }
  });
});

rl.on('close', () => {
  if (stopping) return;
  stopping = true;
  chain = chain.finally(async () => {
    await shutdownAll(!readOnly).catch(() => {});
    process.exit(0);
  });
});

process.on('SIGTERM', () => {
  if (stopping) return;
  stopping = true;
  void shutdownAll(!readOnly)
    .catch(() => {})
    .finally(() => process.exit(0));
});
