#!/usr/bin/env node
// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.
// Full-stack live NFSv4 (`ServeNfs`) E2E verifier for board 16074.
// Exercises real `cladefsd` + `cladefsctl` + `serve-export-worker.mjs` + `cladefs-nfsd` +
// `unkernel` Linux 7.3 `knfsd` + XFS-DAX over both plain TCP and mTLS.

import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import tls from 'node:tls';

// --- Minimal XDR + ONC-RPC + NFSv4.0 client ---

function xdrU32(n) {
  const b = Buffer.alloc(4);
  b.writeUInt32BE(n >>> 0, 0);
  return b;
}

function xdrU64(n) {
  const b = Buffer.alloc(8);
  b.writeBigUInt64BE(BigInt(n), 0);
  return b;
}

function xdrOpaque(buf) {
  const b = Buffer.isBuffer(buf) ? buf : Buffer.from(buf);
  const pad = (4 - (b.length % 4)) % 4;
  return Buffer.concat([xdrU32(b.length), b, Buffer.alloc(pad)]);
}

function xdrFixed(buf) {
  const b = Buffer.isBuffer(buf) ? buf : Buffer.from(buf);
  const pad = (4 - (b.length % 4)) % 4;
  return pad ? Buffer.concat([b, Buffer.alloc(pad)]) : b;
}

function authUnix(uid = 0, gid = 0) {
  const body = Buffer.concat([
    xdrU32(0), // stamp
    xdrOpaque('cladefs-e2e'),
    xdrU32(uid),
    xdrU32(gid),
    xdrU32(0), // gids len
  ]);
  return Buffer.concat([xdrU32(1), xdrOpaque(body)]); // AUTH_SYS = 1
}

function authNone() {
  return Buffer.concat([xdrU32(0), xdrU32(0)]);
}

class XdrReader {
  constructor(buf, off = 0) {
    this.buf = buf;
    this.off = off;
  }
  u32() {
    const v = this.buf.readUInt32BE(this.off);
    this.off += 4;
    return v;
  }
  u64() {
    const v = this.buf.readBigUInt64BE(this.off);
    this.off += 8;
    return v;
  }
  fixed(n) {
    const s = this.buf.subarray(this.off, this.off + n);
    this.off += n + ((4 - (n % 4)) % 4);
    return s;
  }
  opaque() {
    const len = this.u32();
    return this.fixed(len);
  }
  str() {
    return this.opaque().toString('utf8');
  }
  bitmap() {
    const n = this.u32();
    const arr = [];
    for (let i = 0; i < n; i++) arr.push(this.u32());
    return arr;
  }
}

class Nfs4Client {
  constructor(sock) {
    this.sock = sock;
    this.xid = 1;
    this.buf = Buffer.alloc(0);
    this.waiters = [];
    sock.on('data', (chunk) => {
      this.buf = Buffer.concat([this.buf, chunk]);
      this.#drain();
    });
    sock.on('error', (err) => {
      while (this.waiters.length) this.waiters.shift().reject(err);
    });
    sock.on('close', () => {
      while (this.waiters.length) this.waiters.shift().reject(new Error('NFS socket closed'));
    });
  }

  #drain() {
    for (;;) {
      let off = 0;
      const frags = [];
      let done = false;
      while (this.buf.length >= off + 4) {
        const hdr = this.buf.readUInt32BE(off);
        const last = (hdr & 0x80000000) !== 0;
        const len = hdr & 0x7fffffff;
        if (this.buf.length < off + 4 + len) return;
        frags.push(this.buf.subarray(off + 4, off + 4 + len));
        off += 4 + len;
        if (last) {
          done = true;
          break;
        }
      }
      if (!done) return;
      this.buf = this.buf.subarray(off);
      const msg = Buffer.concat(frags);
      if (this.waiters.length) {
        this.waiters.shift().resolve(msg);
      }
    }
  }

  async rpcCall(proc, payload) {
    const xid = this.xid++;
    const body = Buffer.concat([
      xdrU32(xid),
      xdrU32(0), // CALL
      xdrU32(2), // RPC v2
      xdrU32(100003), // NFS
      xdrU32(4), // v4
      xdrU32(proc),
      authUnix(0, 0),
      authNone(),
      payload,
    ]);
    const rec = Buffer.concat([xdrU32(0x80000000 | body.length), body]);
    const replyP = new Promise((resolve, reject) => this.waiters.push({ resolve, reject }));
    this.sock.write(rec);
    const msg = await replyP;
    const r = new XdrReader(msg);
    const rxid = r.u32();
    assert.equal(rxid, xid, 'RPC XID mismatch');
    assert.equal(r.u32(), 1, 'expected RPC REPLY');
    assert.equal(r.u32(), 0, 'expected MSG_ACCEPTED');
    r.u32(); // verf flavor
    r.opaque(); // verf body
    assert.equal(r.u32(), 0, 'expected RPC SUCCESS');
    return r;
  }

  async compound(ops) {
    const payload = Buffer.concat([
      xdrOpaque(''), // tag
      xdrU32(0), // minorversion 4.0
      xdrU32(ops.length),
      ...ops,
    ]);
    const r = await this.rpcCall(1, payload);
    const status = r.u32();
    const tag = r.str();
    const nres = r.u32();
    return { status, tag, nres, r };
  }

  close() {
    this.sock.destroy();
  }
}

// NFSv4.0 operation encoders
const OP_CLOSE = 4;
const OP_GETFH = 10;
const OP_LOOKUP = 15;
const OP_OPEN = 18;
const OP_OPEN_CONFIRM = 20;
const OP_PUTROOTFH = 24;
const OP_READ = 25;
const OP_READDIR = 26;
const OP_SETCLIENTID = 35;
const OP_SETCLIENTID_CONFIRM = 36;
const OP_WRITE = 38;

const opPutRootFh = () => xdrU32(OP_PUTROOTFH);
const opGetFh = () => xdrU32(OP_GETFH);
const opLookup = (name) => Buffer.concat([xdrU32(OP_LOOKUP), xdrOpaque(name)]);
const opReaddir = () =>
  Buffer.concat([
    xdrU32(OP_READDIR),
    xdrU64(0), // cookie
    Buffer.alloc(8), // cookieverf
    xdrU32(4096), // dircount
    xdrU32(16384), // maxcount
    xdrU32(0), // attr_request bitmap len = 0
  ]);

const opSetClientId = (idStr) =>
  Buffer.concat([
    xdrU32(OP_SETCLIENTID),
    crypto.randomBytes(8), // verifier
    xdrOpaque(idStr),
    xdrU32(0x40000000), // cb_program
    xdrOpaque('tcp'),
    xdrOpaque('127.0.0.1.0.1'),
    xdrU32(1), // callback_ident
  ]);

const opSetClientIdConfirm = (clientId, confirmVerf) =>
  Buffer.concat([xdrU32(OP_SETCLIENTID_CONFIRM), xdrU64(clientId), xdrFixed(confirmVerf)]);

const opOpen = (seqid, shareAccess, clientId, owner, create, name) => {
  const openHow = create
    ? Buffer.concat([
        xdrU32(1), // OPEN4_CREATE
        xdrU32(0), // UNCHECKED4
        // fattr4: mode = 0644 (FATTR4_MODE = bit 33 -> word 1, bit 1 = 0x2)
        xdrU32(2),
        xdrU32(0),
        xdrU32(1 << 1),
        xdrOpaque(xdrU32(0o644)),
      ])
    : xdrU32(0); // OPEN4_NOCREATE
  return Buffer.concat([
    xdrU32(OP_OPEN),
    xdrU32(seqid),
    xdrU32(shareAccess),
    xdrU32(0), // OPEN4_SHARE_DENY_NONE
    xdrU64(clientId),
    xdrOpaque(owner),
    openHow,
    xdrU32(0), // CLAIM_NULL
    xdrOpaque(name),
  ]);
};

const opOpenConfirm = (stateid, seqid) =>
  Buffer.concat([xdrU32(OP_OPEN_CONFIRM), xdrFixed(stateid), xdrU32(seqid)]);

const opWrite = (stateid, offset, data) =>
  Buffer.concat([
    xdrU32(OP_WRITE),
    xdrFixed(stateid),
    xdrU64(offset),
    xdrU32(2), // FILE_SYNC4
    xdrOpaque(data),
  ]);

const opRead = (stateid, offset, count) =>
  Buffer.concat([xdrU32(OP_READ), xdrFixed(stateid), xdrU64(offset), xdrU32(count)]);

const opClose = (seqid, stateid) =>
  Buffer.concat([xdrU32(OP_CLOSE), xdrU32(seqid), xdrFixed(stateid)]);

function parseOpenReply(r) {
  assert.equal(r.u32(), OP_OPEN);
  const st = r.u32();
  if (st !== 0) return { status: st };
  const stateid = r.fixed(16);
  // change_info4: atomic(bool) + before(u64) + after(u64)
  r.u32();
  r.u64();
  r.u64();
  const rflags = r.u32();
  r.bitmap(); // attrset
  const delegType = r.u32();
  assert.equal(delegType, 0, 'expected OPEN_DELEGATE_NONE');
  return { status: 0, stateid, rflags };
}

function parseReaddirNames(r) {
  assert.equal(r.u32(), OP_READDIR);
  assert.equal(r.u32(), 0, 'READDIR status');
  r.fixed(8); // cookieverf
  const names = [];
  while (r.u32() !== 0) {
    r.u64(); // cookie
    names.push(r.str());
    r.bitmap(); // attrmask
    r.opaque(); // attr_vals
  }
  r.u32(); // eof
  return names;
}

async function connectPlain(addr) {
  const [host, portStr] = addr.split(':');
  const sock = await new Promise((resolve, reject) => {
    const s = net.connect(Number(portStr), host, () => resolve(s));
    s.once('error', reject);
  });
  return new Nfs4Client(sock);
}

async function connectMtls(addr, tlsDir) {
  const [host, portStr] = addr.split(':');
  const sock = await new Promise((resolve, reject) => {
    const s = tls.connect(
      {
        host,
        port: Number(portStr),
        ca: fs.readFileSync(path.join(tlsDir, 'ca.crt')),
        cert: fs.readFileSync(path.join(tlsDir, 'client.crt')),
        key: fs.readFileSync(path.join(tlsDir, 'client.key')),
        rejectUnauthorized: true,
      },
      () => resolve(s)
    );
    s.once('error', reject);
  });
  return new Nfs4Client(sock);
}

async function waitForSocket(sockPath, daemon, timeoutMs = 15_000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (daemon.exitCode !== null) {
      throw new Error(`cladefsd exited early with code ${daemon.exitCode}`);
    }
    if (fs.existsSync(sockPath)) return;
    await new Promise((r) => setTimeout(r, 50));
  }
  throw new Error(`control socket never appeared: ${sockPath}`);
}

function generateMtlsDir(dir) {
  fs.mkdirSync(dir, { recursive: true });
  const run = (args) => execFileSync('openssl', args, { stdio: 'pipe' });
  const ext = path.join(dir, 'san.cnf');
  fs.writeFileSync(ext, 'subjectAltName=IP:127.0.0.1,DNS:localhost\n');
  run(['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes',
    '-keyout', path.join(dir, 'ca.key'), '-out', path.join(dir, 'ca.crt'),
    '-days', '1', '-subj', '/CN=cladefs-e2e-ca']);
  for (const role of ['server', 'client']) {
    run(['req', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes',
      '-keyout', path.join(dir, `${role}.key`), '-out', path.join(dir, `${role}.csr`),
      '-subj', `/CN=cladefs-e2e-${role}`]);
    run(['x509', '-req', '-in', path.join(dir, `${role}.csr`),
      '-CA', path.join(dir, 'ca.crt'), '-CAkey', path.join(dir, 'ca.key'), '-CAcreateserial',
      '-out', path.join(dir, `${role}.crt`), '-days', '1', '-extfile', ext]);
  }
}

async function main() {
  const repoRoot = process.env.REPO_ROOT || process.cwd();
  const cladefsdBin = process.env.CLADEFSD_BIN || path.join(repoRoot, 'bazel-bin/crates/cladefs/cladefsd');
  const cladefsctlBin = process.env.CLADEFSCTL_BIN || path.join(repoRoot, 'bazel-bin/crates/cladefs/cladefsctl');
  const guestNfsdBin = process.env.GUEST_NFSD_BIN || path.join(repoRoot, 'bazel-bin/crates/cladefs_nfs_guest/cladefs-nfsd');
  const nodeBin = process.env.NODE_BIN || path.join(repoRoot, 'target/node-wasm-dax/out/node');
  const unkernelDir = process.env.UNKERNEL_DIR || path.join(repoRoot, 'vendor/unkernel');
  const kernelPath = process.env.UNKERNEL_KERNEL;
  const initrdPath = process.env.UNKERNEL_INITRD;
  const addonPath = process.env.CLADEFS_NODE_DAX_ADDON;
  const workerScript = path.join(repoRoot, 'crates/cladefs_node_dax/serve-export-worker.mjs');

  assert(kernelPath && fs.existsSync(kernelPath), `missing UNKERNEL_KERNEL: ${kernelPath}`);
  assert(initrdPath && fs.existsSync(initrdPath), `missing UNKERNEL_INITRD: ${initrdPath}`);
  assert(fs.existsSync(cladefsdBin), `missing cladefsd: ${cladefsdBin}`);
  assert(fs.existsSync(cladefsctlBin), `missing cladefsctl: ${cladefsctlBin}`);
  assert(fs.existsSync(guestNfsdBin), `missing cladefs-nfsd: ${guestNfsdBin}`);
  assert(fs.existsSync(nodeBin), `missing node: ${nodeBin}`);

  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'cladefs-nfs-e2e-'));
  console.log(`[e2e] tmp=${tmp}`);

  const bucketDir = path.join(tmp, 'bucket');
  const diskDir = path.join(tmp, 'disk');
  const seedDir = path.join(tmp, 'seed');
  fs.mkdirSync(bucketDir, { recursive: true });
  fs.mkdirSync(diskDir, { recursive: true });
  fs.mkdirSync(seedDir, { recursive: true });
  fs.writeFileSync(path.join(seedDir, 'seed.txt'), 'seeded-from-import\n');
  const seedTar = path.join(tmp, 'seed.tar');
  execFileSync('tar', ['-cf', seedTar, '-C', seedDir, '.']);

  const masterKeyFile = path.join(tmp, 'master.key');
  fs.writeFileSync(masterKeyFile, `${crypto.randomBytes(32).toString('hex')}\n`, { mode: 0o400 });

  const runScenario = async (name, tlsDir) => {
    console.log(`\n=== Scenario: ${name} ===`);
    const scenDir = path.join(tmp, name);
    const ephemDir = path.join(scenDir, 'ephemeral');
    fs.mkdirSync(ephemDir, { recursive: true });
    const controlSock = path.join(scenDir, 'control.sock');
    const vmSock = path.join(scenDir, 'vm.sock');
    const cfgPath = path.join(scenDir, 'cladefs.toml');

    let toml = `
[daemon]
control_socket = ${JSON.stringify(controlSock)}
vm_socket = ${JSON.stringify(vmSock)}
token = 1

[bucket]
url = ${JSON.stringify(`file://${bucketDir}`)}

[kms]
master_key_file = ${JSON.stringify(masterKeyFile)}

[memory]
vm_cgroup_delegated = true

[disk]
ephemeral_journal = ${JSON.stringify(ephemDir)}

[[disks]]
path = ${JSON.stringify(diskDir)}

[serve_nfs]
enabled = true
listen = "127.0.0.1:0"
threads = 4
guest_nfsd_bin = ${JSON.stringify(guestNfsdBin)}
node_bin = ${JSON.stringify(nodeBin)}
unkernel_dir = ${JSON.stringify(unkernelDir)}
kernel = ${JSON.stringify(kernelPath)}
initrd = ${JSON.stringify(initrdPath)}
worker_script = ${JSON.stringify(workerScript)}
`;
    if (addonPath) {
      toml += `addon_path = ${JSON.stringify(addonPath)}\n`;
    }
    if (tlsDir) {
      toml += `tls_dir = ${JSON.stringify(tlsDir)}\n`;
    }
    fs.writeFileSync(cfgPath, toml);

    const daemon = spawn(cladefsdBin, ['--config', cfgPath], {
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    daemon.stdout.on('data', (d) => process.stderr.write(`[cladefsd:${name}] ${d}`));
    daemon.stderr.on('data', (d) => process.stderr.write(`[cladefsd:${name}] ${d}`));

    const ctl = (...args) =>
      execFileSync(cladefsctlBin, ['--config', cfgPath, ...args], {
        encoding: 'utf8',
        stdio: ['ignore', 'pipe', 'pipe'],
      }).trim();

    try {
      await waitForSocket(controlSock, daemon);

      if (!tlsDir) {
        // 1. Import an XFS disk cell with seed.txt
        const cell = ctl('import', '--fs', 'xfs', '335544320', seedTar);
        console.log(`[e2e] imported XFS cell: ${cell}`);

        // 2. Export live cell RW over NFSv4
        const serveOut = ctl('serve-nfs', cell);
        console.log(`[e2e] serve-nfs (RW): ${serveOut}`);
        const [addr, mode, transport] = serveOut.split(/\s+/);
        assert.equal(mode, 'rw');
        assert.equal(transport, 'tcp');

        // Idempotent repeat returns same address
        const serveAgain = ctl('serve-nfs', cell);
        assert.equal(serveAgain, serveOut, 'serve-nfs must be idempotent');

        // 3. Connect and run stateful NFSv4.0 RW test
        const client = await connectPlain(addr);
        try {
          // NULL
          await client.rpcCall(0, Buffer.alloc(0));

          // READDIR root
          let res = await client.compound([opPutRootFh(), opReaddir()]);
          assert.equal(res.status, 0, 'READDIR compound failed');
          assert.equal(res.r.u32(), OP_PUTROOTFH);
          assert.equal(res.r.u32(), 0);
          const names = parseReaddirNames(res.r);
          console.log(`[e2e] root entries: ${JSON.stringify(names)}`);
          assert(names.includes('seed.txt'), `seed.txt missing from ${JSON.stringify(names)}`);

          // SETCLIENTID + SETCLIENTID_CONFIRM
          res = await client.compound([opSetClientId('cladefs-e2e-rw')]);
          assert.equal(res.status, 0, 'SETCLIENTID failed');
          assert.equal(res.r.u32(), OP_SETCLIENTID);
          assert.equal(res.r.u32(), 0);
          const clientId = res.r.u64();
          const confirmVerf = res.r.fixed(8);

          res = await client.compound([opSetClientIdConfirm(clientId, confirmVerf)]);
          assert.equal(res.status, 0, 'SETCLIENTID_CONFIRM failed');

          // OPEN(CREATE "written.txt") -> OPEN_CONFIRM -> WRITE(FILE_SYNC4) -> READ -> CLOSE
          const owner = Buffer.from('rw-owner-1');
          res = await client.compound([
            opPutRootFh(),
            opOpen(1, 3 /* BOTH */, clientId, owner, true, 'written.txt'),
            opGetFh(),
          ]);
          assert.equal(res.status, 0, `OPEN(CREATE) failed with status ${res.status}`);
          assert.equal(res.r.u32(), OP_PUTROOTFH);
          assert.equal(res.r.u32(), 0);
          const opened = parseOpenReply(res.r);
          assert.equal(opened.status, 0);
          let stateid = opened.stateid;
          assert.equal(res.r.u32(), OP_GETFH);
          assert.equal(res.r.u32(), 0);
          const fh = res.r.opaque();

          let seq = 2;
          if (opened.rflags & 4 /* OPEN4_RESULT_CONFIRM */) {
            res = await client.compound([
              Buffer.concat([xdrU32(22 /* PUTFH */), xdrOpaque(fh)]),
              opOpenConfirm(stateid, seq++),
            ]);
            assert.equal(res.status, 0, `OPEN_CONFIRM failed: ${res.status}`);
            assert.equal(res.r.u32(), 22);
            assert.equal(res.r.u32(), 0);
            assert.equal(res.r.u32(), OP_OPEN_CONFIRM);
            assert.equal(res.r.u32(), 0);
            stateid = res.r.fixed(16);
          }

          const payload = Buffer.from('hello from cladefs ServeNfs over XFS-DAX!\n');
          res = await client.compound([
            Buffer.concat([xdrU32(22), xdrOpaque(fh)]),
            opWrite(stateid, 0, payload),
          ]);
          assert.equal(res.status, 0, `WRITE failed: ${res.status}`);

          res = await client.compound([
            Buffer.concat([xdrU32(22), xdrOpaque(fh)]),
            opRead(stateid, 0, 4096),
          ]);
          assert.equal(res.status, 0, `READ failed: ${res.status}`);
          assert.equal(res.r.u32(), 22);
          assert.equal(res.r.u32(), 0);
          assert.equal(res.r.u32(), OP_READ);
          assert.equal(res.r.u32(), 0);
          res.r.u32(); // eof
          const readBack = res.r.opaque();
          assert.equal(readBack.toString('utf8'), payload.toString('utf8'), 'READ mismatch');

          res = await client.compound([
            Buffer.concat([xdrU32(22), xdrOpaque(fh)]),
            opClose(seq++, stateid),
          ]);
          assert.equal(res.status, 0, `CLOSE failed: ${res.status}`);

          // Verify list-nfs --json reports traffic counters
          const listJson = JSON.parse(ctl('list-nfs', '--json'));
          assert.equal(listJson.length, 1);
          assert(listJson[0].bytes_sent > 0, 'bytes_sent should be > 0');
          assert(listJson[0].bytes_received > 0, 'bytes_received should be > 0');
          assert.equal(listJson[0].errors, 0, 'errors should be 0');
          console.log(`[e2e] RW counters: ${JSON.stringify(listJson[0])}`);
        } finally {
          client.close();
        }
        // Small settle so proxy decrements active connections before non-forced stop.
        await new Promise((r) => setTimeout(r, 200));

        // 4. Stop RW export cleanly (commits XFS dirty pages to cladefsd)
        ctl('stop-nfs', cell);
        assert.deepEqual(JSON.parse(ctl('list-nfs', '--json')), []);

        // 5. Mint immutable version and export it RO via O(1) ephemeral fork
        const ver = ctl('version', cell);
        console.log(`[e2e] minted version: ${ver}`);
        const roOut = ctl('serve-nfs', cell, ver);
        console.log(`[e2e] serve-nfs (RO version): ${roOut}`);
        const [roAddr, roMode, roTransport] = roOut.split(/\s+/);
        assert.equal(roMode, 'ro');
        assert.equal(roTransport, 'tcp');

        const roClient = await connectPlain(roAddr);
        try {
          // Verify written.txt persisted in the minted version
          let res = await roClient.compound([opSetClientId('cladefs-e2e-ro')]);
          assert.equal(res.status, 0);
          res.r.u32();
          res.r.u32();
          const cid = res.r.u64();
          const cv = res.r.fixed(8);
          res = await roClient.compound([opSetClientIdConfirm(cid, cv)]);
          assert.equal(res.status, 0);

          const owner = Buffer.from('ro-owner-1');
          res = await roClient.compound([
            opPutRootFh(),
            opOpen(1, 1 /* READ */, cid, owner, false, 'written.txt'),
            opGetFh(),
          ]);
          assert.equal(res.status, 0, `RO OPEN written.txt failed: ${res.status}`);
          res.r.u32();
          res.r.u32();
          const opened = parseOpenReply(res.r);
          let st = opened.stateid;
          res.r.u32();
          res.r.u32();
          const fh = res.r.opaque();
          let seq = 2;
          if (opened.rflags & 4) {
            res = await roClient.compound([
              Buffer.concat([xdrU32(22), xdrOpaque(fh)]),
              opOpenConfirm(st, seq++),
            ]);
            assert.equal(res.status, 0);
            res.r.u32();
            res.r.u32();
            res.r.u32();
            res.r.u32();
            st = res.r.fixed(16);
          }
          res = await roClient.compound([
            Buffer.concat([xdrU32(22), xdrOpaque(fh)]),
            opRead(st, 0, 4096),
          ]);
          assert.equal(res.status, 0);
          res.r.u32();
          res.r.u32();
          res.r.u32();
          res.r.u32();
          res.r.u32();
          const persisted = res.r.opaque().toString('utf8');
          assert.equal(persisted, 'hello from cladefs ServeNfs over XFS-DAX!\n');
          console.log('[e2e] RO version read verified persistence!');

          // Verify writes to RO export are rejected with NFS4ERR_ROFS (30)
          res = await roClient.compound([
            opPutRootFh(),
            opOpen(seq++, 3, cid, owner, true, 'must-fail.txt'),
          ]);
          assert.equal(res.status, 30 /* NFS4ERR_ROFS */, `expected NFS4ERR_ROFS(30), got ${res.status}`);
          console.log('[e2e] RO version write refused with NFS4ERR_ROFS(30)!');
        } finally {
          roClient.close();
        }
        await new Promise((r) => setTimeout(r, 200));
        ctl('stop-nfs', cell, ver);
        assert.deepEqual(JSON.parse(ctl('list-nfs', '--json')), []);
      } else {
        // mTLS scenario: import cell, export over mTLS, verify mTLS client succeeds and plain TCP fails
        const cell = ctl('import', '--fs', 'xfs', '335544320', seedTar);
        const serveOut = ctl('serve-nfs', cell);
        console.log(`[e2e] serve-nfs (mTLS): ${serveOut}`);
        const [addr, mode, transport] = serveOut.split(/\s+/);
        assert.equal(mode, 'rw');
        assert.equal(transport, 'mtls');

        const mtlsClient = await connectMtls(addr, tlsDir);
        try {
          await mtlsClient.rpcCall(0, Buffer.alloc(0));
          const res = await mtlsClient.compound([opPutRootFh(), opReaddir()]);
          assert.equal(res.status, 0);
          res.r.u32();
          res.r.u32();
          const names = parseReaddirNames(res.r);
          assert(names.includes('seed.txt'), 'seed.txt missing over mTLS');
          console.log(`[e2e] mTLS READDIR verified: ${JSON.stringify(names)}`);
        } finally {
          mtlsClient.close();
        }

        // Plain TCP without mTLS must be rejected
        let plainFailed = false;
        const plain = await connectPlain(addr);
        try {
          await plain.rpcCall(0, Buffer.alloc(0));
        } catch {
          plainFailed = true;
        } finally {
          plain.close();
        }
        assert(plainFailed, 'plain TCP client must fail against mTLS listener');
        console.log('[e2e] plain TCP client rejected by mTLS listener as expected!');

        await new Promise((r) => setTimeout(r, 200));
        ctl('stop-nfs', cell);
      }
    } finally {
      if (daemon.exitCode === null) {
        daemon.kill('SIGTERM');
        await new Promise((r) => daemon.once('exit', r));
      }
    }
  };

  try {
    await runScenario('plain', null);
    const mtlsDir = path.join(tmp, 'mtls-certs');
    generateMtlsDir(mtlsDir);
    await runScenario('mtls', mtlsDir);
    console.log('\nALL NFSv4 FULL-STACK E2E TESTS PASSED!');
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
}

main().catch((err) => {
  console.error('[e2e] FAILED:', err);
  process.exit(1);
});
