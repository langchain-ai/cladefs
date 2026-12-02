// SPDX-License-Identifier: BSD-3-Clause
// Copyright 2026 The cladefs Authors. All rights reserved.
//
// Thin JS wrapper over the `cladefs_node_dax` Rust N-API addon implementing
// unkernel's `DaxDevice` interface (`js/core/dax.ts`) over zero-copy shared-arena
// `memory64` DAX (`node_wasm_dax_*`).

import { existsSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

export const DAX_DEFAULT_BASE = 4 * 1024 * 1024 * 1024; // 4 GiB
export const DAX_SECTION_SIZE = 128 * 1024 * 1024; // 128 MiB
export const DAX_PAGE_SIZE = 4096;

const __dirname = dirname(fileURLToPath(import.meta.url));

function resolveAddonPath() {
  if (process.env.CLADEFS_NODE_DAX_ADDON) {
    return resolve(process.env.CLADEFS_NODE_DAX_ADDON);
  }
  const ext = process.platform === 'darwin' ? 'dylib' : 'so';
  const candidates = [
    join(__dirname, 'cladefs_node_dax.node'),
    join(__dirname, '..', '..', 'target', 'release', 'cladefs_node_dax.node'),
    join(__dirname, '..', '..', 'target', 'release', `libcladefs_node_dax.${ext}`),
    join(__dirname, '..', '..', 'target', 'debug', 'cladefs_node_dax.node'),
    join(__dirname, '..', '..', 'target', 'debug', `libcladefs_node_dax.${ext}`),
  ];
  for (const p of candidates) {
    if (existsSync(p)) return p;
  }
  throw new Error(
    `cladefs_node_dax native addon not found. Checked:\n  ${candidates.join('\n  ')}\n` +
      'Build with `cargo build --release -p cladefs_node_dax` or set CLADEFS_NODE_DAX_ADDON.'
  );
}

export const addonPath = resolveAddonPath();

const nativeMod = { exports: {} };
process.dlopen(nativeMod, addonPath);
export const native = nativeMod.exports;

/** Start or reuse this process's embedded `libcladefs::Daemon`. */
export function startDaemon(options) {
  return native.startDaemon(options);
}

/** Drain and stop this process's embedded `libcladefs::Daemon`. */
export function stopDaemon(timeoutMs = 30_000) {
  return native.stopDaemon(timeoutMs);
}

/** Return true if this process's embedded `libcladefs::Daemon` is running. */
export function isDaemonRunning() {
  return native.isDaemonRunning();
}

/**
 * Expose this process's embedded `libcladefs::Daemon` on a VM-process Unix socket so external
 * HVF / KVM / Node `unkernel` VMs can connect and share its exact host arena page cache.
 */
export function serveVmSocket(socketPath) {
  return native.serveVmSocket(socketPath);
}

/**
 * Connect subsequent `CladefsDaxDisk` operations to a shared external `cladefsd` Unix socket
 * (e.g. shared with HVF `libmachine` or KVM Firecracker VMs).
 */
export function connectDaemon(socketOrOpts) {
  return native.connectDaemon(socketOrOpts);
}

/** Clear the process-default external `cladefsd` Unix socket. */
export function disconnectDaemon() {
  return native.disconnectDaemon();
}

/** Return the currently connected external `cladefsd` socket path, or `null`. */
export function connectedDaemonSocket() {
  return native.connectedDaemonSocket();
}

/** Host OS page size in bytes (16384 on macOS arm64, 4096 on Linux x86-64). */
export function hostPageSize() {
  return native.hostPageSize();
}

/**
 * Reserve an external `memory64` `WebAssembly.Memory`:
 * - `[0, totalBytes)` reserved `PROT_NONE`
 * - `[0, ramBytes)` made writable `PROT_READ | PROT_WRITE`
 * - `munmap`ped automatically by V8 deleter on GC
 */
export function createExternalMemory64(ramBytes, totalBytes, shared = false) {
  return native.createExternalMemory64(ramBytes, totalBytes, shared);
}

/** Import an OCI layout, tar archive, host dir, or raw sparse image into a `BlockDevice` cell. */
export function importDiskCell(options) {
  return native.importDiskCell(options);
}

function alignUp(n, align) {
  return Math.ceil(n / align) * align;
}

/**
 * Zero-copy shared-arena `cladefs` `BlockDevice` implementing unkernel's `DaxDevice` interface.
 */
export class CladefsDaxDisk {
  /** @type {number} */
  physBase;
  /** @type {number} */
  windowLen;
  /** @type {number} */
  diskSize;
  /** @type {number} */
  pageSize;
  /** @type {boolean} */
  readOnly;
  /** @type {{ tenant: bigint, cell: bigint }} */
  cellId;

  #handle;
  #memory = null;
  #attached = false;
  #closed = false;
  #privateBudgetBytes = 0;

  constructor(internal) {
    this.#handle = internal.handle;
    this.cellId = internal.cellId;
    this.diskSize = internal.diskSize;
    this.pageSize = internal.pageSize ?? DAX_PAGE_SIZE;
    this.windowLen =
      internal.windowLen ?? Math.max(alignUp(this.diskSize, DAX_SECTION_SIZE), DAX_SECTION_SIZE);
    this.physBase = internal.physBase ?? DAX_DEFAULT_BASE;
    this.readOnly = !!internal.readOnly;
    this.#privateBudgetBytes = internal.privateBudgetBytes ?? 0;
  }

  /** Create a new sparse `BlockDevice` disk cell on the embedded or external daemon. */
  static create(opts) {
    const res = native.createDiskCell({
      tenant: opts.tenant,
      capacity: opts.capacity,
      diskSize: opts.diskSize,
      readOnly: opts.readOnly,
      socket: opts.socket,
    });
    return new CladefsDaxDisk({
      handle: res.handle,
      cellId: res.cellId,
      diskSize: res.diskSize,
      windowLen: opts.windowLen,
      physBase: opts.physBase,
      pageSize: opts.pageSize,
      readOnly: opts.readOnly,
      privateBudgetBytes: opts.privateBudgetBytes,
    });
  }

  /** Open an existing `BlockDevice` disk cell by `{ tenant?, cell, socket? }`. */
  static open(opts) {
    const res = native.openDiskCell({
      tenant: opts.tenant,
      cell: opts.cell,
      readOnly: opts.readOnly,
      socket: opts.socket,
    });
    return new CladefsDaxDisk({
      handle: res.handle,
      cellId: res.cellId,
      diskSize: res.diskSize,
      windowLen: opts.windowLen,
      physBase: opts.physBase,
      pageSize: opts.pageSize,
      readOnly: opts.readOnly,
      privateBudgetBytes: opts.privateBudgetBytes,
    });
  }

  /** Fork an immutable `{ tenant, cell, version }` into a new writable `CladefsDaxDisk`. */
  static fork(opts) {
    const res = native.forkDiskCell({
      tenant: opts.tenant,
      from: opts.from,
      capacity: opts.capacity,
      readOnly: opts.readOnly,
      socket: opts.socket,
    });
    return new CladefsDaxDisk({
      handle: res.handle,
      cellId: res.cellId,
      diskSize: res.diskSize,
      windowLen: opts.windowLen,
      physBase: opts.physBase,
      pageSize: opts.pageSize,
      readOnly: opts.readOnly,
      privateBudgetBytes: opts.privateBudgetBytes,
    });
  }

  /** Reserve an external `memory64` `WebAssembly.Memory` (static + instance method). */
  static createMemory(ramBytes, totalBytes, shared = false) {
    return createExternalMemory64(ramBytes, totalBytes, shared);
  }

  /** Reserve an external `memory64` `WebAssembly.Memory` sized for `ramBytes` and this disk. */
  createMemory(ramBytes, totalBytes = this.physBase + this.windowLen, shared = false) {
    return createExternalMemory64(ramBytes, totalBytes, shared);
  }

  /**
   * Attach this disk to a `memory64` `WebAssembly.Memory` using pure-Rust `fault_cb` and
   * `fast_wp_dirty_list = true`.
   *
   * When `opts.ramBytes` / `opts.ramLimit` is omitted, native `diskAttachMemory` automatically
   * derives `ramLimit` from the backing store's actual RW prefix recorded at creation time (and
   * rejects any explicit `ramLimit` exceeding it) so the `[ramBytes, physBase)` `PROT_NONE` hole
   * is always guarded with `state_table = 0`.
   */
  attachMemory(memory, opts = {}) {
    const physBase = opts.physBase ?? this.physBase;
    const windowLen = opts.windowLen ?? this.windowLen;
    const ramLimit = opts.ramBytes ?? opts.ramLimit;
    const totalBytes = opts.totalBytes ?? physBase + windowLen;
    const privateBudgetBytes = opts.privateBudgetBytes ?? this.#privateBudgetBytes;

    this.physBase = physBase;
    this.windowLen = windowLen;

    native.diskAttachMemory(this.#handle, memory, {
      ...(ramLimit !== undefined ? { ramLimit } : {}),
      physBase,
      windowLen,
      totalBytes,
      privateBudgetBytes,
      ...(opts.dirtyCap !== undefined ? { dirtyCap: opts.dirtyCap } : {}),
    });
    this.#memory = memory;
    this.#attached = true;
  }

  /**
   * `unkernel` `DaxDevice.attach(window)` hook: demand-paged lazily by native `fault_cb`,
   * so do NOT touch `window` eagerly here.
   */
  attach(_window) {
    // Intentionally a no-op: demand paging populates the window on first Wasm access.
  }

  /**
   * Persist ONLY dirty 4 KiB pages (O(dirty) via `node_wasm_dax_rearm_dirty`) to `BlockDevice`
   * and commit the cell. Accepts either `commit()` or `DaxDevice.commit(window, diskSize)`.
   */
  commit(_window, _diskSize) {
    return native.diskCommit(this.#handle);
  }

  /**
   * Discard `[off, off + len)` in `BlockDevice`, zero/unmap the window range, and reset
   * `state_table`. Accepts either `unmap(off, len)` or `DaxDevice.unmap(window, off, len)`.
   */
  unmap(a, b, c) {
    const isWindowArg = ArrayBuffer.isView(a);
    const off = isWindowArg ? b : a;
    const len = isWindowArg ? c : b;
    native.diskUnmap(this.#handle, off, len);
  }

  /** Grow `BlockDevice` online up to `windowLen` and update `this.diskSize`. */
  resize(newSize, _window) {
    native.diskResize(this.#handle, newSize);
    this.diskSize = newSize;
  }

  /**
   * Reclaim cold clean committed host pages back to `PROT_NONE` + `state_table = 0` to release
   * private COW RSS back to shared arena pages. Returns count of 4 KiB pages reclaimed.
   */
  reclaim(maxPages) {
    return native.diskReclaim(this.#handle, maxPages);
  }

  /** Commit any dirty pages and mint an immutable `{ tenant, cell, version }` snapshot. */
  makeVersion(keepLast) {
    return native.diskMakeVersion(this.#handle, keepLast);
  }

  /** Direct `BlockDevice::write` (useful for seeding a base image before attaching/versioning). */
  write(offset, bytes) {
    native.diskWrite(this.#handle, offset, bytes);
  }

  /** Direct `BlockDevice::read`. */
  read(offset, outBytes) {
    return native.diskRead(this.#handle, offset, outBytes);
  }

  /** Return live DAX counters (`arenaMmapPages`, `readCopyPages`, `zeroPages`, etc.). */
  stats() {
    return native.diskStats(this.#handle);
  }

  /** Detach from `WebAssembly.Memory` without closing the cell. */
  detach() {
    if (this.#attached) {
      native.diskDetach(this.#handle);
      this.#attached = false;
      this.#memory = null;
    }
  }

  /** Commit dirty pages (unless `opts.commit === false`), detach DAX from V8, and close the cell. */
  close(opts) {
    if (this.#closed) return;
    const commitDirty = opts?.commit !== false;
    native.diskClose(this.#handle, commitDirty);
    this.#closed = true;
    this.#attached = false;
    this.#memory = null;
  }
}
