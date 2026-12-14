// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! `unkernel` guest lifecycle for `cladefs-gofer` (board 16864): boots `UnkernelVm` over an
//! [`ExternalDaxDisk`] (connected to `cladefsd`'s tenant VM socket), mounts the XFS cell at
//! `/mnt/cell`, uploads and starts `cladefs-lisafsd --shared-session` over `AF_VSOCK`, and
//! provides a [`VsockRpcBackend`] for [`crate::transport`].

use crate::external_dax::{
    DEFAULT_DAX_PRIVATE_MIB, DaxHostReader, DaxRuntimeStats, ExternalDaxDisk,
};
use crate::fiemap_cache::{FiemapInterceptChannel, FiemapSessionState, FiemapStats, MountCowState};
use crate::transport::{RpcBackend, RpcChannel, RpcConnection};
use anyhow::{Context, Result, bail, ensure};
use cladefs_core::CellId;
use cladefs_lisafs_guest::DEFAULT_VSOCK_PORT;
use cladefs_lisafs_guest::wire::{
    Cursor, DEFAULT_MAX_MESSAGE_SIZE, ErrorResp, MAX_ALLOWED_MESSAGE_SIZE, MID_ERROR,
    MID_INTERNAL_PREAD_SHM, MID_INTERNAL_PWRITE_SHM, MID_INTERNAL_SHM_INIT, MID_INTERNAL_SHUTDOWN,
    MID_MOUNT, MID_PREAD, MID_PWRITE, Mid, MountResp, SOCK_HEADER_LEN, ShmInitReq, ShmInitResp,
    ShmIoReq, SockHeader, Writer,
};
use std::io::{self, Read as _, Write as _};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};
use unkernel_host::{
    CpioBuilder, DaxDevice, ShmBacking, ShmSlotPool, UnkernelVm, VmConfig, VsockStream,
    concat_initrd,
};

/// Minimum read/write payload size routed through `kwshm` bulk slots instead of inline vsock.
const GOFER_SHM_MIN_TRANSFER: usize = 32 * 1024;
const GOFER_SHM_SLOT_SIZE: u32 = 1024 * 1024;
const GOFER_SHM_NUM_SLOTS: u32 = 4;

const START_TIMEOUT: Duration = Duration::from_secs(60);
const READY_TIMEOUT: Duration = Duration::from_secs(30);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const STOP_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_CONSOLE_TAIL: usize = 8192;

/// Configuration for booting an XFS cell inside `unkernel` and running `cladefs-lisafsd`.
#[derive(Clone, Debug)]
pub struct GoferVmConfig {
    pub kernel: PathBuf,
    /// Optional custom initramfs (`base.cpio`). When `None` (the default), `cladefs-gofer`
    /// synthesizes a minimal `newc` CPIO initramfs in memory containing only `/init`
    /// (`cladefs-lisafsd`), eliminating `base.cpio`, busybox `/init`, `kwtty`, and binary upload.
    pub initrd: Option<PathBuf>,
    pub lisafsd_bin: PathBuf,
    /// Optional on-disk path for caching V8's compiled native Wasm module across boots.
    ///
    /// Safe to share across concurrent `cladefs-gofer` processes (including across separate PID
    /// namespaces): writes use exclusively created random-nonce sibling temp files + `sync_all()`
    /// + atomic `rename()`, and reads validate the `CLDWASM1` header and payload SHA-256 digest,
    /// falling back cleanly to compilation on miss or corruption (board 17010).
    pub wasm_cache: Option<PathBuf>,
    pub memory_mib: u64,
    /// Cap (in MiB) on anonymous/private DAX pages retained in this process before clean private
    /// pages are reclaimed back to `PROT_NONE` (board 17007). Defaults to `64` MiB (`0` disables
    /// reclaim).
    pub dax_private_mib: u64,
    pub read_only: bool,
    pub vsock_port: u32,
    /// Negotiate `/dev/kwshm` sealed-memfd bulk slots at boot (default `true`). When enabled,
    /// setup failures fail hard instead of silently falling back to inline vsock.
    pub enable_shm: bool,
    #[cfg(test)]
    pub(crate) init_ficlones: Vec<(String, String)>,
}

impl GoferVmConfig {
    pub fn new(kernel: PathBuf, lisafsd_bin: PathBuf) -> Self {
        Self {
            kernel,
            initrd: None,
            lisafsd_bin,
            wasm_cache: None,
            memory_mib: 256,
            dax_private_mib: DEFAULT_DAX_PRIVATE_MIB,
            read_only: false,
            vsock_port: DEFAULT_VSOCK_PORT,
            enable_shm: true,
            #[cfg(test)]
            init_ficlones: Vec::new(),
        }
    }
}

/// Boot timing telemetry for `CLADEFS_GOFER_STATS=1` diagnostics.
#[derive(Clone, Copy, Debug)]
pub struct GoferBootStats {
    pub total_ms: f64,
    pub vm_init_ms: f64,
    pub guest_ready_ms: f64,
    pub wasm_cache_hit: bool,
    pub pid1_initrd: bool,
}

enum ShutdownMode {
    /// Minimal PID 1 `cladefs-lisafsd --init-xfs`: shut down via `MID_INTERNAL_SHUTDOWN` over vsock.
    InternalRpc,
    /// Legacy custom `--initrd` (`base.cpio`): shut down via `kwtty` `kill -TERM` + `umount`.
    LegacyKwtty { guest_pid: u32 },
}

/// Running `unkernel` instance mounting an XFS cell and serving `cladefs-lisafsd` over `AF_VSOCK`.
pub struct GoferVm {
    vm: Arc<UnkernelVm>,
    shutdown_mode: ShutdownMode,
    vsock_port: u32,
    read_only: bool,
    next_generation: Arc<AtomicU64>,
    dax_reader: Option<Arc<dyn DaxHostReader>>,
    mount_cow: Arc<MountCowState>,
    shm_pool: Option<Arc<ShmSlotPool>>,
    boot_stats: GoferBootStats,
}

impl GoferVm {
    /// Connects to `cladefsd`'s VM socket at `vm_socket`, opens `cell`, boots `unkernel`, mounts
    /// XFS, and starts `cladefs-lisafsd --shared-session`.
    pub fn start_external(
        vm_socket: &std::path::Path,
        cell: CellId,
        cfg: &GoferVmConfig,
    ) -> Result<Self> {
        let mut disk = ExternalDaxDisk::open(vm_socket, cell, cfg.read_only)?;
        disk.set_max_private_bytes(cfg.dax_private_mib.saturating_mul(1024 * 1024));
        let reader: Arc<dyn DaxHostReader> = Arc::new(disk.host_reader());
        Self::start_with_disk_and_reader(Box::new(disk), Some(reader), cfg)
    }

    /// Boots `unkernel` with any [`DaxDevice`] (e.g. [`ExternalDaxDisk`] in production or a
    /// [`unkernel_host::MemoryDaxDisk`] XFS image in tests), mounts XFS, and starts
    /// `cladefs-lisafsd --shared-session`.
    pub fn start_with_disk(disk: Box<dyn DaxDevice>, cfg: &GoferVmConfig) -> Result<Self> {
        Self::start_with_disk_and_reader(disk, None, cfg)
    }

    /// Boots `unkernel` with `disk` and an optional host-side [`DaxHostReader`] enabling the
    /// `FIEMAP` direct-read bypass in [`VsockRpcBackend`].
    pub fn start_with_disk_and_reader(
        disk: Box<dyn DaxDevice>,
        dax_reader: Option<Arc<dyn DaxHostReader>>,
        cfg: &GoferVmConfig,
    ) -> Result<Self> {
        ensure!(v8_wasm::is_available(), "in-process V8 is not linked in this build");

        let boot_t0 = Instant::now();
        let kernel_bytes = std::fs::read(&cfg.kernel)
            .with_context(|| format!("reading unkernel wasm {}", cfg.kernel.display()))?;
        let bin_bytes = std::fs::read(&cfg.lisafsd_bin)
            .with_context(|| format!("reading cladefs-lisafsd {}", cfg.lisafsd_bin.display()))?;
        validate_aarch64_elf(&bin_bytes, &cfg.lisafsd_bin)?;

        let mut vm_cfg = VmConfig::new(kernel_bytes);
        vm_cfg.memory_mib = cfg.memory_mib;
        vm_cfg.wasm_cache = cfg.wasm_cache.clone();
        vm_cfg.dax.push(disk);

        let pid1_initrd = cfg.initrd.is_none();
        let ready_signal = Arc::new(ConsoleReadySignal::new(format!(
            "cladefs-lisafsd: ready vsock:{}",
            cfg.vsock_port
        )));

        if let Some(initrd_path) = &cfg.initrd {
            let base_initrd = std::fs::read(initrd_path)
                .with_context(|| format!("reading unkernel initrd {}", initrd_path.display()))?;
            let overlay = build_legacy_overlay_cpio(&bin_bytes)?;
            vm_cfg.initrd = Some(concat_initrd(&base_initrd, &overlay));
            vm_cfg.cmdline = Some("console=hvc0 rdinit=/init".to_owned());
        } else {
            vm_cfg.initrd = Some(build_pid1_initrd_cpio(&bin_bytes)?);
            let ro_flag = if cfg.read_only { " --read-only" } else { "" };
            let cmdline = format!(
                "console=hvc0 rdinit=/init -- --init-xfs /dev/kwdax0 --root /mnt/cell --vsock {} --shared-session{ro_flag}",
                cfg.vsock_port
            );
            #[cfg(test)]
            let cmdline = {
                let mut cmdline = cmdline;
                for (src, dst) in &cfg.init_ficlones {
                    assert!(
                        !src.is_empty()
                            && !dst.is_empty()
                            && !src.contains([' ', ':', '/'])
                            && !dst.contains([' ', ':', '/']),
                        "invalid test init_ficlone spec {src}:{dst}"
                    );
                    cmdline.push_str(&format!(" --ficlone {src}:{dst}"));
                }
                cmdline
            };
            vm_cfg.cmdline = Some(cmdline);
            let sig = Arc::clone(&ready_signal);
            vm_cfg.console_sink = Some(Arc::new(move |chunk| sig.push(chunk)));
        }

        let vm = Arc::new(UnkernelVm::boot(vm_cfg).context("booting unkernel VM")?);
        let vm_init_ms = boot_t0.elapsed().as_secs_f64() * 1000.0;
        let ready_t0 = Instant::now();

        let setup_res = if pid1_initrd {
            ready_signal.wait(&vm, READY_TIMEOUT).map(|()| ShutdownMode::InternalRpc)
        } else {
            setup_guest_legacy(&vm, cfg.read_only, cfg.vsock_port)
                .map(|guest_pid| ShutdownMode::LegacyKwtty { guest_pid })
        };

        match setup_res {
            Ok(shutdown_mode) => {
                // Populate a missing shared `--wasm-cache` asynchronously right after boot so
                // concurrent sandboxes on the same host hit the cache immediately (board 17010).
                if cfg.wasm_cache.is_some() {
                    vm.save_wasm_cache_if_missing();
                }
                let next_generation = Arc::new(AtomicU64::new(1));
                let shm_pool = if cfg.enable_shm {
                    let shm_gen = next_generation.fetch_add(1, Ordering::Relaxed);
                    match init_guest_shm_rpc(&vm, cfg.vsock_port, shm_gen) {
                        Ok(pool) => Some(pool),
                        Err(err) => {
                            // Fail hard rather than silently falling back to inline vsock.
                            let _ = vm.stop(false);
                            return Err(err);
                        }
                    }
                } else {
                    None
                };
                let guest_ready_ms = ready_t0.elapsed().as_secs_f64() * 1000.0;
                let total_ms = boot_t0.elapsed().as_secs_f64() * 1000.0;
                let boot_stats = GoferBootStats {
                    total_ms,
                    vm_init_ms,
                    guest_ready_ms,
                    wasm_cache_hit: vm.used_wasm_cache(),
                    pid1_initrd,
                };
                Ok(Self {
                    vm,
                    shutdown_mode,
                    vsock_port: cfg.vsock_port,
                    read_only: cfg.read_only,
                    next_generation,
                    dax_reader,
                    mount_cow: MountCowState::new(),
                    shm_pool,
                    boot_stats,
                })
            }
            Err(err) => {
                // Returning the primary setup error; best-effort VM teardown without commit.
                let _ = vm.stop(false);
                Err(err)
            }
        }
    }

    /// Returns cold-boot stage timing and cache telemetry for this VM instance.
    pub fn boot_stats(&self) -> GoferBootStats {
        self.boot_stats
    }

    /// Returns live DAX reclaim and commit counters when backed by [`ExternalDaxDisk`].
    pub fn dax_stats(&self) -> Option<DaxRuntimeStats> {
        self.dax_reader.as_ref().and_then(|r| r.dax_stats())
    }

    /// Returns `true` when `/dev/kwshm` bulk slots were negotiated with `cladefs-lisafsd`.
    pub fn shm_enabled(&self) -> bool {
        self.shm_pool.is_some()
    }

    /// Returns an [`RpcBackend`] that opens `AF_VSOCK` streams to `cladefs-lisafsd` inside this VM.
    pub fn rpc_backend(&self) -> Arc<VsockRpcBackend> {
        Arc::new(VsockRpcBackend {
            vm: Arc::clone(&self.vm),
            port: self.vsock_port,
            active_client: Arc::new(AtomicBool::new(false)),
            next_generation: Arc::clone(&self.next_generation),
            dax_reader: self.dax_reader.clone(),
            mount_cow: Arc::clone(&self.mount_cow),
            shm_pool: self.shm_pool.clone(),
            last_fiemap: Mutex::new(None),
        })
    }

    /// Cleanly stops `cladefs-lisafsd`, syncs and unmounts `/mnt/cell`, and commits dirty DAX pages.
    /// Always tears down the VM and returns the first failure from drain/unmount or VM stop.
    pub fn stop(self) -> Result<()> {
        let guest_res = match self.shutdown_mode {
            ShutdownMode::InternalRpc => {
                let generation = self.next_generation.fetch_add(1, Ordering::Relaxed);
                shutdown_guest_rpc(&self.vm, self.vsock_port, generation)
            }
            ShutdownMode::LegacyKwtty { guest_pid } => {
                let script = format!(
                    "if kill -0 {pid} 2>/dev/null; then \
                         kill -TERM {pid}; \
                         i=0; \
                         while [ $i -lt 100 ]; do \
                             kill -0 {pid} 2>/dev/null || break; \
                             sleep 0.05; \
                             i=$((i + 1)); \
                         done; \
                         if kill -0 {pid} 2>/dev/null; then \
                             echo 'cladefs-lisafsd did not exit after SIGTERM' >&2; \
                             exit 1; \
                         fi; \
                     fi; \
                     sync && umount /mnt/cell",
                    pid = guest_pid
                );
                exec_checked(
                    &self.vm,
                    "drain cladefs-lisafsd and umount /mnt/cell",
                    "sh",
                    &["-c", &script],
                    None,
                    STOP_TIMEOUT,
                )
                .map(|_| ())
            }
        };
        let vm_res = self.vm.stop(!self.read_only).context("stopping unkernel VM");
        match (guest_res, vm_res) {
            (Err(err), _) => Err(err),
            (Ok(()), Err(err)) => Err(err),
            (Ok(()), Ok(_)) => Ok(()),
        }
    }
}

/// [`RpcBackend`] opening `AF_VSOCK` streams to `cladefs-lisafsd` running inside `unkernel`.
///
/// Enforces a single active LISAFS client connection at a time and stamps every stream with a
/// strictly increasing non-zero connection generation (8-byte LE prefix) so `cladefs-lisafsd
/// --shared-session` starts a fresh `Session` immediately on reconnect without racing delayed EOF
/// on the previous client's streams.
pub struct VsockRpcBackend {
    vm: Arc<UnkernelVm>,
    port: u32,
    active_client: Arc<AtomicBool>,
    next_generation: Arc<AtomicU64>,
    dax_reader: Option<Arc<dyn DaxHostReader>>,
    mount_cow: Arc<MountCowState>,
    shm_pool: Option<Arc<ShmSlotPool>>,
    last_fiemap: Mutex<Option<Arc<FiemapSessionState>>>,
}

impl VsockRpcBackend {
    /// Returns the FIEMAP direct-read bypass counters from the most recent client connection.
    pub fn last_fiemap_stats(&self) -> Option<FiemapStats> {
        let guard = self.last_fiemap.lock().unwrap_or_else(|e| e.into_inner());
        guard.as_ref().map(|s| s.stats())
    }
}

pub struct VsockRpcConnection {
    vm: Arc<UnkernelVm>,
    port: u32,
    generation: u64,
    active_client: Arc<AtomicBool>,
    fiemap: Option<Arc<FiemapSessionState>>,
    shm_pool: Option<Arc<ShmSlotPool>>,
    max_message_size: Arc<AtomicU32>,
}

impl Drop for VsockRpcConnection {
    fn drop(&mut self) {
        self.active_client.store(false, Ordering::Release);
    }
}

struct RawVsockRpcChannel {
    stream: VsockStream,
    tx_buf: Vec<u8>,
    shm: Option<Arc<ShmSlotPool>>,
    max_message_size: Arc<AtomicU32>,
}

#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
fn try_pwrite_shm_with<B, F>(
    pool: &ShmSlotPool<B>,
    payload: &[u8],
    mut call_raw: F,
) -> Option<io::Result<(Mid, Vec<u8>)>>
where
    B: ShmBacking,
    F: FnMut(Mid, &[u8]) -> io::Result<(Mid, Vec<u8>)>,
{
    let mut c = Cursor::new(payload);
    let (Ok(offset), Ok(fd), Ok(count_u32)) = (c.u64(), c.u64(), c.u32()) else {
        return None;
    };
    let Ok(count) = usize::try_from(count_u32) else {
        return None;
    };
    if count < GOFER_SHM_MIN_TRANSFER || c.remaining() != count {
        return None;
    }
    let Ok(data) = c.take(count) else {
        return None;
    };
    let mut lease = match pool.acquire() {
        Ok(l) => l,
        Err(err) => return Some(Err(err)),
    };
    let slot_cap = pool.slot_size();
    let mut total_written: usize = 0;
    while total_written < data.len() {
        let Some(rem) = data.len().checked_sub(total_written) else {
            return Some(Err(io::Error::from_raw_os_error(libc::EIO)));
        };
        let chunk_len = rem.min(slot_cap);
        let Some(end) = total_written.checked_add(chunk_len) else {
            return Some(Err(io::Error::from_raw_os_error(libc::EIO)));
        };
        let Some(chunk) = data.get(total_written..end) else {
            return Some(Err(io::Error::from_raw_os_error(libc::EIO)));
        };
        let Ok(written_u64) = u64::try_from(total_written) else {
            return Some(Err(io::Error::from_raw_os_error(libc::EFBIG)));
        };
        let Some(off) = offset.checked_add(written_u64) else {
            return Some(Err(io::Error::from_raw_os_error(libc::EFBIG)));
        };
        let Ok(chunk_u32) = u32::try_from(chunk_len) else {
            return Some(Err(io::Error::from_raw_os_error(libc::EMSGSIZE)));
        };
        if let Err(err) = lease.write_from(chunk) {
            return Some(Err(err));
        }
        let mut w = Writer::with_capacity(ShmIoReq::WIRE_SIZE);
        ShmIoReq { offset: off, fd, count: chunk_u32, slot_idx: lease.slot_idx() }.encode(&mut w);
        lease.mark_in_flight();
        let (resp_mid, resp_body) = match call_raw(MID_INTERNAL_PWRITE_SHM, w.as_slice()) {
            Ok(r) => {
                lease.mark_idle();
                r
            }
            Err(err) => return Some(Err(err)),
        };
        if resp_mid != MID_INTERNAL_PWRITE_SHM {
            if total_written > 0 {
                break;
            }
            return Some(Ok((resp_mid, resp_body)));
        }
        let Ok(written_u64) = Cursor::new(&resp_body).u64() else {
            return Some(Err(io::Error::from_raw_os_error(libc::EIO)));
        };
        let Ok(written) = usize::try_from(written_u64) else {
            return Some(Err(io::Error::from_raw_os_error(libc::EIO)));
        };
        if written > chunk_len {
            return Some(Err(io::Error::from_raw_os_error(libc::EIO)));
        }
        let Some(next_total) = total_written.checked_add(written) else {
            return Some(Err(io::Error::from_raw_os_error(libc::EIO)));
        };
        total_written = next_total;
        if written < chunk_len {
            break;
        }
    }
    let Ok(total_u64) = u64::try_from(total_written) else {
        return Some(Err(io::Error::from_raw_os_error(libc::EIO)));
    };
    let mut w = Writer::with_capacity(8);
    w.u64(total_u64);
    Some(Ok((MID_PWRITE, w.into_vec())))
}

#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
fn try_pread_shm_with<B, F>(
    pool: &ShmSlotPool<B>,
    negotiated_max_message_size: u32,
    payload: &[u8],
    mut call_raw: F,
) -> Option<io::Result<(Mid, Vec<u8>)>>
where
    B: ShmBacking,
    F: FnMut(Mid, &[u8]) -> io::Result<(Mid, Vec<u8>)>,
{
    let mut c = Cursor::new(payload);
    let (Ok(offset), Ok(fd), Ok(count_u32), Ok(_pad)) = (c.u64(), c.u64(), c.u32(), c.u32()) else {
        return None;
    };
    let Ok(count) = usize::try_from(count_u32) else {
        return None;
    };
    if c.remaining() != 0 || count < GOFER_SHM_MIN_TRANSFER {
        return None;
    }
    let max_msg = negotiated_max_message_size.min(MAX_ALLOWED_MESSAGE_SIZE);
    let Some(wire_resp_len) = u64::from(count_u32).checked_add(8) else {
        return None;
    };
    if wire_resp_len > u64::from(max_msg) {
        return None;
    }
    let Some(out_cap) = count.checked_add(8) else {
        return None;
    };
    let mut lease = match pool.acquire() {
        Ok(l) => l,
        Err(err) => return Some(Err(err)),
    };
    let slot_cap = pool.slot_size();
    let mut out = vec![0u8; out_cap];
    let mut total_read: usize = 0;
    while total_read < count {
        let Some(rem) = count.checked_sub(total_read) else {
            return Some(Err(io::Error::from_raw_os_error(libc::EIO)));
        };
        let chunk_len = rem.min(slot_cap);
        let Ok(read_u64) = u64::try_from(total_read) else {
            return Some(Err(io::Error::from_raw_os_error(libc::EINVAL)));
        };
        let Some(off) = offset.checked_add(read_u64) else {
            return Some(Err(io::Error::from_raw_os_error(libc::EINVAL)));
        };
        let Ok(chunk_u32) = u32::try_from(chunk_len) else {
            return Some(Err(io::Error::from_raw_os_error(libc::EMSGSIZE)));
        };
        let mut w = Writer::with_capacity(ShmIoReq::WIRE_SIZE);
        ShmIoReq { offset: off, fd, count: chunk_u32, slot_idx: lease.slot_idx() }.encode(&mut w);
        lease.mark_in_flight();
        let (resp_mid, resp_body) = match call_raw(MID_INTERNAL_PREAD_SHM, w.as_slice()) {
            Ok(r) => {
                lease.mark_idle();
                r
            }
            Err(err) => return Some(Err(err)),
        };
        if resp_mid != MID_INTERNAL_PREAD_SHM {
            if total_read > 0 {
                break;
            }
            return Some(Ok((resp_mid, resp_body)));
        }
        let Ok(got_u64) = Cursor::new(&resp_body).u64() else {
            return Some(Err(io::Error::from_raw_os_error(libc::EIO)));
        };
        let Ok(got) = usize::try_from(got_u64) else {
            return Some(Err(io::Error::from_raw_os_error(libc::EIO)));
        };
        if got > chunk_len {
            return Some(Err(io::Error::from_raw_os_error(libc::EIO)));
        }
        if got > 0 {
            let Some(dst_start) = total_read.checked_add(8) else {
                return Some(Err(io::Error::from_raw_os_error(libc::EIO)));
            };
            let Some(dst_end) = dst_start.checked_add(got) else {
                return Some(Err(io::Error::from_raw_os_error(libc::EIO)));
            };
            let Some(dst) = out.get_mut(dst_start..dst_end) else {
                return Some(Err(io::Error::from_raw_os_error(libc::EIO)));
            };
            if let Err(err) = lease.read_into(dst) {
                return Some(Err(err));
            }
        }
        let Some(next_total) = total_read.checked_add(got) else {
            return Some(Err(io::Error::from_raw_os_error(libc::EIO)));
        };
        total_read = next_total;
        if got < chunk_len {
            break;
        }
    }
    let Some(final_len) = total_read.checked_add(8) else {
        return Some(Err(io::Error::from_raw_os_error(libc::EIO)));
    };
    let Ok(total_u64) = u64::try_from(total_read) else {
        return Some(Err(io::Error::from_raw_os_error(libc::EIO)));
    };
    out.truncate(final_len);
    let Some(hdr_dst) = out.get_mut(..8) else {
        return Some(Err(io::Error::from_raw_os_error(libc::EIO)));
    };
    hdr_dst.copy_from_slice(&total_u64.to_le_bytes());
    Some(Ok((MID_PREAD, out)))
}

impl RawVsockRpcChannel {
    fn call_raw(&mut self, mid: Mid, payload: &[u8]) -> io::Result<(Mid, Vec<u8>)> {
        let len = u32::try_from(payload.len())
            .map_err(|_| io::Error::from_raw_os_error(libc::EMSGSIZE))?;
        let hdr = SockHeader { payload_len: len, mid }.encode();
        // Coalesce header + payload into one `write_all` so `unkernel_host::vsock` emits a
        // single vsock packet and a single `IRQ_VSOCK` interrupt per RPC.
        self.tx_buf.clear();
        self.tx_buf.reserve(SOCK_HEADER_LEN + payload.len());
        self.tx_buf.extend_from_slice(&hdr);
        self.tx_buf.extend_from_slice(payload);
        self.stream.write_all(&self.tx_buf)?;
        let mut resp_hdr = [0u8; SOCK_HEADER_LEN];
        self.stream.read_exact(&mut resp_hdr)?;
        let decoded = SockHeader::decode(&resp_hdr);
        if decoded.payload_len > MAX_ALLOWED_MESSAGE_SIZE {
            return Err(io::Error::from_raw_os_error(libc::EMSGSIZE));
        }
        let mut resp_body = vec![0u8; decoded.payload_len as usize];
        if !resp_body.is_empty() {
            self.stream.read_exact(&mut resp_body)?;
        }
        Ok((decoded.mid, resp_body))
    }
}

impl RpcChannel for RawVsockRpcChannel {
    fn call(&mut self, mid: Mid, payload: &[u8]) -> io::Result<(Mid, Vec<u8>)> {
        if let Some(pool) = self.shm.clone() {
            match mid {
                MID_PWRITE => {
                    if let Some(res) =
                        try_pwrite_shm_with(&pool, payload, |m, p| self.call_raw(m, p))
                    {
                        return res;
                    }
                }
                MID_PREAD => {
                    let max_msg = self.max_message_size.load(Ordering::Acquire);
                    if let Some(res) =
                        try_pread_shm_with(&pool, max_msg, payload, |m, p| self.call_raw(m, p))
                    {
                        return res;
                    }
                }
                _ => {}
            }
        }
        let res = self.call_raw(mid, payload)?;
        if mid == MID_MOUNT
            && res.0 == MID_MOUNT
            && let Ok(mount) = MountResp::decode(&mut Cursor::new(&res.1))
            && mount.max_message_size >= 4096
        {
            self.max_message_size
                .store(mount.max_message_size.min(MAX_ALLOWED_MESSAGE_SIZE), Ordering::Release);
        }
        Ok(res)
    }
}

enum VsockRpcChannelInner {
    Raw(RawVsockRpcChannel),
    Fiemap(FiemapInterceptChannel<RawVsockRpcChannel>),
}

pub struct VsockRpcChannel(VsockRpcChannelInner);

impl RpcBackend for VsockRpcBackend {
    type Connection = VsockRpcConnection;

    fn open_connection(&self) -> io::Result<Self::Connection> {
        if self
            .active_client
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Err(io::Error::from_raw_os_error(libc::EBUSY));
        }
        let generation = self.next_generation.fetch_add(1, Ordering::Relaxed);
        let fiemap = self.dax_reader.as_ref().map(|r| {
            FiemapSessionState::with_mount_cow(Arc::clone(r), Arc::clone(&self.mount_cow))
        });
        if let Some(session) = &fiemap {
            *self.last_fiemap.lock().unwrap_or_else(|e| e.into_inner()) = Some(Arc::clone(session));
        }
        Ok(VsockRpcConnection {
            vm: Arc::clone(&self.vm),
            port: self.port,
            generation,
            active_client: Arc::clone(&self.active_client),
            fiemap,
            shm_pool: self.shm_pool.clone(),
            max_message_size: Arc::new(AtomicU32::new(DEFAULT_MAX_MESSAGE_SIZE)),
        })
    }
}

impl RpcConnection for VsockRpcConnection {
    type Channel = VsockRpcChannel;

    fn open_channel(&self) -> io::Result<Self::Channel> {
        let mut stream = self.vm.connect_vsock(self.port, CONNECT_TIMEOUT).map_err(|err| {
            io::Error::other(format!("vsock connect port {}: {err:#}", self.port))
        })?;
        stream.write_all(&self.generation.to_le_bytes())?;
        let raw = RawVsockRpcChannel {
            stream,
            tx_buf: Vec::with_capacity(4096),
            shm: self.shm_pool.clone(),
            max_message_size: Arc::clone(&self.max_message_size),
        };
        match &self.fiemap {
            Some(session) => Ok(VsockRpcChannel(VsockRpcChannelInner::Fiemap(
                FiemapInterceptChannel::new(raw, Arc::clone(session)),
            ))),
            None => Ok(VsockRpcChannel(VsockRpcChannelInner::Raw(raw))),
        }
    }
}

impl RpcChannel for VsockRpcChannel {
    fn call(&mut self, mid: Mid, payload: &[u8]) -> io::Result<(Mid, Vec<u8>)> {
        match &mut self.0 {
            VsockRpcChannelInner::Raw(ch) => ch.call(mid, payload),
            VsockRpcChannelInner::Fiemap(ch) => ch.call(mid, payload),
        }
    }
}

fn validate_aarch64_elf(bin: &[u8], path: &std::path::Path) -> Result<()> {
    const ELF_MAGIC: [u8; 4] = *b"\x7fELF";
    const ELFCLASS64: u8 = 2;
    const ELFDATA2LSB: u8 = 1;
    const EM_AARCH64: u16 = 183;

    if bin.len() < 20 || bin[..4] != ELF_MAGIC {
        bail!(
            "{} is not an ELF executable; build with `bazel build --config=musl-aarch64 //crates/cladefs_lisafs_guest:cladefs-lisafsd`",
            path.display()
        );
    }
    let class = bin[4];
    let data = bin[5];
    let machine = u16::from_le_bytes([bin[18], bin[19]]);
    if class != ELFCLASS64 || data != ELFDATA2LSB || machine != EM_AARCH64 {
        bail!(
            "{} is ELF class={class} data={data} machine={machine}, but unkernel requires 64-bit little-endian aarch64 (EM_AARCH64=183); build with `bazel build --config=musl-aarch64 //crates/cladefs_lisafs_guest:cladefs-lisafsd`",
            path.display()
        );
    }
    Ok(())
}

fn build_pid1_initrd_cpio(lisafsd_bin: &[u8]) -> Result<Vec<u8>> {
    let mut cpio = CpioBuilder::with_capacity(lisafsd_bin.len() + 1024);
    cpio.add_dir("dev", 0o755)?;
    cpio.add_dir("proc", 0o555)?;
    cpio.add_dir("mnt", 0o755)?;
    cpio.add_dir("mnt/cell", 0o755)?;
    cpio.add_file("init", 0o755, lisafsd_bin)?;
    Ok(cpio.finish())
}

fn build_legacy_overlay_cpio(lisafsd_bin: &[u8]) -> Result<Vec<u8>> {
    let mut cpio = CpioBuilder::with_capacity(lisafsd_bin.len() + 1024);
    cpio.add_dir("opt", 0o755)?;
    cpio.add_dir("opt/cladefs-gofer", 0o755)?;
    cpio.add_file("opt/cladefs-gofer/cladefs-lisafsd", 0o755, lisafsd_bin)?;
    Ok(cpio.finish())
}

struct ConsoleReadyState {
    ready: bool,
    tail: String,
}

struct ConsoleReadySignal {
    needle: String,
    state: Mutex<ConsoleReadyState>,
    cv: Condvar,
}

impl ConsoleReadySignal {
    fn new(needle: String) -> Self {
        Self {
            needle,
            state: Mutex::new(ConsoleReadyState { ready: false, tail: String::new() }),
            cv: Condvar::new(),
        }
    }

    fn push(&self, chunk: &[u8]) {
        let text = String::from_utf8_lossy(chunk);
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.tail.push_str(&text);
        if st.tail.len() > MAX_CONSOLE_TAIL {
            let mut cut = st.tail.len() - MAX_CONSOLE_TAIL;
            while !st.tail.is_char_boundary(cut) {
                cut += 1;
            }
            st.tail.drain(..cut);
        }
        if !st.ready && st.tail.contains(&self.needle) {
            st.ready = true;
            self.cv.notify_all();
        }
    }

    fn wait(&self, vm: &UnkernelVm, timeout: Duration) -> Result<()> {
        let deadline = Instant::now() + timeout;
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if st.ready {
                return Ok(());
            }
            if let Some(ex) = vm.exit_result() {
                let tail = st.tail.clone();
                drop(st);
                bail!(
                    "guest kernel exited before cladefs-lisafsd ready ({:?}: {}): {}",
                    ex.kind,
                    ex.reason,
                    tail.trim()
                );
            }
            let now = Instant::now();
            if now >= deadline {
                let tail = st.tail.clone();
                drop(st);
                bail!("cladefs-lisafsd did not report ready within {timeout:?}: {}", tail.trim());
            }
            let slice = deadline.saturating_duration_since(now).min(Duration::from_millis(10));
            let (guard, _) = self.cv.wait_timeout(st, slice).unwrap_or_else(|e| e.into_inner());
            st = guard;
        }
    }
}

fn read_exact_vsock_timeout(
    stream: &VsockStream,
    mut buf: &mut [u8],
    deadline: Instant,
) -> io::Result<()> {
    while !buf.is_empty() {
        let n = stream.read_timeout(buf, Some(deadline))?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "vsock stream closed before completing read",
            ));
        }
        buf = &mut buf[n..];
    }
    Ok(())
}

fn init_guest_shm_rpc(
    vm: &Arc<UnkernelVm>,
    port: u32,
    generation: u64,
) -> Result<Arc<ShmSlotPool>> {
    let deadline = Instant::now() + CONNECT_TIMEOUT;
    let stream = vm
        .connect_vsock(port, CONNECT_TIMEOUT)
        .with_context(|| format!("connecting to cladefs-lisafsd vsock:{port} for kwshm init"))?;
    let mut w = Writer::with_capacity(ShmInitReq::WIRE_SIZE);
    ShmInitReq { slot_size: GOFER_SHM_SLOT_SIZE, num_slots: GOFER_SHM_NUM_SLOTS }.encode(&mut w);
    let hdr =
        SockHeader { payload_len: w.as_slice().len() as u32, mid: MID_INTERNAL_SHM_INIT }.encode();
    let mut frame = Vec::with_capacity(8 + SOCK_HEADER_LEN + w.as_slice().len());
    frame.extend_from_slice(&generation.to_le_bytes());
    frame.extend_from_slice(&hdr);
    frame.extend_from_slice(w.as_slice());
    stream
        .write_all_timeout(&frame, Some(deadline))
        .context("sending MID_INTERNAL_SHM_INIT request")?;

    let mut resp_hdr = [0u8; SOCK_HEADER_LEN];
    read_exact_vsock_timeout(&stream, &mut resp_hdr, deadline)
        .context("reading MID_INTERNAL_SHM_INIT reply header")?;
    let decoded = SockHeader::decode(&resp_hdr);
    if decoded.payload_len > MAX_ALLOWED_MESSAGE_SIZE {
        bail!("oversized kwshm init reply ({} bytes)", decoded.payload_len);
    }
    let mut body = vec![0u8; decoded.payload_len as usize];
    if !body.is_empty() {
        read_exact_vsock_timeout(&stream, &mut body, deadline)
            .context("reading MID_INTERNAL_SHM_INIT reply body")?;
    }
    match decoded.mid {
        MID_INTERNAL_SHM_INIT => {
            let resp = ShmInitResp::decode(&mut Cursor::new(&body))
                .map_err(|err| anyhow::anyhow!("malformed kwshm init reply: {err:?}"))?;
            ensure!(
                resp.export_id > 0 && resp.slot_size >= 4096 && resp.num_slots > 0,
                "invalid kwshm init reply: {resp:?}"
            );
            let pool = ShmSlotPool::new(
                Arc::clone(vm),
                resp.export_id,
                resp.slot_size as usize,
                resp.num_slots,
            )
            .context("creating host kwshm slot pool")?;
            log::info!(
                "cladefs-gofer: kwshm bulk transport enabled ({} x {} KiB slots)",
                resp.num_slots,
                resp.slot_size / 1024
            );
            Ok(Arc::new(pool))
        }
        MID_ERROR => {
            let errno = ErrorResp::decode(&mut Cursor::new(&body))
                .map(|e| e.errno as i32)
                .unwrap_or(libc::EIO);
            bail!("cladefs-gofer: kwshm init failed: {}", io::Error::from_raw_os_error(errno));
        }
        other => bail!("cladefs-gofer: unexpected reply mid {other:#x} to MID_INTERNAL_SHM_INIT"),
    }
}

fn shutdown_guest_rpc(vm: &UnkernelVm, port: u32, generation: u64) -> Result<()> {
    let deadline = Instant::now() + STOP_TIMEOUT;
    let stream = vm
        .connect_vsock(port, CONNECT_TIMEOUT.min(STOP_TIMEOUT))
        .with_context(|| format!("connecting to cladefs-lisafsd vsock:{port} for shutdown"))?;
    stream
        .write_all_timeout(&generation.to_le_bytes(), Some(deadline))
        .context("writing shutdown generation")?;
    let hdr = SockHeader { payload_len: 0, mid: MID_INTERNAL_SHUTDOWN }.encode();
    stream.write_all_timeout(&hdr, Some(deadline)).context("sending MID_INTERNAL_SHUTDOWN")?;

    let mut resp_hdr = [0u8; SOCK_HEADER_LEN];
    read_exact_vsock_timeout(&stream, &mut resp_hdr, deadline)
        .context("reading MID_INTERNAL_SHUTDOWN reply header")?;
    let decoded = SockHeader::decode(&resp_hdr);
    if decoded.payload_len > MAX_ALLOWED_MESSAGE_SIZE {
        bail!("oversized MID_INTERNAL_SHUTDOWN reply ({} bytes)", decoded.payload_len);
    }
    let mut body = vec![0u8; decoded.payload_len as usize];
    if !body.is_empty() {
        read_exact_vsock_timeout(&stream, &mut body, deadline)
            .context("reading MID_INTERNAL_SHUTDOWN reply body")?;
    }
    match decoded.mid {
        MID_INTERNAL_SHUTDOWN => Ok(()),
        MID_ERROR => {
            let errno = ErrorResp::decode(&mut Cursor::new(&body))
                .map(|e| e.errno as i32)
                .unwrap_or(libc::EIO);
            bail!(
                "cladefs-lisafsd clean shutdown/umount failed: {}",
                io::Error::from_raw_os_error(errno)
            );
        }
        other => bail!("unexpected reply mid {other:#x} to MID_INTERNAL_SHUTDOWN"),
    }
}

fn setup_guest_legacy(vm: &UnkernelVm, read_only: bool, vsock_port: u32) -> Result<u32> {
    let mount_opts = if read_only {
        "ro,norecovery,dax=always,noatime,nodev,nosuid"
    } else {
        "dax=always,noatime,nodev,nosuid"
    };
    let guest_bin = "/opt/cladefs-gofer/cladefs-lisafsd";
    let mode_flags = if read_only { " --read-only" } else { " --grow-xfs /dev/kwdax0" };
    let cmd = format!(
        "mkdir -p /mnt/cell && mount -t xfs -o {mount_opts} /dev/kwdax0 /mnt/cell && \
         (trap '' HUP; exec {guest_bin} --root /mnt/cell --vsock {vsock_port} --shared-session{mode_flags} </dev/null >/tmp/cladefs-lisafsd.log 2>&1) & echo $!"
    );
    let out = exec_checked(
        vm,
        "mount xfs and start cladefs-lisafsd",
        "sh",
        &["-c", &cmd],
        None,
        START_TIMEOUT,
    )?;
    let pid: u32 = out
        .stdout_lossy()
        .trim()
        .parse()
        .with_context(|| format!("invalid cladefs-lisafsd pid {:?}", out.stdout_lossy()))?;

    wait_for_vsock_ready(vm, vsock_port, pid, READY_TIMEOUT)?;
    Ok(pid)
}

fn wait_for_vsock_ready(vm: &UnkernelVm, port: u32, pid: u32, timeout: Duration) -> Result<()> {
    let deadline = Instant::now() + timeout;
    let mut last_err = None;
    let mut backoff_ms = 2u64;
    let mut attempts = 0u32;
    while Instant::now() < deadline {
        if let Some(ex) = vm.exit_result() {
            bail!(
                "guest kernel exited before cladefs-lisafsd ready ({:?}: {})",
                ex.kind,
                ex.reason
            );
        }
        match vm.connect_vsock(port, Duration::from_secs(2)) {
            Ok(stream) => {
                drop(stream);
                return Ok(());
            }
            Err(err) => {
                last_err = Some(err);
                attempts = attempts.saturating_add(1);
                if attempts.is_multiple_of(5)
                    && let Ok(out) = vm.exec(
                        "sh",
                        &["-c", &format!("kill -0 {pid} 2>/dev/null && echo alive || echo dead")],
                        None,
                        Duration::from_secs(2),
                    )
                    && out.stdout_lossy().trim() == "dead"
                {
                    let log = read_guest_log(vm, "/tmp/cladefs-lisafsd.log");
                    bail!("cladefs-lisafsd exited prematurely: {log}");
                }
                std::thread::sleep(Duration::from_millis(backoff_ms));
                backoff_ms = (backoff_ms * 2).min(50);
            }
        }
    }
    let log = read_guest_log(vm, "/tmp/cladefs-lisafsd.log");
    bail!(
        "cladefs-lisafsd did not become ready on vsock:{port} within {timeout:?} (last_err={last_err:?}): {log}"
    );
}

fn read_guest_log(vm: &UnkernelVm, path: &str) -> String {
    vm.exec("sh", &["-c", &format!("cat {path} 2>/dev/null || true")], None, Duration::from_secs(2))
        .map(|o| o.stdout_lossy())
        .unwrap_or_default()
}

fn exec_checked(
    vm: &UnkernelVm,
    label: &str,
    program: &str,
    args: &[&str],
    input: Option<&[u8]>,
    timeout: Duration,
) -> Result<unkernel_host::ExecOutput> {
    let out = vm.exec(program, args, input, timeout)?;
    if !out.success() {
        let detail = if !out.stderr.is_empty() { out.stderr_lossy() } else { out.stdout_lossy() };
        bail!(
            "{label} failed (exit={:?}, signal={:?}): {}",
            out.exit_code,
            out.signal,
            detail.trim()
        );
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::serve_unix_listener;
    use block_device::BlockDevice;
    use cladefs_lisafs_guest::wire::{
        CreateCommon, Cursor, Inode, MID_FSTAT_FS, MID_FSYNC, MID_MOUNT, MID_OPEN_AT,
        MID_OPEN_CREATE_AT, MID_PREAD, MID_PWRITE, MID_UNLINK_AT, MID_WALK, MountResp, NO_GID,
        NO_UID, SOCK_HEADER_LEN, SockHeader, StatFs, WALK_SUCCESS, Writer,
    };
    use cladefs_wire::{DaemonConnection, DaemonDevice};
    use extent_device::DeviceHolder;
    use std::os::fd::OwnedFd;
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::process::Command;

    fn send_lisafs_sock(sock: &mut UnixStream, mid: Mid, payload: &[u8]) -> (Mid, Vec<u8>) {
        let hdr = SockHeader { payload_len: payload.len() as u32, mid }.encode();
        sock.write_all(&hdr).unwrap();
        if !payload.is_empty() {
            sock.write_all(payload).unwrap();
        }
        let mut resp_hdr = [0u8; SOCK_HEADER_LEN];
        sock.read_exact(&mut resp_hdr).unwrap();
        let decoded = SockHeader::decode(&resp_hdr);
        let mut body = vec![0u8; decoded.payload_len as usize];
        if !body.is_empty() {
            sock.read_exact(&mut body).unwrap();
        }
        (decoded.mid, body)
    }

    fn find_artifact(rel_paths: &[&str]) -> Option<PathBuf> {
        let mut bases: Vec<PathBuf> = Vec::new();
        for var in ["RUNFILES_DIR", "TEST_SRCDIR"] {
            if let Ok(dir) = std::env::var(var) {
                let d = PathBuf::from(dir);
                bases.push(d.join("_main"));
                bases.push(d);
            }
        }
        for base in &bases {
            for rel in rel_paths {
                let p = base.join(rel);
                if p.exists() {
                    return Some(p);
                }
            }
        }
        for rel in rel_paths {
            let p = PathBuf::from(rel);
            if p.exists() {
                return Some(p);
            }
        }
        None
    }

    fn resolve_unkernel_artifacts() -> Option<(PathBuf, Option<PathBuf>, PathBuf)> {
        let (kernel, initrd) = if let Ok(k) = std::env::var("UNKERNEL_KERNEL") {
            let p = PathBuf::from(k);
            if !p.exists() {
                return None;
            }
            let initrd =
                std::env::var("UNKERNEL_INITRD").ok().map(PathBuf::from).filter(|p| p.exists());
            (p, initrd)
        } else {
            // Only pick up the Bazel-built DAX kernel (which includes `gpl/patches/` such as
            // `KWDAX_F_ATOMIC_COMMIT` fsync coalescing), never an unpatched `vendor/build` image.
            let k = find_artifact(&[
                "gpl/out/vmlinux-dax/vmlinux",
                "bazel-bin/gpl/out/vmlinux-dax/vmlinux",
                "../../bazel-bin/gpl/out/vmlinux-dax/vmlinux",
            ])?;
            (k, None)
        };

        let lisafsd = std::env::var("CLADEFS_LISAFSD_BIN")
            .ok()
            .map(PathBuf::from)
            .filter(|p| p.exists())
            .or_else(|| {
                find_artifact(&[
                    "crates/cladefs_lisafs_guest/cladefs-lisafsd",
                    "bazel-bin/crates/cladefs_lisafs_guest/cladefs-lisafsd",
                    "../../bazel-bin/crates/cladefs_lisafs_guest/cladefs-lisafsd",
                ])
            })?;
        Some((kernel, initrd, lisafsd))
    }

    fn seed_xfs_image_into_cell(
        vm_sock: &std::path::Path,
        xfs_img: &std::path::Path,
        initial_size: u64,
        grown_size: u64,
    ) -> CellId {
        let seed_conn = DaemonConnection::connect(vm_sock).unwrap();
        let seed_client = Arc::new(seed_conn.create_disk_cell(0, grown_size * 2).unwrap());
        let cell_id = CellId { tenant: seed_client.tenant(), id: seed_client.cell() };
        {
            let dev = DaemonDevice::new(Arc::clone(&seed_client)).unwrap();
            let blocks = BlockDevice::open(
                DeviceHolder::new(dev),
                block_device::Options { max_extent_blocks: 512 },
            )
            .unwrap();
            blocks.resize(initial_size).unwrap();
            let mut f = std::fs::File::open(xfs_img).unwrap();
            let mut buf = vec![0u8; 1024 * 1024];
            let mut off = 0u64;
            while off < initial_size {
                let n = f.read(&mut buf).unwrap();
                if n == 0 {
                    break;
                }
                if buf[..n].iter().any(|&b| b != 0) {
                    blocks.write(off, &buf[..n]).unwrap();
                }
                off += n as u64;
            }
            // Simulate host `ResizeCell` growing a forked snapshot cell before gofer mount.
            blocks.resize(grown_size).unwrap();
            blocks.flush().unwrap();
            blocks.close().unwrap();
        }
        cell_id
    }

    /// End-to-end verification of boards 17006, 17007, 17008, and 17010 against a real `cladefsd`
    /// VM socket, real `unkernel` DAX kernel, and real `cladefs-lisafsd --init-xfs`:
    /// - 17006: 320 MiB XFS cell grown to 640 MiB is auto-grown on mount (`MID_FSTAT_FS`).
    /// - 17007: writing 48 MiB with `dax_private_mib = 32` triggers private DAX page reclaim
    ///   while keeping all written data intact.
    /// - 17010: missing `--wasm-cache` is populated asynchronously after boot #1 and hit on boot #2.
    /// - 17008: single-commit `fsync` + host `FIEMAP` direct-read bypass on reopen.
    #[test]
    fn gofer_vm_grow_reclaim_cache_and_fsync_e2e() {
        let required = std::env::var("CLADEFS_REQUIRE_GOFER_E2E").as_deref() == Ok("1");
        if !v8_wasm::is_available() {
            assert!(!required, "CLADEFS_REQUIRE_GOFER_E2E=1 but v8_wasm is not linked");
            return;
        }
        let Some((kernel, initrd, lisafsd_bin)) = resolve_unkernel_artifacts() else {
            assert!(
                !required,
                "CLADEFS_REQUIRE_GOFER_E2E=1 but unkernel DAX kernel or cladefs-lisafsd not found"
            );
            eprintln!(
                "skipping GoferVm E2E test: unkernel DAX kernel or cladefs-lisafsd not found"
            );
            return;
        };
        let mkfs_xfs = ["mkfs.xfs", "/sbin/mkfs.xfs", "/usr/sbin/mkfs.xfs"]
            .into_iter()
            .find(|bin| Command::new(bin).arg("-V").output().is_ok());
        let Some(mkfs_xfs) = mkfs_xfs else {
            assert!(!required, "CLADEFS_REQUIRE_GOFER_E2E=1 but mkfs.xfs not installed");
            eprintln!("skipping GoferVm E2E test: mkfs.xfs not installed");
            return;
        };

        let dir = tempfile::tempdir().unwrap();
        let initial_size: u64 = 320 * 1024 * 1024;
        let grown_size: u64 = 640 * 1024 * 1024;
        let xfs_img = dir.path().join("cell.xfs");
        let f = std::fs::File::create(&xfs_img).unwrap();
        f.set_len(initial_size).unwrap();
        drop(f);
        let status =
            Command::new(mkfs_xfs).args(["-q", "-b", "size=4096"]).arg(&xfs_img).status().unwrap();
        assert!(status.success(), "mkfs.xfs failed: {status}");

        let vm_sock = crate::test_vm_socket();
        let cell_id = seed_xfs_image_into_cell(vm_sock, &xfs_img, initial_size, grown_size);
        let cache_path = dir.path().join("shared-unkernel.v8cache");

        let mut vm_cfg = GoferVmConfig::new(kernel, lisafsd_bin);
        vm_cfg.initrd = initrd;
        vm_cfg.wasm_cache = Some(cache_path.clone());
        vm_cfg.dax_private_mib = 32;

        // 1. RW boot: XFS must auto-grow 320 MiB -> 640 MiB, survive private-DAX reclaim past
        //    32 MiB, and populate `cache_path` asynchronously before shutdown.
        let payload_mib = 48usize;
        let chunk_len = 512 * 1024usize;
        {
            let gofer_vm = GoferVm::start_external(vm_sock, cell_id, &vm_cfg).unwrap();
            let boot1 = gofer_vm.boot_stats();
            eprintln!("gofer_vm E2E boot1: {boot1:?}");
            assert!(!boot1.wasm_cache_hit);

            let backend = gofer_vm.rpc_backend();
            let sock_path = dir.path().join("gofer-rw.sock");
            let listener = UnixListener::bind(&sock_path).unwrap();
            let stop = Arc::new(AtomicBool::new(false));
            let stop_s = Arc::clone(&stop);
            let srv = std::thread::spawn(move || {
                serve_unix_listener(OwnedFd::from(listener), backend, stop_s).unwrap();
            });

            let mut client = UnixStream::connect(&sock_path).unwrap();
            let (mid, body) = send_lisafs_sock(&mut client, MID_MOUNT, &[]);
            assert_eq!(mid, MID_MOUNT);
            let root_fd = MountResp::decode(&mut Cursor::new(&body)).unwrap().root.control_fd;

            // Verify #17006: mounted XFS grew to ~576 MiB usable (640 MiB minus the ~64 MiB
            // internal XFS journal log, vs ~256 MiB usable before grow).
            let mut w = Writer::new();
            w.u64(root_fd);
            let (mid, body) = send_lisafs_sock(&mut client, MID_FSTAT_FS, w.as_slice());
            assert_eq!(mid, MID_FSTAT_FS);
            let stfs = StatFs::decode(&mut Cursor::new(&body)).unwrap();
            let fs_bytes = stfs.blocks.saturating_mul(stfs.block_size as u64);
            eprintln!(
                "gofer_vm E2E statfs after grow: blocks={} bsize={} total={} MiB",
                stfs.blocks,
                stfs.block_size,
                fs_bytes / (1024 * 1024)
            );
            assert!(
                fs_bytes >= 560 * 1024 * 1024,
                "expected XFS auto-grow to ~576 MiB usable (640 MiB minus log), got {} MiB",
                fs_bytes / (1024 * 1024)
            );

            // Create file and write 48 MiB (> 32 MiB dax_private_mib) with fsyncs to exercise
            // private-page reclaim (board 17007) and coalesced fsync (board 17008).
            let mut w = Writer::new();
            CreateCommon { dir_fd: root_fd, uid: NO_UID, gid: NO_GID, mode: 0o644 }.encode(&mut w);
            w.u32(libc::O_RDWR as u32);
            w.sized_bytes(b"big.bin").unwrap();
            let (mid, body) = send_lisafs_sock(&mut client, MID_OPEN_CREATE_AT, w.as_slice());
            assert_eq!(mid, MID_OPEN_CREATE_AT);
            let mut c = Cursor::new(&body);
            let _inode = Inode::decode(&mut c).unwrap();
            let open_fd = c.u64().unwrap();

            let total_bytes = payload_mib * 1024 * 1024;
            let mut off = 0u64;
            let mut chunk = vec![0u8; chunk_len];
            while (off as usize) < total_bytes {
                let tag = ((off / chunk_len as u64) as u8).wrapping_mul(37).wrapping_add(11);
                chunk.fill(tag);
                let mut w = Writer::with_capacity(20 + chunk_len);
                w.u64(off);
                w.u64(open_fd);
                w.u32(chunk_len as u32);
                w.bytes(&chunk);
                let (mid, _) = send_lisafs_sock(&mut client, MID_PWRITE, w.as_slice());
                assert_eq!(mid, MID_PWRITE);
                if (off / chunk_len as u64).is_multiple_of(8) {
                    let mut w = Writer::new();
                    w.fd_array(&[open_fd]).unwrap();
                    let (mid, _) = send_lisafs_sock(&mut client, MID_FSYNC, w.as_slice());
                    assert_eq!(mid, MID_FSYNC);
                }
                off += chunk_len as u64;
            }
            let mut w = Writer::new();
            w.fd_array(&[open_fd]).unwrap();
            let (mid, _) = send_lisafs_sock(&mut client, MID_FSYNC, w.as_slice());
            assert_eq!(mid, MID_FSYNC);

            // Verify #17007: private DAX reclaim actually ran and kept retained private pages
            // within the configured 32 MiB cap.
            let dax_after_burst = gofer_vm.dax_stats().expect("ExternalDaxDisk stats available");
            eprintln!("gofer_vm E2E dax_stats after 48 MiB write burst: {dax_after_burst:?}");
            assert!(
                dax_after_burst.reclaimed_pages > 0,
                "expected private DAX reclaim to evict pages after 48 MiB burst (> 32 MiB cap), got {dax_after_burst:?}"
            );
            let retained_bytes =
                dax_after_burst.private_pages.saturating_mul(dax_after_burst.host_page_size);
            assert!(
                retained_bytes <= vm_cfg.dax_private_mib * 1024 * 1024,
                "expected retained private DAX bytes ({retained_bytes}) <= {} MiB",
                vm_cfg.dax_private_mib
            );

            // Verify #17008: in-place 4 KiB overwrite + fsync executes exactly ONE host commit per
            // fsync (KWDAX_F_ATOMIC_COMMIT coalescing REQ_PREFLUSH | REQ_FUA), not two.
            let commits_before = gofer_vm.dax_stats().unwrap().commits;
            let small_page = vec![0xA5u8; 4096];
            let fsync_base_off = (chunk_len / 2) as u64;
            let fsync_iters = 8u64;
            for i in 0..fsync_iters {
                let mut w = Writer::with_capacity(20 + 4096);
                w.u64(fsync_base_off + i * 4096);
                w.u64(open_fd);
                w.u32(4096);
                w.bytes(&small_page);
                let (mid, _) = send_lisafs_sock(&mut client, MID_PWRITE, w.as_slice());
                assert_eq!(mid, MID_PWRITE);

                let mut w = Writer::new();
                w.fd_array(&[open_fd]).unwrap();
                let (mid, _) = send_lisafs_sock(&mut client, MID_FSYNC, w.as_slice());
                assert_eq!(mid, MID_FSYNC);
            }
            let commits_after = gofer_vm.dax_stats().unwrap().commits;
            let commit_delta = commits_after.saturating_sub(commits_before);
            eprintln!(
                "gofer_vm E2E fsync commit count: {commit_delta} commits across {fsync_iters} fsyncs"
            );
            assert_eq!(
                commit_delta, fsync_iters,
                "expected 1 host commit per fsync with KWDAX_F_ATOMIC_COMMIT, got {commit_delta} for {fsync_iters} fsyncs"
            );

            // Spot-check early chunk (reclaimed and re-faulted from cladefsd) and last chunk.
            for idx in [0u64, 1, (total_bytes / chunk_len - 1) as u64] {
                let expected = (idx as u8).wrapping_mul(37).wrapping_add(11);
                let mut w = Writer::new();
                w.u64(idx * chunk_len as u64);
                w.u64(open_fd);
                w.u32(4096);
                w.u32(0);
                let (mid, body) = send_lisafs_sock(&mut client, MID_PREAD, w.as_slice());
                assert_eq!(mid, MID_PREAD);
                let mut c = Cursor::new(&body);
                let n = c.u64().unwrap() as usize;
                assert_eq!(n, 4096);
                assert!(c.take(n).unwrap().iter().all(|&b| b == expected));
            }

            // Verify #17010: cache file is populated asynchronously before stop.
            let deadline = Instant::now() + Duration::from_secs(5);
            while !cache_path.exists() && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(20));
            }
            assert!(
                cache_path.exists(),
                "expected shared --wasm-cache to be populated before stop"
            );

            drop(client);
            stop.store(true, Ordering::Release);
            srv.join().unwrap();
            gofer_vm.stop().unwrap();
        }

        // 2. Reopen read-only with the shared Wasm cache: verify cache hit, grown size persisted,
        //    data integrity across unmount/reopen, and FIEMAP direct-read bypass hits.
        vm_cfg.read_only = true;
        {
            let gofer_vm = GoferVm::start_external(vm_sock, cell_id, &vm_cfg).unwrap();
            let boot2 = gofer_vm.boot_stats();
            eprintln!("gofer_vm E2E boot2 (cached): {boot2:?}");
            assert!(boot2.wasm_cache_hit, "expected V8 Wasm cache hit on reopen, got {boot2:?}");

            let backend = gofer_vm.rpc_backend();
            let backend_stats = Arc::clone(&backend);
            let sock_path = dir.path().join("gofer-ro.sock");
            let listener = UnixListener::bind(&sock_path).unwrap();
            let stop = Arc::new(AtomicBool::new(false));
            let stop_s = Arc::clone(&stop);
            let srv = std::thread::spawn(move || {
                serve_unix_listener(OwnedFd::from(listener), backend, stop_s).unwrap();
            });

            let mut client = UnixStream::connect(&sock_path).unwrap();
            let (mid, body) = send_lisafs_sock(&mut client, MID_MOUNT, &[]);
            assert_eq!(mid, MID_MOUNT);
            let root_fd = MountResp::decode(&mut Cursor::new(&body)).unwrap().root.control_fd;

            let mut w = Writer::new();
            w.u64(root_fd);
            let (mid, body) = send_lisafs_sock(&mut client, MID_FSTAT_FS, w.as_slice());
            assert_eq!(mid, MID_FSTAT_FS);
            let stfs = StatFs::decode(&mut Cursor::new(&body)).unwrap();
            assert!(stfs.blocks.saturating_mul(stfs.block_size as u64) >= 560 * 1024 * 1024);

            let mut w = Writer::new();
            w.u64(root_fd);
            w.string_array(&[b"big.bin"]).unwrap();
            let (mid, body) = send_lisafs_sock(&mut client, MID_WALK, w.as_slice());
            assert_eq!(mid, MID_WALK);
            let mut c = Cursor::new(&body);
            assert_eq!(c.u8().unwrap(), WALK_SUCCESS);
            assert_eq!(c.u16().unwrap(), 1);
            let inode = Inode::decode(&mut c).unwrap();

            let mut w = Writer::new();
            w.u64(inode.control_fd);
            w.u32(libc::O_RDONLY as u32);
            w.u32(0);
            let (mid, body) = send_lisafs_sock(&mut client, MID_OPEN_AT, w.as_slice());
            assert_eq!(mid, MID_OPEN_AT);
            let open_fd = Cursor::new(&body).u64().unwrap();

            for idx in [0u64, 15, (payload_mib * 1024 * 1024 / chunk_len - 1) as u64] {
                let expected = (idx as u8).wrapping_mul(37).wrapping_add(11);
                let mut w = Writer::new();
                w.u64(idx * chunk_len as u64);
                w.u64(open_fd);
                w.u32(4096);
                w.u32(0);
                let (mid, body) = send_lisafs_sock(&mut client, MID_PREAD, w.as_slice());
                assert_eq!(mid, MID_PREAD);
                let mut c = Cursor::new(&body);
                let n = c.u64().unwrap() as usize;
                assert_eq!(n, 4096);
                assert!(c.take(n).unwrap().iter().all(|&b| b == expected));
            }

            drop(client);
            stop.store(true, Ordering::Release);
            srv.join().unwrap();
            let stats = backend_stats.last_fiemap_stats().expect("fiemap bypass enabled");
            assert!(
                stats.pread_bypass_hits >= 1,
                "expected host FIEMAP direct-read bypass hit, got {stats:?}"
            );
            gofer_vm.stop().unwrap();
        }
    }

    /// End-to-end verification of board 17016: `cladefs-gofer` boots `unkernel`, auto-grows XFS,
    /// and serves reads/writes/fsyncs on a cell larger than the old 12 GiB DAX / 16 GiB Wasm64
    /// ceiling (24 GiB cell -> 28 GiB linear memory = 458,752 Wasm pages > old 262,144 limit)
    /// while staying within the default 256 MiB guest RAM cap.
    #[test]
    fn gofer_vm_large_cell_gt_16gib_e2e() {
        let required = std::env::var("CLADEFS_REQUIRE_GOFER_E2E").as_deref() == Ok("1");
        if !v8_wasm::is_available() {
            assert!(!required, "CLADEFS_REQUIRE_GOFER_E2E=1 but v8_wasm is not linked");
            return;
        }
        let Some((kernel, initrd, lisafsd_bin)) = resolve_unkernel_artifacts() else {
            assert!(
                !required,
                "CLADEFS_REQUIRE_GOFER_E2E=1 but unkernel DAX kernel or cladefs-lisafsd not found"
            );
            return;
        };
        let mkfs_xfs = ["mkfs.xfs", "/sbin/mkfs.xfs", "/usr/sbin/mkfs.xfs"]
            .into_iter()
            .find(|bin| Command::new(bin).arg("-V").output().is_ok());
        let Some(mkfs_xfs) = mkfs_xfs else {
            assert!(!required, "CLADEFS_REQUIRE_GOFER_E2E=1 but mkfs.xfs not installed");
            return;
        };

        let dir = tempfile::tempdir().unwrap();
        let initial_size: u64 = 320 * 1024 * 1024;
        // 24 GiB cell -> 28 GiB total linear memory (458,752 Wasm pages > old 16 GiB / 262,144
        // page ceiling, and 192 SPARSEMEM sections = 384 MiB of struct pages > 256 MiB guest RAM
        // if kwdax eagerly memremapped bio-only accesses).
        let grown_size: u64 = 24 * 1024 * 1024 * 1024;
        let xfs_img = dir.path().join("cell-24g.xfs");
        let f = std::fs::File::create(&xfs_img).unwrap();
        f.set_len(initial_size).unwrap();
        drop(f);
        let status =
            Command::new(mkfs_xfs).args(["-q", "-b", "size=4096"]).arg(&xfs_img).status().unwrap();
        assert!(status.success(), "mkfs.xfs failed: {status}");

        let vm_sock = crate::test_vm_socket();
        let cell_id = seed_xfs_image_into_cell(vm_sock, &xfs_img, initial_size, grown_size);

        let mut vm_cfg = GoferVmConfig::new(kernel, lisafsd_bin);
        vm_cfg.initrd = initrd;
        vm_cfg.memory_mib = 256;
        vm_cfg.dax_private_mib = 32;

        let gofer_vm = GoferVm::start_external(vm_sock, cell_id, &vm_cfg).unwrap();
        let backend = gofer_vm.rpc_backend();
        let sock_path = dir.path().join("gofer-24g.sock");
        let listener = UnixListener::bind(&sock_path).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_s = Arc::clone(&stop);
        let srv = std::thread::spawn(move || {
            serve_unix_listener(OwnedFd::from(listener), backend, stop_s).unwrap();
        });

        let mut client = UnixStream::connect(&sock_path).unwrap();
        let (mid, body) = send_lisafs_sock(&mut client, MID_MOUNT, &[]);
        assert_eq!(mid, MID_MOUNT);
        let root_fd = MountResp::decode(&mut Cursor::new(&body)).unwrap().root.control_fd;

        let mut w = Writer::new();
        w.u64(root_fd);
        let (mid, body) = send_lisafs_sock(&mut client, MID_FSTAT_FS, w.as_slice());
        assert_eq!(mid, MID_FSTAT_FS);
        let stfs = StatFs::decode(&mut Cursor::new(&body)).unwrap();
        let fs_bytes = stfs.blocks.saturating_mul(stfs.block_size as u64);
        eprintln!(
            "gofer_vm 24 GiB E2E statfs after grow: blocks={} bsize={} total={} GiB",
            stfs.blocks,
            stfs.block_size,
            fs_bytes / (1024 * 1024 * 1024)
        );
        assert!(
            fs_bytes >= 22 * 1024 * 1024 * 1024,
            "expected XFS auto-grow to ~24 GiB usable, got {} MiB",
            fs_bytes / (1024 * 1024)
        );

        // Create, write, fsync, and read back a file on the 24 GiB filesystem.
        let mut w = Writer::new();
        CreateCommon { dir_fd: root_fd, uid: NO_UID, gid: NO_GID, mode: 0o644 }.encode(&mut w);
        w.u32(libc::O_RDWR as u32);
        w.sized_bytes(b"large-cell.txt").unwrap();
        let (mid, body) = send_lisafs_sock(&mut client, MID_OPEN_CREATE_AT, w.as_slice());
        assert_eq!(mid, MID_OPEN_CREATE_AT);
        let mut c = Cursor::new(&body);
        let _inode = Inode::decode(&mut c).unwrap();
        let open_fd = c.u64().unwrap();

        let payload = b"board-17016-gt-16gib-cell-ok";
        let mut w = Writer::with_capacity(20 + payload.len());
        w.u64(0);
        w.u64(open_fd);
        w.u32(payload.len() as u32);
        w.bytes(payload);
        let (mid, _) = send_lisafs_sock(&mut client, MID_PWRITE, w.as_slice());
        assert_eq!(mid, MID_PWRITE);

        let mut w = Writer::new();
        w.fd_array(&[open_fd]).unwrap();
        let (mid, _) = send_lisafs_sock(&mut client, MID_FSYNC, w.as_slice());
        assert_eq!(mid, MID_FSYNC);

        let mut w = Writer::new();
        w.u64(0);
        w.u64(open_fd);
        w.u32(payload.len() as u32);
        w.u32(0);
        let (mid, body) = send_lisafs_sock(&mut client, MID_PREAD, w.as_slice());
        assert_eq!(mid, MID_PREAD);
        let mut c = Cursor::new(&body);
        let n = c.u64().unwrap() as usize;
        assert_eq!(c.take(n).unwrap(), payload);

        drop(client);
        stop.store(true, Ordering::Release);
        srv.join().unwrap();
        gofer_vm.stop().unwrap();
    }

    fn lisafs_walk_open(client: &mut UnixStream, root_fd: u64, name: &[u8], flags: u32) -> u64 {
        let mut w = Writer::new();
        w.u64(root_fd);
        w.string_array(&[name]).unwrap();
        let (mid, body) = send_lisafs_sock(client, MID_WALK, w.as_slice());
        assert_eq!(mid, MID_WALK);
        let mut c = Cursor::new(&body);
        assert_eq!(c.u8().unwrap(), WALK_SUCCESS);
        assert_eq!(c.u16().unwrap(), 1);
        let inode = Inode::decode(&mut c).unwrap();

        let mut w = Writer::new();
        w.u64(inode.control_fd);
        w.u32(flags);
        w.u32(0);
        let (mid, body) = send_lisafs_sock(client, MID_OPEN_AT, w.as_slice());
        assert_eq!(mid, MID_OPEN_AT);
        Cursor::new(&body).u64().unwrap()
    }

    fn lisafs_pread_page(client: &mut UnixStream, fd: u64, offset: u64) -> Vec<u8> {
        let mut w = Writer::new();
        w.u64(offset);
        w.u64(fd);
        w.u32(4096);
        w.u32(0);
        let (mid, body) = send_lisafs_sock(client, MID_PREAD, w.as_slice());
        assert_eq!(mid, MID_PREAD);
        let mut c = Cursor::new(&body);
        let n = c.u64().unwrap() as usize;
        assert_eq!(n, 4096);
        c.take(n).unwrap().to_vec()
    }

    fn lisafs_pwrite_page(client: &mut UnixStream, fd: u64, offset: u64, fill: u8) {
        let data = vec![fill; 4096];
        let mut w = Writer::with_capacity(20 + 4096);
        w.u64(offset);
        w.u64(fd);
        w.u32(4096);
        w.bytes(&data);
        let (mid, body) = send_lisafs_sock(client, MID_PWRITE, w.as_slice());
        assert_eq!(mid, MID_PWRITE);
        assert_eq!(Cursor::new(&body).u64().unwrap(), 4096);
    }

    /// Formats `xfs_img` unprivileged via `mkfs.xfs -p <proto>` with base files:
    /// - `src`: 64 KiB (`0x11`)
    /// - `peer`: 128 KiB (`0x33`)
    /// - `plain`: 64 KiB (`0x44`, never reflinked)
    ///
    /// No root, `sudo`, or loopback mount is required; reflinks (`adj` <- `src`, `b` <- `peer`)
    /// are created inside the `unkernel` DAX XFS guest via `--ficlone` in a seed boot.
    fn format_xfs_with_base_files(
        mkfs_xfs: &str,
        dir: &std::path::Path,
        xfs_img: &std::path::Path,
    ) {
        let src_host = dir.path_join_write("seed_src", 16 * 4096, 0x11);
        let peer_host = dir.path_join_write("seed_peer", 32 * 4096, 0x33);
        let plain_host = dir.path_join_write("seed_plain", 16 * 4096, 0x44);
        let proto = dir.join("seed.proto");
        let proto_text = format!(
            "/\n0 0\nd--755 0 0\npeer ---666 0 0 {}\nplain ---666 0 0 {}\nsrc ---666 0 0 {}\n$\n",
            peer_host.display(),
            plain_host.display(),
            src_host.display(),
        );
        std::fs::write(&proto, proto_text).unwrap();
        let out = Command::new(mkfs_xfs)
            .args(["-q", "-b", "size=4096", "-p"])
            .arg(&proto)
            .arg(xfs_img)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "mkfs.xfs -p failed ({}): stdout={} stderr={}",
            out.status,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr),
        );
    }

    trait SeedDirExt {
        fn path_join_write(&self, name: &str, len: usize, fill: u8) -> PathBuf;
    }

    impl SeedDirExt for std::path::Path {
        fn path_join_write(&self, name: &str, len: usize, fill: u8) -> PathBuf {
            let p = self.join(name);
            assert!(
                !p.to_str().unwrap().chars().any(char::is_whitespace),
                "tempdir path contains whitespace unsupported by mkfs.xfs -p: {}",
                p.display()
            );
            std::fs::write(&p, vec![fill; len]).unwrap();
            p
        }
    }

    /// End-to-end verification against real Linux 7.3.4 `unkernel` DAX XFS (`reflink=1`,
    /// `-o dax=always`) + `cladefs-lisafsd` + host `FiemapInterceptChannel` (review #1059 #5743,
    /// review #1062 #5751):
    /// - Runs 100% unprivileged (no root/sudo/loop mount): `mkfs.xfs -p` populates `src`, `peer`,
    ///   and `plain`, and a seed `unkernel` boot performs real `FICLONE` ioctls (`src -> adj`,
    ///   `peer -> b`) on DAX XFS and appends an unshared tail to `adj`.
    /// - CoW overwrite on a shared extent invalidates host FIEMAP cache and leaves the source file
    ///   intact.
    /// - Subsequent overwrite on an adjacent UNSHARED extent of the same file (covered by XFS's
    ///   speculative CoW fork `ip->i_cowfp`) invalidates and reads the CoW-remapped physical block.
    /// - Mutation on a reflinked file *before* its first `FIEMAP` + unlinking the sibling + client
    ///   reconnect (so `FIEMAP` reports zero `FIEMAP_EXTENT_SHARED` while `ip->i_cowfp` stays
    ///   active) still invalidates on write and never serves stale bytes.
    /// - Pre-existing unshared `plain` file scanned clean before mutation preserves in-place cache.
    /// - All CoW writes persist across `fsync` + unmount + read-only reopen with host DAX bypass.
    #[test]
    fn gofer_vm_reflink_cow_fiemap_e2e() {
        let required = std::env::var("CLADEFS_REQUIRE_GOFER_E2E").as_deref() == Ok("1");
        if !v8_wasm::is_available() {
            assert!(!required, "CLADEFS_REQUIRE_GOFER_E2E=1 but v8_wasm is not linked");
            return;
        }
        let Some((kernel, initrd, lisafsd_bin)) = resolve_unkernel_artifacts() else {
            assert!(
                !required,
                "CLADEFS_REQUIRE_GOFER_E2E=1 but unkernel DAX kernel or cladefs-lisafsd not found"
            );
            return;
        };
        let mkfs_xfs = ["mkfs.xfs", "/sbin/mkfs.xfs", "/usr/sbin/mkfs.xfs"]
            .into_iter()
            .find(|bin| Command::new(bin).arg("-V").output().is_ok());
        let Some(mkfs_xfs) = mkfs_xfs else {
            assert!(!required, "CLADEFS_REQUIRE_GOFER_E2E=1 but mkfs.xfs not installed");
            return;
        };

        let dir = tempfile::tempdir().unwrap();
        let disk_size: u64 = 320 * 1024 * 1024;
        let xfs_img = dir.path().join("reflink.xfs");
        let f = std::fs::File::create(&xfs_img).unwrap();
        f.set_len(disk_size).unwrap();
        drop(f);
        format_xfs_with_base_files(mkfs_xfs, dir.path(), &xfs_img);

        let vm_sock = crate::test_vm_socket();
        let cell_id = seed_xfs_image_into_cell(vm_sock, &xfs_img, disk_size, disk_size);
        let cache_path = dir.path().join("reflink-unkernel.v8cache");

        // 0. Seed boot: create real `FICLONE` reflinks (`src -> adj`, `peer -> b`) inside Linux
        //    7.3.4 `unkernel` DAX XFS, append 64 KiB of unshared `0x22` to `adj`, fsync, and
        //    cleanly unmount so boot #1 starts with a fresh `MountCowState` and clean XFS mount.
        {
            let mut seed_cfg = GoferVmConfig::new(kernel.clone(), lisafsd_bin.clone());
            // Always use PID 1 `--init-xfs` mode for `--ficlone` seeding.
            seed_cfg.initrd = None;
            seed_cfg.wasm_cache = Some(cache_path.clone());
            seed_cfg.init_ficlones =
                vec![("src".to_owned(), "adj".to_owned()), ("peer".to_owned(), "b".to_owned())];
            let seed_vm = GoferVm::start_external(vm_sock, cell_id, &seed_cfg).unwrap();

            let backend = seed_vm.rpc_backend();
            let sock_path = dir.path().join("gofer-reflink-seed.sock");
            let listener = UnixListener::bind(&sock_path).unwrap();
            let stop = Arc::new(AtomicBool::new(false));
            let stop_s = Arc::clone(&stop);
            let srv = std::thread::spawn(move || {
                serve_unix_listener(OwnedFd::from(listener), backend, stop_s).unwrap();
            });

            let mut client = UnixStream::connect(&sock_path).unwrap();
            let (mid, body) = send_lisafs_sock(&mut client, MID_MOUNT, &[]);
            assert_eq!(mid, MID_MOUNT);
            let root_fd = MountResp::decode(&mut Cursor::new(&body)).unwrap().root.control_fd;
            let adj_fd = lisafs_walk_open(&mut client, root_fd, b"adj", libc::O_RDWR as u32);
            for page in 16u64..32 {
                lisafs_pwrite_page(&mut client, adj_fd, page * 4096, 0x22);
            }
            let mut w = Writer::new();
            w.fd_array(&[adj_fd]).unwrap();
            let (mid, _) = send_lisafs_sock(&mut client, MID_FSYNC, w.as_slice());
            assert_eq!(mid, MID_FSYNC);

            let deadline = Instant::now() + Duration::from_secs(5);
            while !cache_path.exists() && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(20));
            }
            drop(client);
            stop.store(true, Ordering::Release);
            srv.join().unwrap();
            seed_vm.stop().unwrap();
        }

        let mut vm_cfg = GoferVmConfig::new(kernel, lisafsd_bin);
        vm_cfg.initrd = initrd;
        vm_cfg.wasm_cache = Some(cache_path);

        // 1. RW boot with real reflinked files: drive all CoW-fork + reconnect scenarios.
        {
            let gofer_vm = GoferVm::start_external(vm_sock, cell_id, &vm_cfg).unwrap();

            // Connection 1: shared CoW + adjacent unshared speculative CoW + pre-FIEMAP mutation
            // + sibling unlink.
            {
                let backend = gofer_vm.rpc_backend();
                let backend_stats = Arc::clone(&backend);
                let sock_path = dir.path().join("gofer-reflink-1.sock");
                let listener = UnixListener::bind(&sock_path).unwrap();
                let stop = Arc::new(AtomicBool::new(false));
                let stop_s = Arc::clone(&stop);
                let srv = std::thread::spawn(move || {
                    serve_unix_listener(OwnedFd::from(listener), backend, stop_s).unwrap();
                });

                let mut client = UnixStream::connect(&sock_path).unwrap();
                let (mid, body) = send_lisafs_sock(&mut client, MID_MOUNT, &[]);
                assert_eq!(mid, MID_MOUNT);
                let root_fd = MountResp::decode(&mut Cursor::new(&body)).unwrap().root.control_fd;

                let src_fd = lisafs_walk_open(&mut client, root_fd, b"src", libc::O_RDONLY as u32);
                let adj_fd = lisafs_walk_open(&mut client, root_fd, b"adj", libc::O_RDWR as u32);
                let b_fd = lisafs_walk_open(&mut client, root_fd, b"b", libc::O_RDWR as u32);
                let plain_fd =
                    lisafs_walk_open(&mut client, root_fd, b"plain", libc::O_RDWR as u32);

                // Scenario A: read shared block 0 and adjacent unshared block 16 via host bypass,
                // then CoW-overwrite shared block 0.
                assert!(lisafs_pread_page(&mut client, adj_fd, 0).iter().all(|&x| x == 0x11));
                assert!(
                    lisafs_pread_page(&mut client, adj_fd, 16 * 4096).iter().all(|&x| x == 0x22)
                );
                lisafs_pwrite_page(&mut client, adj_fd, 0, 0xAA);
                assert!(
                    lisafs_pread_page(&mut client, adj_fd, 0).iter().all(|&x| x == 0xAA),
                    "shared CoW overwrite on adj block 0 must invalidate FIEMAP cache"
                );
                assert!(
                    lisafs_pread_page(&mut client, src_fd, 0).iter().all(|&x| x == 0x11),
                    "source file src must remain intact after adj CoW overwrite"
                );

                // Scenario B: overwrite adjacent UNSHARED block 16 (covered by speculative CoW
                // fork after block 0 CoW write) and verify host bypass sees the remapped block.
                lisafs_pwrite_page(&mut client, adj_fd, 16 * 4096, 0xBB);
                assert!(
                    lisafs_pread_page(&mut client, adj_fd, 16 * 4096).iter().all(|&x| x == 0xBB),
                    "adjacent unshared block 16 remapped via XFS CoW fork must not read stale 0x22"
                );

                // Scenario C (part 1): write `b` block 0 BEFORE any FIEMAP fetch, then unlink
                // `peer` so `b`'s remaining blocks drop refcount to 1 (FIEMAP_EXTENT_SHARED = 0).
                lisafs_pwrite_page(&mut client, b_fd, 0, 0xCC);
                let mut w = Writer::new();
                w.u64(root_fd);
                w.u32(0);
                w.sized_bytes(b"peer").unwrap();
                let (mid, _) = send_lisafs_sock(&mut client, MID_UNLINK_AT, w.as_slice());
                assert_eq!(mid, MID_UNLINK_AT);

                // Scenario D: pre-existing unshared `plain` read before mutation preserves cache.
                assert!(lisafs_pread_page(&mut client, plain_fd, 0).iter().all(|&x| x == 0x44));
                lisafs_pwrite_page(&mut client, plain_fd, 0, 0xEE);
                assert!(lisafs_pread_page(&mut client, plain_fd, 0).iter().all(|&x| x == 0xEE));

                let mut w = Writer::new();
                w.fd_array(&[adj_fd, b_fd, plain_fd]).unwrap();
                let (mid, _) = send_lisafs_sock(&mut client, MID_FSYNC, w.as_slice());
                assert_eq!(mid, MID_FSYNC);

                drop(client);
                stop.store(true, Ordering::Release);
                srv.join().unwrap();
                let stats = backend_stats.last_fiemap_stats().expect("fiemap bypass enabled");
                eprintln!("gofer_vm reflink E2E conn1 stats: {stats:?}");
                assert!(stats.pread_bypass_hits >= 5, "expected host bypass hits, got {stats:?}");
                assert_eq!(
                    stats.pwrite_inplace_preserved, 1,
                    "expected only proven-unshared `plain` overwrite to preserve cache (not `adj` or `b`), got {stats:?}"
                );
            }

            // Connection 2 on the SAME live mount: shares `MountCowState` so `b` is still known
            // unproven-mutated even though `peer` was unlinked and FIEMAP shows 0 shared flags.
            {
                let backend = gofer_vm.rpc_backend();
                let backend_stats = Arc::clone(&backend);
                let sock_path = dir.path().join("gofer-reflink-2.sock");
                let listener = UnixListener::bind(&sock_path).unwrap();
                let stop = Arc::new(AtomicBool::new(false));
                let stop_s = Arc::clone(&stop);
                let srv = std::thread::spawn(move || {
                    serve_unix_listener(OwnedFd::from(listener), backend, stop_s).unwrap();
                });

                let mut client = UnixStream::connect(&sock_path).unwrap();
                let (mid, body) = send_lisafs_sock(&mut client, MID_MOUNT, &[]);
                assert_eq!(mid, MID_MOUNT);
                let root_fd = MountResp::decode(&mut Cursor::new(&body)).unwrap().root.control_fd;
                let b_fd = lisafs_walk_open(&mut client, root_fd, b"b", libc::O_RDWR as u32);

                assert!(lisafs_pread_page(&mut client, b_fd, 4096).iter().all(|&x| x == 0x33));
                lisafs_pwrite_page(&mut client, b_fd, 4096, 0xDD);
                assert!(
                    lisafs_pread_page(&mut client, b_fd, 4096).iter().all(|&x| x == 0xDD),
                    "write to `b` block 1 after sibling unlink & reconnect must not read stale 0x33"
                );

                let mut w = Writer::new();
                w.fd_array(&[b_fd]).unwrap();
                let (mid, _) = send_lisafs_sock(&mut client, MID_FSYNC, w.as_slice());
                assert_eq!(mid, MID_FSYNC);

                drop(client);
                stop.store(true, Ordering::Release);
                srv.join().unwrap();
                let stats = backend_stats.last_fiemap_stats().expect("fiemap bypass enabled");
                eprintln!("gofer_vm reflink E2E conn2 stats: {stats:?}");
                assert!(stats.pread_bypass_hits >= 2, "expected host bypass hits, got {stats:?}");
                assert_eq!(
                    stats.pwrite_inplace_preserved, 0,
                    "unproven-mutated `b` must not preserve cache across reconnect, got {stats:?}"
                );
            }

            gofer_vm.stop().unwrap();
        }

        // 2. Reopen read-only and verify every CoW write persisted on DAX XFS.
        vm_cfg.read_only = true;
        {
            let gofer_vm = GoferVm::start_external(vm_sock, cell_id, &vm_cfg).unwrap();
            let backend = gofer_vm.rpc_backend();
            let backend_stats = Arc::clone(&backend);
            let sock_path = dir.path().join("gofer-reflink-ro.sock");
            let listener = UnixListener::bind(&sock_path).unwrap();
            let stop = Arc::new(AtomicBool::new(false));
            let stop_s = Arc::clone(&stop);
            let srv = std::thread::spawn(move || {
                serve_unix_listener(OwnedFd::from(listener), backend, stop_s).unwrap();
            });

            let mut client = UnixStream::connect(&sock_path).unwrap();
            let (mid, body) = send_lisafs_sock(&mut client, MID_MOUNT, &[]);
            assert_eq!(mid, MID_MOUNT);
            let root_fd = MountResp::decode(&mut Cursor::new(&body)).unwrap().root.control_fd;

            let src_fd = lisafs_walk_open(&mut client, root_fd, b"src", libc::O_RDONLY as u32);
            let adj_fd = lisafs_walk_open(&mut client, root_fd, b"adj", libc::O_RDONLY as u32);
            let b_fd = lisafs_walk_open(&mut client, root_fd, b"b", libc::O_RDONLY as u32);
            let plain_fd = lisafs_walk_open(&mut client, root_fd, b"plain", libc::O_RDONLY as u32);

            assert!(lisafs_pread_page(&mut client, src_fd, 0).iter().all(|&x| x == 0x11));
            assert!(lisafs_pread_page(&mut client, adj_fd, 0).iter().all(|&x| x == 0xAA));
            assert!(lisafs_pread_page(&mut client, adj_fd, 4096).iter().all(|&x| x == 0x11));
            assert!(lisafs_pread_page(&mut client, adj_fd, 16 * 4096).iter().all(|&x| x == 0xBB));
            assert!(lisafs_pread_page(&mut client, adj_fd, 17 * 4096).iter().all(|&x| x == 0x22));
            assert!(lisafs_pread_page(&mut client, b_fd, 0).iter().all(|&x| x == 0xCC));
            assert!(lisafs_pread_page(&mut client, b_fd, 4096).iter().all(|&x| x == 0xDD));
            assert!(lisafs_pread_page(&mut client, b_fd, 8192).iter().all(|&x| x == 0x33));
            assert!(lisafs_pread_page(&mut client, plain_fd, 0).iter().all(|&x| x == 0xEE));

            drop(client);
            stop.store(true, Ordering::Release);
            srv.join().unwrap();
            let stats = backend_stats.last_fiemap_stats().expect("fiemap bypass enabled");
            eprintln!("gofer_vm reflink E2E reopen stats: {stats:?}");
            assert!(stats.pread_bypass_hits >= 9, "expected host bypass hits, got {stats:?}");
            gofer_vm.stop().unwrap();
        }
    }

    #[derive(Clone)]
    struct MockShmRegion {
        bytes: Arc<Mutex<Vec<u8>>>,
    }

    impl MockShmRegion {
        fn new(size: usize) -> Self {
            Self { bytes: Arc::new(Mutex::new(vec![0u8; size])) }
        }
    }

    impl ShmBacking for MockShmRegion {
        fn shm_read_slice(&self, _export_id: u32, offset: usize, dst: &mut [u8]) -> io::Result<()> {
            let mem = self.bytes.lock().unwrap();
            dst.copy_from_slice(&mem[offset..offset + dst.len()]);
            Ok(())
        }

        fn shm_write_slice(&self, _export_id: u32, offset: usize, src: &[u8]) -> io::Result<()> {
            let mut mem = self.bytes.lock().unwrap();
            mem[offset..offset + src.len()].copy_from_slice(src);
            Ok(())
        }
    }

    #[test]
    fn gofer_shm_pread_pwrite_roundtrip_bounds_and_quarantine() {
        let slot_size = 64 * 1024usize;
        let num_slots = 2u32;
        let region = MockShmRegion::new(slot_size * num_slots as usize);
        let pool = ShmSlotPool::new(region.clone(), 7, slot_size, num_slots).unwrap();

        // Backing simulated file for guest PWRITE_SHM / PREAD_SHM.
        let file_buf = Mutex::new(vec![0u8; 256 * 1024]);

        // 1. Sub-threshold transfer (< 32 KiB) returns None so inline path handles it.
        let mut small_w = Writer::with_capacity(64);
        small_w.u64(0);
        small_w.u64(1);
        small_w.u32(4096);
        small_w.bytes(&vec![0xAA; 4096]);
        assert!(try_pwrite_shm_with(&pool, small_w.as_slice(), |_, _| unreachable!()).is_none());

        // 2. Multi-slot PWrite (150 KiB across 3 x 64 KiB chunks) + PRead round-trip.
        let payload: Vec<u8> =
            (0..150 * 1024usize).map(|i| (i.wrapping_mul(37) & 0xFF) as u8).collect();
        let mut pw_req = Writer::with_capacity(20 + payload.len());
        pw_req.u64(1024);
        pw_req.u64(42);
        pw_req.u32(payload.len() as u32);
        pw_req.bytes(&payload);

        let mut pwrite_chunks = 0usize;
        let (mid, body) = try_pwrite_shm_with(&pool, pw_req.as_slice(), |m, req_bytes| {
            assert_eq!(m, MID_INTERNAL_PWRITE_SHM);
            let req = ShmIoReq::decode(&mut Cursor::new(req_bytes)).unwrap();
            assert_eq!(req.fd, 42);
            pwrite_chunks += 1;
            let slot_off = req.slot_idx as usize * slot_size;
            let mem = region.bytes.lock().unwrap();
            let mut file = file_buf.lock().unwrap();
            let off = req.offset as usize;
            let len = req.count as usize;
            file[off..off + len].copy_from_slice(&mem[slot_off..slot_off + len]);
            let mut w = Writer::with_capacity(8);
            w.u64(u64::from(req.count));
            Ok((MID_INTERNAL_PWRITE_SHM, w.into_vec()))
        })
        .unwrap()
        .unwrap();
        assert_eq!(mid, MID_PWRITE);
        assert_eq!(pwrite_chunks, 3);
        assert_eq!(Cursor::new(&body).u64().unwrap(), payload.len() as u64);
        assert_eq!(pool.live_slots(), 2);

        // Multi-slot PRead + EOF truncation (request 200 KiB from 1024 when file has 256 KiB;
        // return short read at 150 KiB).
        let mut pr_req = Writer::with_capacity(24);
        pr_req.u64(1024);
        pr_req.u64(42);
        pr_req.u32(200 * 1024);
        pr_req.u32(0);
        let eof_limit = 1024 + payload.len();
        let (mid, body) =
            try_pread_shm_with(&pool, 512 * 1024, pr_req.as_slice(), |m, req_bytes| {
                assert_eq!(m, MID_INTERNAL_PREAD_SHM);
                let req = ShmIoReq::decode(&mut Cursor::new(req_bytes)).unwrap();
                let off = req.offset as usize;
                let avail = eof_limit.saturating_sub(off).min(req.count as usize);
                let slot_off = req.slot_idx as usize * slot_size;
                let file = file_buf.lock().unwrap();
                let mut mem = region.bytes.lock().unwrap();
                mem[slot_off..slot_off + avail].copy_from_slice(&file[off..off + avail]);
                let mut w = Writer::with_capacity(8);
                w.u64(avail as u64);
                Ok((MID_INTERNAL_PREAD_SHM, w.into_vec()))
            })
            .unwrap()
            .unwrap();
        assert_eq!(mid, MID_PREAD);
        let mut c = Cursor::new(&body);
        assert_eq!(c.u64().unwrap(), payload.len() as u64);
        assert_eq!(c.take(payload.len()).unwrap(), payload.as_slice());
        assert_eq!(pool.live_slots(), 2);

        // 3. Negotiated max_message_size enforcement: count exceeding negotiated limit (even though
        //    under MAX_ALLOWED_MESSAGE_SIZE) returns None so inline path enforces ENOBUFS.
        assert!(
            try_pread_shm_with(&pool, 128 * 1024, pr_req.as_slice(), |_, _| unreachable!())
                .is_none()
        );

        // 4. Hostile guest reply claiming got > chunk_len fails with EIO, while still releasing
        //    the slot (guest sent a complete reply frame).
        let err = try_pread_shm_with(&pool, 512 * 1024, pr_req.as_slice(), |_, _| {
            let mut w = Writer::with_capacity(8);
            w.u64((slot_size as u64) + 1);
            Ok((MID_INTERNAL_PREAD_SHM, w.into_vec()))
        })
        .unwrap()
        .unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::EIO));
        assert_eq!(pool.live_slots(), 2);

        // 5. Protocol MID_ERROR reply propagates and returns the slot to the free list.
        let (mid, body) = try_pread_shm_with(&pool, 512 * 1024, pr_req.as_slice(), |_, _| {
            let mut w = Writer::with_capacity(4);
            ErrorResp { errno: libc::EBADF as u32 }.encode(&mut w);
            Ok((MID_ERROR, w.into_vec()))
        })
        .unwrap()
        .unwrap();
        assert_eq!(mid, MID_ERROR);
        assert_eq!(ErrorResp::decode(&mut Cursor::new(&body)).unwrap().errno, libc::EBADF as u32);
        assert_eq!(pool.live_slots(), 2);

        // 6. Transport I/O error mid-RPC quarantines the slot so a stale guest worker cannot race.
        let err = try_pread_shm_with(&pool, 512 * 1024, pr_req.as_slice(), |_, _| {
            Err(io::Error::new(io::ErrorKind::ConnectionReset, "generation superseded"))
        })
        .unwrap()
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::ConnectionReset);
        assert_eq!(pool.live_slots(), 1, "transport error must quarantine in-flight slot");
    }
}
