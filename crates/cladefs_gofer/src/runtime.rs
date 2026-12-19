// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! `unkernel` guest lifecycle for `cladefs-gofer` (board 16864): spawns the standalone GPL-2.0
//! `cladefs-unkernel-dax` AOT `wasm2c` subprocess over `cladefsd`'s tenant VM socket, mounts the
//! XFS cell at `/mnt/cell` with `cladefs-lisafsd --init-xfs --shared-session`, and provides a
//! [`VsockRpcBackend`] for [`crate::transport`] (with `FIEMAP` direct-read bypass over
//! `--dax-read-fd`).

use crate::external_dax::{
    DEFAULT_DAX_PRIVATE_MIB, DaxHostReader, DaxRuntimeStats, SubprocessDaxReader,
};
use crate::fiemap_cache::{FiemapInterceptChannel, FiemapSessionState, FiemapStats, MountCowState};
use crate::message_limit::NegotiatedLimit;
use crate::transport::{RpcBackend, RpcChannel, RpcConnection};
use anyhow::{Context, Result, bail};
use cladefs_core::CellId;
use cladefs_lisafs_guest::DEFAULT_VSOCK_PORT;
use cladefs_lisafs_guest::wire::{
    Cursor, ErrorResp, MAX_ALLOWED_MESSAGE_SIZE, MID_ERROR, MID_INTERNAL_PREAD_SHM,
    MID_INTERNAL_PWRITE_SHM, MID_INTERNAL_SHUTDOWN, MID_MOUNT, MID_PREAD, MID_PWRITE, Mid,
    MountResp, SOCK_HEADER_LEN, ShmIoReq, SockHeader, Writer,
};
use std::io::{self, Read as _, Write as _};
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};
use unkernel_host::{
    CpioBuilder, ShmBacking, ShmSlotPool, VsockStream, W2cDaxProcessConfig, W2cProcessVm,
};

/// Minimum read/write payload size routed through `kwshm` bulk slots instead of inline vsock.
const GOFER_SHM_MIN_TRANSFER: usize = 32 * 1024;

const READY_TIMEOUT: Duration = Duration::from_secs(30);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const STOP_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_CONSOLE_TAIL: usize = 8192;

/// Configuration for booting an XFS cell inside `cladefs-unkernel-dax` and running `cladefs-lisafsd`.
#[derive(Clone, Debug)]
pub struct GoferVmConfig {
    /// Path to the standalone GPL-2.0 `cladefs-unkernel-dax` executable.
    pub kernel: PathBuf,
    /// Unused legacy field retained for CLI compatibility.
    pub initrd: Option<PathBuf>,
    pub lisafsd_bin: PathBuf,
    pub memory_mib: u64,
    /// Cap (in MiB) on anonymous/private DAX pages retained in the helper before clean private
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
    #[cfg(test)]
    pub(crate) init_extra_args: Vec<String>,
    #[cfg(test)]
    pub(crate) ready_timeout: Option<Duration>,
}

impl GoferVmConfig {
    pub fn new(kernel: PathBuf, lisafsd_bin: PathBuf) -> Self {
        Self {
            kernel,
            initrd: None,
            lisafsd_bin,
            memory_mib: 256,
            dax_private_mib: DEFAULT_DAX_PRIVATE_MIB,
            read_only: false,
            vsock_port: DEFAULT_VSOCK_PORT,
            enable_shm: false,
            #[cfg(test)]
            init_ficlones: Vec::new(),
            #[cfg(test)]
            init_extra_args: Vec::new(),
            #[cfg(test)]
            ready_timeout: None,
        }
    }
}

/// Boot timing telemetry for `CLADEFS_GOFER_STATS=1` diagnostics.
#[derive(Clone, Copy, Debug)]
pub struct GoferBootStats {
    pub total_ms: f64,
    pub vm_init_ms: f64,
    pub guest_ready_ms: f64,
    pub pid1_initrd: bool,
}

/// Running `cladefs-unkernel-dax` subprocess mounting an XFS cell and serving `cladefs-lisafsd`
/// over `AF_VSOCK`.
pub struct GoferVm {
    vm: Arc<W2cProcessVm>,
    vsock_port: u32,
    next_generation: Arc<AtomicU64>,
    dax_reader: Option<Arc<dyn DaxHostReader>>,
    mount_cow: Arc<MountCowState>,
    shm_pool: Option<Arc<ShmSlotPool>>,
    boot_stats: GoferBootStats,
}

/// A `cladefs-unkernel-dax` spawned for a [`GoferVm`], whose guest is booting: what a gofer
/// confines itself with ([`Self::helper_pidfd`]) before its guest mounts the cell and speaks
/// ([`Self::ready`]). Dropped, it stops the helper.
pub struct StartingGoferVm {
    vm: Arc<W2cProcessVm>,
    ready_signal: Arc<ConsoleReadySignal>,
    ready_timeout: Duration,
    host_reader: Arc<dyn DaxHostReader>,
    vsock_port: u32,
    boot_t0: Instant,
    vm_init_ms: f64,
}

impl StartingGoferVm {
    /// A pidfd of the helper: the one process a confined gofer signals
    /// (`confine::Role::Gofer`).
    pub fn helper_pidfd(&self) -> std::os::fd::BorrowedFd<'_> {
        self.vm.pidfd()
    }

    /// Waits for `cladefs-lisafsd` in the guest to be ready.
    pub fn ready(self) -> Result<GoferVm> {
        let ready_t0 = Instant::now();
        if let Err(err) = self.ready_signal.wait(&self.vm, self.ready_timeout) {
            // Returning the primary setup error; best-effort VM teardown without commit.
            let _ = self.vm.stop();
            return Err(err);
        }
        let guest_ready_ms = ready_t0.elapsed().as_secs_f64() * 1000.0;
        let total_ms = self.boot_t0.elapsed().as_secs_f64() * 1000.0;
        let vm_init_ms = self.vm_init_ms;
        let boot_stats = GoferBootStats { total_ms, vm_init_ms, guest_ready_ms, pid1_initrd: true };
        Ok(GoferVm {
            vm: self.vm,
            vsock_port: self.vsock_port,
            next_generation: Arc::new(AtomicU64::new(1)),
            dax_reader: Some(self.host_reader),
            mount_cow: MountCowState::new(),
            shm_pool: None,
            boot_stats,
        })
    }
}

impl GoferVm {
    /// Spawns `cladefs-unkernel-dax` connected to `cladefsd`'s VM socket at `vm_socket`, opens
    /// `cell`, mounts XFS, and starts `cladefs-lisafsd --init-xfs --shared-session`.
    pub fn start_external(
        vm_socket: &std::path::Path,
        cell: CellId,
        cfg: &GoferVmConfig,
    ) -> Result<Self> {
        Self::spawn_external(vm_socket, cell, cfg)?.ready()
    }

    /// Spawns `cladefs-unkernel-dax` as [`Self::start_external`] does, and returns while its guest
    /// boots, before it mounts the cell.
    pub fn spawn_external(
        vm_socket: &std::path::Path,
        cell: CellId,
        cfg: &GoferVmConfig,
    ) -> Result<StartingGoferVm> {
        let boot_t0 = Instant::now();
        let bin_bytes = std::fs::read(&cfg.lisafsd_bin)
            .with_context(|| format!("reading cladefs-lisafsd {}", cfg.lisafsd_bin.display()))?;
        validate_aarch64_elf(&bin_bytes, &cfg.lisafsd_bin)?;

        let (parent_dax_stream, child_dax_stream) =
            UnixStream::pair().context("creating --dax-read-fd socketpair")?;
        let host_reader: Arc<dyn DaxHostReader> =
            Arc::new(SubprocessDaxReader::new(OwnedFd::from(parent_dax_stream)));
        let child_dax_fd = OwnedFd::from(child_dax_stream);

        let ready_signal = Arc::new(ConsoleReadySignal::new(format!(
            "cladefs-lisafsd: ready vsock:{}",
            cfg.vsock_port
        )));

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
            for extra in &cfg.init_extra_args {
                cmdline.push(' ');
                cmdline.push_str(extra);
            }
            cmdline
        };
        #[cfg(test)]
        let ready_timeout = cfg.ready_timeout.unwrap_or(READY_TIMEOUT);
        #[cfg(not(test))]
        let ready_timeout = READY_TIMEOUT;

        let mut proc_cfg = W2cDaxProcessConfig::for_vm_socket(
            cfg.kernel.clone(),
            vm_socket.to_path_buf(),
            cell.to_string(),
        );
        proc_cfg.read_only = cfg.read_only;
        proc_cfg.memory_mib = cfg.memory_mib;
        proc_cfg.dax_private_mib = cfg.dax_private_mib;
        proc_cfg.initrd = Some(build_pid1_initrd_cpio(&bin_bytes)?);
        proc_cfg.cmdline = Some(cmdline);
        proc_cfg.dax_read_fd = Some(child_dax_fd);
        let sig = Arc::clone(&ready_signal);
        proc_cfg.console_sink = Some(Arc::new(move |chunk| sig.push(chunk)));
        // The helper's own messages (a storage fault, a call its confinement refused), on a pipe
        // of their own that no guest writes, go to the gofer's standard error, its log: in the
        // guest's console they were seen only if the guest never came up (board 17799).
        proc_cfg.diagnostics_sink = Some(Arc::new(|chunk| {
            // Diagnostics have nowhere else to go if the gofer's own standard error is gone.
            let _ = std::io::stderr().lock().write_all(chunk);
        }));

        let vm =
            Arc::new(W2cProcessVm::boot_dax(proc_cfg).context("booting cladefs-unkernel-dax")?);
        let vm_init_ms = boot_t0.elapsed().as_secs_f64() * 1000.0;
        Ok(StartingGoferVm {
            vm,
            ready_signal,
            ready_timeout,
            host_reader,
            vsock_port: cfg.vsock_port,
            boot_t0,
            vm_init_ms,
        })
    }

    /// Returns cold-boot stage timing telemetry for this VM instance.
    pub fn boot_stats(&self) -> GoferBootStats {
        self.boot_stats
    }

    /// Returns live DAX reclaim and commit counters from `cladefs-unkernel-dax`.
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
    /// Always tears down the helper process and returns the first failure from drain/unmount or stop.
    pub fn stop(self) -> Result<()> {
        let generation = self.next_generation.fetch_add(1, Ordering::Relaxed);
        let guest_res = shutdown_guest_rpc(&self.vm, self.vsock_port, generation);
        drop(self.dax_reader);
        let vm_res = self.vm.stop().context("stopping cladefs-unkernel-dax");
        match (guest_res, vm_res) {
            (Err(err), _) => Err(err),
            (Ok(()), Err(err)) => Err(err),
            (Ok(()), Ok(_)) => Ok(()),
        }
    }

    /// Simulates a sudden crash (`SIGKILL`) of `cladefs-unkernel-dax` without unmounting XFS or
    /// sending `MID_INTERNAL_SHUTDOWN`, leaving only already-fsynced/committed DAX writes on the
    /// cell for journal-replay recovery.
    #[cfg(test)]
    pub(crate) fn kill_unclean(self) -> Result<()> {
        use std::os::fd::AsRawFd as _;

        drop(self.dax_reader);
        // Signal via the helper's pidfd rather than a numeric PID so the concurrent reaper cannot
        // cause PID reuse to target an unrelated process.
        // SAFETY: `self.vm.pidfd()` is a live pidfd owned by `self.vm`; `siginfo` is NULL and
        // `flags` is 0 per `pidfd_send_signal(2)`.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_pidfd_send_signal,
                self.vm.pidfd().as_raw_fd(),
                libc::SIGKILL,
                std::ptr::null::<libc::siginfo_t>(),
                0u32,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error())
                .context("pidfd_send_signal(SIGKILL) cladefs-unkernel-dax");
        }
        // Reap the killed helper via `stop()` and verify it actually died from SIGKILL rather than
        // exiting earlier on its own.
        let exit =
            self.vm.stop().context("reaping killed cladefs-unkernel-dax")?.ok_or_else(|| {
                anyhow::anyhow!("cladefs-unkernel-dax missing exit status after SIGKILL")
            })?;
        let expected_code = 128u32 + u32::try_from(libc::SIGKILL).expect("SIGKILL fits in u32");
        anyhow::ensure!(
            matches!(exit.kind, unkernel_host::ExitKind::Fatal) && exit.code == expected_code,
            "expected SIGKILL termination (Fatal/{expected_code}), got {exit:?}"
        );
        Ok(())
    }
}

/// [`RpcBackend`] opening `AF_VSOCK` streams to `cladefs-lisafsd` running inside
/// `cladefs-unkernel-dax`.
///
/// Enforces a single active LISAFS client connection at a time and stamps every stream with a
/// strictly increasing non-zero connection generation (8-byte LE prefix) so `cladefs-lisafsd
/// --shared-session` starts a fresh `Session` immediately on reconnect without racing delayed EOF
/// on the previous client's streams.
pub struct VsockRpcBackend {
    vm: Arc<W2cProcessVm>,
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
    vm: Arc<W2cProcessVm>,
    port: u32,
    generation: u64,
    active_client: Arc<AtomicBool>,
    fiemap: Option<Arc<FiemapSessionState>>,
    shm_pool: Option<Arc<ShmSlotPool>>,
    max_message_size: Arc<NegotiatedLimit>,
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
    max_message_size: Arc<NegotiatedLimit>,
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
    max_msg: u32,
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
                    let max_msg = self.max_message_size.bytes();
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
        {
            self.max_message_size.set(mount.max_message_size);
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
            max_message_size: Arc::new(NegotiatedLimit::new()),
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

    fn wait(&self, vm: &W2cProcessVm, timeout: Duration) -> Result<()> {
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

fn shutdown_guest_rpc(vm: &W2cProcessVm, port: u32, generation: u64) -> Result<()> {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::serve_unix_listener;
    use block_device::BlockDevice;
    use cladefs_lisafs_guest::wire::{
        CreateCommon, Cursor, Inode, MID_CLOSE, MID_FSTAT_FS, MID_FSYNC, MID_MOUNT, MID_OPEN_AT,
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
        let kernel = if let Ok(k) =
            std::env::var("UNKERNEL_DAX_BIN").or_else(|_| std::env::var("UNKERNEL_KERNEL"))
        {
            let p = PathBuf::from(k);
            if !p.exists() {
                return None;
            }
            p
        } else {
            find_artifact(&[
                "gpl/cladefs-unkernel-dax",
                "bazel-bin/gpl/cladefs-unkernel-dax",
                "../../bazel-bin/gpl/cladefs-unkernel-dax",
            ])?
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
        Some((kernel, None, lisafsd))
    }

    fn seed_xfs_image_into_cell(
        vm_sock: &std::path::Path,
        xfs_img: &std::path::Path,
        initial_size: u64,
        grown_size: u64,
    ) -> CellId {
        let seed_conn = DaemonConnection::connect(vm_sock).unwrap();
        let seed_client = Arc::new(seed_conn.create_cell(0, grown_size * 2).unwrap());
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

    /// End-to-end verification of boards 17006, 17007 and 17008 against a real `cladefsd`
    /// VM socket, real `unkernel` DAX kernel, and real `cladefs-lisafsd --init-xfs`:
    /// - 17006: 320 MiB XFS cell grown to 640 MiB is auto-grown on mount (`MID_FSTAT_FS`).
    /// - 17007: writing 48 MiB with `dax_private_mib = 32` triggers private DAX page reclaim
    ///   while keeping all written data intact.
    /// - 17008: single-commit `fsync` + host `FIEMAP` direct-read bypass on reopen.
    #[test]
    fn gofer_vm_grow_reclaim_cache_and_fsync_e2e() {
        let required = std::env::var("CLADEFS_REQUIRE_GOFER_E2E").as_deref() == Ok("1");
        let Some((kernel, initrd, lisafsd_bin)) = resolve_unkernel_artifacts() else {
            assert!(
                !required,
                "CLADEFS_REQUIRE_GOFER_E2E=1 but cladefs-unkernel-dax or cladefs-lisafsd not found"
            );
            eprintln!(
                "skipping GoferVm E2E test: cladefs-unkernel-dax or cladefs-lisafsd not found"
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

        let mut vm_cfg = GoferVmConfig::new(kernel, lisafsd_bin);
        vm_cfg.initrd = initrd;
        vm_cfg.dax_private_mib = 32;

        // 1. RW boot: XFS must auto-grow 320 MiB -> 640 MiB, survive private-DAX reclaim past
        //    32 MiB.
        let payload_mib = 48usize;
        let chunk_len = 512 * 1024usize;
        {
            let gofer_vm = GoferVm::start_external(vm_sock, cell_id, &vm_cfg).unwrap();
            let boot1 = gofer_vm.boot_stats();
            eprintln!("gofer_vm E2E boot1: {boot1:?}");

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

            drop(client);
            stop.store(true, Ordering::Release);
            srv.join().unwrap();
            gofer_vm.stop().unwrap();
        }

        // 2. Reopen read-only: verify grown size persisted, data integrity across unmount/reopen,
        //    and FIEMAP direct-read bypass hits.
        vm_cfg.read_only = true;
        {
            let gofer_vm = GoferVm::start_external(vm_sock, cell_id, &vm_cfg).unwrap();
            let boot2 = gofer_vm.boot_stats();
            eprintln!("gofer_vm E2E boot2: {boot2:?}");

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

    /// A `cladefs-gofer` process this test started, its standard error kept; killed and reaped if
    /// the test ends before it exits.
    struct GoferProcess {
        child: std::process::Child,
        stderr: Arc<Mutex<String>>,
        reader: Option<std::thread::JoinHandle<()>>,
    }

    impl GoferProcess {
        /// Starts `gofer` with `args` as a sandbox's launcher would: handing it `io` (`--io-fd`),
        /// leaking it `stray` beside (open across `exec`, as a careless launcher leaves one), a
        /// credential in its environment, and strict (`CLADEFS_CONFINE_STRICT`), so that a call
        /// its allowlist misses kills it.
        fn start(
            gofer: &std::path::Path,
            args: &[String],
            io: Option<&OwnedFd>,
            stray: &OwnedFd,
        ) -> Self {
            use std::os::fd::{AsRawFd as _, FromRawFd as _};
            // Copies that stay open across `exec` (`dup` leaves `FD_CLOEXEC` off), closed here
            // once the child has them. This test binary's e2e tests run one at a time, so no
            // other test's child takes them too.
            // SAFETY: `dup` of an open descriptor; the copy is this test's.
            let leak = |fd: &OwnedFd| unsafe { OwnedFd::from_raw_fd(libc::dup(fd.as_raw_fd())) };
            let io = io.map(leak);
            let stray = leak(stray);
            let mut command = Command::new(gofer);
            command.args(args);
            if let Some(io) = &io {
                command.args(["--io-fd".to_owned(), io.as_raw_fd().to_string()]);
            }
            let mut child = command
                .env(confine::STRICT_ENV, "1")
                .env(GOFER_TEST_SECRET.0, GOFER_TEST_SECRET.1)
                .stderr(std::process::Stdio::piped())
                .spawn()
                .unwrap();
            drop((io, stray));
            let stderr = Arc::new(Mutex::new(String::new()));
            let (pipe, sink) = (child.stderr.take().unwrap(), Arc::clone(&stderr));
            let reader = std::thread::spawn(move || {
                use std::io::BufRead as _;
                for line in std::io::BufReader::new(pipe).lines().map_while(Result::ok) {
                    eprintln!("[gofer] {line}");
                    let mut kept = sink.lock().unwrap();
                    kept.push_str(&line);
                    kept.push('\n');
                }
            });
            Self { child, stderr, reader: Some(reader) }
        }

        fn pid(&self) -> libc::pid_t {
            self.child.id() as libc::pid_t
        }

        fn stderr(&self) -> String {
            self.stderr.lock().unwrap().clone()
        }

        /// Its exit, waited for up to a minute, and everything it wrote.
        fn wait(mut self) -> (std::process::ExitStatus, String) {
            let deadline = Instant::now() + Duration::from_secs(60);
            let status = loop {
                if let Some(status) = self.child.try_wait().unwrap() {
                    break status;
                }
                assert!(Instant::now() < deadline, "the gofer did not exit: {}", self.stderr());
                std::thread::sleep(Duration::from_millis(50));
            };
            self.reader.take().unwrap().join().unwrap();
            (status, self.stderr())
        }

        /// Asserts it runs confined: its seccomp filter on, no new privileges, no descriptor of
        /// `stray`'s path open, and its helper given none of its environment's credential.
        fn assert_confined(&self, stray: &std::path::Path) {
            let status = std::fs::read_to_string(format!("/proc/{}/status", self.pid())).unwrap();
            let field = |name: &str| {
                status.lines().find_map(|l| l.strip_prefix(name)).map(str::trim).unwrap_or("")
            };
            assert_eq!(field("Seccomp:"), "2", "{status}");
            assert_eq!(field("NoNewPrivs:"), "1", "{status}");
            for entry in std::fs::read_dir(format!("/proc/{}/fd", self.pid())).unwrap() {
                let target = std::fs::read_link(entry.unwrap().path()).unwrap_or_default();
                assert_ne!(target, stray, "the gofer kept a descriptor its launcher leaked");
            }
            // Its children: the processes whose parent (`/proc/N/stat`'s fourth field, after the
            // command's parenthesized name) it is. A process gone meanwhile is skipped.
            let helpers: Vec<libc::pid_t> = std::fs::read_dir("/proc")
                .unwrap()
                .filter_map(|e| e.unwrap().file_name().to_str()?.parse::<libc::pid_t>().ok())
                .filter(|pid| {
                    std::fs::read_to_string(format!("/proc/{pid}/stat")).is_ok_and(|stat| {
                        stat.rsplit_once(") ")
                            .and_then(|(_, rest)| rest.split_whitespace().nth(1))
                            .is_some_and(|ppid| ppid == self.pid().to_string())
                    })
                })
                .collect();
            assert_eq!(helpers.len(), 1, "the gofer's children: {helpers:?}");
            let environ = std::fs::read(format!("/proc/{}/environ", helpers[0])).unwrap();
            let secret = GOFER_TEST_SECRET.1.as_bytes();
            assert!(!environ.windows(secret.len()).any(|w| w == secret), "the helper's env");
        }
    }

    impl Drop for GoferProcess {
        fn drop(&mut self) {
            // Killing and reaping a process this test started, which may have exited already.
            let _ = self.child.kill();
            // As above.
            let _ = self.child.wait();
        }
    }

    /// A credential in the launcher's environment, as a host's daemon holds its bucket's.
    const GOFER_TEST_SECRET: (&str, &str) = ("AWS_SECRET_ACCESS_KEY", "GOFER_SENTINEL_17799");

    /// The body of a reply that is `want`, failing with the errno of one that is an error.
    fn expect(reply: (Mid, Vec<u8>), want: Mid) -> Vec<u8> {
        let (mid, body) = reply;
        if mid == MID_ERROR {
            let errno = ErrorResp::decode(&mut Cursor::new(&body)).map(|e| e.errno);
            panic!("wanted reply {want}, got an error: errno {errno:?}");
        }
        assert_eq!(mid, want);
        body
    }

    /// Creates `name` under `dir_fd`, writes `data` to it in 256 KiB writes, `fsync`s it, and
    /// reads it back (over the FIEMAP bypass once synced).
    fn write_and_check(sock: &mut UnixStream, dir_fd: u64, name: &[u8], data: &[u8]) {
        let mut w = Writer::new();
        CreateCommon { dir_fd, uid: NO_UID, gid: NO_GID, mode: 0o644 }.encode(&mut w);
        w.u32(libc::O_RDWR as u32);
        w.sized_bytes(name).unwrap();
        let body =
            expect(send_lisafs_sock(sock, MID_OPEN_CREATE_AT, w.as_slice()), MID_OPEN_CREATE_AT);
        let mut c = Cursor::new(&body);
        let _inode = Inode::decode(&mut c).unwrap();
        let open_fd = c.u64().unwrap();
        for (i, chunk) in data.chunks(256 * 1024).enumerate() {
            let mut w = Writer::with_capacity(20 + chunk.len());
            w.u64((i * 256 * 1024) as u64);
            w.u64(open_fd);
            w.u32(chunk.len() as u32);
            w.bytes(chunk);
            expect(send_lisafs_sock(sock, MID_PWRITE, w.as_slice()), MID_PWRITE);
        }
        let mut w = Writer::new();
        w.fd_array(&[open_fd]).unwrap();
        expect(send_lisafs_sock(sock, MID_FSYNC, w.as_slice()), MID_FSYNC);
        assert_eq!(read_file(sock, open_fd, data.len()), data);
    }

    /// Reads `len` bytes of the open file `open_fd` from its start, 64 KiB at a time.
    fn read_file(sock: &mut UnixStream, open_fd: u64, len: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(len);
        while out.len() < len {
            let want = (len - out.len()).min(64 * 1024);
            let mut w = Writer::new();
            w.u64(out.len() as u64);
            w.u64(open_fd);
            w.u32(want as u32);
            w.u32(0);
            let body = expect(send_lisafs_sock(sock, MID_PREAD, w.as_slice()), MID_PREAD);
            let mut c = Cursor::new(&body);
            let n = c.u64().unwrap() as usize;
            assert!(n > 0, "short read at {}", out.len());
            out.extend_from_slice(c.take(n).unwrap());
        }
        out
    }

    /// Walks to `name` under `dir_fd`, opens it read-only and reads `len` bytes of it.
    fn read_named(sock: &mut UnixStream, dir_fd: u64, name: &[u8], len: usize) -> Vec<u8> {
        let mut w = Writer::new();
        w.u64(dir_fd);
        w.string_array(&[name]).unwrap();
        let body = expect(send_lisafs_sock(sock, MID_WALK, w.as_slice()), MID_WALK);
        let mut c = Cursor::new(&body);
        assert_eq!(c.u8().unwrap(), WALK_SUCCESS);
        assert_eq!(c.u16().unwrap(), 1);
        let inode = Inode::decode(&mut c).unwrap();
        let mut w = Writer::new();
        w.u64(inode.control_fd);
        w.u32(libc::O_RDONLY as u32);
        w.u32(0);
        let body = expect(send_lisafs_sock(sock, MID_OPEN_AT, w.as_slice()), MID_OPEN_AT);
        read_file(sock, Cursor::new(&body).u64().unwrap(), len)
    }

    fn mount(sock: &mut UnixStream) -> u64 {
        let body = expect(send_lisafs_sock(sock, MID_MOUNT, &[]), MID_MOUNT);
        MountResp::decode(&mut Cursor::new(&body)).unwrap().root.control_fd
    }

    /// Board 17799: the shipped `cladefs-gofer` runs confined (seccomp on every thread, no new
    /// privileges, what its launcher leaked closed, its helper given no credential) and does its
    /// work under the filter, strict, so that a call its allowlist misses fails this test: LISAFS
    /// writes, `fsync`s and reads (the FIEMAP bypass among them), a message it does not know, and
    /// both ways it stops, each committing what it wrote: its client's end closing (`--io-fd`),
    /// and `SIGTERM` (`--listen`, `accept` on its listener alone).
    #[test]
    fn gofer_vm_binary_runs_confined_and_commits_on_shutdown_e2e() {
        let required = std::env::var("CLADEFS_REQUIRE_GOFER_E2E").as_deref() == Ok("1");
        let artifacts = resolve_unkernel_artifacts();
        let gofer = std::env::var_os("CLADEFS_GOFER_BIN").map(PathBuf::from);
        let mkfs_xfs = ["mkfs.xfs", "/sbin/mkfs.xfs", "/usr/sbin/mkfs.xfs"]
            .into_iter()
            .find(|bin| Command::new(bin).arg("-V").output().is_ok());
        let (Some((kernel, _, lisafsd)), Some(gofer), Some(mkfs_xfs)) =
            (artifacts, gofer, mkfs_xfs)
        else {
            assert!(
                !required,
                "CLADEFS_REQUIRE_GOFER_E2E=1 but an artifact or mkfs.xfs is missing"
            );
            eprintln!("skipping the gofer binary's E2E test: an artifact or mkfs.xfs is missing");
            return;
        };
        let dir = tempfile::tempdir().unwrap();
        let size: u64 = 320 * 1024 * 1024;
        let xfs_img = dir.path().join("cell.xfs");
        std::fs::File::create(&xfs_img).unwrap().set_len(size).unwrap();
        let status =
            Command::new(mkfs_xfs).args(["-q", "-b", "size=4096"]).arg(&xfs_img).status().unwrap();
        assert!(status.success(), "mkfs.xfs failed: {status}");
        let vm_sock = crate::test_vm_socket();
        let cell = seed_xfs_image_into_cell(vm_sock, &xfs_img, size, size);
        let path = |p: &std::path::Path| p.to_str().unwrap().to_owned();
        let base = vec![
            "--vm-socket".to_owned(),
            path(vm_sock),
            "--cell".to_owned(),
            cell.to_string(),
            "--kernel".to_owned(),
            path(&kernel),
            "--lisafsd-bin".to_owned(),
            path(&lisafsd),
        ];
        let stray_path = dir.path().join("leaked-by-the-launcher");
        let stray = OwnedFd::from(std::fs::File::create(&stray_path).unwrap());
        let first: Vec<u8> = (0..1024 * 1024u32).map(|i| (i % 251) as u8).collect();
        let second: Vec<u8> = (0..512 * 1024u32).map(|i| (i % 241) as u8 ^ 0x5a).collect();

        // 1. `--io-fd`: writes, then its client's end closes, and it stops on its own.
        {
            let (mut client, served) = UnixStream::pair().unwrap();
            let served = OwnedFd::from(served);
            let gofer_proc = GoferProcess::start(&gofer, &base, Some(&served), &stray);
            drop(served);
            let root = mount(&mut client);
            gofer_proc.assert_confined(&stray_path);
            write_and_check(&mut client, root, b"first.bin", &first);
            // A message it does not know is refused, and it serves on.
            let (mid, _) = send_lisafs_sock(&mut client, 0x7fff, &[]);
            assert_eq!(mid, MID_ERROR);
            assert_eq!(read_named(&mut client, root, b"first.bin", first.len()), first);
            drop(client);
            let (status, stderr) = gofer_proc.wait();
            assert!(status.success(), "{status}: {stderr}");
            assert!(!stderr.contains(confine::REFUSAL_MARKER), "{stderr}");
        }

        // 2. `--listen`: reads what the first committed, writes, then stops on `SIGTERM`.
        {
            let sock_path = dir.path().join("gofer.sock");
            let mut args = base.clone();
            args.extend(["--listen".to_owned(), path(&sock_path)]);
            let gofer_proc = GoferProcess::start(&gofer, &args, None, &stray);
            let deadline = Instant::now() + Duration::from_secs(60);
            let mut client = loop {
                match UnixStream::connect(&sock_path) {
                    Ok(client) => break client,
                    Err(err) => {
                        assert!(Instant::now() < deadline, "{err}: {}", gofer_proc.stderr());
                        std::thread::sleep(Duration::from_millis(50));
                    }
                }
            };
            let root = mount(&mut client);
            gofer_proc.assert_confined(&stray_path);
            assert_eq!(read_named(&mut client, root, b"first.bin", first.len()), first);
            write_and_check(&mut client, root, b"second.bin", &second);
            // SAFETY: Signals the gofer this test started, which has not been reaped.
            assert_eq!(unsafe { libc::kill(gofer_proc.pid(), libc::SIGTERM) }, 0);
            let (status, stderr) = gofer_proc.wait();
            assert!(status.success(), "{status}: {stderr}");
            assert!(!stderr.contains(confine::REFUSAL_MARKER), "{stderr}");
        }

        // 3. In this process, unconfined: both files were committed.
        let mut vm_cfg = GoferVmConfig::new(kernel, lisafsd);
        vm_cfg.read_only = true;
        let gofer_vm = GoferVm::start_external(vm_sock, cell, &vm_cfg).unwrap();
        let backend = gofer_vm.rpc_backend();
        let sock_path = dir.path().join("check.sock");
        let listener = UnixListener::bind(&sock_path).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_s = Arc::clone(&stop);
        let srv = std::thread::spawn(move || {
            serve_unix_listener(OwnedFd::from(listener), backend, stop_s).unwrap();
        });
        let mut client = UnixStream::connect(&sock_path).unwrap();
        let root = mount(&mut client);
        assert_eq!(read_named(&mut client, root, b"first.bin", first.len()), first);
        assert_eq!(read_named(&mut client, root, b"second.bin", second.len()), second);
        drop(client);
        stop.store(true, Ordering::Release);
        srv.join().unwrap();
        gofer_vm.stop().unwrap();
    }

    /// End-to-end verification of board 17016: `cladefs-gofer` boots `unkernel`, auto-grows XFS,
    /// and serves reads/writes/fsyncs on a cell larger than the old 12 GiB DAX / 16 GiB Wasm64
    /// ceiling (24 GiB cell -> 28 GiB linear memory = 458,752 Wasm pages > old 262,144 limit)
    /// while staying within the default 256 MiB guest RAM cap.
    #[test]
    fn gofer_vm_large_cell_gt_16gib_e2e() {
        let required = std::env::var("CLADEFS_REQUIRE_GOFER_E2E").as_deref() == Ok("1");
        let Some((kernel, initrd, lisafsd_bin)) = resolve_unkernel_artifacts() else {
            assert!(
                !required,
                "CLADEFS_REQUIRE_GOFER_E2E=1 but cladefs-unkernel-dax or cladefs-lisafsd not found"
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
        let Some((kernel, initrd, lisafsd_bin)) = resolve_unkernel_artifacts() else {
            assert!(
                !required,
                "CLADEFS_REQUIRE_GOFER_E2E=1 but cladefs-unkernel-dax or cladefs-lisafsd not found"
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

        // 0. Seed boot: create real `FICLONE` reflinks (`src -> adj`, `peer -> b`) inside Linux
        //    7.3.4 `unkernel` DAX XFS, append 64 KiB of unshared `0x22` to `adj`, fsync, and
        //    cleanly unmount so boot #1 starts with a fresh `MountCowState` and clean XFS mount.
        {
            let mut seed_cfg = GoferVmConfig::new(kernel.clone(), lisafsd_bin.clone());
            // Always use PID 1 `--init-xfs` mode for `--ficlone` seeding.
            seed_cfg.initrd = None;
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

            drop(client);
            stop.store(true, Ordering::Release);
            srv.join().unwrap();
            seed_vm.stop().unwrap();
        }

        let mut vm_cfg = GoferVmConfig::new(kernel, lisafsd_bin);
        vm_cfg.initrd = initrd;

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

    fn lisafs_walk_path_open(
        client: &mut UnixStream,
        root_fd: u64,
        rel_path: &str,
        flags: u32,
    ) -> (Vec<u64>, u64) {
        let components: Vec<&[u8]> =
            rel_path.split('/').filter(|s| !s.is_empty()).map(str::as_bytes).collect();
        assert!(!components.is_empty(), "empty rel_path");
        let mut w = Writer::new();
        w.u64(root_fd);
        w.string_array(&components).unwrap();
        let (mid, body) = send_lisafs_sock(client, MID_WALK, w.as_slice());
        assert_eq!(mid, MID_WALK, "MID_WALK failed for {rel_path}");
        let mut c = Cursor::new(&body);
        assert_eq!(c.u8().unwrap(), WALK_SUCCESS, "walk {rel_path}");
        let count = c.u16().unwrap() as usize;
        assert_eq!(count, components.len(), "walk count for {rel_path}");
        let mut ctrl_fds = Vec::with_capacity(count);
        for _ in 0..count {
            let inode = Inode::decode(&mut c).unwrap();
            ctrl_fds.push(inode.control_fd);
        }
        let target_ctrl = *ctrl_fds.last().unwrap();

        let mut w = Writer::new();
        w.u64(target_ctrl);
        w.u32(flags);
        w.u32(0);
        let (mid, body) = send_lisafs_sock(client, MID_OPEN_AT, w.as_slice());
        assert_eq!(mid, MID_OPEN_AT, "MID_OPEN_AT failed for {rel_path}");
        let open_fd = Cursor::new(&body).u64().unwrap();
        (ctrl_fds, open_fd)
    }

    fn lisafs_close_fds(client: &mut UnixStream, fds: &[u64]) {
        if fds.is_empty() {
            return;
        }
        let mut w = Writer::new();
        w.fd_array(fds).unwrap();
        let (mid, _) = send_lisafs_sock(client, MID_CLOSE, w.as_slice());
        assert_eq!(mid, MID_CLOSE);
    }

    fn lisafs_read_all(client: &mut UnixStream, fd: u64, expected_len: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(expected_len);
        let chunk = 256 * 1024usize;
        let mut off = 0usize;
        while off < expected_len {
            let want = (expected_len - off).min(chunk);
            let mut w = Writer::new();
            w.u64(off as u64);
            w.u64(fd);
            w.u32(want as u32);
            w.u32(0);
            let (mid, body) = send_lisafs_sock(client, MID_PREAD, w.as_slice());
            assert_eq!(mid, MID_PREAD);
            let mut c = Cursor::new(&body);
            let n = c.u64().unwrap() as usize;
            assert!(n > 0, "unexpected EOF reading at offset {off} of {expected_len}");
            out.extend_from_slice(c.take(n).unwrap());
            off += n;
        }
        // Confirm EOF immediately after expected_len.
        let mut w = Writer::new();
        w.u64(expected_len as u64);
        w.u64(fd);
        w.u32(4096);
        w.u32(0);
        let (mid, body) = send_lisafs_sock(client, MID_PREAD, w.as_slice());
        assert_eq!(mid, MID_PREAD);
        let n = Cursor::new(&body).u64().unwrap();
        assert_eq!(n, 0, "file longer than expected {expected_len} bytes (extra read {n})");
        out
    }

    fn dump_cell_to_sparse_file(
        vm_sock: &std::path::Path,
        cell_id: CellId,
        disk_size: u64,
        out_path: &std::path::Path,
    ) {
        use std::os::unix::fs::FileExt as _;

        let conn = DaemonConnection::connect(vm_sock).unwrap();
        let client = Arc::new(conn.open_cell(cell_id).unwrap());
        let dev = DaemonDevice::new(Arc::clone(&client)).unwrap();
        let blocks = BlockDevice::open(
            DeviceHolder::new(dev),
            block_device::Options { max_extent_blocks: 512 },
        )
        .unwrap();
        let out = std::fs::File::create(out_path).unwrap();
        out.set_len(disk_size).unwrap();
        let mut buf = vec![0u8; 1024 * 1024];
        let mut off = 0u64;
        while off < disk_size {
            let take = ((disk_size - off) as usize).min(buf.len());
            blocks.read(off, &mut buf[..take]).unwrap();
            if buf[..take].iter().any(|&b| b != 0) {
                out.write_all_at(&buf[..take], off).unwrap();
            }
            off += take as u64;
        }
        out.sync_all().unwrap();
        blocks.close().unwrap();
    }

    /// Heavy end-to-end XFS reflink stress suite inside `unkernel` (`cladefs-unkernel-dax`,
    /// Linux 7.3.8 `arch/wasm` + `kwdax` + `ExternalDaxDisk` over a real `cladefsd` VM socket):
    ///
    /// 1. Formats a 512 MiB XFS (`reflink=1`), grows the backing cell to 768 MiB, and boots
    ///    `unkernel` RW with tight private-DAX reclaim (`dax_private_mib = 16`).
    /// 2. Inside `unkernel` XFS `dax=always`, runs the full shared `reflink_stress` matrix:
    ///    - `FICLONE` chains & fan-out + selective CoW + sibling unlink,
    ///    - `FICLONERANGE` sub-file, PMD-crossing, hole/unwritten, re-clone, and self-reflink,
    ///    - multi-target `FIDEDUPERANGE` (`SAME` + `DIFFERS` + CoW),
    ///    - `copy_file_range` (aligned reflink path, unaligned, intra-file),
    ///    - `FALLOC_FL_UNSHARE_RANGE`, `PUNCH_HOLE`, `ZERO_RANGE`, `COLLAPSE_RANGE`,
    ///      `INSERT_RANGE`, and unaligned `ftruncate` on shared extents,
    ///    - fragmented alternating shared/private/hole/unwritten CoW,
    ///    - concurrent multi-threaded reader/CoW-writer/cloner stress,
    ///    - deterministic multi-file `reflink-fsx` (`CLADEFS_REFLINK_SEED` / `CLADEFS_REFLINK_OPS`),
    ///    - `MAP_SHARED` read and no-`msync` CoW writes across PMD and PTE boundaries.
    /// 3. Asserts `ExternalDaxDisk` private-page reclaim ran, reads back EVERY surviving file
    ///    through `cladefs-gofer`'s LISAFS + `FiemapInterceptChannel` host DAX bypass against the
    ///    replayed deterministic ground truth, and performs live LISAFS CoW mutations on
    ///    `FICLONERANGE`/`FIDEDUPERANGE` files verifying cache invalidation and sibling integrity.
    /// 4. Boots a second RW `unkernel` running a fresh seeded `reflink-fsx` round + `fsync`,
    ///    hard-kills (`SIGKILL`) `cladefs-unkernel-dax` without unmounting, replays the XFS
    ///    journal on Boot 3 verifying every byte, reopens read-only on Boot 4 verifying both the
    ///    post-crash files and Boot 1's live LISAFS mutations via host bypass, and finally dumps
    ///    the committed cell and verifies clean XFS metadata with `xfs_repair -n`.
    #[test]
    fn gofer_vm_reflink_stress_e2e() {
        use cladefs_lisafs_guest::reflink_stress::{
            ReflinkStressConfig, expected_full_suite_files,
        };

        let required = std::env::var("CLADEFS_REQUIRE_GOFER_E2E").as_deref() == Ok("1");
        let Some((kernel, initrd, lisafsd_bin)) = resolve_unkernel_artifacts() else {
            assert!(
                !required,
                "CLADEFS_REQUIRE_GOFER_E2E=1 but cladefs-unkernel-dax or cladefs-lisafsd not found"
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
        let xfs_repair = ["xfs_repair", "/sbin/xfs_repair", "/usr/sbin/xfs_repair"]
            .into_iter()
            .find(|bin| Command::new(bin).arg("-V").output().is_ok());
        let Some(xfs_repair) = xfs_repair else {
            assert!(!required, "CLADEFS_REQUIRE_GOFER_E2E=1 but xfs_repair not installed");
            return;
        };

        let seed: u64 = std::env::var("CLADEFS_REFLINK_SEED")
            .ok()
            .filter(|s| !s.is_empty())
            .map(|s| {
                s.strip_prefix("0x")
                    .map(|hex| u64::from_str_radix(hex, 16))
                    .unwrap_or_else(|| s.parse::<u64>())
                    .expect("invalid CLADEFS_REFLINK_SEED")
            })
            .unwrap_or(0x7265_666c_696e_6b01);
        let ops: usize = std::env::var("CLADEFS_REFLINK_OPS")
            .ok()
            .filter(|s| !s.is_empty())
            .map(|s| s.parse::<usize>().expect("invalid CLADEFS_REFLINK_OPS"))
            .unwrap_or(80);
        let crash_seed = seed.wrapping_add(0x101);
        let crash_ops = (ops / 2).max(32);

        let dir = tempfile::tempdir().unwrap();
        let initial_size: u64 = 512 * 1024 * 1024;
        let grown_size: u64 = 768 * 1024 * 1024;
        let xfs_img = dir.path().join("reflink-stress.xfs");
        let f = std::fs::File::create(&xfs_img).unwrap();
        f.set_len(initial_size).unwrap();
        drop(f);
        let status = Command::new(mkfs_xfs)
            .args(["-q", "-b", "size=4096", "-m", "reflink=1"])
            .arg(&xfs_img)
            .status()
            .unwrap();
        assert!(status.success(), "mkfs.xfs failed: {status}");

        let vm_sock = crate::test_vm_socket();
        let cell_id = seed_xfs_image_into_cell(vm_sock, &xfs_img, initial_size, grown_size);

        let stress_cfg = ReflinkStressConfig::unkernel(seed, ops);
        let mut expected = expected_full_suite_files(&stress_cfg, &[(seed, ops)]);

        // Boot 1: RW full directed + multi-file reflink-fsx stress inside unkernel under tight
        // private-DAX reclaim (8 MiB), then verify every file & live CoW via LISAFS/FIEMAP.
        {
            let mut vm_cfg = GoferVmConfig::new(kernel.clone(), lisafsd_bin.clone());
            vm_cfg.initrd = initrd.clone();
            vm_cfg.memory_mib = 384;
            vm_cfg.dax_private_mib = 8;
            vm_cfg.ready_timeout = Some(Duration::from_secs(300));
            vm_cfg.init_extra_args = vec![format!("--selftest-reflink stress:{seed:#x}:{ops}")];

            let gofer_vm = GoferVm::start_external(vm_sock, cell_id, &vm_cfg).unwrap();
            let dax_stats_boot = gofer_vm.dax_stats().expect("ExternalDaxDisk stats available");
            eprintln!(
                "gofer_vm_reflink_stress_e2e boot1 post-selftest dax_stats={dax_stats_boot:?}"
            );

            let backend = gofer_vm.rpc_backend();
            let backend_stats = Arc::clone(&backend);
            let sock_path = dir.path().join("reflink-stress-1.sock");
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

            // Verify every surviving directed & fsx file via host LISAFS + FIEMAP bypass.
            for (rel, want) in &expected {
                let full_rel = format!("stress/{rel}");
                let (mut fds, open_fd) =
                    lisafs_walk_path_open(&mut client, root_fd, &full_rel, libc::O_RDONLY as u32);
                let got = lisafs_read_all(&mut client, open_fd, want.len());
                assert_eq!(got.len(), want.len(), "LISAFS length mismatch for {full_rel}");
                if got != *want {
                    let first = got.iter().zip(want.iter()).position(|(a, b)| a != b).unwrap_or(0);
                    panic!(
                        "LISAFS data mismatch for {full_rel} at offset {first:#x}: \
                         got={:#04x} want={:#04x}",
                        got[first], want[first]
                    );
                }
                fds.push(open_fd);
                lisafs_close_fds(&mut client, &fds);
            }

            // Live LISAFS CoW mutations on FICLONERANGE (`range_dst.bin`) and FIDEDUPERANGE
            // (`dedupe_t2.bin`) files: must invalidate host FIEMAP cache and keep siblings intact.
            let (mut dst_fds, range_dst_fd) = lisafs_walk_path_open(
                &mut client,
                root_fd,
                "stress/directed/range_dst.bin",
                libc::O_RDWR as u32,
            );
            let (mut src_fds, range_src_fd) = lisafs_walk_path_open(
                &mut client,
                root_fd,
                "stress/directed/range_src.bin",
                libc::O_RDONLY as u32,
            );
            let (mut dt2_fds, dedupe_t2_fd) = lisafs_walk_path_open(
                &mut client,
                root_fd,
                "stress/directed/dedupe_t2.bin",
                libc::O_RDWR as u32,
            );
            let (mut dsrc_fds, dedupe_src_fd) = lisafs_walk_path_open(
                &mut client,
                root_fd,
                "stress/directed/dedupe_src.bin",
                libc::O_RDONLY as u32,
            );

            // Warm FIEMAP cache with bypass reads before CoW overwrites.
            let _ = lisafs_pread_page(&mut client, range_dst_fd, 128 * 1024);
            let _ = lisafs_pread_page(&mut client, dedupe_t2_fd, 0);

            lisafs_pwrite_page(&mut client, range_dst_fd, 128 * 1024, 0xC3);
            lisafs_pwrite_page(&mut client, dedupe_t2_fd, 0, 0x5D);
            expected.get_mut("directed/range_dst.bin").unwrap()[128 * 1024..132 * 1024].fill(0xC3);
            expected.get_mut("directed/dedupe_t2.bin").unwrap()[0..4096].fill(0x5D);

            assert!(
                lisafs_pread_page(&mut client, range_dst_fd, 128 * 1024).iter().all(|&b| b == 0xC3)
            );
            assert_eq!(
                lisafs_pread_page(&mut client, range_src_fd, 0),
                expected["directed/range_src.bin"][0..4096]
            );
            assert!(lisafs_pread_page(&mut client, dedupe_t2_fd, 0).iter().all(|&b| b == 0x5D));
            assert_eq!(
                lisafs_pread_page(&mut client, dedupe_src_fd, 0),
                expected["directed/dedupe_src.bin"][0..4096]
            );

            let mut w = Writer::new();
            w.fd_array(&[range_dst_fd, dedupe_t2_fd]).unwrap();
            let (mid, _) = send_lisafs_sock(&mut client, MID_FSYNC, w.as_slice());
            assert_eq!(mid, MID_FSYNC);

            // Reclaim runs between VM event-loop turns (off the `fsync` reply path), so by the
            // time LISAFS reads, live CoW writes, and `MID_FSYNC` complete, `ExternalDaxDisk`
            // must have reclaimed private pages from the >20 MiB reflink workload (> 8 MiB cap).
            let dax_stats = gofer_vm.dax_stats().expect("ExternalDaxDisk stats available");
            eprintln!("gofer_vm_reflink_stress_e2e boot1 post-lisafs dax_stats={dax_stats:?}");
            assert!(
                dax_stats.reclaimed_pages > 0,
                "expected private DAX reclaim during reflink stress (>8 MiB cap), got {dax_stats:?}"
            );

            dst_fds.push(range_dst_fd);
            src_fds.push(range_src_fd);
            dt2_fds.push(dedupe_t2_fd);
            dsrc_fds.push(dedupe_src_fd);
            lisafs_close_fds(&mut client, &dst_fds);
            lisafs_close_fds(&mut client, &src_fds);
            lisafs_close_fds(&mut client, &dt2_fds);
            lisafs_close_fds(&mut client, &dsrc_fds);

            drop(client);
            stop.store(true, Ordering::Release);
            srv.join().unwrap();

            let stats = backend_stats.last_fiemap_stats().expect("fiemap bypass enabled");
            eprintln!("gofer_vm_reflink_stress_e2e boot1 fiemap_stats={stats:?}");
            assert!(stats.pread_bypass_hits >= 20, "expected host bypass hits, got {stats:?}");
            assert_eq!(
                stats.pwrite_inplace_preserved, 0,
                "CoW writes to FICLONERANGE/FIDEDUPERANGE files must not preserve in-place cache: {stats:?}"
            );
            gofer_vm.stop().unwrap();
        }

        // Boot 2: RW crash boot running a fresh seeded multi-file reflink-fsx round into `crash/`
        // with fsyncs, then hard-killing `cladefs-unkernel-dax` (`SIGKILL`) without unmounting.
        {
            let mut vm_cfg = GoferVmConfig::new(kernel.clone(), lisafsd_bin.clone());
            vm_cfg.initrd = initrd.clone();
            vm_cfg.memory_mib = 384;
            vm_cfg.dax_private_mib = 16;
            vm_cfg.ready_timeout = Some(Duration::from_secs(300));
            vm_cfg.init_extra_args =
                vec![format!("--selftest-reflink-fsx-only crash:{crash_seed:#x}:{crash_ops}")];

            let gofer_vm = GoferVm::start_external(vm_sock, cell_id, &vm_cfg).unwrap();
            gofer_vm.kill_unclean().unwrap();
        }

        // Boot 3: RW journal-replay boot verifying every fsynced post-crash file in `crash/` via
        // both pread and MAP_SHARED inside unkernel, then cleanly unmounting.
        {
            let mut vm_cfg = GoferVmConfig::new(kernel.clone(), lisafsd_bin.clone());
            vm_cfg.initrd = initrd.clone();
            vm_cfg.memory_mib = 384;
            vm_cfg.ready_timeout = Some(Duration::from_secs(300));
            vm_cfg.init_extra_args =
                vec![format!("--selftest-reflink-fsx-verify crash:{crash_seed:#x}:{crash_ops}")];

            let gofer_vm = GoferVm::start_external(vm_sock, cell_id, &vm_cfg).unwrap();
            gofer_vm.stop().unwrap();
        }

        // Boot 4: Cold read-only reopen verifying both `crash/` in-guest and Boot 1's mutated
        // `stress/` files through LISAFS + host FIEMAP bypass.
        {
            let mut vm_cfg = GoferVmConfig::new(kernel, lisafsd_bin);
            vm_cfg.initrd = initrd;
            vm_cfg.read_only = true;
            vm_cfg.memory_mib = 384;
            vm_cfg.ready_timeout = Some(Duration::from_secs(300));
            vm_cfg.init_extra_args =
                vec![format!("--selftest-reflink-fsx-verify crash:{crash_seed:#x}:{crash_ops}")];

            let gofer_vm = GoferVm::start_external(vm_sock, cell_id, &vm_cfg).unwrap();
            let backend = gofer_vm.rpc_backend();
            let backend_stats = Arc::clone(&backend);
            let sock_path = dir.path().join("reflink-stress-ro.sock");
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

            for rel in [
                "directed/chain_b.bin",
                "directed/chain_d.bin",
                "directed/range_src.bin",
                "directed/range_dst.bin",
                "directed/self_clone.bin",
                "directed/dedupe_src.bin",
                "directed/dedupe_t0.bin",
                "directed/dedupe_t1.bin",
                "directed/dedupe_t2.bin",
                "directed/unshare_clone.bin",
                "directed/falloc_twin.bin",
                "directed/frag_b.bin",
                "fsx/fsx_00.bin",
                "fsx/fsx_01.bin",
            ] {
                let want = &expected[rel];
                let full_rel = format!("stress/{rel}");
                let (mut fds, open_fd) =
                    lisafs_walk_path_open(&mut client, root_fd, &full_rel, libc::O_RDONLY as u32);
                let got = lisafs_read_all(&mut client, open_fd, want.len());
                assert_eq!(got, *want, "cold RO reopen mismatch for {full_rel}");
                fds.push(open_fd);
                lisafs_close_fds(&mut client, &fds);
            }

            drop(client);
            stop.store(true, Ordering::Release);
            srv.join().unwrap();
            let stats = backend_stats.last_fiemap_stats().expect("fiemap bypass enabled");
            eprintln!("gofer_vm_reflink_stress_e2e boot4 ro fiemap_stats={stats:?}");
            assert!(stats.pread_bypass_hits >= 14, "expected RO host bypass hits, got {stats:?}");
            gofer_vm.stop().unwrap();
        }

        // Finally dump the committed cell back from cladefsd and run `xfs_repair -n` to prove
        // on-disk XFS refcount/extent/inode metadata is 100% consistent.
        let verify_img = dir.path().join("reflink-stress-verify.xfs");
        dump_cell_to_sparse_file(vm_sock, cell_id, grown_size, &verify_img);
        let out = Command::new(xfs_repair).args(["-n"]).arg(&verify_img).output().unwrap();
        assert!(
            out.status.success(),
            "xfs_repair -n failed after unkernel reflink stress ({}):\nstdout={}\nstderr={}",
            out.status,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr),
        );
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
