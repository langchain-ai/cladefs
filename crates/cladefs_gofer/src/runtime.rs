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
use crate::fiemap_cache::{FiemapInterceptChannel, FiemapSessionState, FiemapStats};
use crate::transport::{RpcBackend, RpcChannel, RpcConnection};
use anyhow::{Context, Result, bail, ensure};
use cladefs_core::CellId;
use cladefs_lisafs_guest::DEFAULT_VSOCK_PORT;
use cladefs_lisafs_guest::wire::{
    Cursor, ErrorResp, MAX_ALLOWED_MESSAGE_SIZE, MID_ERROR, MID_INTERNAL_SHUTDOWN, Mid,
    SOCK_HEADER_LEN, SockHeader,
};
use std::io::{self, Read as _, Write as _};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};
use unkernel_host::{CpioBuilder, DaxDevice, UnkernelVm, VmConfig, VsockStream, concat_initrd};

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
            vm_cfg.cmdline = Some(format!(
                "console=hvc0 rdinit=/init -- --init-xfs /dev/kwdax0 --root /mnt/cell --vsock {} --shared-session{ro_flag}",
                cfg.vsock_port
            ));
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
                    next_generation: Arc::new(AtomicU64::new(1)),
                    dax_reader,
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

    /// Returns an [`RpcBackend`] that opens `AF_VSOCK` streams to `cladefs-lisafsd` inside this VM.
    pub fn rpc_backend(&self) -> Arc<VsockRpcBackend> {
        Arc::new(VsockRpcBackend {
            vm: Arc::clone(&self.vm),
            port: self.vsock_port,
            active_client: Arc::new(AtomicBool::new(false)),
            next_generation: Arc::clone(&self.next_generation),
            dax_reader: self.dax_reader.clone(),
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
}

impl Drop for VsockRpcConnection {
    fn drop(&mut self) {
        self.active_client.store(false, Ordering::Release);
    }
}

struct RawVsockRpcChannel {
    stream: VsockStream,
    tx_buf: Vec<u8>,
}

impl RpcChannel for RawVsockRpcChannel {
    fn call(&mut self, mid: Mid, payload: &[u8]) -> io::Result<(Mid, Vec<u8>)> {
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
        let fiemap = self.dax_reader.as_ref().map(|r| FiemapSessionState::new(Arc::clone(r)));
        if let Some(session) = &fiemap {
            *self.last_fiemap.lock().unwrap_or_else(|e| e.into_inner()) = Some(Arc::clone(session));
        }
        Ok(VsockRpcConnection {
            vm: Arc::clone(&self.vm),
            port: self.port,
            generation,
            active_client: Arc::clone(&self.active_client),
            fiemap,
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
        let raw = RawVsockRpcChannel { stream, tx_buf: Vec::with_capacity(4096) };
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
        MID_OPEN_CREATE_AT, MID_PREAD, MID_PWRITE, MID_WALK, MountResp, NO_GID, NO_UID,
        SOCK_HEADER_LEN, SockHeader, StatFs, WALK_SUCCESS, Writer,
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
        let status = Command::new(mkfs_xfs)
            .args(["-q", "-b", "size=4096", "-m", "crc=1,reflink=0"])
            .arg(&xfs_img)
            .status()
            .unwrap();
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
        let status = Command::new(mkfs_xfs)
            .args(["-q", "-b", "size=4096", "-m", "crc=1,reflink=0"])
            .arg(&xfs_img)
            .status()
            .unwrap();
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
}
