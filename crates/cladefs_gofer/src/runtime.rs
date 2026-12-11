// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! `unkernel` guest lifecycle for `cladefs-gofer` (board 16864): boots `UnkernelVm` over an
//! [`ExternalDaxDisk`] (connected to `cladefsd`'s tenant VM socket), mounts the XFS cell at
//! `/mnt/cell`, uploads and starts `cladefs-lisafsd --shared-session` over `AF_VSOCK`, and
//! provides a [`VsockRpcBackend`] for [`crate::transport`].

use crate::external_dax::{DaxHostReader, ExternalDaxDisk};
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
    pub wasm_cache: Option<PathBuf>,
    pub memory_mib: u64,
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
        let disk = ExternalDaxDisk::open(vm_socket, cell, cfg.read_only)?;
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
    let ro_flag = if read_only { " --read-only" } else { "" };
    let cmd = format!(
        "mkdir -p /mnt/cell && mount -t xfs -o {mount_opts} /dev/kwdax0 /mnt/cell && \
         (trap '' HUP; exec {guest_bin} --root /mnt/cell --vsock {vsock_port} --shared-session{ro_flag} </dev/null >/tmp/cladefs-lisafsd.log 2>&1) & echo $!"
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
