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
use cladefs_lisafs_guest::wire::{MAX_ALLOWED_MESSAGE_SIZE, Mid, SOCK_HEADER_LEN, SockHeader};
use std::io::{self, Read as _, Write as _};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use unkernel_host::{DaxDevice, UnkernelVm, VmConfig, VsockStream};

const START_TIMEOUT: Duration = Duration::from_secs(60);
const READY_TIMEOUT: Duration = Duration::from_secs(30);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Configuration for booting an XFS cell inside `unkernel` and running `cladefs-lisafsd`.
#[derive(Clone, Debug)]
pub struct GoferVmConfig {
    pub kernel: PathBuf,
    pub initrd: Option<PathBuf>,
    pub lisafsd_bin: PathBuf,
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
            memory_mib: 256,
            read_only: false,
            vsock_port: DEFAULT_VSOCK_PORT,
        }
    }
}

/// Running `unkernel` instance mounting an XFS cell and serving `cladefs-lisafsd` over `AF_VSOCK`.
pub struct GoferVm {
    vm: Arc<UnkernelVm>,
    guest_pid: u32,
    vsock_port: u32,
    read_only: bool,
    dax_reader: Option<Arc<dyn DaxHostReader>>,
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

        let kernel_bytes = std::fs::read(&cfg.kernel)
            .with_context(|| format!("reading unkernel wasm {}", cfg.kernel.display()))?;
        let initrd_bytes = match &cfg.initrd {
            Some(p) => Some(
                std::fs::read(p)
                    .with_context(|| format!("reading unkernel initrd {}", p.display()))?,
            ),
            None => None,
        };
        let bin_bytes = std::fs::read(&cfg.lisafsd_bin)
            .with_context(|| format!("reading cladefs-lisafsd {}", cfg.lisafsd_bin.display()))?;

        let mut vm_cfg = VmConfig::new(kernel_bytes);
        vm_cfg.initrd = initrd_bytes;
        vm_cfg.cmdline = Some("console=hvc0 rdinit=/init".to_owned());
        vm_cfg.memory_mib = cfg.memory_mib;
        vm_cfg.dax.push(disk);

        let vm = Arc::new(UnkernelVm::boot(vm_cfg).context("booting unkernel VM")?);
        match setup_guest(&vm, cfg.read_only, &bin_bytes, cfg.vsock_port) {
            Ok(guest_pid) => Ok(Self {
                vm,
                guest_pid,
                vsock_port: cfg.vsock_port,
                read_only: cfg.read_only,
                dax_reader,
            }),
            Err(err) => {
                // Returning the primary `setup_guest` error; best-effort VM teardown without commit.
                let _ = vm.stop(false);
                Err(err)
            }
        }
    }

    /// Returns an [`RpcBackend`] that opens `AF_VSOCK` streams to `cladefs-lisafsd` inside this VM.
    pub fn rpc_backend(&self) -> Arc<VsockRpcBackend> {
        Arc::new(VsockRpcBackend {
            vm: Arc::clone(&self.vm),
            port: self.vsock_port,
            active_client: Arc::new(AtomicBool::new(false)),
            next_generation: AtomicU64::new(1),
            dax_reader: self.dax_reader.clone(),
            last_fiemap: Mutex::new(None),
        })
    }

    /// Cleanly stops `cladefs-lisafsd`, syncs and unmounts `/mnt/cell`, and commits dirty DAX pages.
    /// Always tears down the VM and returns the first failure from drain/unmount or VM stop.
    pub fn stop(self) -> Result<()> {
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
            pid = self.guest_pid
        );
        let guest_res = exec_checked(
            &self.vm,
            "drain cladefs-lisafsd and umount /mnt/cell",
            "sh",
            &["-c", &script],
            None,
            Duration::from_secs(15),
        );
        let vm_res = self.vm.stop(!self.read_only).context("stopping unkernel VM");
        match (guest_res, vm_res) {
            (Err(err), _) => Err(err),
            (Ok(_), Err(err)) => Err(err),
            (Ok(_), Ok(_)) => Ok(()),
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
    next_generation: AtomicU64,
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

fn setup_guest(vm: &UnkernelVm, read_only: bool, bin_bytes: &[u8], vsock_port: u32) -> Result<u32> {
    let mount_opts = if read_only {
        "ro,norecovery,dax=always,noatime,nodev,nosuid"
    } else {
        "dax=always,noatime,nodev,nosuid"
    };
    exec_checked(
        vm,
        "mount cell xfs",
        "sh",
        &[
            "-c",
            &format!("mkdir -p /mnt/cell && mount -t xfs -o {mount_opts} /dev/kwdax0 /mnt/cell"),
        ],
        None,
        START_TIMEOUT,
    )?;

    let guest_bin = "/opt/cladefs-gofer/cladefs-lisafsd";
    let expected_len = bin_bytes.len();
    let out = exec_checked(
        vm,
        "install cladefs-lisafsd",
        "sh",
        &[
            "-c",
            &format!(
                "mkdir -p /opt/cladefs-gofer && cat > {guest_bin} && chmod 0755 {guest_bin} && wc -c < {guest_bin}"
            ),
        ],
        Some(bin_bytes),
        START_TIMEOUT,
    )?;
    let written: usize = out
        .stdout_lossy()
        .trim()
        .parse()
        .with_context(|| format!("invalid uploaded size {:?}", out.stdout_lossy()))?;
    ensure!(written == expected_len, "truncated upload: wrote {written}, expected {expected_len}");

    let ro_flag = if read_only { " --read-only" } else { "" };
    let cmd = format!(
        "(trap '' HUP; exec {guest_bin} --root /mnt/cell --vsock {vsock_port} --shared-session{ro_flag} </dev/null >/tmp/cladefs-lisafsd.log 2>&1) & echo $!"
    );
    let out = exec_checked(vm, "start cladefs-lisafsd", "sh", &["-c", &cmd], None, START_TIMEOUT)?;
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
                if let Ok(out) = vm.exec(
                    "sh",
                    &["-c", &format!("kill -0 {pid} 2>/dev/null && echo alive || echo dead")],
                    None,
                    Duration::from_secs(2),
                ) && out.stdout_lossy().trim() == "dead"
                {
                    let log = read_guest_log(vm, "/tmp/cladefs-lisafsd.log");
                    bail!("cladefs-lisafsd exited prematurely: {log}");
                }
                std::thread::sleep(Duration::from_millis(100));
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
        CreateCommon, Cursor, Inode, MID_FSYNC, MID_MOUNT, MID_OPEN_AT, MID_OPEN_CREATE_AT,
        MID_PREAD, MID_PWRITE, MID_WALK, MountResp, NO_GID, NO_UID, SOCK_HEADER_LEN, SockHeader,
        WALK_SUCCESS, Writer,
    };
    use cladefs_wire::{DaemonConnection, DaemonDevice};
    use std::os::fd::OwnedFd;
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::process::Command;
    use storage_device::DeviceHolder;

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

    fn resolve_unkernel_artifacts() -> Option<(PathBuf, Option<PathBuf>, PathBuf)> {
        let (kernel, initrd) = if let Ok(k) = std::env::var("UNKERNEL_KERNEL") {
            let p = PathBuf::from(k);
            if !p.exists() {
                return None;
            }
            let initrd =
                std::env::var("UNKERNEL_INITRD").ok().map(PathBuf::from).filter(|p| p.exists());
            (p, initrd)
        } else if let Ok(dir) = std::env::var("UNKERNEL_E2E_DIR") {
            let base = PathBuf::from(dir);
            let k = base.join("vmlinux");
            if !k.exists() {
                return None;
            }
            let initrd = base.join("base.cpio");
            (k, initrd.exists().then_some(initrd))
        } else {
            let k = ["gpl/unkernel/js/unkernel.wasm", "../../gpl/unkernel/js/unkernel.wasm"]
                .into_iter()
                .map(PathBuf::from)
                .find(|p| p.exists())?;
            (k, None)
        };

        let lisafsd = std::env::var("CLADEFS_LISAFSD_BIN")
            .ok()
            .map(PathBuf::from)
            .filter(|p| p.exists())
            .or_else(|| {
                [
                    "bazel-bin/crates/cladefs_lisafs_guest/cladefs-lisafsd",
                    "../../bazel-bin/crates/cladefs_lisafs_guest/cladefs-lisafsd",
                ]
                .into_iter()
                .map(PathBuf::from)
                .find(|p| p.exists())
            })?;
        Some((kernel, initrd, lisafsd))
    }

    /// End-to-end XFS persistence test through real `cladefsd` VM socket -> `ExternalDaxDisk` ->
    /// `GoferVm` (`unkernel` XFS + `cladefs-lisafsd` over `AF_VSOCK`) -> LISAFS host transport ->
    /// clean shutdown (`umount` + DAX commit + `BlockDevice::close`) -> read-only reopen.
    ///
    /// Runs whenever V8 is linked and `UNKERNEL_KERNEL` + `CLADEFS_LISAFSD_BIN` + `mkfs.xfs` are
    /// available (matching `unkernel_host::tests::boot_real_unkernel_exec_and_dax_roundtrip`).
    #[test]
    fn gofer_vm_external_dax_xfs_roundtrip_and_reopen_persistence() {
        if !v8_wasm::is_available() {
            return;
        }
        let Some((kernel, initrd, lisafsd_bin)) = resolve_unkernel_artifacts() else {
            eprintln!(
                "skipping GoferVm XFS E2E test: unkernel or cladefs-lisafsd binary not found"
            );
            return;
        };
        let mkfs_xfs = ["mkfs.xfs", "/sbin/mkfs.xfs", "/usr/sbin/mkfs.xfs"]
            .into_iter()
            .find(|bin| Command::new(bin).arg("-V").output().is_ok());
        let Some(mkfs_xfs) = mkfs_xfs else {
            eprintln!("skipping GoferVm XFS E2E test: mkfs.xfs not installed");
            return;
        };

        let dir = tempfile::tempdir().unwrap();
        // xfsprogs 6.x rejects filesystems smaller than 300 MB; the image is sparse so only
        // non-zero metadata chunks are written to the cell below.
        let disk_size: u64 = 320 * 1024 * 1024;
        let xfs_img = dir.path().join("cell.xfs");
        let f = std::fs::File::create(&xfs_img).unwrap();
        f.set_len(disk_size).unwrap();
        drop(f);
        let status = Command::new(mkfs_xfs)
            .args(["-q", "-b", "size=4096", "-m", "crc=1,reflink=0"])
            .arg(&xfs_img)
            .status()
            .unwrap();
        assert!(status.success(), "mkfs.xfs failed: {status}");

        let vm_sock = crate::test_vm_socket();

        // Seed the XFS image into a Kind::Disk cell via cladefsd's VM socket.
        let seed_conn = DaemonConnection::connect(vm_sock).unwrap();
        let seed_client = Arc::new(seed_conn.create_disk_cell(0, disk_size * 2).unwrap());
        let cell_id = CellId { tenant: seed_client.tenant(), id: seed_client.cell() };
        {
            let dev = DaemonDevice::new(Arc::clone(&seed_client)).unwrap();
            let blocks = BlockDevice::open(
                DeviceHolder::new(dev),
                block_device::Options { max_extent_blocks: 512 },
            )
            .unwrap();
            blocks.resize(disk_size).unwrap();
            let img_bytes = std::fs::read(&xfs_img).unwrap();
            let chunk = 2 * 1024 * 1024;
            for (i, part) in img_bytes.chunks(chunk).enumerate() {
                if part.iter().any(|&b| b != 0) {
                    blocks.write((i * chunk) as u64, part).unwrap();
                }
            }
            blocks.flush().unwrap();
            blocks.close().unwrap();
        }
        drop(seed_client);

        // 1. Boot RW GoferVm, write + fsync a file via LISAFS, and cleanly stop/unmount/commit.
        let mut vm_cfg = GoferVmConfig::new(kernel, lisafsd_bin);
        vm_cfg.initrd = initrd;
        vm_cfg.memory_mib = 256;
        {
            let gofer_vm = GoferVm::start_external(vm_sock, cell_id, &vm_cfg).unwrap();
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

            let mut w = Writer::new();
            CreateCommon { dir_fd: root_fd, uid: NO_UID, gid: NO_GID, mode: 0o644 }.encode(&mut w);
            w.u32(libc::O_RDWR as u32);
            w.sized_bytes(b"persisted.txt").unwrap();
            let (mid, body) = send_lisafs_sock(&mut client, MID_OPEN_CREATE_AT, w.as_slice());
            assert_eq!(mid, MID_OPEN_CREATE_AT);
            let mut c = Cursor::new(&body);
            let _inode = Inode::decode(&mut c).unwrap();
            let open_fd = c.u64().unwrap();

            let mut w = Writer::new();
            w.u64(0);
            w.u64(open_fd);
            w.u32(19);
            w.bytes(b"cladefs-xfs-persist");
            let (mid, _) = send_lisafs_sock(&mut client, MID_PWRITE, w.as_slice());
            assert_eq!(mid, MID_PWRITE);

            let mut w = Writer::new();
            w.fd_array(&[open_fd]).unwrap();
            let (mid, _) = send_lisafs_sock(&mut client, MID_FSYNC, w.as_slice());
            assert_eq!(mid, MID_FSYNC);

            drop(client);
            stop.store(true, Ordering::Release);
            srv.join().unwrap();
            gofer_vm.stop().unwrap();
        }

        // 2. Reopen read-only and confirm `persisted.txt` survived unmount + commit + close.
        vm_cfg.read_only = true;
        {
            let gofer_vm = GoferVm::start_external(vm_sock, cell_id, &vm_cfg).unwrap();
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
            w.string_array(&[b"persisted.txt"]).unwrap();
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

            let mut w = Writer::new();
            w.u64(0);
            w.u64(open_fd);
            w.u32(64);
            w.u32(0);
            let (mid, body) = send_lisafs_sock(&mut client, MID_PREAD, w.as_slice());
            assert_eq!(mid, MID_PREAD);
            let mut c = Cursor::new(&body);
            let n = c.u64().unwrap() as usize;
            assert_eq!(c.take(n).unwrap(), b"cladefs-xfs-persist");

            drop(client);
            stop.store(true, Ordering::Release);
            srv.join().unwrap();
            let stats = backend_stats.last_fiemap_stats().expect("fiemap bypass enabled");
            assert!(
                stats.pread_bypass_hits >= 1,
                "expected host FIEMAP direct-read bypass hit on real XFS cell, got {stats:?}"
            );
            gofer_vm.stop().unwrap();
        }
    }
}
