// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Jailed subprocess host for `unkernel`'s hardened `wasm2c` AOT kernel binary
//! (`unkernel-fs-hardened`).
//!
//! Runs one isolated OS process per mount with:
//! - `--blk-fd FD[:ro]`: pre-opened block image FD with host-enforced read-only (`-EROFS`)
//! - `--vsock-fd FD`: `AF_UNIX` `socketpair` carrying 4-byte LE length-prefixed virtio-vsock
//!   packets bridged directly into [`VsockHost`]
//! - `--initrd /dev/fd/N` (macOS) or `/proc/self/fd/N` (Linux): unlinked anonymous CPIO initramfs
//! - `--sandbox`: macOS Seatbelt default-deny / Linux `seccomp-bpf` strict syscall allowlist
//!
//! Every helper, `cladefs-unkernel-dax` too (board 17372), starts with an empty environment but
//! for [`HELPER_ENV`] (none of the daemon's bucket or KMS credentials), and on Linux with
//! `PR_SET_PDEATHSIG(SIGKILL)` set from a thread that lives as long as this process, so that no
//! helper outlives it, a livelocked guest included. A `cladefs-unkernel-dax` helper connects to
//! its VM socket itself (the daemon knows its peer by who connected: the helper's pid is what it
//! kills and waits on before slabs leave quarantine), and confines itself with [`crate::sandbox`]
//! before its guest boots.
//!
//! Keeping the `wasm2c`-transpiled Linux kernel in a standalone executable provides two-layer
//! defense-in-depth (Wasm64 memory-bounds + hardened kernel inside an OS-sandboxed process) while
//! preserving `gpl/README.md`'s process boundary between BSD-3-Clause host crates and GPL-2.0
//! guest kernel code.

#![deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]

use crate::vsock::{VSOCK_HEADER_SIZE, VsockAction, VsockHost, VsockStream};
use crate::wasi::ConsoleSink;
use crate::{ExitKind, ExitResult};
use anyhow::{Context, Result, anyhow, bail, ensure};
use std::collections::VecDeque;
// Real OS subprocess/helper binary file I/O (outside the simulation).
use std::fs::OpenOptions;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
// Real OS temporary initrd permissions (outside the simulation).
use std::os::unix::fs::OpenOptionsExt as _;
use std::os::unix::process::{CommandExt as _, ExitStatusExt as _};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

/// Maximum framed packet size accepted over `--vsock-fd` (matches `wasm2c-host.c`'s 256 KiB cap;
/// [`VsockHost::handle_raw_guest_packet`] additionally caps guest TX payloads at 64 KiB).
const MAX_VSOCK_FRAME_BYTES: usize = 256 * 1024;

/// Maximum buffered host -> helper framed bytes staged in the wire TX queue at once. Kept small
/// so [`VsockHost`]'s own bounded `to_guest` queue continues to apply backpressure to host
/// producers without ever popping and dropping packets when the socketpair is full.
const MAX_PENDING_WIRE_BYTES: usize = 256 * 1024;

/// Maximum disks supported by `wasm2c-host.c` (`KW_W2C_MAX_DISKS`).
const MAX_W2C_DISKS: usize = 16;

/// How long [`W2cProcessVm::stop`] waits after `SIGTERM` before escalating to `SIGKILL`.
const SIGTERM_EXIT_WAIT: Duration = Duration::from_secs(2);

/// Monotonic counter for unique temporary initrd names before immediate unlink.
// Process-wide unique temp filename suffix; never holds per-host or simulation state.
static INITRD_SEQ: AtomicU64 = AtomicU64::new(1);

/// The only variables of this process's environment a helper is given: diagnostics, never a
/// credential (the daemon's `AWS_SECRET_ACCESS_KEY`, `CLADEFSD_BUCKET_*`, KMS settings).
pub const HELPER_ENV: &[&str] = &[
    "RUST_BACKTRACE",
    "RUST_LIB_BACKTRACE",
    "ASAN_OPTIONS",
    "LSAN_OPTIONS",
    "MSAN_OPTIONS",
    "TSAN_OPTIONS",
    "UBSAN_OPTIONS",
];

/// Controls whether a helper process confines itself with its OS sandbox: `--sandbox` for
/// `unkernel-fs-hardened`, and for `cladefs-unkernel-dax` unless `--no-sandbox`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SandboxMode {
    /// Sandbox unless the parent process is already inside a macOS App Sandbox (where macOS
    /// forbids nested `sandbox_init` with `EPERM`, and the spawned child already inherits the
    /// parent's kernel-enforced App Sandbox).
    #[default]
    Auto,
    /// Always sandbox (the helper fails hard if OS sandboxing cannot be applied).
    Required,
    /// No sandbox (for debugging only).
    Disabled,
}

impl SandboxMode {
    /// Whether the helper is to sandbox itself.
    pub fn enabled(self) -> bool {
        match self {
            Self::Required => true,
            Self::Disabled => false,
            Self::Auto => !is_process_already_sandboxed(),
        }
    }
}

/// Pre-opened block image descriptor attached to the `wasm2c` helper as `/dev/wda..wdp`.
pub struct W2cDiskSpec {
    pub fd: OwnedFd,
    pub read_only: bool,
}

impl W2cDiskSpec {
    /// Duplicates an existing open file descriptor for passing to `--blk-fd`.
    pub fn dup_from(fd: BorrowedFd<'_>, read_only: bool) -> io::Result<Self> {
        let dup = dup_cloexec(fd.as_raw_fd())?;
        Ok(Self { fd: dup, read_only })
    }
}

/// What a `cladefs-unkernel-dax` helper's DAX disk is.
pub enum W2cDaxBacking {
    /// Cell `cell` (`TENANT/ID`, `--cell`) of `cladefsd`'s per-export / tenant VM Unix socket at
    /// `socket` (`--vm-socket`), which the helper connects to itself before it confines itself:
    /// the daemon's `SO_PEERCRED` / `SO_PEERPIDFD` must name the helper, whose mappings of the
    /// daemon's slabs it waits out.
    VmSocket { socket: PathBuf, cell: String },
    /// A local disk image (tests without `cladefsd`), opened read-only by this process and
    /// handed over as a descriptor (`--disk-fd`).
    DiskFile(PathBuf),
}

/// Configuration for spawning the standalone GPL-2.0 zero-copy `kwdax` subprocess
/// (`cladefs-unkernel-dax`).
pub struct W2cDaxProcessConfig {
    /// Path to the standalone GPL-2.0 `cladefs-unkernel-dax` executable.
    pub binary_path: PathBuf,
    /// The helper's DAX disk.
    pub backing: W2cDaxBacking,
    /// Mount/open the DAX disk read-only (`--read-only`).
    pub read_only: bool,
    /// Backing `cladefsd` VM socket opens an immutable `ReadOnlyCell` (e.g. pinned version export,
    /// `--read-only-cell`), which requires `copying = false` on `Request::Window`. Live writable
    /// cells mounted `--read-only` keep `read_only_cell = false`.
    pub read_only_cell: bool,
    /// Optional runtime CPIO initramfs bytes (passed via an unlinked FD `--initrd-fd`).
    pub initrd: Option<Vec<u8>>,
    /// Optional Linux kernel command line override (`--cmdline`).
    pub cmdline: Option<String>,
    /// Guest RAM in MiB (`--mem`, default 256, minimum 64).
    pub memory_mib: u64,
    /// Private DAX page reclaim cap in MiB (`--dax-private-mib`, 0 disables reclaim).
    pub dax_private_mib: u64,
    /// Enable `AF_VSOCK` framed packet transport over `--vsock-fd` (default `true`).
    pub vsock: bool,
    /// Optional pre-opened child end of an `AF_UNIX` socketpair passed as `--dax-read-fd FD` for
    /// out-of-process `FIEMAP` direct-read bypass and DAX stats queries (`cladefs-gofer`).
    pub dax_read_fd: Option<OwnedFd>,
    /// Optional guest console output sink (the helper's stdout, and its stderr too unless
    /// `diagnostics_sink` takes it).
    pub console_sink: Option<ConsoleSink>,
    /// Optional sink of the helper's own messages (its stderr), on a pipe of its own: what no
    /// guest can write, unlike its console, nor cut into a line of its own.
    pub diagnostics_sink: Option<ConsoleSink>,
    /// Whether the helper confines itself with [`crate::sandbox`] before its guest boots
    /// (`--no-sandbox` when not): required unless a test's host forbids seccomp.
    pub sandbox: SandboxMode,
}

impl W2cDaxProcessConfig {
    pub fn for_vm_socket(binary_path: PathBuf, vm_socket: PathBuf, cell: String) -> Self {
        Self::new(binary_path, W2cDaxBacking::VmSocket { socket: vm_socket, cell })
    }

    pub fn for_disk_file(binary_path: PathBuf, disk_file: PathBuf) -> Self {
        Self::new(binary_path, W2cDaxBacking::DiskFile(disk_file))
    }

    fn new(binary_path: PathBuf, backing: W2cDaxBacking) -> Self {
        Self {
            binary_path,
            backing,
            read_only: false,
            read_only_cell: false,
            initrd: None,
            cmdline: None,
            memory_mib: 256,
            dax_private_mib: 64,
            vsock: true,
            dax_read_fd: None,
            console_sink: None,
            diagnostics_sink: None,
            sandbox: SandboxMode::Required,
        }
    }
}

/// Configuration for spawning a hardened `wasm2c` AOT `unkernel` subprocess.
pub struct W2cProcessConfig {
    /// Path to the standalone `wasm2c` Mach-O / ELF executable (e.g. `unkernel-fs-hardened`).
    pub binary_path: PathBuf,
    /// Optional CPIO initramfs bytes (passed via an unlinked anonymous FD).
    pub initrd: Option<Vec<u8>>,
    /// Optional Linux kernel command line (`--cmdline`).
    pub cmdline: Option<String>,
    /// Linear memory size in MiB (default: 128, minimum: 64).
    pub memory_mib: u64,
    /// Attached block devices (`/dev/wda`, `/dev/wdb`, ...).
    pub disks: Vec<W2cDiskSpec>,
    /// Enable `AF_VSOCK` (`--vsock-fd`). Defaults to `true`.
    pub vsock: bool,
    /// OS-level sandbox policy for the helper process.
    pub sandbox: SandboxMode,
    /// Optional callback receiving guest console output (stdout + stderr).
    pub console_sink: Option<ConsoleSink>,
}

impl W2cProcessConfig {
    pub fn new(binary_path: PathBuf) -> Self {
        Self {
            binary_path,
            initrd: None,
            cmdline: None,
            memory_mib: 128,
            disks: Vec::new(),
            vsock: true,
            sandbox: SandboxMode::Auto,
            console_sink: None,
        }
    }
}

/// Returns `true` if the first 4 bytes look like a native Mach-O or ELF executable (as opposed to
/// a `\0asm` WebAssembly module).
pub fn is_native_executable_magic(head: &[u8]) -> bool {
    let Some(magic) = head.get(..4) else {
        return false;
    };
    matches!(
        magic,
        // ELF (\x7fELF)
        [0x7f, b'E', b'L', b'F']
        // Mach-O 64-bit / 32-bit (LE and BE) and universal/fat binaries
        | [0xcf, 0xfa, 0xed, 0xfe]
        | [0xfe, 0xed, 0xfa, 0xcf]
        | [0xce, 0xfa, 0xed, 0xfe]
        | [0xfe, 0xed, 0xfa, 0xce]
        | [0xca, 0xfe, 0xba, 0xbe]
        | [0xbe, 0xba, 0xfe, 0xca]
    )
}

/// Probes the first 4 bytes of `path` to determine whether it is a native `wasm2c` binary.
pub fn is_native_w2c_binary(path: &Path) -> io::Result<bool> {
    // Probes real executable binary on host filesystem (outside the simulation).
    let mut f = std::fs::File::open(path)?;
    let mut head = [0u8; 4];
    let n = f.read(&mut head)?;
    Ok(n == 4 && is_native_executable_magic(&head))
}

/// Returns `true` when the current process is already confined by a macOS Seatbelt / App Sandbox.
pub fn is_process_already_sandboxed() -> bool {
    #[cfg(target_os = "macos")]
    {
        unsafe extern "C" {
            fn sandbox_check(
                pid: libc::pid_t,
                operation: *const libc::c_char,
                filter: libc::c_int,
                ...
            ) -> libc::c_int;
        }
        // SAFETY: `sandbox_check(getpid(), NULL, 0)` queries whether the calling process is
        // currently sandboxed without dereferencing any operation string.
        let rc = unsafe { sandbox_check(libc::getpid(), std::ptr::null(), 0) };
        rc > 0
    }
    #[cfg(not(target_os = "macos"))]
    {
        false
    }
}

fn dup_cloexec(fd: RawFd) -> io::Result<OwnedFd> {
    // SAFETY: `F_DUPFD_CLOEXEC` duplicates an open descriptor >= 3 with `FD_CLOEXEC` set.
    let new_fd = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 3) };
    if new_fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `new_fd` was freshly allocated by `fcntl` and is exclusively owned here.
    Ok(unsafe { OwnedFd::from_raw_fd(new_fd) })
}

pub(crate) fn set_nonblocking(fd: RawFd) -> io::Result<()> {
    // SAFETY: `F_GETFL`/`F_SETFL` on a valid open FD.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL, 0) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    let rc = unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub(crate) fn disable_sigpipe(fd: RawFd) -> io::Result<()> {
    #[cfg(target_os = "macos")]
    {
        let on: libc::c_int = 1;
        // SAFETY: `SO_NOSIGPIPE` takes a `c_int` option value on a valid socket FD.
        let rc = unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_NOSIGPIPE,
                std::ptr::from_ref(&on).cast(),
                std::mem::size_of_val(&on) as libc::socklen_t,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = fd;
    }
    Ok(())
}

/// Sends bytes on an `AF_UNIX` stream socket without raising `SIGPIPE` when the peer has exited
/// (crucial when loaded as `libcladefs_fskit.dylib` inside Swift's FSKit host where `SIGPIPE`
/// retains its default fatal disposition).
pub(crate) fn send_nosigpipe(fd: RawFd, buf: &[u8]) -> isize {
    #[cfg(target_os = "linux")]
    let flags: libc::c_int = libc::MSG_NOSIGNAL;
    #[cfg(not(target_os = "linux"))]
    let flags: libc::c_int = 0;
    // SAFETY: `buf` is valid for `buf.len()` bytes; `fd` is an open socketpair descriptor
    // configured with `SO_NOSIGPIPE` on macOS or passed `MSG_NOSIGNAL` on Linux.
    unsafe { libc::send(fd, buf.as_ptr().cast(), buf.len(), flags) }
}

fn create_cloexec_pipe() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [-1i32; 2];
    #[cfg(target_os = "linux")]
    let rc = {
        // SAFETY: `fds` is a valid 2-element `c_int` array; `O_CLOEXEC` prevents races with
        // concurrent `fork`/`exec` on other threads.
        unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) }
    };
    #[cfg(not(target_os = "linux"))]
    let rc = {
        // SAFETY: `fds` is a valid 2-element `c_int` array.
        unsafe { libc::pipe(fds.as_mut_ptr()) }
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: Both descriptors were just created by `pipe`/`pipe2`.
    let r = unsafe { OwnedFd::from_raw_fd(fds[0]) };
    let w = unsafe { OwnedFd::from_raw_fd(fds[1]) };
    #[cfg(not(target_os = "linux"))]
    for fd in [r.as_raw_fd(), w.as_raw_fd()] {
        // SAFETY: Setting `FD_CLOEXEC` on newly created pipe FDs.
        if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok((r, w))
}

fn create_vsock_socketpair() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [-1i32; 2];
    #[cfg(target_os = "linux")]
    let sock_type = libc::SOCK_STREAM | libc::SOCK_CLOEXEC;
    #[cfg(not(target_os = "linux"))]
    let sock_type = libc::SOCK_STREAM;
    // SAFETY: `fds` is a valid 2-element `c_int` array.
    if unsafe { libc::socketpair(libc::AF_UNIX, sock_type, 0, fds.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: Both descriptors were freshly created by `socketpair`.
    let host = unsafe { OwnedFd::from_raw_fd(fds[0]) };
    let guest = unsafe { OwnedFd::from_raw_fd(fds[1]) };
    let sockbuf: libc::c_int = 256 * 1024;
    for fd in [host.as_raw_fd(), guest.as_raw_fd()] {
        #[cfg(not(target_os = "linux"))]
        {
            // SAFETY: Setting `FD_CLOEXEC` on newly created socketpair FDs.
            if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } != 0 {
                return Err(io::Error::last_os_error());
            }
        }
        disable_sigpipe(fd)?;
        // Best-effort socket buffer hint (macOS defaults AF_UNIX buffers to 8 KiB); kernel caps
        // are non-fatal and must not abort startup.
        for opt in [libc::SO_SNDBUF, libc::SO_RCVBUF] {
            // SAFETY: Valid fd and `c_int` option value.
            let _ = unsafe {
                libc::setsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    opt,
                    (&raw const sockbuf).cast(),
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                )
            };
        }
    }
    Ok((host, guest))
}

/// Writes `bytes` into a freshly created, immediately unlinked `0600` file, rewound to offset 0,
/// so the child can read it through `/dev/fd/N` (macOS) or `/proc/self/fd/N` (Linux) with zero
/// leftover files on disk even after `SIGKILL`.
fn create_unlinked_initrd_fd(bytes: &[u8]) -> Result<OwnedFd> {
    let dir = std::env::temp_dir();
    let pid = std::process::id();
    for _ in 0..32 {
        let seq = INITRD_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = dir.join(format!(".cladefs-w2c-initrd-{pid}-{seq}.cpio"));
        match OpenOptions::new().read(true).write(true).create_new(true).mode(0o600).open(&path) {
            Ok(mut file) => {
                // Immediately unlink before writing bytes so crash/kill never leaks a temp file
                // (outside the simulation).
                let _ = std::fs::remove_file(&path);
                file.write_all(bytes).context("writing temporary initrd")?;
                file.seek(SeekFrom::Start(0)).context("rewinding temporary initrd")?;
                return Ok(file.into());
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(e).with_context(|| format!("creating temp initrd {}", path.display()));
            }
        }
    }
    bail!("exhausted unique names creating anonymous initrd file")
}

fn fd_path_for_child(fd: RawFd) -> String {
    #[cfg(target_os = "linux")]
    {
        format!("/proc/self/fd/{fd}")
    }
    #[cfg(not(target_os = "linux"))]
    {
        format!("/dev/fd/{fd}")
    }
}

/// Non-blocking, trust-boundary-checked decoder for `wasm2c-host.c`'s framed `--vsock-fd` wire:
/// `[u32 LE total_len][total_len bytes]` where `44 <= total_len <= MAX_VSOCK_FRAME_BYTES`.
pub struct FramedPacketReader {
    len_buf: [u8; 4],
    len_filled: usize,
    payload: Vec<u8>,
    payload_filled: usize,
    expected_len: Option<usize>,
}

impl Default for FramedPacketReader {
    fn default() -> Self {
        Self::new()
    }
}

impl FramedPacketReader {
    pub fn new() -> Self {
        Self {
            len_buf: [0u8; 4],
            len_filled: 0,
            payload: Vec::new(),
            payload_filled: 0,
            expected_len: None,
        }
    }

    /// Consumes bytes from `src`, pushing each complete validated frame into `out`.
    /// Rejects frames shorter than [`VSOCK_HEADER_SIZE`] or longer than [`MAX_VSOCK_FRAME_BYTES`].
    pub fn feed(&mut self, mut src: &[u8], out: &mut Vec<Vec<u8>>) -> io::Result<()> {
        while !src.is_empty() {
            match self.expected_len {
                None => {
                    let need = self.len_buf.len().saturating_sub(self.len_filled);
                    let take = need.min(src.len());
                    let Some(dst_slice) =
                        self.len_buf.get_mut(self.len_filled..self.len_filled.saturating_add(take))
                    else {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "frame length buffer index out of bounds",
                        ));
                    };
                    let Some((head, tail)) = src.split_at_checked(take) else {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "frame length split failed",
                        ));
                    };
                    dst_slice.copy_from_slice(head);
                    self.len_filled = self.len_filled.saturating_add(take);
                    src = tail;
                    if self.len_filled == 4 {
                        let total_u32 = u32::from_le_bytes(self.len_buf);
                        let total = usize::try_from(total_u32).map_err(|_| {
                            io::Error::new(io::ErrorKind::InvalidData, "vsock frame len overflow")
                        })?;
                        if !(VSOCK_HEADER_SIZE..=MAX_VSOCK_FRAME_BYTES).contains(&total) {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!(
                                    "invalid vsock frame length {total} (expected {VSOCK_HEADER_SIZE}..={MAX_VSOCK_FRAME_BYTES})"
                                ),
                            ));
                        }
                        self.payload = vec![0u8; total];
                        self.payload_filled = 0;
                        self.expected_len = Some(total);
                    }
                }
                Some(total) => {
                    let need = total.saturating_sub(self.payload_filled);
                    let take = need.min(src.len());
                    let Some(dst_slice) = self
                        .payload
                        .get_mut(self.payload_filled..self.payload_filled.saturating_add(take))
                    else {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "frame payload buffer index out of bounds",
                        ));
                    };
                    let Some((head, tail)) = src.split_at_checked(take) else {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "frame payload split failed",
                        ));
                    };
                    dst_slice.copy_from_slice(head);
                    self.payload_filled = self.payload_filled.saturating_add(take);
                    src = tail;
                    if self.payload_filled == total {
                        let frame = std::mem::take(&mut self.payload);
                        self.len_filled = 0;
                        self.payload_filled = 0;
                        self.expected_len = None;
                        out.push(frame);
                    }
                }
            }
        }
        Ok(())
    }
}

/// Encodes a virtio-vsock packet (`44-byte header + payload`) with `wasm2c-host.c`'s 4-byte LE
/// length prefix.
pub(crate) fn encode_framed_packet(pkt: &[u8]) -> Option<Vec<u8>> {
    if !(VSOCK_HEADER_SIZE..=MAX_VSOCK_FRAME_BYTES).contains(&pkt.len()) {
        return None;
    }
    // `pkt.len()` was just bounded by `MAX_VSOCK_FRAME_BYTES <= u32::MAX`.
    let len_u32 = u32::try_from(pkt.len()).ok()?;
    let mut out = Vec::with_capacity(4usize.saturating_add(pkt.len()));
    out.extend_from_slice(&len_u32.to_le_bytes());
    out.extend_from_slice(pkt);
    Some(out)
}

enum BridgeCmd {
    Connect { port: u32, timeout: Duration, reply: mpsc::Sender<io::Result<VsockStream>> },
    Action(VsockAction),
    Stop,
}

struct CmdQueue {
    wake_wr: OwnedFd,
    state: Mutex<CmdQueueState>,
}

struct CmdQueueState {
    cmds: VecDeque<BridgeCmd>,
    closed: bool,
}

impl CmdQueue {
    fn new(wake_wr: OwnedFd) -> Arc<Self> {
        Arc::new(Self {
            wake_wr,
            state: Mutex::new(CmdQueueState { cmds: VecDeque::new(), closed: false }),
        })
    }

    fn push(&self, cmd: BridgeCmd) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if st.closed {
            drop(cmd);
            return;
        }
        st.cmds.push_back(cmd);
        drop(st);
        self.signal_wake();
    }

    fn drain(&self, out: &mut Vec<BridgeCmd>) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        out.extend(st.cmds.drain(..));
    }

    fn close(&self) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.closed = true;
        st.cmds.clear();
        drop(st);
        self.signal_wake();
    }

    fn signal_wake(&self) {
        let b = [1u8; 1];
        // Best-effort non-blocking wakeup on the socketpair (EAGAIN => already woken, EPIPE =>
        // bridge already exited); `send_nosigpipe` ensures SIGPIPE is never raised.
        let _ = send_nosigpipe(self.wake_wr.as_raw_fd(), &b);
    }
}

fn drain_wake_pipe(fd: RawFd) {
    let mut buf = [0u8; 64];
    loop {
        // SAFETY: Reading from our non-blocking wake pipe into a stack buffer.
        let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
        if n <= 0 {
            break;
        }
    }
}

/// Safe host -> guest packet cap (header + payload) for `kwvsock`'s order-3 linear skb receive
/// buffer (`SKB_WITH_OVERHEAD(PAGE_SIZE << PAGE_ALLOC_COSTLY_ORDER)` ~= 32,448 bytes on 4 KiB
/// pages). Because `--vsock-fd` carries framed virtio-vsock packets rather than the guest's
/// `wasm_driver_vsock_init(cid, rx_max)` hypercall, the host bridge initializes `VsockHost` to
/// this cap so host -> guest packets never exceed `KWVSOCK_RX_MAX`.
const KWVSOCK_SAFE_RX_MAX: u32 = 31 * 1024;

fn run_vsock_bridge(
    vsock_fd: OwnedFd,
    wake_rd: OwnedFd,
    queue: Arc<CmdQueue>,
    exit_shared: Arc<ExitMonitor>,
) {
    let notify_queue = Arc::clone(&queue);
    let mut host = VsockHost::new(
        true,
        Arc::new(move |action| {
            notify_queue.push(BridgeCmd::Action(action));
        }),
    );
    // Return value only signals whether an immediate IRQ is needed; this bridge flushes below.
    let _ = host.driver_init(3, KWVSOCK_SAFE_RX_MAX);

    let mut reader = FramedPacketReader::new();
    let mut frames: Vec<Vec<u8>> = Vec::new();
    let mut cmds: Vec<BridgeCmd> = Vec::new();
    let mut tx_queue: VecDeque<Vec<u8>> = VecDeque::new();
    let mut tx_bytes: usize = 0;
    let mut tx_offset: usize = 0;
    let mut read_buf = [0u8; 64 * 1024];

    let vsock_raw = vsock_fd.as_raw_fd();
    let wake_raw = wake_rd.as_raw_fd();
    let mut stopped = false;

    while !stopped {
        // 1. Drain commands from host threads.
        cmds.clear();
        queue.drain(&mut cmds);
        for cmd in cmds.drain(..) {
            match cmd {
                BridgeCmd::Connect { port, timeout, reply } => {
                    // Boolean return only indicates whether new TX packets were queued; drained below.
                    let _ = host.start_connect(port, timeout, reply);
                }
                BridgeCmd::Action(action) => {
                    // Boolean return only indicates whether new TX packets were queued; drained below.
                    let _ = host.handle_action(action);
                }
                BridgeCmd::Stop => {
                    stopped = true;
                    break;
                }
            }
        }
        if stopped {
            break;
        }

        // 2. Poll VsockHost timers.
        let now = Instant::now();
        let (_, next_deadline) = host.poll_timers(now);

        // 3. Stage host -> guest packets into the framed wire TX queue only when they fit,
        // leaving excess packets in `host`'s bounded `to_guest` queue so backpressure propagates
        // cleanly without ever popping and dropping packets.
        while let Some(next_pkt) = host.peek_to_guest_packet() {
            let framed_len = 4usize.saturating_add(next_pkt.len());
            if !tx_queue.is_empty() && tx_bytes.saturating_add(framed_len) > MAX_PENDING_WIRE_BYTES
            {
                break;
            }
            let Some(pkt) = host.pop_to_guest_packet() else {
                break;
            };
            if let Some(framed) = encode_framed_packet(&pkt) {
                tx_bytes = tx_bytes.saturating_add(framed.len());
                tx_queue.push_back(framed);
            } else {
                log::error!(
                    "unkernel_host(w2c): refusing out-of-range host vsock packet (len={})",
                    pkt.len()
                );
                stopped = true;
                break;
            }
        }
        if stopped {
            break;
        }

        // 4. Flush as much TX as the non-blocking socketpair accepts right now.
        if !flush_tx_queue(vsock_raw, &mut tx_queue, &mut tx_offset, &mut tx_bytes) {
            break;
        }
        // If flushing freed enough wire space for the next queued packet, immediately loop to
        // stage and push it before blocking in `poll`.
        if let Some(next_pkt) = host.peek_to_guest_packet() {
            let next_framed = 4usize.saturating_add(next_pkt.len());
            if tx_queue.is_empty() || tx_bytes.saturating_add(next_framed) <= MAX_PENDING_WIRE_BYTES
            {
                continue;
            }
        }

        // 5. Wait for readable guest packets, writable socket space, wake commands, or timers.
        let vsock_events =
            if tx_queue.is_empty() { libc::POLLIN } else { libc::POLLIN | libc::POLLOUT };
        let mut pfds = [
            libc::pollfd { fd: vsock_raw, events: vsock_events, revents: 0 },
            libc::pollfd { fd: wake_raw, events: libc::POLLIN, revents: 0 },
        ];
        let timeout_ms: libc::c_int = match next_deadline {
            Some(dl) => {
                let dur = dl.saturating_duration_since(Instant::now());
                let ms = dur.as_millis().min(5_000);
                i32::try_from(ms).unwrap_or(5_000).max(1)
            }
            None => 1_000,
        };

        // SAFETY: `pfds` is a valid 2-entry `pollfd` array.
        let rc = unsafe { libc::poll(pfds.as_mut_ptr(), 2, timeout_ms) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            log::warn!("unkernel_host(w2c): poll on vsock-fd failed: {err}");
            break;
        }

        if (pfds[1].revents & libc::POLLIN) != 0 {
            drain_wake_pipe(wake_raw);
        }

        if (pfds[0].revents & libc::POLLOUT) != 0 {
            if !flush_tx_queue(vsock_raw, &mut tx_queue, &mut tx_offset, &mut tx_bytes) {
                break;
            }
        }

        if (pfds[0].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR)) != 0 {
            let mut eof_or_err = false;
            loop {
                // SAFETY: Reading from our non-blocking vsock socketpair into a stack buffer.
                let n =
                    unsafe { libc::read(vsock_raw, read_buf.as_mut_ptr().cast(), read_buf.len()) };
                if n > 0 {
                    let Ok(got) = usize::try_from(n) else {
                        eof_or_err = true;
                        break;
                    };
                    let Some(chunk) = read_buf.get(..got) else {
                        eof_or_err = true;
                        break;
                    };
                    frames.clear();
                    if let Err(err) = reader.feed(chunk, &mut frames) {
                        log::error!("unkernel_host(w2c): invalid vsock frame from guest: {err}");
                        eof_or_err = true;
                        break;
                    }
                    for frame in frames.drain(..) {
                        if let Some((hdr, payload)) = frame.split_at_checked(VSOCK_HEADER_SIZE) {
                            let (rc, _) = host.handle_raw_guest_packet(hdr, payload);
                            if rc != 0 {
                                log::warn!(
                                    "unkernel_host(w2c): rejected malformed guest vsock packet (rc={rc})"
                                );
                            }
                        }
                    }
                } else if n == 0 {
                    eof_or_err = true;
                    break;
                } else {
                    let err = io::Error::last_os_error();
                    if err.kind() == io::ErrorKind::WouldBlock {
                        break;
                    }
                    if err.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    eof_or_err = true;
                    break;
                }
            }
            if eof_or_err {
                break;
            }
        }

        if exit_shared.get().is_some() && tx_queue.is_empty() {
            // Helper process exited; drain any remaining socket data above before exiting loop.
            if (pfds[0].revents & libc::POLLIN) == 0 {
                break;
            }
        }
    }

    queue.close();
    host.abort_all();
    drop(vsock_fd);
}

fn flush_tx_queue(
    fd: RawFd,
    tx_queue: &mut VecDeque<Vec<u8>>,
    tx_offset: &mut usize,
    tx_bytes: &mut usize,
) -> bool {
    while let Some(front) = tx_queue.front() {
        let Some(slice) = front.get(*tx_offset..) else {
            tx_queue.pop_front();
            *tx_offset = 0;
            continue;
        };
        if slice.is_empty() {
            if let Some(done) = tx_queue.pop_front() {
                *tx_bytes = tx_bytes.saturating_sub(done.len());
            }
            *tx_offset = 0;
            continue;
        }
        let n = send_nosigpipe(fd, slice);
        if n > 0 {
            let Ok(written) = usize::try_from(n) else {
                return false;
            };
            *tx_offset = tx_offset.saturating_add(written);
            if *tx_offset >= front.len() {
                if let Some(done) = tx_queue.pop_front() {
                    *tx_bytes = tx_bytes.saturating_sub(done.len());
                }
                *tx_offset = 0;
            }
        } else if n == 0 {
            return false;
        } else {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::WouldBlock {
                return true;
            }
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return false;
        }
    }
    true
}

struct ExitMonitorState {
    exit: Option<ExitResult>,
    /// Set under the mutex after `waitid(WEXITED | WNOWAIT)` observes child exit and BEFORE
    /// `child.wait()` reaps the PID, preventing [`ExitMonitor::signal_if_alive`] from ever
    /// calling `kill(pid, ...)` on a reaped or recycled PID.
    reaping: bool,
}

struct ExitMonitor {
    state: Mutex<ExitMonitorState>,
    cv: Condvar,
}

impl ExitMonitor {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(ExitMonitorState { exit: None, reaping: false }),
            cv: Condvar::new(),
        })
    }

    fn get(&self) -> Option<ExitResult> {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).exit.clone()
    }

    fn begin_reap(&self) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.reaping = true;
    }

    /// Sends `sig` to `pid` only while the child is guaranteed un-reaped (holding the same mutex
    /// that [`Self::begin_reap`] acquires before `child.wait()` releases the PID).
    fn signal_if_alive(&self, pid: libc::pid_t, sig: libc::c_int) -> bool {
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if pid <= 0 || guard.reaping || guard.exit.is_some() {
            return false;
        }
        // SAFETY: `pid` is our un-reaped child process (`pid > 0`); `reap_child` cannot call
        // `waitpid` until it acquires `self.state` and sets `reaping = true`.
        let _ = unsafe { libc::kill(pid, sig) };
        true
    }

    fn set(&self, res: ExitResult) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.reaping = true;
        if guard.exit.is_none() {
            guard.exit = Some(res);
            self.cv.notify_all();
        }
    }

    fn wait_timeout(&self, dur: Duration) -> Option<ExitResult> {
        let Some(deadline) = Instant::now().checked_add(dur) else {
            return self.get();
        };
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        while guard.exit.is_none() {
            let now = Instant::now();
            if now >= deadline {
                return None;
            }
            let (next, _) = self
                .cv
                .wait_timeout(guard, deadline.saturating_duration_since(now))
                .unwrap_or_else(|e| e.into_inner());
            guard = next;
        }
        guard.exit.clone()
    }
}

fn exit_result_from_status(status: ExitStatus) -> ExitResult {
    if let Some(code) = status.code() {
        let code_u32 = u32::try_from(code).unwrap_or(255);
        match code {
            0 => ExitResult { code: 0, kind: ExitKind::Halt, reason: "guest exited 0".into() },
            254 => ExitResult {
                code: 254,
                kind: ExitKind::Trap,
                reason: "wasm2c guest trapped (exit 254)".into(),
            },
            _ => ExitResult {
                code: code_u32,
                kind: ExitKind::Panic,
                reason: format!("wasm2c helper exited with status {code}"),
            },
        }
    } else if let Some(sig) = status.signal() {
        ExitResult {
            code: 128u32.saturating_add(u32::try_from(sig).unwrap_or(0)),
            kind: ExitKind::Fatal,
            reason: format!("wasm2c helper terminated by signal {sig}"),
        }
    } else {
        ExitResult {
            code: 255,
            kind: ExitKind::Fatal,
            reason: "wasm2c helper terminated abnormally".into(),
        }
    }
}

/// Handle to a running hardened `wasm2c` AOT `unkernel` subprocess (`unkernel-fs-hardened`).
pub struct W2cProcessVm {
    pid: libc::pid_t,
    sandboxed: bool,
    vsock_queue: Option<Arc<CmdQueue>>,
    exit_monitor: Arc<ExitMonitor>,
    vsock_thread: Mutex<Option<JoinHandle<()>>>,
    output_threads: Mutex<Vec<JoinHandle<()>>>,
    reaper_thread: Mutex<Option<JoinHandle<()>>>,
}

impl W2cProcessVm {
    /// Spawns a hardened `wasm2c` helper process over the configured block FDs and vsock pipe.
    pub fn boot(config: W2cProcessConfig) -> Result<Self> {
        ensure!(
            config.disks.len() <= MAX_W2C_DISKS,
            "too many disks ({} > {MAX_W2C_DISKS})",
            config.disks.len()
        );
        ensure!(
            config.binary_path.is_file(),
            "wasm2c helper binary not found: {}",
            config.binary_path.display()
        );

        let enable_sandbox = config.sandbox.enabled();

        let initrd_fd = match &config.initrd {
            Some(bytes) if !bytes.is_empty() => Some(create_unlinked_initrd_fd(bytes)?),
            _ => None,
        };

        let (vsock_host_fd, vsock_guest_fd) = if config.vsock {
            let (h, g) = create_vsock_socketpair().context("creating vsock socketpair")?;
            set_nonblocking(h.as_raw_fd()).context("setting vsock host fd nonblocking")?;
            (Some(h), Some(g))
        } else {
            (None, None)
        };

        let mut cmd = Command::new(&config.binary_path);
        let mem_mib = config.memory_mib.max(64);
        cmd.arg("--mem").arg(mem_mib.to_string());
        if let Some(cmdline) = &config.cmdline {
            cmd.arg("--cmdline").arg(cmdline);
        }

        let mut inherit_fds: Vec<RawFd> = Vec::new();
        if let Some(ref fd) = initrd_fd {
            let raw = fd.as_raw_fd();
            inherit_fds.push(raw);
            cmd.arg("--initrd").arg(fd_path_for_child(raw));
        }
        for disk in &config.disks {
            let raw = disk.fd.as_raw_fd();
            inherit_fds.push(raw);
            let spec = if disk.read_only { format!("{raw}:ro") } else { raw.to_string() };
            cmd.arg("--blk-fd").arg(spec);
        }
        if let Some(ref gfd) = vsock_guest_fd {
            let raw = gfd.as_raw_fd();
            inherit_fds.push(raw);
            cmd.arg("--vsock-fd").arg(raw.to_string());
        }
        if enable_sandbox {
            cmd.arg("--sandbox");
        }

        let res = Self::finish_spawn(
            cmd,
            &config.binary_path,
            inherit_fds,
            enable_sandbox,
            vsock_host_fd,
            config.console_sink,
            None,
        );
        // Drop parent copies of FDs now owned by the child process.
        drop(initrd_fd);
        drop(vsock_guest_fd);
        drop(config.disks);
        res
    }

    /// Spawns the standalone GPL-2.0 zero-copy `kwdax` subprocess (`cladefs-unkernel-dax`) over
    /// `cladefsd`'s tenant VM socket (`--vm-socket`) or a backing disk file (`--disk-file`).
    pub fn boot_dax(config: W2cDaxProcessConfig) -> Result<Self> {
        ensure!(
            config.binary_path.is_file(),
            "cladefs-unkernel-dax binary not found: {}",
            config.binary_path.display()
        );

        let initrd_fd = match &config.initrd {
            Some(bytes) if !bytes.is_empty() => Some(create_unlinked_initrd_fd(bytes)?),
            _ => None,
        };

        let (vsock_host_fd, vsock_guest_fd) = if config.vsock {
            let (h, g) = create_vsock_socketpair().context("creating vsock socketpair")?;
            set_nonblocking(h.as_raw_fd()).context("setting vsock host fd nonblocking")?;
            (Some(h), Some(g))
        } else {
            (None, None)
        };

        let disk_fd: Option<OwnedFd> = match &config.backing {
            W2cDaxBacking::VmSocket { .. } => None,
            W2cDaxBacking::DiskFile(disk_file) => Some(
                OpenOptions::new()
                    .read(true)
                    .open(disk_file)
                    .with_context(|| format!("opening disk file {}", disk_file.display()))?
                    .into(),
            ),
        };

        let mut cmd = Command::new(&config.binary_path);
        let mem_mib = config.memory_mib.max(64);
        cmd.arg("--mem").arg(mem_mib.to_string());
        cmd.arg("--dax-private-mib").arg(config.dax_private_mib.to_string());
        if let Some(cmdline) = &config.cmdline {
            cmd.arg("--cmdline").arg(cmdline);
        }
        let mut inherit_fds: Vec<RawFd> = Vec::new();
        if let W2cDaxBacking::VmSocket { socket, cell } = &config.backing {
            cmd.arg("--vm-socket").arg(socket).arg("--cell").arg(cell);
        }
        if let Some(fd) = &disk_fd {
            inherit_fds.push(fd.as_raw_fd());
            cmd.arg("--disk-fd").arg(fd.as_raw_fd().to_string());
        }
        if config.read_only {
            cmd.arg("--read-only");
        }
        if config.read_only_cell {
            cmd.arg("--read-only-cell");
        }
        let sandboxed = config.sandbox.enabled();
        if !sandboxed {
            cmd.arg("--no-sandbox");
        }

        if let Some(ref fd) = initrd_fd {
            let raw = fd.as_raw_fd();
            inherit_fds.push(raw);
            cmd.arg("--initrd-fd").arg(raw.to_string());
        }
        if let Some(ref gfd) = vsock_guest_fd {
            let raw = gfd.as_raw_fd();
            inherit_fds.push(raw);
            cmd.arg("--vsock-fd").arg(raw.to_string());
        }
        if let Some(ref dfd) = config.dax_read_fd {
            let raw = dfd.as_raw_fd();
            inherit_fds.push(raw);
            cmd.arg("--dax-read-fd").arg(raw.to_string());
        }

        let res = Self::finish_spawn(
            cmd,
            &config.binary_path,
            inherit_fds,
            sandboxed,
            vsock_host_fd,
            config.console_sink,
            config.diagnostics_sink,
        );
        drop(disk_fd);
        drop(initrd_fd);
        drop(vsock_guest_fd);
        drop(config.dax_read_fd);
        res
    }

    /// Spawns `cmd`, its stdout drained into `console_sink`, and its stderr into
    /// `diagnostics_sink` from a pipe of its own, or with its stdout when none.
    fn finish_spawn(
        mut cmd: Command,
        binary_path: &Path,
        inherit_fds: Vec<RawFd>,
        sandboxed: bool,
        vsock_host_fd: Option<OwnedFd>,
        console_sink: Option<ConsoleSink>,
        diagnostics_sink: Option<ConsoleSink>,
    ) -> Result<Self> {
        let (console_rd, console_wr) = create_cloexec_pipe().context("creating console pipe")?;
        let mut drains = vec![(console_rd, console_sink, "cladefs-w2c-console")];
        let stderr_wr = match diagnostics_sink {
            Some(sink) => {
                let (rd, wr) = create_cloexec_pipe().context("creating diagnostics pipe")?;
                drains.push((rd, Some(sink), "cladefs-w2c-stderr"));
                wr
            }
            None => dup_cloexec(console_wr.as_raw_fd()).context("duping console pipe")?,
        };
        cmd.stdin(Stdio::null());
        cmd.stdout(Stdio::from(console_wr));
        cmd.stderr(Stdio::from(stderr_wr));
        cmd.env_clear();
        for name in HELPER_ENV {
            if let Some(value) = std::env::var_os(name) {
                cmd.env(name, value);
            }
        }

        // SAFETY: `getpid` has no preconditions.
        let parent = unsafe { libc::getpid() };
        // SAFETY: Between `fork` and `exec` the closure makes only async-signal-safe calls
        // (`prctl`, `getppid`, `fcntl`) on values captured before the fork.
        unsafe {
            cmd.pre_exec(move || {
                #[cfg(target_os = "linux")]
                die_with(parent)?;
                #[cfg(not(target_os = "linux"))]
                let _ = parent;
                for &fd in &inherit_fds {
                    if libc::fcntl(fd, libc::F_SETFD, 0) != 0 {
                        return Err(io::Error::last_os_error());
                    }
                }
                Ok(())
            });
        }

        let child = spawn_tied_to_process(cmd)
            .with_context(|| format!("spawning wasm2c helper {}", binary_path.display()))?;
        let child = StartingChild(Some(child));
        let pid = i32::try_from(child.id()).context("helper PID overflows pid_t")?;

        let exit_monitor = ExitMonitor::new();

        // Output reader threads (outside madsim simulation).
        let mut output_threads = Vec::with_capacity(drains.len());
        for (rd, sink, name) in drains {
            let thread = thread::Builder::new()
                .name(name.into())
                .spawn(move || drain_output(rd, sink))
                .with_context(|| format!("spawning {name} thread"))?;
            output_threads.push(thread);
        }

        // Start vsock bridge thread if enabled (outside madsim simulation).
        let (vsock_queue, vsock_thread) = if let Some(host_fd) = vsock_host_fd {
            // Use a socketpair with `SO_NOSIGPIPE` / `MSG_NOSIGNAL` for wakeups too so signaling
            // after bridge teardown can never raise `SIGPIPE` in a non-Rust host (e.g. Swift).
            let (wake_rd, wake_wr) =
                create_vsock_socketpair().context("creating vsock wake socketpair")?;
            set_nonblocking(wake_rd.as_raw_fd()).context("setting wake_rd nonblocking")?;
            set_nonblocking(wake_wr.as_raw_fd()).context("setting wake_wr nonblocking")?;
            let queue = CmdQueue::new(wake_wr);
            let q_thread = Arc::clone(&queue);
            let ex_thread = Arc::clone(&exit_monitor);
            let handle = thread::Builder::new()
                .name("cladefs-w2c-vsock".into())
                .spawn(move || {
                    run_vsock_bridge(host_fd, wake_rd, q_thread, ex_thread);
                })
                .context("spawning cladefs-w2c-vsock thread")?;
            (Some(queue), Some(handle))
        } else {
            (None, None)
        };

        // Dedicated reaper thread ensures child exit status is recorded immediately and no zombie
        // process can linger even if the guest panics or traps mid-session (outside madsim).
        let ex_reaper = Arc::clone(&exit_monitor);
        let q_reaper = vsock_queue.clone();
        let reaper_thread = thread::Builder::new()
            .name("cladefs-w2c-reaper".into())
            .spawn(move || {
                reap_child(child.into_child(), pid, ex_reaper, q_reaper);
            })
            .context("spawning cladefs-w2c-reaper thread")?;

        Ok(Self {
            pid,
            sandboxed,
            vsock_queue,
            exit_monitor,
            vsock_thread: Mutex::new(vsock_thread),
            output_threads: Mutex::new(output_threads),
            reaper_thread: Mutex::new(Some(reaper_thread)),
        })
    }

    /// Returns `true` if `--sandbox` (Seatbelt / seccomp-bpf) was enabled on the helper process.
    pub fn sandboxed(&self) -> bool {
        self.sandboxed
    }

    /// The helper's process ID (valid until [`Self::exit_result`] reports its exit).
    pub fn pid(&self) -> libc::pid_t {
        self.pid
    }

    /// Returns `Some(ExitResult)` once the `wasm2c` helper process has exited.
    pub fn exit_result(&self) -> Option<ExitResult> {
        self.exit_monitor.get()
    }

    /// Opens an `AF_VSOCK` stream to `port` inside the `wasm2c` guest.
    pub fn connect_vsock(&self, port: u32, timeout: Duration) -> Result<VsockStream> {
        if let Some(ex) = self.exit_result() {
            bail!("wasm2c helper already exited ({:?}: {})", ex.kind, ex.reason);
        }
        let queue =
            self.vsock_queue.as_ref().ok_or_else(|| anyhow!("vsock disabled on W2cProcessVm"))?;
        let (tx, rx) = mpsc::channel();
        queue.push(BridgeCmd::Connect { port, timeout, reply: tx });
        match rx.recv_timeout(timeout.saturating_add(Duration::from_secs(1))) {
            Ok(Ok(stream)) => Ok(stream),
            Ok(Err(err)) => Err(err.into()),
            Err(_) => bail!("timed out connecting to wasm2c guest vsock:{port}"),
        }
    }

    /// Cleanly stops the `wasm2c` helper process and joins all I/O and reaper threads. Idempotent.
    pub fn stop(&self) -> Result<Option<ExitResult>> {
        if let Some(q) = &self.vsock_queue {
            q.push(BridgeCmd::Stop);
        }
        if self.exit_monitor.signal_if_alive(self.pid, libc::SIGTERM) {
            if self.exit_monitor.wait_timeout(SIGTERM_EXIT_WAIT).is_none() {
                // Child may have already exited between wait_timeout and SIGKILL; reaper joins below.
                let _ = self.exit_monitor.signal_if_alive(self.pid, libc::SIGKILL);
            }
        }

        if let Some(h) = self.reaper_thread.lock().unwrap_or_else(|e| e.into_inner()).take() {
            // Joining reaper ensures `waitpid` completed and no zombie remains.
            let _ = h.join();
        }
        if let Some(h) = self.vsock_thread.lock().unwrap_or_else(|e| e.into_inner()).take() {
            // Joining for teardown; a panicked worker has already exited.
            let _ = h.join();
        }
        let output_threads =
            std::mem::take(&mut *self.output_threads.lock().unwrap_or_else(|e| e.into_inner()));
        for h in output_threads {
            // Joining for teardown; a panicked worker has already exited.
            let _ = h.join();
        }
        Ok(self.exit_monitor.get())
    }
}

impl Drop for W2cProcessVm {
    fn drop(&mut self) {
        // Ensure child process and background threads never outlive the handle.
        let _ = self.stop();
    }
}

/// Has the kernel kill a forked helper once the thread that forked it exits, and fails if its
/// parent `parent` already has. Async-signal-safe.
///
/// `PR_SET_PDEATHSIG` fires on the forking *thread's* exit, not its process's: the helper must be
/// forked from a thread that lives as long as the process ([`spawn_tied_to_process`]).
#[cfg(target_os = "linux")]
fn die_with(parent: libc::pid_t) -> io::Result<()> {
    // SAFETY: Plain system calls on integers.
    unsafe {
        if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) != 0 {
            return Err(io::Error::last_os_error());
        }
        // The parent died before the signal was armed: the child was reparented already.
        if libc::getppid() != parent {
            return Err(io::Error::from_raw_os_error(libc::ESRCH));
        }
    }
    Ok(())
}

/// Spawns `cmd` from the process's spawner thread, which lives as long as the process, so that a
/// helper's `PR_SET_PDEATHSIG` fires when this process dies and never when a caller's thread does
/// (a Tokio blocking thread exits once idle, which would kill a healthy helper).
#[cfg(target_os = "linux")]
fn spawn_tied_to_process(cmd: Command) -> io::Result<Child> {
    type Request = (Command, mpsc::Sender<io::Result<Child>>);
    // The process's one spawner thread: a fact of the process, outside the simulation (no
    // helper runs under madsim), shared by every caller of every host.
    static SPAWNER: Mutex<Option<mpsc::Sender<Request>>> = Mutex::new(None);
    let spawner = {
        let mut spawner = SPAWNER.lock().unwrap_or_else(|e| e.into_inner());
        match &*spawner {
            Some(tx) => tx.clone(),
            None => {
                let (tx, rx) = mpsc::channel::<Request>();
                thread::Builder::new().name("cladefs-w2c-spawner".into()).spawn(move || {
                    while let Ok((mut cmd, reply)) = rx.recv() {
                        // A caller that went away leaves no helper behind.
                        if let Err(mpsc::SendError(Ok(mut child))) = reply.send(cmd.spawn()) {
                            // Best effort: the child is ours to kill and reap, and nobody waits.
                            let _ = child.kill();
                            // Reaping a child just killed; nobody waits for its status.
                            let _ = child.wait();
                        }
                    }
                })?;
                *spawner = Some(tx.clone());
                tx
            }
        }
    };
    let (reply, spawned) = mpsc::channel();
    spawner.send((cmd, reply)).map_err(|_| io::Error::other("helper spawner thread is gone"))?;
    spawned.recv().map_err(|_| io::Error::other("helper spawner thread is gone"))?
}

#[cfg(not(target_os = "linux"))]
fn spawn_tied_to_process(mut cmd: Command) -> io::Result<Child> {
    cmd.spawn()
}

/// Feeds what a helper writes to `rd` into `sink` until it closes the pipe.
fn drain_output(rd: OwnedFd, sink: Option<ConsoleSink>) {
    // Wraps real OS pipe FD for the child's stdout or stderr (outside the simulation).
    let mut reader = std::fs::File::from(rd);
    let mut buf = [0u8; 4096];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if let (Some(sink), Some(chunk)) = (&sink, buf.get(..n)) {
                    sink(chunk);
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            // Child closed or broke its pipe on exit; stop draining.
            Err(_) => break,
        }
    }
}

/// Own the helper until the reaper actually starts. A failed thread spawn
/// drops its closure, including this guard (board 17766).
struct StartingChild(Option<Child>);

impl StartingChild {
    fn id(&self) -> u32 {
        self.0.as_ref().expect("starting child").id()
    }

    fn into_child(mut self) -> Child {
        self.0.take().expect("starting child")
    }
}

impl Drop for StartingChild {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            if let Err(err) = child.kill() {
                log::warn!("stopping helper {} after startup failure: {err}", child.id());
            }
            if let Err(err) = child.wait() {
                log::error!("reaping helper {} after startup failure: {err}", child.id());
            }
        }
    }
}

fn reap_child(
    mut child: Child,
    pid: libc::pid_t,
    exit_monitor: Arc<ExitMonitor>,
    vsock_queue: Option<Arc<CmdQueue>>,
) {
    // Wait for exit without reaping (`WNOWAIT`) so the PID stays pinned as a zombie until
    // `exit_monitor.begin_reap()` blocks any concurrent `kill(pid, ...)` in `stop()`.
    if let Ok(id) = libc::id_t::try_from(pid) {
        loop {
            // SAFETY: `siginfo_t` is plain C data; zero-initialization is valid before `waitid`.
            let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
            let rc =
                unsafe { libc::waitid(libc::P_PID, id, &mut info, libc::WEXITED | libc::WNOWAIT) };
            if rc == 0 {
                break;
            }
            if io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
                break;
            }
        }
    }
    exit_monitor.begin_reap();
    let res = match child.wait() {
        Ok(status) => exit_result_from_status(status),
        Err(err) => ExitResult {
            code: 255,
            kind: ExitKind::Fatal,
            reason: format!("waitpid failed on wasm2c helper: {err}"),
        },
    };
    exit_monitor.set(res);
    if let Some(q) = vsock_queue {
        q.signal_wake();
    }
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
mod tests {
    use super::*;

    #[test]
    fn framed_packet_reader_rejects_hostile_lengths_and_handles_fragmentation() {
        let mut r = FramedPacketReader::new();
        let mut out = Vec::new();

        // 0-byte frame rejected
        assert!(r.feed(&0u32.to_le_bytes(), &mut out).is_err());

        // < 44-byte frame rejected
        let mut r = FramedPacketReader::new();
        assert!(r.feed(&43u32.to_le_bytes(), &mut out).is_err());

        // > MAX_VSOCK_FRAME_BYTES rejected (boundary + u32::MAX)
        let mut r = FramedPacketReader::new();
        let too_big = (MAX_VSOCK_FRAME_BYTES as u32) + 1;
        assert!(r.feed(&too_big.to_le_bytes(), &mut out).is_err());

        let mut r = FramedPacketReader::new();
        assert!(r.feed(&u32::MAX.to_le_bytes(), &mut out).is_err());

        // Byte-at-a-time fragmented valid frames round-trip cleanly.
        let mut r = FramedPacketReader::new();
        let p1 = vec![0xA5u8; VSOCK_HEADER_SIZE];
        let p2 = vec![0x5Au8; VSOCK_HEADER_SIZE + 17];
        let mut wire = encode_framed_packet(&p1).unwrap();
        wire.extend_from_slice(&encode_framed_packet(&p2).unwrap());
        for byte in wire.chunks(1) {
            r.feed(byte, &mut out).unwrap();
        }
        assert_eq!(out.len(), 2);
        assert_eq!(out[0], p1);
        assert_eq!(out[1], p2);
    }

    #[test]
    fn native_executable_magic_distinguishes_macho_elf_from_wasm() {
        assert!(is_native_executable_magic(b"\x7fELF"));
        assert!(is_native_executable_magic(&[0xcf, 0xfa, 0xed, 0xfe]));
        assert!(is_native_executable_magic(&[0xca, 0xfe, 0xba, 0xbe]));
        assert!(!is_native_executable_magic(b"\x00asm"));
        assert!(!is_native_executable_magic(b"\x7fEL"));
    }

    #[test]
    fn send_nosigpipe_returns_epipe_without_killing_host() {
        // A concurrent fork (e.g. the sandbox test) can hold the peer past drop, even
        // with CLOEXEC. Run alone so the close is final and only this child risks SIGPIPE.
        const CHILD: &str = "CLADEFS_TEST_NOSIGPIPE_CHILD";
        const SURVIVED: i32 = 42;
        if std::env::var_os(CHILD).is_none() {
            let status = Command::new(std::env::current_exe().unwrap())
                .args(["--exact", thread::current().name().unwrap()])
                .env(CHILD, "1")
                .status()
                .unwrap();
            // A filter matching zero tests would also exit successfully.
            assert_eq!(status.code(), Some(SURVIVED), "SIGPIPE probe exited with {status}");
            return;
        }

        // Rust normally ignores SIGPIPE, which would mask a missing MSG_NOSIGNAL or
        // SO_NOSIGPIPE. A signal mask inherited across exec can also hide that bug.
        // SAFETY: Only the isolated probe changes the disposition. Initialize the
        // signal set before using it to unblock SIGPIPE on the sending thread.
        unsafe {
            assert_ne!(libc::signal(libc::SIGPIPE, libc::SIG_DFL), libc::SIG_ERR);
            let mut set = std::mem::zeroed();
            assert_eq!(libc::sigemptyset(&mut set), 0);
            assert_eq!(libc::sigaddset(&mut set, libc::SIGPIPE), 0);
            assert_eq!(libc::pthread_sigmask(libc::SIG_UNBLOCK, &set, std::ptr::null_mut()), 0);
        }
        let (host, peer) = create_vsock_socketpair().unwrap();
        drop(peer);
        let rc = send_nosigpipe(host.as_raw_fd(), b"ping");
        assert_eq!(rc, -1);
        assert_eq!(io::Error::last_os_error().raw_os_error(), Some(libc::EPIPE));
        std::process::exit(SURVIVED);
    }

    #[test]
    fn failed_start_reaps_the_helper_even_when_the_reaper_never_runs() {
        let child = StartingChild(Some(Command::new("/bin/sleep").arg("60").spawn().unwrap()));
        let pid = i32::try_from(child.id()).unwrap();
        let reaper = move || child.into_child();
        drop(reaper);
        // SAFETY: wait only for this child, without blocking or borrowing a status buffer.
        let result = unsafe { libc::waitpid(pid, std::ptr::null_mut(), libc::WNOHANG) };
        assert_eq!(result, -1);
        assert_eq!(io::Error::last_os_error().raw_os_error(), Some(libc::ECHILD));
    }

    #[test]
    fn exit_monitor_blocks_signal_once_reaping_begins() {
        let mut child = Command::new("/bin/sleep")
            .arg("60")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn sleep");
        let pid = i32::try_from(child.id()).unwrap();
        let mon = ExitMonitor::new();
        mon.begin_reap();
        assert!(!mon.signal_if_alive(pid, libc::SIGKILL));
        // Child must still be alive because `signal_if_alive` refused to signal after `begin_reap`.
        assert!(child.try_wait().unwrap().is_none());
        let _ = child.kill();
        let _ = child.wait();
    }
}
