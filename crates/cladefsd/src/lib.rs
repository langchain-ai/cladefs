// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! The extent daemon: one process on a host serving the extent stores of the VMs in other
//! processes, so that each sealed extent is one copy in memory, shared by every VM that maps it
//! (doc-2, doc-4: forks of a VM, VMs of one base image).
//!
//! A VMM (cladefs's Firecracker) runs one VM per process, and an extent cached in a VM process
//! would be shared by that VM's windows alone. The daemon owns them instead: its cells, its extent
//! cache (`crate::cache`), and each VM's window (`crate::dax`). Physical memory is shared memory
//! objects (memfds: `crate::pages`), which a VM process receives once, as it connects: the window's
//! pages are pages of them, which the VM process maps into its own memory, where KVM maps them for
//! the guest, at the offsets the daemon names. Two VMs mapping one extent map the same pages.
//!
//! - A VM process's device sends the guest's requests ([`wire`]) to the daemon, which serves them
//!   from the VM's cell as an in-process device would, and replies. Their data is copied through
//!   the connection.
//! - The window's changes go to the VM process as stage operations ([`wire::STAGE_MAP`] and the
//!   others), which it makes in order, before it takes the replies sent after them: a fault's or a
//!   `MAP`'s mappings are made before the guest is told they are. One that takes access to a page
//!   away (an unmap, or a page made private in its place) is acknowledged, so that no VM has access
//!   to a page the kernel frees or reuses: what the kernel frees waits for it. The daemon waits for
//!   none, as the kernel sends them with its locks held: a VM process that stopped answering would
//!   hold them, and every VM's faults, for good; one that leaves one unacknowledged for long, it
//!   kills (TASK-79.9).
//! - The guest's faults on the window reach the VM process through userfaultfd, which sends them
//!   to the daemon to resolve ([`wire::FAULT`]).
//! - A VM process that exits, or disconnects, takes its cell and window with it: the daemon drops
//!   them, and frees the cell for another connection to open.
//!
//! **Hundreds of cells (TASK-34).** A host runs a few hundred VMs, forks of a few bases, whose
//! cells one daemon serves, so nothing a connection costs grows with the base it is a fork of,
//! nor threads with connections:
//!
//! - **Threads and runtimes.** One `Arc<Daemon>` ([`Daemon`]) owns the daemon's registries and
//!   one consolidated Tokio runtime (`cladefsd`, 4 worker threads, 32 blocking threads) shared by
//!   VM socket I/O, control gRPC, peer gRPC, the memory governor, and background cell flushes
//!   (commits made durable within 50 ms, 32 at most; TASK-92.49, board 10774). Blocking VM
//!   requests run on the daemon's thread pool (`pool`), a connection's 8 at most, the rest waiting
//!   their turn; a fault waiting for the pager holds neither a thread nor one of the 8 (TASK-92.20),
//!   nor does an opening waiting for a cell or a restore's version (TASK-92.5). Two specialized
//!   runtimes remain intentionally separate for latency isolation: `crate::cache`'s `cladefs pager`
//!   (dedicated to synchronous decompression/disk page-ins so control/peer RPCs cannot delay DAX
//!   faults) and `crate::bucket`'s bucket runtime (object storage uploads and fetches).
//! - **Files.** A cell keeps its own segments' and extents' files open, the most
//!   `local_cell::Options::open_files` of each (64) but for those reads use: a fork, which writes
//!   little, few; as many raw files of extents written large since its last commit at most, those
//!   past them going to segments (board 12555); and its open segment's, and its commit log. The files of the segments a fork
//!   inherited are its cell's, which every fork of it shares, the most 64 open but for those in
//!   use (`local_cell::Lineage`). A VM process's connection is two sockets here.
//! - **Memory.** A fork holds what it changed over its base, and the segments it tracks: its base's
//!   state is a layer every fork of it shares, one copy (TASK-31); its base's pages are cached
//!   once, for every fork reading or mapping them (TASK-32).
//!
//! `serves_hundreds_of_forks_of_a_base` (tests.rs) opens 300 forks of a base at once, each reading
//! it, and bounds the daemon's threads, and each fork's open files and resident memory.
//!
//! **Control (TASK-43.3).** The host's VM manager, which launches the VMMs, makes, imports, forks,
//! places, syncs, resizes and deletes cells through the daemon's control API, gRPC over a Unix
//! socket of its own ([`control`]; `proto/cladefs/cladefsd/v1/cladefsd.proto`), which a cell a VM
//! process has open refuses what would change it under its guest's feet. VM processes keep the
//! extent protocol, which carries their memory as file descriptors.
//!
//! **Isolation.** Guest isolation is the security boundary: a guest reaches only what its window
//! maps, so every VM of one tenant, or of none, is secure. As defence in depth against a VM process
//! escaped from its guest, the daemon serves tenants (TASK-43): the control API grants each a VM
//! socket of its own ([`Tenant`], `grants`), whose connections name cells in the tenant's
//! directory alone, and hold the tenant's arena of physical memory, with the default
//! arena, whose pages are public bases', read-only, and nothing of another tenant's. The daemon's
//! own VM socket is the default tenant's, whose pages are of an arena of its own, as a tenant's
//! are, the default arena holding public bases' alone (TASK-79.17): its connections name cells in
//! the daemon's roots alone (`CLADEFSD_ROOTS`), which it owns, and boots owning one at least
//! (board 14305). One rule, a
//! directory, for every tenant: what a VM process's user may read or write does not matter (it did
//! before, TASK-39.2), as nothing below a tenant is separated. Its physical memory goes to a
//! connection only once it opens a cell.
//!
//! That directory is all a tenant's VM processes reach of the bucket: the cell they name is
//! ignored, and a cell comes into a tenant's directory only by the VM manager's making a cell of
//! it there, as it restores the tenant's snapshot on another host, and goes by its dropping that
//! cell (TASK-154; `proto/cladefs/cladefsd/v1/cladefsd.proto` says what the VM manager does). The
//! default tenant's VM processes name any cell: its socket is the daemon's user's alone
//! ([`bind_owner_only`], TASK-155), whatever is mounted where, so that a jailed VM process, of
//! another user, reaches its tenant's socket alone, which the VM manager gives it (`Grant`).
//! What differs between tenants is a tenant's policy (`server::Policy`, TASK-160.10): where its VM
//! processes name cells, whether the cell one names counts, and whether they follow public
//! bases. What may be done to a cell is the cell's, fixed as it opens ([`crate::CellAccess`]).

#![deny(clippy::undocumented_unsafe_blocks)]
#![recursion_limit = "256"]

#[cfg(test)]
#[global_allocator]
static ALLOCATOR: cladefs_core::heap::Bounded = cladefs_core::heap::Bounded;

// Declare modules serving daemon protocols here. Each registered surface
// must be exercised by both exhaustive matches in tests/hostile and tests/transient.
macro_rules! daemon_surfaces {
    ($($(#[$attr:meta])* $vis:vis mod $module:ident => [$($name:ident),+]),* $(,)?) => {
        $($(#[$attr])* $vis mod $module;)*
        #[cfg(all(test, target_os = "linux", not(madsim)))]
        #[derive(Clone, Copy, Debug)]
        enum Surface { $($($name,)+)* }
        #[cfg(all(test, target_os = "linux", not(madsim)))]
        impl Surface {
            const ALL: &[Self] = &[$($(Self::$name,)+)*];
        }
    }
}

daemon_surfaces! {
    pub mod server => [VmSocket, GuestStream, Disk],
    #[cfg(all(any(target_os = "linux", target_os = "macos"), not(madsim)))]
    pub mod memory_backend => [MemoryBackend],
    mod export => [ExportVsock],
    pub mod control => [Control],
    mod grants => [Granted],
    pub mod peers => [Peer],
}

mod boot;
pub mod cells;
pub(crate) mod peer_wal;
mod versions;
/// cladefs: what a simulated daemon's node says as it dies where a daemon's process exits for good
/// (`std::process::exit`): its simulation starts the node again on it, as a host's supervisor starts
/// a daemon that exited (board 14567).
pub const EXITS: &str = "cladefsd exits";
pub use cladefs_wire::client;
pub use cladefs_wire::codec;
mod daemon;
pub use cladefs_wire::device;
pub mod disk;
// cladefs: a disk cell's image opened as a block device, by each of its writers (VMs, FUSE).
#[cfg(not(madsim))]
mod disk_image;
pub mod disks;
pub mod doctor;
pub mod drain;
// cladefs: libcladefs's, outside the simulation (board 13909).
#[cfg(not(madsim))]
pub mod embedded;
pub mod events;
/// Client for connecting to an already-running external `cladefsd` control socket.
#[cfg(not(madsim))]
pub mod external;
// cladefs: every disk cell as a file of a FUSE mount (board 16153), outside the simulation.
#[cfg(not(madsim))]
mod fuse;
pub mod governor;
mod grpc;
/// cladefs: a simulated guest's connection, under madsim (doc-24, TASK-685.6).
#[cfg(madsim)]
pub mod guest;
/// cladefs: what a daemon holds that mirrors what it keeps durable, for the madsim world's
/// reopening (board 15001).
#[cfg(madsim)]
pub mod held;
mod http;
mod in_flight;
pub mod logging;
pub mod memory;
pub mod metrics;
pub mod migration;
pub mod otel;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod peer_cred;
mod pool;
#[cfg(madsim)]
pub mod post_copy;
#[cfg(all(target_os = "linux", not(madsim)))]
pub(crate) mod post_copy;
pub mod process;
pub mod promote;
mod quota;
mod reads;
pub mod rewind_faults;
mod run;
mod stats;
mod storage;
mod telemetry;
#[cfg(all(any(test, feature = "testing"), not(madsim)))]
pub mod testing_control;
pub mod wire;
pub mod zpages;

use std::os::unix::net::UnixListener;
use std::path::Path;
use std::sync::Arc;

pub use cladefs_fs::import::{DiskFs, DiskImportOptions};
pub use client::{CellClient, DaemonConnection, Unmapped, spawn_on_replies};
#[cfg(not(madsim))]
pub use control::{ServedMemory, serve_control};
pub use daemon::Daemon;
#[cfg(not(madsim))]
pub use daemon::{VmCellGrant, VmSocketGuard};
pub use device::DaemonDevice;
pub use http::Pages;
#[cfg(not(madsim))]
pub use http::serve_http;
pub use run::supervised;
pub use server::Tenant;
#[cfg(not(madsim))]
pub use server::{serve, serve_tenant};
#[cfg(not(madsim))]
pub use tonic_health;

/// cladefs: whether the process's default daemon serves VM processes: booted, and not draining.
#[cfg(not(madsim))]
pub fn serving() -> bool {
    Daemon::process().serving()
}

/// cladefs: `daemon` serving VM processes at its own socket (`serve_on`), until this drops,
/// however serving ends: its listener shut down, or a panic unwinding (board 8501), which left the
/// health service saying SERVING, no VM process served.
pub(crate) struct Serving(Arc<Daemon>);

impl Serving {
    pub(crate) fn begin(daemon: &Arc<Daemon>) -> Self {
        crate::rewind_faults::install();
        daemon.serving.send_replace(true);
        Self(Arc::clone(daemon))
    }
}

impl Drop for Serving {
    fn drop(&mut self) {
        self.0.serving.send_replace(false);
    }
}

/// Says the process's default daemon stops serving, as it is about to exit: once the control API's
/// health service, if it serves, reports so to its callers.
#[cfg(not(madsim))]
pub async fn stop_serving() {
    Daemon::process().stop_serving().await;
}

/// cladefs: shuts `listener`, a listening socket's descriptor, down, which takes no more
/// connections: on Linux, its accepts fail with `EINVAL`, those of every descriptor of it, which
/// stop serving it (`server::serve_as`), and connecting to it is refused. As a tenant's grant is
/// revoked, and the daemon drains (`server::StopAccepting`).
pub(crate) fn shut_down(listener: std::os::fd::BorrowedFd<'_>) {
    use std::os::fd::AsRawFd;
    // cladefs: macOS shuts no listener down (`ENOTCONN`): its accepts stop otherwise
    // (`server::StopAccepting`, board 13065).
    if cfg!(not(target_os = "linux")) {
        return;
    }
    // SAFETY: A plain system call on a descriptor borrowed, open.
    if unsafe { libc::shutdown(listener.as_raw_fd(), libc::SHUT_RDWR) } != 0 {
        log::warn!(
            "cladefsd: shutting a VM socket's listener down: {}",
            std::io::Error::last_os_error()
        );
    }
}

/// A listener at `socket`, which only this process's user may connect to (TASK-155): mode 0600
/// from the moment it is there, whatever the process's umask, rather than open until it is
/// changed, strictly exclusive-create (fails with `EEXIST` if anything is at `socket`).
pub fn bind_owner_only(socket: impl AsRef<Path>) -> std::io::Result<UnixListener> {
    bind_given(socket.as_ref(), 0o600, None, None)
}

/// A daemon-owned Unix socket listener paired with its exclusive `.{name}.lock` file lock
/// (board 5227 / TASK-727, review 494 #3100/#3101, review 495 #3112/#3113/#3114, board 15892).
/// Field order guarantees `listener` is closed before `_lock` releases `flock`. Made by
/// [`bind_daemon_socket`] alone, outside madsim.
#[cfg_attr(madsim, allow(dead_code))]
pub(crate) struct OwnedListener {
    pub listener: UnixListener,
    // Daemon Unix socket lock file lives on the host outside the simulation.
    pub _lock: std::fs::File,
    /// `(st_dev, st_ino)` captured from the private staging socket before publishing at `socket`
    /// so startup rollback verifies ownership without racing a replaceable public path (review 910
    /// #5334).
    pub dev_ino: (u64, u64),
}

/// A granted tenant socket listener with its exclusive `.{name}.lock` handle and sidecar paths so
/// explicit revoke can reclaim both the socket pin and `.lock` directory under `flock(LOCK_EX)`
/// without leaking inodes (board 15892, review 566 #3642).
pub(crate) struct OwnedGrantListener {
    pub listener: UnixListener,
    // Tenant Unix socket lock file lives on the host outside the simulation.
    pub lock: std::fs::File,
    pub lock_dir: std::path::PathBuf,
    pub pin_path: std::path::PathBuf,
}

/// Binds a daemon-owned socket (VM or control socket) at `socket` with mode `0600`, holding an
/// exclusive non-blocking `flock` on an owner-only (`0700`) sidecar directory `.{name}.lock` from
/// before stale-socket cleanup through publication and listener teardown (board 5227 / TASK-727,
/// review 494 #3100/#3101/#3102/#3110, review 495 #3112/#3113/#3114/#3117, review 496
/// #3118/#3119/#3120).
///
/// Ownership is established strictly via `.{name}.lock` and a private hard link `.{name}.lock/pin`
/// pinning the published socket inode — never by `connect()`-probing unknown sockets and never by
/// reading/truncating a text sidecar:
/// - `.{name}.lock` is opened with `O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK`
///   and verified via `fstat` (`is_dir`, owned by `geteuid()`, `mode & 0o077 == 0`), so an
///   unrelated regular file, FIFO, symlink, or shared directory is rejected immediately without
///   blocking or truncating anything (#3120).
/// - If another live daemon owns `.{name}.lock`, `flock(LOCK_EX | LOCK_NB)` fails immediately with
///   `AlreadyExists` without touching `socket`.
/// - `.{name}.lock/pin` stays hard-linked to the published socket inode across restarts so the
///   filesystem cannot recycle that inode number if a supervisor removes `socket` and another
///   listener binds there (#3118).
/// - An existing non-symlink Unix socket at `socket` is unlinked ONLY when its `(st_dev, st_ino)`
///   matches the live pinned socket inode at `.{name}.lock/pin` under our exclusive `flock`.
/// - Any other path (unowned/legacy sockets, one-shot `ServeMemory` sockets, regular files,
///   symlinks) is left completely untouched and fails with `AlreadyExists`.
#[cfg(not(madsim))]
pub(crate) fn bind_daemon_socket(socket: impl AsRef<Path>) -> std::io::Result<OwnedListener> {
    let socket = socket.as_ref();
    let (lock, lock_dir, pin_path) = lock_daemon_socket(socket)?;
    let (listener, dev_ino) =
        match bind_given_inner(socket, 0o600, None, None, Some(&pin_path), false) {
            Ok(bound) => bound,
            Err(err) => {
                // Remove the temporary socket binding on teardown (outside the simulation). It may
                // already be gone.
                let _ = std::fs::remove_dir(&lock_dir);
                return Err(err);
            }
        };
    Ok(OwnedListener { listener, _lock: lock, dev_ino })
}

/// Binds a tenant-grant socket at `socket` with explicit `mode`, `uid`, and `gid`, enforcing the
/// exclusive `.{name}.lock` + pinned socket inode ownership check as [`bind_daemon_socket`] so
/// another live daemon cannot displace an active tenant socket, while allowing seamless upgrades
/// past dead pre-lock legacy tenant sockets (`ECONNREFUSED` on non-blocking probe when no `.pin`
/// exists yet; board 15892, review 566 #3641/#3642).
pub(crate) fn bind_daemon_socket_given(
    socket: impl AsRef<Path>,
    mode: u32,
    uid: Option<u32>,
    gid: Option<u32>,
) -> std::io::Result<OwnedGrantListener> {
    let socket = socket.as_ref();
    let (lock, lock_dir, pin_path) = lock_daemon_socket(socket)?;
    let (listener, _dev_ino) = match bind_given_inner(socket, mode, uid, gid, Some(&pin_path), true)
    {
        Ok(bound) => bound,
        Err(err) => {
            // Remove the temporary socket binding on teardown (outside the simulation). It may
            // already be gone.
            let _ = std::fs::remove_dir(&lock_dir);
            return Err(err);
        }
    };
    Ok(OwnedGrantListener { listener, lock, lock_dir, pin_path })
}

/// Acquires an exclusive non-blocking `flock` on the owner-only `0700` directory `.{name}.lock`
/// beside `socket` (retrying on `EINTR` and on concurrent revoke lock-directory cleanup), returning
/// `AlreadyExists` if another live owner already holds it, together with `lock_dir` and the path
/// of the inode-pinning hard link `.{name}.lock/pin`.
// Host Unix domain socket lock directories live outside the simulation.
fn lock_daemon_socket(
    socket: &Path,
) -> std::io::Result<(std::fs::File, std::path::PathBuf, std::path::PathBuf)> {
    use std::os::fd::AsRawFd as _;
    use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _, OpenOptionsExt as _};
    let name = socket.file_name().ok_or(std::io::ErrorKind::InvalidInput)?;
    let mut lock_name = std::ffi::OsString::from(".");
    lock_name.push(name);
    lock_name.push(".lock");
    let lock_dir = socket.with_file_name(lock_name);
    for _ in 0..4 {
        // Host Unix socket lock directory lives outside the simulation.
        match std::fs::DirBuilder::new().mode(0o700).create(&lock_dir) {
            Ok(()) => {}
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(err) => return Err(err),
        }
        // Host Unix socket lock directory lives outside the simulation.
        let file = match std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
            .open(&lock_dir)
        {
            Ok(file) => file,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => return Err(err),
        };
        let fd_meta = file.metadata()?;
        // SAFETY: `geteuid()` is always safe to call and has no preconditions.
        let euid = unsafe { libc::geteuid() };
        if !fd_meta.is_dir() || fd_meta.uid() != euid || (fd_meta.mode() & 0o077) != 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!("{} is not a private 0700 daemon lock directory", lock_dir.display()),
            ));
        }
        loop {
            // SAFETY: `file` is a valid open directory descriptor owned by this function.
            let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
            if rc == 0 {
                break;
            }
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            if err.kind() == std::io::ErrorKind::WouldBlock {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::AlreadyExists,
                    format!("{} is already served by a live daemon", socket.display()),
                ));
            }
            return Err(err);
        }
        // Host Unix socket lock directory lives outside the simulation.
        let path_meta = match std::fs::symlink_metadata(&lock_dir) {
            Ok(meta) => meta,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => return Err(err),
        };
        if path_meta.dev() != fd_meta.dev() || path_meta.ino() != fd_meta.ino() {
            continue;
        }
        let pin_path = lock_dir.join("pin");
        return Ok((file, lock_dir, pin_path));
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        format!("{} was replaced while locking", lock_dir.display()),
    ))
}

/// Non-blocking `AF_UNIX` `SOCK_STREAM` liveness probe used strictly for legacy pre-upgrade tenant
/// sockets that have no `.{name}.lock/pin` yet (review 566 #3641). Returns `true` ONLY when the
/// kernel definitively reports `ECONNREFUSED` (proving no listening socket is bound to that inode);
/// any connected, `EINPROGRESS`, `EAGAIN`, `EACCES`, or oversized-path result returns `false`.
fn is_dead_legacy_unix_socket(socket: &Path) -> bool {
    use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
    use std::os::unix::ffi::OsStrExt as _;
    let bytes = socket.as_os_str().as_bytes();
    // SAFETY: zero-initialized `sockaddr_un` is valid before populating `sun_family`/`sun_path`.
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    if bytes.is_empty() || bytes.len() >= addr.sun_path.len() {
        return false;
    }
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    for (dst, &src) in addr.sun_path.iter_mut().zip(bytes.iter()) {
        *dst = src as libc::c_char;
    }
    // SAFETY: Plain `socket(AF_UNIX, SOCK_STREAM, 0)` wrapped immediately in `OwnedFd`.
    let raw_fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0) };
    if raw_fd < 0 {
        return false;
    }
    // SAFETY: `raw_fd` is a newly created valid descriptor owned exclusively here.
    let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };
    // SAFETY: `fd` is open and owned; setting `FD_CLOEXEC` and `O_NONBLOCK` has no aliasing.
    unsafe {
        if libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) != 0 {
            return false;
        }
        let flags = libc::fcntl(fd.as_raw_fd(), libc::F_GETFL);
        if flags < 0 || libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) != 0 {
            return false;
        }
    }
    let addr_len =
        (std::mem::offset_of!(libc::sockaddr_un, sun_path) + bytes.len() + 1) as libc::socklen_t;
    // SAFETY: `fd` is open and `addr` is a properly sized initialized `sockaddr_un`.
    let rc = unsafe {
        libc::connect(fd.as_raw_fd(), (&raw const addr).cast::<libc::sockaddr>(), addr_len)
    };
    if rc == 0 {
        return false;
    }
    std::io::Error::last_os_error().raw_os_error() == Some(libc::ECONNREFUSED)
}

/// Monotonic sequence mixed with PID to allocate per-bind private staging directories so
/// concurrent `bind_given` / `bind_daemon_socket` calls on the same target path never interfere
/// with one another's staging socket (review 496 #3119).
// All sockets bound by this process share a staging namespace.
static BIND_STAGING_SEQ: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

/// Creates a unique `0700` staging directory beside `socket` (`.XXXX`, 7 bytes with `/s`) so
/// concurrent binds never share or unlink each other's staging path while staying well within the
/// 104/108-byte `sun_path` limit.
fn create_private_staging_dir(socket: &Path) -> std::io::Result<std::path::PathBuf> {
    use std::os::unix::fs::DirBuilderExt as _;
    use std::sync::atomic::Ordering;
    let pid = std::process::id();
    let base = ((pid ^ (pid >> 16)) as u16).wrapping_mul(0x9e37);
    for _ in 0..1024 {
        let seq = BIND_STAGING_SEQ.fetch_add(1, Ordering::Relaxed) as u16;
        let tag = base.wrapping_add(seq);
        let private = socket.with_file_name(format!(".{tag:04x}"));
        // Host Unix socket staging directory lives outside the simulation.
        match std::fs::DirBuilder::new().mode(0o700).create(&private) {
            Ok(()) => return Ok(private),
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(err),
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        format!("could not create unique staging directory for {}", socket.display()),
    ))
}

/// A listener at `socket`, of mode `mode` and given to `uid` and `gid` where given, from the moment
/// it is there, whatever the process's umask and whatever its other threads do (TASK-159): bound
/// in a unique private directory beside it that this process's user alone may enter, given its mode
/// and owner there, and only then linked at `socket`, which fails with `EEXIST` if anything is
/// there already, as a running daemon's socket or a one-shot VM memory socket (`ServeMemory`,
/// review 494 #3102).
///
/// Not under a umask set around the bind, which is the process's, all its threads': another
/// thread's file would take it, and a grant comes while they serve.
pub(crate) fn bind_given(
    socket: &Path,
    mode: u32,
    uid: Option<u32>,
    gid: Option<u32>,
) -> std::io::Result<UnixListener> {
    bind_given_inner(socket, mode, uid, gid, None, false).map(|(listener, _)| listener)
}

fn bind_given_inner(
    socket: &Path,
    mode: u32,
    uid: Option<u32>,
    gid: Option<u32>,
    pin_path: Option<&Path>,
    allow_dead_legacy_socket: bool,
) -> std::io::Result<(UnixListener, (u64, u64))> {
    use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _, PermissionsExt as _};
    let _name = socket.file_name().ok_or(std::io::ErrorKind::InvalidInput)?;
    let private = create_private_staging_dir(socket)?;
    let bound = private.join("s");
    let listener = UnixListener::bind(&bound).and_then(|listener| {
        // Host Unix socket permissions and inode pins live outside the simulation.
        std::os::unix::fs::chown(&bound, uid, gid)?;
        std::fs::set_permissions(&bound, std::fs::Permissions::from_mode(mode))?;
        let bound_meta = std::fs::symlink_metadata(&bound)?;
        let dev_ino = (bound_meta.dev(), bound_meta.ino());
        if let Some(pin_path) = pin_path {
            // Host Unix socket inode pin lives outside the simulation.
            let pinned = match std::fs::symlink_metadata(pin_path) {
                Ok(meta) if meta.file_type().is_socket() => Some((meta.dev(), meta.ino())),
                Ok(_) => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::AlreadyExists,
                        format!("{} is not a daemon socket pin", pin_path.display()),
                    ));
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
                Err(err) => return Err(err),
            };
            let publish_pinned = |had_pin: bool| -> std::io::Result<()> {
                if had_pin {
                    // Host Unix socket inode pin lives outside the simulation.
                    match std::fs::remove_file(pin_path) {
                        Ok(()) => {}
                        Err(rm) if rm.kind() == std::io::ErrorKind::NotFound => {}
                        Err(rm) => return Err(rm),
                    }
                }
                // Pin the new socket inode inside our private `.lock` directory BEFORE linking at
                // `socket` so even a `SIGKILL` right after `hard_link(&bound, socket)` leaves the
                // published inode pinned against recycling (review 496 #3118); host Unix sockets
                // live outside the simulation.
                std::fs::hard_link(&bound, pin_path)?;
                if let Err(err) = std::fs::hard_link(&bound, socket) {
                    // Remove the temporary socket binding on teardown (outside the simulation). It
                    // may already be gone.
                    let _ = std::fs::remove_file(pin_path);
                    return Err(err);
                }
                Ok(())
            };
            // Host Unix socket path lives outside the simulation.
            match std::fs::symlink_metadata(socket) {
                Ok(meta)
                    if meta.file_type().is_socket() && pinned == Some((meta.dev(), meta.ino())) =>
                {
                    // Board 5227 (TASK-727, review 495 #3112/#3113, review 496 #3118): `socket` is
                    // the exact still-pinned socket inode previously published under this `.lock`,
                    // and its daemon is dead because we hold `flock(LOCK_EX)`. Unlink it before
                    // rotating the pin and linking the new socket (outside the simulation).
                    match std::fs::remove_file(socket) {
                        Ok(()) => {}
                        Err(rm) if rm.kind() == std::io::ErrorKind::NotFound => {}
                        Err(rm) => return Err(rm),
                    }
                    publish_pinned(true)?;
                }
                Ok(meta)
                    if allow_dead_legacy_socket
                        && pinned.is_none()
                        && meta.file_type().is_socket()
                        && is_dead_legacy_unix_socket(socket) =>
                {
                    // Review 566 #3641: legacy pre-lock tenant socket left behind after a base
                    // build drained/exited. Kernel confirmed `ECONNREFUSED` (no live listener on
                    // this inode), so adopt it under our exclusive `.lock/pin` on upgrade
                    // (outside the simulation).
                    match std::fs::remove_file(socket) {
                        Ok(()) => {}
                        Err(rm) if rm.kind() == std::io::ErrorKind::NotFound => {}
                        Err(rm) => return Err(rm),
                    }
                    publish_pinned(false)?;
                }
                Ok(_) => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::AlreadyExists,
                        format!("{} already exists", socket.display()),
                    ));
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                    publish_pinned(pinned.is_some())?;
                }
                Err(err) => return Err(err),
            }
        } else {
            // Host Unix socket link lives outside the simulation.
            std::fs::hard_link(&bound, socket)?;
        }
        // The moment it is at `socket`, which tests look at.
        fail::fail_point!("cladefsd::bound");
        Ok((listener, dev_ino))
    });
    // At `socket` (and `.lock/pin` for daemon sockets), or nowhere if it failed: staging goes.
    if let Err(err) = remove_unfinished(&private, &bound) {
        log::warn!("cladefsd: removing {}: {err}", private.display());
    }
    listener
}

/// Removes the directory `private` that [`bind_given`] binds in, and the socket `bound` in it,
/// whichever of them is there.
fn remove_unfinished(private: &Path, bound: &Path) -> std::io::Result<()> {
    let gone = |removed: std::io::Result<()>| match removed {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        removed => removed,
    };
    // Host Unix socket staging paths live outside the simulation.
    gone(std::fs::remove_file(bound))?;
    gone(std::fs::remove_dir(private))
}

/// Raises the process's limit of open files to the most it may: each cell it serves keeps its
/// own segments' and extents' files open, and its connection's (see the module's docs, TASK-34),
/// for every VM on the host, which the usual default of 1024 runs out of after a hundred or so.
/// cladefs: its doctor then warns of a limit under [`open_files_floor`] (board 14217).
pub fn raise_open_files_limit() -> std::io::Result<()> {
    let mut limit = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    // SAFETY: Plain system calls on a limit the process owns.
    unsafe {
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) != 0 {
            return Err(std::io::Error::last_os_error());
        }
        limit.rlim_cur = most_open_files(limit.rlim_max)?;
        if libc::setrlimit(libc::RLIMIT_NOFILE, &limit) != 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(())
}

/// cladefs: the most open files a process may set its limit to, given its hard limit `hard`:
/// that, on Linux; on macOS, whose hard limit is often unlimited, at most the kernel's most a
/// process (`kern.maxfilesperproc`), past which `setrlimit` refuses (board 13065).
fn most_open_files(hard: libc::rlim_t) -> std::io::Result<libc::rlim_t> {
    #[cfg(target_os = "macos")]
    {
        let mut most: libc::c_int = 0;
        let mut len = size_of::<libc::c_int>();
        // SAFETY: Reads an int-sized sysctl into `most`, of `len` bytes.
        let read = unsafe {
            libc::sysctlbyname(
                c"kern.maxfilesperproc".as_ptr(),
                (&raw mut most).cast(),
                &mut len,
                std::ptr::null_mut(),
                0,
            )
        };
        if read != 0 {
            return Err(std::io::Error::last_os_error());
        }
        let most = libc::rlim_t::try_from(most).map_err(std::io::Error::other)?;
        return Ok(hard.min(most));
    }
    #[cfg(not(target_os = "macos"))]
    Ok(hard)
}

/// cladefs: the cells a daemon has room to keep open at least, their files at their most (board
/// 8595): a host of a few hundred VMs, each a cell or more. On macOS a developer's machine, whose
/// VMs are few and whose processes macOS lets keep 10,240 files by default
/// (`kern.maxfilesperproc`): 32, so that a daemon a process embeds (libcladefs) starts there
/// without the machine's settings changed (board 13850).
pub const FLOOR_CELLS: u64 = if cfg!(target_os = "macos") { 32 } else { 256 };

/// cladefs: what a daemon keeps open of its own, beside its cells' files, at most: its sockets and
/// listeners, its log, its part cache's and its bucket's files and connections, its arenas' memfds.
pub(crate) const OWN_OPEN_FILES: u64 = 1024;

/// cladefs: the open files a cell keeps at most beside its segments', its sealed extents' and its
/// open extents' raw files (each `local_cell::Options::open_files`): its open segment's raw + log
/// (2), its prepared next segment's raw + log (2), up to 2 full segments kept open between commits
/// (board 12887), its directory handle and flock (2), its VM process's connection sockets and pidfd
/// (3), and transient flush syncs (`AT_ONCE` = 8) plus an active framing (1).
const CELL_OPEN_FILES_BESIDE: u64 = 20;

/// cladefs: the open files a cell keeps at most, as the daemon opens cells
/// (`cladefs_core::host_cell::options`), its VM process's connection's among them: its segments',
/// its sealed extents', its open extents' raw files (board 12555), and those beside
/// ([`CELL_OPEN_FILES_BESIDE`]). What the daemon's limit of open files is shared out by: its floor
/// ([`open_files_floor`]), and each connection's (`server::most_connections`, board 9975), which
/// opens one cell at most.
pub(crate) fn cell_open_files() -> u64 {
    let segments_and_extents = 3 * cladefs_core::host_cell::options().open_files as u64;
    segments_and_extents + CELL_OPEN_FILES_BESIDE
}

/// cladefs: the limit of open files (`RLIMIT_NOFILE`) under which the daemon's doctor warns (board
/// 14217; it refused to start before, board 8595): its own, and [`FLOOR_CELLS`] cells' at their
/// most. Under it, the daemon serves fewer connections at once (`server::most_connections`), not
/// answering `EMFILE` once its host is busy (TASK-79.35).
pub fn open_files_floor() -> u64 {
    OWN_OPEN_FILES + FLOOR_CELLS * cell_open_files()
}

#[cfg(test)]
mod tests;
