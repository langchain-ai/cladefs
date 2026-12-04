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

mod boot;
pub mod cells;
/// cladefs: what a simulated daemon's node says as it dies where a daemon's process exits for good
/// (`std::process::exit`): its simulation starts the node again on it, as a host's supervisor starts
/// a daemon that exited (board 14567).
pub const EXITS: &str = "cladefsd exits";
pub use cladefs_wire::client;
pub use cladefs_wire::codec;
pub mod control;
mod daemon;
pub use cladefs_wire::device;
pub mod disk;
pub mod disks;
pub mod doctor;
pub mod drain;
// cladefs: libcladefs's, outside the simulation (board 13909).
#[cfg(not(madsim))]
pub mod embedded;
pub mod events;
pub mod governor;
mod grants;
mod grpc;
/// cladefs: a simulated guest's connection, under madsim (doc-24, TASK-685.6).
#[cfg(madsim)]
pub mod guest;
/// cladefs: what a daemon holds that mirrors what it keeps durable, for the madsim world's
/// reopening (board 15001).
#[cfg(madsim)]
pub mod held;
mod http;
pub mod logging;
pub mod memory;
#[cfg(all(any(target_os = "linux", target_os = "macos"), not(madsim)))]
pub mod memory_backend;
pub mod metrics;
pub mod migration;
pub mod otel;
pub mod peers;
mod pool;
pub mod process;
pub mod promote;
mod quota;
mod reads;
pub mod rewind_faults;
mod run;
pub mod server;
mod stats;
mod storage;
mod telemetry;
pub use cladefs_wire::wire;
#[cfg(all(any(test, feature = "testing"), not(madsim)))]
pub mod testing_control;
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
pub use daemon::VmSocketGuard;
pub use device::DaemonDevice;
pub use http::Pages;
#[cfg(not(madsim))]
pub use http::serve_http;
pub use run::supervised;
pub use server::Tenant;
#[cfg(not(madsim))]
pub use server::{serve, serve_tenant};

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
/// (board 5227 / TASK-727, review 494 #3100/#3101). Field order guarantees `listener` is closed
/// before `_lock` releases `flock`.
#[cfg(not(madsim))]
pub(crate) struct OwnedListener {
    pub listener: UnixListener,
    pub _lock: std::fs::File,
}

/// Binds a daemon-owned socket (VM or control socket) at `socket` with mode `0600`, holding an
/// exclusive non-blocking `flock` on `.{name}.lock` from before stale-socket cleanup through
/// publication and listener teardown (board 5227 / TASK-727, review 494 #3100/#3101/#3102/#3110).
///
/// - If another live daemon owns `.{name}.lock`, fails immediately with `AlreadyExists` without
///   probing or touching `socket` (avoiding concurrent-restart unlinks and Darwin's full-backlog
///   `ECONNREFUSED` ambiguity).
/// - Otherwise, if an existing non-symlink Unix socket at `socket` refuses connections
///   (`ECONNREFUSED`, e.g. from a SIGKILLed daemon), unlinks it under the lock and rebinds.
#[cfg(not(madsim))]
pub(crate) fn bind_daemon_socket(socket: impl AsRef<Path>) -> std::io::Result<OwnedListener> {
    let socket = socket.as_ref();
    let lock = lock_daemon_socket(socket)?;
    let listener = bind_given_inner(socket, 0o600, None, None, true)?;
    Ok(OwnedListener { listener, _lock: lock })
}

/// Acquires an exclusive non-blocking `flock` on `.{name}.lock` beside `socket`, returning
/// `AlreadyExists` if another live owner already holds it.
#[cfg(not(madsim))]
fn lock_daemon_socket(socket: &Path) -> std::io::Result<std::fs::File> {
    use std::os::fd::AsRawFd as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    let name = socket.file_name().ok_or(std::io::ErrorKind::InvalidInput)?;
    let mut lock_name = std::ffi::OsString::from(".");
    lock_name.push(name);
    lock_name.push(".lock");
    let lock_path = socket.with_file_name(lock_name);
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&lock_path)?;
    // SAFETY: `file` is a valid open file descriptor owned by this function.
    let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if rc < 0 {
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::WouldBlock {
            return Err(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                format!("{} is already served by a live daemon", socket.display()),
            ));
        }
        return Err(err);
    }
    Ok(file)
}

/// A listener at `socket`, of mode `mode` and given to `uid` and `gid` where given, from the moment
/// it is there, whatever the process's umask and whatever its other threads do (TASK-159): bound
/// in a directory beside it that this process's user alone may enter, given its mode and owner
/// there, and only then linked at `socket`, which fails with `EEXIST` if anything is there already,
/// as a running daemon's socket or a one-shot VM memory socket (`ServeMemory`, review 494 #3102).
/// A directory a process stopped mid-way left goes first.
///
/// Not under a umask set around the bind, which is the process's, all its threads': another
/// thread's file would take it, and a grant comes while they serve.
pub(crate) fn bind_given(
    socket: &Path,
    mode: u32,
    uid: Option<u32>,
    gid: Option<u32>,
) -> std::io::Result<UnixListener> {
    bind_given_inner(socket, mode, uid, gid, false)
}

fn bind_given_inner(
    socket: &Path,
    mode: u32,
    uid: Option<u32>,
    gid: Option<u32>,
    reclaim_stale: bool,
) -> std::io::Result<UnixListener> {
    use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};
    let name = socket.file_name().ok_or(std::io::ErrorKind::InvalidInput)?;
    // `socket`'s path and 3 bytes more, as a socket's path is short (108 bytes, with its NUL).
    let mut hidden = std::ffi::OsString::from(".");
    hidden.push(name);
    let private = socket.with_file_name(hidden);
    let bound = private.join("s");
    remove_unfinished(&private, &bound)?;
    std::fs::DirBuilder::new().mode(0o700).create(&private)?;
    let listener = UnixListener::bind(&bound).and_then(|listener| {
        std::os::unix::fs::chown(&bound, uid, gid)?;
        std::fs::set_permissions(&bound, std::fs::Permissions::from_mode(mode))?;
        match std::fs::hard_link(&bound, socket) {
            Ok(()) => {}
            Err(err) if reclaim_stale && err.kind() == std::io::ErrorKind::AlreadyExists => {
                if is_stale_socket(socket)? {
                    // Board 5227 (TASK-727): a dead daemon (e.g. SIGKILL) left a stale socket at
                    // `socket`; probe confirmed no live listener (`ConnectionRefused`), so remove
                    // it under the daemon socket lock and link our freshly bound socket atomically.
                    match std::fs::remove_file(socket) {
                        Ok(()) => {}
                        Err(rm) if rm.kind() == std::io::ErrorKind::NotFound => {}
                        Err(rm) => return Err(rm),
                    }
                    std::fs::hard_link(&bound, socket)?;
                } else {
                    return Err(err);
                }
            }
            Err(err) => return Err(err),
        }
        // The moment it is at `socket`, which tests look at.
        fail::fail_point!("cladefsd::bound");
        Ok(listener)
    });
    // At `socket` alone, or nowhere if it failed: where it was bound goes.
    if let Err(err) = remove_unfinished(&private, &bound) {
        log::warn!("cladefsd: removing {}: {err}", private.display());
    }
    listener
}

/// Returns `Ok(true)` only when `socket` is an existing non-symlink Unix domain socket with no
/// live listener (`connect` fails with `ConnectionRefused`), or was already removed (`NotFound`),
/// leaving live sockets and non-socket files untouched (`Ok(false)`) and propagating unexpected
/// operational errors such as `EMFILE` (board 5227 / TASK-727, review 494 #3110). Uses a
/// non-blocking socket so a wedged live listener with a full accept queue fails fast instead of
/// blocking startup.
fn is_stale_socket(socket: &Path) -> std::io::Result<bool> {
    use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
    use std::os::unix::ffi::OsStrExt as _;
    use std::os::unix::fs::FileTypeExt as _;
    let meta = match std::fs::symlink_metadata(socket) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(true),
        Err(err) => return Err(err),
    };
    if !meta.file_type().is_socket() {
        return Ok(false);
    }
    let path_bytes = socket.as_os_str().as_bytes();
    if path_bytes.contains(&0) {
        return Ok(false);
    }
    // SAFETY: `sockaddr_un` is a plain C struct where all-zero bytes are valid before filling.
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    if path_bytes.len() >= addr.sun_path.len() {
        return Ok(false);
    }
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    for (dst, &src) in addr.sun_path.iter_mut().zip(path_bytes.iter()) {
        *dst = src as libc::c_char;
    }
    #[cfg(target_os = "linux")]
    let sock_type = libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC;
    #[cfg(not(target_os = "linux"))]
    let sock_type = libc::SOCK_STREAM;
    // SAFETY: Creates an unconnected AF_UNIX SOCK_STREAM fd immediately wrapped in `OwnedFd`.
    let raw = unsafe { libc::socket(libc::AF_UNIX, sock_type, 0) };
    if raw < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `raw` is a newly created valid fd owned exclusively by this function.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    #[cfg(not(target_os = "linux"))]
    {
        // SAFETY: `fd` is a valid open socket descriptor owned by this function.
        let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFL) };
        if flags < 0
            // SAFETY: `fd` is valid and `flags | O_NONBLOCK` sets non-blocking mode portably.
            || unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0
            // SAFETY: `fd` is valid and `FD_CLOEXEC` prevents leaking across concurrent execs.
            || unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) } < 0
        {
            return Err(std::io::Error::last_os_error());
        }
    }
    let addr_len = (std::mem::offset_of!(libc::sockaddr_un, sun_path) + path_bytes.len() + 1)
        as libc::socklen_t;
    // SAFETY: `addr` is a NUL-terminated `sockaddr_un` of length `addr_len`.
    let rc = unsafe {
        libc::connect(fd.as_raw_fd(), (&raw const addr).cast::<libc::sockaddr>(), addr_len)
    };
    if rc == 0 {
        return Ok(false);
    }
    let err = std::io::Error::last_os_error();
    match err.kind() {
        std::io::ErrorKind::ConnectionRefused | std::io::ErrorKind::NotFound => Ok(true),
        std::io::ErrorKind::WouldBlock
        | std::io::ErrorKind::Interrupted
        | std::io::ErrorKind::PermissionDenied
        | std::io::ErrorKind::ConnectionReset => Ok(false),
        _ => match err.raw_os_error() {
            Some(libc::EINPROGRESS | libc::EPROTOTYPE) => Ok(false),
            _ => Err(err),
        },
    }
}

/// Removes the directory `private` that [`bind_given`] binds in, and the socket `bound` in it,
/// whichever of them is there.
fn remove_unfinished(private: &Path, bound: &Path) -> std::io::Result<()> {
    let gone = |removed: std::io::Result<()>| match removed {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        removed => removed,
    };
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
