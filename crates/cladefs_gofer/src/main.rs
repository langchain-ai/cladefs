// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! `cladefs-gofer`: per-sandbox gVisor LISAFS/flipcall gofer (board 16864).
//!
//! Two operating modes:
//! 1. **Cladefs XFS cell via `unkernel` + `cladefsd` VM socket:**
//!    `cladefs-gofer --vm-socket PATH --cell TENANT/CELL --kernel CLADEFS_UNKERNEL_DAX [--memory-mib N] [--cpus N] [--read-only] (--listen UNIX_SOCK | --io-fd FD)`,
//!    whose helper's kernel runs `cladefs-guest lisafsd`, fused into it.
//! 2. **Direct host directory (for testing gVisor LISAFS/flipcall interop without `unkernel`):**
//!    `cladefs-gofer --root DIR --unconfined [--read-only] (--listen UNIX_SOCK | --io-fd FD)`
//!
//! It parses what a tenant controls (LISAFS from its client, and from `cladefs-lisafsd` in a guest
//! a crafted XFS can take over; `FIEMAP` maps that drive its DAX reads), so it confines itself
//! (board 17799): first it closes every descriptor it was handed but `--io-fd`; once its endpoint
//! is open and its helper spawned, before its guest mounts the tenant's disk, it holds every
//! thread of itself to `confine::Role::Gofer`, and fails hard if it can't. `--unconfined` is for a test or a debugging session alone, and says so;
//! `--root` needs it, as a process serving a host directory can't confine itself to it.

#[cfg(not(all(target_os = "linux", not(madsim))))]
fn main() {
    eprintln!("cladefs-gofer is supported on Linux (non-madsim) only");
    std::process::exit(1);
}

#[cfg(all(target_os = "linux", not(madsim)))]
fn main() {
    use cladefs_core::CellId;
    use cladefs_gofer::external_dax::DEFAULT_DAX_PRIVATE_MIB;
    use cladefs_gofer::runtime::{GoferVm, GoferVmConfig};
    use cladefs_gofer::transport::InProcessRpcBackend;
    use cladefs_lisafs_guest::DEFAULT_VSOCK_PORT;
    use cladefs_lisafs_guest::server::{
        Config, ExportRoot, RECOMMENDED_NOFILE_LIMIT, raise_nofile_limit,
    };
    use std::path::PathBuf;
    use std::str::FromStr as _;
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;

    let mut root: Option<PathBuf> = None;
    let mut vm_socket: Option<PathBuf> = None;
    let mut cell: Option<CellId> = None;
    let mut version: Option<u64> = None;
    let mut kernel: Option<PathBuf> = None;
    let mut memory_mib: u64 = 256;
    let mut cpus: u32 = 2;
    let mut dax_private_mib: u64 = DEFAULT_DAX_PRIVATE_MIB;
    let mut vsock_port: u32 = DEFAULT_VSOCK_PORT;
    let mut read_only = false;
    let mut listen_sock: Option<PathBuf> = None;
    let mut io_fd: Option<i32> = None;
    let mut unconfined = false;

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--root" => root = args.next().map(PathBuf::from),
            "--vm-socket" => vm_socket = args.next().map(PathBuf::from),
            "--cell" => {
                let s =
                    args.next().unwrap_or_else(|| usage("missing --cell TENANT/CELL[@VERSION]"));
                match s.rsplit_once('@') {
                    Some((cell_part, ver_part)) => {
                        cell = Some(
                            CellId::from_str(cell_part)
                                .unwrap_or_else(|e| usage(&format!("invalid --cell {s:?}: {e}"))),
                        );
                        if ver_part.is_empty() || !ver_part.bytes().all(|b| b.is_ascii_digit()) {
                            usage(&format!("invalid --cell version in {s:?}"));
                        }
                        let v: u64 = ver_part.parse().unwrap_or_else(|e| {
                            usage(&format!("invalid --cell version in {s:?}: {e}"))
                        });
                        if v == 0 {
                            usage(&format!("invalid --cell version 0 in {s:?}"));
                        }
                        version = Some(v);
                    }
                    None => {
                        cell = Some(
                            CellId::from_str(&s)
                                .unwrap_or_else(|e| usage(&format!("invalid --cell {s:?}: {e}"))),
                        );
                        version = None;
                    }
                }
            }
            "--kernel" => kernel = args.next().map(PathBuf::from),
            "--initrd" | "--lisafsd-bin" => usage(&format!(
                "{arg} was removed: cladefs-guest lisafsd is fused into cladefs-unkernel-dax \
                 (--kernel), which needs no initrd"
            )),
            "--wasm-cache" => usage(
                "--wasm-cache was removed: cladefs-unkernel-dax is compiled ahead of time and \
                 keeps no code cache (board 17799)",
            ),
            "--memory-mib" => {
                memory_mib = args
                    .next()
                    // Invalid numeric input follows the same path as an omitted option.
                    .and_then(|s| s.parse().ok())
                    .unwrap_or_else(|| usage("invalid --memory-mib"));
            }
            "--cpus" => {
                cpus = args
                    .next()
                    // Invalid numeric input follows the same path as an omitted option.
                    .and_then(|s| s.parse().ok())
                    .filter(|n| (1..=32).contains(n))
                    .unwrap_or_else(|| usage("invalid --cpus (1 to 32)"));
            }
            "--dax-private-mib" => {
                dax_private_mib = args
                    .next()
                    // Invalid numeric input follows the same path as an omitted option.
                    .and_then(|s| s.parse().ok())
                    .unwrap_or_else(|| usage("invalid --dax-private-mib"));
            }
            "--vsock-port" => {
                vsock_port = args
                    .next()
                    // Invalid numeric input follows the same path as an omitted option.
                    .and_then(|s| s.parse().ok())
                    .unwrap_or_else(|| usage("invalid --vsock-port"));
            }
            "--read-only" | "--ro" => read_only = true,
            "--listen" => listen_sock = args.next().map(PathBuf::from),
            "--io-fd" => {
                io_fd = Some(
                    args.next()
                        // Invalid numeric input follows the same path as an omitted option.
                        .and_then(|s| s.parse().ok())
                        .unwrap_or_else(|| usage("invalid --io-fd")),
                );
            }
            "--unconfined" => unconfined = true,
            "-h" | "--help" => {
                eprintln!(
                    "usage:\n  \
                     cladefs-gofer --vm-socket PATH --cell TENANT/CELL --kernel PATH [--memory-mib N] [--cpus N] [--dax-private-mib N] [--read-only] (--listen PATH | --io-fd FD)\n  \
                     cladefs-gofer --root DIR --unconfined [--read-only] (--listen PATH | --io-fd FD)\n\n\
                     options:\n  \
                     --memory-mib N         Guest RAM cap in MiB (default: 256)\n  \
                     --cpus N               Guest CPUs, each a thread of the helper (default: 2)\n  \
                     --dax-private-mib N    Anonymous/private DAX page cap in MiB before reclaim (default: 64; 0 disables reclaim)\n  \
                     --unconfined           Skip confining this process (seccomp): for a test or debugging alone\n\n\
                     cgroup memory.max guidance: memory_mib + dax_private_mib + 320 MiB (e.g. 640 MiB at defaults)."
                );
                std::process::exit(0);
            }
            other => usage(&format!("unknown argument: {other}")),
        }
    }

    // What a launcher left open is not this process's: keep only `--io-fd` and any descriptor
    // explicitly handed for `--kernel` via `/proc/self/fd/N` or `/dev/fd/N` (board 17799). That
    // binary descriptor is closed right after spawning the helper, before confining the gofer.
    let mut handed: Vec<i32> = io_fd.into_iter().collect();
    let kernel_fd =
        if root.is_some() { None } else { kernel.as_deref().and_then(inherited_path_fd) };
    if let Some(fd) = kernel_fd {
        if Some(fd) == io_fd {
            usage(&format!(
                "--io-fd {fd} cannot also be passed as {}",
                kernel.as_deref().unwrap().display()
            ));
        }
        handed.push(fd);
    }
    if let Err(err) = confine::close_inherited(&handed) {
        usage(&format!("closing inherited descriptors but {handed:?}: {err}"));
    }

    // Clear process umask before serving: gVisor's Sentry already applies the sandbox process's
    // umask to LISAFS create modes (matching upstream runsc gofer).
    // SAFETY: `umask` is safe to invoke at single-threaded process startup.
    unsafe {
        libc::umask(0);
    }

    // Raise RLIMIT_NOFILE above Linux's default 1024 soft limit for `--root` mode and flipcall
    // channel sockets when gVisor's Sentry caches thousands of dentries.
    raise_nofile_limit(RECOMMENDED_NOFILE_LIMIT);

    let stop = Arc::new(AtomicBool::new(false));
    install_signal_handlers(Arc::clone(&stop));

    if let Some(root_dir) = root {
        if !unconfined {
            usage(
                "--root serves a host directory from this process, which can't confine itself \
                 to it: it is for tests, with --unconfined",
            );
        }
        warn_unconfined();
        let export = match ExportRoot::open(
            &root_dir,
            Config { read_only, shared_session: false, ..Default::default() },
        ) {
            Ok(e) => Arc::new(e),
            Err(err) => {
                eprintln!("cladefs-gofer: open root {}: {err}", root_dir.display());
                std::process::exit(1);
            }
        };
        let backend = Arc::new(InProcessRpcBackend::new(export));
        let served = Endpoint::open(listen_sock, io_fd).and_then(|e| e.serve(backend, stop));
        if let Err(err) = served {
            eprintln!("cladefs-gofer: serve failed: {err}");
            std::process::exit(1);
        }
        return;
    }

    let vm_socket = vm_socket.unwrap_or_else(|| usage("missing --vm-socket PATH (or --root DIR)"));
    let cell = cell.unwrap_or_else(|| usage("missing --cell TENANT/CELL[@VERSION]"));
    if version.is_some() && !read_only {
        usage("--cell TENANT/CELL@VERSION requires --read-only");
    }
    let kernel = kernel.unwrap_or_else(|| usage("missing --kernel PATH"));

    let mut cfg = GoferVmConfig::new(kernel);
    cfg.memory_mib = memory_mib;
    cfg.cpus = cpus;
    cfg.dax_private_mib = dax_private_mib;
    cfg.read_only = read_only;
    cfg.version = version;
    cfg.vsock_port = vsock_port;

    let endpoint = Endpoint::open(listen_sock, io_fd).unwrap_or_else(|err| {
        eprintln!("cladefs-gofer: opening its endpoint: {err}");
        std::process::exit(1);
    });
    let starting = match GoferVm::spawn_external(&vm_socket, cell, &cfg) {
        Ok(starting) => starting,
        Err(err) => {
            eprintln!("cladefs-gofer: starting unkernel XFS gofer: {err:#}");
            std::process::exit(1);
        }
    };
    if let Some(fd) = kernel_fd {
        // SAFETY: `fd` was validated as a launcher-handed binary descriptor (`>= 3`) distinct from
        // `--io-fd` and is no longer needed once the helper has been spawned.
        unsafe {
            libc::close(fd);
        }
    }

    // Its endpoint is open and its helper spawned, its guest booting: from here, before the guest
    // mounts the tenant's disk and speaks, it touches only what it holds.
    if unconfined {
        warn_unconfined();
    } else {
        use std::os::fd::AsRawFd as _;
        let helper = starting.helper_pidfd().as_raw_fd();
        let role = confine::Role::Gofer { helper, listener: endpoint.listener() };
        if let Err(err) = confine::confine(role) {
            eprintln!("cladefs-gofer: confining itself (seccomp): {err}");
            // Dropping it stops the helper.
            drop(starting);
            std::process::exit(1);
        }
    }
    let gofer_vm = match starting.ready() {
        Ok(vm) => vm,
        Err(err) => {
            eprintln!("cladefs-gofer: starting unkernel XFS gofer: {err:#}");
            std::process::exit(1);
        }
    };

    let boot_stats = gofer_vm.boot_stats();
    if std::env::var_os("CLADEFS_GOFER_STATS").is_some() {
        eprintln!("cladefs-gofer: boot {boot_stats:?}");
    }
    let backend = gofer_vm.rpc_backend();
    let backend_stats = Arc::clone(&backend);
    let serve_res = endpoint.serve(backend, stop);
    if std::env::var_os("CLADEFS_GOFER_STATS").is_some()
        && let Some(stats) = backend_stats.last_fiemap_stats()
    {
        eprintln!("cladefs-gofer: fiemap {stats:?}");
    }
    let stop_res = gofer_vm.stop();
    if let Err(err) = serve_res {
        eprintln!("cladefs-gofer: serve failed: {err}");
        std::process::exit(1);
    }
    if let Err(err) = stop_res {
        eprintln!("cladefs-gofer: clean shutdown failed: {err:#}");
        std::process::exit(1);
    }
}

/// Where the gofer's client is: a socket it listens on (`--listen`), or one connection it was
/// handed (`--io-fd`).
#[cfg(all(target_os = "linux", not(madsim)))]
enum Endpoint {
    Listener { socket: std::os::fd::OwnedFd, path: std::path::PathBuf },
    Connection(std::os::fd::OwnedFd),
}

#[cfg(all(target_os = "linux", not(madsim)))]
impl Endpoint {
    fn open(listen_sock: Option<std::path::PathBuf>, io_fd: Option<i32>) -> std::io::Result<Self> {
        use std::os::fd::{FromRawFd as _, OwnedFd};
        use std::os::unix::net::UnixListener;

        match (listen_sock, io_fd) {
            (Some(path), None) => {
                let socket = OwnedFd::from(UnixListener::bind(&path)?);
                Ok(Self::Listener { socket, path })
            }
            (None, Some(fd)) => {
                if fd < 3 {
                    return Err(std::io::Error::from_raw_os_error(libc::EBADF));
                }
                // SAFETY: The caller handed this process the pre-connected Unix socket `fd`, which
                // `confine::close_inherited` kept open.
                let sock = unsafe { OwnedFd::from_raw_fd(fd) };
                // A stream socket alone: a datagram one sends wherever a message's address names,
                // which a confined gofer must not reach.
                let mut kind: libc::c_int = 0;
                let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
                // SAFETY: `getsockopt` writes an int and its length into the locals given.
                let rc = unsafe {
                    libc::getsockopt(
                        fd,
                        libc::SOL_SOCKET,
                        libc::SO_TYPE,
                        (&raw mut kind).cast(),
                        &mut len,
                    )
                };
                if rc != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if kind != libc::SOCK_STREAM {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        format!("--io-fd {fd} is not a stream socket (type {kind})"),
                    ));
                }
                Ok(Self::Connection(sock))
            }
            (Some(_), Some(_)) => usage("pass only one of --listen or --io-fd"),
            (None, None) => usage("missing --listen PATH or --io-fd FD"),
        }
    }

    /// The listening socket, the one a confined gofer may `accept` on.
    fn listener(&self) -> Option<std::os::fd::RawFd> {
        use std::os::fd::AsRawFd as _;
        match self {
            Self::Listener { socket, .. } => Some(socket.as_raw_fd()),
            Self::Connection(_) => None,
        }
    }

    fn serve<B: cladefs_gofer::transport::RpcBackend>(
        self,
        backend: std::sync::Arc<B>,
        stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    ) -> std::io::Result<()> {
        use cladefs_gofer::transport::{serve_connection, serve_unix_listener};
        use std::os::fd::AsRawFd as _;

        match self {
            Self::Listener { socket, path } => {
                eprintln!("cladefs-gofer: ready unix:{}", path.display());
                serve_unix_listener(socket, backend, stop)
            }
            Self::Connection(sock) => {
                eprintln!("cladefs-gofer: ready io-fd:{}", sock.as_raw_fd());
                serve_connection(sock, backend, stop)
            }
        }
    }
}

#[cfg(all(target_os = "linux", not(madsim)))]
fn inherited_path_fd(path: &std::path::Path) -> Option<i32> {
    let text = path.to_str()?;
    let rest = text.strip_prefix("/proc/self/fd/").or_else(|| text.strip_prefix("/dev/fd/"))?;
    if rest.is_empty() || !rest.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    // Non-numeric or out-of-range suffixes are ordinary paths, not inherited descriptors.
    let fd: i32 = rest.parse().ok()?;
    (fd >= 3).then_some(fd)
}

#[cfg(all(target_os = "linux", not(madsim)))]
fn warn_unconfined() {
    eprintln!(
        "cladefs-gofer: WARNING: running unconfined (--unconfined), for a test or debugging \
         alone: a client or guest that takes this process over reaches all its user can"
    );
}

#[cfg(all(target_os = "linux", not(madsim)))]
fn usage(msg: &str) -> ! {
    eprintln!("cladefs-gofer: {msg}");
    std::process::exit(2);
}

#[cfg(all(target_os = "linux", not(madsim)))]
static STOP_FLAG: std::sync::OnceLock<std::sync::Arc<std::sync::atomic::AtomicBool>> =
    std::sync::OnceLock::new();

#[cfg(all(target_os = "linux", not(madsim)))]
extern "C" fn handle_signal(_sig: libc::c_int) {
    if let Some(flag) = STOP_FLAG.get() {
        flag.store(true, std::sync::atomic::Ordering::Release);
    }
}

#[cfg(all(target_os = "linux", not(madsim)))]
fn install_signal_handlers(stop: std::sync::Arc<std::sync::atomic::AtomicBool>) {
    // The first signal handler owns the stop flag.
    let _ = STOP_FLAG.set(stop);
    // SAFETY: `handle_signal` only stores to an `AtomicBool`.
    unsafe {
        libc::signal(libc::SIGTERM, handle_signal as *const () as libc::sighandler_t);
        libc::signal(libc::SIGINT, handle_signal as *const () as libc::sighandler_t);
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
    }
}
