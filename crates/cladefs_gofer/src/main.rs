// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! `cladefs-gofer`: per-sandbox gVisor LISAFS/flipcall gofer (board 16864).
//!
//! Two operating modes:
//! 1. **Cladefs XFS cell via `unkernel` + `cladefsd` VM socket:**
//!    `cladefs-gofer --vm-socket PATH --cell TENANT/CELL --kernel UNKERNEL.WASM --lisafsd-bin PATH [--wasm-cache PATH] [--initrd PATH] [--memory-mib N] [--read-only] (--listen UNIX_SOCK | --io-fd FD)`
//! 2. **Direct host directory (for testing gVisor LISAFS/flipcall interop without `unkernel`):**
//!    `cladefs-gofer --root DIR [--read-only] (--listen UNIX_SOCK | --io-fd FD)`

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

    // Clear process umask before serving: gVisor's Sentry already applies the sandbox process's
    // umask to LISAFS create modes (matching upstream runsc gofer).
    // SAFETY: `umask` is safe to invoke at single-threaded process startup.
    unsafe {
        libc::umask(0);
    }

    // Raise RLIMIT_NOFILE above Linux's default 1024 soft limit for `--root` mode and flipcall
    // channel sockets when gVisor's Sentry caches thousands of dentries.
    raise_nofile_limit(RECOMMENDED_NOFILE_LIMIT);

    let mut root: Option<PathBuf> = None;
    let mut vm_socket: Option<PathBuf> = None;
    let mut cell: Option<CellId> = None;
    let mut kernel: Option<PathBuf> = None;
    let mut initrd: Option<PathBuf> = None;
    let mut lisafsd_bin: Option<PathBuf> = None;
    let mut wasm_cache: Option<PathBuf> = None;
    let mut memory_mib: u64 = 256;
    let mut dax_private_mib: u64 = DEFAULT_DAX_PRIVATE_MIB;
    let mut vsock_port: u32 = DEFAULT_VSOCK_PORT;
    let mut read_only = false;
    let mut listen_sock: Option<PathBuf> = None;
    let mut io_fd: Option<i32> = None;

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--root" => root = args.next().map(PathBuf::from),
            "--vm-socket" => vm_socket = args.next().map(PathBuf::from),
            "--cell" => {
                let s = args.next().unwrap_or_else(|| usage("missing --cell TENANT/CELL"));
                cell = Some(
                    CellId::from_str(&s)
                        .unwrap_or_else(|e| usage(&format!("invalid --cell {s:?}: {e}"))),
                );
            }
            "--kernel" => kernel = args.next().map(PathBuf::from),
            "--initrd" => initrd = args.next().map(PathBuf::from),
            "--lisafsd-bin" => lisafsd_bin = args.next().map(PathBuf::from),
            "--wasm-cache" => wasm_cache = args.next().map(PathBuf::from),
            "--memory-mib" => {
                memory_mib = args
                    .next()
                    // Invalid numeric input follows the same path as an omitted option.
                    .and_then(|s| s.parse().ok())
                    .unwrap_or_else(|| usage("invalid --memory-mib"));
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
            "-h" | "--help" => {
                eprintln!(
                    "usage:\n  \
                     cladefs-gofer --vm-socket PATH --cell TENANT/CELL --kernel PATH --lisafsd-bin PATH [--wasm-cache PATH] [--initrd PATH] [--memory-mib N] [--dax-private-mib N] [--read-only] (--listen PATH | --io-fd FD)\n  \
                     cladefs-gofer --root DIR [--read-only] (--listen PATH | --io-fd FD)\n\n\
                     options:\n  \
                     --wasm-cache PATH      Shared V8 compiled Wasm cache file (atomic O_EXCL tmp + rename; safe across concurrent gofers in one trust domain; mount read-only when shared across untrusted sandboxes)\n  \
                     --memory-mib N         Guest RAM cap in MiB (default: 256)\n  \
                     --dax-private-mib N    Anonymous/private DAX page cap in MiB before reclaim (default: 64; 0 disables reclaim)\n\n\
                     cgroup memory.max guidance: memory_mib + dax_private_mib + 320 MiB (e.g. 640 MiB at defaults)."
                );
                std::process::exit(0);
            }
            other => usage(&format!("unknown argument: {other}")),
        }
    }

    let stop = Arc::new(AtomicBool::new(false));
    install_signal_handlers(Arc::clone(&stop));

    if let Some(root_dir) = root {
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
        if let Err(err) = serve_endpoint(listen_sock, io_fd, backend, stop) {
            eprintln!("cladefs-gofer: serve failed: {err}");
            std::process::exit(1);
        }
        return;
    }

    let vm_socket = vm_socket.unwrap_or_else(|| usage("missing --vm-socket PATH (or --root DIR)"));
    let cell = cell.unwrap_or_else(|| usage("missing --cell TENANT/CELL"));
    let kernel = kernel.unwrap_or_else(|| usage("missing --kernel PATH"));
    let lisafsd_bin = lisafsd_bin.unwrap_or_else(|| usage("missing --lisafsd-bin PATH"));

    let mut cfg = GoferVmConfig::new(kernel, lisafsd_bin);
    cfg.initrd = initrd;
    cfg.wasm_cache = wasm_cache;
    cfg.memory_mib = memory_mib;
    cfg.dax_private_mib = dax_private_mib;
    cfg.read_only = read_only;
    cfg.vsock_port = vsock_port;

    let gofer_vm = match GoferVm::start_external(&vm_socket, cell, &cfg) {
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
    let serve_res = serve_endpoint(listen_sock, io_fd, backend, stop);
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

#[cfg(all(target_os = "linux", not(madsim)))]
fn serve_endpoint<B: cladefs_gofer::transport::RpcBackend>(
    listen_sock: Option<std::path::PathBuf>,
    io_fd: Option<i32>,
    backend: std::sync::Arc<B>,
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
) -> std::io::Result<()> {
    use cladefs_gofer::transport::{serve_connection, serve_unix_listener};
    use std::os::fd::{FromRawFd as _, OwnedFd};
    use std::os::unix::net::UnixListener;

    match (listen_sock, io_fd) {
        (Some(path), None) => {
            let listener = UnixListener::bind(&path)?;
            eprintln!("cladefs-gofer: ready unix:{}", path.display());
            serve_unix_listener(OwnedFd::from(listener), backend, stop)
        }
        (None, Some(fd)) => {
            if fd < 0 {
                return Err(std::io::Error::from_raw_os_error(libc::EBADF));
            }
            // SAFETY: Caller explicitly handed ownership of pre-connected Unix socket `fd`.
            let sock = unsafe { OwnedFd::from_raw_fd(fd) };
            eprintln!("cladefs-gofer: ready io-fd:{fd}");
            serve_connection(sock, backend, stop)
        }
        (Some(_), Some(_)) => usage("pass only one of --listen or --io-fd"),
        (None, None) => usage("missing --listen PATH or --io-fd FD"),
    }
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
