// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! `cladefs-lisafsd`: in-guest gVisor LISAFS server binary for `cladefs-gofer` (board 16864).
//!
//! Usage:
//!   `cladefs-lisafsd --root DIR (--vsock PORT | --unix PATH | --tcp ADDR) [--read-only] [--shared-session]`

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("cladefs-lisafsd is supported on Linux only");
    std::process::exit(1);
}

#[cfg(target_os = "linux")]
fn main() {
    use cladefs_lisafs_guest::DEFAULT_VSOCK_PORT;
    use cladefs_lisafs_guest::server::{
        Config, ExportRoot, RECOMMENDED_NOFILE_LIMIT, bind_vsock, raise_nofile_limit,
        serve_listener,
    };
    use std::net::TcpListener;
    use std::os::fd::OwnedFd;
    use std::os::unix::net::UnixListener;
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    // Clear process umask: gVisor's Sentry has already applied the sandbox process's umask to
    // LISAFS create modes before sending them over the wire.
    // SAFETY: `umask` is safe to invoke at single-threaded process startup.
    unsafe {
        libc::umask(0);
    }

    // Raise RLIMIT_NOFILE above Linux's default 1024 soft limit: gVisor's Sentry dentry cache
    // holds one `O_PATH` ControlFD per cached file (up to `MAX_FDS` = 65,536).
    raise_nofile_limit(RECOMMENDED_NOFILE_LIMIT);

    enum Listen {
        Vsock(u32),
        Unix(PathBuf),
        Tcp(String),
    }

    let mut root: Option<PathBuf> = None;
    let mut listen: Option<Listen> = None;
    let mut read_only = false;
    let mut shared_session = false;

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--root" => {
                root = args.next().map(PathBuf::from);
            }
            "--vsock" => {
                let port: u32 = args
                    .next()
                    .and_then(|s| s.parse().ok())
                    .unwrap_or_else(|| usage("invalid --vsock PORT"));
                listen = Some(Listen::Vsock(port));
            }
            "--unix" => {
                let path =
                    args.next().map(PathBuf::from).unwrap_or_else(|| usage("missing --unix PATH"));
                listen = Some(Listen::Unix(path));
            }
            "--tcp" => {
                let addr = args.next().unwrap_or_else(|| usage("missing --tcp ADDR"));
                listen = Some(Listen::Tcp(addr));
            }
            "--read-only" | "--ro" => {
                read_only = true;
            }
            "--shared-session" => {
                shared_session = true;
            }
            "-h" | "--help" => {
                eprintln!(
                    "usage: cladefs-lisafsd --root DIR [--vsock PORT | --unix PATH | --tcp ADDR] [--read-only] [--shared-session]"
                );
                std::process::exit(0);
            }
            other => usage(&format!("unknown argument: {other}")),
        }
    }

    let root_path = root.unwrap_or_else(|| usage("missing --root DIR"));
    let listen = listen.unwrap_or(Listen::Vsock(DEFAULT_VSOCK_PORT));

    let stop = Arc::new(AtomicBool::new(false));
    install_signal_handlers(Arc::clone(&stop));

    let export = match ExportRoot::open(
        &root_path,
        Config { read_only, shared_session, ..Default::default() },
    ) {
        Ok(e) => Arc::new(e),
        Err(err) => {
            eprintln!("cladefs-lisafsd: open root {}: {err}", root_path.display());
            std::process::exit(1);
        }
    };

    let listener_fd: OwnedFd = match listen {
        Listen::Vsock(port) => match bind_vsock(port) {
            Ok(fd) => {
                eprintln!("cladefs-lisafsd: ready vsock:{port} root={}", root_path.display());
                fd
            }
            Err(err) => {
                eprintln!("cladefs-lisafsd: bind vsock:{port}: {err}");
                std::process::exit(1);
            }
        },
        Listen::Unix(path) => match UnixListener::bind(&path) {
            Ok(l) => {
                eprintln!(
                    "cladefs-lisafsd: ready unix:{} root={}",
                    path.display(),
                    root_path.display()
                );
                OwnedFd::from(l)
            }
            Err(err) => {
                eprintln!("cladefs-lisafsd: bind unix:{}: {err}", path.display());
                std::process::exit(1);
            }
        },
        Listen::Tcp(addr) => match TcpListener::bind(&addr) {
            Ok(l) => {
                let bound = l.local_addr().map(|a| a.to_string()).unwrap_or(addr);
                eprintln!("cladefs-lisafsd: ready tcp:{bound} root={}", root_path.display());
                OwnedFd::from(l)
            }
            Err(err) => {
                eprintln!("cladefs-lisafsd: bind tcp:{addr}: {err}");
                std::process::exit(1);
            }
        },
    };

    if let Err(err) = serve_listener(listener_fd, export, Arc::clone(&stop)) {
        eprintln!("cladefs-lisafsd: serve failed: {err}");
        std::process::exit(1);
    }

    if stop.load(Ordering::Acquire) {
        eprintln!("cladefs-lisafsd: stopped");
    }
}

#[cfg(target_os = "linux")]
fn usage(msg: &str) -> ! {
    eprintln!("cladefs-lisafsd: {msg}");
    eprintln!(
        "usage: cladefs-lisafsd --root DIR [--vsock PORT | --unix PATH | --tcp ADDR] [--read-only] [--shared-session]"
    );
    std::process::exit(2);
}

#[cfg(target_os = "linux")]
static STOP_FLAG: std::sync::OnceLock<std::sync::Arc<std::sync::atomic::AtomicBool>> =
    std::sync::OnceLock::new();

#[cfg(target_os = "linux")]
extern "C" fn handle_signal(_sig: libc::c_int) {
    if let Some(flag) = STOP_FLAG.get() {
        flag.store(true, std::sync::atomic::Ordering::Release);
    }
}

#[cfg(target_os = "linux")]
fn install_signal_handlers(stop: std::sync::Arc<std::sync::atomic::AtomicBool>) {
    let _ = STOP_FLAG.set(stop);
    // SAFETY: `handle_signal` only touches an `AtomicBool` (async-signal-safe).
    unsafe {
        libc::signal(libc::SIGTERM, handle_signal as *const () as libc::sighandler_t);
        libc::signal(libc::SIGINT, handle_signal as *const () as libc::sighandler_t);
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
    }
}
