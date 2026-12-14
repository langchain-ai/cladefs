// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! `cladefs-9pd`: in-guest 9P2000.L server binary for `cladefsd`'s `Serve9p` exports (board 16073).
//!
//! Usage:
//!   `cladefs-9pd --root DIR (--vsock PORT | --unix PATH | --tcp ADDR) [--read-only]`

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("cladefs-9pd is supported on Linux only");
    std::process::exit(1);
}

#[cfg(target_os = "linux")]
fn main() {
    use cladefs_9p_guest::DEFAULT_VSOCK_PORT;
    use cladefs_9p_guest::server::{Config, ExportRoot, bind_vsock, serve_listener};
    use std::net::TcpListener;
    use std::os::fd::OwnedFd;
    use std::os::unix::net::UnixListener;
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    enum Listen {
        Vsock(u32),
        Unix(PathBuf),
        Tcp(String),
    }

    let mut root: Option<PathBuf> = None;
    let mut listen: Option<Listen> = None;
    let mut read_only = false;

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--root" => {
                root = args.next().map(PathBuf::from);
            }
            "--vsock" => {
                let port: u32 = args
                    .next()
                    // Invalid numeric input follows the same path as an omitted option.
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
            "-h" | "--help" => {
                eprintln!(
                    "usage: cladefs-9pd --root DIR [--vsock PORT | --unix PATH | --tcp ADDR] [--read-only]"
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

    let export = match ExportRoot::open(&root_path, Config { read_only, ..Default::default() }) {
        Ok(e) => Arc::new(e),
        Err(err) => {
            eprintln!("cladefs-9pd: open root {}: {err}", root_path.display());
            std::process::exit(1);
        }
    };

    let listener_fd: OwnedFd = match listen {
        Listen::Vsock(port) => match bind_vsock(port) {
            Ok(fd) => {
                eprintln!("cladefs-9pd: ready vsock:{port} root={}", root_path.display());
                fd
            }
            Err(err) => {
                eprintln!("cladefs-9pd: bind vsock:{port}: {err}");
                std::process::exit(1);
            }
        },
        Listen::Unix(path) => {
            // Cleanup only. The path may already be gone.
            let _ = std::fs::remove_file(&path);
            match UnixListener::bind(&path) {
                Ok(l) => {
                    eprintln!(
                        "cladefs-9pd: ready unix:{} root={}",
                        path.display(),
                        root_path.display()
                    );
                    OwnedFd::from(l)
                }
                Err(err) => {
                    eprintln!("cladefs-9pd: bind unix:{}: {err}", path.display());
                    std::process::exit(1);
                }
            }
        }
        Listen::Tcp(addr) => match TcpListener::bind(&addr) {
            Ok(l) => {
                let bound = l.local_addr().map(|a| a.to_string()).unwrap_or(addr);
                eprintln!("cladefs-9pd: ready tcp:{bound} root={}", root_path.display());
                OwnedFd::from(l)
            }
            Err(err) => {
                eprintln!("cladefs-9pd: bind tcp:{addr}: {err}");
                std::process::exit(1);
            }
        },
    };

    if let Err(err) = serve_listener(export, listener_fd, Arc::clone(&stop)) {
        eprintln!("cladefs-9pd: serve failed: {err}");
        std::process::exit(1);
    }

    // Flush nothing extra; `stop` triggered graceful exit and all open fds are dropped.
    let _ = stop.load(Ordering::Relaxed);
}

#[cfg(target_os = "linux")]
fn usage(msg: &str) -> ! {
    eprintln!("cladefs-9pd: {msg}");
    eprintln!(
        "usage: cladefs-9pd --root DIR [--vsock PORT | --unix PATH | --tcp ADDR] [--read-only]"
    );
    std::process::exit(2);
}

#[cfg(target_os = "linux")]
fn install_signal_handlers(stop: std::sync::Arc<std::sync::atomic::AtomicBool>) {
    use std::sync::OnceLock;
    use std::sync::atomic::{AtomicBool, Ordering};

    static STOP_FLAG: OnceLock<std::sync::Arc<AtomicBool>> = OnceLock::new();
    // The first signal handler owns the stop flag.
    let _ = STOP_FLAG.set(stop);

    extern "C" fn on_signal(_sig: libc::c_int) {
        if let Some(flag) = STOP_FLAG.get() {
            flag.store(true, Ordering::Release);
        }
    }

    // SAFETY: installing a simple async-signal-safe atomic store handler for SIGTERM/SIGINT.
    unsafe {
        libc::signal(libc::SIGTERM, on_signal as *const () as libc::sighandler_t);
        libc::signal(libc::SIGINT, on_signal as *const () as libc::sighandler_t);
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
    }
}
