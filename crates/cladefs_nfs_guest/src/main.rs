// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! `cladefs-nfsd`: in-guest Linux `knfsd` NFSv4 controller binary for `cladefsd`'s `ServeNfs`
//! exports (board 16074).
//!
//! Usage:
//!   `cladefs-nfsd --root DIR [--port PORT] [--threads N] [--read-only]`

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("cladefs-nfsd is supported on Linux only");
    std::process::exit(1);
}

#[cfg(target_os = "linux")]
fn main() {
    use cladefs_nfs_guest::knfsd::{Config, run};
    use cladefs_nfs_guest::{DEFAULT_NFS_PORT, DEFAULT_NFS_THREADS};
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;

    let mut root: Option<PathBuf> = None;
    let mut port: u16 = DEFAULT_NFS_PORT;
    let mut threads: u16 = DEFAULT_NFS_THREADS;
    let mut read_only = false;

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--root" => {
                root = args.next().map(PathBuf::from);
            }
            "--port" => {
                port = args
                    .next()
                    // Invalid numeric input follows the same path as an omitted option.
                    .and_then(|s| s.parse().ok())
                    .unwrap_or_else(|| usage("invalid --port PORT"));
            }
            "--threads" => {
                threads = args
                    .next()
                    // Invalid numeric input follows the same path as an omitted option.
                    .and_then(|s| s.parse().ok())
                    .unwrap_or_else(|| usage("invalid --threads N"));
            }
            "--read-only" | "--ro" => {
                read_only = true;
            }
            "-h" | "--help" => {
                eprintln!(
                    "usage: cladefs-nfsd --root DIR [--port PORT] [--threads N] [--read-only]"
                );
                std::process::exit(0);
            }
            other => usage(&format!("unknown argument: {other}")),
        }
    }

    let root_path = root.unwrap_or_else(|| usage("missing --root DIR"));
    let mut cfg = Config::new(root_path);
    cfg.port = port;
    cfg.threads = threads;
    cfg.read_only = read_only;

    let stop = Arc::new(AtomicBool::new(false));
    install_signal_handlers(Arc::clone(&stop));

    if let Err(err) = run(&cfg, stop) {
        eprintln!("cladefs-nfsd: {err}");
        std::process::exit(1);
    }
}

#[cfg(target_os = "linux")]
fn usage(msg: &str) -> ! {
    eprintln!("cladefs-nfsd: {msg}");
    eprintln!("usage: cladefs-nfsd --root DIR [--port PORT] [--threads N] [--read-only]");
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
