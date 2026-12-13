// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! `cladefs-9pd`: in-guest 9P2000.L server binary for `cladefsd`'s `Serve9p` exports (board 16073).
//!
//! Usage:
//!   `cladefs-9pd --root DIR [--init-xfs DEV] (--vsock PORT | --unix PATH | --tcp ADDR) [--shutdown-vsock PORT] [--read-only]`

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("cladefs-9pd is supported on Linux only");
    std::process::exit(1);
}

#[cfg(target_os = "linux")]
fn main() {
    use cladefs_9p_guest::server::{Config, ExportRoot, bind_vsock, serve_listener};
    use cladefs_9p_guest::{DEFAULT_SHUTDOWN_VSOCK_PORT, DEFAULT_VSOCK_PORT};
    use std::io::Write as _;
    use std::net::TcpListener;
    use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
    use std::os::unix::net::UnixListener;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, mpsc};

    enum Listen {
        Vsock(u32),
        Unix(PathBuf),
        Tcp(String),
    }

    let mut root: Option<PathBuf> = None;
    let mut init_xfs: Option<PathBuf> = None;
    let mut listen: Option<Listen> = None;
    let mut shutdown_vsock: Option<u32> = None;
    let mut read_only = false;

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--root" => {
                root = args.next().map(PathBuf::from);
            }
            "--init-xfs" => {
                init_xfs = Some(
                    args.next()
                        .map(PathBuf::from)
                        .unwrap_or_else(|| usage("missing --init-xfs DEV")),
                );
            }
            "--vsock" => {
                let port: u32 = args
                    .next()
                    // Invalid numeric input follows the same path as an omitted option.
                    .and_then(|s| s.parse().ok())
                    .unwrap_or_else(|| usage("invalid --vsock PORT"));
                listen = Some(Listen::Vsock(port));
            }
            "--shutdown-vsock" => {
                let port: u32 = args
                    .next()
                    // Invalid numeric input follows the same path as an omitted option.
                    .and_then(|s| s.parse().ok())
                    .unwrap_or_else(|| usage("invalid --shutdown-vsock PORT"));
                shutdown_vsock = Some(port);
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
                    "usage: cladefs-9pd --root DIR [--init-xfs DEV] [--vsock PORT | --unix PATH | --tcp ADDR] [--shutdown-vsock PORT] [--read-only]"
                );
                std::process::exit(0);
            }
            other => usage(&format!("unknown argument: {other}")),
        }
    }

    let root_path = root.unwrap_or_else(|| usage("missing --root DIR"));
    let listen = listen.unwrap_or(Listen::Vsock(DEFAULT_VSOCK_PORT));

    if let Some(ref dev) = init_xfs {
        if let Err(err) = mount_init_xfs(dev, &root_path, read_only) {
            eprintln!("cladefs-9pd: init-xfs {} -> {}: {err}", dev.display(), root_path.display());
            std::process::exit(1);
        }
        if shutdown_vsock.is_none() {
            shutdown_vsock = Some(DEFAULT_SHUTDOWN_VSOCK_PORT);
        }
    }

    let stop = Arc::new(AtomicBool::new(false));
    install_signal_handlers(Arc::clone(&stop));

    let shutdown_rx = if let Some(ctrl_port) = shutdown_vsock {
        let ctrl_fd = match bind_vsock(ctrl_port) {
            Ok(fd) => fd,
            Err(err) => {
                eprintln!("cladefs-9pd: bind shutdown vsock:{ctrl_port}: {err}");
                std::process::exit(1);
            }
        };
        let (tx, rx) = mpsc::channel::<std::fs::File>();
        let stop_ctrl = Arc::clone(&stop);
        std::thread::Builder::new()
            .name("cladefs-9p-shutdown".into())
            .spawn(move || {
                while !stop_ctrl.load(Ordering::Acquire) {
                    let mut pfd =
                        libc::pollfd { fd: ctrl_fd.as_raw_fd(), events: libc::POLLIN, revents: 0 };
                    // SAFETY: valid single-element `pollfd`.
                    let n = unsafe { libc::poll(&mut pfd, 1, 100) };
                    if n <= 0 {
                        continue;
                    }
                    // SAFETY: accepting control connection with `SOCK_CLOEXEC`.
                    let cfd = unsafe {
                        libc::accept4(
                            ctrl_fd.as_raw_fd(),
                            std::ptr::null_mut(),
                            std::ptr::null_mut(),
                            libc::SOCK_CLOEXEC,
                        )
                    };
                    if cfd >= 0 {
                        // SAFETY: newly accepted valid socket FD.
                        let file = unsafe { std::fs::File::from_raw_fd(cfd) };
                        // Main thread may already be exiting on a signal.
                        let _ = tx.send(file);
                        stop_ctrl.store(true, Ordering::Release);
                        break;
                    }
                }
            })
            .expect("spawn shutdown listener");
        Some(rx)
    } else {
        None
    };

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

    if init_xfs.is_some() {
        let umount_res = unmount_init_xfs(&root_path);
        if let Err(errno) = umount_res {
            eprintln!(
                "cladefs-9pd: umount {} failed: {}",
                root_path.display(),
                std::io::Error::from_raw_os_error(errno)
            );
        }
        if let Some(rx) = shutdown_rx
            && let Ok(mut ctrl) = rx.try_recv()
        {
            let reply = match umount_res {
                Ok(()) => "OK\n".to_owned(),
                Err(errno) => format!("ERR:{errno}\n"),
            };
            // Best-effort shutdown status reply; host may already have closed the control socket.
            let _ = ctrl.write_all(reply.as_bytes());
            // Best-effort flush of shutdown status reply.
            let _ = ctrl.flush();
        }
        // As PID 1 inside `unkernel`, park after replying so the kernel never panics on PID-1
        // exit before the host reads `"OK\n"` and stops the VM (committing final dirty DAX pages).
        if unsafe { libc::getpid() } == 1 {
            loop {
                unsafe {
                    libc::pause();
                }
            }
        }
        if umount_res.is_err() {
            std::process::exit(1);
        }
    }
}

#[cfg(target_os = "linux")]
fn mount_init_xfs(
    dev: &std::path::Path,
    target: &std::path::Path,
    read_only: bool,
) -> std::io::Result<()> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt as _;

    std::fs::create_dir_all("/dev")?;
    let dev_src = CString::new("devtmpfs").unwrap();
    let dev_dst = CString::new("/dev").unwrap();
    // SAFETY: static NUL-terminated strings; EBUSY means already mounted.
    if unsafe {
        libc::mount(dev_src.as_ptr(), dev_dst.as_ptr(), dev_src.as_ptr(), 0, std::ptr::null())
    } != 0
    {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::EBUSY) {
            return Err(err);
        }
    }

    if unsafe { libc::fcntl(2, libc::F_GETFD) } < 0 {
        let console = CString::new("/dev/console").unwrap();
        let cfd = unsafe { libc::open(console.as_ptr(), libc::O_RDWR) };
        if cfd >= 0 {
            // Best-effort console stdio wiring for PID 1 logging.
            unsafe {
                libc::dup2(cfd, 0);
                libc::dup2(cfd, 1);
                libc::dup2(cfd, 2);
                if cfd > 2 {
                    libc::close(cfd);
                }
            }
        }
    }

    std::fs::create_dir_all("/proc")?;
    let proc_src = CString::new("proc").unwrap();
    let proc_dst = CString::new("/proc").unwrap();
    let proc_flags = libc::MS_NODEV | libc::MS_NOEXEC | libc::MS_NOSUID;
    if unsafe {
        libc::mount(
            proc_src.as_ptr(),
            proc_dst.as_ptr(),
            proc_src.as_ptr(),
            proc_flags,
            std::ptr::null(),
        )
    } != 0
    {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::EBUSY) {
            return Err(err);
        }
    }

    std::fs::create_dir_all(target)?;
    let src = CString::new(dev.as_os_str().as_bytes())
        .map_err(|_| std::io::Error::from_raw_os_error(libc::EINVAL))?;
    let dst = CString::new(target.as_os_str().as_bytes())
        .map_err(|_| std::io::Error::from_raw_os_error(libc::EINVAL))?;
    let fstype = CString::new("xfs").unwrap();
    let mut flags = libc::MS_NOATIME | libc::MS_NODEV | libc::MS_NOSUID;
    let opts = if read_only {
        flags |= libc::MS_RDONLY;
        CString::new("dax=always,norecovery").unwrap()
    } else {
        CString::new("dax=always,discard").unwrap()
    };
    if unsafe {
        libc::mount(src.as_ptr(), dst.as_ptr(), fstype.as_ptr(), flags, opts.as_ptr().cast())
    } != 0
    {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn unmount_init_xfs(target: &std::path::Path) -> Result<(), i32> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt as _;

    // SAFETY: `sync` flushes dirty filesystem state before `umount2`.
    unsafe {
        libc::sync();
    }
    let dst = CString::new(target.as_os_str().as_bytes()).map_err(|_| libc::EINVAL)?;
    let mut last_err = 0;
    for _ in 0..40 {
        // SAFETY: `dst` is NUL-terminated.
        if unsafe { libc::umount2(dst.as_ptr(), 0) } == 0 {
            unsafe {
                libc::sync();
            }
            return Ok(());
        }
        last_err = std::io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO);
        if last_err != libc::EBUSY {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    Err(last_err)
}

#[cfg(target_os = "linux")]
fn usage(msg: &str) -> ! {
    eprintln!("cladefs-9pd: {msg}");
    eprintln!(
        "usage: cladefs-9pd --root DIR [--init-xfs DEV] [--vsock PORT | --unix PATH | --tcp ADDR] [--shutdown-vsock PORT] [--read-only]"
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
