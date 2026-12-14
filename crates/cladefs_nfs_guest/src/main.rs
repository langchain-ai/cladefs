// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! `cladefs-nfsd`: in-guest Linux `knfsd` NFSv4 controller binary for `cladefsd`'s `ServeNfs`
//! exports (board 16074).
//!
//! Usage:
//!   `cladefs-nfsd --root DIR [--init-xfs DEV] [--port PORT] [--vsock PORT] [--shutdown-vsock PORT] [--threads N] [--read-only]`

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("cladefs-nfsd is supported on Linux only");
    std::process::exit(1);
}

#[cfg(target_os = "linux")]
fn main() {
    use cladefs_nfs_guest::knfsd::{Config, run};
    use cladefs_nfs_guest::{
        DEFAULT_NFS_PORT, DEFAULT_NFS_THREADS, DEFAULT_SHUTDOWN_VSOCK_PORT, DEFAULT_VSOCK_PORT,
    };
    use std::io::Write as _;
    use std::net::{Ipv4Addr, Shutdown, SocketAddrV4, TcpStream};
    use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, mpsc};

    let mut root: Option<PathBuf> = None;
    let mut init_xfs: Option<PathBuf> = None;
    let mut port: u16 = DEFAULT_NFS_PORT;
    let mut vsock_port: Option<u32> = None;
    let mut shutdown_vsock: Option<u32> = None;
    let mut threads: u16 = DEFAULT_NFS_THREADS;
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
            "--port" => {
                port = args
                    .next()
                    // Invalid numeric input follows the same path as an omitted option.
                    .and_then(|s| s.parse().ok())
                    .unwrap_or_else(|| usage("invalid --port PORT"));
            }
            "--vsock" => {
                vsock_port = Some(
                    args.next()
                        // Invalid numeric input follows the same path as an omitted option.
                        .and_then(|s| s.parse().ok())
                        .unwrap_or_else(|| usage("invalid --vsock PORT")),
                );
            }
            "--shutdown-vsock" => {
                shutdown_vsock = Some(
                    args.next()
                        // Invalid numeric input follows the same path as an omitted option.
                        .and_then(|s| s.parse().ok())
                        .unwrap_or_else(|| usage("invalid --shutdown-vsock PORT")),
                );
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
                    "usage: cladefs-nfsd --root DIR [--init-xfs DEV] [--port PORT] [--vsock PORT] [--shutdown-vsock PORT] [--threads N] [--read-only]"
                );
                std::process::exit(0);
            }
            other => usage(&format!("unknown argument: {other}")),
        }
    }

    let root_path = root.unwrap_or_else(|| usage("missing --root DIR"));

    if let Some(ref dev) = init_xfs {
        if let Err(err) = mount_init_xfs_and_loopback(dev, &root_path, read_only) {
            eprintln!("cladefs-nfsd: init-xfs {} -> {}: {err}", dev.display(), root_path.display());
            std::process::exit(1);
        }
        if vsock_port.is_none() {
            vsock_port = Some(DEFAULT_VSOCK_PORT);
        }
        if shutdown_vsock.is_none() {
            shutdown_vsock = Some(DEFAULT_SHUTDOWN_VSOCK_PORT);
        }
    }

    let mut cfg = Config::new(root_path.clone());
    cfg.port = port;
    cfg.threads = threads;
    cfg.read_only = read_only;

    let stop = Arc::new(AtomicBool::new(false));
    install_signal_handlers(Arc::clone(&stop));

    // Bind the vsock->loopback bridge BEFORE starting knfsd so once knfsd prints `ready`,
    // host connections to `vsock:<port>` are immediately accepted and forwarded to 127.0.0.1:<port>.
    let bridge_handle = if let Some(vport) = vsock_port {
        let vfd = match bind_vsock(vport) {
            Ok(fd) => fd,
            Err(err) => {
                eprintln!("cladefs-nfsd: bind vsock:{vport}: {err}");
                std::process::exit(1);
            }
        };
        let stop_bridge = Arc::clone(&stop);
        let handle = std::thread::Builder::new()
            .name("cladefs-nfs-vsock-bridge".into())
            .spawn(move || {
                run_vsock_tcp_bridge(vfd, port, stop_bridge);
            })
            .expect("spawn vsock-tcp bridge");
        Some(handle)
    } else {
        None
    };

    let shutdown_rx = if let Some(ctrl_port) = shutdown_vsock {
        let ctrl_fd = match bind_vsock(ctrl_port) {
            Ok(fd) => fd,
            Err(err) => {
                eprintln!("cladefs-nfsd: bind shutdown vsock:{ctrl_port}: {err}");
                std::process::exit(1);
            }
        };
        let (tx, rx) = mpsc::channel::<std::fs::File>();
        let stop_ctrl = Arc::clone(&stop);
        std::thread::Builder::new()
            .name("cladefs-nfs-shutdown".into())
            .spawn(move || {
                while !stop_ctrl.load(Ordering::Acquire) {
                    let mut pfd =
                        libc::pollfd { fd: ctrl_fd.as_raw_fd(), events: libc::POLLIN, revents: 0 };
                    let n = unsafe { libc::poll(&mut pfd, 1, 100) };
                    if n <= 0 {
                        continue;
                    }
                    let cfd = unsafe {
                        libc::accept4(
                            ctrl_fd.as_raw_fd(),
                            std::ptr::null_mut(),
                            std::ptr::null_mut(),
                            libc::SOCK_CLOEXEC,
                        )
                    };
                    if cfd >= 0 {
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

    let run_res = run(&cfg, Arc::clone(&stop));
    stop.store(true, Ordering::Release);
    if let Some(h) = bridge_handle {
        // Joining for teardown; a panicked bridge thread has already stopped.
        let _ = h.join();
    }

    if init_xfs.is_some() {
        let umount_res = unmount_init_xfs(&root_path);
        if let Err(errno) = umount_res {
            eprintln!(
                "cladefs-nfsd: umount {} failed: {}",
                root_path.display(),
                std::io::Error::from_raw_os_error(errno)
            );
        }
        if let Some(rx) = shutdown_rx
            && let Ok(mut ctrl) = rx.try_recv()
        {
            let reply = match (&run_res, umount_res) {
                (Ok(()), Ok(())) => "OK\n".to_owned(),
                (_, Err(errno)) => format!("ERR:{errno}\n"),
                (Err(err), Ok(())) => format!("ERR:{err}\n"),
            };
            // Best-effort shutdown status reply; host may already have closed the control socket.
            let _ = ctrl.write_all(reply.as_bytes());
            // Best-effort flush of shutdown status reply.
            let _ = ctrl.flush();
        }
        if unsafe { libc::getpid() } == 1 {
            loop {
                unsafe {
                    libc::pause();
                }
            }
        }
        if run_res.is_err() || umount_res.is_err() {
            std::process::exit(1);
        }
    } else if let Err(err) = run_res {
        eprintln!("cladefs-nfsd: {err}");
        std::process::exit(1);
    }

    fn run_vsock_tcp_bridge(listener: OwnedFd, nfs_port: u16, stop: Arc<AtomicBool>) {
        let target = SocketAddrV4::new(Ipv4Addr::LOCALHOST, nfs_port);
        while !stop.load(Ordering::Acquire) {
            let mut pfd =
                libc::pollfd { fd: listener.as_raw_fd(), events: libc::POLLIN, revents: 0 };
            let n = unsafe { libc::poll(&mut pfd, 1, 100) };
            if n <= 0 {
                continue;
            }
            let cfd = unsafe {
                libc::accept4(
                    listener.as_raw_fd(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    libc::SOCK_CLOEXEC,
                )
            };
            if cfd < 0 {
                continue;
            }
            // SAFETY: `cfd` is a freshly accepted AF_VSOCK socket.
            let vsock_file = unsafe { std::fs::File::from_raw_fd(cfd) };
            // Dropping `vsock_file` on spawn failure closes the connection so the client sees EOF.
            let _ = std::thread::Builder::new().name("cladefs-nfs-conn".into()).spawn(move || {
                let Ok(tcp) = TcpStream::connect(target) else {
                    return;
                };
                // Socket tuning hint only; connection remains usable.
                let _ = tcp.set_nodelay(true);
                let Ok(mut tcp_rd) = tcp.try_clone() else {
                    return;
                };
                let mut tcp_wr = tcp;
                let Ok(mut vsock_wr) = vsock_file.try_clone() else {
                    return;
                };
                let mut vsock_rd = vsock_file;
                let vfd_wr = vsock_wr.as_raw_fd();
                let t = std::thread::spawn(move || {
                    // Proxy stops on EOF or peer reset; half-close propagates closure below.
                    let _ = std::io::copy(&mut vsock_rd, &mut tcp_wr);
                    // Peer may already be disconnected during proxy teardown.
                    let _ = tcp_wr.shutdown(Shutdown::Write);
                });
                // Proxy stops on EOF or peer reset; half-close propagates closure below.
                let _ = std::io::copy(&mut tcp_rd, &mut vsock_wr);
                // SAFETY: `vfd_wr` is open while `vsock_wr` is in scope; peer may already be gone.
                unsafe {
                    libc::shutdown(vfd_wr, libc::SHUT_WR);
                }
                // Joining proxy pump on teardown; a panicked pump has already exited.
                let _ = t.join();
            });
        }
    }
}

#[cfg(target_os = "linux")]
fn bind_vsock(port: u32) -> std::io::Result<std::os::fd::OwnedFd> {
    use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};

    let fd = unsafe { libc::socket(libc::AF_VSOCK, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };
    let mut addr: libc::sockaddr_vm = unsafe { std::mem::zeroed() };
    addr.svm_family = libc::AF_VSOCK as libc::sa_family_t;
    addr.svm_cid = libc::VMADDR_CID_ANY;
    addr.svm_port = port;
    if unsafe {
        libc::bind(
            owned.as_raw_fd(),
            (&raw const addr).cast(),
            size_of::<libc::sockaddr_vm>() as libc::socklen_t,
        )
    } != 0
    {
        return Err(std::io::Error::last_os_error());
    }
    if unsafe { libc::listen(owned.as_raw_fd(), 64) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(owned)
}

#[cfg(target_os = "linux")]
fn bring_up_loopback() -> std::io::Result<()> {
    use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};

    let raw = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if raw < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let sock = unsafe { OwnedFd::from_raw_fd(raw) };

    let mut ifr: libc::ifreq = unsafe { std::mem::zeroed() };
    ifr.ifr_name[0] = b'l' as libc::c_char;
    ifr.ifr_name[1] = b'o' as libc::c_char;

    let mut sa: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    sa.sin_family = libc::AF_INET as libc::sa_family_t;
    sa.sin_addr.s_addr = u32::from(std::net::Ipv4Addr::LOCALHOST).to_be();
    // SAFETY: copying `sockaddr_in` into `ifr_ifru.ifru_addr` (`sockaddr` has same 16-byte size).
    unsafe {
        std::ptr::copy_nonoverlapping(
            (&raw const sa).cast::<u8>(),
            (&raw mut ifr.ifr_ifru.ifru_addr).cast::<u8>(),
            size_of::<libc::sockaddr_in>(),
        );
    }
    if unsafe { libc::ioctl(sock.as_raw_fd(), libc::SIOCSIFADDR as _, &mut ifr) } != 0 {
        return Err(std::io::Error::last_os_error());
    }

    let mut mask: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    mask.sin_family = libc::AF_INET as libc::sa_family_t;
    mask.sin_addr.s_addr = u32::from(std::net::Ipv4Addr::new(255, 0, 0, 0)).to_be();
    unsafe {
        std::ptr::copy_nonoverlapping(
            (&raw const mask).cast::<u8>(),
            (&raw mut ifr.ifr_ifru.ifru_netmask).cast::<u8>(),
            size_of::<libc::sockaddr_in>(),
        );
    }
    if unsafe { libc::ioctl(sock.as_raw_fd(), libc::SIOCSIFNETMASK as _, &mut ifr) } != 0 {
        return Err(std::io::Error::last_os_error());
    }

    if unsafe { libc::ioctl(sock.as_raw_fd(), libc::SIOCGIFFLAGS as _, &mut ifr) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    unsafe {
        ifr.ifr_ifru.ifru_flags |= (libc::IFF_UP | libc::IFF_RUNNING) as libc::c_short;
    }
    if unsafe { libc::ioctl(sock.as_raw_fd(), libc::SIOCSIFFLAGS as _, &mut ifr) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn mount_init_xfs_and_loopback(
    dev: &std::path::Path,
    target: &std::path::Path,
    read_only: bool,
) -> std::io::Result<()> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt as _;

    for (mp, fs, flags) in [
        ("/dev", "devtmpfs", 0u64),
        ("/proc", "proc", libc::MS_NODEV | libc::MS_NOEXEC | libc::MS_NOSUID),
        ("/sys", "sysfs", libc::MS_NODEV | libc::MS_NOEXEC | libc::MS_NOSUID),
    ] {
        std::fs::create_dir_all(mp)?;
        let src = CString::new(fs).unwrap();
        let dst = CString::new(mp).unwrap();
        if unsafe { libc::mount(src.as_ptr(), dst.as_ptr(), src.as_ptr(), flags, std::ptr::null()) }
            != 0
        {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() != Some(libc::EBUSY) {
                return Err(err);
            }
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

    bring_up_loopback()?;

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

    unsafe {
        libc::sync();
    }
    let dst = CString::new(target.as_os_str().as_bytes()).map_err(|_| libc::EINVAL)?;
    let mut last_err = 0;
    for _ in 0..40 {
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
    eprintln!("cladefs-nfsd: {msg}");
    eprintln!(
        "usage: cladefs-nfsd --root DIR [--init-xfs DEV] [--port PORT] [--vsock PORT] [--shutdown-vsock PORT] [--threads N] [--read-only]"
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
