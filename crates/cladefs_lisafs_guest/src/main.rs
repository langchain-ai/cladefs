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
        serve_listener_with_shutdown,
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
    let mut init_xfs: Option<PathBuf> = None;
    let mut grow_xfs: Option<PathBuf> = None;
    let mut listen: Option<Listen> = None;
    let mut read_only = false;
    let mut shared_session = false;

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
            "--grow-xfs" => {
                grow_xfs = Some(
                    args.next()
                        .map(PathBuf::from)
                        .unwrap_or_else(|| usage("missing --grow-xfs DEV")),
                );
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
                    "usage: cladefs-lisafsd --root DIR [--init-xfs DEV] [--grow-xfs DEV] [--vsock PORT | --unix PATH | --tcp ADDR] [--read-only] [--shared-session]"
                );
                std::process::exit(0);
            }
            other => usage(&format!("unknown argument: {other}")),
        }
    }

    let root_path = root.unwrap_or_else(|| usage("missing --root DIR"));
    let listen = listen.unwrap_or(Listen::Vsock(DEFAULT_VSOCK_PORT));

    if let Some(dev) = &init_xfs {
        if let Err(err) = mount_init_xfs(dev, &root_path, read_only) {
            eprintln!(
                "cladefs-lisafsd: init-xfs {} -> {}: {err}",
                dev.display(),
                root_path.display()
            );
            std::process::exit(1);
        }
    } else if let Some(dev) = &grow_xfs
        && !read_only
        && let Err(err) = grow_xfs_to_device(dev, &root_path)
    {
        eprintln!("cladefs-lisafsd: grow-xfs {} -> {}: {err}", dev.display(), root_path.display());
        std::process::exit(1);
    }

    let stop = Arc::new(AtomicBool::new(false));
    install_signal_handlers(Arc::clone(&stop));

    let allow_internal_shutdown = init_xfs.is_some();
    let export = match ExportRoot::open(
        &root_path,
        Config { read_only, shared_session, allow_internal_shutdown, ..Default::default() },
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

    // Move our sole `Arc<ExportRoot>` into `serve_listener_with_shutdown` so every open FD under
    // `root_path` is closed before `unmount_init_xfs` runs below.
    let responder = match serve_listener_with_shutdown(listener_fd, export, Arc::clone(&stop)) {
        Ok(r) => r,
        Err(err) => {
            eprintln!("cladefs-lisafsd: serve failed: {err}");
            std::process::exit(1);
        }
    };

    if init_xfs.is_some() {
        let umount_res = unmount_init_xfs(&root_path);
        if let Err(errno) = umount_res {
            eprintln!(
                "cladefs-lisafsd: umount {} failed: {}",
                root_path.display(),
                std::io::Error::from_raw_os_error(errno)
            );
        }
        if let Some(r) = responder {
            r.finish(umount_res);
        }
        // As PID 1 inside `unkernel`, stay parked after replying so the kernel does not panic on
        // PID-1 exit before the host's `UnkernelVm::stop(commit_dax)` commits final dirty pages.
        // SAFETY: `getpid` and `pause` have no safety preconditions.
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
    } else if let Some(r) = responder {
        r.finish(Ok(()));
    }

    if stop.load(Ordering::Acquire) {
        eprintln!("cladefs-lisafsd: stopped");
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

    // Ensure devtmpfs is mounted on `/dev` so `/dev/kwdax0` and `/dev/console` exist on a
    // minimal PID 1 initramfs.
    std::fs::create_dir_all("/dev")?;
    let dev_src = CString::new("devtmpfs").unwrap();
    let dev_dst = CString::new("/dev").unwrap();
    let dev_fs = CString::new("devtmpfs").unwrap();
    // SAFETY: Static NUL-terminated strings; ignore EBUSY if kernel already mounted devtmpfs.
    if unsafe {
        libc::mount(dev_src.as_ptr(), dev_dst.as_ptr(), dev_fs.as_ptr(), 0, std::ptr::null())
    } != 0
    {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::EBUSY) {
            return Err(err);
        }
    }

    // If PID 1 booted without `/dev/console` attached yet, wire fd 0/1/2 so readiness/errors reach
    // the host's `console_sink`.
    // SAFETY: `fcntl(2, F_GETFD)` safely probes whether stderr is open.
    if unsafe { libc::fcntl(2, libc::F_GETFD) } < 0 {
        let console = CString::new("/dev/console").unwrap();
        // SAFETY: Valid NUL-terminated path; dup2 to stdio only when fd 2 was closed.
        let cfd = unsafe { libc::open(console.as_ptr(), libc::O_RDWR) };
        if cfd >= 0 {
            unsafe {
                let _ = libc::dup2(cfd, 0);
                let _ = libc::dup2(cfd, 1);
                let _ = libc::dup2(cfd, 2);
                if cfd > 2 {
                    libc::close(cfd);
                }
            }
        }
    }

    // Ensure `/proc` is mounted so `cladefs-lisafsd` can reopen `O_PATH` control fds and apply
    // `chmod`/`utimensat`/xattr operations via `/proc/self/fd/<N>` on a minimal PID 1 initramfs.
    std::fs::create_dir_all("/proc")?;
    let proc_src = CString::new("proc").unwrap();
    let proc_dst = CString::new("/proc").unwrap();
    let proc_fs = CString::new("proc").unwrap();
    let proc_flags = libc::MS_NODEV | libc::MS_NOEXEC | libc::MS_NOSUID;
    // SAFETY: Static NUL-terminated strings; ignore EBUSY if `/proc` is already mounted.
    if unsafe {
        libc::mount(
            proc_src.as_ptr(),
            proc_dst.as_ptr(),
            proc_fs.as_ptr(),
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
        CString::new("dax=always").unwrap()
    };
    // SAFETY: All CStrings remain alive for the duration of `mount`.
    if unsafe {
        libc::mount(src.as_ptr(), dst.as_ptr(), fstype.as_ptr(), flags, opts.as_ptr().cast())
    } != 0
    {
        return Err(std::io::Error::last_os_error());
    }
    if !read_only {
        grow_xfs_to_device(dev, target)?;
    }
    Ok(())
}

/// Grows the mounted XFS filesystem at `target` to match the underlying block device `dev`'s
/// capacity (board 17006), matching Firecracker guests' `xfs_growfs` on `/dev/vext0`.
#[cfg(target_os = "linux")]
fn grow_xfs_to_device(dev: &std::path::Path, target: &std::path::Path) -> std::io::Result<()> {
    use std::ffi::CString;
    use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
    use std::os::unix::ffi::OsStrExt as _;

    // Linux UAPI ioctl numbers (identical on x86_64 and aarch64).
    const BLKGETSIZE64: u32 = 0x8008_1272; // _IOR(0x12, 114, size_t)
    const XFS_IOC_FSGEOMETRY_V1: u32 = 0x8070_5864; // _IOR('X', 100, struct xfs_fsop_geom_v1)
    const XFS_IOC_FSGROWFSDATA: u32 = 0x4010_586e; // _IOW('X', 110, struct xfs_growfs_data)

    #[repr(C)]
    #[allow(dead_code)]
    struct XfsFsopGeomV1 {
        blocksize: u32,
        rtextsize: u32,
        agblocks: u32,
        agcount: u32,
        logblocks: u32,
        sectsize: u32,
        inodesize: u32,
        imaxpct: u32,
        datablocks: u64,
        rtblocks: u64,
        rtextents: u64,
        logstart: u64,
        uuid: [u8; 16],
        sunit: u32,
        swidth: u32,
        version: i32,
        flags: u32,
        logsectsize: u32,
        rtsectsize: u32,
        dirblocksize: u32,
    }

    #[repr(C)]
    struct XfsGrowfsData {
        newblocks: u64,
        imaxpct: u32,
    }

    const _: () = assert!(std::mem::size_of::<XfsFsopGeomV1>() == 112);
    const _: () = assert!(std::mem::size_of::<XfsGrowfsData>() == 16);

    let dev_c = CString::new(dev.as_os_str().as_bytes())
        .map_err(|_| std::io::Error::from_raw_os_error(libc::EINVAL))?;
    // SAFETY: `dev_c` is NUL-terminated; `open` returns a new fd or -1.
    let dev_raw = unsafe { libc::open(dev_c.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
    if dev_raw < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `dev_raw` is a newly opened valid fd.
    let dev_fd = unsafe { OwnedFd::from_raw_fd(dev_raw) };

    let mut dev_bytes: u64 = 0;
    // SAFETY: `dev_fd` is a valid block device fd and `&mut dev_bytes` is a valid `u64` out-param.
    if unsafe { libc::ioctl(dev_fd.as_raw_fd(), BLKGETSIZE64 as _, &mut dev_bytes) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    drop(dev_fd);

    let target_c = CString::new(target.as_os_str().as_bytes())
        .map_err(|_| std::io::Error::from_raw_os_error(libc::EINVAL))?;
    // SAFETY: `target_c` is NUL-terminated; `open` returns a new directory fd or -1.
    let mnt_raw = unsafe {
        libc::open(target_c.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC)
    };
    if mnt_raw < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `mnt_raw` is a newly opened valid directory fd.
    let mnt_fd = unsafe { OwnedFd::from_raw_fd(mnt_raw) };

    // SAFETY: `XfsFsopGeomV1` is a plain C struct of integers/byte arrays valid when zeroed.
    let mut geo: XfsFsopGeomV1 = unsafe { std::mem::zeroed() };
    // SAFETY: `mnt_fd` is a valid XFS mountpoint fd and `&mut geo` matches `xfs_fsop_geom_v1`.
    if unsafe { libc::ioctl(mnt_fd.as_raw_fd(), XFS_IOC_FSGEOMETRY_V1 as _, &mut geo) } != 0 {
        return Err(std::io::Error::last_os_error());
    }

    let Some(newblocks) = cladefs_lisafs_guest::compute_growfs_target_blocks(
        dev_bytes,
        geo.blocksize,
        geo.datablocks,
        geo.agblocks,
    )
    .map_err(std::io::Error::from_raw_os_error)?
    else {
        return Ok(());
    };

    let req = XfsGrowfsData { newblocks, imaxpct: geo.imaxpct };
    // SAFETY: `mnt_fd` is a valid writable XFS mountpoint fd and `&req` matches `xfs_growfs_data`.
    if unsafe { libc::ioctl(mnt_fd.as_raw_fd(), XFS_IOC_FSGROWFSDATA as _, &req) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    eprintln!(
        "cladefs-lisafsd: grew xfs {} from {} to {} blocks ({} B)",
        target.display(),
        geo.datablocks,
        newblocks,
        newblocks.saturating_mul(u64::from(geo.blocksize)),
    );
    Ok(())
}

#[cfg(target_os = "linux")]
fn unmount_init_xfs(target: &std::path::Path) -> Result<(), i32> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt as _;

    let dst = CString::new(target.as_os_str().as_bytes()).map_err(|_| libc::EINVAL)?;
    // SAFETY: `sync` and `umount2` with a valid NUL-terminated path are safe.
    unsafe {
        libc::sync();
        if libc::umount2(dst.as_ptr(), 0) != 0 {
            return Err(std::io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO));
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn usage(msg: &str) -> ! {
    eprintln!("cladefs-lisafsd: {msg}");
    eprintln!(
        "usage: cladefs-lisafsd --root DIR [--init-xfs DEV] [--grow-xfs DEV] [--vsock PORT | --unix PATH | --tcp ADDR] [--read-only] [--shared-session]"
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
