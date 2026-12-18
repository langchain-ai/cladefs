// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! `cladefs-lisafsd`: in-guest gVisor LISAFS server binary for `cladefs-gofer` (board 16864).
//!
//! Usage:
//!   `cladefs-lisafsd --root DIR (--vsock PORT | --unix PATH | --tcp ADDR) [--read-only] [--shared-session]`

#[cfg(target_os = "linux")]
mod tools;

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
    use cladefs_lisafs_guest::wire::MessageLimit;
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

    enum InitMount {
        Xfs(PathBuf),
        Auto(PathBuf),
    }

    enum ReflinkSelftestMode {
        FullRun,
        FullVerify,
        FsxRun,
        FsxVerify,
    }

    struct ReflinkSelftest {
        mode: ReflinkSelftestMode,
        subdir: String,
        seed: u64,
        ops: usize,
    }

    let mut root: Option<PathBuf> = None;
    let mut init_mount: Option<InitMount> = None;
    let mut grow_xfs: Option<PathBuf> = None;
    let mut auto_grow = false;
    let mut init_ficlones: Vec<(String, String)> = Vec::new();
    let mut reflink_selftests: Vec<ReflinkSelftest> = Vec::new();
    let mut listen: Option<Listen> = None;
    let mut read_only = false;
    let mut owner = None;
    let mut shared_session = false;

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--root" => {
                root = args.next().map(PathBuf::from);
            }
            "--init-xfs" => {
                init_mount = Some(InitMount::Xfs(
                    args.next()
                        .map(PathBuf::from)
                        .unwrap_or_else(|| usage("missing --init-xfs DEV")),
                ));
            }
            "--init-dev" => {
                init_mount = Some(InitMount::Auto(
                    args.next()
                        .map(PathBuf::from)
                        .unwrap_or_else(|| usage("missing --init-dev DEV")),
                ));
            }
            "--image-owner" => {
                let spec = args.next().unwrap_or_else(|| usage("missing image owner"));
                let (uid, gid) = spec.split_once(':').unwrap_or_else(|| usage("expected uid:gid"));
                owner = Some((
                    // Usage terminates on malformed IDs.
                    uid.parse().unwrap_or_else(|_| usage("invalid uid")),
                    // Usage terminates on malformed IDs.
                    gid.parse().unwrap_or_else(|_| usage("invalid gid")),
                ));
            }
            "--grow-xfs" => {
                grow_xfs = Some(
                    args.next()
                        .map(PathBuf::from)
                        .unwrap_or_else(|| usage("missing --grow-xfs DEV")),
                );
            }
            "--grow" => {
                auto_grow = true;
            }
            "--ficlone" => {
                let spec = args.next().unwrap_or_else(|| usage("missing --ficlone SRC:DST"));
                let Some((src, dst)) = spec.split_once(':') else {
                    usage("invalid --ficlone SRC:DST");
                };
                if !is_plain_filename(src) || !is_plain_filename(dst) {
                    usage("invalid --ficlone SRC:DST (must be plain filenames under --root)");
                }
                init_ficlones.push((src.to_owned(), dst.to_owned()));
            }
            "--selftest-reflink"
            | "--selftest-reflink-verify"
            | "--selftest-reflink-fsx-only"
            | "--selftest-reflink-fsx-verify" => {
                let mode = match arg.as_str() {
                    "--selftest-reflink" => ReflinkSelftestMode::FullRun,
                    "--selftest-reflink-verify" => ReflinkSelftestMode::FullVerify,
                    "--selftest-reflink-fsx-only" => ReflinkSelftestMode::FsxRun,
                    _ => ReflinkSelftestMode::FsxVerify,
                };
                let spec = args.next().unwrap_or_else(|| usage("missing selftest SUBDIR:SEED:OPS"));
                let mut parts = spec.split(':');
                let subdir = parts.next().unwrap_or("");
                let seed_str = parts.next().unwrap_or("");
                let ops_str = parts.next().unwrap_or("");
                if parts.next().is_some() || !is_plain_filename(subdir) {
                    usage("invalid selftest SUBDIR:SEED:OPS");
                }
                let seed = seed_str
                    .strip_prefix("0x")
                    .map(|hex| u64::from_str_radix(hex, 16))
                    .unwrap_or_else(|| seed_str.parse::<u64>())
                    // Usage terminates on malformed selftest seed.
                    .unwrap_or_else(|_| usage("invalid selftest seed"));
                // Usage terminates on malformed selftest ops.
                let ops =
                    ops_str.parse::<usize>().unwrap_or_else(|_| usage("invalid selftest ops"));
                reflink_selftests.push(ReflinkSelftest {
                    mode,
                    subdir: subdir.to_owned(),
                    seed,
                    ops,
                });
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
            "--shared-session" => {
                shared_session = true;
            }
            "-h" | "--help" => {
                eprintln!(
                    "usage: cladefs-lisafsd --root DIR [--init-xfs DEV | --init-dev DEV [--grow]] [--grow-xfs DEV] [--ficlone SRC:DST] [--vsock PORT | --unix PATH | --tcp ADDR] [--read-only] [--shared-session]"
                );
                std::process::exit(0);
            }
            other => usage(&format!("unknown argument: {other}")),
        }
    }

    let root_path = root.unwrap_or_else(|| usage("missing --root DIR"));
    let listen = listen.unwrap_or(Listen::Vsock(DEFAULT_VSOCK_PORT));

    if !init_ficlones.is_empty() && (!matches!(init_mount, Some(InitMount::Xfs(_))) || read_only) {
        usage("--ficlone requires writable --init-xfs");
    }
    for st in &reflink_selftests {
        let is_write =
            matches!(st.mode, ReflinkSelftestMode::FullRun | ReflinkSelftestMode::FsxRun);
        if !matches!(init_mount, Some(InitMount::Xfs(_))) || (is_write && read_only) {
            usage("--selftest-reflink* requires --init-xfs (writable for write modes)");
        }
    }

    let driver = match &init_mount {
        Some(InitMount::Xfs(dev) | InitMount::Auto(dev)) => {
            let xfs_only = matches!(init_mount, Some(InitMount::Xfs(_)));
            let grow = xfs_only || auto_grow;
            let driver = mount_init_dev(dev, &root_path, read_only, xfs_only, grow, owner)
                .unwrap_or_else(|err| {
                    let mode = if xfs_only { "init-xfs" } else { "init-dev" };
                    eprintln!(
                        "cladefs-lisafsd: {mode} {} -> {}: {err}",
                        dev.display(),
                        root_path.display()
                    );
                    std::process::exit(1);
                });
            for (src_name, dst_name) in &init_ficlones {
                if let Err(err) = ficlone_in_root(&root_path, src_name, dst_name) {
                    eprintln!("cladefs-lisafsd: ficlone {src_name} -> {dst_name}: {err}");
                    std::process::exit(1);
                }
            }
            for st in &reflink_selftests {
                let target_dir = root_path.join(&st.subdir);
                let cfg = cladefs_lisafs_guest::reflink_stress::ReflinkStressConfig::unkernel(
                    st.seed, st.ops,
                );
                let res = match st.mode {
                    ReflinkSelftestMode::FullRun => {
                        cladefs_lisafs_guest::reflink_stress::run_full_suite(&target_dir, &cfg)
                            .map(|report| {
                                eprintln!(
                                    "cladefs-lisafsd: selftest-reflink ok subdir={} report={report:?}",
                                    st.subdir
                                );
                            })
                    }
                    ReflinkSelftestMode::FullVerify => {
                        cladefs_lisafs_guest::reflink_stress::verify_full_suite(
                            &target_dir,
                            &cfg,
                            &[(st.seed, st.ops)],
                        )
                        .map(|()| {
                            eprintln!(
                                "cladefs-lisafsd: selftest-reflink-verify ok subdir={}",
                                st.subdir
                            );
                        })
                    }
                    ReflinkSelftestMode::FsxRun => {
                        let mut model =
                            cladefs_lisafs_guest::reflink_stress::ReflinkFsxModel::new(cfg);
                        let mut report =
                            cladefs_lisafs_guest::reflink_stress::ReflinkStressReport::default();
                        model
                            .run_round(&target_dir, st.seed, st.ops, true, &mut report)
                            .map(|()| {
                                eprintln!(
                                    "cladefs-lisafsd: selftest-reflink-fsx ok subdir={} report={report:?}",
                                    st.subdir
                                );
                            })
                    }
                    ReflinkSelftestMode::FsxVerify => {
                        let model =
                            cladefs_lisafs_guest::reflink_stress::ReflinkFsxModel::replay_rounds(
                                cfg,
                                &[(st.seed, st.ops)],
                            );
                        model.verify_on_disk(&target_dir).map(|()| {
                            eprintln!(
                                "cladefs-lisafsd: selftest-reflink-fsx-verify ok subdir={}",
                                st.subdir
                            );
                        })
                    }
                };
                if let Err(err) = res {
                    eprintln!("cladefs-lisafsd: selftest-reflink failed ({}): {err}", st.subdir);
                    std::process::exit(1);
                }
            }
            driver
        }
        None => {
            if let Some(dev) = &grow_xfs
                && !read_only
                && let Err(err) = grow_xfs_to_device(dev, &root_path)
            {
                eprintln!(
                    "cladefs-lisafsd: grow-xfs {} -> {}: {err}",
                    dev.display(),
                    root_path.display()
                );
                std::process::exit(1);
            }
            None
        }
    };

    let stop = Arc::new(AtomicBool::new(false));
    install_signal_handlers(Arc::clone(&stop));

    let allow_internal_shutdown = init_mount.is_some();
    let max_message_size = if matches!(init_mount, Some(InitMount::Auto(_))) {
        MessageLimit::new(2 << 20).expect("2 MiB is within LISAFS's message limits")
    } else {
        MessageLimit::DEFAULT
    };
    let export = match ExportRoot::open(
        &root_path,
        Config {
            read_only,
            shared_session,
            allow_internal_shutdown,
            max_message_size,
            ..Default::default()
        },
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
    // `root_path` is closed before `unmount_init_dev` runs below.
    let responder = match serve_listener_with_shutdown(listener_fd, export, Arc::clone(&stop)) {
        Ok(r) => r,
        Err(err) => {
            eprintln!("cladefs-lisafsd: serve failed: {err}");
            std::process::exit(1);
        }
    };

    if init_mount.is_some() {
        let umount_res = unmount_init_dev(&root_path).and_then(|()| tools::finish(driver));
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
fn mount_init_dev(
    dev: &std::path::Path,
    target: &std::path::Path,
    read_only: bool,
    xfs_only: bool,
    auto_grow: bool,
    owner: Option<(u32, u32)>,
) -> std::io::Result<Option<std::process::Child>> {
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
                // Early console redirection is optional on a headless guest.
                let _ = libc::dup2(cfd, 0);
                // Early console redirection is optional on a headless guest.
                let _ = libc::dup2(cfd, 1);
                // Early console redirection is optional on a headless guest.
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
    if !xfs_only
        && std::process::id() == 1
        && std::path::Path::new("/tools").try_exists()?
        && let Some(driver) = tools::prepare(
            dev,
            target,
            read_only,
            owner.ok_or_else(|| std::io::Error::other("guest tools require a local image"))?,
        )?
    {
        return Ok(Some(driver));
    }
    let src = CString::new(dev.as_os_str().as_bytes())
        .map_err(|_| std::io::Error::from_raw_os_error(libc::EINVAL))?;
    let dst = CString::new(target.as_os_str().as_bytes())
        .map_err(|_| std::io::Error::from_raw_os_error(libc::EINVAL))?;
    let mut base_flags = libc::MS_NOATIME | libc::MS_NODEV | libc::MS_NOSUID;
    if read_only {
        base_flags |= libc::MS_RDONLY;
    }
    let is_kwdax = dev.as_os_str().as_bytes().windows(5).any(|w| w == b"kwdax");
    let attempts: &[(&str, &str, bool)] = if xfs_only {
        if is_kwdax {
            if read_only {
                &[("xfs", "dax=always,norecovery", false)]
            } else {
                &[("xfs", "dax=always", false)]
            }
        } else if read_only {
            &[("xfs", "norecovery", false)]
        } else {
            &[("xfs", "", false)]
        }
    } else if read_only {
        &[
            ("xfs", "dax=always,norecovery", false),
            ("xfs", "norecovery", false),
            ("ext4", "dax=always,noload", false),
            ("ext4", "noload", false),
            ("ext4", "", false),
            ("erofs", "", true),
            ("btrfs", "", false),
            ("vfat", "", false),
            ("exfat", "", false),
            ("squashfs", "", true),
            ("iso9660", "", true),
        ]
    } else {
        &[
            ("xfs", "dax=always", false),
            ("xfs", "", false),
            ("ext4", "dax=always", false),
            ("ext4", "", false),
            ("btrfs", "", false),
            ("vfat", "", false),
            ("exfat", "", false),
            ("erofs", "", true),
            ("squashfs", "", true),
            ("iso9660", "", true),
        ]
    };

    let mut last_err = std::io::Error::from_raw_os_error(libc::EINVAL);
    for &(fs, opts_str, force_ro) in attempts {
        let fstype = CString::new(fs).unwrap();
        // FAT variants cannot chown individual files. Match the owner FSKit
        // supplies on create, including when the image is opened again.
        let mount_owner;
        let opts_str = match (fs, owner) {
            ("vfat" | "exfat", Some((uid, gid))) => {
                mount_owner = format!("uid={uid},gid={gid}");
                mount_owner.as_str()
            }
            _ => opts_str,
        };
        let opts = CString::new(opts_str).unwrap();
        let flags = if force_ro { base_flags | libc::MS_RDONLY } else { base_flags };
        let data_ptr = if opts_str.is_empty() { std::ptr::null() } else { opts.as_ptr().cast() };
        // SAFETY: All CStrings remain alive for the duration of `mount`.
        if unsafe { libc::mount(src.as_ptr(), dst.as_ptr(), fstype.as_ptr(), flags, data_ptr) } == 0
        {
            eprintln!("cladefs-lisafsd: mounted {} as {fs} (opts={opts_str})", dev.display());
            // Only auto-grow for cladefs-managed `--init-xfs` or explicit `--grow` mounts
            // (board 17006), never for arbitrary user images mounted via plain `--init-dev`.
            if auto_grow && !read_only && !force_ro {
                match fs {
                    "xfs" => grow_xfs_to_device(dev, target)?,
                    "ext4" => grow_ext4_to_device(dev, target)?,
                    "btrfs" => grow_btrfs_to_device(target)?,
                    _ => {
                        return Err(std::io::Error::from_raw_os_error(libc::EOPNOTSUPP));
                    }
                }
            }
            return Ok(None);
        }
        last_err = std::io::Error::last_os_error();
    }
    Err(last_err)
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

/// Grows the mounted ext4 filesystem at `target` to match the underlying block device `dev`'s
/// capacity using Linux's online `EXT4_IOC_RESIZE_FS` ioctl (`fs/ext4/resize.c`).
#[cfg(target_os = "linux")]
fn grow_ext4_to_device(dev: &std::path::Path, target: &std::path::Path) -> std::io::Result<()> {
    use std::ffi::CString;
    use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
    use std::os::unix::ffi::OsStrExt as _;

    // Linux UAPI ioctl numbers (identical on x86_64 and aarch64).
    const BLKGETSIZE64: u32 = 0x8008_1272; // _IOR(0x12, 114, size_t)
    const EXT4_IOC_RESIZE_FS: u32 = 0x4008_6610; // _IOW('f', 16, __u64)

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

    let mut sb = [0u8; 1024];
    let mut read_done = 0usize;
    while read_done < sb.len() {
        // SAFETY: `sb[read_done..]` is valid writable memory of length `sb.len() - read_done`.
        let n = unsafe {
            libc::pread(
                dev_fd.as_raw_fd(),
                sb.as_mut_ptr().add(read_done).cast(),
                sb.len() - read_done,
                (1024 + read_done) as libc::off_t,
            )
        };
        if n < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        if n == 0 {
            return Err(std::io::Error::from_raw_os_error(libc::EINVAL));
        }
        read_done += n as usize;
    }
    drop(dev_fd);

    let (block_size, current_blocks) = cladefs_lisafs_guest::parse_ext4_superblock_geometry(&sb)
        .map_err(std::io::Error::from_raw_os_error)?;
    let Some(newblocks) = cladefs_lisafs_guest::compute_ext4_growfs_target_blocks(
        dev_bytes,
        block_size,
        current_blocks,
    )
    .map_err(std::io::Error::from_raw_os_error)?
    else {
        return Ok(());
    };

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

    // SAFETY: `mnt_fd` is a valid writable ext4 mountpoint fd and `&newblocks` is a valid `__u64`.
    if unsafe { libc::ioctl(mnt_fd.as_raw_fd(), EXT4_IOC_RESIZE_FS as _, &newblocks) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    eprintln!(
        "cladefs-lisafsd: grew ext4 {} from {} to {} blocks ({} B)",
        target.display(),
        current_blocks,
        newblocks,
        newblocks.saturating_mul(u64::from(block_size)),
    );
    Ok(())
}

/// Grows a mounted btrfs filesystem at `target` to fill its underlying block device using
/// `BTRFS_IOC_RESIZE` with `"max"`.
#[cfg(target_os = "linux")]
fn grow_btrfs_to_device(target: &std::path::Path) -> std::io::Result<()> {
    use std::ffi::CString;
    use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
    use std::os::unix::ffi::OsStrExt as _;

    // Linux UAPI `BTRFS_IOC_RESIZE = _IOW(0x94, 3, struct btrfs_ioctl_vol_args)`.
    const BTRFS_IOC_RESIZE: u32 = 0x5000_9403;

    #[repr(C)]
    struct BtrfsIoctlVolArgs {
        fd: i64,
        name: [u8; 4088],
    }

    const _: () = assert!(std::mem::size_of::<BtrfsIoctlVolArgs>() == 4096);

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

    let mut args = BtrfsIoctlVolArgs { fd: 0, name: [0u8; 4088] };
    args.name[..3].copy_from_slice(b"max");
    // SAFETY: `mnt_fd` is a valid writable btrfs mountpoint fd and `&args` matches `btrfs_ioctl_vol_args`.
    if unsafe { libc::ioctl(mnt_fd.as_raw_fd(), BTRFS_IOC_RESIZE as _, &args) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    eprintln!("cladefs-lisafsd: grew btrfs {} to max device size", target.display());
    Ok(())
}

#[cfg(target_os = "linux")]
fn is_plain_filename(name: &str) -> bool {
    !name.is_empty() && name != "." && name != ".." && !name.contains('/') && !name.contains('\0')
}

/// Runs a boot-time `FICLONE` (`_IOW(0x94, 9, int)`) between two plain filenames directly under
/// `root` before `cladefs-lisafsd` begins serving LISAFS. Host-cmdline only; never exposed on the
/// LISAFS wire.
#[cfg(target_os = "linux")]
fn ficlone_in_root(root: &std::path::Path, src_name: &str, dst_name: &str) -> std::io::Result<()> {
    use std::ffi::CString;
    use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
    use std::os::unix::ffi::OsStrExt as _;

    // Linux UAPI `FICLONE = _IOW(0x94, 9, int)` (identical on x86_64 and aarch64).
    const FICLONE: u32 = 0x4004_9409;

    let src_path = root.join(src_name);
    let dst_path = root.join(dst_name);
    let src_c = CString::new(src_path.as_os_str().as_bytes())
        .map_err(|_| std::io::Error::from_raw_os_error(libc::EINVAL))?;
    let dst_c = CString::new(dst_path.as_os_str().as_bytes())
        .map_err(|_| std::io::Error::from_raw_os_error(libc::EINVAL))?;

    // SAFETY: `src_c` is NUL-terminated; `open` returns a new fd or -1.
    let src_raw =
        unsafe { libc::open(src_c.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW) };
    if src_raw < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `src_raw` is a newly opened valid fd.
    let src_fd = unsafe { OwnedFd::from_raw_fd(src_raw) };

    // SAFETY: `dst_c` is NUL-terminated; `open` returns a new fd or -1.
    let dst_raw = unsafe {
        libc::open(
            dst_c.as_ptr(),
            libc::O_RDWR | libc::O_CREAT | libc::O_EXCL | libc::O_CLOEXEC | libc::O_NOFOLLOW,
            0o666,
        )
    };
    if dst_raw < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `dst_raw` is a newly opened valid fd.
    let dst_fd = unsafe { OwnedFd::from_raw_fd(dst_raw) };

    // SAFETY: Both `dst_fd` and `src_fd` are valid open regular-file descriptors; `FICLONE` takes
    // the source fd by value.
    if unsafe { libc::ioctl(dst_fd.as_raw_fd(), FICLONE as _, src_fd.as_raw_fd()) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn unmount_init_dev(target: &std::path::Path) -> Result<(), i32> {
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
        "usage: cladefs-lisafsd --root DIR [--init-xfs DEV | --init-dev DEV [--grow]] [--grow-xfs DEV] [--vsock PORT | --unix PATH | --tcp ADDR] [--read-only] [--shared-session]"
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
    // The first signal handler owns the stop flag.
    let _ = STOP_FLAG.set(stop);
    // SAFETY: `handle_signal` only touches an `AtomicBool` (async-signal-safe).
    unsafe {
        libc::signal(libc::SIGTERM, handle_signal as *const () as libc::sighandler_t);
        libc::signal(libc::SIGINT, handle_signal as *const () as libc::sighandler_t);
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
    }
}
