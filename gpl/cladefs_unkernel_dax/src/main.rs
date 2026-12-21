// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
// Copyright 2026 The cladefs Authors. All rights reserved.

//! Standalone GPL-2.0 `wasm2c` AOT zero-copy `kwdax` subprocess (`cladefs-unkernel-dax`).
//!
//! Links `//gpl:libunkernel_dax_w2c` (`libunkernel_dax_w2c.a`, GPL-2.0 Linux 7.3.8 kernel
//! transpiled via `wasm2c` with `-DWASM_RT_DAX=1`) with `unkernel_host` (`feature = "w2c_lib"`)
//! and `cladefs_gofer::external_dax::ExternalDaxDisk`.
//!
//! Spawned as a separate OS process by BSD-3-Clause host binaries (`cladefsd` `Serve9p`/`ServeNfs`
//! and `cladefs-gofer`) so zero GPL-2.0 code links into host binaries and zero V8/Node.js is
//! required.
//!
//! Flags:
//!   --vm-socket PATH --cell TENANT/ID | --disk-fd FD
//!   [--read-only]
//!   [--mem MIB]
//!   [--dax-private-mib MIB]
//!   [--cpus N]
//!   [--cmdline STR]
//!   [--vsock-fd FD]
//!   [--dax-read-fd FD]
//!   [--unconfined]
//!
//! Its parent (`W2cProcessVm::boot_dax`) spawns it confined to what it hands it
//! (`confine::spawn::Spawn`: no environment but diagnostics, no descriptor but those its flags
//! name, death with the parent; boards 17372, 17799). It connects to its VM socket itself, so
//! that the daemon's peer is this process, whose slab mappings it waits out. Once its socket and
//! descriptors are open and its signal handling is set, and before the guest boots, it confines
//! every thread of itself (`confine::Role::DaxHelper`: seccomp, `PR_SET_NO_NEW_PRIVS`), failing
//! hard if it can't. `--unconfined` is for a test or a debugging session alone, and says so.

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("cladefs-unkernel-dax is supported on Linux only");
    std::process::exit(1);
}

#[cfg(target_os = "linux")]
fn main() {
    use anyhow::{Context, Result, bail, ensure};
    use cladefs_core::CellId;
    use cladefs_gofer::external_dax::{
        DEFAULT_DAX_PRIVATE_MIB, ExternalDaxDisk, serve_dax_read_fd,
    };
    use std::io::{Read as _, Write as _};
    use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd, RawFd};
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicI32, Ordering};
    use unkernel_host::{DaxDevice, ExitKind, MemoryDaxDisk, W2cLibConfig, W2cLibVm};

    static STOP_PIPE_WR: AtomicI32 = AtomicI32::new(-1);

    extern "C" fn on_term_signal(_sig: libc::c_int) {
        let fd = STOP_PIPE_WR.load(Ordering::Acquire);
        if fd >= 0 {
            let b = 1u8;
            // SAFETY: `write(2)` is async-signal-safe; ignoring short/EAGAIN writes.
            unsafe {
                let _ = libc::write(fd, (&raw const b).cast(), 1);
            }
        }
    }

    /// Warnings and errors (a demand fault waiting out storage, or failing for good) to stderr,
    /// which the parent's console sink keeps: without it they would be dropped, and a guest that
    /// traps on a failed fault would say nothing of why.
    struct Stderr;

    impl log::Log for Stderr {
        fn enabled(&self, metadata: &log::Metadata<'_>) -> bool {
            metadata.level() <= log::Level::Warn
        }

        fn log(&self, record: &log::Record<'_>) {
            if self.enabled(record.metadata()) {
                eprintln!("cladefs-unkernel-dax: {}: {}", record.level(), record.args());
            }
        }

        fn flush(&self) {}
    }

    // The process's one logger, outside the simulation.
    static STDERR: Stderr = Stderr;

    fn take_inherited_fd(raw: RawFd, flag: &str) -> Result<OwnedFd> {
        ensure!(raw >= 3, "{flag} must be >= 3 (got {raw})");
        // SAFETY: `fcntl(F_GETFD)` safely validates that `raw` is an open descriptor.
        if unsafe { libc::fcntl(raw, libc::F_GETFD) } < 0 {
            bail!("{flag} {raw} is not an open descriptor: {}", std::io::Error::last_os_error());
        }
        // SAFETY: Exclusive ownership of the inherited descriptor was transferred by our parent.
        Ok(unsafe { OwnedFd::from_raw_fd(raw) })
    }

    fn run() -> Result<i32> {
        log::set_logger(&STDERR).context("installing the stderr logger")?;
        log::set_max_level(log::LevelFilter::Warn);
        // Ignore SIGPIPE so closed vsock/console/dax-read pipes return EPIPE cleanly instead of
        // aborting before dirty DAX pages commit.
        // SAFETY: Installing `SIG_IGN` for `SIGPIPE`.
        unsafe {
            libc::signal(libc::SIGPIPE, libc::SIG_IGN);
        }

        let mut vm_socket: Option<PathBuf> = None;
        let mut cell_str: Option<String> = None;
        let mut disk_fd: Option<RawFd> = None;
        let mut sandbox = true;
        let mut read_only = false;
        let mut read_only_cell = false;
        let mut mem_mib: u64 = 256;
        let mut dax_private_mib: u64 = DEFAULT_DAX_PRIVATE_MIB;
        let mut cpus: u32 = 1;
        let mut cmdline: Option<String> = None;
        let mut vsock_fd: Option<RawFd> = None;
        let mut dax_read_fd: Option<RawFd> = None;

        let mut args = std::env::args().skip(1);
        while let Some(arg) = args.next() {
            match arg.as_str() {
                "--vm-socket" => {
                    vm_socket =
                        Some(PathBuf::from(args.next().context("missing value for --vm-socket")?));
                }
                "--cell" => {
                    cell_str = Some(args.next().context("missing value for --cell")?);
                }
                "--disk-fd" => {
                    let v = args.next().context("missing value for --disk-fd")?;
                    disk_fd = Some(v.parse().with_context(|| format!("invalid --disk-fd {v:?}"))?);
                }
                "--unconfined" => {
                    sandbox = false;
                }
                "--read-only" | "--ro" => {
                    read_only = true;
                }
                "--read-only-cell" => {
                    read_only_cell = true;
                }
                "--mem" => {
                    let v = args.next().context("missing value for --mem")?;
                    mem_mib = v.parse().with_context(|| format!("invalid --mem {v:?}"))?;
                }
                "--dax-private-mib" => {
                    let v = args.next().context("missing value for --dax-private-mib")?;
                    dax_private_mib =
                        v.parse().with_context(|| format!("invalid --dax-private-mib {v:?}"))?;
                }
                "--cmdline" => {
                    cmdline = Some(args.next().context("missing value for --cmdline")?);
                }
                "--cpus" => {
                    let v = args.next().context("missing value for --cpus")?;
                    cpus = v
                        .parse()
                        .ok()
                        .filter(|n| (1..=32).contains(n))
                        .with_context(|| format!("invalid --cpus {v:?} (1 to 32)"))?;
                }
                "--vsock-fd" => {
                    let v = args.next().context("missing value for --vsock-fd")?;
                    vsock_fd =
                        Some(v.parse().with_context(|| format!("invalid --vsock-fd {v:?}"))?);
                }
                "--dax-read-fd" => {
                    let v = args.next().context("missing value for --dax-read-fd")?;
                    dax_read_fd =
                        Some(v.parse().with_context(|| format!("invalid --dax-read-fd {v:?}"))?);
                }
                other => bail!("unknown argument: {other}"),
            }
        }

        ensure!(
            vm_socket.is_some() != disk_fd.is_some(),
            "must specify exactly one of --vm-socket or --disk-fd"
        );

        // Install self-pipe SIGTERM/SIGINT handler so parent `W2cProcessVm::stop()` triggers clean
        // `vm.stop()` -> `close_all(commit_dirty = true)` before exiting.
        let mut pipe_fds = [-1i32; 2];
        // SAFETY: `pipe_fds` is a valid 2-element `c_int` array.
        if unsafe { libc::pipe2(pipe_fds.as_mut_ptr(), libc::O_CLOEXEC | libc::O_NONBLOCK) } != 0 {
            bail!("pipe2 failed: {}", std::io::Error::last_os_error());
        }
        // SAFETY: Both descriptors were just created by `pipe2` and are owned here alone.
        let sig_rd = unsafe { OwnedFd::from_raw_fd(pipe_fds[0]) };
        // SAFETY: As above.
        let sig_wr = unsafe { OwnedFd::from_raw_fd(pipe_fds[1]) };
        STOP_PIPE_WR.store(sig_wr.as_raw_fd(), Ordering::Release);
        // SAFETY: Installing async-signal-safe `on_term_signal` handler.
        unsafe {
            libc::signal(libc::SIGTERM, on_term_signal as *const () as libc::sighandler_t);
            libc::signal(libc::SIGINT, on_term_signal as *const () as libc::sighandler_t);
        }

        let raw_vsock_fd = match vsock_fd {
            Some(fd_num) => Some(take_inherited_fd(fd_num, "--vsock-fd")?),
            None => None,
        };

        let dax_read_owned = match dax_read_fd {
            Some(fd_num) => Some(take_inherited_fd(fd_num, "--dax-read-fd")?),
            None => None,
        };

        let mut dax_read_thread = None;
        let mut stop_faults = None;
        let dax_dev: Box<dyn DaxDevice> = if let Some(sock_path) = vm_socket {
            let cell_text =
                cell_str.context("--cell TENANT/ID[@VERSION] is required with --vm-socket")?;
            let (cell, version) = match cell_text.rsplit_once('@') {
                Some((cell_part, ver_part)) => {
                    let cell: CellId = cell_part
                        .parse()
                        .map_err(|e| anyhow::anyhow!("invalid --cell {cell_text:?}: {e}"))?;
                    ensure!(
                        !ver_part.is_empty() && ver_part.bytes().all(|b| b.is_ascii_digit()),
                        "invalid --cell version in {cell_text:?}"
                    );
                    let version: u64 = ver_part
                        .parse()
                        .with_context(|| format!("invalid --cell version in {cell_text:?}"))?;
                    ensure!(version != 0, "invalid --cell version 0 in {cell_text:?}");
                    ensure!(read_only, "--cell TENANT/ID@VERSION requires --read-only");
                    (cell, Some(version))
                }
                None => {
                    let cell: CellId = cell_text
                        .parse()
                        .map_err(|e| anyhow::anyhow!("invalid --cell {cell_text:?}: {e}"))?;
                    (cell, None)
                }
            };
            let mut disk = match version {
                Some(version) => ExternalDaxDisk::open_version(&sock_path, cell, version)
                    .with_context(|| {
                        format!("opening version {cell}@{version} on {}", sock_path.display())
                    })?,
                None => ExternalDaxDisk::open(&sock_path, cell, read_only)
                    .with_context(|| format!("opening cell {cell} on {}", sock_path.display()))?,
            };
            disk.set_read_only_cell(read_only_cell || version.is_some());
            disk.set_max_private_bytes(dax_private_mib.saturating_mul(1024 * 1024));
            stop_faults = Some(disk.fault_stopper());
            if let Some(read_fd) = dax_read_owned {
                let reader = disk.host_reader();
                let h = std::thread::Builder::new()
                    .name("cladefs-dax-read-ipc".into())
                    .spawn(move || serve_dax_read_fd(read_fd, reader))
                    .context("spawning cladefs-dax-read-ipc thread")?;
                dax_read_thread = Some(h);
            }
            Box::new(disk)
        } else {
            let fd_num = disk_fd.expect("checked above");
            let mut file = std::fs::File::from(take_inherited_fd(fd_num, "--disk-fd")?);
            let mut data = Vec::new();
            file.read_to_end(&mut data).context("reading --disk-fd")?;
            let len = data.len() as u64;
            Box::new(MemoryDaxDisk::new(len, Some(data), read_only))
        };

        // Every file is open and every handler set: from here the guest's host touches only what
        // it holds (`confine::Role::DaxHelper`), on every thread, the IPC thread above included.
        if sandbox {
            confine::confine(confine::Role::DaxHelper)
                .context("confining cladefs-unkernel-dax with seccomp")?;
        } else {
            eprintln!(
                "cladefs-unkernel-dax: WARNING: running unconfined (--unconfined), for a test or \
                 debugging alone: a guest that takes this process over reaches all its user can"
            );
        }

        let mut cfg = W2cLibConfig::new();
        cfg.memory_mib = mem_mib.max(64);
        cfg.cmdline = cmdline;
        cfg.cpus = cpus;
        cfg.dax.push(dax_dev);
        cfg.vsock = raw_vsock_fd.is_none();
        cfg.raw_vsock_fd = raw_vsock_fd;
        cfg.console_sink = Some(Arc::new(|chunk: &[u8]| {
            let mut out = std::io::stdout().lock();
            let _ = out.write_all(chunk);
            let _ = out.flush();
        }));

        let vm = Arc::new(W2cLibVm::boot(cfg).context("booting libunkernel_dax_w2c VM")?);
        let vm_sig = Arc::clone(&vm);
        let sig_thread = std::thread::Builder::new()
            .name("cladefs-dax-sig".into())
            .spawn(move || {
                let mut pfd =
                    libc::pollfd { fd: sig_rd.as_raw_fd(), events: libc::POLLIN, revents: 0 };
                loop {
                    let n = unsafe { libc::poll(&mut pfd, 1, 250) };
                    if vm_sig.exit_result().is_some() {
                        break;
                    }
                    if n > 0 && (pfd.revents & (libc::POLLIN | libc::POLLHUP)) != 0 {
                        // A demand fault waiting out storage trouble gives up now, rather than
                        // holding the guest past its parent's SIGKILL.
                        if let Some(stop) = &stop_faults {
                            stop.stop();
                        }
                        // `stop` reports only the exit the guest's thread already recorded,
                        // which `vm.wait()` below returns.
                        let _ = vm_sig.stop();
                        break;
                    }
                }
            })
            .context("spawning cladefs-dax-sig thread")?;

        let exit = vm.wait();
        STOP_PIPE_WR.store(-1, Ordering::Release);
        drop(sig_wr);
        let _ = sig_thread.join();
        // `ExternalDaxDisk::detach_and_close` already cleared the `Weak` reader slot; detach the
        // IPC thread so an unexpected guest exit cannot block waiting on parent FD close.
        drop(dax_read_thread);

        let code = match exit.kind {
            ExitKind::Halt | ExitKind::Stopped => 0,
            ExitKind::Trap => {
                eprintln!("cladefs-unkernel-dax: guest trapped: {}", exit.reason);
                254
            }
            _ => {
                eprintln!("cladefs-unkernel-dax: guest exited ({:?}): {}", exit.kind, exit.reason);
                i32::try_from(exit.code).unwrap_or(1)
            }
        };
        Ok(code)
    }

    match run() {
        Ok(code) => std::process::exit(code),
        Err(err) => {
            eprintln!("cladefs-unkernel-dax: {err:#}");
            std::process::exit(1);
        }
    }
}
