// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Mount remote 9P and NFS exports and proxy their mTLS connections.

use anyhow::{Context as _, bail};
use std::path::Path;

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn server_name_for(
    addr: std::net::SocketAddr,
    server_name: Option<&str>,
) -> anyhow::Result<rustls::pki_types::ServerName<'static>> {
    use rustls::pki_types::ServerName;
    Ok(match server_name {
        Some(name) => ServerName::try_from(name.to_owned())
            .map_err(|e| anyhow::anyhow!("invalid --server-name {name:?}: {e}"))?,
        None => ServerName::from(addr.ip()),
    })
}

/// The foreground 9P mount reports connection context to the caller. NFS workers
/// report I/O errors to the proxy log. Keep those conversions at the call sites.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn connect_mtls<E: From<std::io::Error>>(
    addr: std::net::SocketAddr,
    cfg: std::sync::Arc<rustls::ClientConfig>,
    sni: rustls::pki_types::ServerName<'static>,
    socket: &str,
    connect_error: impl FnOnce(std::io::Error) -> E,
    tls_error: impl FnOnce(rustls::Error) -> E,
) -> Result<(std::net::TcpStream, rustls::ClientConnection), E> {
    let timeout = std::time::Duration::from_secs(15);
    let mut tcp = std::net::TcpStream::connect_timeout(&addr, timeout).map_err(connect_error)?;
    // TCP_NODELAY is a latency hint; proceed even if unsupported on this socket.
    if let Err(err) = tcp.set_nodelay(true) {
        log::debug!("cladefsctl: {socket} set_nodelay failed: {err}");
    }
    tcp.set_read_timeout(Some(timeout))?;
    tcp.set_write_timeout(Some(timeout))?;
    let mut tls_conn = rustls::ClientConnection::new(cfg, sni).map_err(tls_error)?;
    while tls_conn.is_handshaking() {
        tls_conn.complete_io(&mut tcp)?;
    }
    tcp.set_read_timeout(None)?;
    tcp.set_write_timeout(None)?;
    Ok((tcp, tls_conn))
}

/// cladefs: mounts a remote 9P2000.L export on Linux (direct `trans=tcp`, or mTLS tunnel over
/// `trans=fd` when `tls_dir` is given; board 16073).
pub(super) fn mount_9p(
    addr: &str,
    mountpoint: &Path,
    read_only: bool,
    tls_dir: Option<&Path>,
    server_name: Option<&str>,
) -> anyhow::Result<()> {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (addr, mountpoint, read_only, tls_dir, server_name);
        bail!("mount-9p requires Linux's 9p kernel filesystem");
    }
    #[cfg(target_os = "linux")]
    {
        use std::ffi::CString;
        use std::net::SocketAddr;
        use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
        use std::os::unix::ffi::OsStrExt as _;
        use std::os::unix::net::UnixStream;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        let sock_addr: SocketAddr = addr
            .parse()
            .with_context(|| format!("invalid 9P server address {addr:?} (expected IP:PORT)"))?;
        // Mount tenant-controlled remote filesystems with `nodev,nosuid` by default
        // (review 575 #3687).
        let flags = libc::MS_NODEV | libc::MS_NOSUID | if read_only { libc::MS_RDONLY } else { 0 };
        // Avoid `cache=loose` on shared live RW exports so concurrent mounts observe coherent
        // updates; use `cache=loose` only for immutable/RO mounts, and `access=user` to match
        // `cladefs-guest 9pd`'s per-`n_uname` credential policy (review 575 #3703, #3706).
        let cache_opt = if read_only { "cache=loose" } else { "cache=none" };
        let target_c =
            CString::new(mountpoint.as_os_str().as_bytes()).context("mountpoint contains NUL")?;
        let fstype_c = c"9p";

        let Some(tls_dir) = tls_dir else {
            let source_c = CString::new(sock_addr.ip().to_string())?;
            let opts = format!(
                "trans=tcp,port={},version=9p2000.L,msize=1048576,{cache_opt},access=user",
                sock_addr.port()
            );
            let opts_c = CString::new(opts)?;
            // SAFETY: all C strings are NUL-terminated.
            let rc = unsafe {
                libc::mount(
                    source_c.as_ptr(),
                    target_c.as_ptr(),
                    fstype_c.as_ptr(),
                    flags,
                    opts_c.as_ptr().cast(),
                )
            };
            if rc != 0 {
                return Err(std::io::Error::last_os_error()).with_context(|| {
                    format!("mounting 9P export {addr} on {}", mountpoint.display())
                });
            }
            return Ok(());
        };

        let tls_cfg = load_mtls_client_config(tls_dir)?;
        let sni = server_name_for(sock_addr, server_name)?;
        let (tcp, tls_conn) = connect_mtls(
            sock_addr,
            tls_cfg,
            sni,
            "mount-9p",
            |err| anyhow::Error::new(err).context(format!("connecting to 9P mTLS server {addr}")),
            anyhow::Error::new,
        )?;

        let mut fds = [-1i32; 2];
        // SAFETY: valid 2-int array for `socketpair`.
        if unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, fds.as_mut_ptr()) } != 0 {
            return Err(std::io::Error::last_os_error()).context("socketpair for 9P trans=fd");
        }
        // SAFETY: `fds[0]` is a valid descriptor returned by `socketpair`.
        let kernel_fd = unsafe { OwnedFd::from_raw_fd(fds[0]) };
        // SAFETY: `fds[1]` is a valid descriptor returned by `socketpair`.
        let proxy_sock = unsafe { UnixStream::from_raw_fd(fds[1]) };

        tcp.set_nonblocking(true)?;
        proxy_sock.set_nonblocking(true)?;
        let cancel = Arc::new(AtomicBool::new(false));
        let cancel_proxy = Arc::clone(&cancel);
        let proxy = std::thread::Builder::new()
            .name("cladefs-9p-mtls".into())
            .spawn(move || proxy_client_tls_stream(tcp, proxy_sock, tls_conn, &cancel_proxy))?;

        let fd_num = kernel_fd.as_raw_fd();
        let source_c = CString::new(format!("cladefs-9p:{addr}"))?;
        let opts_c = CString::new(format!(
            "trans=fd,rfdno={fd_num},wfdno={fd_num},version=9p2000.L,msize=1048576,{cache_opt},access=user"
        ))?;
        // SAFETY: all C strings are NUL-terminated.
        let rc = unsafe {
            libc::mount(
                source_c.as_ptr(),
                target_c.as_ptr(),
                fstype_c.as_ptr(),
                flags,
                opts_c.as_ptr().cast(),
            )
        };
        drop(kernel_fd);
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            // Cancel the proxy immediately so mount failure never hangs waiting for a peer
            // (review 575 #3688).
            cancel.store(true, Ordering::Release);
            if let Err(join_err) = proxy.join() {
                log::debug!("cladefsctl: mount-9p proxy thread ended on mount error: {join_err:?}");
            }
            return Err(err).with_context(|| {
                format!("mounting 9P mTLS export {addr} on {}", mountpoint.display())
            });
        }
        println!("mounted {addr} (mTLS) on {}; waiting until unmount", mountpoint.display());
        proxy.join().map_err(|_| anyhow::anyhow!("9P mTLS proxy thread panicked"))??;
        Ok(())
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
trait LocalPlainStream: std::io::Read + std::io::Write + std::os::fd::AsRawFd {
    fn shutdown_write(&self);
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
impl LocalPlainStream for std::os::unix::net::UnixStream {
    fn shutdown_write(&self) {
        // Best-effort half-close; peer may already have closed the socket.
        let _ = self.shutdown(std::net::Shutdown::Write);
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
impl LocalPlainStream for std::net::TcpStream {
    fn shutdown_write(&self) {
        // Best-effort half-close; peer may already have closed the socket.
        let _ = self.shutdown(std::net::Shutdown::Write);
    }
}

/// Bidirectional non-blocking mTLS client proxy shared by `mount-9p` and `mount-nfs`.
///
/// Preserves pending plaintext when rustls applies buffer backpressure (`#3689`), propagates
/// `peer_has_closed` / TCP EOF to local half-close and local EOF to TLS `close_notify` + TCP
/// half-close (`#3688`), and exits promptly when `stop_flag` is set.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn proxy_client_tls_stream<L: LocalPlainStream>(
    mut remote: std::net::TcpStream,
    mut local: L,
    mut tls_conn: rustls::ClientConnection,
    stop_flag: &std::sync::atomic::AtomicBool,
) -> std::io::Result<()> {
    use std::io::{Read as _, Write as _};
    use std::net::Shutdown;
    use std::os::fd::AsRawFd as _;
    use std::sync::atomic::Ordering;

    tls_conn.set_buffer_limit(Some(256 * 1024));
    let mut to_local: Vec<u8> = Vec::new();
    let mut to_local_off = 0usize;
    let mut to_tls: Vec<u8> = Vec::new();
    let mut to_tls_off = 0usize;
    let mut scratch = vec![0u8; 64 * 1024];
    let mut remote_closed = false;
    let mut local_eof = false;
    let mut local_shutdown = false;
    let mut sent_close_notify = false;
    let mut remote_shutdown = false;

    while !stop_flag.load(Ordering::Acquire) {
        // 1. Feed any pending plaintext into rustls without ever blocking or dropping bytes.
        while to_tls_off < to_tls.len() {
            match tls_conn.writer().write(&to_tls[to_tls_off..]) {
                Ok(0) => break,
                Ok(n) => {
                    to_tls_off += n;
                    if to_tls_off == to_tls.len() {
                        to_tls.clear();
                        to_tls_off = 0;
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(e) => return Err(e),
            }
        }
        if local_eof && to_tls_off == to_tls.len() && !sent_close_notify {
            tls_conn.send_close_notify();
            sent_close_notify = true;
        }
        // 2. Drain encrypted TLS records to `remote`.
        while tls_conn.wants_write() {
            match tls_conn.write_tls(&mut remote) {
                Ok(0) => break,
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(e) => return Err(e),
            }
        }
        if sent_close_notify && !tls_conn.wants_write() && !remote_shutdown {
            // Best-effort TCP half-close after sending TLS close_notify.
            let _ = remote.shutdown(Shutdown::Write);
            remote_shutdown = true;
        }
        if remote_closed && to_local_off == to_local.len() && !local_shutdown {
            local.shutdown_write();
            local_shutdown = true;
        }
        if local_shutdown && remote_shutdown {
            break;
        }

        let can_read_local = !local_eof && to_tls_off == to_tls.len() && !tls_conn.wants_write();
        let mut pfds = [
            libc::pollfd {
                fd: remote.as_raw_fd(),
                events: (if !remote_closed
                    && tls_conn.wants_read()
                    && to_local_off == to_local.len()
                {
                    libc::POLLIN
                } else {
                    0
                }) | (if tls_conn.wants_write() { libc::POLLOUT } else { 0 }),
                revents: 0,
            },
            libc::pollfd {
                fd: local.as_raw_fd(),
                events: (if can_read_local { libc::POLLIN } else { 0 })
                    | (if to_local_off < to_local.len() { libc::POLLOUT } else { 0 }),
                revents: 0,
            },
        ];
        // SAFETY: `pfds` is a valid two-element `pollfd` array.
        let rc = unsafe { libc::poll(pfds.as_mut_ptr(), 2, 100) };
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        if rc == 0 {
            continue;
        }
        if !remote_closed && (pfds[0].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR)) != 0
        {
            match tls_conn.read_tls(&mut remote) {
                Ok(0) => remote_closed = true,
                Ok(_) => {
                    let io_state = tls_conn
                        .process_new_packets()
                        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
                    loop {
                        match tls_conn.reader().read(&mut scratch) {
                            Ok(0) => {
                                if io_state.peer_has_closed() {
                                    remote_closed = true;
                                }
                                break;
                            }
                            Ok(n) => to_local.extend_from_slice(&scratch[..n]),
                            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                            Err(e) => return Err(e),
                        }
                    }
                    if io_state.peer_has_closed() {
                        remote_closed = true;
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(e) => return Err(e),
            }
        }
        if to_local_off < to_local.len() {
            match local.write(&to_local[to_local_off..]) {
                Ok(n) => {
                    to_local_off += n;
                    if to_local_off == to_local.len() {
                        to_local.clear();
                        to_local_off = 0;
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(e) => return Err(e),
            }
        }
        if can_read_local && (pfds[1].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR)) != 0
        {
            match local.read(&mut scratch) {
                Ok(0) => local_eof = true,
                Ok(n) => {
                    to_tls.clear();
                    to_tls.extend_from_slice(&scratch[..n]);
                    to_tls_off = 0;
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(e) => return Err(e),
            }
        }
    }
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn load_mtls_client_config(tls_dir: &Path) -> anyhow::Result<std::sync::Arc<rustls::ClientConfig>> {
    use rustls::pki_types::pem::PemObject as _;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    use std::sync::Arc;

    let ca_path = tls_dir.join("ca.crt");
    let cert_path = if tls_dir.join("client.crt").exists() {
        tls_dir.join("client.crt")
    } else {
        tls_dir.join("peer.crt")
    };
    let key_path = if tls_dir.join("client.key").exists() {
        tls_dir.join("client.key")
    } else {
        tls_dir.join("peer.key")
    };
    let mut roots = rustls::RootCertStore::empty();
    for cert in CertificateDer::pem_file_iter(&ca_path)
        .with_context(|| format!("reading {}", ca_path.display()))?
    {
        roots.add(cert?)?;
    }
    let certs = CertificateDer::pem_file_iter(&cert_path)
        .with_context(|| format!("reading {}", cert_path.display()))?
        .collect::<Result<Vec<_>, _>>()?;
    let key = PrivateKeyDer::from_pem_file(&key_path)
        .with_context(|| format!("reading {}", key_path.display()))?;
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let tls_cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_client_auth_cert(certs, key)?;
    Ok(Arc::new(tls_cfg))
}

/// cladefs: mounts a remote NFSv4 export on Linux (`mount -t nfs4`) or macOS (`mount_nfs`),
/// optionally tunneling over a local loopback mTLS proxy when `tls_dir` is given (board 16074).
pub(super) fn mount_nfs(
    addr: &str,
    mountpoint: &Path,
    read_only: bool,
    vers: Option<&str>,
    tls_dir: Option<&Path>,
    server_name: Option<&str>,
) -> anyhow::Result<()> {
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = (addr, mountpoint, read_only, vers, tls_dir, server_name);
        bail!("mount-nfs is supported on Linux and macOS only");
    }
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener};
        use std::os::fd::AsRawFd as _;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use std::sync::{Arc, OnceLock};
        use std::time::Duration;

        const MAX_MOUNT_NFS_PROXY_CONNS: usize = 64;

        let sock_addr: SocketAddr = addr
            .parse()
            .with_context(|| format!("invalid NFS server address {addr:?} (expected IP:PORT)"))?;

        let nfs_vers = match vers {
            Some("4" | "4.0") => "4.0",
            Some("4.1") => {
                #[cfg(target_os = "macos")]
                bail!("macOS mount_nfs supports NFSv4.0 only (--vers 4)");
                #[cfg(target_os = "linux")]
                "4.1"
            }
            Some("4.2") => {
                #[cfg(target_os = "macos")]
                bail!("macOS mount_nfs supports NFSv4.0 only (--vers 4)");
                #[cfg(target_os = "linux")]
                "4.2"
            }
            Some(other) => {
                bail!("unsupported NFS version {other:?} (expected 4, 4.0, 4.1, or 4.2)")
            }
            None => {
                #[cfg(target_os = "macos")]
                {
                    "4.0"
                }
                #[cfg(target_os = "linux")]
                {
                    "4.2"
                }
            }
        };

        let invoke_mount = |host_ip: IpAddr,
                            port: u16,
                            require_resvport: bool|
         -> anyhow::Result<()> {
            let host = if host_ip.is_ipv6() { format!("[{host_ip}]") } else { host_ip.to_string() };
            let ro_opt = if read_only { ",ro" } else { "" };
            let resvport_opt = if require_resvport { ",resvport" } else { "" };
            #[cfg(target_os = "linux")]
            let output = std::process::Command::new("mount")
                .args([
                    "-t",
                    "nfs4",
                    "-o",
                    &format!(
                        "vers={nfs_vers},port={port},proto=tcp,nodev,nosuid{resvport_opt}{ro_opt}"
                    ),
                    &format!("{host}:/"),
                ])
                .arg(mountpoint)
                .output()
                .with_context(|| {
                    format!("invoking mount -t nfs4 for {host}:{port} on {}", mountpoint.display())
                })?;
            #[cfg(target_os = "macos")]
            let output = {
                let _ = nfs_vers;
                std::process::Command::new("mount_nfs")
                    .args([
                        "-o",
                        &format!("vers=4,tcp,port={port},nodev,nosuid{resvport_opt}{ro_opt}"),
                        &format!("{host}:/"),
                    ])
                    .arg(mountpoint)
                    .output()
                    .with_context(|| {
                        format!("invoking mount_nfs for {host}:{port} on {}", mountpoint.display())
                    })?
            };
            if !output.status.success() {
                let stderr = String::from_utf8_lossy(&output.stderr);
                bail!(
                    "mounting NFSv4 export {host}:{port} on {} failed ({}): {}",
                    mountpoint.display(),
                    output.status,
                    stderr.trim()
                );
            }
            Ok(())
        };

        let Some(tls_dir) = tls_dir else {
            return invoke_mount(sock_addr.ip(), sock_addr.port(), false);
        };

        let tls_cfg = load_mtls_client_config(tls_dir)?;
        let sni = server_name_for(sock_addr, server_name)?;

        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .context("binding local NFSv4 mTLS proxy listener")?;
        let local_port = listener.local_addr()?.port();
        listener.set_nonblocking(true)?;

        let stop = Arc::new(AtomicBool::new(false));
        let stop_accept = Arc::clone(&stop);
        let in_flight = Arc::new(AtomicUsize::new(0));
        let proxy = std::thread::Builder::new()
            .name("cladefs-nfs-mtls".into())
            .spawn(move || {
                struct InFlightGuard(Arc<AtomicUsize>);
                impl Drop for InFlightGuard {
                    fn drop(&mut self) {
                        self.0.fetch_sub(1, Ordering::AcqRel);
                    }
                }

                let mut workers: Vec<std::thread::JoinHandle<()>> = Vec::new();
                while !stop_accept.load(Ordering::Acquire) {
                    let mut pfd = libc::pollfd {
                        fd: listener.as_raw_fd(),
                        events: libc::POLLIN,
                        revents: 0,
                    };
                    // SAFETY: `pfd` is a valid single-element `pollfd` array for this call.
                    let rc = unsafe { libc::poll(&mut pfd, 1, 100) };
                    if rc <= 0 {
                        continue;
                    }
                    let Ok((local, peer)) = listener.accept() else {
                        continue;
                    };
                    // Enforce loopback + privileged source port (`resvport`, < 1024) so
                    // unrelated unprivileged local users on a shared client host cannot borrow
                    // the mount operator's mTLS client identity (review 588 #3748).
                    if !peer.ip().is_loopback() || peer.port() >= 1024 {
                        log::warn!(
                            "cladefsctl: mount-nfs rejected unauthorized local peer {peer} \
                             (requires loopback reserved port < 1024)"
                        );
                        drop(local);
                        continue;
                    }
                    // Cap concurrent in-flight connections including TLS handshakes so
                    // connection churn cannot exhaust threads or FDs (review 588 #3755).
                    let admitted = in_flight
                        .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                            (cur < MAX_MOUNT_NFS_PROXY_CONNS).then_some(cur + 1)
                        })
                        .is_ok();
                    if !admitted {
                        log::warn!(
                            "cladefsctl: mount-nfs proxy connection cap ({MAX_MOUNT_NFS_PROXY_CONNS}) reached"
                        );
                        drop(local);
                        continue;
                    }
                    let guard = InFlightGuard(Arc::clone(&in_flight));
                    if let Err(err) = local.set_nodelay(true) {
                        log::debug!("cladefsctl: mount-nfs local set_nodelay failed: {err}");
                    }
                    let tls_cfg = Arc::clone(&tls_cfg);
                    let sni = sni.clone();
                    let stop_conn = Arc::clone(&stop_accept);
                    if let Ok(h) = std::thread::Builder::new()
                        .name("cladefs-nfs-conn".into())
                        .spawn(move || {
                            let _guard = guard;
                            let run = || -> std::io::Result<()> {
                                let (remote, tls_conn) = connect_mtls(
                                    sock_addr, tls_cfg, sni, "mount-nfs remote",
                                    std::convert::identity,
                                    |e| std::io::Error::new(std::io::ErrorKind::InvalidData, e),
                                )?;
                                remote.set_nonblocking(true)?;
                                local.set_nonblocking(true)?;
                                proxy_client_tls_stream(remote, local, tls_conn, &stop_conn)
                            };
                            if let Err(err) = run() {
                                log::debug!("cladefsctl: mount-nfs connection ended: {err}");
                            }
                        })
                    {
                        workers.push(h);
                    }
                    workers.retain(|h| !h.is_finished());
                }
                for h in workers {
                    if let Err(err) = h.join() {
                        log::debug!("cladefsctl: mount-nfs worker ended: {err:?}");
                    }
                }
            })?;

        if let Err(err) = invoke_mount(IpAddr::V4(Ipv4Addr::LOCALHOST), local_port, true) {
            stop.store(true, Ordering::Release);
            if let Err(join_err) = proxy.join() {
                log::debug!("cladefsctl: mount-nfs proxy ended on mount error: {join_err:?}");
            }
            return Err(err);
        }

        static STOP_FLAG: OnceLock<Arc<AtomicBool>> = OnceLock::new();
        // `mount-nfs` runs once per `cladefsctl` process invocation; ignore re-initialization.
        let _ = STOP_FLAG.set(Arc::clone(&stop));
        extern "C" fn on_signal(_sig: libc::c_int) {
            if let Some(flag) = STOP_FLAG.get() {
                flag.store(true, Ordering::Release);
            }
        }
        // SAFETY: installing a simple async-signal-safe atomic store handler for SIGINT/SIGTERM.
        unsafe {
            libc::signal(libc::SIGINT, on_signal as *const () as libc::sighandler_t);
            libc::signal(libc::SIGTERM, on_signal as *const () as libc::sighandler_t);
        }

        println!(
            "mounted {addr} (NFSv4 mTLS via 127.0.0.1:{local_port}) on {}; press Ctrl-C after unmounting",
            mountpoint.display()
        );
        while !stop.load(Ordering::Acquire) {
            std::thread::sleep(Duration::from_millis(100));
        }
        if let Err(join_err) = proxy.join() {
            log::debug!("cladefsctl: mount-nfs proxy ended: {join_err:?}");
        }
        Ok(())
    }
}
