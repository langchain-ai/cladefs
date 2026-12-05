// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Linux `knfsd` lifecycle management and non-blocking `sunrpc` upcall responder (board 16074).

use crate::sunrpc::{ExportPolicy, MAX_UPCALL_LINE_BYTES};
use crate::{DEFAULT_NFS_PORT, DEFAULT_NFS_THREADS, MAX_NFS_THREADS};
use std::ffi::CString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read as _, Write as _};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Default mountpoint for the Linux `nfsd` virtual filesystem.
pub const DEFAULT_NFSD_PROC_DIR: &str = "/proc/fs/nfsd";

/// Default directory for Linux `sunrpc` cache channels.
pub const DEFAULT_RPC_PROC_DIR: &str = "/proc/net/rpc";

/// Maximum `rsize`/`wsize` advertised by `knfsd` (1 MiB).
const MAX_BLOCK_SIZE_BYTES: u32 = 1 << 20;

/// Maximum non-blocking `read()` iterations per `drain_and_reply` call so one busy channel cannot
/// starve the other two `sunrpc` channels.
const MAX_READS_PER_DRAIN: usize = 64;

/// Configuration for `cladefs-nfsd`.
#[derive(Debug, Clone)]
pub struct Config {
    pub root: PathBuf,
    pub port: u16,
    pub threads: u16,
    pub read_only: bool,
    pub nfsd_proc_dir: PathBuf,
    pub rpc_proc_dir: PathBuf,
}

impl Config {
    pub fn new(root: PathBuf) -> Self {
        Self {
            root,
            port: DEFAULT_NFS_PORT,
            threads: DEFAULT_NFS_THREADS,
            read_only: false,
            nfsd_proc_dir: PathBuf::from(DEFAULT_NFSD_PROC_DIR),
            rpc_proc_dir: PathBuf::from(DEFAULT_RPC_PROC_DIR),
        }
    }
}

fn unix_now_secs() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

fn write_proc_file(path: &Path, data: &str) -> io::Result<()> {
    let mut f = OpenOptions::new().write(true).open(path)?;
    f.write_all(data.as_bytes())
}

/// Ensures the `nfsd` pseudo-filesystem is mounted at `nfsd_proc_dir`.
pub fn ensure_nfsd_mounted(nfsd_proc_dir: &Path) -> io::Result<()> {
    if nfsd_proc_dir.join("threads").exists() {
        return Ok(());
    }
    fs::create_dir_all(nfsd_proc_dir)?;
    let src = CString::new("nfsd")
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
    let target = CString::new(nfsd_proc_dir.as_os_str().as_encoded_bytes())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
    let fstype = CString::new("nfsd")
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
    // SAFETY: valid NUL-terminated C strings passed to `mount(2)`.
    let rc =
        unsafe { libc::mount(src.as_ptr(), target.as_ptr(), fstype.as_ptr(), 0, std::ptr::null()) };
    if rc != 0 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::EBUSY) {
            return Err(io::Error::new(
                err.kind(),
                format!(
                    "mount nfsd at {} failed (is CONFIG_NFSD enabled?): {err}",
                    nfsd_proc_dir.display()
                ),
            ));
        }
    }
    if !nfsd_proc_dir.join("threads").exists() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("{}/threads missing after mounting nfsd", nfsd_proc_dir.display()),
        ));
    }
    Ok(())
}

/// Flushes the three `sunrpc` caches (`nfsd.export`, `nfsd.fh`, `auth.unix.ip`) so no stale
/// export or mounted-path references linger. Attempts every cache flush and returns the first
/// error encountered.
pub fn flush_caches(rpc_proc_dir: &Path) -> io::Result<()> {
    let ts = format!("{}\n", unix_now_secs().saturating_add(1));
    let mut first_err: Option<io::Error> = None;
    for cache in ["nfsd.export", "nfsd.fh", "auth.unix.ip"] {
        let path = rpc_proc_dir.join(cache).join("flush");
        if let Err(err) = write_proc_file(&path, &ts)
            && first_err.is_none()
        {
            first_err = Some(io::Error::new(
                err.kind(),
                format!("flushing sunrpc cache {}: {err}", path.display()),
            ));
        }
    }
    match first_err {
        Some(err) => Err(err),
        None => Ok(()),
    }
}

/// Stops all `knfsd` threads and flushes all `sunrpc` export caches so `--root` can unmount
/// without `EBUSY`. Always attempts both shutdown steps and returns the first failure.
pub fn shutdown_knfsd(cfg: &Config) -> io::Result<()> {
    let threads_res = write_proc_file(&cfg.nfsd_proc_dir.join("threads"), "0\n");
    let flush_res = flush_caches(&cfg.rpc_proc_dir);
    threads_res.and(flush_res)
}

fn bind_loopback_tcp(port: u16) -> io::Result<OwnedFd> {
    // SAFETY: standard IPv4 TCP socket creation.
    let raw = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw` is a newly created valid socket descriptor.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };

    let one: libc::c_int = 1;
    // SAFETY: valid `c_int` option value on open socket descriptor.
    let rc_reuse = unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_REUSEADDR,
            (&raw const one).cast(),
            size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc_reuse != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: valid `TCP_NODELAY` option value on open TCP socket.
    let _ = unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::IPPROTO_TCP,
            libc::TCP_NODELAY,
            (&raw const one).cast(),
            size_of::<libc::c_int>() as libc::socklen_t,
        )
    };

    let addr = SocketAddrV4::new(Ipv4Addr::LOCALHOST, port);
    let sa = libc::sockaddr_in {
        sin_family: libc::AF_INET as libc::sa_family_t,
        sin_port: addr.port().to_be(),
        sin_addr: libc::in_addr { s_addr: u32::from(*addr.ip()).to_be() },
        sin_zero: [0; 8],
    };
    // SAFETY: valid `sockaddr_in` for `bind(2)`.
    if unsafe {
        libc::bind(
            fd.as_raw_fd(),
            (&raw const sa).cast::<libc::sockaddr>(),
            size_of::<libc::sockaddr_in>() as libc::socklen_t,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: valid bound TCP socket for `listen(2)`.
    if unsafe { libc::listen(fd.as_raw_fd(), 64) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(fd)
}

#[derive(Clone, Copy)]
enum ChannelKind {
    Ip,
    Fh,
    Export,
}

struct RpcChannel {
    kind: ChannelKind,
    file: File,
    buf: Vec<u8>,
    /// True while discarding the remainder of a single line that exceeded `MAX_UPCALL_LINE_BYTES`
    /// until the next `\n` delimiter arrives.
    discarding_oversized: bool,
}

impl RpcChannel {
    fn open(kind: ChannelKind, path: &Path) -> io::Result<Self> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(path)
            .map_err(|e| {
                io::Error::new(e.kind(), format!("open sunrpc channel {}: {e}", path.display()))
            })?;
        Ok(Self { kind, file, buf: Vec::new(), discarding_oversized: false })
    }

    fn write_entry(&mut self, entry: &str) -> io::Result<()> {
        self.file.write_all(entry.as_bytes())
    }

    /// Feeds `chunk` into the per-line buffer, immediately invoking `on_line` for every complete
    /// `\n`-terminated line within `MAX_UPCALL_LINE_BYTES` and discarding only individual
    /// oversized lines without dropping earlier or subsequent valid requests.
    fn feed_chunk(
        buf: &mut Vec<u8>,
        discarding_oversized: &mut bool,
        chunk: &[u8],
        mut on_line: impl FnMut(&[u8]),
    ) {
        let mut rem = chunk;
        while !rem.is_empty() {
            if *discarding_oversized {
                if let Some(nl) = rem.iter().position(|&b| b == b'\n') {
                    *discarding_oversized = false;
                    rem = &rem[nl.saturating_add(1)..];
                } else {
                    break;
                }
                continue;
            }
            if let Some(nl) = rem.iter().position(|&b| b == b'\n') {
                let end = nl.saturating_add(1);
                let seg = &rem[..end];
                rem = &rem[end..];
                if buf.is_empty() {
                    if seg.len() <= MAX_UPCALL_LINE_BYTES {
                        on_line(seg);
                    }
                } else if buf.len().saturating_add(seg.len()) <= MAX_UPCALL_LINE_BYTES {
                    buf.extend_from_slice(seg);
                    on_line(buf);
                    buf.clear();
                } else {
                    buf.clear();
                }
            } else if buf.len().saturating_add(rem.len()) <= MAX_UPCALL_LINE_BYTES {
                buf.extend_from_slice(rem);
                break;
            } else {
                buf.clear();
                *discarding_oversized = true;
                break;
            }
        }
    }

    fn drain_and_reply(&mut self, policy: &ExportPolicy, now_secs: u64) {
        let mut tmp = [0u8; 4096];
        let mut replies = Vec::new();
        for _ in 0..MAX_READS_PER_DRAIN {
            match self.file.read(&mut tmp) {
                Ok(0) => break,
                Ok(n) => {
                    if let Some(chunk) = tmp.get(..n) {
                        let kind = self.kind;
                        Self::feed_chunk(
                            &mut self.buf,
                            &mut self.discarding_oversized,
                            chunk,
                            |line| {
                                let reply = match kind {
                                    ChannelKind::Ip => policy.handle_ip_upcall(line, now_secs),
                                    ChannelKind::Fh => policy.handle_fh_upcall(line, now_secs),
                                    ChannelKind::Export => {
                                        policy.handle_export_upcall(line, now_secs)
                                    }
                                };
                                if let Some(resp) = reply {
                                    replies.push(resp);
                                }
                            },
                        );
                        for resp in replies.drain(..) {
                            let _ = self.write_entry(&resp);
                        }
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
    }
}

fn seed_all(
    channels: &mut [RpcChannel; 3],
    policy: &ExportPolicy,
    now_secs: u64,
) -> io::Result<()> {
    // Order matters: `auth.unix.ip` registers the `*` domain that `nfsd.fh` and `nfsd.export`
    // look up via `auth_domain_find`.
    for line in policy.seed_ip_lines(now_secs) {
        channels[0].write_entry(&line)?;
    }
    channels[1].write_entry(&policy.seed_fh_line(now_secs))?;
    channels[2].write_entry(&policy.seed_export_line(now_secs))?;
    Ok(())
}

/// Starts Linux's in-kernel NFSv4 server (`knfsd`) exporting `cfg.root` as `fsid=0` on
/// `127.0.0.1:<port>`, then serves `sunrpc` cache upcalls until `stop` is signalled, and tears
/// `knfsd` down cleanly before returning.
pub fn run(cfg: &Config, stop: Arc<AtomicBool>) -> io::Result<()> {
    if cfg.threads == 0 || cfg.threads > MAX_NFS_THREADS {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("threads must be in 1..={MAX_NFS_THREADS} (got {})", cfg.threads),
        ));
    }
    if cfg.port == 0 {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "port must be non-zero"));
    }

    let canonical_root = fs::canonicalize(&cfg.root)?;
    if !canonical_root.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("export root is not a directory: {}", canonical_root.display()),
        ));
    }
    let root_str = canonical_root.to_str().ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "export root path is not valid UTF-8")
    })?;
    let policy = ExportPolicy::new(root_str.to_owned(), cfg.read_only);

    ensure_nfsd_mounted(&cfg.nfsd_proc_dir)?;

    // Ensure the legacy v4recovery directory exists so `knfsd` with
    // `CONFIG_NFSD_LEGACY_CLIENT_TRACKING=y` can track clients. Check whether prior client
    // recovery entries already exist before deciding whether to lift the NFSv4 grace period.
    let v4recovery_dir = Path::new("/var/lib/nfs/v4recovery");
    let _ = fs::create_dir_all(v4recovery_dir);
    let has_prior_clients =
        fs::read_dir(v4recovery_dir).ok().is_some_and(|mut entries| entries.next().is_some());

    // Ensure a clean starting state before changing versions/ports (best-effort on cold boot).
    let _ = write_proc_file(&cfg.nfsd_proc_dir.join("threads"), "0\n");
    let _ = flush_caches(&cfg.rpc_proc_dir);

    // Enable NFSv4.0 (`+4`, for macOS mount_nfs) + NFSv4.1 + NFSv4.2 (Linux mount -t nfs4);
    // disable v3 (v2 is not compiled in Linux 7.3).
    write_proc_file(&cfg.nfsd_proc_dir.join("versions"), "-3 +4 +4.1 +4.2\n")?;

    // Best-effort tuning: 1 MiB max block size and numeric UID/GID mapping (no rpc.idmapd).
    let _ = write_proc_file(
        &cfg.nfsd_proc_dir.join("max_block_size"),
        &format!("{MAX_BLOCK_SIZE_BYTES}\n"),
    );
    let _ = write_proc_file(Path::new("/sys/module/nfsd/parameters/nfs4_disable_idmapping"), "Y\n");

    // Open and pre-seed the three sunrpc cache channels BEFORE starting nfsd threads.
    let mut channels = [
        RpcChannel::open(ChannelKind::Ip, &cfg.rpc_proc_dir.join("auth.unix.ip/channel"))?,
        RpcChannel::open(ChannelKind::Fh, &cfg.rpc_proc_dir.join("nfsd.fh/channel"))?,
        RpcChannel::open(ChannelKind::Export, &cfg.rpc_proc_dir.join("nfsd.export/channel"))?,
    ];
    seed_all(&mut channels, &policy, unix_now_secs())?;

    // Bind TCP strictly on 127.0.0.1:<port> and hand the listening socket fd to knfsd.
    let listener_fd = bind_loopback_tcp(cfg.port)?;
    let addfd_res = write_proc_file(
        &cfg.nfsd_proc_dir.join("portlist"),
        &format!("{}\n", listener_fd.as_raw_fd()),
    );
    // Drop our userspace fd copy immediately so `threads=0` closes the kernel listener cleanly.
    drop(listener_fd);
    addfd_res?;

    // Start kernel nfsd worker threads.
    if let Err(err) =
        write_proc_file(&cfg.nfsd_proc_dir.join("threads"), &format!("{}\n", cfg.threads))
    {
        let _ = shutdown_knfsd(cfg);
        return Err(err);
    }

    // Lift the 90s NFSv4 recovery grace period immediately ONLY when there are zero prior client
    // records in `/var/lib/nfs/v4recovery`. If prior clients exist (recovery after restart), keep
    // the grace period active so surviving clients can reclaim locks before new conflicting opens.
    if !has_prior_clients {
        let grace_path = cfg.nfsd_proc_dir.join("v4_end_grace");
        match write_proc_file(&grace_path, "Y\n") {
            Ok(()) => {
                let grace_deadline = Instant::now() + Duration::from_secs(2);
                while Instant::now() < grace_deadline {
                    if fs::read_to_string(&grace_path).is_ok_and(|s| s.trim() == "Y") {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
            }
            Err(err) if err.raw_os_error() == Some(libc::EBUSY) => {}
            Err(err) => {
                eprintln!("cladefs-nfsd: note: v4_end_grace returned: {err}");
            }
        }
    }

    eprintln!(
        "cladefs-nfsd: ready tcp:127.0.0.1:{} root={} ro={} threads={}",
        cfg.port, root_str, cfg.read_only, cfg.threads
    );

    let refresh_interval = Duration::from_secs((policy.positive_ttl_secs / 2).max(60));
    let mut last_refresh = Instant::now();

    while !stop.load(Ordering::Acquire) {
        let mut pfds = [
            libc::pollfd { fd: channels[0].file.as_raw_fd(), events: libc::POLLIN, revents: 0 },
            libc::pollfd { fd: channels[1].file.as_raw_fd(), events: libc::POLLIN, revents: 0 },
            libc::pollfd { fd: channels[2].file.as_raw_fd(), events: libc::POLLIN, revents: 0 },
        ];
        // SAFETY: valid 3-element `pollfd` array of open channel descriptors.
        let rc = unsafe { libc::poll(pfds.as_mut_ptr(), pfds.len() as libc::nfds_t, 100) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            let _ = shutdown_knfsd(cfg);
            return Err(err);
        }
        let now = unix_now_secs();
        if rc > 0 {
            for (idx, pfd) in pfds.iter().enumerate() {
                if (pfd.revents & libc::POLLIN) != 0 {
                    channels[idx].drain_and_reply(&policy, now);
                }
            }
        }
        if last_refresh.elapsed() >= refresh_interval {
            let _ = seed_all(&mut channels, &policy, now);
            last_refresh = Instant::now();
        }
    }

    shutdown_knfsd(cfg)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shutdown_writes_zero_threads_and_flushes_caches() {
        let dir = tempfile::tempdir().unwrap();
        let nfsd_dir = dir.path().join("nfsd");
        let rpc_dir = dir.path().join("rpc");
        fs::create_dir_all(&nfsd_dir).unwrap();
        fs::write(nfsd_dir.join("threads"), "4\n").unwrap();
        for c in ["auth.unix.ip", "nfsd.fh", "nfsd.export"] {
            fs::create_dir_all(rpc_dir.join(c)).unwrap();
            fs::write(rpc_dir.join(c).join("flush"), "").unwrap();
        }

        let cfg = Config {
            root: dir.path().to_path_buf(),
            port: DEFAULT_NFS_PORT,
            threads: DEFAULT_NFS_THREADS,
            read_only: false,
            nfsd_proc_dir: nfsd_dir.clone(),
            rpc_proc_dir: rpc_dir.clone(),
        };
        shutdown_knfsd(&cfg).unwrap();

        assert_eq!(fs::read_to_string(nfsd_dir.join("threads")).unwrap(), "0\n");
        for c in ["auth.unix.ip", "nfsd.fh", "nfsd.export"] {
            let flushed = fs::read_to_string(rpc_dir.join(c).join("flush")).unwrap();
            assert!(flushed.trim().parse::<u64>().unwrap() > 0);
        }
    }

    #[test]
    fn rejects_invalid_thread_count_and_zero_port() {
        let dir = tempfile::tempdir().unwrap();
        let stop = Arc::new(AtomicBool::new(true));

        let mut cfg = Config::new(dir.path().to_path_buf());
        cfg.threads = 0;
        assert!(run(&cfg, Arc::clone(&stop)).is_err());

        cfg.threads = MAX_NFS_THREADS + 1;
        assert!(run(&cfg, Arc::clone(&stop)).is_err());

        cfg.threads = 4;
        cfg.port = 0;
        assert!(run(&cfg, stop).is_err());
    }

    #[test]
    fn shutdown_propagates_cache_flush_failure() {
        let dir = tempfile::tempdir().unwrap();
        let nfsd_dir = dir.path().join("nfsd");
        let rpc_dir = dir.path().join("rpc");
        fs::create_dir_all(&nfsd_dir).unwrap();
        fs::write(nfsd_dir.join("threads"), "4\n").unwrap();
        // Create only two of the three required sunrpc caches; missing `nfsd.export/flush` must
        // cause `shutdown_knfsd` to return an error while still flushing the others.
        for c in ["auth.unix.ip", "nfsd.fh"] {
            fs::create_dir_all(rpc_dir.join(c)).unwrap();
            fs::write(rpc_dir.join(c).join("flush"), "").unwrap();
        }
        let cfg = Config {
            root: dir.path().to_path_buf(),
            port: DEFAULT_NFS_PORT,
            threads: DEFAULT_NFS_THREADS,
            read_only: false,
            nfsd_proc_dir: nfsd_dir.clone(),
            rpc_proc_dir: rpc_dir.clone(),
        };
        assert!(shutdown_knfsd(&cfg).is_err());
        assert_eq!(fs::read_to_string(nfsd_dir.join("threads")).unwrap(), "0\n");
        for c in ["auth.unix.ip", "nfsd.fh"] {
            let flushed = fs::read_to_string(rpc_dir.join(c).join("flush")).unwrap();
            assert!(flushed.trim().parse::<u64>().unwrap() > 0);
        }
    }

    #[test]
    fn feed_chunk_retains_large_valid_burst_and_skips_only_oversized_lines() {
        let mut buf = Vec::new();
        let mut discarding = false;
        let mut seen = Vec::new();

        // Feed >32 KiB of valid lines (well above the 16 KiB old backlog cap) across arbitrary
        // chunk boundaries: every single line must be delivered intact.
        let one_line = b"nfsd 127.0.0.1\n";
        let count = 2500usize;
        let mut burst = Vec::with_capacity(one_line.len() * count);
        for _ in 0..count {
            burst.extend_from_slice(one_line);
        }
        for chunk in burst.chunks(1024) {
            RpcChannel::feed_chunk(&mut buf, &mut discarding, chunk, |line| {
                seen.push(line.to_vec());
            });
        }
        assert_eq!(seen.len(), count);
        assert!(buf.is_empty());
        assert!(!discarding);

        // Now send a valid line, then a single line > MAX_UPCALL_LINE_BYTES, then another valid
        // line: only the oversized line is dropped.
        seen.clear();
        let mut mixed = Vec::new();
        mixed.extend_from_slice(b"before\n");
        mixed.extend(std::iter::repeat_n(b'A', MAX_UPCALL_LINE_BYTES + 128));
        mixed.push(b'\n');
        mixed.extend_from_slice(b"after\n");
        for chunk in mixed.chunks(512) {
            RpcChannel::feed_chunk(&mut buf, &mut discarding, chunk, |line| {
                seen.push(line.to_vec());
            });
        }
        assert_eq!(seen, vec![b"before\n".to_vec(), b"after\n".to_vec()]);
        assert!(buf.is_empty());
        assert!(!discarding);
    }
}
