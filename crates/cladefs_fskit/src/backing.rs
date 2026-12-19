// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Synchronous [`BlockBacking`] implementations for the macOS FSKit `unkernel` engine (`kwblk`):
//! - [`FileBacking`]: local XFS disk image file (`.img`, `.xfs`)
//! - [`CallbackBacking`]: FSKit `FSBlockDeviceResource` via C read/write/flush callbacks
//! - [`CladefsCellBacking`]: a `cladefs` `Kind::Disk` cell opened from a local cell directory,
//!   an immutable bucket-backed cell version (`cladefs://version/...`), or a `cladefsd` VM socket.

use anyhow::{Context, Result, bail, ensure};
use block_device::BlockDevice;
use cladefs_core::{CellId, Host, VolatileSlice};
use cladefs_fs::Storage;
use cladefs_wire::{BlockRun, CellClient, DaemonConnection};
use std::collections::BTreeMap;
use std::ffi::c_void;
use std::fs::{File, OpenOptions};
use std::io::{self, IoSlice, IoSliceMut};
use std::os::fd::{AsFd as _, AsRawFd as _, BorrowedFd};
use std::os::unix::fs::FileExt as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use unkernel_host::DAX_PAGE_SIZE;

/// Maximum blocks per `BlockDevice` extent (512 * 4 KiB = 2 MiB).
const MAX_EXTENT_BLOCKS: u32 = 512;

/// Dedicated non-zero tenant ID used when mounting default-tenant (`tenant == 0`) versions or
/// creating default-tenant macOS XFS cells through the per-machine `cladefsd` control socket
/// (`Grant` rejects tenant 0).
pub(crate) const FSKIT_TENANT_ID: u64 = 0x0046_534b_4954_0001;

/// Default persistent part-cache cap (8 GiB) when opening standalone bucket versions without a
/// per-machine `cladefsd` daemon.
const STANDALONE_PART_CACHE_BYTES: u64 = 8 * 1024 * 1024 * 1024;

/// Parsed mount target from an FSKit resource path or `cladefs://` URL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResourceTarget {
    /// Local raw XFS disk image file (`.img`, `.xfs`).
    File(PathBuf),
    /// Standalone `cladefs` cell directory (local, S3, or GCS bucket referenced by its descriptor).
    CladefsDir { dir: PathBuf },
    /// Live `cladefsd` VM Unix socket serving a specific `Kind::Disk` cell.
    CladefsSocket { socket: PathBuf, cell: CellId },
    /// Persistent `Kind::Disk` cell (`cladefs://cell/<tenant>/<cell>[?grpc=<sock>]`) served
    /// read-write or read-only through the local per-machine `cladefsd` control socket.
    CladefsCell { cell: CellId, grpc: Option<PathBuf> },
    /// Immutable bucket-backed cell version (`cladefs://version/...`), mounted via the machine's
    /// shared `cladefsd`/`machined` gRPC socket when available or standalone with a persistent
    /// `PartCache`.
    CladefsVersion {
        cell: CellId,
        version: u64,
        bucket: Option<String>,
        config_dir: Option<PathBuf>,
        grpc: Option<PathBuf>,
    },
}

impl ResourceTarget {
    /// Parses either a filesystem path, a `file://` URL, or a `cladefs://` URL:
    /// - `/path/to/disk.img` or `file:///path/to/disk.img` -> [`Self::File`]
    /// - `cladefs://dir/path/to/cell_dir` or `cladefs://local/path/to/cell_dir` -> [`Self::CladefsDir`]
    /// - `cladefs://socket/path/to/vm.sock?cell=<cell_id>` -> [`Self::CladefsSocket`]
    pub fn parse(input: &str) -> Result<Self> {
        let trimmed = input.trim();
        ensure!(!trimmed.is_empty(), "empty mount target");

        if !trimmed.contains("://") {
            let p = PathBuf::from(trimmed);
            if p.is_dir() {
                return Ok(Self::CladefsDir { dir: p });
            }
            return Ok(Self::File(p));
        }

        let parsed = url::Url::parse(trimmed).with_context(|| format!("invalid URL: {trimmed}"))?;
        match parsed.scheme() {
            "file" => {
                let p = parsed
                    .to_file_path()
                    .map_err(|()| anyhow::anyhow!("invalid file:// URL: {trimmed}"))?;
                if p.is_dir() { Ok(Self::CladefsDir { dir: p }) } else { Ok(Self::File(p)) }
            }
            "cladefs" => {
                let host = parsed.host_str().unwrap_or("");
                let raw_path = percent_decode(parsed.path())?;
                match host {
                    "dir" | "local" => {
                        ensure!(!raw_path.is_empty(), "cladefs://{host} requires a directory path");
                        Ok(Self::CladefsDir { dir: PathBuf::from(raw_path) })
                    }
                    "file" | "image" => {
                        ensure!(!raw_path.is_empty(), "cladefs://{host} requires a file path");
                        Ok(Self::File(PathBuf::from(raw_path)))
                    }
                    "socket" => {
                        ensure!(!raw_path.is_empty(), "cladefs://socket requires a socket path");
                        let cell_str = parsed
                            .query_pairs()
                            .find(|(k, _)| k == "cell")
                            .map(|(_, v)| v.into_owned())
                            .ok_or_else(|| {
                                anyhow::anyhow!("cladefs://socket URL requires ?cell=<id>")
                            })?;
                        let cell: CellId = cell_str
                            .parse()
                            .map_err(|e| anyhow::anyhow!("invalid cell id '{cell_str}': {e}"))?;
                        Ok(Self::CladefsSocket { socket: PathBuf::from(raw_path), cell })
                    }
                    "cell" => {
                        // `cladefs://cell/<tenant>/<cell>[?grpc=/path/to/c.sock]`
                        let segs: Vec<&str> =
                            raw_path.split('/').filter(|s| !s.is_empty()).collect();
                        ensure!(
                            segs.len() == 2,
                            "cladefs://cell URL requires /<tenant>/<cell>, got '{raw_path}'"
                        );
                        let cell = parse_version_cell_id(segs[0], segs[1])?;
                        let mut grpc = None;
                        for (k, v) in parsed.query_pairs() {
                            if k == "grpc" && !v.is_empty() {
                                grpc = Some(PathBuf::from(v.into_owned()));
                            }
                        }
                        Ok(Self::CladefsCell { cell, grpc })
                    }
                    "version" => {
                        // `cladefs://version/<tenant>/<cell>/<version>?bucket=s3://...&config=/path`
                        // `<tenant>` and `<cell>` use cladefs's standard Crockford base-32 encoding
                        // (`CellId::from_str`), or an explicit `dec:<u64>` prefix for raw decimal IDs.
                        let segs: Vec<&str> =
                            raw_path.split('/').filter(|s| !s.is_empty()).collect();
                        ensure!(
                            segs.len() == 3,
                            "cladefs://version URL requires /<tenant>/<cell>/<version>, got '{raw_path}'"
                        );
                        let cell = parse_version_cell_id(segs[0], segs[1])?;
                        let version: u64 = if let Some(hex) = segs[2].strip_prefix("0x") {
                            u64::from_str_radix(hex, 16)
                                .with_context(|| format!("invalid hex version '{}'", segs[2]))?
                        } else {
                            segs[2]
                                .parse()
                                .with_context(|| format!("invalid version '{}'", segs[2]))?
                        };
                        let mut bucket = None;
                        let mut config_dir = None;
                        let mut grpc = None;
                        for (k, v) in parsed.query_pairs() {
                            match k.as_ref() {
                                "bucket" if !v.is_empty() => bucket = Some(v.into_owned()),
                                "config" if !v.is_empty() => {
                                    config_dir = Some(PathBuf::from(v.into_owned()));
                                }
                                "grpc" if !v.is_empty() => {
                                    grpc = Some(PathBuf::from(v.into_owned()));
                                }
                                _ => {}
                            }
                        }
                        Ok(Self::CladefsVersion { cell, version, bucket, config_dir, grpc })
                    }
                    "" => {
                        // `cladefs:///path/to/cell_dir` shorthand
                        ensure!(!raw_path.is_empty(), "cladefs:/// requires a path");
                        let p = PathBuf::from(raw_path);
                        if p.is_dir() { Ok(Self::CladefsDir { dir: p }) } else { Ok(Self::File(p)) }
                    }
                    other => bail!("unsupported cladefs:// target host '{other}'"),
                }
            }
            other => bail!("unsupported URL scheme '{other}'"),
        }
    }
}

fn parse_id_part(seg: &str, label: &str) -> Result<u64> {
    if let Some(dec) = seg.strip_prefix("dec:") {
        return dec.parse::<u64>().with_context(|| format!("invalid decimal {label} '{seg}'"));
    }
    let parsed: CellId = format!("0/{seg}").parse().map_err(|e| {
        anyhow::anyhow!("invalid base-32 {label} '{seg}' (prefix with 'dec:' for decimal): {e}")
    })?;
    Ok(parsed.id)
}

fn parse_version_cell_id(tenant_seg: &str, cell_seg: &str) -> Result<CellId> {
    if !tenant_seg.starts_with("dec:") && !cell_seg.starts_with("dec:") {
        return format!("{tenant_seg}/{cell_seg}")
            .parse::<CellId>()
            .map_err(|e| {
                anyhow::anyhow!(
                    "invalid cell id '{tenant_seg}/{cell_seg}' (expected Crockford base-32 TENANT/CELL or dec:<u64>): {e}"
                )
            });
    }
    let tenant = parse_id_part(tenant_seg, "tenant id")?;
    let id = parse_id_part(cell_seg, "cell id")?;
    Ok(CellId { tenant, id })
}

fn percent_decode(s: &str) -> Result<String> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            ensure!(i + 2 < bytes.len(), "truncated percent-encoding in URL path");
            let hi = hex_val(bytes[i + 1])?;
            let lo = hex_val(bytes[i + 2])?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).context("URL path is not valid UTF-8")
}

fn hex_val(b: u8) -> Result<u8> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => bail!("invalid hex digit in percent-encoding"),
    }
}

/// Abstract synchronous block backing for [`PagedDaxDisk`].
pub trait BlockBacking: Send + Sync + 'static {
    /// Total byte capacity of the underlying disk image (aligned to 512-byte sectors).
    fn disk_size(&self) -> u64;

    /// Whether writes are disallowed.
    fn read_only(&self) -> bool;

    /// Underlying OS file descriptor when backed directly by a local seekable disk image file,
    /// allowing the jailed `wasm2c` subprocess (`unkernel-fs-hardened --blk-fd FD[:ro]`) to serve
    /// block I/O directly without filesystem path access inside the Seatbelt / seccomp sandbox.
    fn raw_file_fd(&self) -> Option<BorrowedFd<'_>> {
        None
    }

    /// Reads exactly `buf.len()` bytes starting at `offset` (zero-filling any tail past EOF).
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()>;

    /// Reads scattered buffers contiguously starting at `offset`. Default falls back to per-buffer
    /// [`Self::read_at`]; [`FileBacking`] overrides this with `preadv(2)`.
    fn read_vectored_at(&self, mut offset: u64, bufs: &mut [IoSliceMut<'_>]) -> io::Result<()> {
        for buf in bufs {
            if buf.is_empty() {
                continue;
            }
            self.read_at(offset, buf)?;
            offset = offset
                .checked_add(buf.len() as u64)
                .ok_or_else(|| io::Error::from_raw_os_error(libc::EINVAL))?;
        }
        Ok(())
    }

    /// Writes `data` starting at `offset`.
    fn write_at(&self, offset: u64, data: &[u8]) -> io::Result<()>;

    /// Writes scattered buffers contiguously starting at `offset`. Default falls back to
    /// per-buffer [`Self::write_at`]; [`FileBacking`] overrides this with `pwritev(2)`.
    fn write_vectored_at(&self, mut offset: u64, bufs: &[IoSlice<'_>]) -> io::Result<()> {
        for buf in bufs {
            if buf.is_empty() {
                continue;
            }
            self.write_at(offset, buf)?;
            offset = offset
                .checked_add(buf.len() as u64)
                .ok_or_else(|| io::Error::from_raw_os_error(libc::EINVAL))?;
        }
        Ok(())
    }

    /// Flushes durable writes to the backing store.
    fn flush(&self) -> io::Result<()>;

    /// Optional discard/TRIM notification.
    fn discard(&self, _offset: u64, _len: u64) -> io::Result<()> {
        Ok(())
    }
}

/// Local XFS disk image file backing (`.img`, `.xfs`).
pub struct FileBacking {
    file: File,
    size: u64,
    read_only: bool,
}

impl FileBacking {
    pub fn open(path: &Path, read_only: bool) -> Result<Self> {
        let file = if read_only {
            OpenOptions::new().read(true).open(path)
        } else {
            OpenOptions::new().read(true).write(true).open(path)
        }
        .with_context(|| format!("opening disk image {}", path.display()))?;
        let meta = file.metadata().with_context(|| format!("stat {}", path.display()))?;
        let size = meta.len();
        ensure!(
            size >= DAX_PAGE_SIZE,
            "disk image {} is smaller than 4 KiB ({size} bytes)",
            path.display()
        );
        Ok(Self { file, size, read_only })
    }
}

impl BlockBacking for FileBacking {
    fn raw_file_fd(&self) -> Option<BorrowedFd<'_>> {
        Some(self.file.as_fd())
    }

    fn disk_size(&self) -> u64 {
        self.size
    }

    fn read_only(&self) -> bool {
        self.read_only
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        if offset >= self.size {
            buf.fill(0);
            return Ok(());
        }
        let readable = ((self.size - offset) as usize).min(buf.len());
        let mut done = 0;
        while done < readable {
            let n = self.file.read_at(&mut buf[done..readable], offset + done as u64)?;
            if n == 0 {
                break;
            }
            done += n;
        }
        if done < buf.len() {
            buf[done..].fill(0);
        }
        Ok(())
    }

    fn read_vectored_at(&self, offset: u64, bufs: &mut [IoSliceMut<'_>]) -> io::Result<()> {
        const MAX_IOV: usize = 64;
        if bufs.len() <= 1 {
            return match bufs.first_mut() {
                Some(b) => self.read_at(offset, b),
                None => Ok(()),
            };
        }
        if offset >= self.size {
            for b in bufs {
                b.fill(0);
            }
            return Ok(());
        }
        let mut remaining_readable = (self.size - offset) as usize;
        let mut cur_off = offset;
        let mut idx = 0usize;
        let mut in_buf_off = 0usize;
        let fd = self.file.as_raw_fd();

        while idx < bufs.len() && remaining_readable > 0 {
            let mut iovs = [libc::iovec { iov_base: std::ptr::null_mut(), iov_len: 0 }; MAX_IOV];
            let mut iov_cnt = 0usize;
            let mut budget = remaining_readable;
            let mut scan_idx = idx;
            let mut scan_off = in_buf_off;

            while scan_idx < bufs.len() && iov_cnt < MAX_IOV && budget > 0 {
                let slice = &mut bufs[scan_idx][scan_off..];
                if !slice.is_empty() {
                    let take = slice.len().min(budget);
                    iovs[iov_cnt] =
                        libc::iovec { iov_base: slice.as_mut_ptr().cast(), iov_len: take };
                    iov_cnt += 1;
                    budget -= take;
                }
                scan_idx += 1;
                scan_off = 0;
            }
            if iov_cnt == 0 {
                break;
            }
            let off_t = libc::off_t::try_from(cur_off)
                .map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))?;
            // SAFETY: `fd` is a valid file descriptor and every `iovs[..iov_cnt]` points into
            // disjoint writable `IoSliceMut` buffers in `bufs`.
            let rc = unsafe { libc::preadv(fd, iovs.as_ptr(), iov_cnt as libc::c_int, off_t) };
            if rc < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
            if rc == 0 {
                break;
            }
            let mut adv = rc as usize;
            cur_off = cur_off
                .checked_add(adv as u64)
                .ok_or_else(|| io::Error::from_raw_os_error(libc::EINVAL))?;
            remaining_readable = remaining_readable.saturating_sub(adv);
            while adv > 0 && idx < bufs.len() {
                let avail = bufs[idx].len() - in_buf_off;
                if adv < avail {
                    in_buf_off += adv;
                    adv = 0;
                } else {
                    adv -= avail;
                    idx += 1;
                    in_buf_off = 0;
                }
            }
        }

        // Zero-fill any tail beyond EOF / `self.size`.
        if idx < bufs.len() {
            bufs[idx][in_buf_off..].fill(0);
            for b in &mut bufs[idx + 1..] {
                b.fill(0);
            }
        }
        Ok(())
    }

    fn write_at(&self, offset: u64, data: &[u8]) -> io::Result<()> {
        if self.read_only {
            return Err(io::Error::from_raw_os_error(libc::EROFS));
        }
        if offset >= self.size {
            return Err(io::Error::from_raw_os_error(libc::ENOSPC));
        }
        let writable = ((self.size - offset) as usize).min(data.len());
        let mut done = 0;
        while done < writable {
            let n = self.file.write_at(&data[done..writable], offset + done as u64)?;
            if n == 0 {
                return Err(io::Error::from_raw_os_error(libc::EIO));
            }
            done += n;
        }
        Ok(())
    }

    fn write_vectored_at(&self, offset: u64, bufs: &[IoSlice<'_>]) -> io::Result<()> {
        const MAX_IOV: usize = 64;
        if self.read_only {
            return Err(io::Error::from_raw_os_error(libc::EROFS));
        }
        if bufs.len() <= 1 {
            return match bufs.first() {
                Some(b) => self.write_at(offset, b),
                None => Ok(()),
            };
        }
        if offset >= self.size {
            return Err(io::Error::from_raw_os_error(libc::ENOSPC));
        }
        let mut remaining_writable = (self.size - offset) as usize;
        let mut cur_off = offset;
        let mut idx = 0usize;
        let mut in_buf_off = 0usize;
        let fd = self.file.as_raw_fd();

        while idx < bufs.len() && remaining_writable > 0 {
            let mut iovs = [libc::iovec { iov_base: std::ptr::null_mut(), iov_len: 0 }; MAX_IOV];
            let mut iov_cnt = 0usize;
            let mut budget = remaining_writable;
            let mut scan_idx = idx;
            let mut scan_off = in_buf_off;

            while scan_idx < bufs.len() && iov_cnt < MAX_IOV && budget > 0 {
                let slice = &bufs[scan_idx][scan_off..];
                if !slice.is_empty() {
                    let take = slice.len().min(budget);
                    iovs[iov_cnt] =
                        libc::iovec { iov_base: slice.as_ptr().cast_mut().cast(), iov_len: take };
                    iov_cnt += 1;
                    budget -= take;
                }
                scan_idx += 1;
                scan_off = 0;
            }
            if iov_cnt == 0 {
                break;
            }
            let off_t = libc::off_t::try_from(cur_off)
                .map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))?;
            // SAFETY: `fd` is a valid writable file descriptor and `iovs[..iov_cnt]` point to
            // readable slices in `bufs` (pwritev does not mutate input buffers).
            let rc = unsafe { libc::pwritev(fd, iovs.as_ptr(), iov_cnt as libc::c_int, off_t) };
            if rc < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
            if rc == 0 {
                return Err(io::Error::from_raw_os_error(libc::EIO));
            }
            let mut adv = rc as usize;
            cur_off = cur_off
                .checked_add(adv as u64)
                .ok_or_else(|| io::Error::from_raw_os_error(libc::EINVAL))?;
            remaining_writable = remaining_writable.saturating_sub(adv);
            while adv > 0 && idx < bufs.len() {
                let avail = bufs[idx].len() - in_buf_off;
                if adv < avail {
                    in_buf_off += adv;
                    adv = 0;
                } else {
                    adv -= avail;
                    idx += 1;
                    in_buf_off = 0;
                }
            }
        }
        Ok(())
    }

    fn flush(&self) -> io::Result<()> {
        if self.read_only {
            return Ok(());
        }
        self.file.sync_data()
    }
}

/// C-callback block backing for FSKit's `FSBlockDeviceResource`.
pub struct CallbackBacking {
    ctx: usize,
    size: u64,
    read_only: bool,
    read_fn: unsafe extern "C" fn(ctx: *mut c_void, offset: u64, buf: *mut u8, len: usize) -> i32,
    write_fn: Option<
        unsafe extern "C" fn(ctx: *mut c_void, offset: u64, buf: *const u8, len: usize) -> i32,
    >,
    flush_fn: Option<unsafe extern "C" fn(ctx: *mut c_void) -> i32>,
    drop_fn: Option<unsafe extern "C" fn(ctx: *mut c_void)>,
}

impl CallbackBacking {
    /// # Safety
    /// All provided C function pointers and `ctx` must be thread-safe (`Send + Sync`) and remain
    /// valid until `drop_fn(ctx)` is invoked.
    pub unsafe fn new(
        ctx: *mut c_void,
        size: u64,
        read_only: bool,
        read_fn: unsafe extern "C" fn(
            ctx: *mut c_void,
            offset: u64,
            buf: *mut u8,
            len: usize,
        ) -> i32,
        write_fn: Option<
            unsafe extern "C" fn(ctx: *mut c_void, offset: u64, buf: *const u8, len: usize) -> i32,
        >,
        flush_fn: Option<unsafe extern "C" fn(ctx: *mut c_void) -> i32>,
        drop_fn: Option<unsafe extern "C" fn(ctx: *mut c_void)>,
    ) -> Self {
        Self { ctx: ctx as usize, size, read_only, read_fn, write_fn, flush_fn, drop_fn }
    }
}

impl Drop for CallbackBacking {
    fn drop(&mut self) {
        if let Some(drop_fn) = self.drop_fn {
            // SAFETY: Caller guaranteed `ctx` is valid until `drop_fn` runs once on drop.
            unsafe {
                drop_fn(self.ctx as *mut c_void);
            }
        }
    }
}

impl BlockBacking for CallbackBacking {
    fn disk_size(&self) -> u64 {
        self.size
    }

    fn read_only(&self) -> bool {
        self.read_only
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        if offset >= self.size {
            buf.fill(0);
            return Ok(());
        }
        let readable = ((self.size - offset) as usize).min(buf.len());
        // SAFETY: `buf[..readable]` is writable and `ctx`/`read_fn` are valid for `self`'s lifetime.
        let rc =
            unsafe { (self.read_fn)(self.ctx as *mut c_void, offset, buf.as_mut_ptr(), readable) };
        if rc != 0 {
            return Err(io::Error::from_raw_os_error(rc));
        }
        if readable < buf.len() {
            buf[readable..].fill(0);
        }
        Ok(())
    }

    fn write_at(&self, offset: u64, data: &[u8]) -> io::Result<()> {
        if self.read_only {
            return Err(io::Error::from_raw_os_error(libc::EROFS));
        }
        let Some(write_fn) = self.write_fn else {
            return Err(io::Error::from_raw_os_error(libc::EROFS));
        };
        if offset >= self.size {
            return Err(io::Error::from_raw_os_error(libc::ENOSPC));
        }
        let writable = ((self.size - offset) as usize).min(data.len());
        // SAFETY: `data[..writable]` is readable and `ctx`/`write_fn` are valid.
        let rc = unsafe { write_fn(self.ctx as *mut c_void, offset, data.as_ptr(), writable) };
        if rc != 0 {
            return Err(io::Error::from_raw_os_error(rc));
        }
        Ok(())
    }

    fn flush(&self) -> io::Result<()> {
        if self.read_only {
            return Ok(());
        }
        let Some(flush_fn) = self.flush_fn else {
            return Err(io::Error::from_raw_os_error(libc::EOPNOTSUPP));
        };
        // SAFETY: `ctx`/`flush_fn` are valid for `self`'s lifetime.
        let rc = unsafe { flush_fn(self.ctx as *mut c_void) };
        if rc != 0 {
            return Err(io::Error::from_raw_os_error(rc));
        }
        Ok(())
    }
}

/// Maximum single `BLOCK_FAULT_READ` / `BLOCK_COMMIT` chunk size (4 MiB).
const MAX_DAEMON_CHUNK_BYTES: usize = 4 << 20;

/// Maximum dirty runs per `BLOCK_COMMIT` chunk (`cladefs_wire::wire::MAX_BLOCK_COMMIT_RUNS`).
const MAX_DAEMON_COMMIT_RUNS: usize = 16_384;

/// Daemon-managed block-image backing over a `cladefsd` VM socket (`BLOCK_ATTACH`,
/// `BLOCK_FAULT_READ`, `BLOCK_COMMIT`, `BLOCK_DISCARD`), avoiding client-side `BlockDevice` CoW
/// trees and per-extent socket round trips.
struct DaemonBlockBacking {
    client: Arc<CellClient>,
    block_size: u64,
    size: u64,
    read_only: bool,
    /// Uncommitted dirty blocks keyed by block-aligned offset, flushed on `flush()` or when
    /// buffered bytes reach `MAX_DAEMON_CHUNK_BYTES`.
    dirty: Mutex<BTreeMap<u64, Vec<u8>>>,
}

impl DaemonBlockBacking {
    fn attach(client: Arc<CellClient>, read_only: bool) -> Result<(Self, u64)> {
        let attached = client
            .block_attach()
            .map_err(anyhow::Error::new)
            .context("attaching daemon block image")?;
        let block_size = u64::from(attached.block_size);
        ensure!(block_size > 0 && block_size.is_power_of_two(), "invalid block size {block_size}");
        ensure!(attached.size >= DAX_PAGE_SIZE, "cell has disk size {} < 4 KiB", attached.size);
        let size = attached.size;
        Ok((Self { client, block_size, size, read_only, dirty: Mutex::default() }, size))
    }

    fn read_from_daemon(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        let mut pos = 0usize;
        while pos < buf.len() {
            let chunk = (buf.len() - pos).min(MAX_DAEMON_CHUNK_BYTES);
            let n = self
                .client
                .block_read(offset + pos as u64, &mut buf[pos..pos + chunk])
                .map_err(|errno| io::Error::from_raw_os_error(errno.raw()))?;
            if n < chunk {
                buf[pos + n..pos + chunk].fill(0);
            }
            pos += chunk;
        }
        Ok(())
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        let dirty = self.dirty.lock().unwrap_or_else(|e| e.into_inner());
        let bs = self.block_size;
        let first_blk = (offset / bs) * bs;
        let end = offset + buf.len() as u64;
        let has_overlap = dirty.range(first_blk..end).next().is_some();
        if !has_overlap {
            drop(dirty);
            return self.read_from_daemon(offset, buf);
        }
        self.read_from_daemon(offset, buf)?;
        for (&blk_off, blk) in dirty.range(first_blk..end) {
            let blk_end = blk_off + bs;
            let ov_start = offset.max(blk_off);
            let ov_end = end.min(blk_end);
            if ov_end > ov_start {
                let src_start = (ov_start - blk_off) as usize;
                let dst_start = (ov_start - offset) as usize;
                let len = (ov_end - ov_start) as usize;
                buf[dst_start..dst_start + len].copy_from_slice(&blk[src_start..src_start + len]);
            }
        }
        Ok(())
    }

    fn flush_locked(&self, dirty: &mut BTreeMap<u64, Vec<u8>>, barrier: bool) -> io::Result<()> {
        if dirty.is_empty() {
            if barrier {
                self.client
                    .block_commit(&[], &[], None, false, false, false)
                    .map_err(|errno| io::Error::from_raw_os_error(errno.raw()))?;
            }
            return Ok(());
        }
        let bs = self.block_size;
        let mut runs: Vec<BlockRun> = Vec::new();
        let mut payload: Vec<u8> = Vec::new();
        for (&blk_off, blk) in dirty.iter() {
            let take = bs.min(self.size.saturating_sub(blk_off)) as usize;
            if take == 0 {
                continue;
            }
            let can_coalesce = runs.last().is_some_and(|last| last.offset + last.len == blk_off);
            let would_overflow_bytes = payload.len() + take > MAX_DAEMON_CHUNK_BYTES;
            let would_overflow_runs = !can_coalesce && runs.len() >= MAX_DAEMON_COMMIT_RUNS;
            if !runs.is_empty() && (would_overflow_bytes || would_overflow_runs) {
                let slice = VolatileSlice::from(payload.as_slice());
                self.client
                    .block_commit(&runs, &[slice], None, false, false, true)
                    .map_err(|errno| io::Error::from_raw_os_error(errno.raw()))?;
                runs.clear();
                payload.clear();
            }
            match runs.last_mut() {
                Some(last) if last.offset + last.len == blk_off => last.len += take as u64,
                _ => runs.push(BlockRun { offset: blk_off, len: take as u64 }),
            }
            payload.extend_from_slice(&blk[..take]);
        }
        let slice = VolatileSlice::from(payload.as_slice());
        let slices = if payload.is_empty() { &[][..] } else { &[slice][..] };
        self.client
            .block_commit(&runs, slices, None, false, false, false)
            .map_err(|errno| io::Error::from_raw_os_error(errno.raw()))?;
        dirty.clear();
        Ok(())
    }

    fn write_at(&self, offset: u64, data: &[u8]) -> io::Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        let bs = self.block_size;
        let mut dirty = self.dirty.lock().unwrap_or_else(|e| e.into_inner());
        let mut pos = 0usize;
        while pos < data.len() {
            let cur = offset + pos as u64;
            let blk_off = (cur / bs) * bs;
            let in_blk = (cur - blk_off) as usize;
            let take = ((bs as usize) - in_blk).min(data.len() - pos);
            if let Some(blk) = dirty.get_mut(&blk_off) {
                blk[in_blk..in_blk + take].copy_from_slice(&data[pos..pos + take]);
            } else {
                let mut blk = vec![0u8; bs as usize];
                if take < bs as usize {
                    let read_len = bs.min(self.size.saturating_sub(blk_off)) as usize;
                    if read_len > 0 {
                        self.read_from_daemon(blk_off, &mut blk[..read_len])?;
                    }
                }
                blk[in_blk..in_blk + take].copy_from_slice(&data[pos..pos + take]);
                dirty.insert(blk_off, blk);
            }
            pos += take;
            if dirty.len().saturating_mul(bs as usize) >= MAX_DAEMON_CHUNK_BYTES {
                self.flush_locked(&mut dirty, false)?;
            }
        }
        Ok(())
    }

    fn flush(&self) -> io::Result<()> {
        let mut dirty = self.dirty.lock().unwrap_or_else(|e| e.into_inner());
        self.flush_locked(&mut dirty, true)
    }

    fn discard(&self, offset: u64, len: u64) -> io::Result<()> {
        if self.read_only {
            return Err(io::Error::from_raw_os_error(cladefs_core::Errno::EROFS.raw()));
        }
        if len == 0 || offset >= self.size {
            return Ok(());
        }
        let bs = self.block_size;
        let end = offset.saturating_add(len).min(self.size);
        // Round inward to whole `bs`-aligned blocks (`BLOCK_DISCARD` requires whole-block alignment
        // and non-zero length).
        let aligned_start = offset.div_ceil(bs).saturating_mul(bs);
        let aligned_end = (end / bs).saturating_mul(bs);
        if aligned_end <= aligned_start {
            return Ok(());
        }
        let mut dirty = self.dirty.lock().unwrap_or_else(|e| e.into_inner());
        let keys: Vec<u64> = dirty.range(aligned_start..aligned_end).map(|(&k, _)| k).collect();
        for blk_off in keys {
            dirty.remove(&blk_off);
        }
        self.client
            .block_discard(aligned_start, aligned_end - aligned_start)
            .map_err(|errno| io::Error::from_raw_os_error(errno.raw()))
    }
}

impl Drop for DaemonBlockBacking {
    fn drop(&mut self) {
        if !self.read_only {
            // Best-effort flush on unmount/drop; errors cannot propagate from Drop.
            let _ = self.flush();
            // Best-effort bucket upload on unmount/drop; errors cannot propagate from Drop.
            let _ = self.client.commit(None);
        }
    }
}

enum CellBackend {
    Local(Arc<BlockDevice>),
    Daemon(DaemonBlockBacking),
}

/// `cladefs` `Kind::Disk` cell backing (either standalone cell directory or `cladefsd` VM socket).
pub struct CladefsCellBacking {
    backend: CellBackend,
    size: u64,
    read_only: bool,
    // Kept alive so the underlying `Host` / runtime / `Storage` outlives `backend`.
    _owner: Option<Box<dyn std::any::Any + Send + Sync>>,
}

impl CladefsCellBacking {
    /// Wraps an already-opened [`BlockDevice`] (for example from an in-process
    /// `cladefsd::embedded::EmbeddedCell`) as a [`BlockBacking`].
    pub(crate) fn from_block_device(
        blocks: Arc<BlockDevice>,
        read_only: bool,
        owner: Option<Box<dyn std::any::Any + Send + Sync>>,
    ) -> Result<Self> {
        let size =
            blocks.size().map_err(|e| anyhow::anyhow!("querying BlockDevice size: {e:#}"))?;
        ensure!(size >= DAX_PAGE_SIZE, "cell has disk size {size} < 4 KiB");
        Ok(Self { backend: CellBackend::Local(blocks), size, read_only, _owner: owner })
    }

    /// Opens a standalone `cladefs` cell directory (backing bucket may be local, S3, or GCS).
    pub fn open_dir(dir: &Path, read_only: bool) -> Result<Self> {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .thread_name("cladefs-fskit-cell")
            .build()
            .context("starting tokio runtime for cladefs cell")?;
        let host = Host::new();
        let device = if read_only {
            rt.block_on(Storage::read_disk_on(&host, dir))
        } else {
            rt.block_on(Storage::open_on(&host, dir)).map(Storage::into_device)
        }
        .with_context(|| format!("opening cladefs cell directory {}", dir.display()))?;
        let opts = block_device::Options { max_extent_blocks: MAX_EXTENT_BLOCKS };
        let blocks = if read_only {
            BlockDevice::open_read_only(device, opts)
        } else {
            BlockDevice::open(device, opts)
        }
        .map_err(|e| anyhow::anyhow!("opening BlockDevice on {}: {e:#}", dir.display()))?;
        let size =
            blocks.size().map_err(|e| anyhow::anyhow!("querying BlockDevice size: {e:#}"))?;
        ensure!(size >= DAX_PAGE_SIZE, "cell {} has disk size {size} < 4 KiB", dir.display());
        Ok(Self {
            backend: CellBackend::Local(blocks),
            size,
            read_only,
            _owner: Some(Box::new((host, rt))),
        })
    }

    /// Connects to a `cladefsd` VM Unix socket and attaches `cell`'s daemon-managed block image.
    pub fn open_socket(socket: &Path, cell: CellId, read_only: bool) -> Result<Self> {
        let conn = DaemonConnection::connect(socket)
            .with_context(|| format!("connecting to cladefsd socket {}", socket.display()))?;
        let client = Arc::new(
            if read_only { conn.open_disk_read_only(cell) } else { conn.open_cell(cell) }
                .with_context(|| format!("opening cell {cell} on cladefsd"))?,
        );
        let (daemon, size) = DaemonBlockBacking::attach(client, read_only)
            .with_context(|| format!("attaching daemon block image for cell {cell}"))?;
        Ok(Self { backend: CellBackend::Daemon(daemon), size, read_only, _owner: None })
    }

    /// Opens an existing persistent `Kind::Disk` cell (`cladefs://cell/<tenant>/<cell>`) through
    /// the local `cladefsd` control socket (`Grant` + tenant VM extent socket). Unlike
    /// [`Self::open_version`], the cell is persistent and is NOT dropped on unmount.
    pub fn open_cell(cell: CellId, grpc: Option<&Path>, read_only: bool) -> Result<Self> {
        let grpc_socket = grpc
            .map(Path::to_path_buf)
            .or_else(|| {
                std::env::var_os("CLADEFSD_GRPC").filter(|v| !v.is_empty()).map(PathBuf::from)
            })
            .or_else(|| discover_bundled_agent_socket(None))
            .or_else(|| discover_machine_cladefsd_socket(None))
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "cladefs://cell/{cell} requires a running CladeFS service (configure & start CladeFS.app or pass ?grpc=<sock>)"
                )
            })?;
        Self::open_cell_via_daemon(&grpc_socket, cell, read_only).with_context(|| {
            format!("opening persistent cell {cell} via cladefsd {}", grpc_socket.display())
        })
    }

    #[cfg(madsim)]
    fn open_cell_via_daemon(_grpc_socket: &Path, _cell: CellId, _read_only: bool) -> Result<Self> {
        bail!("cladefsd Unix control socket is unavailable under madsim")
    }

    #[cfg(not(madsim))]
    fn open_cell_via_daemon(grpc_socket: &Path, cell: CellId, read_only: bool) -> Result<Self> {
        use cladefsd::control::proto::GrantRequest;

        ensure!(
            cell.tenant != 0,
            "cladefs://cell/{cell} requires a non-zero tenant ID (Grant rejects tenant 0)"
        );
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .thread_name("cladefs-fskit-cell-grpc")
            .build()
            .context("starting tokio runtime for cladefsd control client")?;
        let grpc_path = grpc_socket.to_path_buf();
        let vm_socket = rt.block_on(async {
            let mut client = cladefsd::control::connect(&grpc_path).await.with_context(|| {
                format!("connecting to cladefsd gRPC at {}", grpc_path.display())
            })?;
            let grant = client
                .grant(GrantRequest { tenant: cell.tenant, uid: None, gid: None })
                .await
                .with_context(|| format!("Grant(tenant={:#x}) on cladefsd", cell.tenant))?
                .into_inner();
            Ok::<_, anyhow::Error>(PathBuf::from(grant.socket))
        })?;
        Self::open_socket(&vm_socket, cell, read_only)
    }

    /// Opens an immutable bucket-backed cell version (`cladefs://version/...`):
    /// - If a per-machine `cladefsd` / `machined` gRPC control socket is explicitly given
    ///   (`grpc`, `CLADEFSD_GRPC`) or the bundled LaunchAgent (`~/.cladefs/cladefsd.sock`) is
    ///   running for the matching bucket (or `~/.hotbed/machined/machined.sock` when no standalone
    ///   bucket/config was passed), opens an instant local ephemeral CoW fork through that daemon so
    ///   every mount shares one RAM extent cache, one persistent NVMe `PartCache`, and one S3/KMS
    ///   connection pool.
    /// - Otherwise opens standalone strictly read-only with a persistent local `PartCache`.
    pub fn open_version(
        cell: CellId,
        version: u64,
        bucket: Option<&str>,
        config_dir: Option<&Path>,
        grpc: Option<&Path>,
        read_only: bool,
    ) -> Result<Self> {
        let explicit_grpc = grpc.map(Path::to_path_buf).or_else(|| {
            std::env::var_os("CLADEFSD_GRPC").filter(|v| !v.is_empty()).map(PathBuf::from)
        });
        if let Some(grpc_socket) = explicit_grpc {
            return Self::open_version_via_daemon(&grpc_socket, cell, version, read_only);
        }

        let mut resolved_bucket = bucket.map(str::to_owned);
        let loaded_cfg = if let Some(cfg_dir) = config_dir {
            let loaded = load_cladefs_config_dir(cfg_dir)?;
            if resolved_bucket.is_none() {
                resolved_bucket = loaded.bucket_url.clone();
            }
            Some((cfg_dir.to_path_buf(), loaded))
        } else {
            None
        };
        if resolved_bucket.is_none() {
            match std::env::var("CLADEFSD_BUCKET") {
                Ok(url) if !url.is_empty() => resolved_bucket = Some(url),
                Ok(_) | Err(std::env::VarError::NotPresent) => {}
                Err(err) => return Err(err).context("reading CLADEFSD_BUCKET"),
            }
        }

        // Prefer the in-process CladeFS.app daemon (`[daemon].control_socket` in `~/.cladefs`)
        // whenever it is live and serves the matching bucket (or no bucket was specified anywhere).
        if let Some(agent_sock) = discover_bundled_agent_socket(resolved_bucket.as_deref()) {
            return Self::open_version_via_daemon(&agent_sock, cell, version, read_only)
                .with_context(|| {
                    format!("opening {cell}@{version} via CladeFS service {}", agent_sock.display())
                });
        }

        // Fall back to auto-discovering `~/.hotbed/machined/machined.sock` when no standalone
        // bucket or `?config=` credentials were supplied.
        if resolved_bucket.is_none()
            && config_dir.is_none()
            && let Some(grpc_socket) = discover_machine_cladefsd_socket(None)
        {
            return Self::open_version_via_daemon(&grpc_socket, cell, version, read_only)
                .with_context(|| {
                    format!(
                        "opening {cell}@{version} via per-machine cladefsd socket {}",
                        grpc_socket.display()
                    )
                });
        }

        let bucket_url = resolved_bucket.ok_or_else(|| {
            anyhow::anyhow!(
                "cladefs://version requires ?grpc=<sock>, ?bucket=<url>, ?config=<dir>, or CLADEFSD_BUCKET"
            )
        })?;

        let tmp = tempfile::Builder::new()
            .prefix("cladefs-fskit-ver-")
            .tempdir()
            .context("creating temporary directory for read-only cell version")?;
        let ver_dir = tmp.path().join("cell");

        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .thread_name("cladefs-fskit-ver")
            .build()
            .context("starting tokio runtime for bucket cell version")?;
        let host = Host::new();
        if let Some((cfg_dir, loaded)) = loaded_cfg {
            host.configure_with_vars(&loaded.config, loaded.extra_vars).map_err(|e| {
                anyhow::anyhow!("configuring isolated host from {}: {e}", cfg_dir.display())
            })?;
        }
        let desc = local_cell::Description {
            block_size: cladefs_core::open_cell::OpenCell::BLOCK_SIZE,
            capacity: u64::from(cladefs_core::open_cell::OpenCell::BLOCK_SIZE),
            cell,
        };
        cladefs_core::open_cell::OpenCell::create_at_version_with_on(
            &host,
            &ver_dir,
            (&bucket_url, bucket_cell::cell::Kind::Disk),
            desc,
            version,
            || Ok(()),
        )
        .map_err(|e| {
            anyhow::anyhow!("creating version dir for {cell}@{version} in {bucket_url}: {e:#}")
        })?;

        let cache_dir = standalone_part_cache_dir(cell)?;
        let part_cache = rt
            .block_on(bucket_cell::cache::Cache::open_all_on(
                host.bucket_host(),
                &[cache_dir.clone()],
                STANDALONE_PART_CACHE_BYTES,
            ))
            .with_context(|| format!("opening persistent part cache {}", cache_dir.display()))?;
        let mut keeping = cladefs_core::host_cell::keeping_on(&host)
            .map_err(|e| anyhow::anyhow!("building cladefs keeping options: {e:#}"))?;
        keeping.cache = Some(Arc::new(part_cache));

        let storage =
            rt.block_on(Storage::open_on_keeping(&host, &ver_dir, keeping)).with_context(|| {
                format!("opening immutable version {cell}@{version} in {bucket_url}")
            })?;
        let device = storage.into_device();
        let opts = block_device::Options { max_extent_blocks: MAX_EXTENT_BLOCKS };
        let blocks = BlockDevice::open_read_only(device, opts).map_err(|e| {
            anyhow::anyhow!("opening read-only BlockDevice for {cell}@{version}: {e:#}")
        })?;
        let size = blocks.size().map_err(|e| {
            anyhow::anyhow!("querying BlockDevice size for {cell}@{version}: {e:#}")
        })?;
        ensure!(size >= DAX_PAGE_SIZE, "cell {cell}@{version} has disk size {size} < 4 KiB");
        Ok(Self {
            backend: CellBackend::Local(blocks),
            size,
            read_only: true,
            _owner: Some(Box::new((host, rt, tmp))),
        })
    }

    /// Forks `cell@version` as a local ephemeral cell on the machine's persistent `cladefsd` /
    /// `machined` control socket (`Grant` + `ForkCell(persistent: false, warm: true)`), opens it
    /// over the daemon's shared VM extent socket, and drops the ephemeral fork on unmount.
    #[cfg(madsim)]
    fn open_version_via_daemon(
        _grpc_socket: &Path,
        _cell: CellId,
        _version: u64,
        _read_only: bool,
    ) -> Result<Self> {
        bail!("cladefsd Unix control socket is unavailable under madsim")
    }

    #[cfg(not(madsim))]
    fn open_version_via_daemon(
        grpc_socket: &Path,
        cell: CellId,
        version: u64,
        read_only: bool,
    ) -> Result<Self> {
        use cladefsd::control::proto::{ForkCellRequest, GrantRequest};

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .thread_name("cladefs-fskit-grpc")
            .build()
            .context("starting tokio runtime for cladefsd control client")?;

        let target_tenant = if cell.tenant != 0 { cell.tenant } else { FSKIT_TENANT_ID };
        let grpc_path = grpc_socket.to_path_buf();
        let (vm_socket, forked) = rt.block_on(async {
            let mut client = cladefsd::control::connect(&grpc_path).await.with_context(|| {
                format!("connecting to cladefsd gRPC at {}", grpc_path.display())
            })?;
            let grant = client
                .grant(GrantRequest { tenant: target_tenant, uid: None, gid: None })
                .await
                .with_context(|| format!("Grant(tenant={target_tenant:#x}) on cladefsd"))?
                .into_inner();
            #[allow(deprecated)]
            let fork = client
                .fork_cell(ForkCellRequest {
                    version,
                    tenant: cell.tenant,
                    cell: cell.id,
                    ephemeral: false,
                    target_tenant: Some(target_tenant),
                    persistent: Some(false),
                    warm: Some(true),
                    token: None,
                    capacity: None,
                    fsync: 0,
                })
                .await
                .with_context(|| {
                    format!("ForkCell(cell={cell}, version={version}, ephemeral, warm) on cladefsd")
                })?
                .into_inner();
            Ok::<_, anyhow::Error>((
                PathBuf::from(grant.socket),
                CellId { tenant: fork.tenant, id: fork.cell },
            ))
        })?;

        let drop_guard = DaemonForkGuard { rt, grpc_socket: grpc_path, forked };

        let conn = DaemonConnection::connect(&vm_socket)
            .with_context(|| format!("connecting to cladefsd VM socket {}", vm_socket.display()))?;
        let client = Arc::new(
            conn.open_cell(forked)
                .with_context(|| format!("opening ephemeral fork {forked} on cladefsd"))?,
        );
        let (daemon, size) = DaemonBlockBacking::attach(client, read_only)
            .with_context(|| format!("attaching daemon block image for {forked}"))?;

        Ok(Self {
            backend: CellBackend::Daemon(daemon),
            size,
            read_only,
            _owner: Some(Box::new(drop_guard)),
        })
    }
}

/// Drops the temporary ephemeral fork on the shared `cladefsd` once `BlockDevice` has closed the
/// VM extent socket, keeping all downloaded segments warm in the daemon's RAM and NVMe caches.
#[cfg(not(madsim))]
struct DaemonForkGuard {
    rt: tokio::runtime::Runtime,
    grpc_socket: PathBuf,
    forked: CellId,
}

#[cfg(not(madsim))]
impl Drop for DaemonForkGuard {
    fn drop(&mut self) {
        use cladefsd::control::proto::DropCellRequest;
        let grpc_socket = self.grpc_socket.clone();
        let forked = self.forked;
        // Best-effort cleanup during Drop; brief retry handles the race where cladefsd is still
        // processing the just-closed VM extent socket (EBUSY -> FAILED_PRECONDITION).
        self.rt.block_on(async move {
            let mut client = match cladefsd::control::connect(&grpc_socket).await {
                Ok(c) => c,
                Err(err) => {
                    log::warn!(
                        "cladefs_fskit: failed to reconnect to {} to DropCell({forked}): {err:#}",
                        grpc_socket.display()
                    );
                    return;
                }
            };
            for attempt in 0..10u32 {
                match client
                    .drop_cell(DropCellRequest { tenant: forked.tenant, cell: forked.id })
                    .await
                {
                    Ok(_) => return,
                    Err(status)
                        if cladefsd::control::errno(&status)
                            == Some(cladefs_core::Errno::EBUSY)
                            && attempt < 9 =>
                    {
                        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                    }
                    Err(status) => {
                        log::warn!("cladefs_fskit: DropCell({forked}) on unmount failed: {status}");
                        return;
                    }
                }
            }
        });
    }
}

/// Resolves the invoking user's real home directory even inside a macOS App Sandbox container
/// (where `$HOME` is redirected to `~/Library/Containers/<bundle-id>/Data`).
fn real_home_dir() -> Option<PathBuf> {
    #[cfg(unix)]
    {
        use std::ffi::CStr;
        use std::os::unix::ffi::OsStrExt as _;
        let uid = unsafe { libc::getuid() };
        let mut pwd = std::mem::MaybeUninit::<libc::passwd>::uninit();
        let mut buf = vec![0u8; 4096];
        let mut result: *mut libc::passwd = std::ptr::null_mut();
        // SAFETY: `getpwuid_r` writes into our stack `pwd` and heap `buf` with bounded length.
        let rc = unsafe {
            libc::getpwuid_r(
                uid,
                pwd.as_mut_ptr(),
                buf.as_mut_ptr().cast::<libc::c_char>(),
                buf.len(),
                &mut result,
            )
        };
        if rc == 0 && !result.is_null() {
            // SAFETY: `result` points to the initialized `pwd` and `pw_dir` points into `buf`.
            let dir_ptr = unsafe { (*result).pw_dir };
            if !dir_ptr.is_null() {
                // SAFETY: `pw_dir` is a valid NUL-terminated C string inside `buf`.
                let bytes = unsafe { CStr::from_ptr(dir_ptr) }.to_bytes();
                if !bytes.is_empty() {
                    return Some(PathBuf::from(std::ffi::OsStr::from_bytes(bytes)));
                }
            }
        }
    }
    std::env::var_os("HOME").filter(|v| !v.is_empty()).map(PathBuf::from)
}

/// Returns the bundled LaunchAgent's control socket (configured via `[daemon].control_socket` in
/// `~/.cladefs/cladefsd.toml`, typically inside the shared App Group container so the sandboxed
/// FSKit extension can connect, falling back to `~/.cladefs/cladefsd.sock`) when it is actively
/// listening and serves `requested_bucket` (or when `requested_bucket` is `None`).
fn discover_bundled_agent_socket(requested_bucket: Option<&str>) -> Option<PathBuf> {
    if cfg!(madsim) {
        return None;
    }
    let home = real_home_dir()?;
    let agent_dir = home.join(".cladefs");
    if !agent_dir.is_dir() {
        return None;
    }
    let agent_cfg = match load_cladefs_config_dir(&agent_dir) {
        Ok(cfg) => cfg,
        Err(err) => {
            log::warn!(
                "cladefs_fskit: ignoring bundled agent config {}: {err:#}",
                agent_dir.display()
            );
            return None;
        }
    };
    if let Some(req_url) = requested_bucket
        && agent_cfg.bucket_url.as_deref() != Some(req_url)
    {
        return None;
    }
    let sock =
        agent_cfg.config.daemon.control_socket.unwrap_or_else(|| agent_dir.join("cladefsd.sock"));
    if !sock.exists() {
        return None;
    }
    // Probe Unix socket liveness so a stale socket file left after SIGKILL does not shadow
    // standalone fallback; `ECONNREFUSED`/`ENOENT` means no daemon is listening.
    match std::os::unix::net::UnixStream::connect(&sock) {
        Ok(_) => Some(sock),
        Err(err)
            if matches!(err.kind(), io::ErrorKind::ConnectionRefused | io::ErrorKind::NotFound) =>
        {
            None
        }
        Err(err) => {
            log::warn!(
                "cladefs_fskit: failed to probe bundled agent socket {}: {err}",
                sock.display()
            );
            None
        }
    }
}

/// Auto-discovers a live per-machine `cladefsd` / `machined` control Unix socket.
fn discover_machine_cladefsd_socket(config_dir: Option<&Path>) -> Option<PathBuf> {
    if let Some(dir) = config_dir {
        // Resolve symlinks on `cladefsd.toml` so wrapper config dirs like `/tmp/hotbed-cfg-*`
        // still find `~/.hotbed/machined/machined.sock` next to the real config dir.
        let real_dir = dir
            .join("cladefsd.toml")
            .canonicalize()
            .ok()
            .and_then(|p| p.parent().map(Path::to_path_buf))
            .unwrap_or_else(|| dir.to_path_buf());
        if let Some(parent) = real_dir.parent() {
            for name in ["machined.sock", "cladefsd.sock"] {
                let candidate = parent.join(name);
                if candidate.exists() {
                    return Some(candidate);
                }
            }
        }
    }
    if let Some(home) = real_home_dir() {
        let hotbed_sock = home.join(".hotbed").join("machined").join("machined.sock");
        if hotbed_sock.exists() {
            return Some(hotbed_sock);
        }
    }
    None
}

fn standalone_part_cache_dir(cell: CellId) -> Result<PathBuf> {
    let base = if let Some(explicit) = std::env::var_os("CLADEFS_FSKIT_PART_CACHE")
        .filter(|v| !v.is_empty())
        .or_else(|| std::env::var_os("CLADEFSD_PART_CACHE").filter(|v| !v.is_empty()))
    {
        PathBuf::from(explicit)
    } else if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
        PathBuf::from(home)
            .join("Library")
            .join("Caches")
            .join("com.semistrict.cladefs")
            .join("part-cache")
    } else {
        std::env::temp_dir().join("cladefs-fskit-part-cache")
    };
    // Scope per cell so concurrent FSKit extension processes mounting distinct standalone cells
    // never contend on `bucket_cell::cache::Cache`'s exclusive directory lock while still
    // preserving a persistent cache across remounts of each cell.
    let dir = base.join(format!("{}-{:x}", cell.tenant, cell.id));
    std::fs::create_dir_all(&dir)
        .with_context(|| format!("creating standalone part cache directory {}", dir.display()))?;
    Ok(dir)
}

pub(crate) struct LoadedConfigDir {
    pub(crate) config: cladefs_config::Config,
    pub(crate) extra_vars: Vec<(String, String)>,
    pub(crate) bucket_url: Option<String>,
}

/// Loads `cladefsd.toml` and `secrets/cladefsd.env` from `dir` into per-mount configuration data
/// without mutating process-wide environment variables.
pub(crate) fn load_cladefs_config_dir(dir: &Path) -> Result<LoadedConfigDir> {
    let mut extra_vars: Vec<(String, String)> = Vec::new();
    let mut bucket_url: Option<String> = None;

    let env_path = dir.join("secrets").join("cladefsd.env");
    if env_path.is_file() {
        extra_vars = cladefs_config::parse_env_file(&env_path).map_err(anyhow::Error::msg)?;
        if let Some((_, url)) =
            extra_vars.iter().rev().find(|(k, v)| k == "CLADEFSD_BUCKET" && !v.is_empty())
        {
            bucket_url = Some(url.clone());
        }
    }

    let toml_path = dir.join("cladefsd.toml");
    let mut config = if toml_path.is_file() {
        cladefs_config::Config::from_toml_file(&toml_path)
            .map_err(|e| anyhow::anyhow!("loading {}: {e}", toml_path.display()))?
    } else {
        cladefs_config::Config::default()
    };

    if let Some(url) = config.bucket.url.as_ref().filter(|u| !u.is_empty()) {
        bucket_url = Some(url.clone());
    }
    if let Some(orig) = &config.kms.master_key_file {
        // Prefer `<dir>/secrets/<name>` relative to the granted config dir when present
        // (preserves App Sandbox security-scoped access when mounting via a symlink/wrapper dir).
        let rel = dir
            .join("secrets")
            .join(orig.file_name().unwrap_or_else(|| std::ffi::OsStr::new("master-key")));
        if rel.is_file() {
            config.kms.master_key_file = Some(rel);
        }
    }

    Ok(LoadedConfigDir { config, extra_vars, bucket_url })
}

impl BlockBacking for CladefsCellBacking {
    fn disk_size(&self) -> u64 {
        self.size
    }

    fn read_only(&self) -> bool {
        self.read_only
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        if offset >= self.size {
            buf.fill(0);
            return Ok(());
        }
        let readable = ((self.size - offset) as usize).min(buf.len());
        match &self.backend {
            CellBackend::Local(blocks) => {
                blocks.read(offset, &mut buf[..readable]).map_err(|e| {
                    io::Error::other(format!("BlockDevice::read({offset:#x}): {e:#}"))
                })?;
            }
            CellBackend::Daemon(daemon) => daemon.read_at(offset, &mut buf[..readable])?,
        }
        if readable < buf.len() {
            buf[readable..].fill(0);
        }
        Ok(())
    }

    fn write_at(&self, offset: u64, data: &[u8]) -> io::Result<()> {
        if self.read_only {
            return Err(io::Error::from_raw_os_error(libc::EROFS));
        }
        match &self.backend {
            CellBackend::Local(blocks) => blocks
                .write(offset, data)
                .map_err(|e| io::Error::other(format!("BlockDevice::write({offset:#x}): {e:#}"))),
            CellBackend::Daemon(daemon) => daemon.write_at(offset, data),
        }
    }

    fn flush(&self) -> io::Result<()> {
        if self.read_only {
            return Ok(());
        }
        match &self.backend {
            CellBackend::Local(blocks) => {
                blocks.flush().map_err(|e| io::Error::other(format!("BlockDevice::flush: {e:#}")))
            }
            CellBackend::Daemon(daemon) => daemon.flush(),
        }
    }

    fn discard(&self, offset: u64, len: u64) -> io::Result<()> {
        if self.read_only {
            return Ok(());
        }
        match &self.backend {
            CellBackend::Local(blocks) => blocks
                .discard(offset, len)
                .map_err(|e| io::Error::other(format!("BlockDevice::discard: {e:#}"))),
            CellBackend::Daemon(daemon) => daemon.discard(offset, len),
        }
    }
}

/// Opens a [`ResourceTarget`] as a [`BlockBacking`].
pub fn open_target(target: &ResourceTarget, read_only: bool) -> Result<Arc<dyn BlockBacking>> {
    match target {
        ResourceTarget::File(path) => Ok(Arc::new(FileBacking::open(path, read_only)?)),
        ResourceTarget::CladefsDir { dir } => {
            Ok(Arc::new(CladefsCellBacking::open_dir(dir, read_only)?))
        }
        ResourceTarget::CladefsSocket { socket, cell } => {
            Ok(Arc::new(CladefsCellBacking::open_socket(socket, *cell, read_only)?))
        }
        ResourceTarget::CladefsCell { cell, grpc } => {
            Ok(Arc::new(CladefsCellBacking::open_cell(*cell, grpc.as_deref(), read_only)?))
        }
        ResourceTarget::CladefsVersion { cell, version, bucket, config_dir, grpc } => {
            Ok(Arc::new(CladefsCellBacking::open_version(
                *cell,
                *version,
                bucket.as_deref(),
                config_dir.as_deref(),
                grpc.as_deref(),
                read_only,
            )?))
        }
    }
}
