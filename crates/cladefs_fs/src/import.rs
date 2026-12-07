// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Container images as filesystems (TASK-39.5): an image's layers, tar archives of what each
//! changes, applied in turn to a block-device filesystem ([`DiskImporter`]), such as a base cell's, which VMs boot forks of.
//!
//! A layer is applied as the OCI image spec says (`layer.md`, "Applying Changesets"):
//!
//! - Each entry makes a file, directory, symlink, hard link, or device or FIFO node, with the
//!   entry's permissions, owner, times and extended attributes (PAX `SCHILY.xattr.*` records). It
//!   replaces what its path names already, except that a directory over a directory keeps its
//!   entries, taking the new one's attributes.
//! - A whiteout, `.wh.NAME`, removes what the layers below made at `NAME`, and an opaque whiteout,
//!   `.wh..wh..opq`, what they made in its directory: whatever the order of the layer's entries,
//!   what the layer itself makes stays, and a directory it keeps, making something in it, or
//!   giving it attributes, is as the layer says, not as the layers below left it.
//! - The directories an entry's path passes through that no entry made are made, root's, with
//!   permissions 0755, at the Unix epoch.
//!
//! A `docker export` tarball is an image of one layer. An image in an OCI image layout, as
//! `skopeo copy` or `docker save` makes, is [`OciImage`]: its layers, gzipped or not, which are
//! checked against their digests as they are applied.
//!
//! What an image makes depends on the image alone: the same image gives the same files, with the
//! same contents, owners, permissions, times and attributes; only their inode numbers and change
//! times differ. Directories' times are set once every layer is applied, as the entries made in a
//! directory change its times. A file's runs of zeros a block long are left as holes.

pub mod disk;
#[cfg(feature = "testing")]
pub mod testing;

#[cfg(not(madsim))]
pub use disk::import_disk;
pub use disk::{DiskFs, DiskImportOptions, DiskImporter, import_disk_keeping_on};

use crate::storage::Storage;
use anyhow::{Context as _, bail, ensure};
use cladefs_core::error::{Errno, Error};
use serde::Deserialize;
use sha2::{Digest as _, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::io::Read;
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// File owner UID and GID parsed from tar/OCI headers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Owner {
    pub uid: u32,
    pub gid: u32,
}

/// The prefix of a whiteout's name.
const WHITEOUT: &[u8] = b".wh.";
/// The name of an opaque whiteout.
const OPAQUE: &[u8] = b".wh..wh..opq";
/// The PAX records' prefix of an extended attribute's name.
const PAX_XATTR: &str = "SCHILY.xattr.";
/// How much of a file is read from a layer at a time, and written to it at most at once.
const CHUNK: usize = 1 << 20;
/// The size of the holes left in a file: of its blocks this long that hold only zeros.
const HOLE: usize = 4096;
/// The root's path.
const ROOT: &[u8] = b"";

pub use cladefs_core::memory::{MEMORY_IMPORT_BYTES, PageRun, memory_capacity, runs_of_zeros};

/// Makes a memory cell at `path`, which must not exist, holding the snapshot memory file `file`
/// (board 11222): non-empty, a whole number of 4 KiB pages, zero pages discarded as holes,
/// committed at once, and optionally making an initial version. Returns the new cell's ID and
/// its initial version if requested. A cell that cannot be made whole is deleted.
#[cfg(not(madsim))]
pub async fn import_memory(
    path: impl AsRef<Path>,
    file: &Path,
    make_version: bool,
) -> Result<(cladefs_core::CellId, Option<u64>), Error> {
    let host = cladefs_core::Host::process();
    let keeping = cladefs_core::host_cell::keeping_on(host).map_err(Error::new)?;
    let tenant = cladefs_core::host_cell::DEFAULT_TENANT;
    import_memory_keeping_on(host, path.as_ref(), file, tenant, make_version, false, keeping).await
}

/// Opens `path` as a regular file without blocking on FIFOs (boards 15614, 15621): passes
/// `O_NONBLOCK` (and `O_NOFOLLOW` when `nofollow` is true) on Unix, verifies `fstat`
/// `metadata.is_file()` on the opened descriptor, and clears `O_NONBLOCK` via `F_SETFL` before
/// returning. Maps non-regular files and symlink loops (`ELOOP`) to `Errno::EINVAL` and preserves
/// `ENOENT` / `EACCES`.
pub(crate) fn open_regular_file(
    path: &Path,
    nofollow: bool,
) -> anyhow::Result<(std::fs::File, std::fs::Metadata)> {
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        let mut flags = libc::O_NONBLOCK;
        if nofollow {
            flags |= libc::O_NOFOLLOW;
        }
        opts.custom_flags(flags);
    }
    let opened = opts.open(path).map_err(|err| {
        let errno = match err.kind() {
            std::io::ErrorKind::NotFound => Errno::ENOENT,
            std::io::ErrorKind::PermissionDenied => Errno::EACCES,
            _ if err.raw_os_error() == Some(libc::ELOOP) => Errno::EINVAL,
            _ => Errno::EIO,
        };
        anyhow::Error::new(errno).context(format!("{}: {err}", path.display()))
    })?;
    let metadata = opened.metadata().with_context(|| format!("stat {}", path.display()))?;
    if !metadata.is_file() {
        return Err(refused(format!("{} is not a regular file", path.display())));
    }
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd as _;
        let fd = opened.as_raw_fd();
        // SAFETY: `fd` is an open regular file descriptor owned by `opened`.
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if flags < 0 {
            let err = std::io::Error::last_os_error();
            return Err(anyhow::Error::new(Errno::EIO)
                .context(format!("{}: fcntl(F_GETFL): {err}", path.display())));
        }
        if (flags & libc::O_NONBLOCK) != 0 {
            // SAFETY: `fd` is an open regular file descriptor owned by `opened`; clearing
            // `O_NONBLOCK` restores normal blocking reads now that `is_file()` is verified.
            if unsafe { libc::fcntl(fd, libc::F_SETFL, flags & !libc::O_NONBLOCK) } < 0 {
                let err = std::io::Error::last_os_error();
                return Err(anyhow::Error::new(Errno::EIO)
                    .context(format!("{}: fcntl(F_SETFL): {err}", path.display())));
            }
        }
    }
    Ok((opened, metadata))
}

/// cladefs: makes a memory cell at `path` on `host` as [`import_memory`] does, of `tenant`'s, kept
/// as `keeping` says (board 11222); when `ephemeral` is true, creates a standalone host-local
/// ephemeral memory cell with zero bucket uploads (`make_version` must be false).
pub async fn import_memory_keeping_on(
    host: &std::sync::Arc<cladefs_core::Host>,
    path: &Path,
    file: &Path,
    tenant: u64,
    make_version: bool,
    ephemeral: bool,
    keeping: local_cell::upload::Options,
) -> Result<(cladefs_core::CellId, Option<u64>), Error> {
    if ephemeral && make_version {
        return Err(Error::new(Errno::EINVAL).context("an ephemeral memory cell has no versions"));
    }
    let page = cladefs_core::OpenCell::BLOCK_SIZE as u64;
    let source_path = file.to_owned();
    let (mut source, size) = host_fs::blocking_async(move || -> Result<_, Error> {
        let (opened, metadata) = open_regular_file(&source_path, false).map_err(Error::new)?;
        let size = metadata.len();
        if size == 0 || !size.is_multiple_of(page) {
            return Err(Error::new(Errno::EINVAL).context(format!(
                "memory file {} is {size} bytes, not a non-empty multiple of {page}",
                source_path.display()
            )));
        }
        Ok((opened, size))
    })
    .await?;
    if host_fs::blocking_async(|| Storage::is_unmade_on(host, path)).await? {
        Storage::delete_on(host, path).await?;
    } else if host_fs::blocking_async(|| host_fs::exists(path)).await.map_err(Error::new)? {
        return Err(Error::new(Errno::EEXIST));
    }
    let capacity = memory_capacity(size);
    let storage = if ephemeral {
        Storage::create_unmade_ephemeral_kind_keeping_on(
            host,
            path,
            (capacity, tenant),
            bucket_cell::cell::Kind::Memory,
            keeping,
        )
        .await?
    } else {
        Storage::create_unmade_kind_keeping_on(
            host,
            path,
            (capacity, tenant),
            bucket_cell::cell::Kind::Memory,
            keeping,
        )
        .await?
    };
    let unfinished = Unfinished { host: host.clone(), path: Some(path.to_owned()) };
    let (device, kind) = storage.into_parts();
    let open_cell = match kind {
        crate::storage::Kind::Image { cell, .. } => {
            cell.upgrade().expect("its device holds the open cell")
        }
        crate::storage::Kind::Memory => unreachable!("created on disk"),
    };
    let write_all = move || -> Result<(), Error> {
        let blocks = block_device::BlockDevice::open(device, block_device::Options::default())
            .map_err(Error::new)?;
        blocks.resize(size).map_err(Error::new)?;
        let page = blocks.block_size() as usize;
        let mut buffer = vec![0u8; MEMORY_IMPORT_BYTES];
        let mut offset = 0u64;
        while offset < size {
            let len = (size - offset).min(MEMORY_IMPORT_BYTES as u64) as usize;
            let chunk = &mut buffer[..len];
            source.read_exact(chunk).map_err(Error::new)?;
            for (at, run) in runs_of_zeros(chunk, page) {
                let at = offset + at as u64;
                match run {
                    PageRun::Zeros(len) => blocks.discard(at, len as u64).map_err(Error::new)?,
                    PageRun::Data(bytes) => blocks.write(at, bytes).map_err(Error::new)?,
                }
            }
            offset += len as u64;
        }
        blocks.flush().map_err(Error::new)?;
        Ok(())
    };
    #[cfg(not(madsim))]
    let written = tokio::task::spawn_blocking(move || host_fs::may_block(write_all))
        .await
        .map_err(Error::new)
        .and_then(|res| res);
    #[cfg(madsim)]
    let written = host_fs::may_block(write_all);
    if let Err(err) = written {
        cladefs_core::open_cell::release(open_cell).await;
        unfinished.delete().await;
        return Err(err);
    }
    let cell = open_cell.cell();
    let version = if make_version {
        match open_cell.make_version(None).await {
            Ok(version) => Some(version),
            Err(err) => {
                cladefs_core::open_cell::release(open_cell).await;
                unfinished.delete().await;
                return Err(err);
            }
        }
    } else {
        None
    };
    cladefs_core::open_cell::release(open_cell).await;
    if let Err(err) = host_fs::blocking_async(|| Storage::made_on(host, path)).await {
        unfinished.delete().await;
        return Err(err);
    }
    unfinished.finish();
    Ok((cell, version))
}

/// A cell being made, at the path it holds, which is deleted unless it is
/// [`finish`](Self::finish)ed: as filling it fails ([`delete`](Self::delete)), or panics, or the
/// future making it is dropped, as this drops. The future filling it, which owns its storage, is
/// made after this, so it is dropped first, closing the storage, which [`Storage::delete_on`] needs
/// closed.
struct Unfinished {
    host: std::sync::Arc<cladefs_core::Host>,
    path: Option<PathBuf>,
}

impl Unfinished {
    /// Keeps the cell, made whole.
    fn finish(mut self) {
        self.path = None;
    }

    /// Deletes the cell, half made.
    async fn delete(mut self) {
        delete_half_made(self.host.clone(), self.path.take().expect("a cell being made")).await;
    }
}

/// Deletes the cell half made at `path` ([`Unfinished`]).
async fn delete_half_made(host: std::sync::Arc<cladefs_core::Host>, path: PathBuf) {
    if let Err(err) = Storage::delete_on(&host, &path).await {
        log::error!("cladefs: deleting the cell half made at {}: {err:#}", path.display());
    }
}

impl Drop for Unfinished {
    /// cladefs: given up on, or panicking: deleted by a task of the runtime the making ran on, its
    /// own; or, on a thread no runtime runs, waiting here, an outermost entry's (board 5614). A
    /// task its host dies before leaves the cell unmade, which its next making deletes
    /// (TASK-196).
    fn drop(&mut self) {
        let Some(path) = self.path.take() else { return };
        let deleting = delete_half_made(self.host.clone(), path);
        match tokio::runtime::Handle::try_current() {
            Ok(runtime) => drop(runtime.spawn(deleting)),
            // No runtime: the thread is the dropper's to block.
            Err(_) => local_cell::upload::wait_on_host(self.host.local(), deleting),
        }
    }
}

/// A node's access and modification times.
#[derive(Clone, Copy)]
struct Times {
    atime: SystemTime,
    mtime: SystemTime,
}

impl Times {
    const EPOCH: Self = Self { atime: UNIX_EPOCH, mtime: UNIX_EPOCH };
}

/// What a layer's entry says of the node it makes, beyond its type.
#[derive(Clone)]
struct Metadata {
    perm: u16,
    owner: Owner,
    times: Times,
    xattrs: Vec<(Vec<u8>, Vec<u8>)>,
}

impl Metadata {
    /// A directory's that an entry's path passes through, which no entry made.
    fn implicit() -> Self {
        Self { perm: 0o755, owner: Owner { uid: 0, gid: 0 }, times: Times::EPOCH, xattrs: vec![] }
    }
}

/// The ranges of `data` to write, leaving the rest as holes: the runs of its consecutive blocks of
/// [`HOLE`] bytes, the last of them maybe shorter, that hold more than zeros.
fn data_runs(data: &[u8]) -> impl Iterator<Item = Range<usize>> + '_ {
    fn holds_data((_, block): &(usize, &[u8])) -> bool {
        block.iter().any(|&byte| byte != 0)
    }
    let mut blocks = data.chunks(HOLE).enumerate().peekable();
    std::iter::from_fn(move || {
        let (first, block) = blocks.find(holds_data)?;
        let start = first * HOLE;
        let mut end = start + block.len();
        while let Some((_, block)) = blocks.next_if(holds_data) {
            end += block.len();
        }
        Some(start..end)
    })
}

/// What a fault of the image itself is: `EINVAL`, as a caller tells a bad image from a failed host
/// by it (TASK-79.88). A tar header's own parse errors stay as they are, I/O errors, as a read of
/// the image failing is.
fn refused(what: impl std::fmt::Display + Send + Sync + 'static) -> anyhow::Error {
    anyhow::Error::new(Errno::EINVAL).context(what)
}

/// Maximum Linux extended attribute name length (`XATTR_NAME_MAX`).
const XATTR_NAME_MAX: usize = 255;

/// Standard Linux extended attribute namespace prefixes accepted from untrusted archives.
const VALID_XATTR_NAMESPACES: [&str; 4] = ["user.", "trusted.", "security.", "system."];

/// Validates a Linux extended attribute name from an untrusted archive: requires one of the
/// standard Linux namespaces (`user.`, `trusted.`, `security.`, `system.`), a non-empty suffix,
/// no NUL bytes, and length <= `XATTR_NAME_MAX`. Refusing invalid names at ingest blocks both
/// internal namespace spoofing (e.g. `cladefs.*`) and option-like names (e.g. `-f...`) (board
/// 15306).
pub(crate) fn validate_xattr_name(name: &str) -> anyhow::Result<()> {
    if name.len() > XATTR_NAME_MAX || name.contains('\0') {
        return Err(refused(format!("invalid xattr name {name:?}")));
    }
    let Some(suffix) = VALID_XATTR_NAMESPACES.iter().find_map(|ns| name.strip_prefix(ns)) else {
        return Err(refused(format!("unsupported or invalid xattr namespace in {name:?}")));
    };
    if suffix.is_empty() {
        return Err(refused(format!("empty xattr attribute name in {name:?}")));
    }
    Ok(())
}

/// What `entry` says of the node it makes: its header, and its PAX records, which take
/// precedence.
fn metadata(entry: &TarEntry) -> anyhow::Result<Metadata> {
    let header = &entry.header;
    let perm = (header.mode().map_err(refused)? & 0o7777) as u16;
    let too_large = |_| refused("the owner's uid or gid is too large");
    let mut uid = header.uid().map_err(refused)?;
    let mut gid = header.gid().map_err(refused)?;
    let mtime = since_epoch(Duration::from_secs(header.mtime().map_err(refused)?))?;
    let mut times = Times { atime: mtime, mtime };
    let mut atime = None;
    let mut xattrs = BTreeMap::new();
    for (key, value) in &entry.pax {
        if let Some(name) = key.strip_prefix(PAX_XATTR) {
            validate_xattr_name(name)?;
            xattrs.insert(name.as_bytes().to_vec(), value.clone());
            continue;
        }
        let text = || std::str::from_utf8(value);
        match key.as_str() {
            "uid" => {
                uid = text()
                    .map_err(|_| refused("failed to parse pax uid"))?
                    .parse()
                    .map_err(|_| refused("failed to parse pax uid"))?;
            }
            "gid" => {
                gid = text()
                    .map_err(|_| refused("failed to parse pax gid"))?
                    .parse()
                    .map_err(|_| refused("failed to parse pax gid"))?;
            }
            "mtime" => times.mtime = pax_time(text().map_err(|_| refused("the PAX time"))?)?,
            "atime" => atime = Some(pax_time(text().map_err(|_| refused("the PAX time"))?)?),
            _ => {}
        }
    }
    let uid = u32::try_from(uid).map_err(too_large)?;
    let gid = u32::try_from(gid).map_err(too_large)?;
    times.atime = atime.unwrap_or(times.mtime);
    // BTreeMap keeps the last value per key (so local PAX overrides global PAX) and yields
    // names in sorted order, however the layer lists them.
    let xattrs = xattrs.into_iter().collect();
    Ok(Metadata { perm, owner: Owner { uid, gid }, times, xattrs })
}

/// The time a PAX record gives, as seconds since the Unix epoch, with a fraction or not. Times
/// before the epoch are the epoch.
fn pax_time(value: &str) -> anyhow::Result<SystemTime> {
    let (secs, fraction) = value.split_once('.').unwrap_or((value, ""));
    let bad = || refused(format!("the PAX time {value:?}"));
    let secs: i64 = secs.parse().map_err(|_| bad())?;
    let Ok(secs) = u64::try_from(secs) else {
        return Ok(UNIX_EPOCH);
    };
    if !fraction.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(bad());
    }
    let nanos = format!("{:0<9}", &fraction[..fraction.len().min(9)]).parse::<u32>()?;
    since_epoch(Duration::new(secs, nanos))
}

/// The time `since` after the Unix epoch, unless it is past what a `SystemTime` holds (`EINVAL`,
/// as for a time past what the filesystem's nanoseconds hold): a header holds its seconds in 64 bits, and
/// the host's time may hold fewer.
fn since_epoch(since: Duration) -> anyhow::Result<SystemTime> {
    let time = UNIX_EPOCH.checked_add(since).ok_or(Errno::EINVAL);
    time.with_context(|| format!("the time {since:?} since the Unix epoch is out of range"))
}

/// The most bytes of an entry's path, Linux's `PATH_MAX` less its NUL: what no path of a file
/// system the image is of holds more of. cladefs: an image is untrusted (AGENTS.md, Trust
/// boundaries): past it, an entry's path, of any length in a PAX record, made the importer hold a
/// copy of each of its prefixes, memory quadratic in its depth (board 2526).
const MAX_PATH: usize = 4095;

/// `path`, an entry's, relative to the root: without leading slashes, `.` or empty components.
/// Paths through `..` are refused, as images are not to name what is outside them; and those
/// longer than [`MAX_PATH`].
fn normalize(path: &[u8]) -> anyhow::Result<Vec<u8>> {
    if path.len() > MAX_PATH {
        return Err(refused(format!("a path of {} bytes, past {MAX_PATH}", path.len())));
    }
    let mut normal = Vec::with_capacity(path.len());
    for component in path.split(|&byte| byte == b'/') {
        match component {
            b"" | b"." => {}
            b".." => {
                let path = String::from_utf8_lossy(path);
                return Err(refused(format!("the path {path:?} goes through ..")));
            }
            component => {
                if !normal.is_empty() {
                    normal.push(b'/');
                }
                normal.extend_from_slice(component);
            }
        }
    }
    Ok(normal)
}

/// `path`'s parent and last component, unless it is the root.
fn split(path: &[u8]) -> Option<(&[u8], &[u8])> {
    match path.iter().rposition(|&byte| byte == b'/') {
        _ if path.is_empty() => None,
        Some(slash) => Some((&path[..slash], &path[slash + 1..])),
        None => Some((&[], path)),
    }
}

fn join(dir: &[u8], name: &[u8]) -> Vec<u8> {
    if dir.is_empty() { name.to_vec() } else { [dir, b"/", name].concat() }
}

/// The paths in the directory at `path`, which is not the root, in byte order: from `path/` up to
/// `path0`, as `0` follows `/`.
fn inside(path: &[u8]) -> Range<Vec<u8>> {
    [path, b"/"].concat()..[path, b"0"].concat()
}

/// Maximum size of a single tar extension payload (PAX or GNU long name/link), and maximum
/// cumulative retained PAX metadata per entry or across global PAX headers, bounding untrusted
/// archive memory (AGENTS.md, Trust boundaries).
const MAX_EXTENSION: u64 = 1 << 20;
const MAX_RETAINED_PAX: usize = 1 << 20;
/// Maximum consecutive extension headers before a real entry.
const MAX_EXTENSIONS: usize = 64;

/// Whether a PAX key affects entry resolution or metadata; unknown keys are ignored rather than
/// retained in `global_pax` or `local_pax`.
fn relevant_pax_key(key: &str) -> bool {
    matches!(key, "path" | "linkpath" | "size" | "uid" | "gid" | "mtime" | "atime")
        || key.starts_with(PAX_XATTR)
        || key.starts_with("GNU.sparse.")
}

/// A tar entry's parsed metadata, owned so it is `Send` across filesystem awaits.
struct TarEntry {
    header: tar::Header,
    path: Vec<u8>,
    link_name: Option<Vec<u8>>,
    size: u64,
    pax: Vec<(String, Vec<u8>)>,
}

/// cladefs: streaming `Send` tar archive reader built directly on `tar::Header` (board 10238).
/// Replaces `astral-tokio-tar` (unmaintained, RUSTSEC-2026-0440) without `tar::Archive`'s `!Send`
/// `RefCell`.
struct TarReader<R> {
    layer: R,
    global_pax: BTreeMap<String, Vec<u8>>,
    global_pax_bytes: usize,
    remaining: u64,
    padding: u64,
}

impl<R: Read> TarReader<R> {
    fn new(layer: R) -> Self {
        Self { layer, global_pax: BTreeMap::new(), global_pax_bytes: 0, remaining: 0, padding: 0 }
    }

    fn read_entry_data(&mut self, buf: &mut [u8]) -> anyhow::Result<usize> {
        let cap = usize::try_from(self.remaining).unwrap_or(usize::MAX).min(buf.len());
        if cap == 0 {
            return Ok(0);
        }
        let read = read_full(&mut self.layer, &mut buf[..cap]).context("reading the layer")?;
        self.remaining -= read as u64;
        Ok(read)
    }

    fn skip_remaining(&mut self) -> anyhow::Result<()> {
        let mut scratch = [0u8; 4096];
        while self.remaining > 0 {
            let want = usize::try_from(self.remaining).unwrap_or(scratch.len()).min(scratch.len());
            let read =
                read_full(&mut self.layer, &mut scratch[..want]).context("reading the layer")?;
            if read == 0 {
                return Err(refused("the layer ends in the entry"));
            }
            self.remaining -= read as u64;
        }
        while self.padding > 0 {
            let want = usize::try_from(self.padding).unwrap_or(scratch.len()).min(scratch.len());
            let read =
                read_full(&mut self.layer, &mut scratch[..want]).context("reading the layer")?;
            if read == 0 {
                self.padding = 0;
                break;
            }
            self.padding -= read as u64;
        }
        Ok(())
    }

    fn read_extension_payload(&mut self, size: u64) -> anyhow::Result<Vec<u8>> {
        if size > MAX_EXTENSION {
            return Err(refused(format!(
                "tar extension header of {size} bytes exceeds {MAX_EXTENSION}"
            )));
        }
        let len = usize::try_from(size).map_err(|_| refused("tar extension header too large"))?;
        let mut buf = vec![0u8; len];
        let read = read_full(&mut self.layer, &mut buf).context("reading the layer")?;
        if read != len {
            return Err(refused("truncated tar extension header"));
        }
        self.padding = tar_padding(size);
        self.skip_remaining()?;
        Ok(buf)
    }

    fn next_entry(&mut self) -> anyhow::Result<Option<TarEntry>> {
        self.skip_remaining()?;
        let mut gnu_longname: Option<Vec<u8>> = None;
        let mut gnu_longlink: Option<Vec<u8>> = None;
        let mut local_pax: Vec<(String, Vec<u8>)> = Vec::new();
        let mut local_pax_bytes: usize = 0;
        let mut extensions: usize = 0;
        loop {
            let mut raw = [0u8; 512];
            let read = read_full(&mut self.layer, &mut raw).context("reading the layer")?;
            let at_end = if read == 0 {
                true
            } else if read < raw.len() {
                return Err(refused("truncated tar header"));
            } else {
                raw.iter().all(|&b| b == 0)
            };
            if at_end {
                if gnu_longname.is_some() || gnu_longlink.is_some() || !local_pax.is_empty() {
                    return Err(refused("tar extension header was not followed by a member"));
                }
                return Ok(None);
            }
            verify_tar_checksum(&raw)?;
            let header = tar::Header::from_byte_slice(&raw).clone();
            let header_size = header.entry_size().map_err(refused)?;
            match header.entry_type() {
                tar::EntryType::GNULongName => {
                    extensions += 1;
                    if extensions > MAX_EXTENSIONS {
                        return Err(refused("too many consecutive tar extension headers"));
                    }
                    let mut bytes = self.read_extension_payload(header_size)?;
                    while bytes.last() == Some(&0) {
                        bytes.pop();
                    }
                    gnu_longname = Some(bytes);
                }
                tar::EntryType::GNULongLink => {
                    extensions += 1;
                    if extensions > MAX_EXTENSIONS {
                        return Err(refused("too many consecutive tar extension headers"));
                    }
                    let mut bytes = self.read_extension_payload(header_size)?;
                    while bytes.last() == Some(&0) {
                        bytes.pop();
                    }
                    gnu_longlink = Some(bytes);
                }
                tar::EntryType::XHeader => {
                    extensions += 1;
                    if extensions > MAX_EXTENSIONS {
                        return Err(refused("too many consecutive tar extension headers"));
                    }
                    let bytes = self.read_extension_payload(header_size)?;
                    for (key, value) in parse_pax(&bytes)? {
                        if !relevant_pax_key(&key) {
                            continue;
                        }
                        let added = key
                            .len()
                            .checked_add(value.len())
                            .ok_or_else(|| refused("PAX metadata exceeds limit"))?;
                        local_pax_bytes = local_pax_bytes
                            .checked_add(added)
                            .filter(|&total| total <= MAX_RETAINED_PAX)
                            .ok_or_else(|| refused("PAX metadata exceeds limit"))?;
                        local_pax.push((key, value));
                    }
                }
                tar::EntryType::XGlobalHeader => {
                    extensions += 1;
                    if extensions > MAX_EXTENSIONS {
                        return Err(refused("too many consecutive tar extension headers"));
                    }
                    let bytes = self.read_extension_payload(header_size)?;
                    for (key, value) in parse_pax(&bytes)? {
                        if !relevant_pax_key(&key) {
                            continue;
                        }
                        if value.is_empty() {
                            if let Some(prev) = self.global_pax.remove(&key) {
                                self.global_pax_bytes =
                                    self.global_pax_bytes.saturating_sub(key.len() + prev.len());
                            }
                            continue;
                        }
                        let prev_bytes =
                            self.global_pax.get(&key).map_or(0, |prev| key.len() + prev.len());
                        let new_bytes = key
                            .len()
                            .checked_add(value.len())
                            .ok_or_else(|| refused("global PAX metadata exceeds limit"))?;
                        let next_total = self
                            .global_pax_bytes
                            .saturating_sub(prev_bytes)
                            .checked_add(new_bytes)
                            .filter(|&total| total <= MAX_RETAINED_PAX)
                            .ok_or_else(|| refused("global PAX metadata exceeds limit"))?;
                        self.global_pax_bytes = next_total;
                        self.global_pax.insert(key, value);
                    }
                }
                _ => {
                    if header.entry_type() == tar::EntryType::GNUSparse
                        || local_pax.iter().any(|(k, _)| k.starts_with("GNU.sparse."))
                        || self.global_pax.keys().any(|k| k.starts_with("GNU.sparse."))
                    {
                        return Err(refused("GNU sparse tar entries are not supported"));
                    }
                    let pax_find = |list: &[(String, Vec<u8>)], name: &str| {
                        list.iter().rev().find(|(k, _)| k == name).map(|(_, v)| v.clone())
                    };
                    let path = pax_find(&local_pax, "path")
                        .or(gnu_longname)
                        .or_else(|| self.global_pax.get("path").cloned())
                        .unwrap_or_else(|| header.path_bytes().into_owned());
                    let link_name = pax_find(&local_pax, "linkpath")
                        .or(gnu_longlink)
                        .or_else(|| self.global_pax.get("linkpath").cloned())
                        .or_else(|| header.link_name_bytes().map(|b| b.into_owned()))
                        .filter(|b| !b.is_empty());
                    let size = match pax_find(&local_pax, "size")
                        .or_else(|| self.global_pax.get("size").cloned())
                    {
                        Some(raw_size) => std::str::from_utf8(&raw_size)
                            .map_err(|_| refused("failed to parse pax size"))?
                            .parse::<u64>()
                            .map_err(|_| refused("failed to parse pax size"))?,
                        None => header_size,
                    };
                    let mut pax: Vec<(String, Vec<u8>)> =
                        self.global_pax.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
                    pax.extend(local_pax);
                    self.remaining = size;
                    self.padding = tar_padding(size);
                    return Ok(Some(TarEntry { header, path, link_name, size, pax }));
                }
            }
        }
    }
}

#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
fn tar_padding(size: u64) -> u64 {
    let rem = size % 512;
    if rem == 0 { 0 } else { 512u64.saturating_sub(rem) }
}

/// Validates a 512-byte tar header's checksum against both unsigned and signed byte sums.
#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
fn verify_tar_checksum(raw: &[u8; 512]) -> anyhow::Result<()> {
    let header = tar::Header::from_byte_slice(raw);
    let expected = header.cksum().map_err(refused)?;
    let mut unsigned_sum: u32 = 0;
    let mut signed_sum: i32 = 0;
    for (idx, &byte) in raw.iter().enumerate() {
        let effective = if (148..156).contains(&idx) { b' ' } else { byte };
        unsigned_sum = unsigned_sum
            .checked_add(u32::from(effective))
            .ok_or_else(|| refused("tar checksum overflow"))?;
        signed_sum = signed_sum
            .checked_add(i32::from(effective as i8))
            .ok_or_else(|| refused("tar checksum overflow"))?;
    }
    if expected == unsigned_sum || i64::from(expected) == i64::from(signed_sum) {
        Ok(())
    } else {
        Err(refused("tar header checksum mismatch"))
    }
}

/// Parses PAX extended header records (`<len> <key>=<value>\n`) from untrusted tar bytes.
#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
fn parse_pax(data: &[u8]) -> anyhow::Result<Vec<(String, Vec<u8>)>> {
    let mut out = Vec::new();
    let mut pos: usize = 0;
    while pos < data.len() {
        let rest = data.get(pos..).ok_or_else(|| refused("truncated PAX record"))?;
        let space = rest
            .iter()
            .position(|&b| b == b' ')
            .ok_or_else(|| refused("PAX record missing length delimiter"))?;
        let len_bytes = rest.get(..space).ok_or_else(|| refused("PAX record length"))?;
        let len_str = std::str::from_utf8(len_bytes).map_err(|_| refused("PAX record length"))?;
        let record_len: usize = len_str.parse().map_err(|_| refused("PAX record length"))?;
        let body_start = space.checked_add(1).ok_or_else(|| refused("PAX record overflow"))?;
        if record_len <= body_start {
            return Err(refused("PAX record length too small"));
        }
        let end = pos.checked_add(record_len).ok_or_else(|| refused("PAX record overflow"))?;
        let record = data.get(pos..end).ok_or_else(|| refused("truncated PAX record"))?;
        if record.last() != Some(&b'\n') {
            return Err(refused("PAX record missing trailing newline"));
        }
        let body_end = record_len.checked_sub(1).ok_or_else(|| refused("PAX record length"))?;
        let body = record.get(body_start..body_end).ok_or_else(|| refused("PAX record body"))?;
        let eq = body
            .iter()
            .position(|&b| b == b'=')
            .ok_or_else(|| refused("PAX record missing '='"))?;
        let key_bytes = body.get(..eq).ok_or_else(|| refused("PAX record key"))?;
        let key =
            std::str::from_utf8(key_bytes).map_err(|_| refused("PAX record key not UTF-8"))?;
        let val_start = eq.checked_add(1).ok_or_else(|| refused("PAX record overflow"))?;
        let value = body.get(val_start..).ok_or_else(|| refused("PAX record value"))?;
        out.push((key.to_owned(), value.to_vec()));
        pos = end;
    }
    Ok(out)
}

/// Reads from `reader` into `buf` until it is full or `reader` ends, and returns how much it read.
fn read_full(reader: &mut impl Read, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut len = 0;
    while len < buf.len() {
        match reader.read(&mut buf[len..]) {
            Ok(0) => break,
            Ok(read) => len += read,
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => {}
            Err(err) => return Err(err),
        }
    }
    Ok(len)
}

/// An image in an OCI image layout (the OCI image spec's `image-layout.md`): a directory with an
/// `index.json` naming its images' manifests, and the blobs they name, under `blobs/sha256`.
pub struct OciImage {
    layout: PathBuf,
    layers: Vec<Descriptor>,
}

/// A blob's descriptor: its digest, and, in an index, its annotations and platform.
#[derive(Deserialize)]
struct Descriptor {
    digest: String,
    #[serde(default)]
    annotations: HashMap<String, String>,
    platform: Option<Platform>,
}

#[derive(Deserialize)]
struct Platform {
    architecture: String,
    os: String,
}

/// An index of manifests, or a manifest, of layers.
#[derive(Deserialize)]
struct Blob {
    manifests: Option<Vec<Descriptor>>,
    layers: Option<Vec<Descriptor>>,
}

/// The annotations that name an image in an index: OCI's, the tag, and containerd's, which
/// `docker save` writes, the image's full name.
const REF_NAMES: [&str; 2] = ["org.opencontainers.image.ref.name", "io.containerd.image.name"];

impl OciImage {
    /// The image `reference`, which an annotation of its manifest in the layout's index names
    /// (`org.opencontainers.image.ref.name`, or `io.containerd.image.name`), or the layout's only
    /// image; for this host's architecture, if it is one of several platforms'.
    pub fn open(layout: impl AsRef<Path>, reference: Option<&str>) -> Result<Self, Error> {
        let layout = layout.as_ref();
        Self::open_layout(layout, reference)
            .with_context(|| format!("opening the OCI image layout {}", layout.display()))
            .map_err(Error::new)
    }

    fn open_layout(layout: &Path, reference: Option<&str>) -> anyhow::Result<Self> {
        let index = read_small(layout, &["index.json"]).context("reading index.json")?;
        let index: Blob = serde_json::from_slice(&index).context("parsing index.json")?;
        let manifests = index.manifests.context("index.json lists no manifests")?;
        let names = |descriptor: &Descriptor| -> Vec<String> {
            REF_NAMES.iter().filter_map(|key| descriptor.annotations.get(*key)).cloned().collect()
        };
        let mut matching: Vec<Descriptor> = match reference {
            Some(reference) => manifests
                .into_iter()
                .filter(|descriptor| names(descriptor).iter().any(|name| name == reference))
                .collect(),
            None => manifests,
        };
        let manifest = match (matching.len(), reference) {
            (1, _) => matching.remove(0),
            (0, Some(reference)) => bail!("no image is named {reference:?}"),
            (_, _) => {
                let named: Vec<Vec<String>> = matching.iter().map(names).collect();
                bail!("the layout holds several images, so one must be named: {named:?}")
            }
        };
        let mut layers = None;
        let mut descriptor = manifest;
        // An index of the image's manifests for several platforms, or the manifest.
        for _ in 0..8 {
            let blob: Blob = serde_json::from_slice(&read_blob(layout, &descriptor.digest)?)
                .with_context(|| format!("parsing {}", descriptor.digest))?;
            if let Some(found) = blob.layers {
                layers = Some(found);
                break;
            }
            let manifests = blob.manifests.context("a blob is neither a manifest nor an index")?;
            descriptor = platform(manifests)?;
        }
        let layers = layers.context("indexes nest too deeply")?;
        Ok(Self { layout: layout.to_owned(), layers })
    }
}

/// The manifest of `manifests`, an index's, for this host's platform.
fn platform(manifests: Vec<Descriptor>) -> anyhow::Result<Descriptor> {
    let architecture = match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        other => other,
    };
    manifests
        .into_iter()
        .find(|descriptor| {
            descriptor.platform.as_ref().is_some_and(|platform| {
                platform.os == "linux" && platform.architecture == architecture
            })
        })
        .with_context(|| format!("the image has no manifest for linux/{architecture}"))
}

/// Validates `digest` as `sha256:<64 hex digits>` and returns the hex filename component.
fn blob_hex(digest: &str) -> anyhow::Result<&str> {
    let hex = digest.strip_prefix("sha256:").with_context(|| format!("the digest {digest:?}"))?;
    ensure!(
        hex.len() == 64 && hex.bytes().all(|byte| byte.is_ascii_hexdigit()),
        "the digest {digest:?} is not a SHA-256 digest"
    );
    Ok(hex)
}

/// The most bytes `index.json`, a manifest or an index holds: what registries take
/// (distribution-spec's 4 MiB), past which one is refused before it is read (board 8541).
const MAX_MANIFEST: u64 = 4 << 20;

/// Opens `components` (at least one component) relative to `layout` by stepping through every
/// intermediate directory with `openat(..., O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)` and opening the
/// final leaf with `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC` (board 8541, board 15182): refuses any
/// intermediate or leaf symlink, non-directory intermediate, or non-regular leaf with `EINVAL`.
fn open_regular_under(layout: &Path, components: &[&str]) -> anyhow::Result<std::fs::File> {
    use std::ffi::CString;
    use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
    use std::os::unix::fs::OpenOptionsExt as _;

    let (&leaf, dirs) = components
        .split_last()
        .ok_or_else(|| refused(format!("empty path inside {}", layout.display())))?;

    let mut cur: OwnedFd = std::fs::File::options()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC)
        .open(layout)
        .with_context(|| format!("opening {}", layout.display()))?
        .into();

    let mut walked = layout.to_path_buf();
    for &dir in dirs {
        walked.push(dir);
        let c_name = CString::new(dir)
            .map_err(|_| refused(format!("{} contains a NUL byte", walked.display())))?;
        // SAFETY: `cur` is a valid open directory fd and `c_name` is a NUL-terminated C string.
        let fd = unsafe {
            libc::openat(
                cur.as_raw_fd(),
                c_name.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            let err = std::io::Error::last_os_error();
            return match err.raw_os_error() {
                Some(libc::ELOOP) => Err(refused(format!("{} is a symlink", walked.display()))),
                Some(libc::ENOTDIR) => {
                    Err(refused(format!("{} is not a directory", walked.display())))
                }
                _ => Err(anyhow::Error::new(err).context(format!("opening {}", walked.display()))),
            };
        }
        // SAFETY: `openat` returned a newly allocated valid file descriptor.
        cur = unsafe { OwnedFd::from_raw_fd(fd) };
    }

    walked.push(leaf);
    let c_leaf = CString::new(leaf)
        .map_err(|_| refused(format!("{} contains a NUL byte", walked.display())))?;
    // SAFETY: `cur` is a valid open directory fd and `c_leaf` is a NUL-terminated C string.
    let fd = unsafe {
        libc::openat(
            cur.as_raw_fd(),
            c_leaf.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        let err = std::io::Error::last_os_error();
        return match err.raw_os_error() {
            Some(libc::ELOOP) => Err(refused(format!("{} is a symlink", walked.display()))),
            _ => Err(anyhow::Error::new(err).context(format!("opening {}", walked.display()))),
        };
    }
    // SAFETY: `openat` returned a newly allocated valid file descriptor.
    let file = std::fs::File::from(unsafe { OwnedFd::from_raw_fd(fd) });
    let metadata = file.metadata().with_context(|| format!("reading {}", walked.display()))?;
    if !metadata.is_file() {
        return Err(refused(format!("{} is not a regular file", walked.display())));
    }
    Ok(file)
}

/// The file at `components` under `layout`, as [`open_regular_under`] opens it, read whole:
/// refused (`EINVAL`) past [`MAX_MANIFEST`], before it is read, or as it is if it grows meanwhile.
fn read_small(layout: &Path, components: &[&str]) -> anyhow::Result<Vec<u8>> {
    let mut path = layout.to_path_buf();
    for component in components {
        path.push(component);
    }
    let file = open_regular_under(layout, components)?;
    let len = file.metadata().with_context(|| format!("reading {}", path.display()))?.len();
    let too_large = || refused(format!("{} is larger than {MAX_MANIFEST} bytes", path.display()));
    if len > MAX_MANIFEST {
        return Err(too_large());
    }
    let mut read = Vec::with_capacity(len as usize);
    file.take(MAX_MANIFEST + 1)
        .read_to_end(&mut read)
        .with_context(|| format!("reading {}", path.display()))?;
    if read.len() as u64 > MAX_MANIFEST {
        return Err(too_large());
    }
    Ok(read)
}

/// The blob `digest` names in `layout`, a manifest or an index, checked against it.
fn read_blob(layout: &Path, digest: &str) -> anyhow::Result<Vec<u8>> {
    let hex = blob_hex(digest)?;
    let blob = read_small(layout, &["blobs", "sha256", hex])?;
    check_digest(digest, Sha256::digest(&blob).as_slice())?;
    Ok(blob)
}

/// A layer's blob, opened once and checked against its digest ([`verified_blob`]).
struct Verified {
    /// Where it is in the layout: no longer what is read.
    path: PathBuf,
    /// The blob, rewound: what is applied.
    file: std::fs::File,
}

/// A layer's blob as it is applied, hashing what is read of it ([`OciImage::import_hashed`]).
struct Hashing {
    file: std::fs::File,
    hasher: Sha256,
}

impl Read for Hashing {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let len = self.file.read(buf)?;
        self.hasher.update(&buf[..len]);
        Ok(len)
    }
}

/// The blob `digest` names in `layout`, a layer, opened once, its contents checked against it,
/// and rewound: what is applied (board 8541, board 15182).
fn verified_blob(layout: &Path, digest: &str) -> anyhow::Result<Verified> {
    use std::io::Seek as _;
    let hex = blob_hex(digest)?;
    let path = layout.join("blobs/sha256").join(hex);
    let mut file = open_regular_under(layout, &["blobs", "sha256", hex])?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0; CHUNK];
    loop {
        let len = read_full(&mut file, &mut buf)
            .with_context(|| format!("reading {}", path.display()))?;
        if len == 0 {
            break;
        }
        hasher.update(&buf[..len]);
    }
    check_digest(digest, hasher.finalize().as_slice())?;
    file.rewind().with_context(|| format!("rewinding {}", path.display()))?;
    Ok(Verified { path, file })
}

fn check_digest(digest: &str, sha256: &[u8]) -> anyhow::Result<()> {
    let actual: String = sha256.iter().map(|byte| format!("{byte:02x}")).collect();
    ensure!(digest == format!("sha256:{actual}"), "the blob {digest} holds sha256:{actual}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A chunk of a file is written a run of data at a time: the blocks that hold data, together
    /// while they are consecutive, a short last one too, but not the blocks of zeros between.
    #[test]
    #[allow(clippy::single_range_in_vec_init, reason = "a chunk of data is one run")]
    fn contents_are_written_a_run_of_data_at_a_time() {
        let runs = |data: &[u8]| data_runs(data).collect::<Vec<_>>();
        assert_eq!(runs(&vec![0x5a; CHUNK]), [0..CHUNK]);
        // Typed: regex-automata, which the `loom` feature brings in, compares ranges with spans.
        assert_eq!(runs(&vec![0; CHUNK]), [] as [std::ops::Range<usize>; 0]);
        // Data in blocks 1 and 2, 5, and the short last one.
        let mut chunk = vec![0; 8 * HOLE + 100];
        for at in [HOLE, 3 * HOLE - 1, 5 * HOLE + 7, 8 * HOLE + 99] {
            chunk[at] = 1;
        }
        assert_eq!(runs(&chunk), [HOLE..3 * HOLE, 5 * HOLE..6 * HOLE, 8 * HOLE..8 * HOLE + 100]);
        // A short last block after one of data is in its run.
        chunk[7 * HOLE] = 1;
        assert_eq!(runs(&chunk), [HOLE..3 * HOLE, 5 * HOLE..6 * HOLE, 7 * HOLE..8 * HOLE + 100]);
    }

    /// The paths in a directory are the ones its range holds: not its own, nor its neighbours'
    /// whose names begin with its name.
    #[test]
    fn the_paths_in_a_directory_sort_together() {
        let inside = inside(b"o/x");
        for path in [&b"o/x/a"[..], b"o/x/a/b", b"o/x/\xff"] {
            assert!(inside.contains(&path.to_vec()), "{path:?}");
        }
        for path in [&b"o/x"[..], b"o/x-y", b"o/x.y", b"o/x0", b"o/xy", b"o/w/x"] {
            assert!(!inside.contains(&path.to_vec()), "{path:?}");
        }
    }

    /// An index's manifest for this host is the one for Linux on its architecture.
    #[test]
    fn manifests_are_linuxs_on_this_architecture() {
        let architecture = match std::env::consts::ARCH {
            "x86_64" => "amd64",
            "aarch64" => "arm64",
            other => other,
        };
        let descriptor = |digest: &str, os: &str, architecture: &str| Descriptor {
            digest: digest.to_owned(),
            annotations: HashMap::new(),
            platform: Some(Platform { architecture: architecture.to_owned(), os: os.to_owned() }),
        };
        let manifests = || {
            vec![
                Descriptor {
                    digest: "none".to_owned(),
                    annotations: HashMap::new(),
                    platform: None,
                },
                descriptor("other", "linux", "riscv64"),
                descriptor("windows", "windows", architecture),
                descriptor("this", "linux", architecture),
            ]
        };
        assert_eq!(platform(manifests()).unwrap().digest, "this");
        let mut others = manifests();
        others.pop();
        let error = platform(others).err().unwrap();
        assert_eq!(
            error.to_string(),
            format!("the image has no manifest for linux/{architecture}")
        );
    }

    #[test]
    fn tar_reader_refuses_malformed_pax_and_bad_checksum() {
        assert_eq!(parse_pax(b"12 path=a/b\n").unwrap(), [("path".to_owned(), b"a/b".to_vec())]);
        for bad in [
            &b"notalen a=b\n"[..],
            b"3 a=b\n",
            b"13 path=a/b\n",
            b"12 path=a/b ",
            b"12 noequals\n",
            b"999999999999999999999999999 a=b\n",
        ] {
            let err = parse_pax(bad).unwrap_err();
            assert_eq!(err.downcast_ref::<Errno>(), Some(&Errno::EINVAL), "{bad:?}: {err:#}");
        }
        let mut raw = [0u8; 512];
        raw[0] = b'x';
        let err = verify_tar_checksum(&raw).unwrap_err();
        assert_eq!(err.downcast_ref::<Errno>(), Some(&Errno::EINVAL), "{err:#}");
        raw[148..155].copy_from_slice(b"0000000");
        let err = verify_tar_checksum(&raw).unwrap_err();
        assert_eq!(err.downcast_ref::<Errno>(), Some(&Errno::EINVAL), "{err:#}");
    }

    /// Hotbed review 106: GNU sparse entries (both `GNUSparse` type `'S'` and PAX `GNU.sparse.*`),
    /// dangling extension headers at EOF or zero blocks, and unbounded global PAX accumulation are
    /// each refused with `EINVAL`.
    #[test]
    fn tar_reader_refuses_sparse_dangling_extensions_and_unbounded_global_pax() {
        let append_raw = |out: &mut Vec<u8>, kind: tar::EntryType, name: &str, payload: &[u8]| {
            let mut h = tar::Header::new_gnu();
            h.set_entry_type(kind);
            h.set_path(name).unwrap();
            h.set_size(payload.len() as u64);
            h.set_mode(0o644);
            h.set_uid(0);
            h.set_gid(0);
            h.set_mtime(0);
            h.set_cksum();
            out.extend_from_slice(h.as_bytes());
            out.extend_from_slice(payload);
            let pad = tar_padding(payload.len() as u64) as usize;
            out.resize(out.len() + pad, 0);
        };
        let pax_record = |k: &str, v: &[u8]| {
            let body_len = k.len() + 1 + v.len() + 1;
            let mut total = body_len + 2;
            loop {
                let prefix = format!("{total} ");
                if prefix.len() + body_len == total {
                    let mut rec = prefix.into_bytes();
                    rec.extend_from_slice(k.as_bytes());
                    rec.push(b'=');
                    rec.extend_from_slice(v);
                    rec.push(b'\n');
                    return rec;
                }
                total = prefix.len() + body_len;
            }
        };

        // 1. GNU sparse entry type 'S' is refused instead of silently writing packed bytes.
        let mut sparse_s = Vec::new();
        append_raw(&mut sparse_s, tar::EntryType::GNUSparse, "sparse", b"packed");
        let err = TarReader::new(sparse_s.as_slice()).next_entry().err().expect("refused");
        assert_eq!(err.downcast_ref::<Errno>(), Some(&Errno::EINVAL), "{err:#}");

        // 2. PAX GNU.sparse.* entry is refused.
        let mut sparse_pax = Vec::new();
        let rec = pax_record("GNU.sparse.major", b"1");
        append_raw(&mut sparse_pax, tar::EntryType::XHeader, "PaxHeaders", &rec);
        append_raw(&mut sparse_pax, tar::EntryType::Regular, "sparse", b"packed");
        let err = TarReader::new(sparse_pax.as_slice()).next_entry().err().expect("refused");
        assert_eq!(err.downcast_ref::<Errno>(), Some(&Errno::EINVAL), "{err:#}");

        // 3. Dangling GNULongName / GNULongLink / XHeader at EOF or zero block is refused.
        for (kind, payload) in [
            (tar::EntryType::GNULongName, b"long-name-without-member\0".as_slice()),
            (tar::EntryType::GNULongLink, b"long-link-without-member\0".as_slice()),
            (tar::EntryType::XHeader, b"12 path=a/b\n".as_slice()),
        ] {
            let mut dangling_eof = Vec::new();
            append_raw(&mut dangling_eof, kind, "ext", payload);
            let err = TarReader::new(dangling_eof.as_slice()).next_entry().err().expect("refused");
            assert_eq!(err.downcast_ref::<Errno>(), Some(&Errno::EINVAL), "{kind:?} eof: {err:#}");

            let mut dangling_zero = dangling_eof;
            dangling_zero.extend_from_slice(&[0u8; 512]);
            let err = TarReader::new(dangling_zero.as_slice()).next_entry().err().expect("refused");
            assert_eq!(err.downcast_ref::<Errno>(), Some(&Errno::EINVAL), "{kind:?} zero: {err:#}");
        }

        // 4. Unknown global PAX keys are not retained, and retained global PAX keys are bounded.
        let mut unknown_global = Vec::new();
        for i in 0..20 {
            let rec = pax_record(&format!("VENDOR.junk.{i}"), &vec![b'x'; 100_000]);
            append_raw(&mut unknown_global, tar::EntryType::XGlobalHeader, "pax", &rec);
            append_raw(&mut unknown_global, tar::EntryType::Directory, "./", b"");
        }
        let mut reader = TarReader::new(unknown_global.as_slice());
        while reader.next_entry().unwrap().is_some() {}
        assert_eq!(reader.global_pax_bytes, 0);

        let mut huge_global = Vec::new();
        for i in 0..20 {
            let rec = pax_record(&format!("SCHILY.xattr.user.k{i}"), &vec![b'x'; 100_000]);
            append_raw(&mut huge_global, tar::EntryType::XGlobalHeader, "pax", &rec);
            append_raw(&mut huge_global, tar::EntryType::Directory, "./", b"");
        }
        let mut reader = TarReader::new(huge_global.as_slice());
        let mut refused_err = None;
        loop {
            match reader.next_entry() {
                Ok(Some(_)) => {}
                Ok(None) => break,
                Err(err) => {
                    refused_err = Some(err);
                    break;
                }
            }
        }
        let err = refused_err.expect("unbounded global PAX should be refused");
        assert_eq!(err.downcast_ref::<Errno>(), Some(&Errno::EINVAL), "{err:#}");

        // 5. Local PAX xattrs override global PAX xattrs regardless of lexical value order.
        for (global_val, local_val) in
            [(b"z-global".as_slice(), b"a-local".as_slice()), (b"a-global", b"z-local")]
        {
            let mut archive = Vec::new();
            let global_rec = pax_record("SCHILY.xattr.user.origin", global_val);
            let local_rec = pax_record("SCHILY.xattr.user.origin", local_val);
            append_raw(&mut archive, tar::EntryType::XGlobalHeader, "pax-global", &global_rec);
            append_raw(&mut archive, tar::EntryType::XHeader, "pax-local", &local_rec);
            append_raw(&mut archive, tar::EntryType::Regular, "file", b"data");
            let mut reader = TarReader::new(archive.as_slice());
            let entry = reader.next_entry().unwrap().expect("file entry");
            let meta = metadata(&entry).unwrap();
            assert_eq!(meta.xattrs, vec![(b"user.origin".to_vec(), local_val.to_vec())]);
        }
    }

    #[test]
    fn oci_layout_with_symlinked_blobs_dir_is_refused_with_einval() {
        use crate::import::testing::{Entry, Kind, layer, oci_layout};
        let dir = tempfile::tempdir().unwrap();
        let layout = dir.path().join("layout");
        let tar = layer(&[Entry::new("hello", Kind::File(b"world"))]).unwrap();
        oci_layout(&layout, "test:latest", &[tar]).unwrap();

        let outside = dir.path().join("outside_blobs");
        std::fs::rename(layout.join("blobs"), &outside).unwrap();
        std::os::unix::fs::symlink(&outside, layout.join("blobs")).unwrap();

        let opened = OciImage::open(&layout, Some("test:latest"));
        let err = opened.err().expect("OciImage::open followed symlinked blobs/ outside layout");
        assert_eq!(
            err.errno(),
            Some(Errno::EINVAL),
            "expected EINVAL for symlinked blobs/ dir, got: {err:#}"
        );

        // Also refuse a symlinked `blobs/sha256` directory.
        std::fs::remove_file(layout.join("blobs")).unwrap();
        std::fs::rename(&outside, layout.join("blobs")).unwrap();
        let outside_sha = dir.path().join("outside_sha256");
        std::fs::rename(layout.join("blobs/sha256"), &outside_sha).unwrap();
        std::os::unix::fs::symlink(&outside_sha, layout.join("blobs/sha256")).unwrap();

        let opened = OciImage::open(&layout, Some("test:latest"));
        let err =
            opened.err().expect("OciImage::open followed symlinked blobs/sha256/ outside layout");
        assert_eq!(
            err.errno(),
            Some(Errno::EINVAL),
            "expected EINVAL for symlinked blobs/sha256/ dir, got: {err:#}"
        );
    }
}
