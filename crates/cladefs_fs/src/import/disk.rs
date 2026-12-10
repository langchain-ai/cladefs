// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Host-side filesystem image import into `block_device::BlockDevice` cells (for
//! `VIRTIO_EXTENT_F_DISK` / `/dev/vextN` DAX disks).
//!
//! Imports OCI image layouts (`index.json` + `blobs/sha256/...`), single-layer tar archives
//! (gzipped or plain, e.g. `docker export`), plain host directories, or caller-built raw sparse
//! disk image files into a sparse ext4, XFS, or raw filesystem stored directly inside a
//! `block_device::BlockDevice` cell.
//!
//! For OCI/tar/host-directory imports, the pipeline has three stages:
//!
//! 1. **Virtual tree resolution ([`DiskImporter`])**: validates untrusted tar/OCI inputs at the
//!    boundary, applies layers bottom-up with full OCI whiteout semantics (`.wh.NAME`,
//!    `.wh..wh..opq`, in any entry order), preserves permissions (`0o7777`), arbitrary `uid`/`gid`,
//!    `mtime`/`atime`, symlinks, hard links, char/block devices, FIFOs, sparse holes, and extended
//!    attributes (`SCHILY.xattr.*`), and spills only non-zero file chunks to a private temp file.
//! 2. **Filesystem materialization ([`DiskFs`])**: builds a sparse ext4 (`mke2fs -d -` + batched
//!    `debugfs`) or XFS image (`mkfs.xfs -m reflink=0` populated via a private mount-namespace
//!    loopback mount as root for full POSIX fidelity — hard links, arbitrary bytes/spaces in names
//!    and symlink targets, and all xattr namespaces — with an unprivileged `mkfs.xfs -p` +
//!    `xfs_db` fallback) sized to exact page-aligned `disk_size` bytes (`<= window_len`,
//!    compatible with online grow).
//! 3. **Sparse `BlockDevice` write**: walks only allocated data regions (`SEEK_DATA`/`SEEK_HOLE`)
//!    while stripping any zero pages (`runs_of_zeros`), evicting temp-file pages from the host OS
//!    page cache (`POSIX_FADV_DONTNEED`), and writing into `BlockDevice` with
//!    `max_extent_blocks: 512` (under `local_cell`'s 4 MiB `large_extent` threshold) in one atomic
//!    commit.
//!
//! For [`DiskFs::Raw`], stage 3 streams the caller-built raw sparse image file directly into
//! `BlockDevice` without host `mkfs` or mount.

use super::Owner;
#[cfg(not(madsim))]
use super::Unfinished;
use super::{
    CHUNK, Hashing, Metadata, OPAQUE, OciImage, ROOT, TarEntry, TarReader, Times, WHITEOUT,
    check_digest, data_runs, inside, join, metadata, normalize, refused, split, verified_blob,
};
#[cfg(not(madsim))]
use crate::storage::Storage;
#[cfg(not(madsim))]
use anyhow::ensure;
use anyhow::{Context as _, bail};
use cladefs_core::error::{Errno, Error};
#[cfg(not(madsim))]
use cladefs_core::memory::{PageRun, runs_of_zeros};
use sha2::{Digest as _, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ffi::OsStr;
use std::fs::File;
use std::io::{BufRead, BufReader, Read, Write};
#[cfg(all(target_os = "linux", not(madsim)))]
use std::io::{Seek, SeekFrom};
use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};
#[cfg(not(madsim))]
use std::os::unix::fs::FileExt as _;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[cfg(all(target_os = "linux", not(madsim)))]
mod mke2fs;

/// Maximum blocks per `BlockDevice` extent for `F_DISK` cells: 512 * 4 KiB = 2 MiB (+ owners
/// stays well under `local_cell`'s 4 MiB `large_extent` threshold, matching `memory_backend`).
pub const DISK_MAX_EXTENT_BLOCKS: u32 = 512;

/// Minimum ext4 image size (`mke2fs -t ext4 -b 4096` with journal needs >= 4 MiB).
pub const MIN_EXT4_BYTES: u64 = 4 << 20;

/// Minimum XFS image size (`mkfs.xfs` hard minimum is 300 MiB).
pub const MIN_XFS_BYTES: u64 = 300 << 20;

/// Maximum length of a single path component (`NAME_MAX`).
const MAX_NAME: usize = 255;

/// Maximum length of a symlink target (`PATH_MAX` minus NUL).
const MAX_SYMLINK_TARGET: usize = 4095;

/// Maximum number of live inodes/entries accepted from an untrusted archive.
const MAX_ENTRIES: usize = 1_000_000;

/// Chunk size used when streaming sparse data regions from the image file into `BlockDevice`.
#[cfg(not(madsim))]
const STREAM_CHUNK: usize = 4 << 20;

/// Target filesystem formatted inside an `F_DISK` `block_device::BlockDevice` cell.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiskFs {
    /// Stock ext4 (`-b 4096`, `-O ^inline_data`, `-E lazy_itable_init=0,lazy_journal_init=0`),
    /// mountable with `-o dax=always` / `-o dax` and resizable online via `resize2fs`. Preserves
    /// full POSIX and OCI metadata without host root: regular files (sparse), directories,
    /// permissions (`0o7777`), arbitrary uid/gid, mtime/atime, symlinks, hard links, device nodes,
    /// FIFOs, and all xattr namespaces (`security.capability`, `user.*`, `trusted.*`, `system.*`).
    Ext4,
    /// Stock XFS (`-b size=4096`, `-m reflink=0`), mountable with `-o dax=always` and resizable
    /// online via `xfs_growfs`; minimum capacity 300 MiB. When running as root with
    /// `CAP_SYS_ADMIN` and `/dev/loop-control`, populates the freshly formatted image via a
    /// private mount-namespace loopback mount with full POSIX fidelity (hard links, arbitrary
    /// bytes/spaces/control chars in file names and symlink targets, and all xattr namespaces).
    /// When unprivileged, falls back to `mkfs.xfs -p` + `xfs_db`, refusing features the protofile
    /// cannot represent with `ENOTSUP` rather than silently dropping them.
    Xfs,
    /// Caller-built raw sparse disk image file (e.g. XFS or ext4), streamed directly into
    /// `BlockDevice` via `SEEK_DATA`/`SEEK_HOLE` without running `mkfs` or mounting on the host.
    Raw,
}

impl DiskFs {
    /// Minimum valid disk image size in bytes for this filesystem.
    pub fn min_bytes(self) -> u64 {
        match self {
            Self::Ext4 => MIN_EXT4_BYTES,
            Self::Xfs => MIN_XFS_BYTES,
            Self::Raw => u64::from(cladefs_core::OpenCell::BLOCK_SIZE),
        }
    }

    /// Lowercase name for diagnostics and CLI parsing (`ext4`, `xfs`, or `raw`).
    pub fn name(self) -> &'static str {
        match self {
            Self::Ext4 => "ext4",
            Self::Xfs => "xfs",
            Self::Raw => "raw",
        }
    }
}

/// Options controlling how a disk cell is imported into a `BlockDevice` cell.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DiskImportOptions {
    /// Target filesystem formatted into the `BlockDevice` cell.
    pub fs: DiskFs,
    /// Whether to create an initial cell version as part of the import.
    pub make_version: bool,
    /// Whether to create a standalone host-local ephemeral cell (`make_version` must be false).
    pub ephemeral: bool,
}

impl DiskImportOptions {
    /// Options for importing into a durable bucket-backed `fs` disk cell without an initial
    /// version.
    pub fn new(fs: DiskFs) -> Self {
        Self { fs, make_version: false, ephemeral: false }
    }
}

/// Validates `disk_size` for `fs`: must be non-zero, aligned to the host page size (and block
/// size), and at least `fs.min_bytes()`.
#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
pub fn validate_disk_size(disk_size: u64, fs: DiskFs) -> Result<(), Error> {
    let block = u64::from(cladefs_core::OpenCell::BLOCK_SIZE);
    let align = cladefs_core::pages::page_size().max(block);
    if disk_size == 0 || !disk_size.is_multiple_of(align) {
        return Err(Error::new(refused(format!(
            "disk size {disk_size} is not a non-zero multiple of {align} bytes"
        ))));
    }
    let min = fs.min_bytes();
    if disk_size < min {
        return Err(Error::new(refused(format!(
            "{} disk size {disk_size} is smaller than the minimum {min} bytes",
            fs.name()
        ))));
    }
    Ok(())
}

/// Makes an `F_DISK` `BlockDevice` cell at `path`, which must not exist, of `disk_size` bytes,
/// populated with `source` (an OCI image layout, a single tar layer gzipped or plain, or a host
/// directory) formatted as `options.fs`. Returns the new cell's ID and optional initial version.
/// A cell that cannot be made whole is deleted.
#[cfg(not(madsim))]
pub async fn import_disk(
    path: impl AsRef<Path>,
    disk_size: u64,
    source: &Path,
    reference: Option<&str>,
    options: DiskImportOptions,
) -> Result<(cladefs_core::CellId, Option<u64>), Error> {
    let host = cladefs_core::Host::process();
    let keeping = cladefs_core::host_cell::keeping_on(host).map_err(Error::new)?;
    let tenant = cladefs_core::host_cell::DEFAULT_TENANT;
    import_disk_keeping_on(
        host,
        path.as_ref(),
        (disk_size, tenant),
        (source, reference),
        options,
        keeping,
    )
    .await
}

/// Makes an `F_DISK` `BlockDevice` cell at `path` on `host` as [`import_disk`] does, of `tenant`'s,
/// kept as `keeping` says.
pub async fn import_disk_keeping_on(
    host: &std::sync::Arc<cladefs_core::Host>,
    path: &Path,
    (disk_size, tenant): (u64, u64),
    (source, reference): (&Path, Option<&str>),
    options: DiskImportOptions,
    keeping: local_cell::upload::Options,
) -> Result<(cladefs_core::CellId, Option<u64>), Error> {
    if options.ephemeral && options.make_version {
        return Err(Error::new(Errno::EINVAL).context("an ephemeral disk cell has no versions"));
    }
    validate_disk_size(disk_size, options.fs)?;
    #[cfg(madsim)]
    {
        let _ = (host, path, tenant, source, reference, keeping);
        return Err(Error::new(Errno::ENOTSUP)
            .context("block-device disk import is not supported under madsim"));
    }
    #[cfg(not(madsim))]
    {
        #[cfg(not(target_os = "linux"))]
        if options.fs != DiskFs::Raw {
            let _ = (host, path, tenant, source, reference, keeping);
            return Err(Error::new(Errno::ENOTSUP).context(
                "formatting ext4/XFS disk images requires Linux; use DiskFs::Raw to import a \
                 pre-built disk image on this host",
            ));
        }
        // Fail fast on missing/unreadable or invalid source before probing external tools or
        // allocating a cell directory or ID (board 16213, review 688 #4314).
        if options.fs == DiskFs::Raw {
            let source_check = source.to_owned();
            let ref_check = reference.map(str::to_owned);
            host_fs::blocking_async(|| {
                validate_raw_image_source(&source_check, ref_check.as_deref(), disk_size)
            })
            .await?;
        } else {
            #[cfg(target_os = "linux")]
            {
                let source_check = source.to_owned();
                let ref_check = reference.map(str::to_owned);
                host_fs::blocking_async(|| {
                    validate_fs_image_source(&source_check, ref_check.as_deref())
                })
                .await?;
            }
        }
        // And on an `mke2fs` that can't read the tar an ext4 import streams it (board 16112).
        #[cfg(target_os = "linux")]
        if options.fs == DiskFs::Ext4 {
            host_fs::blocking_async(|| mke2fs::checked(path.parent())).await.map_err(Error::new)?;
        }
        let source_owned = source.to_owned();
        let ref_owned = reference.map(str::to_owned);
        if host_fs::blocking_async(|| Storage::is_unmade_on(host, path)).await? {
            Storage::delete_on(host, path).await?;
        } else if host_fs::blocking_async(|| host_fs::exists(path)).await.map_err(Error::new)? {
            return Err(Error::new(Errno::EEXIST));
        }

        // Keep scratch files on the same managed host disk as the cell directory when possible.
        // Size the underlying `OpenCell` with CoW/B-tree metadata headroom above `disk_size` so
        // filling the guest filesystem cannot hit `LocalCell` `ENOSPC` during asynchronous disk
        // writeback (board 15833).
        let cell_capacity = cladefs_core::memory::disk_cell_capacity(disk_size);
        let scratch_parent = path.parent().map(Path::to_owned);
        let storage = if options.ephemeral {
            Storage::create_unmade_ephemeral_kind_keeping_on(
                host,
                path,
                (cell_capacity, tenant),
                bucket_cell::cell::Kind::Disk,
                keeping,
            )
            .await?
        } else {
            Storage::create_unmade_kind_keeping_on(
                host,
                path,
                (cell_capacity, tenant),
                bucket_cell::cell::Kind::Disk,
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
        let populate = move || -> Result<(), Error> {
            if options.fs == DiskFs::Raw {
                return stream_sparse_image_to_block_device(&source_owned, disk_size, device)
                    .map_err(Error::new);
            }
            #[cfg(target_os = "linux")]
            {
                let mut importer =
                    DiskImporter::new_in(disk_size, options.fs, scratch_parent.as_deref())?;
                importer.apply_path(&source_owned, ref_owned.as_deref())?;
                importer.write_to_device(device)
            }
            #[cfg(not(target_os = "linux"))]
            {
                let _ = (scratch_parent, ref_owned);
                Err(Error::new(Errno::ENOTSUP))
            }
        };
        let written = tokio::task::spawn_blocking(move || host_fs::may_block(populate))
            .await
            .map_err(Error::new)
            .and_then(|res| res);
        if let Err(err) = written {
            cladefs_core::open_cell::release(open_cell).await;
            unfinished.delete().await;
            return Err(err);
        }
        let cell = open_cell.cell();
        let version = if options.make_version {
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
}

/// Private RAII temporary directory (mode `0700`) removed recursively on drop.
struct ScratchDir {
    path: PathBuf,
}

impl ScratchDir {
    fn new(parent: Option<&Path>) -> anyhow::Result<Self> {
        let base = match parent {
            Some(dir) if dir.is_dir() => dir.to_path_buf(),
            _ => std::env::temp_dir(),
        };
        let mut template = base.join("cladefs-disk-import-XXXXXX").into_os_string().into_vec();
        template.push(0);
        // SAFETY: `template` is a NUL-terminated mutable byte buffer ending in `XXXXXX`;
        // `libc::mkdtemp` modifies it in place and returns NULL on failure.
        let ptr = unsafe { libc::mkdtemp(template.as_mut_ptr().cast()) };
        if ptr.is_null() {
            return Err(std::io::Error::last_os_error())
                .with_context(|| format!("creating scratch directory in {}", base.display()));
        }
        template.pop();
        let path = PathBuf::from(OsStr::from_bytes(&template));
        Ok(Self { path })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for ScratchDir {
    fn drop(&mut self) {
        // Best-effort scratch cleanup on drop: the import has already finished or failed.
        if let Err(err) = std::fs::remove_dir_all(&self.path)
            && err.kind() != std::io::ErrorKind::NotFound
        {
            log::warn!("cladefs: removing disk import scratch dir {}: {err}", self.path.display());
        }
    }
}

/// A non-zero slice of a regular file spilled to the importer's scratch spill file.
#[cfg_attr(not(all(target_os = "linux", not(madsim))), allow(dead_code))]
#[derive(Clone, Copy, Debug)]
struct SpillChunk {
    logical_offset: u64,
    spill_offset: u64,
    len: u64,
}

/// Backing storage for a regular file in [`FsTree`].
#[cfg_attr(not(all(target_os = "linux", not(madsim))), allow(dead_code))]
#[derive(Clone, Debug)]
enum FileData {
    /// Sparse file whose non-zero chunks live in the importer's spill file.
    Spill { size: u64, chunks: Vec<SpillChunk> },
    /// Unmodified regular file on the host filesystem (from [`DiskImporter::apply_host_dir`]).
    HostFile { path: PathBuf, size: u64 },
}

#[cfg(all(target_os = "linux", not(madsim)))]
impl FileData {
    fn size(&self) -> u64 {
        match self {
            Self::Spill { size, .. } | Self::HostFile { size, .. } => *size,
        }
    }
}

/// A node's kind and payload in [`FsTree`].
#[cfg_attr(not(all(target_os = "linux", not(madsim))), allow(dead_code))]
#[derive(Clone, Debug)]
enum InodeKind {
    Dir(BTreeMap<Vec<u8>, u64>),
    File(FileData),
    Symlink(Vec<u8>),
    CharDevice { major: u32, minor: u32 },
    BlockDevice { major: u32, minor: u32 },
    Fifo,
}

/// A virtual inode in [`FsTree`].
#[derive(Clone, Debug)]
struct Inode {
    kind: InodeKind,
    perm: u16,
    uid: u32,
    gid: u32,
    atime: SystemTime,
    mtime: SystemTime,
    xattrs: BTreeMap<Vec<u8>, Vec<u8>>,
    nlink: u32,
}

impl Inode {
    fn new(kind: InodeKind, meta: &Metadata) -> Self {
        let perm = if matches!(kind, InodeKind::Symlink(_)) { 0o777 } else { meta.perm };
        let mut xattrs = BTreeMap::new();
        for (k, v) in &meta.xattrs {
            xattrs.insert(k.clone(), v.clone());
        }
        let nlink = if matches!(kind, InodeKind::Dir(_)) { 2 } else { 1 };
        Self {
            kind,
            perm,
            uid: meta.owner.uid,
            gid: meta.owner.gid,
            atime: meta.times.atime,
            mtime: meta.times.mtime,
            xattrs,
            nlink,
        }
    }

    fn implicit_dir() -> Self {
        Self::new(InodeKind::Dir(BTreeMap::new()), &Metadata::implicit())
    }
}

/// Composable host-side importer that resolves OCI image layers, tar streams, and host
/// directories into a sparse ext4 or XFS `block_device::BlockDevice` cell.
pub struct DiskImporter {
    disk_size: u64,
    fs: DiskFs,
    scratch: ScratchDir,
    inodes: BTreeMap<u64, Inode>,
    next_ino: u64,
    /// Per-layer set of paths created new by the current layer (kept across its whiteouts).
    made: BTreeSet<Vec<u8>>,
    /// Per-layer map of lower directories kept by the current layer (with explicit upper metadata
    /// if the layer had an entry for that directory, or `None` if only traversed implicitly).
    kept: BTreeMap<Vec<u8>, Option<Metadata>>,
    /// Reusable read buffer for tar entries.
    chunk: Box<[u8]>,
    /// Append-only spill file storing non-zero regular file chunks from tar streams.
    spill: Option<File>,
    spill_len: u64,
    /// Cumulative logical regular-file bytes accepted across tar layers, bounded by
    /// `max_spill_bytes` so all-zero tar bombs cannot bypass the spill budget (board 15283).
    logical_bytes: u64,
    max_spill_bytes: u64,
}

impl DiskImporter {
    /// Creates a new disk importer targeting a `disk_size`-byte `fs` filesystem using the system
    /// temp directory for scratch files.
    pub fn new(disk_size: u64, fs: DiskFs) -> Result<Self, Error> {
        Self::new_in(disk_size, fs, None)
    }

    /// Creates a new disk importer with scratch files placed under `scratch_parent` (when present
    /// and a directory).
    pub fn new_in(
        disk_size: u64,
        fs: DiskFs,
        scratch_parent: Option<&Path>,
    ) -> Result<Self, Error> {
        validate_disk_size(disk_size, fs)?;
        let scratch = ScratchDir::new(scratch_parent).map_err(Error::new)?;
        let mut inodes = BTreeMap::new();
        inodes.insert(0, Inode::implicit_dir());
        let max_spill_bytes = disk_size.saturating_mul(4).max(64 << 20);
        Ok(Self {
            disk_size,
            fs,
            scratch,
            inodes,
            next_ino: 1,
            made: BTreeSet::new(),
            kept: BTreeMap::new(),
            chunk: vec![0u8; CHUNK].into_boxed_slice(),
            spill: None,
            spill_len: 0,
            logical_bytes: 0,
            max_spill_bytes,
        })
    }

    /// The configured disk image size in bytes.
    pub fn disk_size(&self) -> u64 {
        self.disk_size
    }

    /// The target filesystem format.
    pub fn fs(&self) -> DiskFs {
        self.fs
    }

    /// Applies `source`, dispatching automatically:
    /// - regular file: single-layer tar archive (gzipped or plain; `reference` must be `None`),
    /// - directory with `index.json` or non-empty `reference`: OCI image layout,
    /// - plain directory without `index.json` and no `reference`: host directory tree.
    pub fn apply_path(&mut self, source: &Path, reference: Option<&str>) -> Result<(), Error> {
        let meta = std::fs::metadata(source).map_err(|err| {
            let errno = match err.kind() {
                std::io::ErrorKind::NotFound => Errno::ENOENT,
                std::io::ErrorKind::PermissionDenied => Errno::EACCES,
                _ => Errno::EIO,
            };
            Error::new(anyhow::Error::new(errno).context(format!("{}: {err}", source.display())))
        })?;
        if meta.is_file() {
            if reference.is_some() {
                return Err(Error::new(refused(
                    "a tar layer holds one image, which no reference names",
                )));
            }
            return self.apply_layer_file(source);
        }
        if meta.is_dir() {
            let index_path = source.join("index.json");
            // `symlink_metadata` (not `exists`) so a symlinked `index.json` routes into
            // `OciImage::open`, which refuses it with `EINVAL` (board 8541).
            let has_index = match std::fs::symlink_metadata(&index_path) {
                Ok(_) => true,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => false,
                Err(err) => {
                    return Err(Error::new(
                        anyhow::Error::new(err)
                            .context(format!("checking {}", index_path.display())),
                    ));
                }
            };
            if has_index || reference.is_some() {
                let image = OciImage::open(source, reference)?;
                return self.apply_oci_image(&image);
            }
            return self.apply_host_dir(source);
        }
        Err(Error::new(refused(format!(
            "{} is neither a regular file nor a directory",
            source.display()
        ))))
    }

    /// Opens a single-layer tar archive file with `O_NONBLOCK` and `fstat` regular-file
    /// verification (board 15614) and applies it.
    fn apply_layer_file(&mut self, source: &Path) -> Result<(), Error> {
        let (file, _) = super::open_regular_file(source, false)
            .with_context(|| format!("opening layer {}", source.display()))
            .map_err(Error::new)?;
        self.apply_layer(file)
    }

    /// Applies every layer of `image` in order, verifying each layer's SHA-256 digest before and
    /// while streaming (defeating TOCTOU swaps or in-place writes, board 8541 / review 57).
    pub fn apply_oci_image(&mut self, image: &OciImage) -> Result<(), Error> {
        self.apply_oci_image_hashed(image, |_| {})
    }

    /// [`Self::apply_oci_image`], calling `hashed` with each blob path after its pre-hash and
    /// before streaming, for TOCTOU tests.
    pub fn apply_oci_image_hashed(
        &mut self,
        image: &OciImage,
        mut hashed: impl FnMut(&Path),
    ) -> Result<(), Error> {
        for layer in &image.layers {
            let blob = verified_blob(&image.layout, &layer.digest).map_err(Error::new)?;
            hashed(&blob.path);
            let mut applying = Hashing { file: blob.file, hasher: Sha256::new() };
            let applied = self.apply_layer_inner(&mut applying);
            std::io::copy(&mut applying, &mut std::io::sink())
                .with_context(|| format!("reading {}", blob.path.display()))
                .map_err(Error::new)?;
            if check_digest(&layer.digest, applying.hasher.finalize().as_slice()).is_err() {
                let changed = format!("{} changed as it was imported", blob.path.display());
                return Err(Error::new(refused(changed)));
            }
            applied.context(layer.digest.clone()).map_err(Error::new)?;
        }
        Ok(())
    }

    /// Applies one OCI/tar layer (gzipped or uncompressed) to the virtual filesystem tree.
    pub fn apply_layer(&mut self, layer: impl Read) -> Result<(), Error> {
        self.apply_layer_inner(layer).map_err(Error::new)
    }

    fn apply_layer_inner<'r>(&mut self, layer: impl Read + 'r) -> anyhow::Result<()> {
        let mut layer = BufReader::with_capacity(CHUNK, layer);
        let magic = layer.fill_buf().context("reading the layer")?;
        let layer: Box<dyn Read + 'r> = match magic {
            [0x1f, 0x8b, ..] => Box::new(flate2::bufread::MultiGzDecoder::new(layer)),
            [0x28, 0xb5, 0x2f, 0xfd, ..] => {
                return Err(refused("zstd-compressed layers are not supported"));
            }
            _ => Box::new(layer),
        };
        self.made.clear();
        self.kept.clear();
        let mut archive = TarReader::new(layer);
        while let Some(entry) = archive.next_entry()? {
            let path = entry.path.clone();
            self.apply_tar_entry(&entry, &mut archive)
                .with_context(|| format!("applying {:?}", String::from_utf8_lossy(&path)))?;
        }
        Ok(())
    }

    /// Imports a plain host directory tree without following symlinks, preserving regular files,
    /// directories, symlinks, hard links, permissions, owners, times, device nodes, FIFOs, and
    /// extended attributes.
    pub fn apply_host_dir(&mut self, root_dir: &Path) -> Result<(), Error> {
        self.apply_host_dir_inner(root_dir).map_err(Error::new)
    }

    fn apply_host_dir_inner(&mut self, root_dir: &Path) -> anyhow::Result<()> {
        let root_meta = std::fs::metadata(root_dir)
            .with_context(|| format!("reading {}", root_dir.display()))?;
        if !root_meta.is_dir() {
            return Err(refused(format!("{} is not a directory", root_dir.display())));
        }
        self.made.clear();
        self.kept.clear();

        // Update root inode attributes from the source directory itself.
        let root_attrs = host_metadata(root_dir, &root_meta)?;
        self.update_dir_attrs(0, &root_attrs);

        let mut hardlinks: HashMap<(u64, u64), u64> = HashMap::new();
        let mut stack: Vec<(Vec<u8>, PathBuf)> = vec![(ROOT.to_vec(), root_dir.to_path_buf())];
        while let Some((rel_dir, host_dir)) = stack.pop() {
            let mut children: Vec<(Vec<u8>, PathBuf)> = Vec::new();
            for entry in std::fs::read_dir(&host_dir)
                .with_context(|| format!("reading directory {}", host_dir.display()))?
            {
                let entry =
                    entry.with_context(|| format!("reading entry in {}", host_dir.display()))?;
                let name = entry.file_name().into_vec();
                validate_component(&name)?;
                children.push((name, entry.path()));
            }
            children.sort_by(|a, b| a.0.cmp(&b.0));

            for (name, child_host_path) in children {
                let child_rel = join(&rel_dir, &name);
                if child_rel.len() > super::MAX_PATH {
                    return Err(refused(format!(
                        "a path of {} bytes, past {}",
                        child_rel.len(),
                        super::MAX_PATH
                    )));
                }
                let md = std::fs::symlink_metadata(&child_host_path)
                    .with_context(|| format!("stat {}", child_host_path.display()))?;
                let ft = md.file_type();
                let parent_ino = self.ensure_dir(&rel_dir)?;

                if ft.is_dir() {
                    let meta = host_metadata(&child_host_path, &md)?;
                    match self.lookup_in(parent_ino, &name) {
                        Some(existing) if self.is_dir(existing) => {
                            if !self.made.contains(&child_rel) {
                                self.kept.insert(child_rel.clone(), Some(meta.clone()));
                            }
                            self.update_dir_attrs(existing, &meta);
                        }
                        Some(_) => {
                            self.remove_path(&child_rel)?;
                            let ino = self
                                .alloc_inode(Inode::new(InodeKind::Dir(BTreeMap::new()), &meta))?;
                            self.insert_dir_entry(parent_ino, name, ino)?;
                            self.made.insert(child_rel.clone());
                        }
                        None => {
                            let ino = self
                                .alloc_inode(Inode::new(InodeKind::Dir(BTreeMap::new()), &meta))?;
                            self.insert_dir_entry(parent_ino, name, ino)?;
                            self.made.insert(child_rel.clone());
                        }
                    }
                    stack.push((child_rel, child_host_path));
                    continue;
                }

                if self.lookup_in(parent_ino, &name).is_some() {
                    self.remove_path(&child_rel)?;
                }
                self.made.insert(child_rel.clone());

                if ft.is_file() {
                    let key = (md.dev(), md.ino());
                    if md.nlink() > 1
                        && let Some(&target_ino) = hardlinks.get(&key)
                    {
                        self.link_inode(parent_ino, name, target_ino)?;
                        continue;
                    }
                    let meta = host_metadata(&child_host_path, &md)?;
                    let data = FileData::HostFile { path: child_host_path, size: md.len() };
                    let ino = self.alloc_inode(Inode::new(InodeKind::File(data), &meta))?;
                    self.insert_dir_entry(parent_ino, name, ino)?;
                    if md.nlink() > 1 {
                        hardlinks.insert(key, ino);
                    }
                } else if ft.is_symlink() {
                    let target = std::fs::read_link(&child_host_path)
                        .with_context(|| format!("readlink {}", child_host_path.display()))?
                        .into_os_string()
                        .into_vec();
                    validate_symlink_target(&target)?;
                    let meta = host_metadata(&child_host_path, &md)?;
                    let ino = self.alloc_inode(Inode::new(InodeKind::Symlink(target), &meta))?;
                    self.insert_dir_entry(parent_ino, name, ino)?;
                } else {
                    use std::os::unix::fs::FileTypeExt as _;
                    let meta = host_metadata(&child_host_path, &md)?;
                    let kind = if ft.is_fifo() {
                        InodeKind::Fifo
                    } else if ft.is_char_device() {
                        let (major, minor) = decode_host_dev(md.rdev())?;
                        InodeKind::CharDevice { major, minor }
                    } else if ft.is_block_device() {
                        let (major, minor) = decode_host_dev(md.rdev())?;
                        InodeKind::BlockDevice { major, minor }
                    } else {
                        return Err(refused(format!(
                            "unsupported file type at {}",
                            child_host_path.display()
                        )));
                    };
                    let ino = self.alloc_inode(Inode::new(kind, &meta))?;
                    self.insert_dir_entry(parent_ino, name, ino)?;
                }
            }
        }
        Ok(())
    }

    fn apply_tar_entry(
        &mut self,
        entry: &TarEntry,
        archive: &mut TarReader<impl Read>,
    ) -> anyhow::Result<()> {
        let entry_type = entry.header.entry_type();
        let path = normalize(&entry.path)?;
        for component in path.split(|&b| b == b'/').filter(|c| !c.is_empty()) {
            validate_component(component)?;
        }
        let Some((parent, name)) = split(&path) else {
            if !entry_type.is_dir() {
                return Err(refused("the root is not a directory"));
            }
            let meta = metadata(entry)?;
            self.update_dir_attrs(0, &meta);
            return Ok(());
        };
        if name == OPAQUE {
            return self.apply_opaque(parent);
        }
        if let Some(whited_out) = name.strip_prefix(WHITEOUT) {
            return self.remove_lower(&join(parent, whited_out));
        }

        let meta = metadata(entry)?;
        let parent_ino = self.ensure_dir(parent)?;
        if let Some(existing) = self.lookup_in(parent_ino, name) {
            if entry_type.is_dir() && self.is_dir(existing) {
                if !self.made.contains(&path) {
                    self.kept.insert(path.clone(), Some(meta.clone()));
                }
                self.update_dir_attrs(existing, &meta);
                return Ok(());
            }
            self.remove_path(&path)?;
        }

        self.made.insert(path.clone());
        match entry_type {
            tar::EntryType::Directory => {
                let ino = self.alloc_inode(Inode::new(InodeKind::Dir(BTreeMap::new()), &meta))?;
                self.insert_dir_entry(parent_ino, name.to_vec(), ino)?;
            }
            tar::EntryType::Link => {
                let target = entry.link_name.as_deref().ok_or_else(|| refused("no link target"))?;
                let target = normalize(target)?;
                let target_ino = self
                    .find_inode(&target)
                    .ok_or_else(|| refused("the link's target is missing"))?;
                if self.is_dir(target_ino) {
                    return Err(refused("hard links to directories are not supported"));
                }
                self.link_inode(parent_ino, name.to_vec(), target_ino)?;
            }
            tar::EntryType::Regular | tar::EntryType::Continuous => {
                let data = self.spill_tar_file(archive, entry.size)?;
                let ino = self.alloc_inode(Inode::new(InodeKind::File(data), &meta))?;
                self.insert_dir_entry(parent_ino, name.to_vec(), ino)?;
            }
            tar::EntryType::Symlink => {
                let target =
                    entry.link_name.as_deref().ok_or_else(|| refused("no symlink target"))?;
                validate_symlink_target(target)?;
                let ino =
                    self.alloc_inode(Inode::new(InodeKind::Symlink(target.to_vec()), &meta))?;
                self.insert_dir_entry(parent_ino, name.to_vec(), ino)?;
            }
            tar::EntryType::Char | tar::EntryType::Block | tar::EntryType::Fifo => {
                let kind = match entry_type {
                    tar::EntryType::Fifo => InodeKind::Fifo,
                    tar::EntryType::Char => {
                        let (major, minor) = tar_device(&entry.header)?;
                        InodeKind::CharDevice { major, minor }
                    }
                    _ => {
                        let (major, minor) = tar_device(&entry.header)?;
                        InodeKind::BlockDevice { major, minor }
                    }
                };
                let ino = self.alloc_inode(Inode::new(kind, &meta))?;
                self.insert_dir_entry(parent_ino, name.to_vec(), ino)?;
            }
            other => return Err(refused(format!("entries of type {other:?} are not supported"))),
        }
        Ok(())
    }

    /// Reads `size` bytes of a tar regular file, writing only non-zero [`HOLE`]-granularity runs
    /// into the scratch spill file so sparse files consume zero spill space for holes.
    fn spill_tar_file(
        &mut self,
        archive: &mut TarReader<impl Read>,
        size: u64,
    ) -> anyhow::Result<FileData> {
        let next_logical = self
            .logical_bytes
            .checked_add(size)
            .ok_or_else(|| anyhow::Error::new(Errno::ENOSPC))?;
        if next_logical > self.max_spill_bytes {
            return Err(anyhow::Error::new(Errno::ENOSPC).context(format!(
                "image logical file data ({next_logical} bytes) exceeds disk import limit \
                 ({} bytes)",
                self.max_spill_bytes
            )));
        }
        self.logical_bytes = next_logical;
        let mut chunks: Vec<SpillChunk> = Vec::new();
        let mut offset = 0u64;
        while offset < size {
            let len = archive.read_entry_data(&mut self.chunk)?;
            if len == 0 {
                return Err(refused(format!(
                    "the layer ends in the file, at {offset} of {size} bytes"
                )));
            }
            let runs: Vec<_> = data_runs(&self.chunk[..len]).collect();
            for run in runs {
                let run_len = (run.end - run.start) as u64;
                let next_spill = self
                    .spill_len
                    .checked_add(run_len)
                    .ok_or_else(|| anyhow::Error::new(Errno::ENOSPC))?;
                if next_spill > self.max_spill_bytes {
                    return Err(anyhow::Error::new(Errno::ENOSPC).context(format!(
                        "image data ({next_spill} bytes) exceeds disk import spill limit \
                         ({} bytes)",
                        self.max_spill_bytes
                    )));
                }
                let spill_offset = self.spill_len;
                let spill = open_spill_file(&self.scratch, &mut self.spill)?;
                spill
                    .write_all(&self.chunk[run.start..run.end])
                    .context("writing regular file data to spill file")?;
                self.spill_len = next_spill;
                let logical_offset = offset + run.start as u64;
                if let Some(last) = chunks.last_mut()
                    && last.logical_offset.checked_add(last.len) == Some(logical_offset)
                    && last.spill_offset.checked_add(last.len) == Some(spill_offset)
                {
                    last.len += run_len;
                } else {
                    chunks.push(SpillChunk { logical_offset, spill_offset, len: run_len });
                }
            }
            offset += len as u64;
        }
        Ok(FileData::Spill { size, chunks })
    }

    fn alloc_inode(&mut self, inode: Inode) -> anyhow::Result<u64> {
        if self.inodes.len() >= MAX_ENTRIES {
            return Err(anyhow::Error::new(Errno::ENOSPC)
                .context(format!("image exceeds maximum entry count ({MAX_ENTRIES})")));
        }
        let ino = self.next_ino;
        self.next_ino =
            self.next_ino.checked_add(1).ok_or_else(|| refused("inode counter overflow"))?;
        self.inodes.insert(ino, inode);
        Ok(ino)
    }

    fn is_dir(&self, ino: u64) -> bool {
        self.inodes.get(&ino).is_some_and(|node| matches!(node.kind, InodeKind::Dir(_)))
    }

    fn lookup_in(&self, dir_ino: u64, name: &[u8]) -> Option<u64> {
        match &self.inodes.get(&dir_ino)?.kind {
            InodeKind::Dir(entries) => entries.get(name).copied(),
            _ => None,
        }
    }

    fn find_inode(&self, path: &[u8]) -> Option<u64> {
        let mut cur = 0u64;
        for name in path.split(|&b| b == b'/').filter(|n| !n.is_empty()) {
            cur = self.lookup_in(cur, name)?;
        }
        Some(cur)
    }

    fn find_dir(&self, path: &[u8]) -> anyhow::Result<Option<u64>> {
        let mut cur = 0u64;
        for name in path.split(|&b| b == b'/').filter(|n| !n.is_empty()) {
            let Some(next) = self.lookup_in(cur, name) else {
                return Ok(None);
            };
            if !self.is_dir(next) {
                return Ok(None);
            }
            cur = next;
        }
        Ok(Some(cur))
    }

    fn ensure_dir(&mut self, path: &[u8]) -> anyhow::Result<u64> {
        let mut cur = 0u64;
        let mut end = 0usize;
        for name in path.split(|&b| b == b'/').filter(|n| !n.is_empty()) {
            end += if end == 0 { name.len() } else { name.len() + 1 };
            let prefix = &path[..end];
            cur = match self.lookup_in(cur, name) {
                Some(existing) if self.is_dir(existing) => existing,
                Some(_) => return Err(Errno::ENOTDIR.into()),
                None => {
                    let ino = self.alloc_inode(Inode::implicit_dir())?;
                    self.insert_dir_entry(cur, name.to_vec(), ino)?;
                    self.made.insert(prefix.to_vec());
                    ino
                }
            };
            if !self.made.contains(prefix) && !self.kept.contains_key(prefix) {
                self.kept.insert(prefix.to_vec(), None);
            }
        }
        Ok(cur)
    }

    fn insert_dir_entry(
        &mut self,
        dir_ino: u64,
        name: Vec<u8>,
        child_ino: u64,
    ) -> anyhow::Result<()> {
        let is_child_dir = self.is_dir(child_ino);
        let dir = self.inodes.get_mut(&dir_ino).ok_or_else(|| refused("missing parent dir"))?;
        match &mut dir.kind {
            InodeKind::Dir(entries) => {
                entries.insert(name, child_ino);
                if is_child_dir {
                    dir.nlink = dir.nlink.saturating_add(1);
                }
                Ok(())
            }
            _ => Err(Errno::ENOTDIR.into()),
        }
    }

    fn link_inode(&mut self, dir_ino: u64, name: Vec<u8>, target_ino: u64) -> anyhow::Result<()> {
        {
            let target = self
                .inodes
                .get_mut(&target_ino)
                .ok_or_else(|| refused("the link's target is missing"))?;
            target.nlink =
                target.nlink.checked_add(1).ok_or_else(|| refused("hard link count overflow"))?;
        }
        self.insert_dir_entry(dir_ino, name, target_ino)
    }

    fn update_dir_attrs(&mut self, dir_ino: u64, meta: &Metadata) {
        if let Some(dir) = self.inodes.get_mut(&dir_ino) {
            dir.perm = meta.perm;
            dir.uid = meta.owner.uid;
            dir.gid = meta.owner.gid;
            dir.atime = meta.times.atime;
            dir.mtime = meta.times.mtime;
            for (k, v) in &meta.xattrs {
                dir.xattrs.insert(k.clone(), v.clone());
            }
        }
    }

    fn remove_path(&mut self, path: &[u8]) -> anyhow::Result<()> {
        let Some((parent, name)) = split(path) else {
            bail!("the root cannot be removed");
        };
        let Some(parent_ino) = self.find_dir(parent)? else {
            return Ok(());
        };
        let removed_ino = match self.inodes.get_mut(&parent_ino) {
            Some(Inode { kind: InodeKind::Dir(entries), .. }) => entries.remove(name),
            _ => return Ok(()),
        };
        let Some(removed_ino) = removed_ino else {
            return Ok(());
        };
        if self.is_dir(removed_ino)
            && let Some(parent_node) = self.inodes.get_mut(&parent_ino)
        {
            parent_node.nlink = parent_node.nlink.saturating_sub(1);
        }
        let range = inside(path);
        self.made.remove(path);
        self.kept.remove(path);
        self.made.extract_if(range.clone(), |_| true).for_each(drop);
        self.kept.extract_if(range, |_, _| true).for_each(drop);

        // Iterative subtree reclaim so deep directories never overflow the stack.
        let mut pending = vec![removed_ino];
        while let Some(ino) = pending.pop() {
            let is_dir = self.is_dir(ino);
            if is_dir {
                if let Some(Inode { kind: InodeKind::Dir(entries), .. }) = self.inodes.remove(&ino)
                {
                    pending.extend(entries.into_values());
                }
            } else if let Some(node) = self.inodes.get_mut(&ino) {
                node.nlink = node.nlink.saturating_sub(1);
                if node.nlink == 0 {
                    self.inodes.remove(&ino);
                }
            }
        }
        Ok(())
    }

    fn remove_lower(&mut self, path: &[u8]) -> anyhow::Result<()> {
        self.remove_lower_all(vec![path.to_vec()])
    }

    fn remove_lower_all(&mut self, mut pending: Vec<Vec<u8>>) -> anyhow::Result<()> {
        while let Some(path) = pending.pop() {
            if self.made.contains(&path) {
                continue;
            }
            let Some(said) = self.kept.get(&path).cloned() else {
                self.remove_path(&path)?;
                continue;
            };
            let dir_ino = self.ensure_dir(&path)?;
            let meta = said.unwrap_or_else(Metadata::implicit);
            if let Some(dir) = self.inodes.get_mut(&dir_ino) {
                dir.xattrs.clear();
            }
            self.update_dir_attrs(dir_ino, &meta);
            let child_names = self.dir_child_names(dir_ino);
            for child in child_names {
                pending.push(join(&path, &child));
            }
        }
        Ok(())
    }

    fn apply_opaque(&mut self, path: &[u8]) -> anyhow::Result<()> {
        let Some(dir_ino) = self.find_dir(path)? else {
            return Ok(());
        };
        let pending =
            self.dir_child_names(dir_ino).into_iter().map(|name| join(path, &name)).collect();
        self.remove_lower_all(pending)
    }

    fn dir_child_names(&self, dir_ino: u64) -> Vec<Vec<u8>> {
        match self.inodes.get(&dir_ino) {
            Some(Inode { kind: InodeKind::Dir(entries), .. }) => entries.keys().cloned().collect(),
            _ => Vec::new(),
        }
    }

    /// Materializes the resolved filesystem into a sparse image file at `image_path` (of exact
    /// length `self.disk_size()`).
    pub fn write_to_image_file(mut self, image_path: &Path) -> Result<(), Error> {
        #[cfg(not(all(target_os = "linux", not(madsim))))]
        {
            let _ = (&mut self, image_path);
            return Err(Error::new(Errno::ENOTSUP)
                .context("materializing ext4/XFS disk images requires Linux outside madsim"));
        }
        #[cfg(all(target_os = "linux", not(madsim)))]
        {
            self.materialize_image(image_path).map_err(Error::new)
        }
    }

    /// Materializes the resolved filesystem and streams its non-zero 4 KiB blocks sparsely into
    /// `device` as a `block_device::BlockDevice` (with `max_extent_blocks: 512`), committing
    /// atomically in one root flush.
    pub fn write_to_device(mut self, device: storage_device::DeviceHolder) -> Result<(), Error> {
        #[cfg(not(all(target_os = "linux", not(madsim))))]
        {
            let _ = (&mut self, device);
            return Err(Error::new(Errno::ENOTSUP)
                .context("materializing ext4/XFS disk images requires Linux outside madsim"));
        }
        #[cfg(all(target_os = "linux", not(madsim)))]
        {
            let image_path = self.scratch.path().join("disk.img");
            self.materialize_image(&image_path).map_err(Error::new)?;
            stream_sparse_image_to_block_device(&image_path, self.disk_size, device)
                .map_err(Error::new)
        }
    }

    /// Walks all live entries in deterministic pre-order (parents before children), returning
    /// `(path_without_leading_slash, inode_id)` starting with root `b""`.
    #[cfg(all(target_os = "linux", not(madsim)))]
    fn walk_preorder(&self) -> Vec<(Vec<u8>, u64)> {
        let mut out = Vec::new();
        let mut stack = vec![(ROOT.to_vec(), 0u64)];
        while let Some((path, ino)) = stack.pop() {
            out.push((path.clone(), ino));
            if let Some(Inode { kind: InodeKind::Dir(entries), .. }) = self.inodes.get(&ino) {
                for (name, &child_ino) in entries.iter().rev() {
                    stack.push((join(&path, name), child_ino));
                }
            }
        }
        out
    }

    #[cfg(all(target_os = "linux", not(madsim)))]
    fn materialize_image(&mut self, image_path: &Path) -> anyhow::Result<()> {
        match self.fs {
            DiskFs::Ext4 => self.materialize_ext4(image_path),
            DiskFs::Xfs => self.materialize_xfs(image_path),
            DiskFs::Raw => Err(refused(
                "DiskFs::Raw streams a prebuilt image directly via import_disk; it does not \
                 materialize tar/OCI layers",
            )),
        }
    }

    #[cfg(all(target_os = "linux", not(madsim)))]
    fn materialize_ext4(&mut self, image_path: &Path) -> anyhow::Result<()> {
        use std::process::{Command, Stdio};

        let mke2fs = mke2fs::checked(Some(self.scratch.path()))?;
        bucket_cell::buggify::probe("import_ext4_start");
        let entries = self.walk_preorder();
        // Pre-validate xattr names and debugfs paths before spawning subprocesses.
        let mut debugfs_cmds: Vec<String> = Vec::new();
        let mut ea_val_dir: Option<PathBuf> = None;
        let mut ea_val_index: u64 = 0;
        let mut seen_for_debugfs: BTreeSet<u64> = BTreeSet::new();
        for (path, ino) in &entries {
            if !seen_for_debugfs.insert(*ino) {
                continue;
            }
            let inode = self.inodes.get(ino).ok_or_else(|| refused("missing inode"))?;
            let abs_path = if path.is_empty() {
                "/".to_owned()
            } else {
                let s = std::str::from_utf8(path).map_err(|_| {
                    anyhow::Error::new(Errno::ENOTSUP)
                        .context("non-UTF-8 path cannot be patched via debugfs")
                })?;
                format!("/{s}")
            };
            let is_reg = matches!(inode.kind, InodeKind::File(_));
            let needs_extra_xattrs = inode
                .xattrs
                .iter()
                .any(|(name, _)| !(is_reg && name.as_slice() == b"security.capability"));
            let atime_secs = system_time_secs(inode.atime);
            if needs_extra_xattrs || atime_secs != 0 {
                let quoted_path = debugfs_quote_path(&abs_path)?;
                for (name, val) in &inode.xattrs {
                    if is_reg && name.as_slice() == b"security.capability" {
                        continue;
                    }
                    let name_str = std::str::from_utf8(name)
                        .map_err(|_| refused("xattr name is not valid UTF-8"))?;
                    let quoted_name = debugfs_quote_token(name_str)?;
                    // Stage each xattr value into an importer-owned scratch file and pass
                    // `ea_set -f <scratch> -- <path> <name>` so untrusted xattr values (e.g.
                    // `-f/etc/shadow`) or names can never be parsed as GNU `getopt` options by
                    // `debugfs`'s `do_set_xattr` (board 15306).
                    let val_dir = match &ea_val_dir {
                        Some(dir) => dir,
                        None => {
                            let dir = self.scratch.path().join("ea_values");
                            std::fs::create_dir_all(&dir)
                                .with_context(|| format!("creating {}", dir.display()))?;
                            ea_val_dir.insert(dir)
                        }
                    };
                    let val_path = val_dir.join(format!("v{ea_val_index}"));
                    ea_val_index += 1;
                    std::fs::write(&val_path, val)
                        .with_context(|| format!("writing xattr value {}", val_path.display()))?;
                    let val_path_str = val_path.to_str().ok_or_else(|| {
                        anyhow::Error::new(Errno::ENOTSUP)
                            .context("non-UTF-8 scratch path for debugfs xattr value")
                    })?;
                    let quoted_val_path = debugfs_quote_path(val_path_str)?;
                    debugfs_cmds.push(format!(
                        "ea_set -f {quoted_val_path} -- {quoted_path} {quoted_name}\n"
                    ));
                }
                if atime_secs != 0 {
                    debugfs_cmds
                        .push(format!("set_inode_field {quoted_path} atime {atime_secs}\n"));
                }
            }
        }

        // Create sparse target image file of exact `disk_size`.
        let img = File::options()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(image_path)
            .with_context(|| format!("creating {}", image_path.display()))?;
        img.set_len(self.disk_size).with_context(|| format!("sizing {}", image_path.display()))?;
        drop(img);

        let mut child = Command::new(&mke2fs)
            .args(mke2fs::ARGS)
            .arg(image_path)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .with_context(|| format!("spawning {}", mke2fs.display()))?;

        let mut stdin = child.stdin.take().expect("piped stdin");
        let mut stdout_pipe = child.stdout.take().expect("piped stdout");
        let mut stderr_pipe = child.stderr.take().expect("piped stderr");

        let (stream_res, stdout_res, stderr_res) = std::thread::scope(|scope| {
            let out_t = scope.spawn(move || {
                let mut buf = Vec::new();
                stdout_pipe.read_to_end(&mut buf).map(|_| buf)
            });
            let err_t = scope.spawn(move || {
                let mut buf = Vec::new();
                stderr_pipe.read_to_end(&mut buf).map(|_| buf)
            });
            let res = self.stream_canonical_tar(&entries, &mut stdin);
            // Close stdin before joining readers/child so mke2fs reaches EOF.
            drop(stdin);
            let out = out_t.join().expect("mke2fs stdout reader panicked");
            let err = err_t.join().expect("mke2fs stderr reader panicked");
            (res, out, err)
        });

        let status = child.wait().context("waiting for mke2fs")?;
        let stderr_bytes = stderr_res.context("reading mke2fs stderr")?;
        let _stdout_bytes = stdout_res.context("reading mke2fs stdout")?;
        let stderr_text = String::from_utf8_lossy(&stderr_bytes);

        if !status.success() {
            if is_enospc_message(&stderr_text) {
                return Err(anyhow::Error::new(Errno::ENOSPC)
                    .context(format!("mke2fs ran out of space: {}", stderr_text.trim())));
            }
            bail!("mke2fs failed ({status}): {}", stderr_text.trim());
        }
        stream_res.context("streaming tar to mke2fs")?;

        if !debugfs_cmds.is_empty() {
            bucket_cell::buggify::probe("import_ext4_debugfs");
            let debugfs = find_tool("debugfs")?;
            let cmd_path = self.scratch.path().join("debugfs.cmd");
            let mut cmd_file = File::options()
                .write(true)
                .create(true)
                .truncate(true)
                .open(&cmd_path)
                .with_context(|| format!("creating {}", cmd_path.display()))?;
            for line in &debugfs_cmds {
                cmd_file.write_all(line.as_bytes()).context("writing debugfs script")?;
            }
            cmd_file.flush().context("flushing debugfs script")?;
            drop(cmd_file);

            let output = Command::new(&debugfs)
                .arg("-w")
                .arg("-f")
                .arg(&cmd_path)
                .arg(image_path)
                .output()
                .with_context(|| format!("running {}", debugfs.display()))?;
            let err_text = String::from_utf8_lossy(&output.stderr);
            let unexpected_err: Vec<&str> = err_text
                .lines()
                .filter(|line| {
                    let trimmed = line.trim();
                    !trimmed.is_empty() && !trimmed.starts_with("debugfs ")
                })
                .collect();
            if !output.status.success() || !unexpected_err.is_empty() {
                if is_enospc_message(&err_text) {
                    return Err(anyhow::Error::new(Errno::ENOSPC)
                        .context(format!("debugfs ran out of space: {}", err_text.trim())));
                }
                bail!(
                    "debugfs failed ({}): {}",
                    output.status,
                    if unexpected_err.is_empty() {
                        err_text.trim().to_owned()
                    } else {
                        unexpected_err.join("; ")
                    }
                );
            }
        }
        Ok(())
    }

    /// Streams `entries` as a canonical POSIX PAX tar archive to `writer` for `mke2fs -d -`.
    #[cfg(all(target_os = "linux", not(madsim)))]
    fn stream_canonical_tar(
        &mut self,
        entries: &[(Vec<u8>, u64)],
        writer: &mut impl Write,
    ) -> anyhow::Result<()> {
        let mut buf = std::io::BufWriter::with_capacity(CHUNK, writer);
        let mut emitted: HashMap<u64, (Vec<u8>, u16, u32, u32, u64)> = HashMap::new();
        let mut io_buf = vec![0u8; CHUNK];

        for (path, ino) in entries {
            let inode = self.inodes.get(ino).ok_or_else(|| refused("missing inode"))?.clone();
            let tar_path = if path.is_empty() { b".".as_slice() } else { path.as_slice() };
            let mtime_secs = system_time_secs(inode.mtime);

            if let Some((target_path, t_perm, t_uid, t_gid, t_mtime)) = emitted.get(ino) {
                // Hard link: emit with the target inode's mode/uid/gid/mtime because mke2fs
                // updates inode metadata from hardlink entries too.
                write_tar_member_header(
                    &mut buf,
                    tar_path,
                    tar::EntryType::Link,
                    *t_perm,
                    *t_uid,
                    *t_gid,
                    *t_mtime,
                    0,
                    Some(target_path.as_slice()),
                    None,
                    &[],
                )?;
                continue;
            }

            if !path.is_empty() {
                emitted.insert(*ino, (path.clone(), inode.perm, inode.uid, inode.gid, mtime_secs));
            }

            let mut pax_xattrs: Vec<(&str, &[u8])> = Vec::new();
            if matches!(inode.kind, InodeKind::File(_))
                && let Some(cap) = inode.xattrs.get(b"security.capability".as_slice())
            {
                pax_xattrs.push(("SCHILY.xattr.security.capability", cap.as_slice()));
            }

            match &inode.kind {
                InodeKind::Dir(_) => {
                    write_tar_member_header(
                        &mut buf,
                        tar_path,
                        tar::EntryType::Directory,
                        inode.perm,
                        inode.uid,
                        inode.gid,
                        mtime_secs,
                        0,
                        None,
                        None,
                        &[],
                    )?;
                }
                InodeKind::File(data) => {
                    let size = data.size();
                    write_tar_member_header(
                        &mut buf,
                        tar_path,
                        tar::EntryType::Regular,
                        inode.perm,
                        inode.uid,
                        inode.gid,
                        mtime_secs,
                        size,
                        None,
                        None,
                        &pax_xattrs,
                    )?;
                    self.write_file_data_to_tar(data, &mut buf, &mut io_buf)?;
                    let pad = super::tar_padding(size) as usize;
                    if pad > 0 {
                        const ZEROS: [u8; 512] = [0u8; 512];
                        buf.write_all(&ZEROS[..pad])?;
                    }
                }
                InodeKind::Symlink(target) => {
                    write_tar_member_header(
                        &mut buf,
                        tar_path,
                        tar::EntryType::Symlink,
                        0o777,
                        inode.uid,
                        inode.gid,
                        mtime_secs,
                        0,
                        Some(target.as_slice()),
                        None,
                        &[],
                    )?;
                }
                InodeKind::CharDevice { major, minor } => {
                    write_tar_member_header(
                        &mut buf,
                        tar_path,
                        tar::EntryType::Char,
                        inode.perm,
                        inode.uid,
                        inode.gid,
                        mtime_secs,
                        0,
                        None,
                        Some((*major, *minor)),
                        &[],
                    )?;
                }
                InodeKind::BlockDevice { major, minor } => {
                    write_tar_member_header(
                        &mut buf,
                        tar_path,
                        tar::EntryType::Block,
                        inode.perm,
                        inode.uid,
                        inode.gid,
                        mtime_secs,
                        0,
                        None,
                        Some((*major, *minor)),
                        &[],
                    )?;
                }
                InodeKind::Fifo => {
                    write_tar_member_header(
                        &mut buf,
                        tar_path,
                        tar::EntryType::Fifo,
                        inode.perm,
                        inode.uid,
                        inode.gid,
                        mtime_secs,
                        0,
                        None,
                        None,
                        &[],
                    )?;
                }
            }
        }
        // Standard tar end-of-archive marker: two 512-byte zero blocks.
        buf.write_all(&[0u8; 1024])?;
        buf.flush()?;
        Ok(())
    }

    #[cfg(all(target_os = "linux", not(madsim)))]
    fn write_file_data_to_tar(
        &self,
        data: &FileData,
        out: &mut impl Write,
        io_buf: &mut [u8],
    ) -> anyhow::Result<()> {
        match data {
            FileData::Spill { size, chunks } => {
                let mut pos = 0u64;
                for chunk in chunks {
                    if chunk.logical_offset > pos {
                        write_zeros(out, chunk.logical_offset - pos, io_buf)?;
                        pos = chunk.logical_offset;
                    }
                    let spill = self.spill.as_ref().expect("spill file exists for SpillChunk");
                    let mut remaining = chunk.len;
                    let mut spill_off = chunk.spill_offset;
                    while remaining > 0 {
                        let want = (remaining as usize).min(io_buf.len());
                        spill.read_exact_at(&mut io_buf[..want], spill_off)?;
                        out.write_all(&io_buf[..want])?;
                        spill_off += want as u64;
                        remaining -= want as u64;
                        pos += want as u64;
                    }
                }
                if *size > pos {
                    write_zeros(out, *size - pos, io_buf)?;
                }
                Ok(())
            }
            FileData::HostFile { path, size } => {
                let (mut f, _) = super::open_regular_file(path, true)
                    .with_context(|| format!("opening {}", path.display()))?;
                let mut remaining = *size;
                while remaining > 0 {
                    let want = (remaining as usize).min(io_buf.len());
                    f.read_exact(&mut io_buf[..want])
                        .with_context(|| format!("reading {}", path.display()))?;
                    out.write_all(&io_buf[..want])?;
                    remaining -= want as u64;
                }
                Ok(())
            }
        }
    }

    #[cfg(all(target_os = "linux", not(madsim)))]
    fn materialize_xfs(&mut self, image_path: &Path) -> anyhow::Result<()> {
        // SAFETY: `geteuid` has no preconditions or side effects.
        let is_root = unsafe { libc::geteuid() == 0 };
        if is_root {
            match self.try_materialize_xfs_mounted(image_path)? {
                MountedXfsOutcome::Done => return Ok(()),
                MountedXfsOutcome::Unavailable => {}
            }
        }
        self.materialize_xfs_proto(image_path)
    }

    /// Formats `image_path` with `mkfs.xfs -b size=4096 -m reflink=0` and populates it directly
    /// through a host loopback XFS mount inside a dedicated one-shot thread's private mount
    /// namespace (`CLONE_NEWNS` + `MS_PRIVATE`). Supports full POSIX fidelity: hard links,
    /// arbitrary non-UTF-8/space/control-char filenames and symlink targets, all xattr namespaces,
    /// device nodes, FIFOs, suid/sgid/sticky modes, arbitrary uid/gid, and nanosecond timestamps.
    ///
    /// Returns `Ok(MountedXfsOutcome::Unavailable)` if the current environment lacks mount or
    /// loop-device privileges (`EPERM`/`EACCES`/`ENOENT`/`ENODEV`) so the caller can fall back to
    /// the unprivileged protofile path.
    #[cfg(all(target_os = "linux", not(madsim)))]
    fn try_materialize_xfs_mounted(&self, image_path: &Path) -> anyhow::Result<MountedXfsOutcome> {
        use std::ffi::CString;
        use std::process::Command;

        let mkfs_xfs = find_tool("mkfs.xfs")?;
        let mnt_path = self.scratch.path().join("xfs-mnt");
        std::fs::create_dir_all(&mnt_path)
            .with_context(|| format!("creating {}", mnt_path.display()))?;
        let mnt_cstr = CString::new(mnt_path.as_os_str().as_bytes())
            .map_err(|_| refused("mount path contains NUL"))?;

        // Run inside a dedicated one-shot OS thread so `unshare(CLONE_NEWNS)` never pollutes a
        // reused Tokio blocking worker thread; when this thread exits, the private mount namespace
        // disappears automatically even on panic.
        std::thread::scope(|scope| {
            let handle = std::thread::Builder::new()
                .name("cladefs-xfs-mount".into())
                .spawn_scoped(scope, || -> anyhow::Result<MountedXfsOutcome> {
                    // 1. Enter a private mount namespace before touching mounts or loop devices.
                    // SAFETY: `CLONE_NEWNS` is safe on a dedicated thread in a multi-threaded
                    // process; it detaches only this thread's mount namespace.
                    if unsafe { libc::unshare(libc::CLONE_NEWNS) } != 0 {
                        let err = std::io::Error::last_os_error();
                        if matches!(err.raw_os_error(), Some(libc::EPERM | libc::EACCES)) {
                            return Ok(MountedXfsOutcome::Unavailable);
                        }
                        return Err(err).context("unshare(CLONE_NEWNS) for XFS import");
                    }
                    // SAFETY: Making `/` recursively private in our fresh mount namespace ensures
                    // our temporary XFS mount is invisible to the rest of the host.
                    let priv_rc = unsafe {
                        libc::mount(
                            std::ptr::null(),
                            c"/".as_ptr(),
                            std::ptr::null(),
                            libc::MS_REC | libc::MS_PRIVATE,
                            std::ptr::null(),
                        )
                    };
                    if priv_rc != 0 {
                        let err = std::io::Error::last_os_error();
                        if matches!(err.raw_os_error(), Some(libc::EPERM | libc::EACCES)) {
                            return Ok(MountedXfsOutcome::Unavailable);
                        }
                        return Err(err).context("making private mount namespace for XFS import");
                    }

                    // Probe `/dev/loop-control` before paying for `mkfs.xfs`.
                    let loop_ctl = match open_loop_control() {
                        Ok(ctl) => ctl,
                        Err(err)
                            if matches!(
                                err.raw_os_error(),
                                Some(libc::EPERM | libc::EACCES | libc::ENOENT | libc::ENODEV)
                            ) =>
                        {
                            return Ok(MountedXfsOutcome::Unavailable);
                        }
                        Err(err) => return Err(err).context("opening /dev/loop-control"),
                    };

                    // 2. Create and format the fresh sparse XFS image (host kernel never mounts
                    // untrusted metadata — only this freshly created filesystem).
                    let img = File::options()
                        .read(true)
                        .write(true)
                        .create(true)
                        .truncate(true)
                        .open(image_path)
                        .with_context(|| format!("creating {}", image_path.display()))?;
                    img.set_len(self.disk_size)
                        .with_context(|| format!("sizing {}", image_path.display()))?;
                    drop(img);

                    let m_opt = xfs_mkfs_m_flag(&mkfs_xfs);
                    let output = Command::new(&mkfs_xfs)
                        .args(["-q", "-b", "size=4096", "-m", m_opt])
                        .arg(image_path)
                        .output()
                        .with_context(|| format!("running {}", mkfs_xfs.display()))?;
                    if !output.status.success() {
                        let err_text = String::from_utf8_lossy(&output.stderr);
                        if is_enospc_message(&err_text) {
                            return Err(anyhow::Error::new(Errno::ENOSPC).context(format!(
                                "mkfs.xfs ran out of space: {}",
                                err_text.trim()
                            )));
                        }
                        bail!("mkfs.xfs failed ({}): {}", output.status, err_text.trim());
                    }

                    // 3. Attach a free loop device (`LO_FLAGS_AUTOCLEAR`) and mount XFS with
                    // `MS_NODEV | MS_NOSUID | MS_NOEXEC` and `nouuid`.
                    let loop_dev = LoopDevice::attach(&loop_ctl, image_path)?;
                    drop(loop_ctl);

                    // SAFETY: All C strings are NUL-terminated; `loop_dev` and `mnt_cstr` remain
                    // valid for the call.
                    let mnt_rc = unsafe {
                        libc::mount(
                            loop_dev.path_cstr.as_ptr(),
                            mnt_cstr.as_ptr(),
                            c"xfs".as_ptr(),
                            libc::MS_NODEV | libc::MS_NOSUID | libc::MS_NOEXEC,
                            c"nouuid".as_ptr().cast(),
                        )
                    };
                    if mnt_rc != 0 {
                        let err = std::io::Error::last_os_error();
                        if matches!(
                            err.raw_os_error(),
                            Some(libc::EPERM | libc::EACCES | libc::ENODEV)
                        ) {
                            return Ok(MountedXfsOutcome::Unavailable);
                        }
                        return Err(err).with_context(|| {
                            format!(
                                "mounting XFS loop device {} at {}",
                                loop_dev.path_cstr.to_string_lossy(),
                                mnt_path.display()
                            )
                        });
                    }
                    let guard = MountedXfsGuard { mnt: mnt_cstr.clone(), active: true };

                    // 4. Populate the mounted XFS tree, flush cleanly, and unmount synchronously
                    // before detaching the loop device.
                    self.populate_mounted_xfs(&mnt_path)?;
                    guard.unmount()?;
                    drop(loop_dev);
                    Ok(MountedXfsOutcome::Done)
                })
                .context("spawning XFS mount helper thread")?;
            handle.join().unwrap_or_else(|_| Err(anyhow::anyhow!("XFS mount helper panicked")))
        })
    }

    /// Populates a freshly mounted XFS root directory at `mnt_path` from `self.inodes`, preserving
    /// hard links, arbitrary raw byte filenames/symlink targets, arbitrary uid/gid, exact `0o7777`
    /// modes, all xattr namespaces, device nodes, FIFOs, sparse files, and nanosecond timestamps.
    #[cfg(all(target_os = "linux", not(madsim)))]
    fn populate_mounted_xfs(&self, mnt_path: &Path) -> anyhow::Result<()> {
        use std::ffi::CString;
        use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};

        let mnt_cstr = CString::new(mnt_path.as_os_str().as_bytes())
            .map_err(|_| refused("mount path contains NUL"))?;
        // SAFETY: `mnt_cstr` is NUL-terminated; opens the fresh mount root directory.
        let raw_mnt_fd = unsafe {
            libc::open(
                mnt_cstr.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if raw_mnt_fd < 0 {
            return Err(std::io::Error::last_os_error())
                .with_context(|| format!("opening XFS mount root {}", mnt_path.display()));
        }
        // SAFETY: `raw_mnt_fd` is a newly opened valid file descriptor.
        let mnt_fd = unsafe { OwnedFd::from_raw_fd(raw_mnt_fd) };

        let entries = self.walk_preorder();
        let mut created_non_dirs: HashMap<u64, CString> = HashMap::new();
        let mut dirs_postorder: Vec<(Vec<u8>, u64)> = Vec::new();
        let mut io_buf = vec![0u8; CHUNK];

        for (path, ino) in &entries {
            let inode = self.inodes.get(ino).ok_or_else(|| refused("missing inode"))?;
            if path.is_empty() {
                dirs_postorder.push((Vec::new(), *ino));
                continue;
            }
            let rel_cstr =
                CString::new(path.as_slice()).map_err(|_| refused("entry path contains NUL"))?;
            let label = String::from_utf8_lossy(path);

            if let Some(first_rel) = created_non_dirs.get(ino) {
                // Hard link to an already-created non-directory inode inside the same mount.
                // SAFETY: `mnt_fd` is a valid directory fd; both relative paths are NUL-terminated
                // and validated to stay within `mnt_fd` (no leading `/`, no `.` or `..`).
                if unsafe {
                    libc::linkat(
                        mnt_fd.as_raw_fd(),
                        first_rel.as_ptr(),
                        mnt_fd.as_raw_fd(),
                        rel_cstr.as_ptr(),
                        0,
                    )
                } != 0
                {
                    return Err(map_xfs_io_err(
                        std::io::Error::last_os_error(),
                        format!("linking {label:?}"),
                    ));
                }
                continue;
            }

            match &inode.kind {
                InodeKind::Dir(_) => {
                    // Create with 0o700 so child creation succeeds even if final mode is read-only;
                    // final owner/mode/xattrs/times are applied bottom-up in postorder below.
                    // SAFETY: `mnt_fd` is open and `rel_cstr` is a validated relative C string.
                    if unsafe { libc::mkdirat(mnt_fd.as_raw_fd(), rel_cstr.as_ptr(), 0o700) } != 0 {
                        return Err(map_xfs_io_err(
                            std::io::Error::last_os_error(),
                            format!("creating directory {label:?}"),
                        ));
                    }
                    dirs_postorder.push((path.clone(), *ino));
                }
                InodeKind::File(data) => {
                    // SAFETY: `mnt_fd` is open and `rel_cstr` is a validated relative C string.
                    let raw_fd = unsafe {
                        libc::openat(
                            mnt_fd.as_raw_fd(),
                            rel_cstr.as_ptr(),
                            libc::O_WRONLY
                                | libc::O_CREAT
                                | libc::O_EXCL
                                | libc::O_NOFOLLOW
                                | libc::O_CLOEXEC,
                            0o600 as libc::c_uint,
                        )
                    };
                    if raw_fd < 0 {
                        return Err(map_xfs_io_err(
                            std::io::Error::last_os_error(),
                            format!("creating file {label:?}"),
                        ));
                    }
                    // SAFETY: `raw_fd` is a newly opened valid file descriptor.
                    let mut file = unsafe { File::from_raw_fd(raw_fd) };
                    self.write_sparse_file_data(data, &mut file, &mut io_buf, &label)?;
                    apply_fd_metadata(file.as_raw_fd(), inode, &label)?;
                    drop(file);
                    created_non_dirs.insert(*ino, rel_cstr);
                }
                InodeKind::Symlink(target) => {
                    let target_cstr = CString::new(target.as_slice())
                        .map_err(|_| refused("symlink target contains NUL"))?;
                    // SAFETY: `mnt_fd` is open; `target_cstr` and `rel_cstr` are NUL-terminated.
                    if unsafe {
                        libc::symlinkat(target_cstr.as_ptr(), mnt_fd.as_raw_fd(), rel_cstr.as_ptr())
                    } != 0
                    {
                        return Err(map_xfs_io_err(
                            std::io::Error::last_os_error(),
                            format!("creating symlink {label:?}"),
                        ));
                    }
                    apply_at_metadata(mnt_fd.as_raw_fd(), mnt_path, path, &rel_cstr, inode, false)?;
                    created_non_dirs.insert(*ino, rel_cstr);
                }
                InodeKind::CharDevice { major, minor } => {
                    let dev = libc::makedev(*major, *minor);
                    // SAFETY: `mnt_fd` is open and `rel_cstr` is a validated relative C string.
                    if unsafe {
                        libc::mknodat(
                            mnt_fd.as_raw_fd(),
                            rel_cstr.as_ptr(),
                            libc::S_IFCHR | 0o600,
                            dev,
                        )
                    } != 0
                    {
                        return Err(map_xfs_io_err(
                            std::io::Error::last_os_error(),
                            format!("creating char device {label:?}"),
                        ));
                    }
                    apply_at_metadata(mnt_fd.as_raw_fd(), mnt_path, path, &rel_cstr, inode, true)?;
                    created_non_dirs.insert(*ino, rel_cstr);
                }
                InodeKind::BlockDevice { major, minor } => {
                    let dev = libc::makedev(*major, *minor);
                    // SAFETY: `mnt_fd` is open and `rel_cstr` is a validated relative C string.
                    if unsafe {
                        libc::mknodat(
                            mnt_fd.as_raw_fd(),
                            rel_cstr.as_ptr(),
                            libc::S_IFBLK | 0o600,
                            dev,
                        )
                    } != 0
                    {
                        return Err(map_xfs_io_err(
                            std::io::Error::last_os_error(),
                            format!("creating block device {label:?}"),
                        ));
                    }
                    apply_at_metadata(mnt_fd.as_raw_fd(), mnt_path, path, &rel_cstr, inode, true)?;
                    created_non_dirs.insert(*ino, rel_cstr);
                }
                InodeKind::Fifo => {
                    // SAFETY: `mnt_fd` is open and `rel_cstr` is a validated relative C string.
                    if unsafe {
                        libc::mknodat(
                            mnt_fd.as_raw_fd(),
                            rel_cstr.as_ptr(),
                            libc::S_IFIFO | 0o600,
                            0,
                        )
                    } != 0
                    {
                        return Err(map_xfs_io_err(
                            std::io::Error::last_os_error(),
                            format!("creating fifo {label:?}"),
                        ));
                    }
                    apply_at_metadata(mnt_fd.as_raw_fd(), mnt_path, path, &rel_cstr, inode, true)?;
                    created_non_dirs.insert(*ino, rel_cstr);
                }
            }
        }

        // Apply directory owner, mode, xattrs, and timestamps bottom-up (children before parents,
        // ending at root `/`) so child creation never clobbers parent `mtime`.
        for (path, ino) in dirs_postorder.into_iter().rev() {
            let inode = self.inodes.get(&ino).ok_or_else(|| refused("missing dir inode"))?;
            if path.is_empty() {
                apply_fd_metadata(mnt_fd.as_raw_fd(), inode, "/")?;
            } else {
                let rel_cstr =
                    CString::new(path.as_slice()).map_err(|_| refused("dir path contains NUL"))?;
                let label = String::from_utf8_lossy(&path);
                // SAFETY: `mnt_fd` is open and `rel_cstr` names a directory created above.
                let raw_dir_fd = unsafe {
                    libc::openat(
                        mnt_fd.as_raw_fd(),
                        rel_cstr.as_ptr(),
                        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                    )
                };
                if raw_dir_fd < 0 {
                    return Err(map_xfs_io_err(
                        std::io::Error::last_os_error(),
                        format!("opening directory {label:?} for metadata"),
                    ));
                }
                // SAFETY: `raw_dir_fd` is a newly opened valid file descriptor.
                let dir_fd = unsafe { OwnedFd::from_raw_fd(raw_dir_fd) };
                apply_fd_metadata(dir_fd.as_raw_fd(), inode, &label)?;
            }
        }

        // SAFETY: `mnt_fd` is an open directory fd on the mounted XFS filesystem.
        if unsafe { libc::syncfs(mnt_fd.as_raw_fd()) } != 0 {
            return Err(map_xfs_io_err(
                std::io::Error::last_os_error(),
                "syncfs on populated XFS mount".to_owned(),
            ));
        }
        drop(mnt_fd);
        Ok(())
    }

    #[cfg(all(target_os = "linux", not(madsim)))]
    fn materialize_xfs_proto(&mut self, image_path: &Path) -> anyhow::Result<()> {
        use std::process::Command;

        let mkfs_xfs = find_tool("mkfs.xfs")?;
        bucket_cell::buggify::probe("import_xfs_proto");
        let xfs_db = find_tool("xfs_db")?;
        let entries = self.walk_preorder();

        // Fail hard upfront for anything XFS's unprivileged protofile + xfs_db cannot represent
        // faithfully (AGENTS.md: no silent drops).
        let mut seen = BTreeSet::new();
        for (path, ino) in &entries {
            if !seen.insert(*ino) {
                return Err(anyhow::Error::new(Errno::ENOTSUP).context(format!(
                    "unprivileged XFS protofile import does not support hard links (at {:?}); \
                     run as root for loopback XFS import, use --fs raw, or use --fs ext4",
                    String::from_utf8_lossy(path)
                )));
            }
            let inode = self.inodes.get(ino).ok_or_else(|| refused("missing inode"))?;
            if !path.is_empty() {
                let path_str = std::str::from_utf8(path).map_err(|_| {
                    anyhow::Error::new(Errno::ENOTSUP).context(
                        "unprivileged XFS protofile import requires UTF-8 paths; run as root, \
                         use --fs raw, or use --fs ext4",
                    )
                })?;
                if path_str.bytes().any(|b| b.is_ascii_whitespace() || b.is_ascii_control()) {
                    return Err(anyhow::Error::new(Errno::ENOTSUP).context(format!(
                        "unprivileged XFS protofile/xfs_db import does not support whitespace or \
                         control characters in path {path_str:?}; run as root, use --fs raw, or \
                         use --fs ext4"
                    )));
                }
                if path_str
                    .split('/')
                    .any(|component| component == "$" || component.starts_with(':'))
                {
                    return Err(anyhow::Error::new(Errno::ENOTSUP).context(format!(
                        "unprivileged XFS protofile import does not support path component '$' \
                         (directory terminator) or leading ':' (comment introducer) in \
                         {path_str:?}; run as root, use --fs raw, or use --fs ext4"
                    )));
                }
                if path_str.bytes().any(|b| matches!(b, b'"' | b'\'' | b'\\' | b'#')) {
                    return Err(anyhow::Error::new(Errno::ENOTSUP).context(format!(
                        "unprivileged XFS protofile/xfs_db import does not support quotes, \
                         backslashes, or '#' in path {path_str:?}; run as root, use --fs raw, or \
                         use --fs ext4"
                    )));
                }
            }
            if let InodeKind::Symlink(target) = &inode.kind {
                let target_str = std::str::from_utf8(target).map_err(|_| {
                    anyhow::Error::new(Errno::ENOTSUP).context(
                        "unprivileged XFS protofile import requires UTF-8 symlink targets; run as \
                         root, use --fs raw, or use --fs ext4",
                    )
                })?;
                if target_str.bytes().any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
                    || target_str.starts_with(':')
                {
                    return Err(anyhow::Error::new(Errno::ENOTSUP).context(format!(
                        "unprivileged XFS protofile import does not support whitespace, control \
                         characters, or leading ':' in symlink target {target_str:?}; run as \
                         root, use --fs raw, or use --fs ext4"
                    )));
                }
            }
            if !inode.xattrs.is_empty() {
                if !matches!(inode.kind, InodeKind::File(_)) {
                    return Err(anyhow::Error::new(Errno::ENOTSUP).context(format!(
                        "unprivileged XFS protofile import only supports extended attributes on \
                         regular files (found on {:?}); run as root, use --fs raw, or use --fs ext4",
                        String::from_utf8_lossy(path)
                    )));
                }
                for name in inode.xattrs.keys() {
                    if !name.starts_with(b"user.") {
                        return Err(anyhow::Error::new(Errno::ENOTSUP).context(format!(
                            "unprivileged XFS protofile import only supports user.* extended \
                             attributes without root (found {:?} on {:?}); run as root, use \
                             --fs raw, or use --fs ext4",
                            String::from_utf8_lossy(name),
                            String::from_utf8_lossy(path)
                        )));
                    }
                }
            }
        }

        // Stage regular files as sparse temp files (with user.* xattrs) for mkfs.xfs -p.
        let files_dir = self.scratch.path().join("xfs-files");
        std::fs::create_dir(&files_dir)
            .with_context(|| format!("creating {}", files_dir.display()))?;
        let mut staged_files: HashMap<u64, PathBuf> = HashMap::new();
        let mut io_buf = vec![0u8; CHUNK];
        for (path, ino) in &entries {
            let inode = self.inodes.get(ino).ok_or_else(|| refused("missing inode"))?;
            if let InodeKind::File(data) = &inode.kind {
                let staged = files_dir.join(format!("f{ino}"));
                self.stage_sparse_file(data, &staged, &mut io_buf)
                    .with_context(|| format!("staging {:?}", String::from_utf8_lossy(path)))?;
                for (name, val) in &inode.xattrs {
                    set_host_xattr(&staged, name, val).with_context(|| {
                        format!(
                            "setting xattr {:?} on staged XFS file for {:?}",
                            String::from_utf8_lossy(name),
                            String::from_utf8_lossy(path)
                        )
                    })?;
                }
                staged_files.insert(*ino, staged);
            }
        }

        // Write XFS protofile.
        let proto_path = self.scratch.path().join("xfs.proto");
        let mut proto = String::new();
        proto.push_str("/\n0 0\n");
        let root = self.inodes.get(&0).ok_or_else(|| refused("missing root inode"))?;
        proto.push_str(&format!("{} {} {}\n", xfs_proto_mode('d', root.perm), root.uid, root.gid));
        self.write_xfs_proto_children(0, &staged_files, &mut proto)?;
        proto.push_str("$\n");
        std::fs::write(&proto_path, proto.as_bytes())
            .with_context(|| format!("writing {}", proto_path.display()))?;

        // Create sparse target image file of exact `disk_size`.
        let img = File::options()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(image_path)
            .with_context(|| format!("creating {}", image_path.display()))?;
        img.set_len(self.disk_size).with_context(|| format!("sizing {}", image_path.display()))?;
        drop(img);

        let m_opt = xfs_mkfs_m_flag(&mkfs_xfs);
        let output = Command::new(&mkfs_xfs)
            .args(["-q", "-b", "size=4096", "-m", m_opt, "-p"])
            .arg(&proto_path)
            .arg(image_path)
            .output()
            .with_context(|| format!("running {}", mkfs_xfs.display()))?;
        if !output.status.success() {
            let err_text = String::from_utf8_lossy(&output.stderr);
            if is_enospc_message(&err_text) {
                return Err(anyhow::Error::new(Errno::ENOSPC)
                    .context(format!("mkfs.xfs ran out of space: {}", err_text.trim())));
            }
            bail!("mkfs.xfs failed ({}): {}", output.status, err_text.trim());
        }

        // Patch mtime, atime (XFS v5 bigtime encoding), and sticky bit (0o1000, which mkfs.xfs
        // protofile's 3-digit octal mode omits) via one batched `xfs_db -x` invocation reading
        // commands from a scratch file (avoiding stdin/stdout pipe deadlocks on large trees,
        // board 15289).
        let mut xfs_cmds = String::new();
        for (path, ino) in &entries {
            let inode = self.inodes.get(ino).ok_or_else(|| refused("missing inode"))?;
            let abs_path = if path.is_empty() {
                "/".to_owned()
            } else {
                format!("/{}", std::str::from_utf8(path).expect("validated UTF-8 above"))
            };
            xfs_cmds.push_str(&format!("path {abs_path}\n"));
            let mtime_bt = xfs_bigtime(inode.mtime);
            let atime_bt = xfs_bigtime(inode.atime);
            xfs_cmds.push_str(&format!("write core.mtime.sec {mtime_bt}\n"));
            xfs_cmds.push_str(&format!("write core.atime.sec {atime_bt}\n"));
            if inode.perm & 0o1000 != 0 {
                let full_mode = xfs_ifmt(&inode.kind) | u32::from(inode.perm);
                xfs_cmds.push_str(&format!("write core.mode 0{full_mode:o}\n"));
            }
        }
        if !xfs_cmds.is_empty() {
            let cmds_path = self.scratch.path().join("xfs_db.cmds");
            std::fs::write(&cmds_path, xfs_cmds.as_bytes())
                .with_context(|| format!("writing {}", cmds_path.display()))?;
            let cmds_file = File::open(&cmds_path)
                .with_context(|| format!("opening {}", cmds_path.display()))?;
            run_xfs_db_script(&xfs_db, image_path, cmds_file, &[])?;
        }
        Ok(())
    }

    #[cfg(all(target_os = "linux", not(madsim)))]
    fn write_xfs_proto_children(
        &self,
        dir_ino: u64,
        staged_files: &HashMap<u64, PathBuf>,
        out: &mut String,
    ) -> anyhow::Result<()> {
        let mut stack: Vec<(u64, usize)> = vec![(dir_ino, 0)];
        while let Some((cur_dir, next_idx)) = stack.pop() {
            let entries: Vec<(Vec<u8>, u64)> = match self.inodes.get(&cur_dir) {
                Some(Inode { kind: InodeKind::Dir(map), .. }) => {
                    map.iter().map(|(k, &v)| (k.clone(), v)).collect()
                }
                _ => Vec::new(),
            };
            if next_idx >= entries.len() {
                if cur_dir != dir_ino {
                    out.push_str("$\n");
                }
                continue;
            }
            stack.push((cur_dir, next_idx + 1));
            let (name, child_ino) = &entries[next_idx];
            let name_str = std::str::from_utf8(name).expect("validated UTF-8");
            let child = self.inodes.get(child_ino).ok_or_else(|| refused("missing inode"))?;
            match &child.kind {
                InodeKind::Dir(_) => {
                    out.push_str(&format!(
                        "{name_str} {} {} {}\n",
                        xfs_proto_mode('d', child.perm),
                        child.uid,
                        child.gid
                    ));
                    stack.push((*child_ino, 0));
                }
                InodeKind::File(_) => {
                    let src = staged_files.get(child_ino).expect("regular file staged");
                    out.push_str(&format!(
                        "{name_str} {} {} {} {}\n",
                        xfs_proto_mode('-', child.perm),
                        child.uid,
                        child.gid,
                        src.display()
                    ));
                }
                InodeKind::Symlink(target) => {
                    let target_str = std::str::from_utf8(target).expect("validated UTF-8");
                    out.push_str(&format!(
                        "{name_str} {} {} {} {target_str}\n",
                        xfs_proto_mode('l', 0o777),
                        child.uid,
                        child.gid
                    ));
                }
                InodeKind::CharDevice { major, minor } => {
                    out.push_str(&format!(
                        "{name_str} {} {} {} {major} {minor}\n",
                        xfs_proto_mode('c', child.perm),
                        child.uid,
                        child.gid
                    ));
                }
                InodeKind::BlockDevice { major, minor } => {
                    out.push_str(&format!(
                        "{name_str} {} {} {} {major} {minor}\n",
                        xfs_proto_mode('b', child.perm),
                        child.uid,
                        child.gid
                    ));
                }
                InodeKind::Fifo => {
                    out.push_str(&format!(
                        "{name_str} {} {} {}\n",
                        xfs_proto_mode('p', child.perm),
                        child.uid,
                        child.gid
                    ));
                }
            }
        }
        Ok(())
    }

    #[cfg(all(target_os = "linux", not(madsim)))]
    fn stage_sparse_file(
        &self,
        data: &FileData,
        dest: &Path,
        io_buf: &mut [u8],
    ) -> anyhow::Result<()> {
        let mut out = File::options()
            .write(true)
            .create_new(true)
            .open(dest)
            .with_context(|| format!("creating {}", dest.display()))?;
        self.write_sparse_file_data(data, &mut out, io_buf, &dest.display().to_string())
    }

    #[cfg(all(target_os = "linux", not(madsim)))]
    fn write_sparse_file_data(
        &self,
        data: &FileData,
        out: &mut File,
        io_buf: &mut [u8],
        label: &str,
    ) -> anyhow::Result<()> {
        match data {
            FileData::Spill { size, chunks } => {
                out.set_len(*size)
                    .map_err(|err| map_xfs_io_err(err, format!("sizing {label:?}")))?;
                for chunk in chunks {
                    let spill = self.spill.as_ref().expect("spill file exists for SpillChunk");
                    out.seek(SeekFrom::Start(chunk.logical_offset))
                        .map_err(|err| map_xfs_io_err(err, format!("seeking {label:?}")))?;
                    let mut remaining = chunk.len;
                    let mut spill_off = chunk.spill_offset;
                    while remaining > 0 {
                        let want = (remaining as usize).min(io_buf.len());
                        spill.read_exact_at(&mut io_buf[..want], spill_off)?;
                        out.write_all(&io_buf[..want])
                            .map_err(|err| map_xfs_io_err(err, format!("writing {label:?}")))?;
                        spill_off += want as u64;
                        remaining -= want as u64;
                    }
                }
            }
            FileData::HostFile { path, size } => {
                out.set_len(*size)
                    .map_err(|err| map_xfs_io_err(err, format!("sizing {label:?}")))?;
                let (mut src, _) = super::open_regular_file(path, true)
                    .with_context(|| format!("opening {}", path.display()))?;
                let mut offset = 0u64;
                while offset < *size {
                    let want = ((*size - offset) as usize).min(io_buf.len());
                    src.read_exact(&mut io_buf[..want])?;
                    for run in data_runs(&io_buf[..want]) {
                        out.seek(SeekFrom::Start(offset + run.start as u64))
                            .map_err(|err| map_xfs_io_err(err, format!("seeking {label:?}")))?;
                        out.write_all(&io_buf[run.start..run.end])
                            .map_err(|err| map_xfs_io_err(err, format!("writing {label:?}")))?;
                    }
                    offset += want as u64;
                }
            }
        }
        Ok(())
    }
}

#[cfg(all(target_os = "linux", not(madsim)))]
enum MountedXfsOutcome {
    Done,
    Unavailable,
}

#[cfg(all(target_os = "linux", not(madsim)))]
struct MountedXfsGuard {
    mnt: std::ffi::CString,
    active: bool,
}

#[cfg(all(target_os = "linux", not(madsim)))]
impl MountedXfsGuard {
    fn unmount(mut self) -> anyhow::Result<()> {
        self.active = false;
        // SAFETY: `self.mnt` is a valid NUL-terminated path of our private XFS mountpoint.
        if unsafe { libc::umount2(self.mnt.as_ptr(), 0) } != 0 {
            let err = std::io::Error::last_os_error();
            // Detach best-effort so the mountpoint never leaks even if synchronous unmount failed.
            // SAFETY: `self.mnt` is a valid NUL-terminated path.
            let _ = unsafe { libc::umount2(self.mnt.as_ptr(), libc::MNT_DETACH) };
            return Err(err).with_context(|| {
                format!("unmounting XFS image at {}", self.mnt.to_string_lossy())
            });
        }
        Ok(())
    }
}

#[cfg(all(target_os = "linux", not(madsim)))]
impl Drop for MountedXfsGuard {
    fn drop(&mut self) {
        if self.active {
            // SAFETY: `self.mnt` is a valid NUL-terminated path; lazy detach cleans up on error or
            // unwind without blocking.
            let _ = unsafe { libc::umount2(self.mnt.as_ptr(), libc::MNT_DETACH) };
        }
    }
}

#[cfg(all(target_os = "linux", not(madsim)))]
struct LoopDevice {
    /// Read-only fd kept open across `mount()` so `LO_FLAGS_AUTOCLEAR` keeps the loop device bound
    /// until after `umount2()` and drop without holding an `O_RDWR` writer fd (Linux 6.5+
    /// `BLK_OPEN_RESTRICT_WRITES` returns `EBUSY` if a writable fd is open on the block device
    /// during `mount()`).
    _keepalive_ro: File,
    path_cstr: std::ffi::CString,
}

#[cfg(all(target_os = "linux", not(madsim)))]
fn open_loop_control() -> std::io::Result<File> {
    File::options().read(true).write(true).open("/dev/loop-control")
}

#[cfg(all(target_os = "linux", not(madsim)))]
impl LoopDevice {
    fn attach(ctl: &File, image_path: &Path) -> anyhow::Result<Self> {
        use std::ffi::CString;
        use std::os::fd::AsRawFd as _;

        const LOOP_CTL_GET_FREE: u64 = 0x4C82;
        const LOOP_SET_FD: u64 = 0x4C00;
        const LOOP_CLR_FD: u64 = 0x4C01;
        const LOOP_SET_STATUS64: u64 = 0x4C04;
        const LO_FLAGS_AUTOCLEAR: u32 = 4;

        #[repr(C)]
        struct LoopInfo64 {
            lo_device: u64,
            lo_inode: u64,
            lo_rdev: u64,
            lo_offset: u64,
            lo_sizelimit: u64,
            lo_number: u32,
            lo_encrypt_type: u32,
            lo_encrypt_key_size: u32,
            lo_flags: u32,
            lo_file_name: [u8; 64],
            lo_crypt_name: [u8; 64],
            lo_encrypt_key: [u8; 32],
            lo_init: [u64; 2],
        }

        let img = File::options()
            .read(true)
            .write(true)
            .open(image_path)
            .with_context(|| format!("opening {} for loop attach", image_path.display()))?;

        for _ in 0..32 {
            // SAFETY: `ctl` is an open `/dev/loop-control` fd; `LOOP_CTL_GET_FREE` takes no args.
            let num = unsafe { libc::ioctl(ctl.as_raw_fd(), LOOP_CTL_GET_FREE as _) };
            if num < 0 {
                return Err(std::io::Error::last_os_error())
                    .context("LOOP_CTL_GET_FREE on /dev/loop-control");
            }
            let dev_path = format!("/dev/loop{num}");
            let loop_rw = File::options()
                .read(true)
                .write(true)
                .open(&dev_path)
                .with_context(|| format!("opening {dev_path}"))?;
            // SAFETY: Both `loop_rw` and `img` are open file descriptors; `LOOP_SET_FD` takes the
            // backing file descriptor as an integer argument.
            let set_rc = unsafe {
                libc::ioctl(loop_rw.as_raw_fd(), LOOP_SET_FD as _, img.as_raw_fd() as libc::c_long)
            };
            if set_rc < 0 {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EBUSY) {
                    continue;
                }
                return Err(err).with_context(|| format!("LOOP_SET_FD on {dev_path}"));
            }
            let mut info = LoopInfo64 {
                lo_device: 0,
                lo_inode: 0,
                lo_rdev: 0,
                lo_offset: 0,
                lo_sizelimit: 0,
                lo_number: 0,
                lo_encrypt_type: 0,
                lo_encrypt_key_size: 0,
                lo_flags: LO_FLAGS_AUTOCLEAR,
                lo_file_name: [0; 64],
                lo_crypt_name: [0; 64],
                lo_encrypt_key: [0; 32],
                lo_init: [0; 2],
            };
            let name_bytes = image_path.as_os_str().as_bytes();
            let copy_len = name_bytes.len().min(info.lo_file_name.len() - 1);
            info.lo_file_name[..copy_len].copy_from_slice(&name_bytes[..copy_len]);
            // SAFETY: `loop_rw` is attached and `info` has the exact kernel `loop_info64` layout.
            if unsafe { libc::ioctl(loop_rw.as_raw_fd(), LOOP_SET_STATUS64 as _, &info) } < 0 {
                let err = std::io::Error::last_os_error();
                // SAFETY: Detach the loop device before returning the error.
                let _ = unsafe { libc::ioctl(loop_rw.as_raw_fd(), LOOP_CLR_FD as _, 0) };
                return Err(err).with_context(|| format!("LOOP_SET_STATUS64 on {dev_path}"));
            }
            // Open a read-only keepalive fd BEFORE dropping `loop_rw` so `lo_refcnt` never reaches
            // 0 (preserving `LO_FLAGS_AUTOCLEAR`) while releasing the writable fd so Linux 6.5+
            // `mount()` does not reject the block device with `EBUSY`.
            let keepalive_ro = match File::options().read(true).open(&dev_path) {
                Ok(fd) => fd,
                Err(err) => {
                    // SAFETY: Detach the loop device before returning the error.
                    let _ = unsafe { libc::ioctl(loop_rw.as_raw_fd(), LOOP_CLR_FD as _, 0) };
                    return Err(err).with_context(|| format!("reopening {dev_path} read-only"));
                }
            };
            drop(loop_rw);
            let path_cstr = CString::new(dev_path).expect("loop device path has no NUL");
            return Ok(Self { _keepalive_ro: keepalive_ro, path_cstr });
        }
        bail!("could not acquire a free loop device after 32 EBUSY retries")
    }
}

#[cfg(all(target_os = "linux", not(madsim)))]
fn map_xfs_io_err(err: std::io::Error, ctx: String) -> anyhow::Error {
    match err.raw_os_error() {
        Some(libc::ENOSPC) => anyhow::Error::new(Errno::ENOSPC).context(ctx),
        Some(libc::ENOTSUP) => anyhow::Error::new(Errno::ENOTSUP).context(ctx),
        _ => anyhow::Error::new(err).context(ctx),
    }
}

#[cfg(all(target_os = "linux", not(madsim)))]
fn system_time_to_timespec(t: SystemTime) -> libc::timespec {
    let d = t.duration_since(UNIX_EPOCH).unwrap_or(Duration::ZERO);
    libc::timespec {
        tv_sec: i64::try_from(d.as_secs()).unwrap_or(i64::MAX) as libc::time_t,
        tv_nsec: i64::from(d.subsec_nanos()) as _,
    }
}

#[cfg(all(target_os = "linux", not(madsim)))]
fn set_fd_xattr(
    fd: std::os::fd::RawFd,
    name: &[u8],
    value: &[u8],
    label: &str,
) -> anyhow::Result<()> {
    use std::ffi::CString;

    let c_name = CString::new(name).map_err(|_| refused("xattr name contains NUL"))?;
    // SAFETY: `fd` is an open file/dir descriptor, `c_name` is NUL-terminated, and `value` is
    // readable for `value.len()` bytes.
    let ret =
        unsafe { libc::fsetxattr(fd, c_name.as_ptr(), value.as_ptr().cast(), value.len(), 0) };
    if ret != 0 {
        return Err(map_xfs_io_err(
            std::io::Error::last_os_error(),
            format!("fsetxattr {:?} on {label:?}", String::from_utf8_lossy(name)),
        ));
    }
    Ok(())
}

/// Applies ownership, exact `0o7777` mode, all xattrs, and nanosecond timestamps to an open
/// regular file or directory fd. Ordering is critical on Linux: `fchown` first (which strips
/// suid/sgid and `security.capability`), then `fchmod`, then `fsetxattr`, then `futimens`.
#[cfg(all(target_os = "linux", not(madsim)))]
fn apply_fd_metadata(fd: std::os::fd::RawFd, inode: &Inode, label: &str) -> anyhow::Result<()> {
    // SAFETY: `fd` is a valid open file or directory descriptor.
    if unsafe { libc::fchown(fd, inode.uid, inode.gid) } != 0 {
        return Err(map_xfs_io_err(std::io::Error::last_os_error(), format!("fchown {label:?}")));
    }
    // SAFETY: `fd` is a valid open file or directory descriptor.
    if unsafe { libc::fchmod(fd, libc::mode_t::from(inode.perm)) } != 0 {
        return Err(map_xfs_io_err(std::io::Error::last_os_error(), format!("fchmod {label:?}")));
    }
    for (name, val) in &inode.xattrs {
        set_fd_xattr(fd, name, val, label)?;
    }
    let times = [system_time_to_timespec(inode.atime), system_time_to_timespec(inode.mtime)];
    // SAFETY: `fd` is a valid open descriptor and `times` holds `[atime, mtime]`.
    if unsafe { libc::futimens(fd, times.as_ptr()) } != 0 {
        return Err(map_xfs_io_err(std::io::Error::last_os_error(), format!("futimens {label:?}")));
    }
    Ok(())
}

/// Applies ownership, optional mode (skipped for symlinks), all xattrs, and nanosecond timestamps
/// to a non-regular, non-directory entry (symlink, device node, or FIFO) relative to `mnt_fd`.
#[cfg(all(target_os = "linux", not(madsim)))]
fn apply_at_metadata(
    mnt_fd: std::os::fd::RawFd,
    mnt_path: &Path,
    rel_bytes: &[u8],
    rel_cstr: &std::ffi::CStr,
    inode: &Inode,
    set_mode: bool,
) -> anyhow::Result<()> {
    let label = String::from_utf8_lossy(rel_bytes);
    // SAFETY: `mnt_fd` is open and `rel_cstr` is a validated relative C string; `AT_SYMLINK_NOFOLLOW`
    // prevents following symlinks.
    if unsafe {
        libc::fchownat(mnt_fd, rel_cstr.as_ptr(), inode.uid, inode.gid, libc::AT_SYMLINK_NOFOLLOW)
    } != 0
    {
        return Err(map_xfs_io_err(std::io::Error::last_os_error(), format!("fchownat {label:?}")));
    }
    if set_mode {
        // SAFETY: `mnt_fd` is open and `rel_cstr` names a freshly created device node or FIFO
        // inside our private mount namespace (never a symlink).
        if unsafe { libc::fchmodat(mnt_fd, rel_cstr.as_ptr(), libc::mode_t::from(inode.perm), 0) }
            != 0
        {
            return Err(map_xfs_io_err(
                std::io::Error::last_os_error(),
                format!("fchmodat {label:?}"),
            ));
        }
    }
    if !inode.xattrs.is_empty() {
        let full_path = mnt_path.join(OsStr::from_bytes(rel_bytes));
        for (name, val) in &inode.xattrs {
            set_host_xattr(&full_path, name, val).map_err(|err| {
                if err
                    .downcast_ref::<std::io::Error>()
                    .is_some_and(|e| e.raw_os_error() == Some(libc::ENOSPC))
                {
                    anyhow::Error::new(Errno::ENOSPC).context(format!("{err:#}"))
                } else {
                    err
                }
            })?;
        }
    }
    let times = [system_time_to_timespec(inode.atime), system_time_to_timespec(inode.mtime)];
    // SAFETY: `mnt_fd` is open, `rel_cstr` is NUL-terminated, and `times` holds `[atime, mtime]`.
    if unsafe {
        libc::utimensat(mnt_fd, rel_cstr.as_ptr(), times.as_ptr(), libc::AT_SYMLINK_NOFOLLOW)
    } != 0
    {
        return Err(map_xfs_io_err(
            std::io::Error::last_os_error(),
            format!("utimensat {label:?}"),
        ));
    }
    Ok(())
}

/// Validates a caller-supplied ext4/XFS disk image source path before probing external tools or
/// allocating a cell directory (board 16213).
#[cfg(all(target_os = "linux", not(madsim)))]
fn validate_fs_image_source(source: &Path, reference: Option<&str>) -> Result<(), Error> {
    let meta = std::fs::metadata(source).map_err(|err| {
        let errno = match err.kind() {
            std::io::ErrorKind::NotFound => Errno::ENOENT,
            std::io::ErrorKind::PermissionDenied => Errno::EACCES,
            _ => Errno::EIO,
        };
        Error::new(anyhow::Error::new(errno).context(format!("{}: {err}", source.display())))
    })?;
    if meta.is_file() {
        if reference.is_some() {
            return Err(Error::new(refused(
                "a tar layer holds one image, which no reference names",
            )));
        }
        return Ok(());
    }
    if meta.is_dir() {
        return Ok(());
    }
    Err(Error::new(refused(format!(
        "{} is neither a regular file nor a directory",
        source.display()
    ))))
}

/// Validates a caller-supplied raw disk image source path before creating any cell directory.
#[cfg(not(madsim))]
fn validate_raw_image_source(
    source: &Path,
    reference: Option<&str>,
    disk_size: u64,
) -> Result<(), Error> {
    if reference.is_some() {
        return Err(Error::new(Errno::EINVAL)
            .context("raw disk image import does not accept an image reference"));
    }
    let md = std::fs::metadata(source).map_err(|err| {
        let errno = match err.kind() {
            std::io::ErrorKind::NotFound => Errno::ENOENT,
            std::io::ErrorKind::PermissionDenied => Errno::EACCES,
            _ => Errno::EIO,
        };
        Error::new(errno).context(format!("stat raw disk image {}: {err}", source.display()))
    })?;
    if !md.is_file() {
        return Err(Error::new(Errno::EINVAL)
            .context(format!("raw disk image {} is not a regular file", source.display())));
    }
    let block = u64::from(cladefs_core::OpenCell::BLOCK_SIZE);
    let align = cladefs_core::pages::page_size().max(block);
    let file_len = md.len();
    if file_len == 0 || !file_len.is_multiple_of(align) {
        return Err(Error::new(Errno::EINVAL).context(format!(
            "raw disk image {} size {file_len} is not a non-zero multiple of {align} bytes",
            source.display()
        )));
    }
    if file_len > disk_size {
        return Err(Error::new(Errno::EINVAL).context(format!(
            "raw disk image {} size {file_len} exceeds cell disk capacity {disk_size}",
            source.display()
        )));
    }
    Ok(())
}

/// Lazily creates and returns the append-only scratch spill file inside `scratch`.
fn open_spill_file<'a>(
    scratch: &ScratchDir,
    slot: &'a mut Option<File>,
) -> anyhow::Result<&'a mut File> {
    if slot.is_none() {
        let spill_path = scratch.path().join("spill.bin");
        let file = File::options()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&spill_path)
            .with_context(|| format!("creating {}", spill_path.display()))?;
        *slot = Some(file);
    }
    Ok(slot.as_mut().expect("spill initialized above"))
}

/// Streams only non-zero `block_size` runs of a sparse image file into `BlockDevice` (opened with
/// [`DISK_MAX_EXTENT_BLOCKS`]), jumping over holes via `SEEK_DATA`/`SEEK_HOLE` and advising
/// `POSIX_FADV_DONTNEED` after each chunk so the import does not bloat the host OS page cache.
///
/// The image file's size (`file_len`) may be smaller than `disk_size` (e.g., importing a 320 MiB
/// raw XFS image into a 1 GiB disk cell); the trailing `file_len..disk_size` range stays a sparse
/// zero hole.
#[cfg(not(madsim))]
fn stream_sparse_image_to_block_device(
    image_path: &Path,
    disk_size: u64,
    device: storage_device::DeviceHolder,
) -> anyhow::Result<()> {
    use std::os::fd::AsRawFd as _;

    let (file, md) = super::open_regular_file(image_path, false)
        .with_context(|| format!("opening disk image {}", image_path.display()))?;
    let blocks = block_device::BlockDevice::open(
        device,
        block_device::Options { max_extent_blocks: DISK_MAX_EXTENT_BLOCKS },
    )
    .context("opening block device")?;
    let block_size = blocks.block_size();
    ensure!(
        disk_size > 0 && disk_size.is_multiple_of(block_size),
        "disk size {disk_size} is not a non-zero multiple of block size {block_size}"
    );
    let file_len = md.len();
    if file_len == 0 || !file_len.is_multiple_of(block_size) || file_len > disk_size {
        return Err(refused(format!(
            "disk image {} size {file_len} is invalid for {disk_size}-byte disk (block size \
             {block_size})",
            image_path.display()
        )));
    }
    blocks.resize(disk_size).context("sizing block device")?;

    let fd = file.as_raw_fd();
    #[cfg(target_os = "macos")]
    {
        // Bypass the macOS page cache so streaming large raw images stays within the daemon's
        // host memory budget (matching `bucket_cell::direct` / `local_cell::dir`, review 301 #1770).
        // SAFETY: `fd` is an open regular file descriptor owned by `file`.
        if unsafe { libc::fcntl(fd, libc::F_NOCACHE, 1) } != 0 {
            let err = std::io::Error::last_os_error();
            return Err(anyhow::Error::new(err)
                .context(format!("setting F_NOCACHE on disk image {}", image_path.display())));
        }
    }
    let mut buf = vec![0u8; STREAM_CHUNK];
    let mut pos = 0u64;
    while pos < file_len {
        let Some((data_start, data_end)) = next_data_range(fd, pos, file_len)? else {
            break;
        };
        let aligned_start = (data_start / block_size) * block_size;
        let aligned_end = data_end.div_ceil(block_size).saturating_mul(block_size).min(file_len);
        let mut off = aligned_start;
        while off < aligned_end {
            let len = ((aligned_end - off) as usize).min(buf.len());
            file.read_exact_at(&mut buf[..len], off)
                .with_context(|| format!("reading disk image at {off}"))?;
            // Best-effort advisory hint to drop image pages from the host OS page cache;
            // failure does not affect correctness.
            // SAFETY: `fd` is an open regular file descriptor; `POSIX_FADV_DONTNEED` is an
            // advisory hint with no memory safety requirements.
            #[cfg(target_os = "linux")]
            let _advised = unsafe {
                libc::posix_fadvise(
                    fd,
                    off as libc::off_t,
                    len as libc::off_t,
                    libc::POSIX_FADV_DONTNEED,
                )
            };
            for (at, run) in runs_of_zeros(&buf[..len], block_size as usize) {
                match run {
                    PageRun::Zeros(_) => {}
                    PageRun::Data(bytes) => {
                        blocks.write(off + at as u64, bytes).with_context(|| {
                            format!("writing block device at {}", off + at as u64)
                        })?;
                    }
                }
            }
            off += len as u64;
        }
        pos = aligned_end;
    }

    blocks.flush().context("committing block device image")?;
    Ok(())
}

/// Finds the next `[data_start, hole_start)` range at or after `from` in `fd` using Linux
/// `SEEK_DATA`/`SEEK_HOLE`. Returns `Ok(None)` when only holes remain until `file_len`.
#[cfg(not(madsim))]
fn next_data_range(
    fd: std::os::fd::RawFd,
    from: u64,
    file_len: u64,
) -> anyhow::Result<Option<(u64, u64)>> {
    if from >= file_len {
        return Ok(None);
    }
    #[cfg(target_os = "linux")]
    let seek = |off: u64, whence: libc::c_int| unsafe {
        // SAFETY: `fd` is a valid open regular file descriptor.
        libc::lseek64(fd, off as libc::off64_t, whence)
    };
    #[cfg(not(target_os = "linux"))]
    let seek = |off: u64, whence: libc::c_int| unsafe {
        // SAFETY: `fd` is a valid open regular file descriptor (`off_t` is 64-bit on macOS).
        libc::lseek(fd, off as libc::off_t, whence)
    };
    let data = seek(from, libc::SEEK_DATA);
    if data < 0 {
        let err = std::io::Error::last_os_error();
        return match err.raw_os_error() {
            Some(libc::ENXIO) => Ok(None),
            Some(libc::EINVAL | libc::EOPNOTSUPP) => Ok(Some((from, file_len))),
            _ => Err(err).context("SEEK_DATA on disk image"),
        };
    }
    let data_start = data as u64;
    if data_start >= file_len {
        return Ok(None);
    }
    let hole = seek(data_start, libc::SEEK_HOLE);
    let data_end = if hole < 0 {
        let err = std::io::Error::last_os_error();
        match err.raw_os_error() {
            Some(libc::ENXIO | libc::EINVAL | libc::EOPNOTSUPP) => file_len,
            _ => return Err(err).context("SEEK_HOLE on disk image"),
        }
    } else {
        (hole as u64).min(file_len)
    };
    if data_end <= data_start {
        return Ok(None);
    }
    Ok(Some((data_start, data_end)))
}

#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
fn validate_component(component: &[u8]) -> anyhow::Result<()> {
    if component.is_empty() || component.len() > MAX_NAME {
        return Err(refused(format!(
            "path component length {} out of range 1..={MAX_NAME}",
            component.len()
        )));
    }
    if component.contains(&0) || component.contains(&b'/') {
        return Err(refused("path component contains NUL or '/'"));
    }
    Ok(())
}

#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
fn validate_symlink_target(target: &[u8]) -> anyhow::Result<()> {
    if target.is_empty() || target.len() > MAX_SYMLINK_TARGET {
        return Err(refused(format!(
            "symlink target length {} out of range 1..={MAX_SYMLINK_TARGET}",
            target.len()
        )));
    }
    if target.contains(&0) {
        return Err(refused("symlink target contains NUL"));
    }
    Ok(())
}

#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
fn tar_device(header: &tar::Header) -> anyhow::Result<(u32, u32)> {
    let major =
        header.device_major().map_err(refused)?.ok_or_else(|| refused("no device major number"))?;
    let minor =
        header.device_minor().map_err(refused)?.ok_or_else(|| refused("no device minor number"))?;
    if major >= 1 << 12 || minor >= 1 << 20 {
        return Err(refused(format!("device {major}:{minor} is too large")));
    }
    Ok((major, minor))
}

#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
fn decode_host_dev(rdev: u64) -> anyhow::Result<(u32, u32)> {
    #[cfg(target_os = "linux")]
    let (major, minor) = (libc::major(rdev), libc::minor(rdev));
    #[cfg(not(target_os = "linux"))]
    let (major, minor) = (((rdev >> 24) & 0xff) as u32, (rdev & 0x00ff_ffff) as u32);
    if major >= 1 << 12 || minor >= 1 << 20 {
        return Err(refused(format!("device {major}:{minor} is too large")));
    }
    Ok((major, minor))
}

fn host_metadata(path: &Path, md: &std::fs::Metadata) -> anyhow::Result<Metadata> {
    let perm = (md.mode() & 0o7777) as u16;
    let owner = Owner { uid: md.uid(), gid: md.gid() };
    let mtime = unix_secs_nanos(md.mtime(), md.mtime_nsec());
    let atime = unix_secs_nanos(md.atime(), md.atime_nsec());
    let xattrs = list_host_xattrs(path)?;
    Ok(Metadata { perm, owner, times: Times { atime, mtime }, xattrs })
}

fn unix_secs_nanos(secs: i64, nsec: i64) -> SystemTime {
    let Ok(secs) = u64::try_from(secs) else {
        return UNIX_EPOCH;
    };
    let nanos = u32::try_from(nsec).unwrap_or(0).min(999_999_999);
    UNIX_EPOCH.checked_add(Duration::new(secs, nanos)).unwrap_or(UNIX_EPOCH)
}

#[cfg(target_os = "linux")]
fn list_host_xattrs(path: &Path) -> anyhow::Result<Vec<(Vec<u8>, Vec<u8>)>> {
    use std::ffi::CString;

    let c_path =
        CString::new(path.as_os_str().as_bytes()).map_err(|_| refused("host path contains NUL"))?;
    // SAFETY: `c_path` is NUL-terminated; passing null buffer queries required length.
    let len = unsafe { libc::llistxattr(c_path.as_ptr(), std::ptr::null_mut(), 0) };
    if len < 0 {
        let err = std::io::Error::last_os_error();
        return match err.raw_os_error() {
            Some(libc::ENOTSUP | libc::ENODATA | libc::EPERM) => Ok(Vec::new()),
            _ => Err(err).with_context(|| format!("llistxattr {}", path.display())),
        };
    }
    if len == 0 {
        return Ok(Vec::new());
    }
    let mut names_buf = vec![0u8; len as usize];
    // SAFETY: `c_path` is NUL-terminated and `names_buf` has `len` writable bytes.
    let actual = unsafe {
        libc::llistxattr(c_path.as_ptr(), names_buf.as_mut_ptr().cast(), names_buf.len())
    };
    if actual < 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("llistxattr {}", path.display()));
    }
    let mut out = BTreeMap::new();
    for name in names_buf[..actual as usize].split(|&b| b == 0).filter(|n| !n.is_empty()) {
        let c_name = CString::new(name).map_err(|_| refused("xattr name contains NUL"))?;
        // SAFETY: `c_path` and `c_name` are NUL-terminated; null buffer queries length.
        let vlen =
            unsafe { libc::lgetxattr(c_path.as_ptr(), c_name.as_ptr(), std::ptr::null_mut(), 0) };
        if vlen < 0 {
            let err = std::io::Error::last_os_error();
            if matches!(err.raw_os_error(), Some(libc::ENODATA | libc::ENOTSUP)) {
                continue;
            }
            return Err(err).with_context(|| format!("lgetxattr {}", path.display()));
        }
        let mut val = vec![0u8; vlen as usize];
        if vlen > 0 {
            // SAFETY: `c_path` and `c_name` are NUL-terminated and `val` has `vlen` writable bytes.
            let got = unsafe {
                libc::lgetxattr(
                    c_path.as_ptr(),
                    c_name.as_ptr(),
                    val.as_mut_ptr().cast(),
                    val.len(),
                )
            };
            if got < 0 {
                return Err(std::io::Error::last_os_error())
                    .with_context(|| format!("lgetxattr {}", path.display()));
            }
            val.truncate(got as usize);
        }
        out.insert(name.to_vec(), val);
    }
    Ok(out.into_iter().collect())
}

#[cfg(not(target_os = "linux"))]
fn list_host_xattrs(_path: &Path) -> anyhow::Result<Vec<(Vec<u8>, Vec<u8>)>> {
    Ok(Vec::new())
}

#[cfg(all(target_os = "linux", not(madsim)))]
fn set_host_xattr(path: &Path, name: &[u8], value: &[u8]) -> anyhow::Result<()> {
    use std::ffi::CString;

    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| refused("staged path contains NUL"))?;
    let c_name = CString::new(name).map_err(|_| refused("xattr name contains NUL"))?;
    // SAFETY: `c_path` and `c_name` are NUL-terminated; `value` is readable for `value.len()`.
    let ret = unsafe {
        libc::lsetxattr(c_path.as_ptr(), c_name.as_ptr(), value.as_ptr().cast(), value.len(), 0)
    };
    if ret != 0 {
        return Err(std::io::Error::last_os_error()).with_context(|| {
            format!("lsetxattr {:?} on {}", String::from_utf8_lossy(name), path.display())
        });
    }
    Ok(())
}

#[cfg(all(target_os = "linux", not(madsim)))]
fn system_time_secs(t: SystemTime) -> u64 {
    t.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// Converts a `SystemTime` to XFS v5 `bigtime=1` nanoseconds since `-2^31` (1901-12-13 20:45:52Z).
#[cfg(all(target_os = "linux", not(madsim)))]
fn xfs_bigtime(t: SystemTime) -> u64 {
    const XFS_BIGTIME_EPOCH_OFFSET: u64 = 1u64 << 31;
    let d = t.duration_since(UNIX_EPOCH).unwrap_or(Duration::ZERO);
    d.as_secs()
        .saturating_add(XFS_BIGTIME_EPOCH_OFFSET)
        .saturating_mul(1_000_000_000)
        .saturating_add(u64::from(d.subsec_nanos()))
}

#[cfg(all(target_os = "linux", not(madsim)))]
fn xfs_proto_mode(kind: char, perm: u16) -> String {
    let suid = if perm & 0o4000 != 0 { 'u' } else { '-' };
    let sgid = if perm & 0o2000 != 0 { 'g' } else { '-' };
    format!("{kind}{suid}{sgid}{:03o}", perm & 0o777)
}

#[cfg(all(target_os = "linux", not(madsim)))]
fn xfs_ifmt(kind: &InodeKind) -> u32 {
    match kind {
        InodeKind::Dir(_) => libc::S_IFDIR,
        InodeKind::File(_) => libc::S_IFREG,
        InodeKind::Symlink(_) => libc::S_IFLNK,
        InodeKind::CharDevice { .. } => libc::S_IFCHR,
        InodeKind::BlockDevice { .. } => libc::S_IFBLK,
        InodeKind::Fifo => libc::S_IFIFO,
    }
}

#[cfg(all(target_os = "linux", not(madsim)))]
fn find_tool(name: &str) -> anyhow::Result<PathBuf> {
    if let Some(paths) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&paths) {
            let candidate = dir.join(name);
            if candidate.is_file() {
                return Ok(candidate);
            }
        }
    }
    for dir in ["/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/sbin", "/usr/bin", "/bin"] {
        let candidate = Path::new(dir).join(name);
        if candidate.is_file() {
            return Ok(candidate);
        }
    }
    Err(anyhow::Error::new(Errno::ENOENT)
        .context(format!("required host tool `{name}` not found in PATH or /usr/sbin:/sbin")))
}

/// Returns the `-m` option argument for `mkfs.xfs`: `"reflink=0,metadir=0"` when `mkfs.xfs`
/// supports `metadir=0` (preventing newer xfsprogs from enabling the experimental metadata
/// directory tree feature), otherwise `"reflink=0"`.
/// Filters non-fatal `libedit`/`libtinfo` termcap fallback notices from `xfs_db` stderr while
/// preserving every genuine `xfs_db` error line (board 15658).
#[cfg(any(all(target_os = "linux", not(madsim)), test))]
fn unexpected_xfs_db_stderr(err_text: &str) -> Vec<&str> {
    err_text
        .lines()
        .map(str::trim)
        .filter(|line| {
            !line.is_empty()
                && *line != "Cannot read termcap database;"
                && *line != "using dumb terminal settings."
        })
        .collect()
}

/// Runs `xfs_db -x <image_path>` reading batched commands from `cmds_file`, using `TERM=dumb` and
/// ignoring only `libedit`'s benign missing-termcap notice on exit 0 (board 15658).
#[cfg(all(target_os = "linux", not(madsim)))]
fn run_xfs_db_script(
    xfs_db: &Path,
    image_path: &Path,
    cmds_file: File,
    extra_env: &[(&str, &str)],
) -> anyhow::Result<()> {
    use std::process::{Command, Stdio};
    let mut cmd = Command::new(xfs_db);
    cmd.arg("-x")
        .arg(image_path)
        .env("TERM", "dumb")
        .stdin(Stdio::from(cmds_file))
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    for &(k, v) in extra_env {
        cmd.env(k, v);
    }
    let output = cmd.output().with_context(|| format!("running {}", xfs_db.display()))?;
    let err_text = String::from_utf8_lossy(&output.stderr);
    let unexpected = unexpected_xfs_db_stderr(&err_text);
    if !output.status.success() || !unexpected.is_empty() {
        let detail =
            if unexpected.is_empty() { err_text.trim().to_owned() } else { unexpected.join("; ") };
        bail!("xfs_db failed ({}): {}", output.status, detail);
    }
    Ok(())
}

#[cfg(all(target_os = "linux", not(madsim)))]
fn xfs_mkfs_m_flag(mkfs_xfs: &Path) -> &'static str {
    use std::sync::{Mutex, OnceLock};

    static CACHE: OnceLock<Mutex<HashMap<PathBuf, &'static str>>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Some(&cached) =
        cache.lock().unwrap_or_else(std::sync::PoisonError::into_inner).get(mkfs_xfs)
    {
        return cached;
    }
    let supported = std::process::Command::new(mkfs_xfs)
        .args(["-m", "reflink=0,metadir=0"])
        .output()
        .is_ok_and(|out| {
            let stderr = String::from_utf8_lossy(&out.stderr);
            !stderr.contains("unknown option")
                && (stderr.contains("metadir=0|1") || stderr.contains("No device name specified"))
        });
    let flag = if supported { "reflink=0,metadir=0" } else { "reflink=0" };
    cache
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert(mkfs_xfs.to_path_buf(), flag);
    flag
}

#[cfg(all(target_os = "linux", not(madsim)))]
fn is_enospc_message(stderr: &str) -> bool {
    let lower = stderr.to_ascii_lowercase();
    lower.contains("no space left")
        || lower.contains("could not allocate block")
        || lower.contains("could not allocate inode")
        || lower.contains("ext2_et_block_alloc_fail")
        || lower.contains("ext2_et_inode_alloc_fail")
        || lower.contains("not enough space")
}

#[cfg(all(target_os = "linux", not(madsim)))]
fn debugfs_quote_path(path: &str) -> anyhow::Result<String> {
    if path.bytes().any(|b| matches!(b, b'\0' | b'\n' | b'\r' | b'"' | b'\\')) {
        return Err(anyhow::Error::new(Errno::ENOTSUP).context(format!(
            "ext4 debugfs metadata fixup does not support quotes, backslashes, or newlines in \
             path {path:?}"
        )));
    }
    Ok(format!("\"{path}\""))
}

#[cfg(all(target_os = "linux", not(madsim)))]
fn debugfs_quote_token(token: &str) -> anyhow::Result<String> {
    super::validate_xattr_name(token)?;
    if token.starts_with('-')
        || token
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control() || b == b'"' || b == b'\\')
    {
        return Err(refused(format!("invalid xattr name {token:?}")));
    }
    // Wrap in double quotes so `debugfs`'s libss parser never splits commands on `;` or `#`
    // inside a valid Linux xattr name (board 15306).
    Ok(format!("\"{token}\""))
}

#[cfg(all(target_os = "linux", not(madsim)))]
fn write_zeros(out: &mut impl Write, mut count: u64, buf: &mut [u8]) -> anyhow::Result<()> {
    buf.fill(0);
    while count > 0 {
        let want = (count as usize).min(buf.len());
        out.write_all(&buf[..want])?;
        count -= want as u64;
    }
    Ok(())
}

/// Formats one POSIX PAX record: `<len> <key>=<value>\n`.
#[cfg(all(target_os = "linux", not(madsim)))]
fn encode_pax_record(key: &str, value: &[u8], out: &mut Vec<u8>) {
    let body_len = key.len() + 1 + value.len() + 1;
    let mut total = body_len + 2;
    loop {
        let prefix = format!("{total} ");
        if prefix.len() + body_len == total {
            out.extend_from_slice(prefix.as_bytes());
            out.extend_from_slice(key.as_bytes());
            out.push(b'=');
            out.extend_from_slice(value);
            out.push(b'\n');
            return;
        }
        total = prefix.len() + body_len;
    }
}

/// Writes an optional PAX extended header followed by the 512-byte ustar header for one entry.
#[cfg(all(target_os = "linux", not(madsim)))]
#[allow(clippy::too_many_arguments)]
fn write_tar_member_header(
    out: &mut impl Write,
    path: &[u8],
    entry_type: tar::EntryType,
    perm: u16,
    uid: u32,
    gid: u32,
    mtime_secs: u64,
    size: u64,
    link_name: Option<&[u8]>,
    device: Option<(u32, u32)>,
    extra_pax: &[(&str, &[u8])],
) -> anyhow::Result<()> {
    let mut pax = Vec::new();
    let mut header = tar::Header::new_ustar();
    header.set_entry_type(entry_type);
    header.set_mode(u32::from(perm));

    // Path: use PAX if > 99 bytes or if set_path fails.
    let path_str_fits = path.len() <= 99 && !path.contains(&0);
    if path_str_fits {
        header.as_ustar_mut().expect("ustar").name[..path.len()].copy_from_slice(path);
    } else {
        encode_pax_record("path", path, &mut pax);
        let fallback = b"pax_long_path";
        header.as_ustar_mut().expect("ustar").name[..fallback.len()].copy_from_slice(fallback);
    }

    if let Some(link) = link_name {
        if link.len() <= 99 && !link.contains(&0) {
            header.as_ustar_mut().expect("ustar").linkname[..link.len()].copy_from_slice(link);
        } else {
            encode_pax_record("linkpath", link, &mut pax);
            let fallback = b"pax_long_link";
            header.as_ustar_mut().expect("ustar").linkname[..fallback.len()]
                .copy_from_slice(fallback);
        }
    }

    if u64::from(uid) <= 0o7_777_777 {
        header.set_uid(u64::from(uid));
    } else {
        header.set_uid(0);
        encode_pax_record("uid", uid.to_string().as_bytes(), &mut pax);
    }
    if u64::from(gid) <= 0o7_777_777 {
        header.set_gid(u64::from(gid));
    } else {
        header.set_gid(0);
        encode_pax_record("gid", gid.to_string().as_bytes(), &mut pax);
    }

    if size <= 0o77_777_777_777 {
        header.set_size(size);
    } else {
        header.set_size(0);
        encode_pax_record("size", size.to_string().as_bytes(), &mut pax);
    }

    if mtime_secs <= 0o77_777_777_777 {
        header.set_mtime(mtime_secs);
    } else {
        header.set_mtime(0);
        encode_pax_record("mtime", mtime_secs.to_string().as_bytes(), &mut pax);
    }

    if let Some((major, minor)) = device {
        header.set_device_major(major)?;
        header.set_device_minor(minor)?;
    }

    for &(k, v) in extra_pax {
        encode_pax_record(k, v, &mut pax);
    }

    if !pax.is_empty() {
        let mut pax_header = tar::Header::new_ustar();
        pax_header.set_entry_type(tar::EntryType::XHeader);
        let name = b"PaxHeaders/entry";
        pax_header.as_ustar_mut().expect("ustar").name[..name.len()].copy_from_slice(name);
        pax_header.set_mode(0o644);
        pax_header.set_uid(0);
        pax_header.set_gid(0);
        pax_header.set_mtime(0);
        pax_header.set_size(pax.len() as u64);
        pax_header.set_cksum();
        out.write_all(pax_header.as_bytes())?;
        out.write_all(&pax)?;
        let pad = super::tar_padding(pax.len() as u64) as usize;
        if pad > 0 {
            const ZEROS: [u8; 512] = [0u8; 512];
            out.write_all(&ZEROS[..pad])?;
        }
    }

    header.set_cksum();
    out.write_all(header.as_bytes())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::import::testing::{Entry, Kind, MTIME, layer, opaque, whiteout};

    #[test]
    fn disk_size_validation_enforces_alignment_and_minimums() {
        assert_eq!(validate_disk_size(0, DiskFs::Ext4).unwrap_err().errno(), Some(Errno::EINVAL));
        assert_eq!(
            validate_disk_size(MIN_EXT4_BYTES + 1, DiskFs::Ext4).unwrap_err().errno(),
            Some(Errno::EINVAL)
        );
        assert_eq!(
            validate_disk_size(MIN_EXT4_BYTES - 4096, DiskFs::Ext4).unwrap_err().errno(),
            Some(Errno::EINVAL)
        );
        validate_disk_size(MIN_EXT4_BYTES, DiskFs::Ext4).unwrap();

        assert_eq!(
            validate_disk_size(MIN_EXT4_BYTES, DiskFs::Xfs).unwrap_err().errno(),
            Some(Errno::EINVAL)
        );
        validate_disk_size(MIN_XFS_BYTES, DiskFs::Xfs).unwrap();
    }

    #[test]
    fn fs_tree_applies_whiteouts_in_any_order_and_tracks_hardlinks() {
        let lower = &[("user.lower", b"1".as_slice())];
        let base = layer(&[
            Entry::new("x", Kind::File(b"lower x")),
            Entry::new("d/sub/old", Kind::File(b"old")),
            Entry::new("d/gone", Kind::File(b"gone")),
            Entry::new("d/again", Kind::Dir).perm(0o700).xattrs(lower),
            Entry::new("d/again/old", Kind::File(b"old")),
            Entry::new("keep/target", Kind::File(b"shared")).owner(1000, 100),
            Entry::new("keep/hard", Kind::HardLink("keep/target")),
        ])
        .unwrap();
        let wh_x = whiteout("x");
        let op_d = opaque("d");
        let upper_entries = [
            Entry::new("x", Kind::File(b"upper x")),
            Entry::new("d/sub/new", Kind::File(b"new")),
            Entry::new("d/again", Kind::Dir).perm(0o711).mtime(MTIME + 3),
            Entry::new("d/again/new", Kind::File(b"new")),
            Entry::new(&wh_x, Kind::File(b"")),
            Entry::new(&op_d, Kind::File(b"")),
        ];
        let upper = layer(&upper_entries).unwrap();

        let mut imp = DiskImporter::new(16 << 20, DiskFs::Ext4).unwrap();
        imp.apply_layer(base.as_slice()).unwrap();
        imp.apply_layer(upper.as_slice()).unwrap();

        // Whiteout after upper entry kept upper entry.
        assert!(imp.find_inode(b"x").is_some());
        assert!(imp.find_inode(b"d/gone").is_none());
        assert!(imp.find_inode(b"d/sub/old").is_none());
        assert!(imp.find_inode(b"d/sub/new").is_some());
        assert!(imp.find_inode(b"d/again/old").is_none());
        assert!(imp.find_inode(b"d/again/new").is_some());
        let again = imp.inodes.get(&imp.find_inode(b"d/again").unwrap()).unwrap();
        assert_eq!(again.perm, 0o711);
        assert!(again.xattrs.is_empty(), "lower xattrs on kept dir must be cleared");

        // Hardlink shares inode and nlink == 2.
        let t_ino = imp.find_inode(b"keep/target").unwrap();
        let h_ino = imp.find_inode(b"keep/hard").unwrap();
        assert_eq!(t_ino, h_ino);
        assert_eq!(imp.inodes.get(&t_ino).unwrap().nlink, 2);
    }

    #[test]
    fn fs_tree_refuses_hostile_tar_inputs_at_boundary() {
        // Hard link to directory refused with EINVAL.
        let dir_hl =
            layer(&[Entry::new("dir", Kind::Dir), Entry::new("dir_link", Kind::HardLink("dir"))])
                .unwrap();
        let mut imp = DiskImporter::new(16 << 20, DiskFs::Ext4).unwrap();
        let err = imp.apply_layer(dir_hl.as_slice()).unwrap_err();
        assert_eq!(err.errno(), Some(Errno::EINVAL), "{err:#}");

        // Component longer than NAME_MAX (255) refused with EINVAL.
        let long_name = "a".repeat(256);
        let long_layer = layer(&[Entry::new(&long_name, Kind::File(b"x"))]).unwrap();
        let mut imp = DiskImporter::new(16 << 20, DiskFs::Ext4).unwrap();
        let err = imp.apply_layer(long_layer.as_slice()).unwrap_err();
        assert_eq!(err.errno(), Some(Errno::EINVAL), "{err:#}");

        // Tar bomb exceeding spill limit refused with ENOSPC before mkfs runs.
        let mut imp = DiskImporter::new(MIN_EXT4_BYTES, DiskFs::Ext4).unwrap();
        imp.max_spill_bytes = 8192;
        let big = vec![0x5au8; 16384];
        let bomb = layer(&[Entry::new("bomb", Kind::File(&big))]).unwrap();
        let err = imp.apply_layer(bomb.as_slice()).unwrap_err();
        assert_eq!(err.errno(), Some(Errno::ENOSPC), "{err:#}");
    }

    #[cfg(all(target_os = "linux", not(madsim)))]
    #[test]
    fn xfs_refuses_unsupported_features_explicitly_with_enotsup() {
        let dir = tempfile::tempdir().unwrap();
        // Unprivileged protofile fallback refuses hardlinks with ENOTSUP.
        let hl =
            layer(&[Entry::new("a", Kind::File(b"hello")), Entry::new("b", Kind::HardLink("a"))])
                .unwrap();
        let mut imp = DiskImporter::new(MIN_XFS_BYTES, DiskFs::Xfs).unwrap();
        imp.apply_layer(hl.as_slice()).unwrap();
        let err = Error::new(imp.materialize_xfs_proto(&dir.path().join("hl.img")).unwrap_err());
        assert_eq!(err.errno(), Some(Errno::ENOTSUP), "{err:#}");

        // Unprivileged protofile fallback refuses security.capability xattr with ENOTSUP.
        let cap = layer(&[Entry::new("bin/ping", Kind::File(b"p"))
            .xattrs(&[("security.capability", &[1, 0, 0, 2])])])
        .unwrap();
        let mut imp = DiskImporter::new(MIN_XFS_BYTES, DiskFs::Xfs).unwrap();
        imp.apply_layer(cap.as_slice()).unwrap();
        let err = Error::new(imp.materialize_xfs_proto(&dir.path().join("cap.img")).unwrap_err());
        assert_eq!(err.errno(), Some(Errno::ENOTSUP), "{err:#}");

        // Board 15621 / hotbed review 404 #2464: unprivileged protofile fallback refuses '$'
        // (mkfs.xfs EOD sentinel), leading ':' (protofile comment introducer), and characters
        // ambiguous to `xfs_db path` (`"`, `'`, `\`, `#`) upfront with ENOTSUP.
        for bad_path in ["$", "sub/$", ":comment", "sub/:comment", "a\"b", "a'b", "a\\b", "a#b"] {
            let tar = layer(&[Entry::new(bad_path, Kind::File(b"x"))]).unwrap();
            let mut imp = DiskImporter::new(MIN_XFS_BYTES, DiskFs::Xfs).unwrap();
            imp.apply_layer(tar.as_slice()).unwrap();
            let err =
                Error::new(imp.materialize_xfs_proto(&dir.path().join("bad.img")).unwrap_err());
            assert_eq!(err.errno(), Some(Errno::ENOTSUP), "path {bad_path:?}: {err:#}");
        }
        // Symlink target starting with ':' (protofile comment introducer) is also refused.
        let sym_tar = layer(&[Entry::new("link", Kind::Symlink(":target"))]).unwrap();
        let mut imp = DiskImporter::new(MIN_XFS_BYTES, DiskFs::Xfs).unwrap();
        imp.apply_layer(sym_tar.as_slice()).unwrap();
        let sym_err =
            Error::new(imp.materialize_xfs_proto(&dir.path().join("sym.img")).unwrap_err());
        assert_eq!(sym_err.errno(), Some(Errno::ENOTSUP), "colon symlink: {sym_err:#}");
    }

    /// Boards 15614 & 15621 (hotbed review 404 #2461, #2469): importing from a FIFO (or a HostFile
    /// swapped to a FIFO between walk and materialization) must fail immediately with `EINVAL`
    /// without blocking on `open(2)`. Runs under a 5-second watchdog so any regression fails fast.
    #[cfg(all(unix, not(madsim)))]
    #[test]
    fn import_paths_reject_fifo_immediately_without_blocking() {
        let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
        let worker = std::thread::spawn(move || {
            let dir = tempfile::tempdir().unwrap();
            let fifo = dir.path().join("evil.fifo");
            let c_fifo = std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes()).unwrap();
            // SAFETY: `c_fifo` is a valid NUL-terminated path string.
            assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) }, 0, "mkfifo failed");

            // 1. Direct `open_regular_file` rejects FIFO immediately.
            for nofollow in [false, true] {
                let err =
                    Error::new(crate::import::open_regular_file(&fifo, nofollow).unwrap_err());
                assert_eq!(err.errno(), Some(Errno::EINVAL), "nofollow={nofollow}: {err:#}");
            }

            // 2. `import_memory_keeping_on` rejects a FIFO immediately with `EINVAL`.
            let host = cladefs_core::Host::new();
            let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
            let mem_err = rt
                .block_on(crate::import::import_memory_keeping_on(
                    &host,
                    &dir.path().join("mem-cell"),
                    &fifo,
                    1,
                    false,
                    true,
                    local_cell::upload::Options::default(),
                ))
                .unwrap_err();
            assert_eq!(mem_err.errno(), Some(Errno::EINVAL), "import_memory on FIFO: {mem_err:#}");

            // 3. `DiskImporter::apply_path` and its TOCTOU-protected `apply_layer_file` path both
            //    reject a FIFO immediately with `EINVAL`.
            let mut imp = DiskImporter::new(MIN_EXT4_BYTES, DiskFs::Ext4).unwrap();
            let src_err = imp.apply_path(&fifo, None).unwrap_err();
            assert_eq!(src_err.errno(), Some(Errno::EINVAL), "apply_path on FIFO: {src_err:#}");
            let layer_err = imp.apply_layer_file(&fifo).unwrap_err();
            assert_eq!(
                layer_err.errno(),
                Some(Errno::EINVAL),
                "apply_layer_file on FIFO: {layer_err:#}"
            );

            // 4. Raw disk import (`import_disk_keeping_on` with `DiskFs::Raw`) and direct
            //    `stream_sparse_image_to_block_device` reject a FIFO immediately with `EINVAL`.
            let raw_err = rt
                .block_on(import_disk_keeping_on(
                    &host,
                    &dir.path().join("raw-cell"),
                    (MIN_EXT4_BYTES, 1),
                    (&fifo, None),
                    DiskImportOptions { fs: DiskFs::Raw, make_version: false, ephemeral: true },
                    local_cell::upload::Options::default(),
                ))
                .unwrap_err();
            assert_eq!(
                raw_err.errno(),
                Some(Errno::EINVAL),
                "import_raw_disk on FIFO: {raw_err:#}"
            );

            let raw_cell_dir = dir.path().join("raw-stream-cell");
            let keeping = local_cell::upload::Options::default();
            rt.block_on(cladefs_core::OpenCell::create_ephemeral_closed_on(
                &host,
                &raw_cell_dir,
                MIN_EXT4_BYTES,
                1,
                bucket_cell::cell::Kind::Disk,
                &keeping,
            ))
            .unwrap();
            let raw_cell = std::sync::Arc::new(
                rt.block_on(cladefs_core::OpenCell::open_with(
                    &raw_cell_dir,
                    cladefs_core::Opening::here_on(host.clone()).unwrap(),
                ))
                .unwrap(),
            );
            let dev = crate::storage::OpenCellDevice::new(std::sync::Arc::clone(&raw_cell), None)
                .unwrap();
            let stream_err = Error::new(
                stream_sparse_image_to_block_device(
                    &fifo,
                    MIN_EXT4_BYTES,
                    storage_device::DeviceHolder::new(dev),
                )
                .unwrap_err(),
            );
            assert_eq!(
                stream_err.errno(),
                Some(Errno::EINVAL),
                "stream_sparse_image_to_block_device on FIFO: {stream_err:#}"
            );
            rt.block_on(cladefs_core::open_cell::release(raw_cell));

            // 5. TOCTOU `FileData::HostFile` swapped to a FIFO after directory walk fails
            //    immediately with `EINVAL` in both Linux tar and sparse materializers (board
            //    15621, hotbed review 404 #2461).
            #[cfg(target_os = "linux")]
            {
                let host_dir = dir.path().join("host-dir");
                std::fs::create_dir(&host_dir).unwrap();
                let swapped = host_dir.join("swapped");
                std::fs::write(&swapped, b"hello").unwrap();
                let mut imp = DiskImporter::new(MIN_EXT4_BYTES, DiskFs::Ext4).unwrap();
                imp.apply_host_dir(&host_dir).unwrap();
                std::fs::remove_file(&swapped).unwrap();
                let c_swapped =
                    std::ffi::CString::new(swapped.as_os_str().as_encoded_bytes()).unwrap();
                // SAFETY: `c_swapped` is a valid NUL-terminated path string.
                let made = unsafe { libc::mkfifo(c_swapped.as_ptr(), 0o600) };
                assert_eq!(made, 0, "mkfifo swapped failed");

                let mut tar_out = Vec::new();
                let mut io_buf = vec![0u8; 4096];
                let tar_err = Error::new(
                    imp.write_file_data_to_tar(
                        &FileData::HostFile { path: swapped.clone(), size: 5 },
                        &mut tar_out,
                        &mut io_buf,
                    )
                    .unwrap_err(),
                );
                assert_eq!(
                    tar_err.errno(),
                    Some(Errno::EINVAL),
                    "HostFile tar on FIFO: {tar_err:#}"
                );

                let mut dst = File::create(dir.path().join("sparse.out")).unwrap();
                let sparse_err = Error::new(
                    imp.write_sparse_file_data(
                        &FileData::HostFile { path: swapped, size: 5 },
                        &mut dst,
                        &mut io_buf,
                        "swapped",
                    )
                    .unwrap_err(),
                );
                assert_eq!(
                    sparse_err.errno(),
                    Some(Errno::EINVAL),
                    "HostFile sparse on FIFO: {sparse_err:#}"
                );
            }
            let _ = done_tx.send(());
        });
        done_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("FIFO import check blocked past 5s deadline");
        worker.join().unwrap();
    }

    /// Board 15833: `import_disk_keeping_on` must size the underlying `OpenCell` capacity with
    /// CoW/B-tree headroom (`disk_cell_capacity(disk_size)`) above `disk_size` so writing and
    /// overwriting 100% of the virtual block device never triggers `LocalCell` `ENOSPC`.
    #[cfg(not(madsim))]
    #[test]
    fn imported_disk_cell_has_cow_headroom_for_full_disk_overwrite() {
        let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let host = cladefs_core::Host::new();
        let disk_size: u64 = 8 << 20;
        let raw_img = dir.path().join("raw.img");
        {
            let f = File::create(&raw_img).unwrap();
            f.set_len(disk_size).unwrap();
        }
        let cell_dir = dir.path().join("disk-cell");
        rt.block_on(import_disk_keeping_on(
            &host,
            &cell_dir,
            (disk_size, 1),
            (&raw_img, None),
            DiskImportOptions { fs: DiskFs::Raw, make_version: false, ephemeral: true },
            local_cell::upload::Options::default(),
        ))
        .unwrap();

        let cell = std::sync::Arc::new(
            rt.block_on(cladefs_core::OpenCell::open_with(
                &cell_dir,
                cladefs_core::Opening::here_on(host.clone()).unwrap(),
            ))
            .unwrap(),
        );
        assert_eq!(
            cell.info().unwrap().capacity,
            cladefs_core::memory::disk_cell_capacity(disk_size),
            "imported disk cell must carry CoW/B-tree headroom above disk_size"
        );
        let dev = crate::storage::OpenCellDevice::new(std::sync::Arc::clone(&cell), None).unwrap();
        let blocks = block_device::BlockDevice::open(
            storage_device::DeviceHolder::new(dev),
            block_device::Options { max_extent_blocks: DISK_MAX_EXTENT_BLOCKS },
        )
        .unwrap();
        // Match F_DISK's production compaction threshold (`sparse_denom = 8`, board 15418,
        // review 473 #2978) where extents remain uncompacted while >= 1/8 live.
        blocks.set_sparse_denom(8);
        assert_eq!(blocks.size().unwrap(), disk_size);
        // Fill 100% of the virtual block device in 2 MiB extents and flush, then perform repeated
        // shrinking 3/4 partial overwrites of each extent so every round leaves 25% (>= 1/8) of
        // the prior round's extent live simultaneously under `sparse_denom = 8` (board 15833,
        // review 473 #2978), followed by a full overwrite: all extents + metadata must fit without
        // ENOSPC.
        let extent_bytes: u64 = 2 << 20;
        let full_chunk = vec![0xA5u8; extent_bytes as usize];
        for off in (0..disk_size).step_by(extent_bytes as usize) {
            blocks.write(off, &full_chunk).unwrap();
        }
        blocks.flush().unwrap();
        let mut span = extent_bytes;
        for round in 1u8..=4 {
            span = ((span * 3 / 4) & !4095).max(4096);
            let pat = vec![0x10u8.wrapping_add(round); span as usize];
            for off in (0..disk_size).step_by(extent_bytes as usize) {
                blocks.write(off, &pat).unwrap();
            }
            blocks.flush().unwrap();
        }
        let chunk2 = vec![0x5Au8; 1 << 20];
        for off in (0..disk_size).step_by(1 << 20) {
            blocks.write(off, &chunk2).unwrap();
        }
        blocks.flush().unwrap();
        drop(blocks);
        rt.block_on(cladefs_core::open_cell::release(cell));
    }

    /// Extracts a `BlockDevice` cell's contents into a sparse file so `e2fsck`/`xfs_repair`/
    /// `debugfs`/`xfs_db` can inspect what was actually committed to the cell.
    #[cfg(all(target_os = "linux", not(madsim)))]
    fn dump_block_device_to_file(
        rt: &tokio::runtime::Runtime,
        cell_dir: &Path,
        out_path: &Path,
    ) -> (u64, u64, Vec<storage_device::ExtentId>) {
        let cell =
            std::sync::Arc::new(rt.block_on(cladefs_core::OpenCell::open(cell_dir)).unwrap());
        let info = cell.info().unwrap();
        let held_bytes = info.used;
        assert_eq!(
            cell.kind(),
            Some(bucket_cell::cell::Kind::Disk),
            "imported disk cell must have Kind::Disk"
        );
        let device = crate::storage::OpenCellDevice::new(cell, None).unwrap();
        let blocks = block_device::BlockDevice::open(
            storage_device::DeviceHolder::new(device),
            block_device::Options { max_extent_blocks: DISK_MAX_EXTENT_BLOCKS },
        )
        .unwrap();
        let size = blocks.size().unwrap();
        let extents = blocks.extents().unwrap();
        let out = File::options().write(true).create(true).truncate(true).open(out_path).unwrap();
        out.set_len(size).unwrap();
        let mut buf = vec![0u8; 4 << 20];
        let mut offset = 0u64;
        while offset < size {
            let len = ((size - offset) as usize).min(buf.len());
            let read = blocks.read(offset, &mut buf[..len]).unwrap();
            assert_eq!(read, len);
            for (at, run) in runs_of_zeros(&buf[..len], 4096) {
                if let PageRun::Data(bytes) = run {
                    out.write_all_at(bytes, offset + at as u64).unwrap();
                }
            }
            offset += len as u64;
        }
        blocks.close().unwrap();
        (size, held_bytes, extents)
    }

    #[cfg(all(target_os = "linux", not(madsim)))]
    #[test]
    fn ext4_oci_and_host_dir_import_into_sparse_block_device_cell() {
        use crate::import::testing::{gzip, oci_layout};
        use std::process::Command;

        let dir = tempfile::tempdir().unwrap();
        let capability = [1u8, 0, 0, 2, 0, 0x20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let holey = [&b"before"[..], &[0u8; 1 << 20], b"after"].concat();
        let long_sym = "a".repeat(300);
        let lower = layer(&[
            Entry::new("etc", Kind::Dir).mtime(MTIME + 1),
            Entry::new("etc/passwd", Kind::File(b"root:x:0:0::/root:/bin/sh\n")).mtime(MTIME + 2),
            Entry::new("etc/motd", Kind::File(b"lower\n")),
            Entry::new("tmp", Kind::Dir).perm(0o1777).mtime(MTIME),
            Entry::new("usr/bin/sudo", Kind::File(b"#!/bin/false\n")).perm(0o4755).mtime(MTIME),
            Entry::new("bin/ping", Kind::File(b"ping"))
                .perm(0o755)
                .mtime(MTIME)
                .xattrs(&[("security.capability", &capability), ("user.origin", b"lower")]),
            Entry::new("home/user/notes", Kind::File(b"mine\n"))
                .perm(0o600)
                .owner(1000, 100)
                .mtime(MTIME),
            Entry::new("home/user/hard", Kind::HardLink("home/user/notes")),
            Entry::new("home/user/link", Kind::Symlink("notes")).owner(1000, 100).mtime(MTIME),
            Entry::new("home/user/longlink", Kind::Symlink(&long_sym))
                .owner(1000, 100)
                .mtime(MTIME),
            Entry::new("dev/null", Kind::CharDevice(1, 3)).perm(0o666),
            Entry::new("dev/sda1", Kind::BlockDevice(8, 1)).perm(0o660).owner(0, 6),
            Entry::new("run/fifo", Kind::Fifo).perm(0o620),
            Entry::new("data/holey", Kind::File(&holey)).mtime(MTIME),
            Entry::new("gone", Kind::File(b"removed")),
            Entry::new("cache/stale", Kind::File(b"stale")),
        ])
        .unwrap();
        let upper = layer(&[
            Entry::new(&whiteout("gone"), Kind::File(b"")),
            Entry::new(&opaque("cache"), Kind::File(b"")),
            Entry::new("cache/fresh", Kind::File(b"fresh\n")).mtime(MTIME),
            Entry::new("etc/motd", Kind::File(b"upper\n")).owner(1, 2).mtime(MTIME + 3),
        ])
        .unwrap();
        let layout = dir.path().join("oci");
        oci_layout(&layout, "disk/test:1", &[gzip(&lower).unwrap(), upper]).unwrap();

        let disk_size = 64 << 20;
        let cell_dir = dir.path().join("ext4-cell");
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let (_, ver) = rt
            .block_on(import_disk(
                &cell_dir,
                disk_size,
                &layout,
                Some("disk/test:1"),
                DiskImportOptions { fs: DiskFs::Ext4, make_version: true, ephemeral: false },
            ))
            .unwrap();
        assert!(ver.is_some(), "make_version should return a version");

        let dumped = dir.path().join("ext4-dumped.img");
        let (size, held_bytes, extents) = dump_block_device_to_file(&rt, &cell_dir, &dumped);
        assert_eq!(size, disk_size);
        assert!(
            held_bytes < 8 << 20,
            "64 MiB ext4 with small rootfs should be sparse in BlockDevice, held {held_bytes}"
        );
        assert!(!extents.is_empty());

        // Check every extent fits within DISK_MAX_EXTENT_BLOCKS (512 * 4 KiB = 2 MiB + owners < 4 MiB)
        // and stays packed in segments rather than own-extent files.
        let cell = rt.block_on(cladefs_core::OpenCell::open(&cell_dir)).unwrap();
        for ext in &extents {
            let Some((len, is_own)) = cell.stored_extent(*ext).unwrap() else {
                panic!("extent {ext:?} missing from stored_extent");
            };
            let max_bytes = u64::from(DISK_MAX_EXTENT_BLOCKS) * 4096 + (1 << 20);
            assert!(
                len <= max_bytes,
                "extent {ext:?} len {len} exceeds max_extent_blocks budget {max_bytes}",
            );
            assert!(!is_own, "extent {ext:?} spilled into own-extent file (len={len})");
        }
        drop(cell);

        let e2fsck = find_tool("e2fsck").unwrap();
        let out = Command::new(&e2fsck).args(["-f", "-n"]).arg(&dumped).output().unwrap();
        assert!(
            out.status.success(),
            "e2fsck -fn failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );

        let debugfs = find_tool("debugfs").unwrap();
        let ea =
            Command::new(&debugfs).args(["-R", "ea_list /bin/ping"]).arg(&dumped).output().unwrap();
        let ea_out = String::from_utf8_lossy(&ea.stdout);
        assert!(ea_out.contains("security.capability"), "missing security.capability: {ea_out}");
        assert!(ea_out.contains("user.origin"), "missing user.origin: {ea_out}");

        // Also test plain host-directory import into an ext4 BlockDevice cell.
        let host_dir = dir.path().join("host-rootfs");
        std::fs::create_dir_all(host_dir.join("sub")).unwrap();
        std::fs::write(host_dir.join("sub/file.txt"), b"from host dir\n").unwrap();
        std::fs::hard_link(host_dir.join("sub/file.txt"), host_dir.join("sub/hard.txt")).unwrap();
        std::os::unix::fs::symlink("file.txt", host_dir.join("sub/sym.txt")).unwrap();
        set_host_xattr(&host_dir.join("sub/file.txt"), b"user.fromhost", b"yes").unwrap();

        let host_cell = dir.path().join("host-ext4-cell");
        rt.block_on(import_disk(
            &host_cell,
            16 << 20,
            &host_dir,
            None,
            DiskImportOptions::new(DiskFs::Ext4),
        ))
        .unwrap();
        let dumped_host = dir.path().join("host-ext4.img");
        let (hsize, hheld, _) = dump_block_device_to_file(&rt, &host_cell, &dumped_host);
        assert_eq!(hsize, 16 << 20);
        assert!(hheld < 4 << 20, "16 MiB host-dir ext4 should be sparse, held {hheld}");
        let out = Command::new(&e2fsck).args(["-f", "-n"]).arg(&dumped_host).output().unwrap();
        assert!(
            out.status.success(),
            "host-dir e2fsck -fn failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let ea = Command::new(&debugfs)
            .args(["-R", "ea_list /sub/file.txt"])
            .arg(&dumped_host)
            .output()
            .unwrap();
        assert!(
            String::from_utf8_lossy(&ea.stdout).contains("user.fromhost"),
            "host-dir xattr missing: {}",
            String::from_utf8_lossy(&ea.stdout)
        );
    }

    #[cfg(all(target_os = "linux", not(madsim)))]
    #[test]
    fn xfs_oci_and_host_dir_import_into_sparse_block_device_cell() {
        use crate::import::testing::{gzip, oci_layout};
        use std::process::Command;

        let dir = tempfile::tempdir().unwrap();
        let holey = [&b"before"[..], &[0u8; 1 << 20], b"after"].concat();
        let lower = layer(&[
            Entry::new("etc", Kind::Dir).mtime(MTIME + 1),
            Entry::new("etc/passwd", Kind::File(b"root:x:0:0::/root:/bin/sh\n")).mtime(MTIME + 2),
            Entry::new("tmp", Kind::Dir).perm(0o1777).mtime(MTIME),
            Entry::new("usr/bin/sudo", Kind::File(b"#!/bin/false\n")).perm(0o4755).mtime(MTIME),
            Entry::new("bin/ping", Kind::File(b"ping"))
                .perm(0o755)
                .mtime(MTIME)
                .xattrs(&[("user.origin", b"lower")]),
            Entry::new("home/user/link", Kind::Symlink("notes")).owner(1000, 100).mtime(MTIME),
            Entry::new("dev/null", Kind::CharDevice(1, 3)).perm(0o666),
            Entry::new("data/holey", Kind::File(&holey)).mtime(MTIME),
            Entry::new("gone", Kind::File(b"gone")),
        ])
        .unwrap();
        let upper = layer(&[
            Entry::new(&whiteout("gone"), Kind::File(b"")),
            Entry::new("etc/motd", Kind::File(b"xfs-upper\n")).owner(1, 2).mtime(MTIME + 3),
        ])
        .unwrap();
        let layout = dir.path().join("oci");
        oci_layout(&layout, "disk/xfs:1", &[gzip(&lower).unwrap(), upper]).unwrap();

        let disk_size = 320 << 20;
        let cell_dir = dir.path().join("xfs-cell");
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(import_disk(
            &cell_dir,
            disk_size,
            &layout,
            Some("disk/xfs:1"),
            DiskImportOptions::new(DiskFs::Xfs),
        ))
        .unwrap();

        let dumped = dir.path().join("xfs-dumped.img");
        let (size, held_bytes, _) = dump_block_device_to_file(&rt, &cell_dir, &dumped);
        assert_eq!(size, disk_size);
        assert!(
            held_bytes < 16 << 20,
            "320 MiB XFS with small rootfs should be sparse in BlockDevice, held {held_bytes}"
        );

        let xfs_repair = find_tool("xfs_repair").unwrap();
        let out = Command::new(&xfs_repair).args(["-n"]).arg(&dumped).output().unwrap();
        assert!(
            out.status.success(),
            "xfs_repair -n failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );

        // Verify sticky bit on /tmp and mtime on /etc/passwd survived XFS protofile + xfs_db.
        let xfs_db = find_tool("xfs_db").unwrap();
        let tmp_mode = Command::new(&xfs_db)
            .args(["-r", "-c", "path /tmp", "-c", "print core.mode"])
            .arg(&dumped)
            .output()
            .unwrap();
        let tmp_mode_out = String::from_utf8_lossy(&tmp_mode.stdout);
        assert!(
            tmp_mode_out.contains("041777"),
            "/tmp sticky bit not preserved in XFS: {tmp_mode_out}"
        );
    }

    #[test]
    fn disk_importer_rejects_oversized_all_zero_tar_file_during_apply_layer() {
        use flate2::Compression;
        use flate2::write::GzEncoder;

        // 128 MiB of zeros compresses to ~130 KiB in gzip, while exceeding both disk_size (4 MiB)
        // and max_spill_bytes (64 MiB).
        let huge_zero_len: u64 = 128 << 20;
        let mut gz = GzEncoder::new(Vec::new(), Compression::fast());
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Regular);
        header.set_size(huge_zero_len);
        header.set_mode(0o644);
        header.set_uid(0);
        header.set_gid(0);
        header.set_mtime(MTIME);
        header.set_path("zeros.bin").unwrap();
        header.set_cksum();
        gz.write_all(header.as_bytes()).unwrap();
        let zeros = vec![0u8; 64 << 10];
        let mut remaining = huge_zero_len;
        while remaining > 0 {
            let step = (remaining as usize).min(zeros.len());
            gz.write_all(&zeros[..step]).unwrap();
            remaining -= step as u64;
        }
        // Standard 1024-byte zero tar trailer.
        gz.write_all(&[0u8; 1024]).unwrap();
        let compressed = gz.finish().unwrap();
        assert!(
            compressed.len() < 1 << 20,
            "expected tiny compressed bomb, got {}",
            compressed.len()
        );

        let mut imp = DiskImporter::new(MIN_EXT4_BYTES, DiskFs::Ext4).unwrap();
        let res = imp.apply_layer(compressed.as_slice());
        assert!(
            res.is_err(),
            "DiskImporter::apply_layer accepted a 128 MiB all-zero tar file for a 4 MiB disk \
             (spill_len={}, max_spill_bytes={})",
            imp.spill_len,
            imp.max_spill_bytes
        );
    }

    #[cfg(all(target_os = "linux", not(madsim)))]
    #[test]
    fn xfs_import_with_many_files_must_not_deadlock_on_xfs_db_pipes() {
        use std::sync::mpsc;
        use std::time::Duration;

        // ~2,500 files produces >200 KiB of xfs_db stdin commands and >200 KiB of xfs_db stdout,
        // exceeding Linux's 64 KiB pipe buffer and deadlocking unless stdout/stderr are drained
        // concurrently while writing stdin.
        let names: Vec<String> = (0..2_500).map(|i| format!("d/f{i:04}")).collect();
        let entries: Vec<Entry<'_>> =
            names.iter().map(|name| Entry::new(name, Kind::File(b"")).mtime(MTIME)).collect();
        let tar = layer(&entries).unwrap();

        let dir = tempfile::tempdir().unwrap();
        let img = dir.path().join("xfs-many.img");
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let res = (|| -> anyhow::Result<()> {
                let mut imp = DiskImporter::new(MIN_XFS_BYTES, DiskFs::Xfs)?;
                imp.apply_layer(tar.as_slice())?;
                imp.write_to_image_file(&img)?;
                Ok(())
            })();
            let _ = tx.send(res);
        });

        let res = rx.recv_timeout(Duration::from_secs(15)).expect(
            "DiskImporter::materialize_xfs deadlocked on xfs_db stdin/stdout pipes for 2,500 files",
        );
        res.expect("XFS import of 2,500 empty files should succeed");
    }

    #[cfg(all(target_os = "linux", not(madsim)))]
    #[test]
    fn ext4_import_must_not_read_host_files_via_debugfs_ea_set_option_injection() {
        use std::process::Command;

        let dir = tempfile::tempdir().unwrap();
        let secret = b"TOP_SECRET_HOST_KMS_KEY_12345\n";
        let secret_path = dir.path().join("host-secret.txt");
        std::fs::write(&secret_path, secret).unwrap();
        let flag = format!("-f{}", secret_path.display());
        let debugfs = find_tool("debugfs").unwrap();

        let mut leaks = Vec::new();

        // Vector 1: untrusted PAX xattr name `-f<host_path>` with value `user.leaked` must be
        // refused at tar ingest / xattr validation.
        let tar_name = layer(&[Entry::new("loot", Kind::File(b"x"))
            .mtime(MTIME)
            .xattrs(&[(&flag, b"user.leaked")])])
        .unwrap();
        let img_name = dir.path().join("ext4-name.img");
        let mut imp = DiskImporter::new(MIN_EXT4_BYTES, DiskFs::Ext4).unwrap();
        let res_name = imp.apply_layer(tar_name.as_slice()).and_then(|()| {
            imp.write_to_image_file(&img_name)?;
            Ok(())
        });
        if res_name.is_ok() {
            let ea = Command::new(&debugfs)
                .args(["-R", "ea_get /loot user.leaked"])
                .arg(&img_name)
                .output()
                .unwrap();
            let stdout = String::from_utf8_lossy(&ea.stdout);
            if stdout.contains("TOP_SECRET_HOST_KMS_KEY_12345") {
                leaks.push(format!("vector 1 (xattr name): {stdout}"));
            }
        }

        // Vector 2: completely legal Linux xattr name `user.leaked` with value `-f<host_path>`
        // plus empty and binary values must be stored verbatim without GNU getopt reading any host
        // file.
        let tar_val = layer(&[Entry::new("loot", Kind::File(b"x")).mtime(MTIME).xattrs(&[
            ("user.leaked", flag.as_bytes()),
            ("user.empty", b""),
            ("user.bin", b"\x00\xff-r"),
            ("user.semi;quit", b"after-semi"),
        ])])
        .unwrap();
        let img_val = dir.path().join("ext4-val.img");
        let mut imp = DiskImporter::new(MIN_EXT4_BYTES, DiskFs::Ext4).unwrap();
        imp.apply_layer(tar_val.as_slice())
            .and_then(|()| {
                imp.write_to_image_file(&img_val)?;
                Ok(())
            })
            .expect("legal Linux xattrs with -f/empty/binary values must import cleanly");

        let ea = Command::new(&debugfs)
            .args(["-R", "ea_get /loot user.leaked"])
            .arg(&img_val)
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&ea.stdout);
        if stdout.contains("TOP_SECRET_HOST_KMS_KEY_12345") {
            leaks.push(format!("vector 2 (xattr value): {stdout}"));
        }
        assert!(
            stdout.contains(&flag),
            "expected literal value {flag:?} in user.leaked, got: {stdout}"
        );

        assert!(
            leaks.is_empty(),
            "ext4 import leaked host file via debugfs `ea_set` `-f` option injection:\n{}",
            leaks.join("\n")
        );
        assert!(
            res_name.is_err(),
            "DiskImporter accepted invalid `-f...` xattr name instead of refusing it"
        );
    }

    #[cfg(all(target_os = "linux", not(madsim)))]
    #[test]
    fn raw_disk_image_import_into_sparse_block_device_cell() {
        use std::process::Command;

        let dir = tempfile::tempdir().unwrap();
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();

        // 1. Build a caller-supplied sparse XFS image (320 MiB) and import it via DiskFs::Raw
        // into both an exact-size (320 MiB) and larger (512 MiB) BlockDevice cell.
        let raw_xfs = dir.path().join("caller.xfs");
        let raw_size: u64 = 320 << 20;
        let f = File::options().write(true).create(true).truncate(true).open(&raw_xfs).unwrap();
        f.set_len(raw_size).unwrap();
        drop(f);
        let mkfs_xfs = find_tool("mkfs.xfs").unwrap();
        let out = Command::new(&mkfs_xfs)
            .args(["-q", "-b", "size=4096", "-m", "reflink=0"])
            .arg(&raw_xfs)
            .output()
            .unwrap();
        assert!(out.status.success(), "mkfs.xfs failed: {}", String::from_utf8_lossy(&out.stderr));

        let cell_exact = dir.path().join("raw-xfs-exact");
        let (_, ver) = rt
            .block_on(import_disk(
                &cell_exact,
                raw_size,
                &raw_xfs,
                None,
                DiskImportOptions { fs: DiskFs::Raw, make_version: true, ephemeral: false },
            ))
            .unwrap();
        assert!(ver.is_some());

        let dumped = dir.path().join("dumped-raw.xfs");
        let (size, held_bytes, _) = dump_block_device_to_file(&rt, &cell_exact, &dumped);
        assert_eq!(size, raw_size);
        assert!(
            held_bytes < 16 << 20,
            "320 MiB raw XFS image should remain sparse in BlockDevice, held {held_bytes}"
        );
        let xfs_repair = find_tool("xfs_repair").unwrap();
        let out = Command::new(&xfs_repair).args(["-n"]).arg(&dumped).output().unwrap();
        assert!(
            out.status.success(),
            "xfs_repair -n failed on raw-imported XFS: {}",
            String::from_utf8_lossy(&out.stderr)
        );

        // Larger cell capacity (512 MiB > 320 MiB image) keeps the tail as sparse zero holes.
        let grown_cap: u64 = 512 << 20;
        let cell_larger = dir.path().join("raw-xfs-larger");
        rt.block_on(import_disk(
            &cell_larger,
            grown_cap,
            &raw_xfs,
            None,
            DiskImportOptions::new(DiskFs::Raw),
        ))
        .unwrap();
        let cell = rt.block_on(cladefs_core::OpenCell::open(&cell_larger)).unwrap();
        let device = crate::storage::OpenCellDevice::new(std::sync::Arc::new(cell), None).unwrap();
        let blocks = block_device::BlockDevice::open(
            storage_device::DeviceHolder::new(device),
            block_device::Options { max_extent_blocks: DISK_MAX_EXTENT_BLOCKS },
        )
        .unwrap();
        assert_eq!(blocks.size().unwrap(), grown_cap);
        let mut tail = vec![0xAAu8; 4096];
        assert_eq!(blocks.read(raw_size, &mut tail).unwrap(), 4096);
        assert_eq!(tail, vec![0u8; 4096]);
        blocks.close().unwrap();

        // 2. Boundary refusals: reference provided, capacity smaller than image, non-aligned
        // image, empty image, and directory source all fail cleanly with EINVAL.
        let err = rt
            .block_on(import_disk(
                &dir.path().join("bad-ref"),
                raw_size,
                &raw_xfs,
                Some("ref:1"),
                DiskImportOptions::new(DiskFs::Raw),
            ))
            .unwrap_err();
        assert_eq!(err.errno(), Some(Errno::EINVAL), "{err:#}");

        let err = rt
            .block_on(import_disk(
                &dir.path().join("too-small"),
                raw_size - 4096,
                &raw_xfs,
                None,
                DiskImportOptions::new(DiskFs::Raw),
            ))
            .unwrap_err();
        assert_eq!(err.errno(), Some(Errno::EINVAL), "{err:#}");

        let unaligned = dir.path().join("unaligned.img");
        std::fs::write(&unaligned, [1u8; 5000]).unwrap();
        let err = rt
            .block_on(import_disk(
                &dir.path().join("bad-align"),
                64 << 20,
                &unaligned,
                None,
                DiskImportOptions::new(DiskFs::Raw),
            ))
            .unwrap_err();
        assert_eq!(err.errno(), Some(Errno::EINVAL), "{err:#}");

        let empty = dir.path().join("empty.img");
        std::fs::write(&empty, b"").unwrap();
        let err = rt
            .block_on(import_disk(
                &dir.path().join("bad-empty"),
                64 << 20,
                &empty,
                None,
                DiskImportOptions::new(DiskFs::Raw),
            ))
            .unwrap_err();
        assert_eq!(err.errno(), Some(Errno::EINVAL), "{err:#}");

        let err = rt
            .block_on(import_disk(
                &dir.path().join("bad-dir"),
                64 << 20,
                dir.path(),
                None,
                DiskImportOptions::new(DiskFs::Raw),
            ))
            .unwrap_err();
        assert_eq!(err.errno(), Some(Errno::EINVAL), "{err:#}");
    }

    #[cfg(all(target_os = "linux", not(madsim)))]
    #[test]
    fn xfs_root_mount_import_preserves_hardlinks_spaces_non_utf8_and_all_xattrs() {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt as _;
        use std::os::unix::fs::MetadataExt as _;
        use std::process::Command;

        // SAFETY: `geteuid` has no preconditions or side effects.
        if unsafe { libc::geteuid() != 0 } {
            // Host loopback XFS mount requires root (`CAP_SYS_ADMIN` + `/dev/loop-control`);
            // unprivileged test sandboxes skip this check while privileged runs execute it in full.
            return;
        }

        let dir = tempfile::tempdir().unwrap();
        let capability = [1u8, 0, 0, 2, 0, 0x20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let holey = [&b"before"[..], &[0u8; 1 << 20], b"after"].concat();

        // Build a tar with hard links, spaces/tabs in filenames & symlink targets, non-UTF-8 raw
        // byte paths, security.capability + trusted.* + user.* xattrs (on files and dirs),
        // suid/sticky modes, devices, FIFOs, and sparse holes.
        let mut imp = DiskImporter::new(MIN_XFS_BYTES, DiskFs::Xfs).unwrap();
        let tar_bytes = layer(&[
            Entry::new("usr/share/cmake/Unix Makefiles.rst", Kind::File(b"cmake help\n"))
                .perm(0o644)
                .owner(1000, 100)
                .mtime(MTIME + 5),
            Entry::new("usr/bin/coreutils", Kind::File(b"multicall"))
                .perm(0o755)
                .mtime(MTIME + 1)
                .xattrs(&[
                    ("security.capability", &capability),
                    ("trusted.cladefs", b"verified"),
                    ("user.origin", b"base"),
                ]),
            Entry::new("usr/bin/ls", Kind::HardLink("usr/bin/coreutils")),
            Entry::new("usr/bin/cat with space", Kind::HardLink("usr/bin/coreutils")),
            Entry::new("usr/bin/tab\tname", Kind::File(b"tabbed")).perm(0o4755).mtime(MTIME + 2),
            Entry::new("usr/bin/space-sym", Kind::Symlink("cat with space"))
                .owner(1000, 100)
                .mtime(MTIME + 3)
                .xattrs(&[("trusted.sym", b"ok")]),
            Entry::new("tmp", Kind::Dir)
                .perm(0o1777)
                .mtime(MTIME + 4)
                .xattrs(&[("user.dirattr", b"yes"), ("trusted.dir", b"root")]),
            Entry::new("dev/null", Kind::CharDevice(1, 3)).perm(0o666).mtime(MTIME),
            Entry::new("run/pipe", Kind::Fifo).perm(0o620).mtime(MTIME),
            Entry::new("data/holey", Kind::File(&holey)).mtime(MTIME),
        ])
        .unwrap();
        imp.apply_layer(tar_bytes.as_slice()).unwrap();

        // Also inject a non-UTF-8 filename directly into the virtual FsTree (mirroring raw POSIX
        // tar / host-dir entries that aren't valid UTF-8).
        let raw_dir_ino = imp.find_inode(b"usr/bin").unwrap();
        let raw_ino = imp.next_ino;
        imp.next_ino += 1;
        let raw_file_path = dir.path().join("raw-src.bin");
        std::fs::write(&raw_file_path, b"non-utf8-bytes").unwrap();
        imp.inodes.insert(
            raw_ino,
            Inode {
                kind: InodeKind::File(FileData::HostFile { path: raw_file_path, size: 14 }),
                perm: 0o640,
                uid: 42,
                gid: 43,
                mtime: UNIX_EPOCH + Duration::from_secs(MTIME + 6),
                atime: UNIX_EPOCH + Duration::from_secs(MTIME + 6),
                xattrs: BTreeMap::from([(b"user.raw".to_vec(), b"1".to_vec())]),
                nlink: 1,
            },
        );
        if let Some(Inode { kind: InodeKind::Dir(entries), .. }) = imp.inodes.get_mut(&raw_dir_ino)
        {
            entries.insert(b"raw-\xff-name".to_vec(), raw_ino);
        }

        let img_path = dir.path().join("full-root.xfs");
        imp.write_to_image_file(&img_path).unwrap();

        let xfs_repair = find_tool("xfs_repair").unwrap();
        let out = Command::new(&xfs_repair).args(["-n"]).arg(&img_path).output().unwrap();
        assert!(
            out.status.success(),
            "xfs_repair -n failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );

        // Mount the built XFS image back inside a private mount namespace to verify every entry!
        let verify_mnt = dir.path().join("verify-mnt");
        std::fs::create_dir(&verify_mnt).unwrap();
        let verify_cstr = CString::new(verify_mnt.as_os_str().as_bytes()).unwrap();
        std::thread::scope(|scope| {
            std::thread::Builder::new()
                .name("verify-xfs-mount".into())
                .spawn_scoped(scope, || {
                    // SAFETY: Dedicated one-shot verification thread enters a private mount ns.
                    assert_eq!(unsafe { libc::unshare(libc::CLONE_NEWNS) }, 0);
                    // SAFETY: Private mount propagation in our new mount namespace.
                    let privatized = unsafe {
                        libc::mount(
                            std::ptr::null(),
                            c"/".as_ptr(),
                            std::ptr::null(),
                            libc::MS_REC | libc::MS_PRIVATE,
                            std::ptr::null(),
                        )
                    };
                    assert_eq!(privatized, 0);
                    let ctl = open_loop_control().unwrap();
                    let loop_dev = LoopDevice::attach(&ctl, &img_path).unwrap();
                    // SAFETY: Mounts the freshly verified XFS image read-only in our private ns.
                    let mounted = unsafe {
                        libc::mount(
                            loop_dev.path_cstr.as_ptr(),
                            verify_cstr.as_ptr(),
                            c"xfs".as_ptr(),
                            libc::MS_RDONLY | libc::MS_NODEV | libc::MS_NOSUID | libc::MS_NOEXEC,
                            c"nouuid".as_ptr().cast(),
                        )
                    };
                    assert_eq!(
                        mounted,
                        0,
                        "mount verify failed: {}",
                        std::io::Error::last_os_error()
                    );
                    let guard = MountedXfsGuard { mnt: verify_cstr.clone(), active: true };

                    // 1. Hard links share inode number and nlink == 3.
                    let m_core =
                        std::fs::symlink_metadata(verify_mnt.join("usr/bin/coreutils")).unwrap();
                    let m_ls = std::fs::symlink_metadata(verify_mnt.join("usr/bin/ls")).unwrap();
                    let m_sp = std::fs::symlink_metadata(verify_mnt.join("usr/bin/cat with space"))
                        .unwrap();
                    assert_eq!(m_core.ino(), m_ls.ino());
                    assert_eq!(m_core.ino(), m_sp.ino());
                    assert_eq!(m_core.nlink(), 3);
                    assert_eq!(m_core.mtime(), (MTIME + 1) as i64);

                    // 2. All xattr namespaces survived on regular files, dirs, and symlinks.
                    let core_xattrs: BTreeMap<_, _> =
                        list_host_xattrs(&verify_mnt.join("usr/bin/coreutils"))
                            .unwrap()
                            .into_iter()
                            .collect();
                    assert_eq!(
                        core_xattrs.get(b"security.capability".as_slice()),
                        Some(&capability.to_vec())
                    );
                    assert_eq!(
                        core_xattrs.get(b"trusted.cladefs".as_slice()),
                        Some(&b"verified".to_vec())
                    );
                    assert_eq!(core_xattrs.get(b"user.origin".as_slice()), Some(&b"base".to_vec()));

                    let tmp_xattrs: BTreeMap<_, _> =
                        list_host_xattrs(&verify_mnt.join("tmp")).unwrap().into_iter().collect();
                    assert_eq!(tmp_xattrs.get(b"user.dirattr".as_slice()), Some(&b"yes".to_vec()));
                    assert_eq!(tmp_xattrs.get(b"trusted.dir".as_slice()), Some(&b"root".to_vec()));
                    let m_tmp = std::fs::symlink_metadata(verify_mnt.join("tmp")).unwrap();
                    assert_eq!(m_tmp.mode() & 0o7777, 0o1777);
                    assert_eq!(m_tmp.mtime(), (MTIME + 4) as i64);

                    let sym_path = verify_mnt.join("usr/bin/space-sym");
                    assert_eq!(std::fs::read_link(&sym_path).unwrap(), Path::new("cat with space"));
                    let sym_xattrs: BTreeMap<_, _> =
                        list_host_xattrs(&sym_path).unwrap().into_iter().collect();
                    assert_eq!(sym_xattrs.get(b"trusted.sym".as_slice()), Some(&b"ok".to_vec()));

                    // 3. Spaces, tabs, suid, and non-UTF-8 raw bytes all preserved verbatim.
                    assert_eq!(
                        std::fs::read(verify_mnt.join("usr/share/cmake/Unix Makefiles.rst"))
                            .unwrap(),
                        b"cmake help\n"
                    );
                    let m_tab =
                        std::fs::symlink_metadata(verify_mnt.join("usr/bin/tab\tname")).unwrap();
                    assert_eq!(m_tab.mode() & 0o7777, 0o4755);

                    let raw_verify_path =
                        verify_mnt.join("usr/bin").join(OsStr::from_bytes(b"raw-\xff-name"));
                    assert_eq!(std::fs::read(&raw_verify_path).unwrap(), b"non-utf8-bytes");
                    let m_raw = std::fs::symlink_metadata(&raw_verify_path).unwrap();
                    assert_eq!((m_raw.uid(), m_raw.gid(), m_raw.mode() & 0o7777), (42, 43, 0o640));

                    // 4. Device node, FIFO, and sparse file preserved.
                    let m_null = std::fs::symlink_metadata(verify_mnt.join("dev/null")).unwrap();
                    assert_eq!(m_null.mode() & libc::S_IFMT, libc::S_IFCHR);
                    assert_eq!(m_null.rdev(), libc::makedev(1, 3));
                    let m_fifo = std::fs::symlink_metadata(verify_mnt.join("run/pipe")).unwrap();
                    assert_eq!(m_fifo.mode() & libc::S_IFMT, libc::S_IFIFO);
                    assert_eq!(std::fs::read(verify_mnt.join("data/holey")).unwrap(), holey);

                    guard.unmount().unwrap();
                    drop(loop_dev);
                })
                .unwrap()
                .join()
                .unwrap();
        });
    }

    #[cfg(all(target_os = "linux", not(madsim)))]
    #[test]
    fn xfs_import_disables_metadir_when_supported() {
        let mkfs_xfs = find_tool("mkfs.xfs").expect("mkfs.xfs must be installed on Linux");
        let xfs_db = find_tool("xfs_db").expect("xfs_db must be installed on Linux");
        let probe = std::process::Command::new(&mkfs_xfs)
            .args(["-m", "reflink=0,metadir=0"])
            .output()
            .unwrap();
        let probe_stderr = String::from_utf8_lossy(&probe.stderr);
        let supports_metadir = !probe_stderr.contains("unknown option")
            && (probe_stderr.contains("metadir=0|1")
                || probe_stderr.contains("No device name specified"));
        let expected_flag = if supports_metadir { "reflink=0,metadir=0" } else { "reflink=0" };
        assert_eq!(xfs_mkfs_m_flag(&mkfs_xfs), expected_flag);

        let dir = tempfile::tempdir().unwrap();
        let host_root = dir.path().join("root");
        std::fs::create_dir_all(&host_root).unwrap();
        std::fs::write(host_root.join("hello"), b"world\n").unwrap();
        let mut imp = DiskImporter::new(300 << 20, DiskFs::Xfs).unwrap();
        imp.apply_host_dir(&host_root).unwrap();
        let img_path = dir.path().join("out.xfs");
        imp.materialize_xfs(&img_path).unwrap();

        let out = std::process::Command::new(&xfs_db)
            .args(["-r", "-c", "sb 0", "-c", "print features_incompat"])
            .arg(&img_path)
            .output()
            .unwrap();
        assert!(out.status.success(), "xfs_db failed: {}", String::from_utf8_lossy(&out.stderr));
        let stdout = String::from_utf8_lossy(&out.stdout);
        // `features_incompat = 0x...`; `XFS_SB_FEAT_INCOMPAT_METADIR` is bit `1 << 8` (`0x100`).
        let hex = stdout
            .split("0x")
            .nth(1)
            .and_then(|s| s.split_whitespace().next())
            .unwrap_or_else(|| panic!("unexpected xfs_db output: {stdout:?}"));
        let incompat = u32::from_str_radix(hex, 16)
            .unwrap_or_else(|e| panic!("parsing features_incompat {hex:?}: {e}"));
        const XFS_SB_FEAT_INCOMPAT_METADIR: u32 = 1 << 8;
        assert_eq!(
            incompat & XFS_SB_FEAT_INCOMPAT_METADIR,
            0,
            "XFS image enabled experimental metadir feature (features_incompat = 0x{incompat:x})"
        );
    }

    #[test]
    fn xfs_db_stderr_filter_tolerates_missing_termcap_and_rejects_errors() {
        assert!(
            unexpected_xfs_db_stderr(
                "Cannot read termcap database;\nusing dumb terminal settings.\n"
            )
            .is_empty()
        );
        assert_eq!(
            unexpected_xfs_db_stderr(
                "Cannot read termcap database;\nusing dumb terminal settings.\n\
                 entry not found\n"
            ),
            vec!["entry not found"]
        );
        assert_eq!(
            unexpected_xfs_db_stderr("command foo not found\n"),
            vec!["command foo not found"]
        );
    }

    #[cfg(all(target_os = "linux", not(madsim)))]
    #[test]
    fn xfs_proto_import_tolerates_missing_termcap_and_rejects_real_errors() {
        let xfs_db = find_tool("xfs_db").expect("xfs_db must be installed on Linux");
        let dir = tempfile::tempdir().unwrap();
        let host_root = dir.path().join("root");
        std::fs::create_dir_all(&host_root).unwrap();
        std::fs::write(host_root.join("hello"), b"world\n").unwrap();
        let mut imp = DiskImporter::new(300 << 20, DiskFs::Xfs).unwrap();
        imp.apply_host_dir(&host_root).unwrap();
        let img_path = dir.path().join("out.xfs");
        imp.materialize_xfs_proto(&img_path).unwrap();

        let no_termcap = [
            ("TERMINFO", "/nonexistent-terminfo-15658"),
            ("TERMINFO_DIRS", "/nonexistent-terminfo-15658"),
            ("TERMCAP", "/nonexistent-termcap-15658"),
        ];
        // Valid `xfs_db` command script succeeds even when termcap/terminfo is absent.
        let ok_cmds = dir.path().join("ok.cmds");
        std::fs::write(&ok_cmds, b"path /hello\nwrite core.mtime.sec 0\n").unwrap();
        run_xfs_db_script(&xfs_db, &img_path, File::open(&ok_cmds).unwrap(), &no_termcap)
            .expect("valid xfs_db script must succeed without termcap/terminfo");

        // Genuine `xfs_db` command error still fails hard even without termcap/terminfo.
        let bad_cmds = dir.path().join("bad.cmds");
        std::fs::write(&bad_cmds, b"path /definitely-does-not-exist-15658\n").unwrap();
        let err =
            run_xfs_db_script(&xfs_db, &img_path, File::open(&bad_cmds).unwrap(), &no_termcap)
                .expect_err("genuine xfs_db command error must fail hard");
        assert!(
            err.to_string().contains("xfs_db failed"),
            "unexpected error for bad xfs_db command: {err:#}"
        );
    }
}
