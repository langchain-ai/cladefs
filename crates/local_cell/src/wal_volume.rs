// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Durable per-disk volume identity, exclusive locking, automatic startup disk upgrade, and
//! O(cells) un-uploaded cell discovery for EBS/PVC-backed cell directories (boards 17271, 17308).
//!
//! Replaces the live `PosixWal` ring buffer with a lightweight volume superblock (`volume.sb`,
//! RFC 9562 UUIDv7) and exclusive `flock` (`volume.lock`) at the root of each managed disk:
//! - Reuses the bucket's existing `Record::wal = Some(volume_id)` field for volume-level fencing
//!   with zero bucket format changes.
//! - On startup, automatically upgrades disks from the retired `<disk>/wal/wal.sb` layout by
//!   inheriting the exact 16-byte `wal_id` into `<disk>/volume.sb` (preserving `Record::wal`
//!   continuity across rolling upgrades).
//! - Discovers cells with un-uploaded durable commits in O(cells) by enumerating `<disk>/cells/`
//!   instead of scanning a multi-GiB WAL ring.

mod legacy;

use crate::layout::{CellFile, DESCRIPTION, LOGS, OPEN_SEGMENTS, SEGMENTS, format_for_storage};
use anyhow::{Context as _, Error, ensure};
use bucket_cell::Bucket;
use bucket_cell::keys::CachingKms;
use bucket_cell::layout::{CellId, format_wal_uuid, new_wal_uuid_v7};
use bucket_cell::object_bucket::ObjectBucket;
use bucket_cell::writer::Writer;
use event_listener::Event;
use host_fs::aio;
use std::future::Future;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

/// Frozen format family of the durable volume superblock (`formats/wal-volume/1/`).
pub const FORMAT: formats::Format = formats::Format::new("wal volume", 1, 1);

/// Persistent volume superblock filename at `<disk_root>/volume.sb`.
pub const SUPERBLOCK_FILE: &str = "volume.sb";
const SUPERBLOCK_TMP_FILE: &str = "volume.sb.tmp";
/// Exclusive volume lock filename at `<disk_root>/volume.lock`.
pub const LOCK_FILE: &str = "volume.lock";
/// Legacy POSIX WAL exclusive lock filename held alongside `volume.lock` whenever a legacy
/// `wal.sb` directory is present so older binaries cannot open the same volume concurrently.
const LEGACY_LOCK_FILE: &str = "wal.lock";

const MAGIC: &[u8; 8] = b"CLADEVOL";
const SECTOR_SIZE: usize = 4096;
/// Maximum directory recursion depth under a cell directory (`<cell>/<kind>/<cell_id>/<file>`).
const MAX_CELL_SUBDIR_DEPTH: usize = 4;

/// On-disk 4 KiB volume superblock carrying this disk's persistent RFC 9562 UUIDv7 identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq, formats::TypeFingerprint)]
pub struct VolumeSuperblock {
    pub volume_id: [u8; 16],
}

impl VolumeSuperblock {
    pub fn encode(&self) -> [u8; SECTOR_SIZE] {
        let mut buf = [0u8; SECTOR_SIZE];
        buf[0..8].copy_from_slice(MAGIC);
        buf[8..12].copy_from_slice(&FORMAT.current.to_le_bytes());
        buf[12..28].copy_from_slice(&self.volume_id);
        // [28..32] flags = 0, [32..4092] reserved zeros.
        let crc = extent_frame::crc(&buf[0..SECTOR_SIZE - 4]);
        buf[SECTOR_SIZE - 4..SECTOR_SIZE].copy_from_slice(&crc.to_le_bytes());
        buf
    }

    #[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        ensure!(
            bytes.len() == SECTOR_SIZE,
            "volume superblock length {} != {SECTOR_SIZE}",
            bytes.len()
        );
        let magic = bytes.get(0..8).context("short magic")?;
        ensure!(magic == MAGIC, "invalid volume superblock magic");
        let ver_bytes: [u8; 4] = bytes.get(8..12).context("short version")?.try_into()?;
        let version = u32::from_le_bytes(ver_bytes);
        FORMAT.check(version)?;
        let id_bytes: [u8; 16] = bytes.get(12..28).context("short volume_id")?.try_into()?;
        ensure!(
            bucket_cell::layout::is_valid_wal_uuid(id_bytes),
            "invalid volume_id UUIDv7 {}",
            format_wal_uuid(id_bytes)
        );
        let flags_bytes: [u8; 4] = bytes.get(28..32).context("short flags")?.try_into()?;
        let flags = u32::from_le_bytes(flags_bytes);
        ensure!(flags == 0, "unknown volume superblock flags {flags:#x}");
        let reserved = bytes.get(32..SECTOR_SIZE - 4).context("short reserved")?;
        ensure!(reserved.iter().all(|&b| b == 0), "non-zero reserved bytes in volume superblock");
        let crc_bytes: [u8; 4] =
            bytes.get(SECTOR_SIZE - 4..SECTOR_SIZE).context("short crc")?.try_into()?;
        let expected_crc = u32::from_le_bytes(crc_bytes);
        let payload = bytes.get(0..SECTOR_SIZE - 4).context("short payload")?;
        let actual_crc = extent_frame::crc(payload);
        ensure!(
            actual_crc == expected_crc,
            "volume superblock crc mismatch: expected {expected_crc:#x}, got {actual_crc:#x}"
        );
        Ok(Self { volume_id: id_bytes })
    }
}

/// Exclusive handle to a durable disk volume (`volume.sb` + `volume.lock`) whose `cells/`
/// directory stores un-uploaded durable commits directly on EBS/PVC (board 17308).
pub struct WalVolume {
    root: PathBuf,
    volume_id: [u8; 16],
    locks: Mutex<Vec<Arc<host_fs::aio::Flock>>>,
}

impl std::fmt::Debug for WalVolume {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WalVolume")
            .field("root", &self.root)
            .field("volume_id", &format_wal_uuid(self.volume_id))
            .finish()
    }
}

/// Reads a regular (non-symlink) file bounded to `max_len` bytes before allocating, refusing
/// symlinks, special files, and oversized files at the trust boundary.
async fn read_regular_bounded(path: &Path, max_len: usize) -> Result<Vec<u8>, Error> {
    let meta =
        aio::symlink_metadata(path).await.with_context(|| format!("stating {}", path.display()))?;
    ensure!(!meta.file_type().is_symlink(), "refusing symlink {}", path.display());
    ensure!(meta.is_file(), "refusing non-regular file {}", path.display());
    ensure!(
        meta.len() <= max_len as u64,
        "{} is {} bytes, exceeding maximum {max_len}",
        path.display(),
        meta.len()
    );
    let mut file =
        aio::File::open(path).await.with_context(|| format!("opening {}", path.display()))?;
    let mut bytes = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0).min(max_len));
    file.read_to_end_bounded(&mut bytes, (max_len as u64).saturating_add(1))
        .await
        .with_context(|| format!("reading {}", path.display()))?;
    ensure!(
        bytes.len() <= max_len,
        "{} grew past maximum {max_len} bytes while reading",
        path.display()
    );
    Ok(bytes)
}

async fn acquire_exclusive_lock(lock_path: &Path, label: &Path) -> Result<aio::Flock, Error> {
    if let Ok(meta) = aio::symlink_metadata(lock_path).await {
        ensure!(!meta.file_type().is_symlink(), "refusing symlink lock {}", lock_path.display());
        ensure!(meta.is_file(), "refusing non-regular lock {}", lock_path.display());
    }
    let lock_file = aio::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(lock_path)
        .await
        .with_context(|| format!("opening {}", lock_path.display()))?;
    aio::Flock::try_lock(lock_file).await.map_err(|err| {
        if err.kind() == io::ErrorKind::WouldBlock {
            Error::new(io::Error::new(
                io::ErrorKind::WouldBlock,
                format!("durable volume {} is already locked by another process", label.display()),
            ))
        } else {
            Error::new(err).context(format!("locking {}", lock_path.display()))
        }
    })
}

/// The ring a `PosixWal` build left in a disk's `wal/` (`wal.sb` and its segments), with
/// `wal.lock` held so that an older binary can't write to it meanwhile.
pub struct LegacyRing {
    dir: PathBuf,
    superblock: crate::posix_wal::format::Superblock,
    lock: aio::Flock,
}

impl LegacyRing {
    /// Locks the ring in `dir`, if a `wal.sb` there says it has one.
    pub async fn lock(dir: &Path) -> Result<Option<Self>, Error> {
        let sb = dir.join(crate::posix_wal::format::SUPERBLOCK_FILE);
        match aio::symlink_metadata(&sb).await {
            Ok(meta) => ensure!(
                !meta.file_type().is_symlink() && meta.is_file(),
                "refusing non-regular legacy superblock {}",
                sb.display()
            ),
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(Error::new(err).context(format!("stating {}", sb.display()))),
        }
        let lock = acquire_exclusive_lock(&dir.join(LEGACY_LOCK_FILE), dir).await?;
        let bytes = read_regular_bounded(&sb, SECTOR_SIZE).await?;
        let superblock = crate::posix_wal::format::Superblock::decode(&bytes)
            .with_context(|| format!("decoding legacy {}", sb.display()))?;
        Ok(Some(Self { dir: dir.to_path_buf(), superblock, lock }))
    }

    /// Checks that the bucket holds every commit the ring does, then moves its segments into a
    /// `retired-<uuid>/` beside `wal.sb`. A rollback can leave commits there, Ordered cells'
    /// too, so no disk is served around this check. `bucket` is called only if the ring holds
    /// a batch.
    pub async fn verify_and_retire(
        &self,
        bucket: impl FnOnce() -> Result<(Arc<ObjectBucket>, Arc<CachingKms>), Error>,
    ) -> Result<(), Error> {
        legacy::verify_and_retire(&self.dir, self.superblock, bucket).await
    }
}

impl WalVolume {
    /// Opens or initializes a durable volume at `root`, acquiring the exclusive `volume.lock`
    /// `flock` (and `legacy_wal_dir/wal.lock` whenever a legacy `wal.sb` is present so older
    /// binaries cannot open the same volume concurrently).
    ///
    /// Automatic startup disk upgrade: if `root/volume.sb` does not exist yet and
    /// `legacy_wal_dir/wal.sb` exists from an older `PosixWal` build, verifies that no un-drained
    /// legacy ring commit frames remain in `legacy_wal_dir/seg-*.wal`, then inherits its exact
    /// 16-byte RFC 9562 UUIDv7 into `root/volume.sb` so bucket `Record::wal` fencing stays
    /// continuous.
    pub async fn open(
        root: impl AsRef<Path>,
        legacy_wal_dir: Option<&Path>,
    ) -> Result<Arc<Self>, Error> {
        Self::open_with_bucket(root, legacy_wal_dir, || {
            Err(anyhow::anyhow!("cannot verify un-drained commit frames without a bucket"))
        })
        .await
    }

    /// As [`Self::open`], with access to the daemon's bucket and KMS to verify commits retained
    /// by a legacy writer after upload. Resolve them only if the ring has entries.
    pub async fn open_with_bucket(
        root: impl AsRef<Path>,
        legacy_wal_dir: Option<&Path>,
        bucket: impl FnOnce() -> Result<(Arc<ObjectBucket>, Arc<CachingKms>), Error>,
    ) -> Result<Arc<Self>, Error> {
        let root = root.as_ref().to_path_buf();
        host_fs::aio::create_dir_all_durably(&root)
            .await
            .with_context(|| format!("creating durable volume dir {}", root.display()))?;

        let lock_path = root.join(LOCK_FILE);
        let lock = acquire_exclusive_lock(&lock_path, &root).await?;
        let mut locks = vec![Arc::new(lock)];

        // Whenever a legacy `wal.sb` exists in `legacy_wal_dir`, hold `legacy_wal_dir/wal.lock`
        // for the entire lifetime of `WalVolume` so a mixed-version older binary cannot acquire
        // `wal.lock` and claim the same `wal_id` concurrently.
        let legacy = match legacy_wal_dir {
            Some(dir) => LegacyRing::lock(dir).await?,
            None => None,
        };

        // Clean up any stale temporary superblock from an interrupted boot upgrade.
        let tmp_sb = root.join(SUPERBLOCK_TMP_FILE);
        if host_fs::aio::exists(&tmp_sb).await? {
            match host_fs::aio::remove_file(&tmp_sb).await {
                Ok(()) => host_fs::aio::sync_dir(&root).await?,
                Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                Err(err) => return Err(err.into()),
            }
        }

        let sb_path = root.join(SUPERBLOCK_FILE);
        let existing = match aio::symlink_metadata(&sb_path).await {
            Ok(_) => {
                let bytes = read_regular_bounded(&sb_path, SECTOR_SIZE)
                    .await
                    .with_context(|| format!("reading {}", sb_path.display()))?;
                Some(
                    VolumeSuperblock::decode(&bytes)
                        .with_context(|| format!("decoding {}", sb_path.display()))?
                        .volume_id,
                )
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => None,
            Err(err) => {
                return Err(Error::new(err).context(format!("stating {}", sb_path.display())));
            }
        };

        // Check again after rollback even if volume.sb exists. An older binary may have
        // published new ring-only commits since the previous upgrade.
        let volume_id = if let Some(legacy) = legacy {
            let wal_id = legacy.superblock.wal_id;
            if let Some(id) = existing {
                ensure!(
                    id == wal_id,
                    "durable volume {} at {} does not match legacy wal.sb {} at {}",
                    format_wal_uuid(id),
                    sb_path.display(),
                    format_wal_uuid(wal_id),
                    legacy.dir.display()
                );
            }
            legacy.verify_and_retire(bucket).await?;
            if existing.is_none() {
                log::info!(
                    "cladefs: upgraded drained legacy POSIX WAL volume {} at {} to durable volume at {}",
                    format_wal_uuid(wal_id),
                    legacy.dir.display(),
                    root.display()
                );
            }
            locks.push(Arc::new(legacy.lock));
            wal_id
        } else {
            existing.unwrap_or_else(new_wal_uuid_v7)
        };
        if existing.is_none() {
            let encoded = VolumeSuperblock { volume_id }.encode();
            write_superblock_atomic(&root, &tmp_sb, &sb_path, &encoded).await?;
        }

        Ok(Arc::new(Self { root, volume_id, locks: Mutex::new(locks) }))
    }

    /// Persistent RFC 9562 UUIDv7 of this durable volume (stored in bucket `Record::wal`).
    pub fn id(&self) -> [u8; 16] {
        self.volume_id
    }

    /// Root directory of this durable volume.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Releases the exclusive `volume.lock` (and any held legacy `wal.lock`) `flock` cleanly once
    /// all open cells and uploaders on this volume have stopped (board 17273).
    pub async fn shutdown(&self) {
        let locks = std::mem::take(&mut *self.locks.lock().unwrap());
        drop(locks);
    }
}

async fn write_superblock_atomic(
    root: &Path,
    tmp_path: &Path,
    final_path: &Path,
    encoded: &[u8; SECTOR_SIZE],
) -> Result<(), Error> {
    let mut file = host_fs::aio::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(tmp_path)
        .await
        .with_context(|| format!("creating {}", tmp_path.display()))?;
    file.write_all(encoded).await.with_context(|| format!("writing {}", tmp_path.display()))?;
    file.sync_data().await.with_context(|| format!("syncing {}", tmp_path.display()))?;
    drop(file);
    host_fs::aio::rename(tmp_path, final_path)
        .await
        .with_context(|| format!("renaming {} -> {}", tmp_path.display(), final_path.display()))?;
    host_fs::aio::sync_dir(root)
        .await
        .with_context(|| format!("syncing dir {}", root.display()))?;
    Ok(())
}

/// Summary of a bucket-backed cell discovered under `<disk>/cells/` at daemon startup.
#[derive(Clone, Debug)]
pub struct DiscoveredCell {
    pub cell: CellId,
    pub path: PathBuf,
    pub description_version: u32,
    pub bucket: Option<String>,
    pub has_unuploaded: bool,
}

impl DiscoveredCell {
    /// Returns whether this cell's `store` description is behind `owning_storage`'s cell-directory
    /// format version and should be upgraded on startup.
    ///
    /// A cell whose bucket is below this build's write floor needs none: nothing of it is written
    /// until its bucket is ratcheted, and its description is upgraded at the start after that. The
    /// daemon starts meanwhile, as it does for a member bucket out of reach: `ratchet = "latest"`
    /// raises a lagging member only after the boot scan (review 1488).
    pub fn needs_upgrade(&self, owning_storage: u32) -> Result<bool, formats::gates::GateError> {
        match format_for_storage(owning_storage) {
            Ok(format) => Ok(self.description_version < format),
            Err(formats::gates::GateError::BelowWriteFloor { .. }) => Ok(false),
            Err(err) => Err(err),
        }
    }
}

/// Walks `<cells_dir>/<tenant>/<cell>/` in O(cells) at daemon startup using bounded regular-file
/// reads and strict symlink refusal.
///
/// Reports every bucket-backed writable cell together with its description version, bucket URL,
/// and whether it currently holds un-uploaded local segments/logs or a `wal-attached` marker
/// (boards 17308, 17310).
pub async fn discover_cells(cells_dir: &Path) -> Result<Vec<DiscoveredCell>, Error> {
    let mut out = Vec::new();
    let mut entries = match aio::read_dir(cells_dir).await {
        Ok(entries) => entries,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(out),
        Err(err) => {
            return Err(Error::new(err).context(format!("reading {}", cells_dir.display())));
        }
    };
    while let Some(tenant_entry) = entries.next_entry().await? {
        let tenant_path = tenant_entry.path();
        let tenant_meta = match aio::symlink_metadata(&tenant_path).await {
            Ok(meta) => meta,
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(err) => {
                return Err(Error::new(err).context(format!("stating {}", tenant_path.display())));
            }
        };
        if tenant_meta.file_type().is_symlink() || !tenant_meta.is_dir() {
            continue;
        }
        let mut cell_entries = match aio::read_dir(&tenant_path).await {
            Ok(e) => e,
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(err) => {
                return Err(Error::new(err).context(format!("reading {}", tenant_path.display())));
            }
        };
        while let Some(cell_entry) = cell_entries.next_entry().await? {
            let cell_path = cell_entry.path();
            let cell_meta = match aio::symlink_metadata(&cell_path).await {
                Ok(meta) => meta,
                Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
                Err(err) => {
                    return Err(Error::new(err).context(format!("stating {}", cell_path.display())));
                }
            };
            if cell_meta.file_type().is_symlink() || !cell_meta.is_dir() {
                continue;
            }
            // Skip unmade, deleted, or non-cell directories.
            if aio::exists(cell_path.join(crate::cell::UNMADE)).await?
                || aio::exists(cell_path.join("store.deleted")).await?
            {
                continue;
            }
            let desc_path = cell_path.join(DESCRIPTION);
            let raw = match read_regular_bounded(&desc_path, crate::MAX_DESCRIPTION_BYTES as usize)
                .await
            {
                Ok(raw) => raw,
                Err(err)
                    if err
                        .downcast_ref::<io::Error>()
                        .is_some_and(|e| e.kind() == io::ErrorKind::NotFound) =>
                {
                    continue;
                }
                Err(err) => return Err(err),
            };
            // A description that isn't UTF-8 is unreadable as one that doesn't parse is, and is
            // skipped as it is: a crash can leave one of a cell whose durability was deferred
            // (`crate::deferral`) as garbage, its unsynced `UNMADE` gone with it, and failing the
            // scan on it failed every boot of the host after, for good (board 19183). Skipped, it
            // holds nothing this scan can name: no cell, no bucket, no WAL to upload.
            let parsed = std::str::from_utf8(&raw)
                .map_err(Error::new)
                .and_then(|text| CellFile::parse_with_version(text));
            let (current_version, file) = match parsed {
                Ok(parsed) => parsed,
                Err(err) => {
                    log::warn!(
                        "cladefs: skipping unreadable cell description at {}: {err:#}",
                        desc_path.display()
                    );
                    continue;
                }
            };
            if file.ephemeral || file.bucket.is_none() || file.version.is_some() {
                continue;
            }
            // Enforce canonical `<cells_dir>/<Padded(tenant)>/<Padded(cell)>` placement so
            // leftover staging or duplicate noncanonical directories cannot shadow authoritative
            // cell directories (H7).
            let expected_tenant = base32_id::Padded(file.cell.tenant).to_string();
            let expected_cell = base32_id::Padded(file.cell.id).to_string();
            if tenant_entry.file_name().to_str() != Some(expected_tenant.as_str())
                || cell_entry.file_name().to_str() != Some(expected_cell.as_str())
            {
                log::warn!(
                    "cladefs: skipping noncanonical cell directory {} (description names {})",
                    cell_path.display(),
                    file.cell,
                );
                continue;
            }
            let has_unuploaded = cell_has_unuploaded_local_files(&cell_path).await?;
            out.push(DiscoveredCell {
                cell: file.cell,
                path: cell_path,
                description_version: current_version,
                bucket: file.bucket,
                has_unuploaded,
            });
        }
    }
    Ok(out)
}

/// Atomically upgrades a bucket-backed cell's local `store` description at `cell_path` to match
/// its **owning bucket's** ratcheted storage version (`owning_storage`), returning `Ok(true)` if
/// upgraded, `Ok(false)` if already at or above `format_for_storage(owning_storage)`, or an error
/// on any read/parse/encode/rename failure.
pub async fn upgrade_cell_description(
    cell_path: &Path,
    owning_storage: u32,
) -> Result<bool, Error> {
    let target_format = format_for_storage(owning_storage)?;
    let desc_path = cell_path.join(DESCRIPTION);
    let raw = read_regular_bounded(&desc_path, crate::MAX_DESCRIPTION_BYTES as usize).await?;
    let text = String::from_utf8(raw)
        .with_context(|| format!("non-utf8 cell description at {}", desc_path.display()))?;
    let (current_version, file) = CellFile::parse_with_version(&text)
        .with_context(|| format!("parsing cell description at {}", desc_path.display()))?;
    if current_version >= target_format {
        return Ok(false);
    }
    let new_text = file.text_for_storage(owning_storage)?;
    rewrite_description_atomic(cell_path, &new_text).await?;
    Ok(true)
}

/// Marker file written in a cell directory BEFORE attaching `<C>head.wal = Some(volume_id)` and
/// removed AFTER clearing `<C>head.wal = None`. Guarantees `WalPresenceInvariant` (`head.wal = w`
/// always leaves the cell discoverable in O(cells) on startup/reattach even if all local segments
/// finished uploading right before a crash or fast `SIGTERM` shutdown).
pub const WAL_ATTACHED: &str = "wal-attached";

/// Returns whether a cell directory contains any local segment/open-segment/log files awaiting
/// bucket upload, or holds a `WAL_ATTACHED` marker indicating `<C>head.wal` may still name this
/// volume (O(1) directory check — reads no payload data).
pub async fn cell_has_unuploaded_local_files(cell_dir: &Path) -> Result<bool, Error> {
    match aio::symlink_metadata(cell_dir.join(WAL_ATTACHED)).await {
        Ok(meta) => {
            ensure!(!meta.file_type().is_symlink(), "refusing symlink {WAL_ATTACHED}");
            return Ok(true);
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(err.into()),
    }
    for sub in [SEGMENTS, OPEN_SEGMENTS, LOGS] {
        let dir = cell_dir.join(sub);
        if dir_has_any_file(&dir).await? {
            return Ok(true);
        }
    }
    Ok(false)
}

async fn dir_has_any_file(root: &Path) -> Result<bool, Error> {
    let mut stack = vec![(root.to_path_buf(), 0usize)];
    while let Some((dir, depth)) = stack.pop() {
        ensure!(
            depth <= MAX_CELL_SUBDIR_DEPTH,
            "cell directory nesting exceeded maximum depth ({MAX_CELL_SUBDIR_DEPTH}) at {}",
            dir.display()
        );
        let mut entries = match aio::read_dir(&dir).await {
            Ok(entries) => entries,
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(err) => return Err(Error::new(err).context(format!("reading {}", dir.display()))),
        };
        while let Some(entry) = entries.next_entry().await? {
            let path = entry.path();
            let meta = match aio::symlink_metadata(&path).await {
                Ok(meta) => meta,
                Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
                Err(err) => {
                    return Err(Error::new(err).context(format!("stating {}", path.display())));
                }
            };
            ensure!(!meta.file_type().is_symlink(), "refusing symlink {}", path.display());
            if meta.is_dir() {
                stack.push((path, depth + 1));
            } else {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

async fn rewrite_description_atomic(cell_dir: &Path, new_text: &str) -> Result<(), Error> {
    let tmp = cell_dir.join("store.upgrade.tmp");
    let dest = cell_dir.join(DESCRIPTION);
    // Remove any stale temp file (or symlink) first, then use `create_new(true)` (`O_EXCL`) so we
    // never follow a symlink when writing the replacement description (H7).
    match aio::remove_file(&tmp).await {
        Ok(()) => {}
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(Error::new(err).context(format!("removing stale {}", tmp.display())));
        }
    }
    {
        let mut f = aio::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
            .await
            .with_context(|| format!("creating {}", tmp.display()))?;
        f.write_all(new_text.as_bytes())
            .await
            .with_context(|| format!("writing {}", tmp.display()))?;
        f.sync_data().await.with_context(|| format!("syncing {}", tmp.display()))?;
    }
    aio::rename(&tmp, &dest)
        .await
        .with_context(|| format!("renaming {} -> {}", tmp.display(), dest.display()))?;
    aio::sync_dir(cell_dir).await.with_context(|| format!("syncing {}", cell_dir.display()))?;
    Ok(())
}

/// Counts `(cells_with_unuploaded, total_local_bytes)` across all cells under `cells_dir` for
/// `DrainMode::Wal` shutdown logging (board 17273).
pub async fn unuploaded_volume_summary(cells_dir: &Path) -> (usize, u64) {
    // Diagnostic-only shutdown summary: log nothing and return zero if the directory disappeared.
    let Ok(cells) = discover_cells(cells_dir).await else {
        return (0, 0);
    };
    let mut count = 0usize;
    let mut bytes = 0u64;
    for c in cells {
        if c.has_unuploaded {
            count += 1;
            bytes = bytes.saturating_add(dir_tree_bytes(&c.path).await);
        }
    }
    (count, bytes)
}

async fn dir_tree_bytes(root: &Path) -> u64 {
    let mut sum = 0u64;
    let mut stack = vec![(root.to_path_buf(), 0usize)];
    while let Some((dir, depth)) = stack.pop() {
        if depth > MAX_CELL_SUBDIR_DEPTH {
            continue;
        }
        // Diagnostic-only byte count for shutdown logging; skip entries removed concurrently.
        let Ok(mut entries) = aio::read_dir(&dir).await else {
            continue;
        };
        while let Ok(Some(entry)) = entries.next_entry().await {
            let path = entry.path();
            if let Ok(meta) = aio::symlink_metadata(&path).await {
                if meta.file_type().is_symlink() {
                    continue;
                }
                if meta.is_dir() {
                    stack.push((path, depth + 1));
                } else {
                    sum = sum.saturating_add(meta.len());
                }
            }
        }
    }
    sum
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HeadAttachState {
    Detached,
    /// Previous attach or detach CAS was cancelled or returned an uncertain error; the remote
    /// `<C>head.wal` state is unknown so neither the 0-RTT attach fast path nor skipping detach is
    /// permitted until a fresh fencing `set_wal` succeeds.
    Unknown,
    Attaching,
    Attached([u8; 16]),
    Detaching,
}

#[derive(Debug)]
struct HeadAttachInner {
    state: HeadAttachState,
    in_flight: usize,
    max_wal_commit: u64,
    cold_acked: u64,
}

/// Drop guard holding an in-flight `make_wal_durable` commit barrier against concurrent
/// `Record::wal = None` detachment on [`VolumeHeadAttachment`].
pub(crate) struct VolumeCommitGuard {
    ctrl: Arc<VolumeHeadAttachment>,
}

impl Drop for VolumeCommitGuard {
    fn drop(&mut self) {
        let mut guard = self.ctrl.inner.lock().unwrap();
        guard.in_flight = guard.in_flight.saturating_sub(1);
        drop(guard);
        self.ctrl.changed.notify(usize::MAX);
    }
}

/// Race-free 5-state (`Detached / Unknown / Attaching / Attached / Detaching`) per-cell controller
/// for `<C>head.wal = Some(volume_id)` on EBS/PVC-backed cell directories (boards 17272, 17308).
///
/// Key invariants:
/// - Cancellation or error during any remote `set_wal` CAS leaves the controller in `Unknown`
///   (never `Attached`), forcing the next `ensure_attached` to perform a fencing `set_wal`
///   (which triggers `Writer::reconcile_wal_if_uncertain`).
/// - Local `wal-attached` marker persistence runs strictly while in `Attaching` (before
///   `set_wal(Some)`), and marker removal runs strictly while in `Detaching` (after
///   `set_wal(None)` and BEFORE publishing `Detached`), making marker creation and removal
///   strictly mutually exclusive.
pub(crate) struct VolumeHeadAttachment {
    inner: Mutex<HeadAttachInner>,
    changed: Event,
}

impl VolumeHeadAttachment {
    pub fn new(initial_wal: Option<[u8; 16]>, cold_acked: u64, recovered_local_epoch: u64) -> Self {
        let state = match initial_wal {
            Some(id) => HeadAttachState::Attached(id),
            None => HeadAttachState::Detached,
        };
        let max_wal_commit = if initial_wal.is_some() { recovered_local_epoch } else { 0 };
        Self {
            inner: Mutex::new(HeadAttachInner { state, in_flight: 0, max_wal_commit, cold_acked }),
            changed: Event::new(),
        }
    }

    pub fn attached_wal(&self) -> Option<[u8; 16]> {
        match self.inner.lock().unwrap().state {
            HeadAttachState::Attached(id) => Some(id),
            _ => None,
        }
    }

    #[cfg(test)]
    pub fn is_attached_to(&self, volume_id: [u8; 16]) -> bool {
        matches!(self.inner.lock().unwrap().state, HeadAttachState::Attached(id) if id == volume_id)
    }

    pub fn note_cold_acked(&self, cold_acked: u64) {
        let mut inner = self.inner.lock().unwrap();
        if cold_acked > inner.cold_acked {
            inner.cold_acked = cold_acked;
            drop(inner);
            self.changed.notify(usize::MAX);
        }
    }

    pub fn can_detach(&self) -> bool {
        let inner = self.inner.lock().unwrap();
        let no_in_flight = !bucket_cell::rules().wal_detach_waits_in_flight || inner.in_flight == 0;
        matches!(inner.state, HeadAttachState::Attached(_) | HeadAttachState::Unknown)
            && no_in_flight
            && inner.cold_acked >= inner.max_wal_commit
    }

    /// Acquires an in-flight commit guard, waiting if a detach CAS is currently in flight so
    /// `Record::wal` is never cleared concurrently with a durable `Fsync::Wal` write.
    pub async fn begin_commit(self: &Arc<Self>) -> VolumeCommitGuard {
        loop {
            let wait = {
                let mut inner = self.inner.lock().unwrap();
                if inner.state != HeadAttachState::Detaching {
                    inner.in_flight += 1;
                    return VolumeCommitGuard { ctrl: Arc::clone(self) };
                }
                self.changed.listen()
            };
            wait.await;
        }
    }
}

struct RevertStateGuard<'a> {
    ctrl: &'a VolumeHeadAttachment,
    revert_to: Option<HeadAttachState>,
}

impl RevertStateGuard<'_> {
    fn set_revert_to(&mut self, state: HeadAttachState) {
        self.revert_to = Some(state);
    }

    fn disarm(&mut self) {
        self.revert_to = None;
    }
}

impl Drop for RevertStateGuard<'_> {
    fn drop(&mut self) {
        if let Some(state) = self.revert_to.take() {
            let mut inner = self.ctrl.inner.lock().unwrap();
            inner.state = state;
            drop(inner);
            self.ctrl.changed.notify(usize::MAX);
        }
    }
}

impl VolumeHeadAttachment {
    /// Ensures `<C>head.wal == Some(volume_id)` in object storage and records `through` in
    /// `max_wal_commit`. Fast-paths to zero network I/O when already `Attached(volume_id)`.
    ///
    /// Executes `before_attach` (persisting the local `wal-attached` marker) while holding the
    /// exclusive `Attaching` state before issuing `writer.set_wal(Some(volume_id))`.
    pub async fn ensure_attached<B, F, Fut, E>(
        &self,
        writer: &Writer<B>,
        volume_id: [u8; 16],
        through: u64,
        before_attach: F,
    ) -> Result<(), Result<bucket_cell::Error, E>>
    where
        B: Bucket,
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<(), E>>,
    {
        loop {
            let action = {
                let mut inner = self.inner.lock().unwrap();
                match inner.state {
                    HeadAttachState::Attached(id) if id == volume_id => {
                        inner.max_wal_commit = inner.max_wal_commit.max(through);
                        return Ok(());
                    }
                    HeadAttachState::Attaching | HeadAttachState::Detaching => {
                        Err(self.changed.listen())
                    }
                    HeadAttachState::Detached
                    | HeadAttachState::Unknown
                    | HeadAttachState::Attached(_) => {
                        let prev = inner.state;
                        inner.state = HeadAttachState::Attaching;
                        Ok(prev)
                    }
                }
            };
            match action {
                Err(wait) => wait.await,
                Ok(prev) => {
                    // Before any remote CAS starts, cancelling or failing `before_attach` can
                    // safely restore `prev`.
                    let mut guard = RevertStateGuard { ctrl: self, revert_to: Some(prev) };
                    if let Err(err) = before_attach().await {
                        return Err(Err(err));
                    }
                    // Once we are about to send `set_wal(Some)`, cancellation or an uncertain
                    // error MUST leave `HeadAttachState::Unknown` so no subsequent write skips
                    // fencing reconciliation.
                    guard.set_revert_to(HeadAttachState::Unknown);
                    bucket_cell::buggify::maybe_yield("wal_volume::before_attach_cas").await;
                    let res = writer.set_wal(Some(volume_id)).await;
                    guard.disarm();
                    let mut inner = self.inner.lock().unwrap();
                    match res {
                        Ok(_) => {
                            inner.state = HeadAttachState::Attached(volume_id);
                            inner.max_wal_commit = inner.max_wal_commit.max(through);
                            drop(inner);
                            self.changed.notify(usize::MAX);
                            return Ok(());
                        }
                        Err(err) => {
                            inner.state = HeadAttachState::Unknown;
                            drop(inner);
                            self.changed.notify(usize::MAX);
                            return Err(Ok(err));
                        }
                    }
                }
            }
        }
    }

    /// Clears `<C>head.wal = None` via CAS if currently attached (or `Unknown`), no commit barrier
    /// is in flight, and `cold_acked >= max_wal_commit`. Runs `after_detach` (removing the local
    /// `wal-attached` marker) **while still in `Detaching`** before publishing `Detached` and
    /// waking writers, making marker cleanup strictly mutually exclusive with reattachment.
    pub async fn detach_if_caught_up<B, F, Fut>(
        &self,
        writer: &Writer<B>,
        cold_acked: u64,
        after_detach: F,
    ) -> Result<bool, bucket_cell::Error>
    where
        B: Bucket,
        F: FnOnce() -> Fut,
        Fut: Future<Output = ()>,
    {
        loop {
            let step = {
                let mut inner = self.inner.lock().unwrap();
                inner.cold_acked = inner.cold_acked.max(cold_acked);
                match inner.state {
                    HeadAttachState::Attached(_) | HeadAttachState::Unknown
                        if (!bucket_cell::rules().wal_detach_waits_in_flight
                            || inner.in_flight == 0)
                            && inner.cold_acked >= inner.max_wal_commit =>
                    {
                        inner.state = HeadAttachState::Detaching;
                        Ok(true)
                    }
                    HeadAttachState::Attaching | HeadAttachState::Detaching => {
                        Err(self.changed.listen())
                    }
                    HeadAttachState::Detached
                    | HeadAttachState::Attached(_)
                    | HeadAttachState::Unknown => Ok(false),
                }
            };
            match step {
                Err(wait) => wait.await,
                Ok(false) => return Ok(false),
                Ok(true) => {
                    // Any cancellation during `set_wal(None)` leaves `HeadAttachState::Unknown`
                    // (NEVER `Attached`) so a future writer cannot skip fencing via the 0-RTT
                    // fast path after a remote detach may already have landed.
                    let mut guard =
                        RevertStateGuard { ctrl: self, revert_to: Some(HeadAttachState::Unknown) };
                    bucket_cell::buggify::maybe_yield("wal_volume::before_detach_cas").await;
                    let res = writer.set_wal(None).await;
                    match res {
                        Ok(_) => {
                            // Remove the local `wal-attached` marker WHILE still holding
                            // `Detaching` so no reattaching writer can overlap marker deletion.
                            after_detach().await;
                            guard.disarm();
                            let mut inner = self.inner.lock().unwrap();
                            inner.state = HeadAttachState::Detached;
                            drop(inner);
                            self.changed.notify(usize::MAX);
                            return Ok(true);
                        }
                        Err(err) => {
                            guard.disarm();
                            let mut inner = self.inner.lock().unwrap();
                            inner.state = HeadAttachState::Unknown;
                            drop(inner);
                            self.changed.notify(usize::MAX);
                            return Err(err);
                        }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A cell whose bucket is below this build's write floor takes no write, its description's
    /// upgrade among them: the daemon's boot scan leaves it as it is, where failing would stop the
    /// daemon for one lagging member bucket (review 1488).
    #[test]
    fn a_cell_of_a_bucket_below_the_write_floor_needs_no_upgrade() {
        use formats::gates::{CURRENT_STORAGE, OLDEST_STORAGE, OLDEST_WRITABLE_STORAGE};
        let cell = DiscoveredCell {
            cell: CellId { tenant: 1, id: 1 },
            path: PathBuf::from("/cells/1/1"),
            description_version: crate::layout::FORMAT.oldest,
            bucket: None,
            has_unuploaded: false,
        };
        for storage in OLDEST_STORAGE..OLDEST_WRITABLE_STORAGE {
            assert_eq!(cell.needs_upgrade(storage), Ok(false), "storage {storage}");
        }
        for storage in OLDEST_WRITABLE_STORAGE..=CURRENT_STORAGE {
            assert_eq!(cell.needs_upgrade(storage), Ok(true), "storage {storage}");
        }
        // What this build can't read is no bucket it leaves alone: it says so.
        assert!(cell.needs_upgrade(CURRENT_STORAGE + 1).is_err());
        assert!(cell.needs_upgrade(OLDEST_STORAGE - 1).is_err());
    }

    struct WalVolumeGolden;

    impl formats::golden::Family for WalVolumeGolden {
        const FORMAT: formats::Format = FORMAT;

        fn write() -> Vec<(&'static str, Vec<u8>)> {
            // Deterministic RFC 9562 UUIDv7 (version 7, variant 10xx).
            let volume_id = [
                0x01, 0x95, 0x00, 0x00, 0x00, 0x01, 0x70, 0x00, 0x80, 0x00, 0xde, 0xad, 0xbe, 0xef,
                0x00, 0x01,
            ];
            let sb = VolumeSuperblock { volume_id };
            vec![("superblock", sb.encode().to_vec())]
        }

        fn written(version: u32, case: &str, bytes: &[u8]) -> Result<String, String> {
            if version != 1 {
                return Err(format!("no decoder of version {version}"));
            }
            Self::read_written(case, bytes)
        }

        fn read(case: &str, bytes: &[u8]) -> Result<(), String> {
            Self::read_written(case, bytes).map(drop)
        }

        fn fingerprint(_version: u32) -> Option<String> {
            Some(format!("{}\n", <VolumeSuperblock as formats::TypeFingerprint>::fingerprint()))
        }
    }

    impl WalVolumeGolden {
        fn read_written(case: &str, bytes: &[u8]) -> Result<String, String> {
            match case {
                "superblock" => VolumeSuperblock::decode(bytes)
                    .map(|sb| format!("{sb:#?}"))
                    .map_err(|err| format!("{err:#}")),
                _ => Err(format!("no file {case}")),
            }
        }
    }

    /// Board 19183: a boot's scan of its cells skips a description it can't read, whatever its
    /// bytes, as a crash leaves a deferred cell's (`crate::deferral`): garbage, none, a cut text.
    /// Failing on one failed every boot of its host for good.
    #[tokio::test]
    async fn discovery_skips_descriptions_it_cannot_read() {
        let dir = tempfile::tempdir().unwrap();
        let unreadable: [(&str, &[u8]); 3] = [
            ("0008wjm1g0005", &[0xbb, 0x9f, 0x00, 0xff, 0x41]),
            ("0008wjm1g0006", b""),
            ("0008wjm1g0007", b"cladefs cel"),
        ];
        for (cell, bytes) in unreadable {
            let cell_dir = dir.path().join("0000000000001").join(cell);
            std::fs::create_dir_all(&cell_dir).unwrap();
            std::fs::write(cell_dir.join(DESCRIPTION), bytes).unwrap();
        }
        // A readable cell beside them, which the scan goes on to find.
        let cell = CellId { tenant: 1, id: 0x1234 };
        let readable = CellFile {
            block_size: 4096,
            cell,
            bucket: Some("gs://cladefs-test/cells".to_owned()),
            capacity: 1 << 30,
            token: None,
            forced: None,
            forced_after: None,
            writer_copies: Vec::new(),
            kind: Some(bucket_cell::cell::Kind::Disk),
            version: None,
            ephemeral: false,
        };
        let cell_dir = dir
            .path()
            .join(base32_id::Padded(cell.tenant).to_string())
            .join(base32_id::Padded(cell.id).to_string());
        std::fs::create_dir_all(&cell_dir).unwrap();
        let text = readable.text_for_storage(formats::gates::CURRENT_STORAGE).unwrap();
        std::fs::write(cell_dir.join(DESCRIPTION), text).unwrap();
        let found = discover_cells(dir.path()).await.expect("a scan past unreadable descriptions");
        let named: Vec<CellId> = found.iter().map(|found| found.cell).collect();
        assert_eq!(
            named,
            [cell],
            "the readable cell alone, none named by an unreadable description"
        );
    }

    #[test]
    fn every_frozen_wal_volume_version_is_read() {
        formats::golden::check::<WalVolumeGolden>(env!("CARGO_MANIFEST_DIR"));
    }

    #[test]
    fn volume_superblock_roundtrip_and_rejects_corrupt() {
        let id = new_wal_uuid_v7();
        let encoded = VolumeSuperblock { volume_id: id }.encode();
        assert_eq!(VolumeSuperblock::decode(&encoded).unwrap(), VolumeSuperblock { volume_id: id });

        let mut bad_magic = encoded;
        bad_magic[0] ^= 0xff;
        assert!(VolumeSuperblock::decode(&bad_magic).is_err());

        let mut bad_flags = encoded;
        bad_flags[28] = 1;
        let crc = extent_frame::crc(&bad_flags[0..SECTOR_SIZE - 4]);
        bad_flags[SECTOR_SIZE - 4..SECTOR_SIZE].copy_from_slice(&crc.to_le_bytes());
        assert!(VolumeSuperblock::decode(&bad_flags).is_err());

        let mut bad_crc = encoded;
        bad_crc[SECTOR_SIZE - 1] ^= 1;
        assert!(VolumeSuperblock::decode(&bad_crc).is_err());

        assert!(VolumeSuperblock::decode(&encoded[..128]).is_err());
    }

    #[tokio::test]
    async fn legacy_ring_with_undrained_commit_frame_is_refused_without_creating_volume_sb() {
        use crate::posix_wal::format::{
            BATCH_HEADER_LEN, BATCH_MAGIC, ChunkKind, ENTRY_HEADER_LEN, EntryWire, PredecessorInfo,
            SEGMENT_MAGIC, SegmentHeader, Superblock, decode_batch_frame, encode_batch_frame,
            segment_filename,
        };
        use extent_keys::{KeyId, Salt, TAG_LEN};
        use std::io::Write as _;

        let dir = tempfile::tempdir().unwrap();
        let legacy_dir = dir.path().join("wal");
        std::fs::create_dir_all(&legacy_dir).unwrap();
        let wal_id = new_wal_uuid_v7();
        let sb = Superblock::new(wal_id, 64 << 10).unwrap();
        std::fs::write(legacy_dir.join(crate::posix_wal::format::SUPERBLOCK_FILE), sb.encode())
            .unwrap();

        // Write one valid legacy segment containing a non-Reset commit frame (un-drained tail).
        let seg_hdr = SegmentHeader {
            version: crate::posix_wal::format::FORMAT.current,
            sector_size: SECTOR_SIZE as u32,
            wal_id,
            segment_seq: 1,
            segment_bytes: 64 << 10,
            predecessor: PredecessorInfo::default(),
            flags: 0,
        };
        assert_eq!(&seg_hdr.encode()[0..8], &SEGMENT_MAGIC);
        let entry = EntryWire {
            cell: CellId { tenant: 1, id: 7 },
            head_epoch: 1,
            commit_seq: 1,
            key_id: KeyId { cell: 7, generation: 1 },
            kind: ChunkKind::Full,
            part_idx: 0,
            salt: Salt([0x11; 32]),
            tag: [0x22; TAG_LEN],
            ciphertext: vec![0x33; 64],
        };
        let (frame, _) = encode_batch_frame(wal_id, 1, 1, std::slice::from_ref(&entry)).unwrap();
        let seg_path = legacy_dir.join(segment_filename(1));
        {
            let mut f = std::fs::File::create(&seg_path).unwrap();
            f.write_all(&seg_hdr.encode()).unwrap();
            f.write_all(&frame).unwrap();
            f.set_len(64 << 10).unwrap();
        }

        let err = WalVolume::open(dir.path(), Some(&legacy_dir)).await.unwrap_err();
        let msg = format!("{err:#}");
        assert!(
            msg.contains("un-drained commit frames"),
            "expected refusal for un-drained legacy ring, got: {msg}"
        );
        assert!(
            !dir.path().join(SUPERBLOCK_FILE).exists(),
            "refused upgrade must not write volume.sb"
        );

        // Once the legacy segment is drained/removed, upgrade succeeds and holds legacy wal.lock!
        std::fs::remove_file(&seg_path).unwrap();
        let vol = WalVolume::open(dir.path(), Some(&legacy_dir)).await.unwrap();
        assert_eq!(vol.id(), wal_id);
        let legacy_lock = host_fs::aio::OpenOptions::new()
            .read(true)
            .write(true)
            .open(legacy_dir.join(LEGACY_LOCK_FILE))
            .await
            .unwrap();
        let lock_err = host_fs::aio::Flock::try_lock(legacy_lock).await.unwrap_err();
        assert_eq!(
            lock_err.kind(),
            io::ErrorKind::WouldBlock,
            "legacy wal.lock must stay held while WalVolume is open to fence older binaries"
        );
        vol.shutdown().await;

        // C1 regression: even AFTER `volume.sb` already exists from a prior upgrade, if a node
        // rolls back to a storage-8 binary that writes a ring-only commit frame (or leaves corrupt
        // non-zero bytes in `seg-000001.wal`) and then upgrades back, `WalVolume::open` MUST still
        // scan the legacy ring and refuse startup!
        {
            let mut f = std::fs::File::create(&seg_path).unwrap();
            f.write_all(&seg_hdr.encode()).unwrap();
            f.write_all(&frame).unwrap();
            f.set_len(64 << 10).unwrap();
        }
        let err = WalVolume::open(dir.path(), Some(&legacy_dir)).await.unwrap_err();
        let msg = format!("{err:#}");
        assert!(
            msg.contains("un-drained commit frames"),
            "existing volume.sb must STILL refuse un-drained legacy ring after rollback, got: {msg}"
        );
        // Corrupt non-zero batch header in the legacy ring must also be refused, never silently
        // treated as an empty tail.
        {
            let mut f = std::fs::File::create(&seg_path).unwrap();
            f.write_all(&seg_hdr.encode()).unwrap();
            f.write_all(&[0xde; 64]).unwrap();
            f.set_len(64 << 10).unwrap();
        }
        let err = WalVolume::open(dir.path(), Some(&legacy_dir)).await.unwrap_err();
        let msg = format!("{err:#}");
        assert!(
            msg.contains("malformed") || msg.contains("unverifiable"),
            "corrupt legacy ring frame must be refused, got: {msg}"
        );

        // Zero-length published legacy segment must be refused (C1).
        std::fs::write(&seg_path, &[]).unwrap();
        assert!(
            WalVolume::open(dir.path(), Some(&legacy_dir)).await.is_err(),
            "zero-length legacy segment must be refused"
        );

        // Zeroed sector 0 followed by an intact commit frame must be refused (C1).
        {
            let mut f = std::fs::File::create(&seg_path).unwrap();
            f.write_all(&[0u8; SECTOR_SIZE]).unwrap();
            f.write_all(&frame).unwrap();
            f.set_len(64 << 10).unwrap();
        }
        assert!(
            WalVolume::open(dir.path(), Some(&legacy_dir)).await.is_err(),
            "legacy segment with zeroed sector 0 and intact commit frame must be refused"
        );

        // Valid sector 0 followed by a zeroed sector 1 and an intact commit frame in sector 2
        // must be refused rather than stopping early on the zeroed batch header (C1).
        {
            let mut f = std::fs::File::create(&seg_path).unwrap();
            f.write_all(&seg_hdr.encode()).unwrap();
            f.write_all(&[0u8; SECTOR_SIZE]).unwrap();
            f.write_all(&frame).unwrap();
            f.set_len(64 << 10).unwrap();
        }
        assert!(
            WalVolume::open(dir.path(), Some(&legacy_dir)).await.is_err(),
            "legacy segment with zeroed batch sector followed by intact commit frame must be refused"
        );

        // In an intact stale batch, even an entry starting at a sector boundary
        // with a tenant ID that spells the batch magic is ordinary payload.
        std::fs::remove_file(seg_path).unwrap();
        let path = legacy_dir.join(segment_filename(2));
        let mut bytes = SegmentHeader { segment_seq: 2, ..seg_hdr }.encode().to_vec();
        let mut large = entry.clone();
        large.ciphertext.resize(SECTOR_SIZE - BATCH_HEADER_LEN - ENTRY_HEADER_LEN, 0x33);
        let mut aligned = entry.clone();
        aligned.cell.tenant = u64::from_le_bytes(BATCH_MAGIC);
        bytes.extend(encode_batch_frame(wal_id, 1, 1, &[large, aligned]).unwrap().0);
        assert_eq!(&bytes[2 * SECTOR_SIZE..2 * SECTOR_SIZE + 8], &BATCH_MAGIC);
        bytes.resize(64 << 10, 0);
        std::fs::write(&path, &bytes).unwrap();
        WalVolume::open(dir.path(), Some(&legacy_dir)).await.unwrap().shutdown().await;

        // Its salt can even match the CRC of the bytes before it (2^-32 for a random salt):
        // not naming this WAL, it is still stale payload, not a header to refuse.
        let crc = extent_frame::crc(&bytes[2 * SECTOR_SIZE..2 * SECTOR_SIZE + 60]);
        bytes[2 * SECTOR_SIZE + 60..2 * SECTOR_SIZE + 64].copy_from_slice(&crc.to_le_bytes());
        std::fs::write(&path, &bytes).unwrap();
        WalVolume::open(dir.path(), Some(&legacy_dir)).await.unwrap().shutdown().await;
        assert_eq!(std::fs::read(&path).unwrap(), bytes);

        // Overwrite the second sector *inside* the stale batch. Trusting its length
        // would skip the batch with the current segment sequence.
        let current = encode_batch_frame(wal_id, 2, 3, &[entry.clone()]).unwrap().0;
        bytes[2 * SECTOR_SIZE..3 * SECTOR_SIZE].copy_from_slice(&current);
        std::fs::write(&path, &bytes).unwrap();
        let err = WalVolume::open(dir.path(), Some(&legacy_dir)).await.unwrap_err();
        assert!(format!("{err:#}").contains("recycled tail"), "{err:#}");
        assert_eq!(std::fs::read(&path).unwrap(), bytes);

        // A batch of the current generation right after an intact stale one: the end of
        // the stale frame is a sector boundary like any other.
        let mut bytes = SegmentHeader { segment_seq: 2, ..seg_hdr }.encode().to_vec();
        bytes.extend(&frame);
        let at = bytes.len();
        bytes.extend(&current);
        bytes.resize(64 << 10, 0);
        std::fs::write(&path, &bytes).unwrap();
        let err = WalVolume::open(dir.path(), Some(&legacy_dir)).await.unwrap_err();
        assert!(format!("{err:#}").contains("recycled tail"), "{err:#}");
        assert_eq!(std::fs::read(&path).unwrap(), bytes);

        // The same batch with its header damaged, magic, WAL and sequences intact: the old
        // release takes it for a torn tail and never replays it, so neither is it refused
        // here (`verify_tail`). With no batch of this generation the ring stays in place.
        bytes[at + 60] ^= 1;
        std::fs::write(&path, &bytes).unwrap();
        WalVolume::open(dir.path(), Some(&legacy_dir)).await.unwrap().shutdown().await;
        assert_eq!(std::fs::read(&path).unwrap(), bytes);

        // The same batch written whole with a version this build does not know: a matching
        // CRC tells it from stale bytes, so it is refused by name, not passed over (doc-28).
        bytes[at + 60] ^= 1;
        bytes[at + 8..at + 12].copy_from_slice(&u32::MAX.to_le_bytes());
        let crc = extent_frame::crc(&bytes[at..at + 60]);
        bytes[at + 60..at + 64].copy_from_slice(&crc.to_le_bytes());
        std::fs::write(&path, &bytes).unwrap();
        let err = WalVolume::open(dir.path(), Some(&legacy_dir)).await.unwrap_err();
        let refused = err.chain().find_map(|cause| match cause.downcast_ref() {
            Some(crate::posix_wal::format::FormatError::UnsupportedVersion(refused)) => {
                Some(*refused)
            }
            _ => None,
        });
        assert_eq!(
            refused,
            Some(formats::Refused { format: crate::posix_wal::format::FORMAT, found: u32::MAX }),
            "{err:#}"
        );
        assert_eq!(std::fs::read(&path).unwrap(), bytes);

        // A batch of this generation nested in the ciphertext of an intact stale frame, at a
        // sector boundary: the stale frame's CRCs hold, yet its length proves nothing.
        let mut nest = entry.clone();
        nest.ciphertext = vec![0x33; SECTOR_SIZE - BATCH_HEADER_LEN - ENTRY_HEADER_LEN];
        nest.ciphertext.extend(&current);
        let stale = encode_batch_frame(wal_id, 1, 1, &[nest]).unwrap().0;
        decode_batch_frame(&stale).unwrap();
        let mut bytes = SegmentHeader { segment_seq: 2, ..seg_hdr }.encode().to_vec();
        bytes.extend(&stale);
        assert_eq!(&bytes[2 * SECTOR_SIZE..3 * SECTOR_SIZE], &current[..]);
        bytes.resize(64 << 10, 0);
        std::fs::write(&path, &bytes).unwrap();
        let err = WalVolume::open(dir.path(), Some(&legacy_dir)).await.unwrap_err();
        assert!(format!("{err:#}").contains("recycled tail"), "{err:#}");
        assert_eq!(std::fs::read(&path).unwrap(), bytes);
    }

    #[test]
    fn cancelled_detach_transitions_to_unknown_and_disables_zero_rtt_attach_fast_path() {
        let vol_id = new_wal_uuid_v7();
        let ctrl = VolumeHeadAttachment::new(Some(vol_id), 10, 10);
        assert!(ctrl.is_attached_to(vol_id));
        // Simulate entering Detaching and dropping RevertStateGuard (as when a caller cancels
        // `detach_if_caught_up` mid-CAS after the remote PUT may have landed).
        {
            let mut inner = ctrl.inner.lock().unwrap();
            inner.state = HeadAttachState::Detaching;
            drop(inner);
            let _guard =
                RevertStateGuard { ctrl: &ctrl, revert_to: Some(HeadAttachState::Unknown) };
        }
        assert!(
            !ctrl.is_attached_to(vol_id),
            "cancelled detach must leave Unknown, NEVER Attached"
        );
        assert_eq!(ctrl.inner.lock().unwrap().state, HeadAttachState::Unknown);
        assert!(ctrl.can_detach(), "Unknown state with caught-up cold_acked remains detachable");
    }
}
