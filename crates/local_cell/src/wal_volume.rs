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

use crate::layout::{CellFile, DESCRIPTION, LOGS, OPEN_SEGMENTS, SEGMENTS, format_for_storage};
use anyhow::{Context as _, Error, bail, ensure};
use bucket_cell::Bucket;
use bucket_cell::layout::{CellId, format_wal_uuid, new_wal_uuid_v7};
use bucket_cell::writer::Writer;
use event_listener::Event;
use std::future::Future;
use std::io::{self, Read as _, Seek as _};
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
fn read_regular_bounded_sync(path: &Path, max_len: usize) -> Result<Vec<u8>, Error> {
    let meta =
        host_fs::symlink_metadata(path).with_context(|| format!("stating {}", path.display()))?;
    ensure!(!meta.file_type().is_symlink(), "refusing symlink {}", path.display());
    ensure!(meta.is_file(), "refusing non-regular file {}", path.display());
    ensure!(
        meta.len() <= max_len as u64,
        "{} is {} bytes, exceeding maximum {max_len}",
        path.display(),
        meta.len()
    );
    let file = host_fs::File::open(path).with_context(|| format!("opening {}", path.display()))?;
    let mut bytes = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0).min(max_len));
    file.take((max_len as u64).saturating_add(1))
        .read_to_end(&mut bytes)
        .with_context(|| format!("reading {}", path.display()))?;
    ensure!(
        bytes.len() <= max_len,
        "{} grew past maximum {max_len} bytes while reading",
        path.display()
    );
    Ok(bytes)
}

async fn read_regular_bounded(path: &Path, max_len: usize) -> Result<Vec<u8>, Error> {
    let owned = path.to_path_buf();
    host_fs::blocking_async(move || read_regular_bounded_sync(&owned, max_len)).await
}

async fn acquire_exclusive_lock(
    lock_path: &Path,
    label: &Path,
) -> Result<host_fs::aio::Flock, Error> {
    if let Ok(meta) = host_fs::aio::symlink_metadata(lock_path).await {
        ensure!(!meta.file_type().is_symlink(), "refusing symlink lock {}", lock_path.display());
        ensure!(meta.is_file(), "refusing non-regular lock {}", lock_path.display());
    }
    let lock_file = host_fs::aio::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(lock_path)
        .await
        .with_context(|| format!("opening {}", lock_path.display()))?;
    host_fs::aio::Flock::try_lock(lock_file).await.map_err(|err| {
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

/// Scans legacy `seg-*.wal` files in `legacy_dir` before upgrading `wal.sb` -> `volume.sb` so an
/// upgrade never silently abandons acknowledged ring-only commits. Fails hard if any legacy
/// segment matching `wal_id` still contains valid non-`Reset` commit frames or cannot be verified.
fn ensure_legacy_ring_drained(
    legacy_dir: &Path,
    wal_id: [u8; 16],
    expected_segment_bytes: u64,
) -> Result<(), Error> {
    use crate::posix_wal::format::{
        BATCH_HEADER_LEN, BatchHeader, ChunkKind, MAX_BATCH_FRAME_BYTES, SECTOR_SIZE as WAL_SECTOR,
        SEGMENT_MAGIC, SegmentHeader, parse_segment_filename, scan_batch_frame_meta,
    };

    let entries = match host_fs::read_dir(legacy_dir) {
        Ok(e) => e,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(err) => {
            return Err(
                Error::new(err).context(format!("reading legacy WAL {}", legacy_dir.display()))
            );
        }
    };
    let mut segments: Vec<(u64, PathBuf)> = Vec::new();
    for entry in entries {
        let entry = entry.with_context(|| format!("iterating {}", legacy_dir.display()))?;
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else { continue };
        let Some(seq) = parse_segment_filename(name_str) else { continue };
        let path = entry.path();
        let meta = host_fs::symlink_metadata(&path)
            .with_context(|| format!("stating legacy WAL segment {}", path.display()))?;
        ensure!(
            !meta.file_type().is_symlink() && meta.is_file(),
            "refusing non-regular legacy WAL segment {}",
            path.display()
        );
        segments.push((seq, path));
    }
    segments.sort_by_key(|(seq, _)| *seq);

    for (file_seq, path) in segments {
        let mut file = host_fs::File::open(&path)
            .with_context(|| format!("opening legacy WAL segment {}", path.display()))?;
        let file_len = file
            .metadata()
            .with_context(|| format!("stating legacy WAL segment {}", path.display()))?
            .len();
        // Legacy PosixWal preallocates every published `seg-*.wal` to `superblock.segment_bytes`
        // and syncs its sector-0 header before publishing: refuse zero-length, truncated, or
        // mismatched-size files as unverifiable (C1).
        ensure!(
            file_len == expected_segment_bytes && file_len >= WAL_SECTOR as u64,
            "legacy WAL segment {} has unexpected size {file_len} (expected \
             {expected_segment_bytes}); refuse to abandon unverifiable legacy WAL state",
            path.display(),
        );
        let mut sec0 = [0u8; WAL_SECTOR];
        file.read_exact(&mut sec0)
            .with_context(|| format!("reading header of {}", path.display()))?;
        ensure!(
            sec0.get(0..8) == Some(&SEGMENT_MAGIC),
            "legacy WAL segment {} has unexpected or zeroed header magic; refuse to abandon \
             unverifiable legacy WAL state",
            path.display(),
        );
        let header = SegmentHeader::decode(&sec0)
            .with_context(|| format!("decoding legacy WAL segment header {}", path.display()))?;
        ensure!(
            header.wal_id == wal_id
                && header.segment_seq == file_seq
                && header.segment_bytes == expected_segment_bytes,
            "legacy WAL segment {} header mismatch (wal_id/seq/size); refuse to abandon \
             unverifiable legacy WAL state",
            path.display(),
        );
        let scan_end = expected_segment_bytes;
        let mut offset = WAL_SECTOR as u64;
        let mut clean_tail_stop = false;
        while offset.saturating_add(BATCH_HEADER_LEN as u64) <= scan_end {
            file.seek(io::SeekFrom::Start(offset))
                .with_context(|| format!("seeking {} to {offset}", path.display()))?;
            let mut bh_bytes = [0u8; BATCH_HEADER_LEN];
            file.read_exact(&mut bh_bytes).with_context(|| {
                format!("reading batch header in {} at {offset}", path.display())
            })?;
            // Clean unused tail of a preallocated legacy segment must be all-zero through
            // `scan_end`: verify the entire remainder rather than stopping at one zeroed header,
            // so a zeroed sector followed by intact current-generation commits is refused (C1).
            if bh_bytes.iter().all(|&b| b == 0) {
                let mut check_off = offset;
                let mut buf = vec![0u8; 64 << 10];
                file.seek(io::SeekFrom::Start(check_off))
                    .with_context(|| format!("seeking {} to {check_off}", path.display()))?;
                while check_off < scan_end {
                    let take = usize::try_from((scan_end - check_off).min(buf.len() as u64))
                        .context("legacy tail chunk length")?;
                    file.read_exact(&mut buf[..take]).with_context(|| {
                        format!("verifying zeroed tail in {} at {check_off}", path.display())
                    })?;
                    ensure!(
                        buf[..take].iter().all(|&b| b == 0),
                        "legacy WAL segment {} has non-zero bytes past zeroed header at {offset} \
                         (found near {check_off}); refuse to abandon unverifiable legacy WAL state",
                        path.display(),
                    );
                    check_off = check_off.saturating_add(take as u64);
                }
                clean_tail_stop = true;
                break;
            }
            let bh = BatchHeader::decode(&bh_bytes).with_context(|| {
                format!(
                    "malformed or unverifiable batch header in legacy WAL segment {} at {offset}; \
                     refusing to abandon legacy WAL state",
                    path.display(),
                )
            })?;
            if bh.wal_id != wal_id || bh.segment_seq != file_seq {
                // Stale recycled tail from an earlier generation: only accept if the magic/CRC
                // decoded cleanly AND its segment_seq is strictly older than this segment;
                // otherwise refuse unverifiable state.
                ensure!(
                    bh.wal_id == wal_id && bh.segment_seq < file_seq,
                    "unexpected batch header generation in legacy WAL segment {} at {offset}",
                    path.display(),
                );
                clean_tail_stop = true;
                break;
            }
            let frame_bytes = bh.frame_bytes().with_context(|| {
                format!("invalid legacy batch frame length in {} at {offset}", path.display())
            })?;
            ensure!(
                frame_bytes <= MAX_BATCH_FRAME_BYTES
                    && offset.saturating_add(frame_bytes as u64) <= scan_end,
                "legacy batch frame in {} at {offset} exceeds segment bounds ({frame_bytes} bytes)",
                path.display(),
            );
            let mut frame = vec![0u8; frame_bytes];
            file.seek(io::SeekFrom::Start(offset))
                .with_context(|| format!("seeking {} to {offset}", path.display()))?;
            file.read_exact(&mut frame).with_context(|| {
                format!("reading batch frame in {} at {offset}", path.display())
            })?;
            let (_, metas, consumed) = scan_batch_frame_meta(&frame).with_context(|| {
                format!(
                    "corrupt or unverifiable batch frame in legacy WAL segment {} at {offset}; \
                     refusing to abandon legacy WAL state",
                    path.display(),
                )
            })?;
            for meta in metas {
                if meta.kind != ChunkKind::Reset {
                    bail!(
                        "legacy POSIX WAL at {} still contains un-drained commit frames \
                         (segment {}, batch {}, cell {}); drain with the previous cladefsd \
                         release (cladefsctl sync / DrainMode::Bucket) and clear legacy seg-*.wal \
                         files before upgrading to durable cell_dir volumes",
                        legacy_dir.display(),
                        file_seq,
                        bh.batch_seq,
                        meta.cell,
                    );
                }
            }
            offset = offset.saturating_add(consumed as u64);
        }
        // Reject any truncated non-zero trailing bytes shorter than `BATCH_HEADER_LEN` (C1).
        if !clean_tail_stop && offset < scan_end {
            let rem = usize::try_from(scan_end - offset).context("legacy segment tail length")?;
            let mut tail = vec![0u8; rem];
            file.seek(io::SeekFrom::Start(offset))
                .with_context(|| format!("seeking {} to {offset}", path.display()))?;
            file.read_exact(&mut tail).with_context(|| {
                format!("reading trailing bytes in {} at {offset}", path.display())
            })?;
            ensure!(
                tail.iter().all(|&b| b == 0),
                "legacy WAL segment {} has truncated non-zero trailing bytes at {offset}; \
                 refuse to abandon unverifiable legacy WAL state",
                path.display(),
            );
        }
    }
    Ok(())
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
        let legacy_sb_path = match legacy_wal_dir {
            Some(legacy_dir) => {
                let candidate = legacy_dir.join(crate::posix_wal::format::SUPERBLOCK_FILE);
                match host_fs::aio::symlink_metadata(&candidate).await {
                    Ok(meta) => {
                        ensure!(
                            !meta.file_type().is_symlink() && meta.is_file(),
                            "refusing non-regular legacy superblock {}",
                            candidate.display()
                        );
                        let legacy_lock_path = legacy_dir.join(LEGACY_LOCK_FILE);
                        let legacy_lock =
                            acquire_exclusive_lock(&legacy_lock_path, legacy_dir).await?;
                        locks.push(Arc::new(legacy_lock));
                        Some((legacy_dir.to_path_buf(), candidate))
                    }
                    Err(err) if err.kind() == io::ErrorKind::NotFound => None,
                    Err(err) => {
                        return Err(
                            Error::new(err).context(format!("stating {}", candidate.display()))
                        );
                    }
                }
            }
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

        // Whenever a legacy `wal.sb` exists, ALWAYS verify that the legacy ring contains zero
        // un-drained commit frames (even if `volume.sb` already exists from a prior upgrade, in
        // case the node rolled back to an older storage-8 binary that wrote ring-only commits and
        // then upgraded back; C1).
        let legacy_wal_id = if let Some((legacy_dir, legacy_sb)) = legacy_sb_path {
            let bytes = read_regular_bounded(&legacy_sb, SECTOR_SIZE)
                .await
                .with_context(|| format!("reading legacy {}", legacy_sb.display()))?;
            let decoded = crate::posix_wal::format::Superblock::decode(&bytes)
                .with_context(|| format!("decoding legacy {}", legacy_sb.display()))?;
            let scan_dir = legacy_dir.clone();
            let wal_id = decoded.wal_id;
            let expected_seg_bytes = decoded.segment_bytes;
            host_fs::blocking_async(move || {
                ensure_legacy_ring_drained(&scan_dir, wal_id, expected_seg_bytes)
            })
            .await?;
            Some((legacy_dir, decoded.wal_id))
        } else {
            None
        };

        let sb_path = root.join(SUPERBLOCK_FILE);
        let volume_id = match host_fs::aio::symlink_metadata(&sb_path).await {
            Ok(_) => {
                let bytes = read_regular_bounded(&sb_path, SECTOR_SIZE)
                    .await
                    .with_context(|| format!("reading {}", sb_path.display()))?;
                let existing_id = VolumeSuperblock::decode(&bytes)
                    .with_context(|| format!("decoding {}", sb_path.display()))?
                    .volume_id;
                if let Some((legacy_dir, legacy_id)) = legacy_wal_id {
                    ensure!(
                        existing_id == legacy_id,
                        "durable volume {} at {} does not match legacy wal.sb {} at {}",
                        format_wal_uuid(existing_id),
                        sb_path.display(),
                        format_wal_uuid(legacy_id),
                        legacy_dir.display(),
                    );
                }
                existing_id
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                let volume_id = match legacy_wal_id {
                    Some((legacy_dir, wal_id)) => {
                        log::info!(
                            "cladefs: upgraded drained legacy POSIX WAL volume {} at {} to durable \
                             volume at {}",
                            format_wal_uuid(wal_id),
                            legacy_dir.display(),
                            root.display(),
                        );
                        wal_id
                    }
                    None => new_wal_uuid_v7(),
                };
                let encoded = VolumeSuperblock { volume_id }.encode();
                write_superblock_atomic(&root, &tmp_sb, &sb_path, &encoded).await?;
                volume_id
            }
            Err(err) => {
                return Err(Error::new(err).context(format!("stating {}", sb_path.display())));
            }
        };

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
    pub fn needs_upgrade(&self, owning_storage: u32) -> bool {
        self.description_version < format_for_storage(owning_storage)
    }
}

/// Walks `<cells_dir>/<tenant>/<cell>/` in O(cells) at daemon startup using bounded regular-file
/// reads and strict symlink refusal.
///
/// Reports every bucket-backed writable cell together with its description version, bucket URL,
/// and whether it currently holds un-uploaded local segments/logs or a `wal-attached` marker
/// (boards 17308, 17310).
pub fn discover_cells(cells_dir: &Path) -> Result<Vec<DiscoveredCell>, Error> {
    let mut out = Vec::new();
    let entries = match host_fs::read_dir(cells_dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(out),
        Err(err) => {
            return Err(Error::new(err).context(format!("reading {}", cells_dir.display())));
        }
    };
    for tenant_entry in entries {
        let tenant_entry = tenant_entry?;
        let tenant_path = tenant_entry.path();
        let tenant_meta = match host_fs::symlink_metadata(&tenant_path) {
            Ok(meta) => meta,
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(err) => {
                return Err(Error::new(err).context(format!("stating {}", tenant_path.display())));
            }
        };
        if tenant_meta.file_type().is_symlink() || !tenant_meta.is_dir() {
            continue;
        }
        let cell_entries = match host_fs::read_dir(&tenant_path) {
            Ok(e) => e,
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(err) => {
                return Err(Error::new(err).context(format!("reading {}", tenant_path.display())));
            }
        };
        for cell_entry in cell_entries {
            let cell_entry = cell_entry?;
            let cell_path = cell_entry.path();
            let cell_meta = match host_fs::symlink_metadata(&cell_path) {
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
            if host_fs::exists(&cell_path.join(crate::cell::UNMADE))?
                || host_fs::exists(&cell_path.join("store.deleted"))?
            {
                continue;
            }
            let desc_path = cell_path.join(DESCRIPTION);
            let raw = match read_regular_bounded_sync(
                &desc_path,
                crate::MAX_DESCRIPTION_BYTES as usize,
            ) {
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
            let text = String::from_utf8(raw)
                .with_context(|| format!("non-utf8 cell description at {}", desc_path.display()))?;
            let (current_version, file) = match CellFile::parse_with_version(&text) {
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
            let has_unuploaded = cell_has_unuploaded_local_files(&cell_path)?;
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
pub fn upgrade_cell_description(cell_path: &Path, owning_storage: u32) -> Result<bool, Error> {
    let target_format = format_for_storage(owning_storage);
    let desc_path = cell_path.join(DESCRIPTION);
    let raw = read_regular_bounded_sync(&desc_path, crate::MAX_DESCRIPTION_BYTES as usize)?;
    let text = String::from_utf8(raw)
        .with_context(|| format!("non-utf8 cell description at {}", desc_path.display()))?;
    let (current_version, file) = CellFile::parse_with_version(&text)
        .with_context(|| format!("parsing cell description at {}", desc_path.display()))?;
    if current_version >= target_format {
        return Ok(false);
    }
    let new_text = file.text_for_storage(owning_storage)?;
    rewrite_description_atomic(cell_path, &new_text)?;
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
pub fn cell_has_unuploaded_local_files(cell_dir: &Path) -> Result<bool, Error> {
    match host_fs::symlink_metadata(&cell_dir.join(WAL_ATTACHED)) {
        Ok(meta) => {
            ensure!(!meta.file_type().is_symlink(), "refusing symlink {WAL_ATTACHED}");
            return Ok(true);
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(err.into()),
    }
    for sub in [SEGMENTS, OPEN_SEGMENTS, LOGS] {
        let dir = cell_dir.join(sub);
        if dir_has_any_file(&dir, 0)? {
            return Ok(true);
        }
    }
    Ok(false)
}

fn dir_has_any_file(root: &Path, depth: usize) -> Result<bool, Error> {
    ensure!(
        depth <= MAX_CELL_SUBDIR_DEPTH,
        "cell directory nesting exceeded maximum depth ({MAX_CELL_SUBDIR_DEPTH}) at {}",
        root.display()
    );
    let entries = match host_fs::read_dir(root) {
        Ok(entries) => entries,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(err) => return Err(Error::new(err).context(format!("reading {}", root.display()))),
    };
    for entry in entries {
        let entry = entry?;
        let path = entry.path();
        let meta = match host_fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(err) => return Err(Error::new(err).context(format!("stating {}", path.display()))),
        };
        ensure!(!meta.file_type().is_symlink(), "refusing symlink {}", path.display());
        if meta.is_dir() {
            if dir_has_any_file(&path, depth + 1)? {
                return Ok(true);
            }
        } else {
            return Ok(true);
        }
    }
    Ok(false)
}

fn rewrite_description_atomic(cell_dir: &Path, new_text: &str) -> Result<(), Error> {
    let tmp = cell_dir.join("store.upgrade.tmp");
    let dest = cell_dir.join(DESCRIPTION);
    // Remove any stale temp file (or symlink) first, then use `create_new(true)` (`O_EXCL`) so we
    // never follow a symlink when writing the replacement description (H7).
    match host_fs::remove_file(&tmp) {
        Ok(()) => {}
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(Error::new(err).context(format!("removing stale {}", tmp.display())));
        }
    }
    {
        use std::io::Write as _;
        let mut f = host_fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
            .with_context(|| format!("creating {}", tmp.display()))?;
        f.write_all(new_text.as_bytes()).with_context(|| format!("writing {}", tmp.display()))?;
        f.sync_data().with_context(|| format!("syncing {}", tmp.display()))?;
    }
    host_fs::rename(&tmp, &dest)
        .with_context(|| format!("renaming {} -> {}", tmp.display(), dest.display()))?;
    host_fs::sync_dir(cell_dir).with_context(|| format!("syncing {}", cell_dir.display()))?;
    Ok(())
}

/// Counts `(cells_with_unuploaded, total_local_bytes)` across all cells under `cells_dir` for
/// `DrainMode::Wal` shutdown logging (board 17273).
pub fn unuploaded_volume_summary(cells_dir: &Path) -> (usize, u64) {
    // Diagnostic-only shutdown summary: log nothing and return zero if the directory disappeared.
    let Ok(cells) = discover_cells(cells_dir) else {
        return (0, 0);
    };
    let mut count = 0usize;
    let mut bytes = 0u64;
    for c in cells {
        if c.has_unuploaded {
            count += 1;
            bytes = bytes.saturating_add(dir_tree_bytes(&c.path, 0));
        }
    }
    (count, bytes)
}

fn dir_tree_bytes(root: &Path, depth: usize) -> u64 {
    if depth > MAX_CELL_SUBDIR_DEPTH {
        return 0;
    }
    let mut sum = 0u64;
    // Diagnostic-only byte count for shutdown logging; skip entries removed concurrently.
    let Ok(entries) = host_fs::read_dir(root) else {
        return 0;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if let Ok(meta) = host_fs::symlink_metadata(&path) {
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_dir() {
                sum = sum.saturating_add(dir_tree_bytes(&path, depth + 1));
            } else {
                sum = sum.saturating_add(meta.len());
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
            ChunkKind, EntryWire, PredecessorInfo, SEGMENT_MAGIC, SegmentHeader, Superblock,
            encode_batch_frame, segment_filename,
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
        let (frame, _) = encode_batch_frame(wal_id, 1, 1, &[entry]).unwrap();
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
