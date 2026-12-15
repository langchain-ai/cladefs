// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Diff overlays: sparse files of a VM's pages over its memory cell's image.

use super::*;

/// Maximum number of diff files accepted in a single `ServeMemory` request.
pub(super) const MAX_DIFF_FILES: usize = 64;

/// Window size for streaming `apply_diff_files` overlays: bounds both the per-window span map and
/// `BlockDevice`'s uncommitted dirty block heap to ~16 MiB before staging (hotbed review 254
/// finding 1376, board 15220).
pub(super) const DIFF_WINDOW: u64 = 16 << 20;

/// Validated sparse memory diff files opened in `ServeMemory` and applied inside `Vm::connect`
/// only after the VM's handshake guest RAM layout matches `len` (hotbed review 259 finding 1411).
#[derive(Debug)]
pub struct DiffOverlay {
    // External VM memory diff files are opened outside the simulation.
    pub(super) files: Vec<std::fs::File>,
    pub(super) len: u64,
}

/// Opens and validates sparse memory diff files `diff_files` (oldest first, each matching the VM's
/// guest RAM length, up to the memory cell's image size) without mutating `embedded` (board 14631,
/// hotbed review 259 finding 1411).
///
/// Opens files with `O_NONBLOCK` before verifying `is_file()` so a FIFO never blocks `ServeMemory`,
/// and probes `SEEK_DATA` upfront so a filesystem rejecting sparse seeks fails with `ENOTSUP`.
pub fn open_diff_files(
    embedded: &Arc<EmbeddedCell>,
    diff_files: &[std::path::PathBuf],
) -> Result<Option<DiffOverlay>, Errno> {
    // External VM memory diff files are opened outside the simulation.
    use std::os::unix::fs::OpenOptionsExt as _;
    if diff_files.is_empty() {
        return Ok(None);
    }
    if diff_files.len() > MAX_DIFF_FILES {
        log::warn!("cladefsd: {} diff_files exceeds limit {MAX_DIFF_FILES}", diff_files.len());
        return Err(Errno::EINVAL);
    }
    let blocks = open_blocks_read_only(embedded).map_err(|err| {
        log::error!("cladefsd: opening memory cell read-only for diff_files: {err}");
        Errno::EIO
    })?;
    let ps = page_size();
    let image_size = blocks.size().map_err(|err| {
        log::error!("cladefsd: sizing memory cell for diff_files: {err:#}");
        Errno::EIO
    })?;
    if image_size == 0 || !image_size.is_multiple_of(ps) {
        log::warn!("cladefsd: diff_files on memory image of {image_size} bytes");
        return Err(Errno::EINVAL);
    }
    // Validate every diff file up front before writing anything to the cell.
    let mut files = Vec::with_capacity(diff_files.len());
    let mut diff_len: Option<u64> = None;
    for path in diff_files {
        // `O_NONBLOCK` prevents blocking indefinitely if `path` is a FIFO (hotbed review 254
        // finding 1377); external VM diff files are read outside the simulation.
        let file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(path)
            .map_err(|err| {
                log::warn!("cladefsd: opening diff file {}: {err}", path.display());
                err.raw_os_error().map_or(Errno::EIO, Errno::from_raw)
            })?;
        let meta = file
            .metadata()
            .map_err(|err| err.raw_os_error().map_or(Errno::EIO, Errno::from_raw))?;
        let len = meta.len();
        if !meta.is_file() || len == 0 || !len.is_multiple_of(ps) || len > image_size {
            log::warn!(
                "cladefsd: diff file {} is {len} bytes (file={}), image is {image_size}",
                path.display(),
                meta.is_file()
            );
            return Err(Errno::EINVAL);
        }
        if let Some(prev) = diff_len
            && prev != len
        {
            log::warn!(
                "cladefsd: diff file {} is {len} bytes, expected {prev} like earlier diffs",
                path.display()
            );
            return Err(Errno::EINVAL);
        }
        diff_len = Some(len);
        // Verify the underlying filesystem has reliable per-page `SEEK_DATA`/`SEEK_HOLE` support
        // (board 15219) and probe both `SEEK_DATA` and `SEEK_HOLE` upfront so unsupported mounts
        // (such as FUSE lacking `FUSE_LSEEK`, vfat, ramfs, or >page-size block filesystems) fail
        // with `ENOTSUP` before we mutate the cell (hotbed review 254 finding 1375).
        verify_sparse_filesystem(&file, ps)?;
        match sparse_seek(&file, 0, libc::SEEK_DATA) {
            Ok(data_start) => match sparse_seek(&file, data_start, libc::SEEK_HOLE) {
                Ok(_) => {}
                Err(err) if matches!(err.raw_os_error(), Some(libc::EINVAL | libc::EOPNOTSUPP)) => {
                    log::warn!(
                        "cladefsd: diff file {} filesystem does not support SEEK_HOLE: {err}",
                        path.display()
                    );
                    return Err(Errno::ENOTSUP);
                }
                Err(err) => {
                    log::warn!("cladefsd: probing SEEK_HOLE on {}: {err}", path.display());
                    return Err(err.raw_os_error().map_or(Errno::EIO, Errno::from_raw));
                }
            },
            Err(err) if err.raw_os_error() == Some(libc::ENXIO) => {}
            Err(err) if matches!(err.raw_os_error(), Some(libc::EINVAL | libc::EOPNOTSUPP)) => {
                log::warn!(
                    "cladefsd: diff file {} filesystem does not support SEEK_DATA: {err}",
                    path.display()
                );
                return Err(Errno::ENOTSUP);
            }
            Err(err) => {
                log::warn!("cladefsd: probing SEEK_DATA on {}: {err}", path.display());
                return Err(err.raw_os_error().map_or(Errno::EIO, Errno::from_raw));
            }
        }
        files.push(file);
    }
    Ok(Some(DiffOverlay { files, len: diff_len.expect("non-empty diff_files") }))
}

#[cfg(target_os = "linux")]
pub(super) const TMPFS_MAGIC: u64 = 0x0102_1994;

#[cfg(target_os = "linux")]
pub(super) const EXT4_SUPER_MAGIC: u64 = 0xef53;

#[cfg(target_os = "linux")]
pub(super) const XFS_SUPER_MAGIC: u64 = 0x5846_5342;

#[cfg(target_os = "linux")]
pub(super) const BTRFS_SUPER_MAGIC: u64 = 0x9123_683e;

#[cfg(target_os = "linux")]
pub(super) const F2FS_SUPER_MAGIC: u64 = 0xf2f5_2010;

#[cfg(target_os = "linux")]
pub(super) const BCACHEFS_SUPER_MAGIC: u64 = 0xca45_1a4e;

#[cfg(target_os = "linux")]
pub(super) const CLADEFS_MAGIC: u64 = 0x4678_4673;

/// Pure decision rule for [`verify_sparse_filesystem`] on Linux (board 15219, review 265 findings
/// 1458 & 1459): accepts only filesystems whose allocation unit is at most `ps` and whose kernel
/// driver implements exact `SEEK_DATA`/`SEEK_HOLE` without converting explicit all-zero writes
/// into holes (rejecting FUSE, OverlayFS, ZFS, vfat, ramfs, hugetlbfs, NFS, etc.).
#[cfg(target_os = "linux")]
pub(super) fn sparse_fs_supported(fs_type: u64, bsize: u64, frsize: u64, ps: u64) -> bool {
    let gran = bsize.max(frsize);
    if gran == 0 || gran > ps {
        return false;
    }
    matches!(
        fs_type,
        TMPFS_MAGIC
            | EXT4_SUPER_MAGIC
            | XFS_SUPER_MAGIC
            | BTRFS_SUPER_MAGIC
            | F2FS_SUPER_MAGIC
            | BCACHEFS_SUPER_MAGIC
            | CLADEFS_MAGIC
    )
}

/// Verifies that `file`'s filesystem provides reliable per-page `SEEK_DATA`/`SEEK_HOLE` hole
/// reporting before treating allocated zero bytes as explicit clears (board 15219).
#[cfg(target_os = "linux")]
pub(super) fn verify_sparse_filesystem(file: &File, ps: u64) -> Result<(), Errno> {
    // SAFETY: Zeroed `statfs` filled by `fstatfs` on an open descriptor owned by `file`.
    let mut stat: libc::statfs = unsafe { std::mem::zeroed() };
    // SAFETY: `file` owns the open descriptor and `stat` is valid for writes.
    if unsafe { libc::fstatfs(file.as_raw_fd(), &raw mut stat) } != 0 {
        let err = std::io::Error::last_os_error();
        log::warn!("cladefsd: fstatfs on diff file failed: {err}");
        return Err(err.raw_os_error().map_or(Errno::EIO, Errno::from_raw));
    }
    let fs_type = stat.f_type as u64;
    let bsize = if stat.f_bsize > 0 { stat.f_bsize as u64 } else { 0 };
    let frsize = if stat.f_frsize > 0 { stat.f_frsize as u64 } else { 0 };
    if !sparse_fs_supported(fs_type, bsize, frsize, ps) {
        log::warn!(
            "cladefsd: diff file on filesystem {fs_type:#x} (bsize={bsize}, frsize={frsize}, \
             ps={ps}) lacks verified per-page SEEK_DATA/SEEK_HOLE support"
        );
        return Err(Errno::ENOTSUP);
    }
    Ok(())
}

/// Verifies that `file`'s filesystem on macOS is APFS with allocation unit `<= ps`, where
/// `F_PUNCHHOLE` and `SEEK_DATA`/`SEEK_HOLE` track sparse diff holes (board 15219).
#[cfg(target_os = "macos")]
pub(super) fn verify_sparse_filesystem(file: &File, ps: u64) -> Result<(), Errno> {
    // SAFETY: Zeroed `statfs` filled by `fstatfs` on an open descriptor owned by `file`.
    let mut stat: libc::statfs = unsafe { std::mem::zeroed() };
    // SAFETY: `file` owns the open descriptor and `stat` is valid for writes.
    if unsafe { libc::fstatfs(file.as_raw_fd(), &raw mut stat) } != 0 {
        let err = std::io::Error::last_os_error();
        log::warn!("cladefsd: fstatfs on diff file failed: {err}");
        return Err(err.raw_os_error().map_or(Errno::EIO, Errno::from_raw));
    }
    let bsize = u64::from(stat.f_bsize);
    // SAFETY: `f_fstypename` is a NUL-terminated fixed-size array populated by `fstatfs`.
    let fstype = unsafe { std::ffi::CStr::from_ptr(stat.f_fstypename.as_ptr()) }.to_string_lossy();
    if bsize == 0 || bsize > ps || fstype != "apfs" {
        log::warn!(
            "cladefsd: diff file on filesystem {fstype:?} (bsize={bsize}, ps={ps}) lacks \
             verified per-page SEEK_DATA/SEEK_HOLE support"
        );
        return Err(Errno::ENOTSUP);
    }
    Ok(())
}

/// Overlays a validated [`DiffOverlay`] onto `[0, overlay.len)` of `blocks` in bounded
/// `DIFF_WINDOW` slices after handshake RAM-length validation, staging intermediate windows
/// without committing the root and publishing the entire overlay through a single atomic
/// `blocks.flush()` (board 15220).
///
/// Any pre-commit error rolls back cleanly via `blocks.abort_staged()` so the base cell's
/// committed root remains untouched. A durability error at the final `commit_root` leaves the
/// outcome uncertain between the untouched base root and the complete overlay (never a partial
/// window-by-window overlay; review 265 finding 1461).
pub(super) fn apply_diff_overlay(blocks: &BlockDevice, overlay: &DiffOverlay) -> Result<(), Errno> {
    let result = apply_diff_overlay_staged(blocks, overlay);
    if result.is_err() {
        if blocks.check().is_err() {
            log::error!(
                "cladefsd: diff_files final root commit failed with uncertain outcome; \
                 cell holds either the untouched base root or the complete overlay"
            );
        } else if let Err(err) = blocks.abort_staged() {
            log::error!("cladefsd: aborting staged diff_files overlay: {err:#}");
        }
    }
    result
}

/// Checks that `file` still has its validated length `expected_len` so a concurrent or post-open
/// page-aligned truncation is never misread as trailing sparse holes (review 265 finding 1466).
// External VM diff files are read outside the simulation.
pub(super) fn check_diff_len(file: &std::fs::File, expected_len: u64) -> Result<(), Errno> {
    let len = file
        .metadata()
        .map_err(|err| err.raw_os_error().map_or(Errno::EIO, Errno::from_raw))?
        .len();
    if len != expected_len {
        log::error!("cladefsd: diff file length changed from {expected_len} to {len}");
        return Err(Errno::EIO);
    }
    Ok(())
}

pub(super) fn apply_diff_overlay_staged(
    blocks: &BlockDevice,
    overlay: &DiffOverlay,
) -> Result<(), Errno> {
    // External VM diff files are read outside the simulation.
    use std::os::unix::fs::FileExt as _;
    let ps = page_size();
    let diff_len = overlay.len;
    // Stream in `DIFF_WINDOW` slices so both `spans` and `BlockDevice`'s uncommitted dirty map
    // stay bounded regardless of guest RAM size (hotbed review 254 finding 1376), while staging
    // intermediate windows without committing a root until all windows succeed (board 15220).
    let mut buf = vec![0u8; PERSIST_CHUNK];
    let mut win_start = 0u64;
    while win_start < diff_len {
        let win_end = win_start.saturating_add(DIFF_WINDOW).min(diff_len);
        let mut spans: BTreeMap<u64, (u64, usize)> = BTreeMap::new();
        for (idx, file) in overlay.files.iter().enumerate() {
            for range in sparse_data_ranges_in(file, win_start, win_end, diff_len)? {
                let start = ((range.start / ps) * ps).max(win_start);
                let end = range.end.next_multiple_of(ps).min(win_end);
                if start >= end {
                    continue;
                }
                cut_span(&mut spans, start, end);
                spans.insert(start, (end - start, idx));
            }
        }
        if !spans.is_empty() {
            for (start, (len, idx)) in spans {
                let file = &overlay.files[idx];
                let mut at = start;
                let end = start + len;
                while at < end {
                    let chunk = &mut buf[..(end - at).min(PERSIST_CHUNK as u64) as usize];
                    file.read_exact_at(chunk, at).map_err(|err| {
                        log::error!("cladefsd: reading diff file at {at:#x}: {err}");
                        err.raw_os_error().map_or(Errno::EIO, Errno::from_raw)
                    })?;
                    write_pages(blocks, at, chunk, ps).map_err(|err| {
                        log::error!("cladefsd: writing diff pages at {at:#x}: {err}");
                        Errno::EIO
                    })?;
                    at += chunk.len() as u64;
                }
            }
            if win_end < diff_len {
                blocks.stage().map_err(|err| {
                    log::error!("cladefsd: staging diff_files window at {win_start:#x}: {err:#}");
                    Errno::EIO
                })?;
            }
        }
        win_start = win_end;
    }
    // Revalidate every diff file's length right before committing so page-aligned truncation is
    // refused rather than published with stale base bytes in the missing tail (review 265 #1466).
    for file in &overlay.files {
        check_diff_len(file, diff_len)?;
    }
    blocks.flush().map_err(|err| {
        log::error!("cladefsd: committing diff_files overlay: {err:#}");
        Errno::EIO
    })?;
    Ok(())
}

// External VM diff files are read outside the simulation.
pub(super) fn sparse_seek(
    file: &std::fs::File,
    at: u64,
    whence: libc::c_int,
) -> std::io::Result<u64> {
    let offset =
        libc::off_t::try_from(at).map_err(|_| std::io::Error::from_raw_os_error(libc::EINVAL))?;
    // SAFETY: Plain `lseek` on an open file descriptor owned by `file`.
    match unsafe { libc::lseek(file.as_raw_fd(), offset, whence) } {
        -1 => Err(std::io::Error::last_os_error()),
        found => Ok(found as u64),
    }
}

/// Allocated data ranges of `file` intersecting `[start, end)`, using `SEEK_DATA`/`SEEK_HOLE`
/// without falling back to `start..end` on `EINVAL`/`EOPNOTSUPP`, and checking `expected_len`
/// whenever `SEEK_DATA` returns `ENXIO` so page-aligned truncation is rejected.
// External VM diff files are read outside the simulation.
pub(super) fn sparse_data_ranges_in(
    file: &std::fs::File,
    start: u64,
    end: u64,
    expected_len: u64,
) -> Result<Vec<Range<u64>>, Errno> {
    let mut ranges = Vec::new();
    let mut at = start;
    while at < end {
        let data_start = match sparse_seek(file, at, libc::SEEK_DATA) {
            Ok(pos) if pos >= end => break,
            Ok(pos) => pos,
            Err(err) if err.raw_os_error() == Some(libc::ENXIO) => {
                check_diff_len(file, expected_len)?;
                break;
            }
            Err(err) if matches!(err.raw_os_error(), Some(libc::EINVAL | libc::EOPNOTSUPP)) => {
                return Err(Errno::ENOTSUP);
            }
            Err(err) => return Err(err.raw_os_error().map_or(Errno::EIO, Errno::from_raw)),
        };
        let data_end = match sparse_seek(file, data_start, libc::SEEK_HOLE) {
            Ok(pos) => pos.min(end),
            Err(err) if matches!(err.raw_os_error(), Some(libc::EINVAL | libc::EOPNOTSUPP)) => {
                return Err(Errno::ENOTSUP);
            }
            Err(err) => return Err(err.raw_os_error().map_or(Errno::EIO, Errno::from_raw)),
        };
        if data_end <= data_start {
            break;
        }
        ranges.push(data_start..data_end);
        at = data_end;
    }
    Ok(ranges)
}

/// Removes `start..end` from `spans`, splitting any overlapping span around it.
pub(super) fn cut_span(spans: &mut BTreeMap<u64, (u64, usize)>, start: u64, end: u64) {
    let first = spans.range(..=start).next_back().map_or(start, |(&at, _)| at);
    let overlapping: Vec<(u64, u64, usize)> = spans
        .range(first..end)
        .filter(|&(&at, &(len, _))| at + len > start)
        .map(|(&at, &(len, idx))| (at, len, idx))
        .collect();
    for (at, len, idx) in overlapping {
        spans.remove(&at);
        if at < start {
            spans.insert(at, (start - at, idx));
        }
        if at + len > end {
            spans.insert(end, (at + len - end, idx));
        }
    }
}
