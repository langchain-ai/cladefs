// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Errno/gRPC status mapping, response size bounding, input validation, and deprecated-field
//! compatibility helpers for the control API.

use super::MAX_MESSAGE_BYTES;
use super::proto::*;
use crate::cells;
use bucket_cell::cell::Kind;
use cladefs_core::Errno;
use std::path::PathBuf;
use tonic::{Code, Response, Status};

/// The metadata entry of a failed call's status holding the errno it failed with, a decimal
/// number.
pub const ERRNO: &str = "cladefs-errno";

/// Maximum UTF-8 byte length of a gRPC status message emitted by [`saying`] so caller-controlled
/// inputs (such as long OCI image references) cannot produce an HTTP/2 `grpc-message` header past
/// client header-list limits and hide the original status code / `cladefs-errno` metadata (review
/// 487 #3073).
const MAX_GRPC_REASON_BYTES: usize = 1024;

/// cladefs: `answer`, the answer of the API's call `call`, unless it is past [`MAX_MESSAGE_BYTES`]
/// encoded: refused then, RESOURCE_EXHAUSTED (EMSGSIZE), saying its size, and `smaller`, what the
/// caller may ask for instead (board 8581).
pub(super) fn bounded<T: prost::Message>(
    call: &str,
    answer: T,
    smaller: &str,
) -> Result<Response<T>, Status> {
    let (bytes, most) = (answer.encoded_len(), most_answer());
    if bytes <= most {
        return Ok(Response::new(answer));
    }
    log::warn!("cladefsd: refusing {call}'s answer of {bytes} bytes, past {most}");
    Err(saying(
        Errno::EMSGSIZE,
        format!(
            "{call}'s answer would be {bytes} bytes, past the most the control API sends, {most}: \
             {smaller}"
        ),
    ))
}

/// cladefs: the most bytes an answer is: [`MAX_MESSAGE_BYTES`], or in a test, what the
/// `cladefsd::most_answer` failpoint says, so that one refuses an answer of a few VMs' stats rather
/// than of a thousand's.
fn most_answer() -> usize {
    fail::fail_point!("cladefsd::most_answer", |most: Option<String>| {
        // Not a number: the test's configuration wrong, which the panic says.
        most.and_then(|most| most.parse().ok()).expect("cladefsd::most_answer=return(BYTES)")
    });
    MAX_MESSAGE_BYTES
}

/// The errno a call failed with, as its status's [`ERRNO`] entry has it, if it has one.
pub fn errno(status: &Status) -> Option<Errno> {
    // Not text: no errno said.
    let errno = status.metadata().get(ERRNO)?.to_str().ok()?;
    // Not a number: no errno said.
    errno.parse().ok().map(Errno::from_raw)
}

/// cladefs: the status of a call that failed with `error`, a bucket's, `what` it was doing, which
/// it logs and carries in the gRPC status message (board 14314).
pub(super) fn bucket_status(what: &str, error: bucket_cell::Error) -> Status {
    let failure = local_cell::upload::Failure::Bucket(error);
    log::error!("cladefsd: {what}: {failure}");
    let errno = cladefs_core::bucket::errno(&failure).unwrap_or(Errno::EIO);
    saying(errno, failure.to_string())
}

/// The status of a call that failed with `err`, carrying its human-readable reason if present
/// (board 14314).
pub(super) fn cell_status(err: cells::CellError) -> Status {
    match err.reason {
        Some(reason) if !reason.is_empty() => saying(err.errno, reason),
        _ => status(err.errno),
    }
}

/// The status of a call that failed with `errno`.
pub(crate) fn status(errno: Errno) -> Status {
    saying(errno, format!("{errno:?}"))
}

fn bound_grpc_message(mut message: String) -> String {
    if message.len() <= MAX_GRPC_REASON_BYTES {
        return message;
    }
    let mut end = MAX_GRPC_REASON_BYTES.saturating_sub(3);
    while end > 0 && !message.is_char_boundary(end) {
        end -= 1;
    }
    message.truncate(end);
    message.push_str("...");
    message
}

/// The status of a call that failed with `errno`, saying `message`: as this API's errors are, and
/// those of the API of FUSE mounts of many cells (`crate::fuse_control`).
pub(crate) fn saying(errno: Errno, message: String) -> Status {
    let code = match errno {
        Errno::ENOENT => Code::NotFound,
        Errno::EEXIST => Code::AlreadyExists,
        Errno::EACCES | Errno::EPERM => Code::PermissionDenied,
        Errno::EINVAL => Code::InvalidArgument,
        // cladefs: ENOMEM, the host's memory full (board 5662); EMSGSIZE, an answer past the
        // most the API sends (board 8581).
        Errno::ENOSPC | Errno::ENOMEM | Errno::EMSGSIZE => Code::ResourceExhausted,
        Errno::ETIMEDOUT => Code::DeadlineExceeded,
        Errno::ECONNABORTED => Code::Cancelled,
        Errno::EBUSY | Errno::ESTALE | Errno::ENOTSUP | Errno::EROFS => Code::FailedPrecondition,
        _ => Code::Internal,
    };
    let mut status = Status::new(code, bound_grpc_message(message));
    status.metadata_mut().insert(ERRNO, errno.raw().into());
    status
}

/// The reply to a call that did, or failed with an errno.
pub(super) fn reply<T, E: Into<cells::CellError>>(
    done: Result<T, E>,
) -> Result<Response<T>, Status> {
    done.map(Response::new).map_err(|err| cell_status(err.into()))
}

/// A non-empty host path (used for input image/memory files on import, never cell directories).
pub(super) fn input_path(path: String) -> Result<PathBuf, Status> {
    if path.is_empty() {
        return Err(status(Errno::EINVAL));
    }
    Ok(PathBuf::from(path))
}

/// Validates a `(tenant, cell)` cell identifier from a control RPC (`cell == 0` -> `EINVAL`).
pub(super) fn cell_id(tenant: u64, cell: u64) -> Result<cladefs_core::CellId, Status> {
    if cell == 0 {
        return Err(status(Errno::EINVAL));
    }
    Ok(cladefs_core::CellId { tenant, id: cell })
}

/// Parses a proto `FsyncLevel`, mapping deprecated `FSYNC_LEVEL_LOCAL` to `Ordered` with a warning.
pub(super) fn parse_fsync_level(fsync: i32) -> Result<bucket_cell::layout::Fsync, Status> {
    #[allow(deprecated)]
    match FsyncLevel::try_from(fsync) {
        Ok(FsyncLevel::Ordered) => Ok(bucket_cell::layout::Fsync::Ordered),
        Ok(FsyncLevel::Local) => {
            log::warn!(
                "cladefsd: FSYNC_LEVEL_LOCAL is deprecated and removed; using FSYNC_LEVEL_ORDERED"
            );
            Ok(bucket_cell::layout::Fsync::Ordered)
        }
        Ok(FsyncLevel::Wal) => Ok(bucket_cell::layout::Fsync::Wal),
        Err(_) => Err(status(Errno::EINVAL)),
    }
}

/// Parses a proto `CellKind`, rejecting deprecated `CELL_KIND_FXFS` for new cells while allowing
/// proto3 default `0` to default to `Kind::Disk` when taking an existing cell from the bucket.
pub(super) fn parse_cell_kind(kind: i32, taking_existing: bool) -> Result<Kind, Status> {
    #[allow(deprecated)]
    match CellKind::try_from(kind) {
        Ok(CellKind::Fxfs) if !taking_existing => Err(saying(
            Errno::ENOTSUP,
            "Fxfs cells have been removed (hotbed question 673); use CELL_KIND_DISK".to_owned(),
        )),
        // When taking an existing cell from the bucket (`cell != 0`), callers that omit `kind`
        // (proto3 default 0) default to `Kind::Disk`.
        Ok(CellKind::Fxfs) => Ok(Kind::Disk),
        Ok(CellKind::Sqlite) => Ok(Kind::Sqlite),
        Ok(CellKind::Memory) => Ok(Kind::Memory),
        Ok(CellKind::Disk) => Ok(Kind::Disk),
        Err(_) => Err(status(Errno::EINVAL)),
    }
}

/// Parses a proto `ImportFilesystem`, rejecting deprecated `IMPORT_FILESYSTEM_FXFS`.
pub(super) fn parse_import_filesystem(
    filesystem: i32,
) -> Result<cladefs_fs::import::DiskFs, Status> {
    let fs = ImportFilesystem::try_from(filesystem).map_err(|_| status(Errno::EINVAL))?;
    #[allow(deprecated)]
    match fs {
        ImportFilesystem::Fxfs => Err(saying(
            Errno::ENOTSUP,
            "Fxfs image import has been removed (hotbed question 673); specify \
             IMPORT_FILESYSTEM_XFS, IMPORT_FILESYSTEM_EXT4, or IMPORT_FILESYSTEM_RAW"
                .to_owned(),
        )),
        ImportFilesystem::Ext4 => Ok(cladefs_fs::import::DiskFs::Ext4),
        ImportFilesystem::Xfs => Ok(cladefs_fs::import::DiskFs::Xfs),
        ImportFilesystem::Raw => Ok(cladefs_fs::import::DiskFs::Raw),
    }
}

/// Resolves `ForkCellRequest`'s deprecated `ephemeral` field alongside `persistent`.
pub(super) fn resolve_fork_ephemeral(
    ephemeral: bool,
    persistent: Option<bool>,
) -> Result<bool, Status> {
    // Contradictory request: deprecated `ephemeral: true` alongside `persistent: Some(true)`.
    if ephemeral && persistent == Some(true) {
        return Err(status(Errno::EINVAL));
    }
    Ok(match persistent {
        Some(persistent) => !persistent,
        None => ephemeral,
    })
}

/// What StatCell says of a cell that is and holds `state`.
pub(super) fn stat_response(state: cells::CellState) -> StatCellResponse {
    let uploading = state.upload.is_some();
    let millis = |time: std::time::SystemTime| {
        time.duration_since(std::time::UNIX_EPOCH).map_or(0, |since| since.as_millis() as u64)
    };
    let waited = |since: std::time::SystemTime| {
        since.elapsed().map_or(0, |waited| waited.as_millis() as u64)
    };
    let (
        taken_token,
        taken_epoch,
        taken_unix_ms,
        uploaded,
        pending_upload_bytes,
        oldest_pending_ms,
        fsync_level,
        wal,
    ) = match state.upload {
        Some(upload) => (
            upload.taking.map_or(0, |taking| taking.token),
            upload.taking.map_or(0, |taking| taking.epoch),
            upload.taking.map_or(0, |taking| millis(taking.taken)),
            upload.uploaded,
            upload.pending_bytes,
            upload.oldest_pending.map_or(0, waited),
            upload.fsync,
            upload.wal,
        ),
        None => match state.durable {
            Some(durable) => {
                (0, 0, 0, durable.uploaded, durable.pending_bytes, 0, durable.fsync, durable.wal)
            }
            None => (0, 0, 0, 0, 0, 0, bucket_cell::layout::Fsync::Ordered, None),
        },
    };
    let fsync = match fsync_level {
        bucket_cell::layout::Fsync::Wal => FsyncLevel::Wal as i32,
        _ => FsyncLevel::Ordered as i32,
    };
    let wal_id = wal.map(bucket_cell::layout::format_wal_uuid).unwrap_or_default();
    StatCellResponse {
        tenant: state.cell.tenant,
        cell: state.cell.id,
        capacity: state.info.capacity,
        used: state.info.used,
        available: state.info.available,
        public: state.public,
        open: state.open,
        own: state.holding.bytes.own,
        inherited: state.holding.bytes.inherited,
        own_extents: state.holding.extents.own,
        inherited_extents: state.holding.extents.inherited,
        committed: state.committed,
        uploading,
        taken_token,
        taken_epoch,
        taken_unix_ms,
        uploaded,
        pending_upload_bytes,
        oldest_pending_ms,
        fsync,
        ephemeral: state.ephemeral,
        placement_token: state.placement.unwrap_or(0),
        disk_bytes: state.disk.bytes,
        disk_charged_bytes: state.disk.charged,
        disk_granted_bytes: state.disk.granted,
        wal_id,
        logical_capacity: state.logical_capacity,
    }
}

/// The error of a call that failed with `status`, saying it was `what`: with the errno it failed
/// with, if any ([`crate::Error::errno`] finds it), and what the daemon said of it (board 8583),
/// unless it said no more than the errno's name ([`status`]); without an errno, the status whole.
pub fn failed(what: String, status: Status) -> cladefs_core::Error {
    cladefs_core::Error::new(match errno(&status) {
        Some(errno) => match status.message() {
            said if said.is_empty() || said == format!("{errno:?}") => {
                anyhow::Error::new(errno).context(what)
            }
            said => anyhow::Error::new(errno).context(said.to_owned()).context(what),
        },
        None => anyhow::Error::new(status).context(what),
    })
}
