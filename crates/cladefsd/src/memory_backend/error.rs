// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Structured error type for `cladefsd::memory_backend`, preserving `Errno` fidelity and
//! human-readable diagnostic messages without stringly-typed `Result<_, String>`.

use cladefs_core::Errno;
use std::borrow::Cow;
use std::fmt;

/// Error returned by the VM memory backend and its internal handlers.
#[derive(Debug)]
pub enum Error {
    /// Wire protocol violation or invalid VM request (malformed frame, out-of-bounds range,
    /// mismatched map answer, unexpected message).
    Protocol(String),

    /// Host OS, Unix socket, userfaultfd, eventfd, or guest-memory I/O failure.
    Io { context: Cow<'static, str>, source: std::io::Error },

    /// Underlying cell or extent-store operation failed with a structured [`Errno`].
    Cell(Errno),

    /// Underlying cell or extent-store operation failed with diagnostic context and a structured
    /// [`Errno`].
    CellContext { context: Cow<'static, str>, errno: Errno },

    /// The VM peer process disconnected or exited.
    PeerGone(Cow<'static, str>),

    /// Operation or listener was cancelled (daemon draining or embedder abort).
    Cancelled(Cow<'static, str>),

    /// Deadline expired waiting for a VM connection, map acknowledgement, or persist.
    Timeout(Cow<'static, str>),

    /// Safety invariant conflict detected by `disk_metrics::Monitor`.
    Conflict(String),

    /// Underlying `BlockDevice` / storage-layer failure (retaining the full error chain).
    Storage(anyhow::Error),

    /// Underlying `cladefs_core` failure (retaining the full error chain and `Errno`).
    Core(cladefs_core::Error),

    /// Subsystem or internal failure (worker exit, persist rollback, post-copy, retired host).
    Internal(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Protocol(msg) | Self::Conflict(msg) | Self::Internal(msg) => f.write_str(msg),
            Self::Io { context, source } => write!(f, "{context}: {source}"),
            Self::Cell(errno) => write!(f, "{errno:?}"),
            Self::CellContext { context, errno } => write!(f, "{context}: {errno:?}"),
            Self::PeerGone(msg) | Self::Cancelled(msg) | Self::Timeout(msg) => f.write_str(msg),
            Self::Storage(err) => write!(f, "{err:#}"),
            Self::Core(err) => write!(f, "{err:#}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            Self::Storage(err) => Some(err.as_ref()),
            Self::Core(err) => Some(err),
            Self::Protocol(_)
            | Self::Cell(_)
            | Self::CellContext { .. }
            | Self::PeerGone(_)
            | Self::Cancelled(_)
            | Self::Timeout(_)
            | Self::Conflict(_)
            | Self::Internal(_) => None,
        }
    }
}

#[cfg_attr(
    not(target_os = "linux"),
    allow(dead_code, reason = "some error helpers are Linux-only")
)]
impl Error {
    pub(crate) fn protocol(message: impl Into<String>) -> Self {
        Self::Protocol(message.into())
    }

    pub(crate) fn io(context: impl Into<Cow<'static, str>>, source: std::io::Error) -> Self {
        Self::Io { context: context.into(), source }
    }

    pub(crate) fn cell(context: impl Into<Cow<'static, str>>, errno: Errno) -> Self {
        Self::CellContext { context: context.into(), errno }
    }

    pub(crate) fn peer_gone(message: impl Into<Cow<'static, str>>) -> Self {
        Self::PeerGone(message.into())
    }

    pub(crate) fn cancelled(message: impl Into<Cow<'static, str>>) -> Self {
        Self::Cancelled(message.into())
    }

    pub(crate) fn timeout(message: impl Into<Cow<'static, str>>) -> Self {
        Self::Timeout(message.into())
    }

    pub(crate) fn conflict(message: impl Into<String>) -> Self {
        Self::Conflict(message.into())
    }

    pub(crate) fn internal(message: impl Into<String>) -> Self {
        Self::Internal(message.into())
    }

    /// Prepends diagnostic context while preserving structured variant and [`Errno`] fidelity.
    pub(crate) fn with_context(self, prefix: impl std::fmt::Display) -> Self {
        match self {
            Self::Cell(errno) => Self::CellContext { context: prefix.to_string().into(), errno },
            Self::CellContext { context, errno } => {
                Self::CellContext { context: format!("{prefix}: {context}").into(), errno }
            }
            Self::Io { context, source } => {
                Self::Io { context: format!("{prefix}: {context}").into(), source }
            }
            Self::Protocol(msg) => Self::Protocol(format!("{prefix}: {msg}")),
            Self::PeerGone(msg) => Self::PeerGone(format!("{prefix}: {msg}").into()),
            Self::Cancelled(msg) => Self::Cancelled(format!("{prefix}: {msg}").into()),
            Self::Timeout(msg) => Self::Timeout(format!("{prefix}: {msg}").into()),
            Self::Conflict(msg) => Self::Conflict(format!("{prefix}: {msg}")),
            Self::Storage(err) => Self::Storage(err.context(prefix.to_string())),
            Self::Core(err) => Self::Core(err.context(prefix.to_string())),
            Self::Internal(msg) => Self::Internal(format!("{prefix}: {msg}")),
        }
    }

    /// Clones this error while preserving variant structure, [`Errno`], and diagnostic message
    /// (for cases such as live-promotion swap where both the control caller and VM loop report the
    /// same failure).
    pub(crate) fn clone_diagnostic(&self) -> Self {
        match self {
            Self::Protocol(msg) => Self::Protocol(msg.clone()),
            Self::Io { context, source } => Self::Io {
                context: context.clone(),
                source: match source.raw_os_error() {
                    Some(raw) => std::io::Error::from_raw_os_error(raw),
                    None => std::io::Error::new(source.kind(), source.to_string()),
                },
            },
            Self::Cell(errno) => Self::Cell(*errno),
            Self::CellContext { context, errno } => {
                Self::CellContext { context: context.clone(), errno: *errno }
            }
            Self::PeerGone(msg) => Self::PeerGone(msg.clone()),
            Self::Cancelled(msg) => Self::Cancelled(msg.clone()),
            Self::Timeout(msg) => Self::Timeout(msg.clone()),
            Self::Conflict(msg) => Self::Conflict(msg.clone()),
            Self::Storage(err) => match self.errno() {
                Some(errno) => Self::CellContext { context: format!("{err:#}").into(), errno },
                None => Self::Storage(anyhow::anyhow!("{err:#}")),
            },
            Self::Core(err) => match err.errno() {
                Some(errno) => Self::CellContext { context: format!("{err:#}").into(), errno },
                None => Self::Internal(format!("{err:#}")),
            },
            Self::Internal(msg) => Self::Internal(msg.clone()),
        }
    }

    /// Extracts the underlying OS or cell [`Errno`] if this error carries one.
    pub fn errno(&self) -> Option<Errno> {
        match self {
            Self::Cell(errno) | Self::CellContext { errno, .. } => Some(*errno),
            Self::Io { source, .. } => source.raw_os_error().map(Errno::from_raw),
            Self::Storage(err) => err.downcast_ref::<Errno>().copied().or_else(|| {
                err.downcast_ref::<std::io::Error>()
                    .and_then(std::io::Error::raw_os_error)
                    .map(Errno::from_raw)
            }),
            Self::Core(err) => err.errno(),
            Self::Protocol(_)
            | Self::PeerGone(_)
            | Self::Cancelled(_)
            | Self::Timeout(_)
            | Self::Conflict(_)
            | Self::Internal(_) => None,
        }
    }
}

impl From<cladefs_wire::memory_backend::FrameError> for Error {
    fn from(err: cladefs_wire::memory_backend::FrameError) -> Self {
        use cladefs_wire::memory_backend::FrameError;
        match err {
            FrameError::Gone => Self::peer_gone("the VM process went"),
            FrameError::Io(source) => Self::io("the memory backend's socket", source),
            other => Self::protocol(other.to_string()),
        }
    }
}

impl From<Errno> for Error {
    fn from(errno: Errno) -> Self {
        Self::Cell(errno)
    }
}

impl From<anyhow::Error> for Error {
    fn from(err: anyhow::Error) -> Self {
        Self::Storage(err)
    }
}

impl From<cladefs_core::Error> for Error {
    fn from(err: cladefs_core::Error) -> Self {
        Self::Core(err)
    }
}
