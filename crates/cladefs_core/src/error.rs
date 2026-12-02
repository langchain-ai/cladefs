// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Errors: the errno values a guest is given, and the errors of setting a filesystem up.

use std::fmt;

/// A Linux errno value, as a guest's Linux kernel understands it.
pub use crate::errno::Errno;

/// The result of a filesystem operation, or with `E`, of setting one up.
pub type Result<T, E = Errno> = std::result::Result<T, E>;

/// An error setting up, checking or tearing down a filesystem.
pub struct Error(anyhow::Error);

impl Error {
    pub fn new(error: impl Into<anyhow::Error>) -> Self {
        Self(error.into())
    }

    pub fn msg(message: &'static str) -> Self {
        Self(anyhow::Error::msg(message))
    }

    /// The error, saying what failed with it: its errno stays its own.
    pub fn context(self, context: impl fmt::Display + Send + Sync + 'static) -> Self {
        Self(self.0.context(context))
    }

    /// The errno that caused the error, if one did: `ENOTSUP` for a cell of another format, an
    /// older one included, which is refused (`local_cell::Format`, TASK-165.6); `ENOENT` for one
    /// its maker never made whole, which is no cell (`local_cell::Unmade`, TASK-196); `ENOSPC` for
    /// one whose making its disk or its tenant's limits refused (`local_cell::footprint::DiskFull`,
    /// doc-22), or whose host filesystem answered `ENOSPC` / `StorageFull` (board 15016).
    pub fn errno(&self) -> Option<Errno> {
        // An errno added as context is found by downcasting the error, not its causes.
        let errno = self.0.downcast_ref::<Errno>().copied();
        errno
            .or_else(|| self.0.chain().find_map(|cause| cause.downcast_ref::<Errno>()).copied())
            .or_else(|| {
                self.0.chain().find_map(|cause| {
                    cause
                        .downcast_ref::<bucket_cell::Error>()
                        .and_then(crate::bucket::bucket_error_errno)
                })
            })
            .or_else(|| {
                self.0
                    .chain()
                    .any(|cause| cause.is::<local_cell::Format>())
                    .then_some(Errno::ENOTSUP)
            })
            .or_else(|| {
                (self.0.chain())
                    .any(|cause| cause.is::<local_cell::Unmade>())
                    .then_some(Errno::ENOENT)
            })
            .or_else(|| {
                (self.0.chain().any(|cause| cause.is::<local_cell::footprint::DiskFull>())
                    || crate::open_cell::full_disk(&self.0))
                .then_some(Errno::ENOSPC)
            })
            .or_else(|| {
                self.0
                    .chain()
                    .any(|cause| {
                        cause
                            .downcast_ref::<std::io::Error>()
                            .is_some_and(|err| err.kind() == std::io::ErrorKind::AlreadyExists)
                    })
                    .then_some(Errno::EEXIST)
            })
    }

    /// If this error was caused by a bucket format ratchet gate refusal, returns
    /// `(family, needed, gated)`.
    pub fn format_gated(&self) -> Option<(&'static str, u32, u32)> {
        self.0.chain().find_map(|cause| match cause.downcast_ref::<bucket_cell::Error>() {
            Some(bucket_cell::Error::FormatGated { family, needed, gated }) => {
                Some((*family, *needed, *gated))
            }
            _ => None,
        })
    }

    /// Whether what failed waited for something busy and gave up: another process's lock of a
    /// cell (`local_cell`'s, which an extent daemon serving it holds).
    pub fn is_busy(&self) -> bool {
        self.0.chain().any(|cause| {
            cause
                .downcast_ref::<std::io::Error>()
                .is_some_and(|err| err.kind() == std::io::ErrorKind::WouldBlock)
        })
    }

    /// Whether the local cell directory was already unlinked from the running host before a final
    /// durability step (such as syncing the parent directory) failed (hotbed review 406 #2483).
    pub fn local_removed_despite_error(&self) -> bool {
        local_cell::local_removed_despite_error(&self.0)
    }
}

/// cladefs: an uploader's failure, or an opening's (`local_cell::upload`): its errno, as cladefs's
/// `bucket` maps it, as context; this host's own as the error it is, whose causes say its errno.
impl From<local_cell::upload::Failure> for Error {
    fn from(failure: local_cell::upload::Failure) -> Self {
        use local_cell::upload::Failure;
        match failure {
            Failure::Local(error) => Self(
                std::sync::Arc::try_unwrap(error)
                    .unwrap_or_else(|error| anyhow::anyhow!("{error:#}")),
            ),
            failure => {
                let errno = crate::bucket::errno(&failure);
                let error = anyhow::Error::new(failure);
                Self(match errno {
                    Some(errno) => error.context(errno),
                    None => error,
                })
            }
        }
    }
}

impl From<crate::faults::Failpoint> for Error {
    fn from(failpoint: crate::faults::Failpoint) -> Self {
        Self::new(anyhow::Error::new(failpoint))
    }
}

impl From<Errno> for Error {
    fn from(errno: Errno) -> Self {
        Self::new(errno)
    }
}

impl fmt::Debug for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.0, f)
    }
}

impl fmt::Display for Error {
    /// The error, without its sources; `{:#}` includes them.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, f)
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.0.source()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Board 15016: a host filesystem `ENOSPC` or `StorageFull` in the error chain maps to
    /// `Errno::ENOSPC`, not `None` (which `cladefsd` turns into `EIO`).
    #[test]
    fn host_enospc_maps_to_enospc() {
        let raw = std::io::Error::from_raw_os_error(libc::ENOSPC);
        assert_eq!(Error::new(raw).context("creating cell").errno(), Some(Errno::ENOSPC));
        let full = std::io::Error::new(std::io::ErrorKind::StorageFull, "disk full");
        assert_eq!(Error::new(full).context("creating cell").errno(), Some(Errno::ENOSPC));
    }
}
