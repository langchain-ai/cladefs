// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Mapping and checking shared transfer areas.

use super::*;

/// A connection's transfer area ([`TRANSFER`]), shared memory its VM process made, mapped here:
/// which `READ`s write and `WRITE`s read their data in, as the VM process says, which may change
/// it meanwhile: it is accessed as volatile memory, its ranges checked against its length.
pub(super) struct TransferArea {
    pub(super) addr: std::ptr::NonNull<u8>,
    pub(super) len: usize,
}

// SAFETY: Shared memory mapped for the area's life, accessed as volatile memory alone.
unsafe impl Send for TransferArea {}
// SAFETY: as Send's: shared, it is only read and written volatile, through VolatileSlice(Mut),
// as memory another process writes too.
unsafe impl Sync for TransferArea {}

impl TransferArea {
    /// The `len` bytes of the shared memory `fd`, mapped: `EINVAL` unless it has that many, is a
    /// whole number of host pages, is sealed against shrinking, and every page in `0..len` is
    /// already written by the VM process.
    /// cladefs: sealed here, once mapped, against future writes (`F_SEAL_FUTURE_WRITE |
    /// F_SEAL_GROW | F_SEAL_SEAL`, which blocks `fallocate(FALLOC_FL_PUNCH_HOLE)` and
    /// `madvise(MADV_REMOVE)` while letting existing mappings write), then checked hole-free once
    /// with `lseek(fd, 0, SEEK_HOLE)` (TASK-547, board 6881, board 11707, hotbed question 575).
    /// Because the kernel charges a page of shared memory to the process that faults it in
    /// (`mm/shmem.c`) and retains swap entries as non-holes in shmem's xarray, a single post-seal
    /// `SEEK_HOLE >= len` guarantees every page in `0..len` is already charged to the VM process
    /// (whether resident or swapped out) and can never become a hole again.
    pub(super) fn map(
        fd: std::os::fd::BorrowedFd<'_>,
        len: u64,
        refusals: &AtomicU64,
    ) -> Result<Self, Errno> {
        use std::os::fd::AsRawFd;
        let page = cladefs_core::pages::page_size();
        if len == 0 || len > MAX_TRANSFER_AREA || !len.is_multiple_of(page) {
            return Err(Errno::EINVAL);
        }
        if !seals::is_shmem(fd) || !seals::against_shrinking(fd) {
            return Err(Errno::EINVAL);
        }
        // SAFETY: A stat buffer the call fills.
        let mut stat: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: As above, of a descriptor the message carried.
        if unsafe { libc::fstat(fd.as_raw_fd(), &mut stat) } != 0
            || stat.st_size < 0
            || (stat.st_size as u64) < len
        {
            return Err(Errno::EINVAL);
        }
        let len = usize::try_from(len).map_err(|_| Errno::EINVAL)?;
        // SAFETY: Maps shared memory, as large as it is, sealed against shrinking.
        let addr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                fd.as_raw_fd(),
                0,
            )
        };
        if addr == libc::MAP_FAILED {
            if should_log_refusal(refusals) {
                log::warn!(
                    "cladefsd: mapping a transfer area: {}",
                    std::io::Error::last_os_error()
                );
            }
            return Err(Errno::ENOMEM);
        }
        let area = Self { addr: std::ptr::NonNull::new(addr.cast()).unwrap(), len };
        if let Err(err) = seals::against_writes(fd) {
            if should_log_refusal(refusals) {
                log::warn!("cladefsd: a transfer area not to be sealed against writes: {err}");
            }
            return Err(Errno::EINVAL);
        }
        let hole = seals::first_hole(fd, 0).map_err(|err| {
            if should_log_refusal(refusals) {
                log::warn!("cladefsd: a transfer area's holes: {err}");
            }
            Errno::EINVAL
        })?;
        if hole < 0 || (hole as u64) < (len as u64) {
            if should_log_refusal(refusals) {
                log::warn!("cladefsd: a transfer area's bytes its VM process never wrote");
            }
            return Err(Errno::EINVAL);
        }
        Ok(area)
    }

    /// The `len` bytes at `offset`, checked: `EINVAL` past its end. Every page within `0..self.len`
    /// was verified written once at [`TransferArea::map`] after sealing against future writes.
    #[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
    pub(super) fn range(&self, offset: u64, len: u64) -> Result<*mut u8, Errno> {
        let end = offset.checked_add(len).ok_or(Errno::EINVAL)?;
        if end > self.len as u64 {
            return Err(Errno::EINVAL);
        }
        // SAFETY: Within the mapping.
        Ok(unsafe { self.addr.as_ptr().add(offset as usize) })
    }

    pub(super) fn slice(&self, offset: u64, len: u64) -> Result<VolatileSlice<'_>, Errno> {
        let addr = self.range(offset, len)?;
        // SAFETY: Mapped memory of the area's, accessed as volatile, as long as it is.
        Ok(unsafe { VolatileSlice::from_raw_parts(addr, len as usize) })
    }

    pub(super) fn slice_mut(&self, offset: u64, len: u64) -> Result<VolatileSliceMut<'_>, Errno> {
        let addr = self.range(offset, len)?;
        // SAFETY: As above.
        Ok(unsafe { VolatileSliceMut::from_raw_parts(addr, len as usize) })
    }
}

/// cladefs: a transfer area's seals, Linux's (memfd). macOS has none, but a POSIX shared memory
/// object there, which the VM process makes its area of, is never resized once sized: that is its
/// seal against shrinking; and as macOS punches no holes in one, no seal against writes is needed
/// there, nor does [`TransferArea::map`] ask after holes (board 13065, hotbed question 566).
mod seals {
    use std::os::fd::BorrowedFd;

    /// Whether `fd` is backed by tmpfs/shmem (`TMPFS_MAGIC`), rejecting hugetlbfs (whose
    /// `default_llseek` reports no holes even on untouched huge pages, allowing a VM process to
    /// force the daemon to fault huge pages charged to itself; board 14711).
    #[cfg(target_os = "linux")]
    pub(crate) fn is_shmem(fd: BorrowedFd<'_>) -> bool {
        use std::os::fd::AsRawFd;
        // SAFETY: A statfs buffer filled by `fstatfs` on a descriptor the caller keeps open.
        let mut fs: libc::statfs = unsafe { std::mem::zeroed() };
        // SAFETY: Reads the filesystem type of a descriptor the caller keeps open.
        if unsafe { libc::fstatfs(fd.as_raw_fd(), &mut fs) } != 0 {
            return false;
        }
        fs.f_type as u64 == libc::TMPFS_MAGIC as u64
    }

    /// On macOS, `against_shrinking` already verifies a POSIX shared memory object (`S_IFMT == 0`).
    #[cfg(not(target_os = "linux"))]
    pub(crate) fn is_shmem(_: BorrowedFd<'_>) -> bool {
        true
    }

    /// Whether the memory `fd` is sealed against shrinking.
    #[cfg(target_os = "linux")]
    pub(crate) fn against_shrinking(fd: BorrowedFd<'_>) -> bool {
        use std::os::fd::AsRawFd;
        // SAFETY: Reads the seals of a descriptor the caller keeps open.
        let seals = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GET_SEALS) };
        seals >= 0 && seals & libc::F_SEAL_SHRINK != 0
    }

    /// Seals the memory `fd` against future writes, growing and further seals.
    #[cfg(target_os = "linux")]
    pub(crate) fn against_writes(fd: BorrowedFd<'_>) -> std::io::Result<()> {
        use std::os::fd::AsRawFd;
        let seals = libc::F_SEAL_FUTURE_WRITE | libc::F_SEAL_GROW | libc::F_SEAL_SEAL;
        // SAFETY: Seals a descriptor the caller keeps open.
        if unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_ADD_SEALS, seals) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }

    /// Whether the memory `fd` is fixed at a size: on macOS, whether it is a POSIX shared memory
    /// object (`fstat` gives it no file type), sized (`st_size`, which the kernel then keeps).
    #[cfg(not(target_os = "linux"))]
    pub(crate) fn against_shrinking(fd: BorrowedFd<'_>) -> bool {
        use std::os::fd::AsRawFd;
        // SAFETY: A stat buffer the call fills.
        let mut stat: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: Reads the status of a descriptor the caller keeps open.
        if unsafe { libc::fstat(fd.as_raw_fd(), &mut stat) } != 0 {
            return false;
        }
        stat.st_mode & libc::S_IFMT == 0 && stat.st_size > 0
    }

    /// On macOS, nothing to seal: no hole is punched in a POSIX shared memory object.
    #[cfg(not(target_os = "linux"))]
    pub(crate) fn against_writes(_: BorrowedFd<'_>) -> std::io::Result<()> {
        Ok(())
    }

    /// The offset of the first hole of the memory `memory` at or after `at`, as `SEEK_HOLE`
    /// says: where the VM process wrote nothing yet.
    #[cfg(target_os = "linux")]
    pub(crate) fn first_hole(
        memory: BorrowedFd<'_>,
        at: libc::off_t,
    ) -> std::io::Result<libc::off_t> {
        use std::os::fd::AsRawFd;
        // SAFETY: Seeks in a descriptor the caller keeps, of its own.
        let hole = unsafe { libc::lseek(memory.as_raw_fd(), at, libc::SEEK_HOLE) };
        if hole < 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(hole)
    }

    /// On macOS, the end of `memory`: a POSIX shared memory object has no holes to tell of, its
    /// pages charged to no process that faults them, as Linux's shmem's are (TASK-547).
    #[cfg(not(target_os = "linux"))]
    pub(crate) fn first_hole(
        memory: BorrowedFd<'_>,
        _: libc::off_t,
    ) -> std::io::Result<libc::off_t> {
        use std::os::fd::AsRawFd;
        // SAFETY: A stat buffer the call fills.
        let mut stat: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: Reads the status of a descriptor the caller keeps open.
        if unsafe { libc::fstat(memory.as_raw_fd(), &mut stat) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(stat.st_size)
    }
}

impl Drop for TransferArea {
    fn drop(&mut self) {
        // SAFETY: Unmaps the area's mapping, which nothing uses any more.
        unsafe { libc::munmap(self.addr.as_ptr().cast(), self.len) };
    }
}
