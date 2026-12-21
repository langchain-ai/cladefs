// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Host memory abstraction ([`HostMemory`]), real Linux syscall implementation ([`Syscalls`]),
//! and physical arena memory descriptors ([`Memories`]).

use super::*;

/// What a second stage maps its host memory with.
pub enum Memory {
    /// Anonymous memory, private, of zeros until written.
    Anonymous,
    /// `fd`'s memory at `offset`, shared with it or private to this process.
    File { fd: std::os::fd::RawFd, offset: u64, shared: bool },
}

/// What a second stage changes its host memory with: system calls ([`Syscalls`]), or, in its
/// Shuttle tests, a model of what they do, against which a guest's accesses are made.
pub trait HostMemory: Send + Sync + 'static {
    /// Maps `len` bytes of `memory` at `addr` with protection `prot`, replacing what was mapped
    /// there, and its registration with userfaultfd (`mmap` with `MAP_FIXED`).
    fn map(&self, addr: usize, len: usize, prot: libc::c_int, memory: Memory);

    /// Changes the protection of the `len` bytes at `addr` (`mprotect`).
    fn protect(&self, addr: usize, len: usize, prot: libc::c_int);

    /// Registers the `len` bytes at `addr` with userfaultfd for faults of `mode`.
    fn register(&self, addr: usize, len: usize, mode: u64);

    /// Write-protects the `len` bytes at `addr` with userfaultfd.
    fn write_protect(&self, addr: usize, len: usize);

    /// Lifts userfaultfd write protection on the `len` bytes at `addr`.
    fn write_unprotect(&self, addr: usize, len: usize);

    /// Wakes the threads faulting on the `len` bytes at `addr`.
    fn wake(&self, addr: usize, len: usize);

    /// cladefs: a new memory object of `len` bytes, none of them filled: a window's private memory
    /// (`memfd_create`).
    fn private_memory(&self, len: usize) -> std::io::Result<OwnedFd>;

    /// cladefs: fills the pages of memory object `fd` at `offset`, none filled yet, with `bytes`,
    /// as the object's (`pwrite`): where they are mapped, accesses find them filled, and nothing
    /// maps them that didn't.
    fn fill(&self, fd: RawFd, offset: u64, bytes: &[u8]);

    /// cladefs: overwrites a non-private sub-page slice of an already-filled host page in memory
    /// object `fd` at `offset` (`pwrite`), used when refreshing stale non-private sub-pages of a
    /// partially-private host page.
    fn write_subpage(&self, fd: RawFd, offset: u64, bytes: &[u8]);

    /// cladefs: empties the `len` bytes of memory object `fd` at `offset`: faults on them, where
    /// they are mapped, find them unfilled again (`fallocate`'s `FALLOC_FL_PUNCH_HOLE`).
    fn punch(&self, fd: RawFd, offset: u64, len: usize);
}

/// The system calls that change a second stage's host memory, with its userfaultfd.
pub struct Syscalls {
    pub(super) uffd: OwnedFd,
}

impl HostMemory for Syscalls {
    fn map(&self, addr: usize, len: usize, prot: libc::c_int, memory: Memory) {
        let (flags, fd, offset) = match memory {
            Memory::Anonymous => {
                (libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_NORESERVE, -1, 0)
            }
            Memory::File { fd, offset, shared } => {
                let share = if shared { libc::MAP_SHARED } else { libc::MAP_PRIVATE };
                (share, fd, offset as libc::off_t)
            }
        };
        // SAFETY: Replaces the second stage's memory at `addr`, which only the guest accesses.
        let mapped =
            unsafe { libc::mmap(addr as *mut _, len, prot, flags | libc::MAP_FIXED, fd, offset) };
        assert_eq!(mapped as usize, addr, "map {addr:#x}: {}", std::io::Error::last_os_error());
    }

    fn protect(&self, addr: usize, len: usize, prot: libc::c_int) {
        // SAFETY: Changes the protection of the second stage's memory.
        let status = unsafe { libc::mprotect(addr as *mut _, len, prot) };
        assert_eq!(status, 0, "protect {addr:#x}: {}", std::io::Error::last_os_error());
    }

    fn register(&self, addr: usize, len: usize, mode: u64) {
        let range = UffdioRange { start: addr as u64, len: len as u64 };
        let mut register = UffdioRegister { range, mode, ioctls: 0 };
        ioctl(&self.uffd, UFFDIO_REGISTER, &mut register)
            .unwrap_or_else(|err| panic!("register {addr:#x} with userfaultfd: {err}"));
    }

    fn write_protect(&self, addr: usize, len: usize) {
        let range = UffdioRange { start: addr as u64, len: len as u64 };
        let mut write_protect = UffdioWriteprotect { range, mode: UFFDIO_WRITEPROTECT_MODE_WP };
        ioctl(&self.uffd, UFFDIO_WRITEPROTECT, &mut write_protect)
            .unwrap_or_else(|err| panic!("write-protect {addr:#x} with userfaultfd: {err}"));
    }

    fn write_unprotect(&self, addr: usize, len: usize) {
        let range = UffdioRange { start: addr as u64, len: len as u64 };
        let mut write_protect = UffdioWriteprotect { range, mode: 0 };
        ioctl(&self.uffd, UFFDIO_WRITEPROTECT, &mut write_protect)
            .unwrap_or_else(|err| panic!("write-unprotect {addr:#x} with userfaultfd: {err}"));
    }

    fn wake(&self, addr: usize, len: usize) {
        let mut range = UffdioRange { start: addr as u64, len: len as u64 };
        ioctl(&self.uffd, UFFDIO_WAKE, &mut range).expect("wake a faulting thread");
    }

    fn private_memory(&self, len: usize) -> std::io::Result<OwnedFd> {
        Self::private_memory_fd(len)
    }

    fn fill(&self, fd: RawFd, offset: u64, bytes: &[u8]) {
        Self::write_at(fd, offset, bytes);
    }

    fn write_subpage(&self, fd: RawFd, offset: u64, bytes: &[u8]) {
        Self::write_at(fd, offset, bytes);
    }

    fn punch(&self, fd: RawFd, offset: u64, len: usize) {
        Self::punch_hole(fd, offset, len);
    }
}

impl Syscalls {
    /// A new userfaultfd's system calls, which handles faults taken in the kernel too.
    pub(super) fn open() -> Result<Self, Error> {
        let uffd = open_userfaultfd()?;
        let mut api = UffdioApi {
            api: UFFD_API,
            features: UFFD_FEATURE_WP_HUGETLBFS_SHMEM | UFFD_FEATURE_THREAD_ID,
            ioctls: 0,
        };
        ioctl(&uffd, UFFDIO_API, &mut api)
            .map_err(|err| Error::new(anyhow::Error::new(err).context("UFFDIO_API")))?;
        Ok(Self { uffd })
    }

    /// cladefs: a new memory object of `len` bytes, none of them filled
    /// ([`HostMemory::private_memory`]).
    pub(super) fn private_memory_fd(len: usize) -> std::io::Result<OwnedFd> {
        // SAFETY: Creates a memory object, which is owned below.
        let fd =
            unsafe { libc::memfd_create(c"cladefs-private-pages".as_ptr(), libc::MFD_CLOEXEC) };
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: `fd` was just created, and is owned here.
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        // SAFETY: Plain system call on the descriptor just made: no page is filled.
        if unsafe { libc::ftruncate(fd.as_raw_fd(), len as libc::off_t) } < 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(fd)
    }

    /// cladefs: writes `bytes` to memory object `fd` at `offset` ([`HostMemory::fill`]).
    pub(super) fn write_at(fd: RawFd, offset: u64, bytes: &[u8]) {
        let mut done = 0;
        while done < bytes.len() {
            let rest = &bytes[done..];
            let at = (offset + done as u64) as libc::off_t;
            // SAFETY: Writes from `rest`, which is as long as said.
            let written = unsafe { libc::pwrite(fd, rest.as_ptr().cast(), rest.len(), at) };
            if written < 0 {
                let err = std::io::Error::last_os_error();
                assert_eq!(err.kind(), std::io::ErrorKind::Interrupted, "fill {at:#x}: {err}");
                continue;
            }
            assert!(written > 0, "fill {at:#x}: nothing written");
            done += written as usize;
        }
    }

    /// cladefs: empties the `len` bytes of memory object `fd` at `offset` ([`HostMemory::punch`]).
    pub(super) fn punch_hole(fd: RawFd, offset: u64, len: usize) {
        let mode = libc::FALLOC_FL_PUNCH_HOLE | libc::FALLOC_FL_KEEP_SIZE;
        // SAFETY: Plain system call on a memory object's descriptor.
        let status =
            unsafe { libc::fallocate(fd, mode, offset as libc::off_t, len as libc::off_t) };
        assert_eq!(status, 0, "punch {offset:#x}: {}", std::io::Error::last_os_error());
    }
}

/// Physical memory, by arena (TASK-43), which a window's pages are mapped from.
pub enum Memories {
    /// This process's, every arena's, as tests have it.
    #[cfg(test)]
    InProcess,
    /// The arenas' a daemon gave this process: its tenant's, and the default, read-only, or the
    /// default alone.
    Given(Vec<(crate::pages::ArenaId, OwnedFd)>),
}

impl Memories {
    /// The descriptor of `arena`'s memory, which the window maps pages of, and whether it is
    /// read-only, as a tenant's VM process holds the default arena.
    pub(super) fn fd(&self, arena: crate::pages::ArenaId) -> Option<(std::os::fd::RawFd, bool)> {
        let fd = match self {
            #[cfg(test)]
            Self::InProcess => crate::pages::arena_memory(arena)?.as_raw_fd(),
            Self::Given(memories) => {
                memories.iter().find(|(given, _)| *given == arena)?.1.as_raw_fd()
            }
        };
        // SAFETY: Plain system call on a descriptor the memories hold.
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        Some((fd, flags >= 0 && flags & libc::O_ACCMODE == libc::O_RDONLY))
    }
}
