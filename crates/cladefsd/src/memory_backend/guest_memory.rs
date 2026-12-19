// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! A VM's guest memory, as its memory backend reads and writes it: the VM process's address space,
//! at its host virtual addresses, and which of its pages are its own.
//!
//! The memory backend reaches guest memory through [`GuestMemory`] alone, so that a simulated VM
//! can stand in for a VM process (board 17735). [`ProcessMemory`] is a real VM process's: read by
//! `process_vm_readv`, written through its `/proc/<pid>/mem`, its own pages its pagemap's.

use super::pagemap;
use super::peer::Peer;
use std::io;
use std::ops::Range;
// VM memory backend writes Linux /proc/<pid>/mem outside the simulation.
use std::os::unix::fs::FileExt as _;

/// A VM's guest memory, addressed as the VM process maps it.
pub(super) trait GuestMemory: Send + Sync {
    /// Gathers `ranges`, each `(addr, len)`, in order, into `buf`, whose length is their sum: all
    /// of it, or an error. What it read is the VM's, never another's.
    fn read_vectored(&self, ranges: &[(u64, usize)], buf: &mut [u8]) -> io::Result<()>;

    /// Reads `buf.len()` bytes at `addr`, as [`GuestMemory::read_vectored`] does.
    fn read(&self, addr: u64, buf: &mut [u8]) -> io::Result<()> {
        self.read_vectored(&[(addr, buf.len())], buf)
    }

    /// Whether [`GuestMemory::write`] can write it.
    fn writable(&self) -> bool;

    /// Writes `buf` at `addr`, all of it, faulting in what its userfaultfd has yet to install.
    fn write(&self, addr: u64, buf: &[u8]) -> io::Result<()>;

    /// Its private pages' map, opened for scans: what [`PrivatePages::runs`] reads.
    fn private_pages(&self) -> io::Result<Box<dyn PrivatePages>>;
}

/// A VM's private pages: those it stored to since they were mapped, and those a copy installed,
/// rather than a file's or the zero page. What a persist keeps, and what a disk's commit and reclaim
/// read.
pub(super) trait PrivatePages: Send {
    /// Its private pages from `start` to `end`, as runs of their addresses, in order, apart.
    fn runs(&self, start: u64, end: u64) -> io::Result<Vec<Range<u64>>>;
}

/// A VM process's memory: read with `process_vm_readv` and checked after against its pidfd, which
/// a PID recycled doesn't fool; written through its `/proc/<pid>/mem`, opened as it connected,
/// which pins its `mm_struct`; its private pages its pagemap's (`pagemap`).
pub(super) struct ProcessMemory {
    peer: Peer,
    /// `/proc/<pid>/mem`, opened and checked against the pidfd as the process connected; `None`
    /// if it couldn't be, which leaves it unwritable.
    // VM memory backend writes Linux /proc/<pid>/mem outside the simulation.
    mem: Option<std::fs::File>,
}

impl ProcessMemory {
    /// The memory of `peer`, a VM process connected.
    pub(super) fn of(peer: &Peer) -> io::Result<Self> {
        // VM memory backend opens Linux /proc/<pid>/mem outside the simulation.
        let mem = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(format!("/proc/{}/mem", peer.pid()))
            // Optional process memory handle. Peer identity is checked separately.
            .ok();
        peer.check()?;
        Ok(Self { peer: peer.clone(), mem })
    }
}

impl GuestMemory for ProcessMemory {
    /// One `process_vm_readv` (plus one pidfd liveness check); `ranges.len()` within `IOV_MAX`.
    fn read_vectored(&self, ranges: &[(u64, usize)], buf: &mut [u8]) -> io::Result<()> {
        if ranges.is_empty() {
            return Ok(());
        }
        const STACK_IOV: usize = 64;
        let local = libc::iovec { iov_base: buf.as_mut_ptr().cast(), iov_len: buf.len() };
        let read = if ranges.len() <= STACK_IOV {
            let mut stack = [libc::iovec { iov_base: std::ptr::null_mut(), iov_len: 0 }; STACK_IOV];
            for (dst, &(addr, len)) in stack.iter_mut().zip(ranges.iter()) {
                *dst = libc::iovec { iov_base: addr as *mut libc::c_void, iov_len: len };
            }
            // SAFETY: Reads into `buf`, which outlives the call, from the process's memory.
            unsafe {
                libc::process_vm_readv(
                    self.peer.pid(),
                    &local,
                    1,
                    stack.as_ptr(),
                    ranges.len() as libc::c_ulong,
                    0,
                )
            }
        } else {
            let remote: Vec<libc::iovec> = ranges
                .iter()
                .map(|&(addr, len)| libc::iovec {
                    iov_base: addr as *mut libc::c_void,
                    iov_len: len,
                })
                .collect();
            // SAFETY: Reads into `buf`, which outlives the call, from the process's memory.
            unsafe {
                libc::process_vm_readv(
                    self.peer.pid(),
                    &local,
                    1,
                    remote.as_ptr(),
                    remote.len() as libc::c_ulong,
                    0,
                )
            }
        };
        if read < 0 {
            return Err(io::Error::last_os_error());
        }
        if read as usize != buf.len() {
            return Err(io::Error::other(format!(
                "{read} bytes of {} read across {} ranges",
                buf.len(),
                ranges.len(),
            )));
        }
        self.peer.check()
    }

    fn writable(&self) -> bool {
        self.mem.is_some()
    }

    /// Into the pinned `mm_struct`, which never is a recycled PID's. `/proc/<pid>/mem`
    /// (`access_remote_vm` without `FAULT_FLAG_ALLOW_RETRY`) fails `EIO` on an unpopulated
    /// userfaultfd `Entry::Lazy` page (e.g. right after a snapshot's restore): on `EIO`, it faults
    /// the pages in through `process_vm_readv` and writes once more.
    fn write(&self, addr: u64, buf: &[u8]) -> io::Result<()> {
        if buf.is_empty() {
            return Ok(());
        }
        let Some(mem) = self.mem.as_ref() else {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "peer /proc/<pid>/mem unavailable",
            ));
        };
        match mem.write_all_at(buf, addr) {
            Ok(()) => Ok(()),
            Err(err) if err.raw_os_error() == Some(libc::EIO) => {
                // Fault in first and (if spanning a page) last byte via `process_vm_readv`,
                // which sets `FAULT_FLAG_ALLOW_RETRY` and resolves `Entry::Lazy` via UFFD.
                let mut byte = [0u8; 1];
                self.read(addr, &mut byte)?;
                if buf.len() > 1 {
                    let last = addr
                        .checked_add((buf.len() - 1) as u64)
                        .ok_or_else(|| io::Error::from_raw_os_error(libc::EINVAL))?;
                    self.read(last, &mut byte)?;
                }
                mem.write_all_at(buf, addr)
            }
            Err(err) => Err(err),
        }
    }

    /// Its pagemap, opened, checked to be its own.
    fn private_pages(&self) -> io::Result<Box<dyn PrivatePages>> {
        // VM memory backend reads Linux /proc/<pid>/pagemap outside the simulation.
        let pagemap = std::fs::File::open(format!("/proc/{}/pagemap", self.peer.pid()))?;
        self.peer.check()?;
        Ok(Box::new(Pagemap(pagemap)))
    }
}

/// A VM process's pagemap, opened.
// VM memory backend reads Linux /proc/<pid>/pagemap outside the simulation.
struct Pagemap(std::fs::File);

impl PrivatePages for Pagemap {
    fn runs(&self, start: u64, end: u64) -> io::Result<Vec<Range<u64>>> {
        pagemap::private_runs(&self.0, start, end)
    }
}
