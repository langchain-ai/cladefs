// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Guest RAM whose host memory its caller fills (board 13994): a memory cell's window, cladefs's
//! `MemoryCell::window_in_ram`, maps its pages there before a machine is restored onto it
//! ([`Machine::restore_onto`](crate::Machine::restore_onto)), and maps them anew as the cell
//! changes while the machine runs, each change followed by a [`rebind`](GuestRam::rebind):
//! Hypervisor.framework binds a guest page to the host's page as it maps it, and follows no later
//! change of the host's mapping (`coherence_tests`). While a range is mapped anew, the guest's
//! accesses there exit, and wait for it before they are retried ([`GuestRam::wait`]).

use std::ptr::NonNull;
use std::sync::{OnceLock, RwLock};

use super::check;
use super::ffi::*;
use crate::error::{Error, Result};

/// What the RAM's owner does with pages the guest gives back (the balloon's): `len` bytes at
/// `offset` in the RAM, whole host pages.
type GivenBack = Box<dyn Fn(u64, u64) -> std::result::Result<(), String> + Send + Sync>;

/// What a range of guest RAM is mapped from ([`GuestRam::map`]).
#[derive(Debug, Clone, Copy)]
pub enum Backing<'a> {
    /// A file's bytes from `offset`, mapped private: the guest's writes copied.
    File { fd: std::os::fd::BorrowedFd<'a>, offset: u64 },
    /// Anonymous memory.
    Zeros,
    /// Nothing: an access faults.
    None,
}

/// How a guest physical address relates to a [`GuestRam`] reservation (board 15102).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RamAccess {
    /// Inside the RAM reservation and backed by accessible memory (a transient abort during
    /// remap/rebind may be retried).
    Mapped,
    /// Explicitly unmapped via [`Backing::None`] (`PROT_NONE` on the host, absent in HVF
    /// stage-2): a guest access must fault cleanly rather than spinning in retry.
    Unmapped,
    /// Outside this RAM reservation (or the RAM is not bound to a VM).
    Outside,
}

#[derive(Default)]
struct Bound {
    guest_addr: Option<u64>,
    /// Sorted, non-overlapping byte-offset ranges (`0..size`) currently mapped as [`Backing::None`].
    unmapped: Vec<std::ops::Range<u64>>,
}

impl Bound {
    /// Returns the sorted, non-overlapping subranges of `range` that are NOT in `self.unmapped`.
    fn mapped_subranges(&self, range: std::ops::Range<u64>) -> Vec<std::ops::Range<u64>> {
        let mut out = Vec::new();
        let mut cur = range.start;
        for u in &self.unmapped {
            if u.end <= cur {
                continue;
            }
            if u.start >= range.end {
                break;
            }
            if u.start > cur {
                out.push(cur..u.start);
            }
            cur = u.end.min(range.end);
            if cur >= range.end {
                break;
            }
        }
        if cur < range.end {
            out.push(cur..range.end);
        }
        out
    }

    fn mark_unmapped(&mut self, range: std::ops::Range<u64>) {
        if range.start >= range.end {
            return;
        }
        let mut merged: Vec<std::ops::Range<u64>> = Vec::with_capacity(self.unmapped.len() + 1);
        let mut pending = Some(range);
        for existing in self.unmapped.drain(..) {
            if let Some(p) = pending.take() {
                if existing.end < p.start {
                    merged.push(existing);
                    pending = Some(p);
                } else if p.end < existing.start {
                    merged.push(p);
                    merged.push(existing);
                } else {
                    pending = Some(existing.start.min(p.start)..existing.end.max(p.end));
                }
            } else {
                merged.push(existing);
            }
        }
        if let Some(p) = pending {
            merged.push(p);
        }
        self.unmapped = merged;
    }

    fn mark_mapped(&mut self, range: std::ops::Range<u64>) {
        if range.start >= range.end {
            return;
        }
        let mut next = Vec::with_capacity(self.unmapped.len() + 1);
        for existing in self.unmapped.drain(..) {
            if existing.end <= range.start || existing.start >= range.end {
                next.push(existing);
            } else {
                if existing.start < range.start {
                    next.push(existing.start..range.start);
                }
                if existing.end > range.end {
                    next.push(range.end..existing.end);
                }
            }
        }
        self.unmapped = next;
    }
}

/// Guest RAM of host memory its caller fills (see the module docs): a reservation of the RAM's
/// size, anonymous zeros until something maps over it.
pub struct GuestRam {
    host: NonNull<u8>,
    size: usize,
    /// The guest address the VM maps the RAM at, and any `Backing::None` unmapped ranges: held
    /// for writing across `map`/`rebind`, which the guest's accesses wait for.
    bound: RwLock<Bound>,
    /// What takes pages the guest gives back, if anything does: the RAM's own memory is freed
    /// otherwise, its pages the anonymous zeros again.
    given_back: OnceLock<GivenBack>,
}

// SAFETY: A reservation of this process's memory, which the guest and its owner's window access
// as the machine does; its own state is behind locks.
unsafe impl Send for GuestRam {}
// SAFETY: As above.
unsafe impl Sync for GuestRam {}

impl std::fmt::Debug for GuestRam {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GuestRam").field("host", &self.host).field("size", &self.size).finish()
    }
}

impl GuestRam {
    /// A reservation of `size` bytes, whole host pages, for a machine's RAM.
    pub fn reserve(size: usize) -> Result<std::sync::Arc<Self>> {
        let page = crate::sys::page_size();
        if size == 0 || !size.is_multiple_of(page) {
            return Err(Error::MemoryAllocation(format!(
                "RAM of {size} bytes, not whole {page}-byte host pages"
            )));
        }
        // SAFETY: New anonymous memory, reserving none, which the RAM owns; checked.
        let host = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                size,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANON | libc::MAP_NORESERVE,
                -1,
                0,
            )
        };
        if host == libc::MAP_FAILED {
            return Err(Error::MemoryAllocation(format!(
                "reserving {size} bytes of RAM: {}",
                std::io::Error::last_os_error()
            )));
        }
        Ok(std::sync::Arc::new(Self {
            host: NonNull::new(host.cast()).expect("mmap's address"),
            size,
            bound: RwLock::new(Bound::default()),
            given_back: OnceLock::new(),
        }))
    }

    /// The RAM's host memory.
    pub fn host(&self) -> NonNull<u8> {
        self.host
    }

    /// The RAM's bytes.
    pub fn size(&self) -> usize {
        self.size
    }

    /// Has `taken` take the pages the guest gives back (its balloon's), rather than libmachine
    /// freeing their memory: a memory cell's window maps the cell's pages there again. Once; a
    /// later call is ignored. A failure is the guest's memory unlike what it gave: the machine
    /// stops.
    pub fn on_given_back(
        &self,
        taken: impl Fn(u64, u64) -> std::result::Result<(), String> + Send + Sync + 'static,
    ) {
        let _ = self.given_back.set(Box::new(taken));
    }

    /// Maps `len` bytes at `offset` in the RAM, whole host pages, from `backing`, over whatever
    /// was there, its pages the guest's private copies too, then maps them into the VM anew
    /// ([`rebind`](cladefs::GuestRam::rebind)): what cladefsd's memory backend lists the RAM as
    /// (board 15017). `EINVAL` for a range not whole pages of the RAM.
    ///
    /// # Safety
    ///
    /// The machine is not running, or the range is one the guest may find changed under it.
    pub unsafe fn map(&self, offset: u64, len: u64, backing: Backing<'_>) -> Result<()> {
        let page = crate::sys::page_size() as u64;
        let whole = offset.is_multiple_of(page) && len.is_multiple_of(page);
        if !whole || offset.checked_add(len).is_none_or(|end| end > self.size as u64) {
            return Err(Error::MemoryAllocation(format!(
                "{len:#x} bytes at {offset:#x}, not whole pages of RAM of {:#x}",
                self.size
            )));
        }
        if len == 0 {
            return Ok(());
        }
        let mut bound = self.bound.write().unwrap_or_else(|e| e.into_inner());
        let is_none = matches!(backing, Backing::None);
        let (prot, flags, fd, file_offset) = match backing {
            Backing::File { fd, offset } => (
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE,
                std::os::fd::AsRawFd::as_raw_fd(&fd),
                offset,
            ),
            Backing::Zeros => (
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANON | libc::MAP_NORESERVE,
                -1,
                0,
            ),
            Backing::None => {
                (libc::PROT_NONE, libc::MAP_PRIVATE | libc::MAP_ANON | libc::MAP_NORESERVE, -1, 0)
            }
        };
        let file_offset = libc::off_t::try_from(file_offset)
            .map_err(|_| Error::MemoryAllocation(format!("a file offset of {file_offset:#x}")))?;
        let range = offset..offset + len;
        // Unmap currently-mapped HVF stage-2 subranges first so the guest cannot observe the
        // intermediate host `PROT_NONE` or old backing across the remap (board 15102).
        if let Some(start) = bound.guest_addr {
            for r in bound.mapped_subranges(range.clone()) {
                // SAFETY: `r` is currently mapped in HVF stage-2 at `start + r.start`.
                check("unmap guest RAM", unsafe {
                    hv_vm_unmap(start + r.start, (r.end - r.start) as usize)
                })?;
            }
        }
        // SAFETY: Within the RAM's reservation, which it owns: replaced in place (`MAP_FIXED`),
        // as the caller promises the guest may see.
        let mapped = unsafe {
            libc::mmap(
                self.host.as_ptr().add(offset as usize).cast(),
                len as usize,
                prot,
                flags | libc::MAP_FIXED,
                fd,
                file_offset,
            )
        };
        if mapped == libc::MAP_FAILED {
            // Stage-2 range is now unmapped; record it so future operations stay consistent.
            bound.mark_unmapped(range);
            return Err(Error::MemoryAllocation(format!(
                "mapping {len:#x} bytes of RAM at {offset:#x}: {}",
                std::io::Error::last_os_error()
            )));
        }
        if is_none {
            // Leave `Backing::None` unmapped in HVF stage-2 so guest accesses fault cleanly.
            bound.mark_unmapped(range);
        } else {
            if let Some(start) = bound.guest_addr {
                // SAFETY: `range` is mapped RW in host memory and currently unmapped in HVF.
                if let Err(err) = check("map guest RAM anew", unsafe {
                    hv_vm_map(
                        self.host.as_ptr().add(offset as usize).cast(),
                        start + offset,
                        len as usize,
                        HV_MEMORY_READ | HV_MEMORY_WRITE | HV_MEMORY_EXEC,
                    )
                }) {
                    bound.mark_unmapped(range);
                    return Err(err);
                }
            }
            bound.mark_mapped(range);
        }
        Ok(())
    }

    /// The runs of the RAM's private pages, by offset: those the machine wrote, its kernel's copies
    /// or anonymous pages, resident or compressed (`mincore`), whatever maps the RAM
    /// ([`map`](GuestRam::map)). A page never written, a file's or zeros, or unmapped
    /// ([`Backing::None`]), is none.
    pub fn private_runs(&self) -> Vec<std::ops::Range<u64>> {
        const MINCORE_INCORE: u8 = 0x1;
        const MINCORE_PAGED_OUT: u8 = 0x20;
        const MINCORE_ANONYMOUS: u8 = 0x80;
        // A chunk's bits at a time: a byte a page.
        const CHUNK: u64 = 1 << 30;
        let page = crate::sys::page_size() as u64;
        let size = self.size as u64;
        let bound = self.bound.read().unwrap_or_else(|e| e.into_inner());
        let mut runs: Vec<std::ops::Range<u64>> = Vec::new();
        for mapped in bound.mapped_subranges(0..size) {
            let mut start = mapped.start;
            while start < mapped.end {
                let end = (start + CHUNK).min(mapped.end);
                let mut bits = vec![0u8; ((end - start) / page) as usize];
                // SAFETY: Whole pages of the RAM's reservation, currently mapped RW; a byte each.
                let ret = unsafe {
                    libc::mincore(
                        self.host.as_ptr().add(start as usize).cast(),
                        (end - start) as usize,
                        bits.as_mut_ptr().cast(),
                    )
                };
                assert_eq!(ret, 0, "mincore of the RAM: {}", std::io::Error::last_os_error());
                for (i, bits) in bits.into_iter().enumerate() {
                    let written = bits & MINCORE_ANONYMOUS != 0
                        && bits & (MINCORE_INCORE | MINCORE_PAGED_OUT) != 0;
                    if !written {
                        continue;
                    }
                    let at = start + i as u64 * page;
                    match runs.last_mut() {
                        Some(run) if run.end == at => run.end += page,
                        _ => runs.push(at..at + page),
                    }
                }
                start = end;
            }
        }
        runs
    }

    /// What takes the pages the guest gives back, if anything does.
    pub(crate) fn given_back(&self) -> Option<&GivenBack> {
        self.given_back.get()
    }

    /// Maps the RAM into the VM at `guest_addr`, which it follows from then on: rebinds map it
    /// anew there. Ranges already marked [`Backing::None`] stay unmapped in stage-2.
    pub(crate) fn bind(&self, guest_addr: u64) -> Result<()> {
        let mut bound = self.bound.write().unwrap_or_else(|e| e.into_inner());
        let mapped = bound.mapped_subranges(0..self.size as u64);
        let mut done: Vec<std::ops::Range<u64>> = Vec::with_capacity(mapped.len());
        for r in mapped {
            // SAFETY: The RAM's mapped subrange, mapped as long as the RAM, which the VM holds.
            if let Err(err) = check("map guest RAM", unsafe {
                hv_vm_map(
                    self.host.as_ptr().add(r.start as usize).cast(),
                    guest_addr + r.start,
                    (r.end - r.start) as usize,
                    HV_MEMORY_READ | HV_MEMORY_WRITE | HV_MEMORY_EXEC,
                )
            }) {
                for prev in done {
                    // SAFETY: Roll back subranges mapped earlier in this call.
                    unsafe {
                        let _ =
                            hv_vm_unmap(guest_addr + prev.start, (prev.end - prev.start) as usize);
                    }
                }
                return Err(err);
            }
            done.push(r);
        }
        bound.guest_addr = Some(guest_addr);
        Ok(())
    }

    /// Lets go of the VM, which goes, taking the RAM's mapping with it.
    pub(crate) fn unbind(&self) {
        self.bound.write().unwrap_or_else(|e| e.into_inner()).guest_addr = None;
    }

    /// How `guest_addr` relates to this RAM in the VM it is bound to (waiting for any in-flight
    /// remap/rebind to finish before answering; board 15102).
    pub(crate) fn state_at(&self, guest_addr: u64) -> RamAccess {
        let bound = self.bound.read().unwrap_or_else(|e| e.into_inner());
        let Some(start) = bound.guest_addr else {
            return RamAccess::Outside;
        };
        if !(start..start + self.size as u64).contains(&guest_addr) {
            return RamAccess::Outside;
        }
        let offset = guest_addr - start;
        if bound.unmapped.iter().any(|r| r.contains(&offset)) {
            RamAccess::Unmapped
        } else {
            RamAccess::Mapped
        }
    }
}

impl cladefs::GuestRam for GuestRam {
    fn host(&self) -> NonNull<u8> {
        self.host
    }

    fn size(&self) -> u64 {
        self.size as u64
    }

    fn rebind(&self, offset: u64, len: u64) {
        let mut bound = self.bound.write().unwrap_or_else(|e| e.into_inner());
        let range = offset..offset + len;
        assert!(offset + len <= self.size as u64, "{len:#x} bytes at {offset:#x} past the RAM");
        if let Some(start) = bound.guest_addr {
            for r in bound.mapped_subranges(range.clone()) {
                // SAFETY: `r` is currently mapped in HVF stage-2 at `start + r.start`.
                if let Err(err) = check("unmap guest RAM", unsafe {
                    hv_vm_unmap(start + r.start, (r.end - r.start) as usize)
                }) {
                    panic!("{len:#x} bytes of RAM at {offset:#x}: {err}");
                }
            }
            // SAFETY: Within the RAM's reservation, which the VM maps at `start` while bound: its
            // pages mapped anew from what is there now, the guest's accesses waiting meanwhile.
            let ret = unsafe {
                hv_vm_map(
                    self.host.as_ptr().add(offset as usize).cast(),
                    start + offset,
                    len as usize,
                    HV_MEMORY_READ | HV_MEMORY_WRITE | HV_MEMORY_EXEC,
                )
            };
            if let Err(err) = check("map guest RAM anew", ret) {
                bound.mark_unmapped(range);
                panic!("{len:#x} bytes of RAM at {offset:#x}: {err}");
            }
        }
        bound.mark_mapped(range);
    }
}

impl Drop for GuestRam {
    fn drop(&mut self) {
        // SAFETY: The reservation's own mapping, which no VM maps any more: a VM holds its RAM.
        unsafe { libc::munmap(self.host.as_ptr().cast(), self.size) };
    }
}
