// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! A DAX window's second stage in a guest's physical memory that the VMM maps itself, as
//! Hypervisor.framework's VMMs do (`hv_vm_map`), and whose faults it takes as the guest's exits
//! (board 13069): macOS's, where no userfaultfd follows host memory for the hypervisor
//! ([`super::uffd`] is Linux's).
//!
//! The window's pages are mapped into the guest as the window maps them, read-only and
//! executable, from the arenas' memory objects, mapped into this process by slab: the guest
//! shares the daemon's cached pages, as the host's buffer cache holds them. A guest's access to a
//! page the window hasn't mapped exits to the VMM, which hands it here ([`HvfSecondStage::fault`]):
//! the daemon names the page ([`Faults::fault_page`]), its mapping comes back over the wire before
//! the fault's reply, and the guest's access, retried, finds it.
//!
//! cladefs: a writer's window copies on write (backlog doc-13): a guest's write to a page the
//! window maps exits as a permission fault, and the page is made private here, a copy of what the
//! window names there, in the window's private memory (an anonymous mapping as large as the
//! window, laid out as it is), mapped writable in its place. The guest's `MAP` or `UNMAP` over a
//! private page ends it ([`Private::End`]); the host's own changes leave it ([`Private::Keep`]),
//! as [`super::uffd`]'s do.
//!
//! The private memory is the host's in host pages, whatever the unit: `private_max` counts the
//! host pages holding a private unit, as [`super::uffd`] counts its pages, so that it bounds what
//! the private memory holds resident, and a host page whose last private unit ends is given back
//! to the host at once (board 14348).
//!
//! The guest's granule is the window's map unit, 4 KiB (`map_unit`), whatever the host's page:
//! a VMM gives its VM 4 KiB stage 2 pages (`HV_IPA_GRANULE_4KB`), so that each unit maps on its
//! own, from wherever its bytes are in its arena.

mod ram;

pub use ram::{GuestRam, HvfRamStage};

use super::{Access, Anew, Faults, Private, SecondStage, map_unit};
use crate::error::{Errno, Error, Result};
use crate::pages::{ArenaId, PhysLocation, page_size};
use crate::slabs::SLAB;
use std::collections::BTreeMap;
// HVF runs outside the simulation. The VMM reads the same arena descriptor it maps into the guest.
use std::fs::File;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::FileExt;
use std::ptr::NonNull;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};

/// A window's second stage on Hypervisor.framework: a DAX window's, which maps pages into the
/// guest alone ([`HvfSecondStage`]), or a memory cell's as the guest's RAM, which the VMM's
/// devices access too ([`HvfRamStage`]).
#[derive(Debug)]
pub enum HvfStage {
    Window(Arc<HvfSecondStage>),
    Ram(Arc<HvfRamStage>),
}

impl HvfStage {
    /// The window's size in bytes.
    pub fn size(&self) -> u64 {
        match self {
            Self::Window(stage) => stage.size(),
            Self::Ram(stage) => stage.size(),
        }
    }

    /// [`HvfSecondStage::make_private`]; `EINVAL` of RAM, whose writes copy in the kernel.
    pub async fn make_private(
        &self,
        window: &dyn Faults,
        offset: u64,
        len: u64,
    ) -> Result<(), Errno> {
        match self {
            Self::Window(stage) => stage.make_private(window, offset, len).await,
            Self::Ram(_) => Err(Errno::EINVAL),
        }
    }

    /// The private pages' runs, by window offset.
    pub fn private_runs(&self) -> Result<Vec<std::ops::Range<u64>>> {
        match self {
            Self::Window(stage) => stage.private_runs(),
            Self::Ram(stage) => stage.private_runs(),
        }
    }

    /// How many units are private.
    pub fn private_pages(&self) -> u64 {
        match self {
            Self::Window(stage) => stage.private_pages(),
            Self::Ram(stage) => stage.private_pages(),
        }
    }

    /// What making units private cost: runs, units and nanoseconds; of RAM, the kernel's copies,
    /// nothing counted.
    pub fn private_costs(&self) -> [u64; 3] {
        match self {
            Self::Window(stage) => stage.private_costs(),
            Self::Ram(_) => [0; 3],
        }
    }

    /// The guest's ask to map pages ahead of its reads: nothing to do, either's pages mapped as
    /// the window maps them.
    pub fn prefault(&self, _offset: u64, _len: u64) {}

    /// The runs of pages it may keep mapped: every unit.
    pub fn budget(&self) -> usize {
        match self {
            Self::Window(stage) => stage.budget(),
            Self::Ram(stage) => stage.budget(),
        }
    }

    /// Tells `told` as the stage's share of its process's budget changes: never.
    pub fn on_shared(&self, _told: impl Fn() + Send + Sync + 'static) {}

    /// How many units are mapped.
    pub fn installed(&self) -> u64 {
        match self {
            Self::Window(stage) => stage.installed(),
            Self::Ram(stage) => stage.installed(),
        }
    }

    /// Runs overwritten and left out to keep within a budget: none.
    pub fn taken(&self) -> [u64; 2] {
        [0; 2]
    }

    /// Re-arms dirty private disk units read-only and snapshots them into an unlinked temp file
    /// (`F_DAX` + `F_DISK` commit).
    pub fn snapshot_dirty_disk(&self) -> std::result::Result<(u64, Option<OwnedFd>), Errno> {
        match self {
            Self::Window(stage) => stage.snapshot_dirty_disk(),
            Self::Ram(_) => Err(Errno::ENOTSUP),
        }
    }

    /// Lets go of every page, as the cell's connection goes. Returns `true` iff every mapped unit
    /// was unmapped from the guest (board 16157, review 652 #4076).
    pub fn release(&self) -> bool {
        match self {
            Self::Window(stage) => stage.release(),
            Self::Ram(stage) => stage.release(),
        }
    }

    /// Fallible second-stage map for wire receiver callers (`Client::make`), returning `Err`
    /// instead of panicking on HVF/mmap errors so the receiver tears down cleanly without
    /// acknowledging the stage op (board 14210).
    pub fn try_map(&self, offset: u64, phys: PhysLocation, len: u64) -> std::io::Result<()> {
        match self {
            Self::Window(stage) => stage.try_map(offset, phys, len),
            Self::Ram(stage) => {
                stage.map(offset, phys, len);
                Ok(())
            }
        }
    }

    /// Fallible second-stage unmap for wire receiver callers (board 14210).
    pub fn try_unmap(&self, offset: u64, len: u64, private: Private) -> std::io::Result<()> {
        match self {
            Self::Window(stage) => stage.try_unmap(offset, len, private),
            Self::Ram(stage) => {
                stage.unmap(offset, len, private);
                Ok(())
            }
        }
    }

    /// Fallible second-stage remap for wire receiver callers (board 14210).
    pub fn try_remap(
        &self,
        offset: u64,
        len: u64,
        private: Private,
        anew: &[Anew],
    ) -> std::io::Result<()> {
        match self {
            Self::Window(stage) => stage.try_remap(offset, len, private, anew),
            Self::Ram(stage) => {
                stage.remap(offset, len, private, anew);
                Ok(())
            }
        }
    }
}

impl SecondStage for HvfStage {
    fn map(&self, offset: u64, phys: PhysLocation, len: u64) {
        match self {
            Self::Window(stage) => stage.map(offset, phys, len),
            Self::Ram(stage) => stage.map(offset, phys, len),
        }
    }

    fn unmap(&self, offset: u64, len: u64, private: Private) {
        match self {
            Self::Window(stage) => stage.unmap(offset, len, private),
            Self::Ram(stage) => stage.unmap(offset, len, private),
        }
    }

    fn remap(&self, offset: u64, len: u64, private: Private, anew: &[Anew]) {
        match self {
            Self::Window(stage) => stage.remap(offset, len, private, anew),
            Self::Ram(stage) => stage.remap(offset, len, private, anew),
        }
    }
}

/// Outcome of a cancellable guest fault on [`HvfSecondStage::fault_until`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FaultOutcome {
    /// The faulted unit is mapped (or privatized) and the guest may retry its access.
    Resolved,
    /// The wait was cancelled (for example by a vCPU stop/kick); the guest's PC was not advanced
    /// and the access can be retried if the machine runs again.
    Interrupted,
}

/// What only the VMM can do for the window: map host memory into its guest at the window's
/// offsets, and unmap it, as Hypervisor.framework's `hv_vm_map` and `hv_vm_unmap` do.
pub trait GuestMemory: Send + Sync {
    /// Maps the `len` bytes of host memory at `host` into the window at `offset`, readable and
    /// executable, and writable if `write`.
    ///
    /// # Safety
    ///
    /// The memory stays mapped in this process until [`unmap`](Self::unmap) takes it out of the
    /// guest.
    unsafe fn map(
        &self,
        offset: u64,
        host: NonNull<u8>,
        len: u64,
        write: bool,
    ) -> std::io::Result<()>;

    /// Unmaps the `len` bytes at `offset` from the guest, which [`map`](Self::map) mapped.
    fn unmap(&self, offset: u64, len: u64) -> std::io::Result<()>;
}

/// A private arena mapping. The last read-only guest unit releases it.
struct HostRun {
    addr: NonNull<u8>,
    len: usize,
}

// SAFETY: The guest only reads. The stage refreshes unreferenced units under its lock.
unsafe impl Send for HostRun {}
// SAFETY: As above.
unsafe impl Sync for HostRun {}

impl HostRun {
    /// Darwin can preserve old bytes when the daemon fills or recycles a page after mmap.
    /// Refresh stale units in this private snapshot. Replacing the whole slab on a mismatch
    /// retains a mapping per fault when writes and faults alternate (board 18697).
    fn refresh(
        &self,
        file: &File,
        phys: PhysLocation,
        len: u64,
        state: &State,
    ) -> std::io::Result<()> {
        let start = (phys.offset % SLAB) as usize;
        let len = len as usize;
        assert!(start <= self.len && len <= self.len - start);
        let mut buf = [0u8; 16 * 1024];
        let unit = map_unit() as usize;
        for done in (0..len).step_by(buf.len()) {
            let n = buf.len().min(len - done);
            file.read_exact_at(&mut buf[..n], phys.offset + done as u64)?;
            for (i, bytes) in buf[..n].chunks_exact(unit).enumerate() {
                let delta = done + i * unit;
                // SAFETY: The request fits this slab. The stage lock excludes other writers.
                let dst = unsafe { self.addr.as_ptr().add(start + delta) };
                if unsafe { std::slice::from_raw_parts(dst, unit) } == bytes {
                    continue;
                }
                // Never repair through a live guest alias, even if the arena changes.
                if state.aliases.contains_key(&(self.addr.addr().get(), phys.offset + delta as u64))
                {
                    return Err(std::io::Error::other("live HVF arena unit changed"));
                }
                // SAFETY: No guest maps this unit. The private write cannot change the
                // daemon's file or touch a neighbour in the same 16 KiB host page.
                unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), dst, unit) };
            }
        }
        Ok(())
    }
}

impl Drop for HostRun {
    fn drop(&mut self) {
        // SAFETY: The run's own mapping, which nothing maps into the guest any more.
        unsafe { libc::munmap(self.addr.as_ptr().cast(), self.len) };
    }
}

/// Mapping and dirty-commit state of a private unit in [`PrivateMemory`] (board 16126).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PrivateState {
    /// Mapped writable into the guest; holds uncommitted guest modifications.
    MappedRw,
    /// Mapped read-only from private memory; `dirty == true` means a snapshot failed to roll back
    /// to writable and the unit still holds uncommitted bytes that must be included in the next
    /// `snapshot_dirty_disk`.
    MappedRo { dirty: bool },
    /// Unmapped from the guest (e.g. a stage-2 remap failed after `unmap`), while the private
    /// copy and its `state.private` host-page refcount remain intact in [`PrivateMemory`].
    Unmapped { dirty: bool },
}

impl PrivateState {
    fn is_dirty(self) -> bool {
        matches!(
            self,
            Self::MappedRw | Self::MappedRo { dirty: true } | Self::Unmapped { dirty: true }
        )
    }

    fn is_mapped(self) -> bool {
        !matches!(self, Self::Unmapped { .. })
    }
}

/// A unit of the window, as the guest has it.
enum Unit {
    /// The window's page at `phys`, mapped read-only from `_run`, which it keeps mapped.
    Named { _run: Arc<HostRun>, phys: PhysLocation },
    /// Its private copy, in the window's private memory (writable, read-only, or temporarily
    /// unmapped after a failed stage-2 remap so dirty bytes are never lost; board 16126).
    Private(PrivateState),
}

impl Unit {
    fn is_mapped(&self) -> bool {
        match self {
            Self::Named { .. } => true,
            Self::Private(ps) => ps.is_mapped(),
        }
    }
}

/// What the window's units are, the units not here being unmapped.
struct State {
    /// At most one weak entry per physical slab touched. Only guest units keep a mapping live.
    slabs: BTreeMap<(ArenaId, u64), Weak<HostRun>>,
    /// Guest references by mapping base and arena offset. A run crossing slabs can hold
    /// the same physical unit through an independent snapshot.
    aliases: BTreeMap<(usize, u64), u64>,
    units: BTreeMap<u64, Unit>,
    /// Number of entries in `units` currently mapped in the guest (`Unit::is_mapped()`), kept in
    /// sync by [`Self::insert_unit`] and [`Self::remove_unit`] so [`HvfSecondStage::installed`]
    /// stays O(1) under the fault lock (review 620 #3916).
    mapped_units: u64,
    /// The host pages of the private memory holding private units, by offset, and how many each
    /// holds: what the private memory holds resident.
    private: BTreeMap<u64, u32>,
    /// Teardown started ([`HvfSecondStage::release`]): refuse new mappings/faults/snapshots while
    /// still permitting retry of any runs whose `guest.unmap` failed (board 16157, review 620
    /// #3919).
    releasing: bool,
    /// Every mapped unit has been unmapped from the guest and its backing released.
    released: bool,
    /// How many unmaps it made: what tells a fault whose unit went after the daemon named it
    /// from one the daemon named nothing at ([`HvfSecondStage::fault`]).
    unmaps: u64,
}

impl State {
    fn insert_unit(&mut self, at: u64, unit: Unit) {
        self.remove_unit(at);
        if let Unit::Named { _run, phys } = &unit {
            *self.aliases.entry((_run.addr.addr().get(), phys.offset)).or_default() += 1;
        }
        self.mapped_units += u64::from(unit.is_mapped());
        self.units.insert(at, unit);
    }

    fn remove_unit(&mut self, at: u64) -> Option<Unit> {
        let old = self.units.remove(&at)?;
        if let Unit::Named { _run, phys } = &old {
            let key = (_run.addr.addr().get(), phys.offset);
            let count = self.aliases.get_mut(&key).expect("named unit has an arena reference");
            *count -= 1;
            if *count == 0 {
                self.aliases.remove(&key);
            }
        }
        if old.is_mapped() {
            self.mapped_units -= 1;
        }
        Some(old)
    }
}

/// The window's private memory: an anonymous mapping as large as the window, of which only the
/// private units are written.
struct PrivateMemory {
    base: NonNull<u8>,
    len: usize,
}

// SAFETY: An address range of this process's, written under the stage's lock, read by the guest.
unsafe impl Send for PrivateMemory {}
// SAFETY: As above.
unsafe impl Sync for PrivateMemory {}

impl PrivateMemory {
    /// Gives the `len` bytes at `offset`, whole host pages the guest maps no unit of, back to the
    /// host: fresh anonymous memory in their place, as the mapping was made, holding nothing.
    fn give_back(&self, offset: u64, len: u64) {
        let host_page = page_size();
        assert!(
            offset.is_multiple_of(host_page)
                && len.is_multiple_of(host_page)
                && offset + len <= self.len as u64,
            "giving back {len:#x} bytes at {offset:#x} of private memory of {:#x}",
            self.len
        );
        // SAFETY: Whole host pages of the stage's own mapping, which nothing maps into the guest
        // any more: replaced where they are, the mapping's extent unchanged.
        let addr = unsafe {
            libc::mmap(
                self.base.as_ptr().add(offset as usize).cast(),
                len as usize,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANON | libc::MAP_NORESERVE | libc::MAP_FIXED,
                -1,
                0,
            )
        };
        assert!(
            addr != libc::MAP_FAILED,
            "giving back {len:#x} bytes of private memory at {offset:#x}: {}",
            std::io::Error::last_os_error()
        );
    }
}

impl Drop for PrivateMemory {
    fn drop(&mut self) {
        // SAFETY: The stage's own mapping, which the guest maps no unit of once it is released.
        unsafe { libc::munmap(self.base.as_ptr().cast(), self.len) };
    }
}

/// A DAX window's second stage in a guest's memory that the VMM maps (see the module docs).
pub struct HvfSecondStage {
    size: u64,
    unit: u64,
    guest: Arc<dyn GuestMemory>,
    /// The arenas' memory objects, which the window's pages are of.
    memories: Vec<(ArenaId, File)>,
    /// Its private memory, of `most` host pages at most, once it copies on write.
    private: OnceLock<(PrivateMemory, u64)>,
    state: Mutex<State>,
    /// What resolves its faults, once it serves them ([`Self::serve`]).
    faults: OnceLock<Arc<dyn Faults>>,
    /// Units made private: runs, units and nanoseconds, as [`super::uffd`] counts them.
    copies: [AtomicU64; 3],
}

impl std::fmt::Debug for HvfSecondStage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HvfSecondStage").field("size", &self.size).finish_non_exhaustive()
    }
}

/// What a stage's faults are served by ([`HvfSecondStage::serve`]): the guest's vCPUs, which the
/// VMM has hand their faults to the stage; nothing of its own to stop.
#[derive(Debug)]
pub struct FaultThread;

impl HvfSecondStage {
    /// A window of `size` bytes, a multiple of the map unit, in `guest`'s memory, its pages of
    /// `memories`' arenas.
    pub fn new(
        size: u64,
        memories: Vec<(ArenaId, OwnedFd)>,
        guest: Arc<dyn GuestMemory>,
    ) -> Result<Arc<Self>, Error> {
        let unit = map_unit();
        if size == 0 || !size.is_multiple_of(page_size()) {
            return Err(Error::new(Errno::EINVAL));
        }
        Ok(Arc::new(Self {
            size,
            unit,
            guest,
            memories: memories.into_iter().map(|(id, fd)| (id, File::from(fd))).collect(),
            private: OnceLock::new(),
            state: Mutex::new(State {
                slabs: BTreeMap::new(),
                aliases: BTreeMap::new(),
                units: BTreeMap::new(),
                mapped_units: 0,
                private: BTreeMap::new(),
                releasing: false,
                released: false,
                unmaps: 0,
            }),
            faults: OnceLock::new(),
            copies: Default::default(),
        }))
    }

    /// cladefs: copies on write, of `most` host pages of private units at most (backlog doc-13).
    pub fn copy_on_write(&self, most: u64) -> Result<(), Error> {
        if most == 0 {
            return Err(Error::new(Errno::EINVAL));
        }
        let len = usize::try_from(self.size).map_err(|_| Error::new(Errno::EFBIG))?;
        // SAFETY: A new anonymous mapping, whose result is checked.
        let base = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANON | libc::MAP_NORESERVE,
                -1,
                0,
            )
        };
        if base == libc::MAP_FAILED {
            return Err(Error::new(std::io::Error::last_os_error()));
        }
        let memory =
            PrivateMemory { base: NonNull::new(base.cast()).expect("mmap's address"), len };
        self.private.set((memory, most)).map_err(|_| Error::new(Errno::EEXIST))
    }

    /// Whether it copies on write.
    pub fn copying(&self) -> bool {
        self.private.get().is_some()
    }

    /// Has `window` resolve the guest's faults, which its VMM hands to [`Self::fault`].
    pub fn serve(self: &Arc<Self>, window: Arc<dyn Faults>) -> Result<FaultThread, Error> {
        self.faults.set(window).map_err(|_| Error::new(Errno::EEXIST))?;
        Ok(FaultThread)
    }

    /// The window's size in bytes.
    pub fn size(&self) -> u64 {
        self.size
    }

    /// Resolves the guest's fault at `offset` in the window, for `access`, blocking its vCPU until
    /// the access may be retried: a page not mapped is named by the daemon, which maps it; a write
    /// to a page mapped makes it private, a writer's window's. `ENOENT` if the daemon names nothing
    /// there, `EROFS` for a write to a window that doesn't copy, `ENOMEM` past its private units:
    /// each the guest's access refused. `ENOTCONN` before it serves faults, once it is released,
    /// or once what resolves its faults went ([`Faults::lost`]): nothing refused, the VM can't go
    /// on without its daemon.
    pub fn fault(&self, offset: u64, access: Access) -> Result<(), Errno> {
        match self.fault_until(offset, access, std::future::pending())? {
            FaultOutcome::Resolved => Ok(()),
            FaultOutcome::Interrupted => unreachable!("pending future never resolves"),
        }
    }

    /// As [`Self::fault`], but returns [`FaultOutcome::Interrupted`] promptly if `cancel` resolves
    /// while waiting for the daemon to fault in the page (board 14210).
    pub fn fault_until<F: std::future::Future<Output = ()>>(
        &self,
        offset: u64,
        access: Access,
        cancel: F,
    ) -> Result<FaultOutcome, Errno> {
        if offset >= self.size {
            return Err(Errno::EINVAL);
        }
        let at = offset - offset % self.unit;
        let faults = self.faults.get().ok_or(Errno::ENOTCONN)?;
        let mut cancel = std::pin::pin!(cancel);
        // The unmaps made as the daemon was last asked to name the unit. The guest's next change
        // may take a unit away after the daemon named it, before its fault's reply comes back,
        // as the window then lets go of it too (a MAP of a unit beside it, board 14436): asked
        // again, the daemon names it anew, as KVM's fault again does on Linux. Gone with no
        // unmap since, the daemon named nothing there.
        let mut asked = None;
        loop {
            {
                let Ok(mut state) = self.state.lock() else {
                    return Err(Errno::ENOTCONN);
                };
                if state.releasing {
                    return Err(Errno::ENOTCONN);
                }
                let current = match state.units.get(&at) {
                    Some(Unit::Named { .. }) => Some(None),
                    Some(Unit::Private(ps)) => Some(Some(*ps)),
                    None => None,
                };
                match (current, access) {
                    (Some(Some(PrivateState::MappedRw)), _)
                    | (Some(None | Some(PrivateState::MappedRo { .. })), Access::Read) => {
                        return Ok(FaultOutcome::Resolved);
                    }
                    (Some(Some(PrivateState::Unmapped { dirty })), Access::Read) => {
                        let Some((memory, _)) = self.private.get() else {
                            return Err(Errno::EIO);
                        };
                        // SAFETY: The private memory, mapped as long as the stage, which unmaps
                        // every unit from the guest before it goes.
                        let mapped = unsafe {
                            let ptr = NonNull::new_unchecked(memory.base.as_ptr().add(at as usize));
                            self.guest.map(at, ptr, self.unit, false)
                        };
                        if let Err(err) = mapped {
                            log::error!(
                                "mapping unmapped private DAX unit at {at:#x} read-only: {err}"
                            );
                            return Err(Errno::EIO);
                        }
                        state.insert_unit(at, Unit::Private(PrivateState::MappedRo { dirty }));
                        return Ok(FaultOutcome::Resolved);
                    }
                    (Some(Some(PrivateState::MappedRo { dirty })), Access::Write) => {
                        let Some((memory, _)) = self.private.get() else {
                            return Err(Errno::EROFS);
                        };
                        if let Err(err) = self.guest.unmap(at, self.unit) {
                            log::error!(
                                "unmapping read-only private DAX unit at {at:#x} for write: {err}"
                            );
                            return Err(Errno::EIO);
                        }
                        // SAFETY: The private memory, mapped as long as the stage, which unmaps
                        // every unit from the guest before it goes.
                        let mapped = unsafe {
                            let ptr = NonNull::new_unchecked(memory.base.as_ptr().add(at as usize));
                            self.guest.map(at, ptr, self.unit, true)
                        };
                        if let Err(err) = mapped {
                            log::error!(
                                "remapping read-only private DAX unit at {at:#x} writable: {err}"
                            );
                            // Preserve the private copy and dirty bit instead of discarding it
                            // (board 16126).
                            state.insert_unit(at, Unit::Private(PrivateState::Unmapped { dirty }));
                            return Err(Errno::EIO);
                        }
                        state.insert_unit(at, Unit::Private(PrivateState::MappedRw));
                        return Ok(FaultOutcome::Resolved);
                    }
                    (Some(Some(PrivateState::Unmapped { .. })), Access::Write) => {
                        let Some((memory, _)) = self.private.get() else {
                            return Err(Errno::EROFS);
                        };
                        // SAFETY: The private memory, mapped as long as the stage, which unmaps
                        // every unit from the guest before it goes.
                        let mapped = unsafe {
                            let ptr = NonNull::new_unchecked(memory.base.as_ptr().add(at as usize));
                            self.guest.map(at, ptr, self.unit, true)
                        };
                        if let Err(err) = mapped {
                            log::error!(
                                "mapping unmapped private DAX unit at {at:#x} writable: {err}"
                            );
                            return Err(Errno::EIO);
                        }
                        state.insert_unit(at, Unit::Private(PrivateState::MappedRw));
                        return Ok(FaultOutcome::Resolved);
                    }
                    (Some(None), Access::Write) => {
                        let start = std::time::Instant::now();
                        self.privatize(&mut state, at..at + self.unit)?;
                        self.count_copies(1, start);
                        return Ok(FaultOutcome::Resolved);
                    }
                    (None, _) if asked == Some(state.unmaps) => {
                        return Err(Errno::ENOENT);
                    }
                    (None, _) => asked = Some(state.unmaps),
                }
            }
            // Poll `cancel` first inside `block_on` before creating/polling the fault RPC future,
            // so a vCPU that has already been kicked returns `Interrupted` without even sending a
            // fault request, and a kick arriving mid-fault wakes `block_on` immediately.
            let mut fault_fut = None;
            let outcome = futures::executor::block_on(std::future::poll_fn(|cx| {
                if cancel.as_mut().poll(cx).is_ready() {
                    return std::task::Poll::Ready(Ok(FaultOutcome::Interrupted));
                }
                let fut = fault_fut.get_or_insert_with(|| faults.fault_page(at));
                match fut.as_mut().poll(cx) {
                    std::task::Poll::Ready(Ok(())) => {
                        std::task::Poll::Ready(Ok(FaultOutcome::Resolved))
                    }
                    std::task::Poll::Ready(Err(err)) => std::task::Poll::Ready(Err(err)),
                    std::task::Poll::Pending => std::task::Poll::Pending,
                }
            }));
            match outcome {
                Ok(FaultOutcome::Resolved) => {}
                Ok(FaultOutcome::Interrupted) => return Ok(FaultOutcome::Interrupted),
                Err(err) => return Err(if faults.lost() { Errno::ENOTCONN } else { err }),
            }
        }
    }

    /// cladefs: makes the `len` bytes at `offset` private now, mapped writable for the guest ahead
    /// of its writes: doc-13's `PRIVATE`. `ENOMEM`, nothing made private, past the window's private
    /// units; `EINVAL` for a window that doesn't copy, a range not within it or not of whole units,
    /// or one with a unit `window` maps nothing at.
    pub async fn make_private(
        &self,
        window: &dyn Faults,
        offset: u64,
        len: u64,
    ) -> Result<(), Errno> {
        if !self.copying() {
            return Err(Errno::EINVAL);
        }
        let end = offset.checked_add(len).ok_or(Errno::EINVAL)?;
        if len == 0
            || !offset.is_multiple_of(self.unit)
            || !len.is_multiple_of(self.unit)
            || end > self.size
        {
            return Err(Errno::EINVAL);
        }
        // A range can span more parts than the cache holds at once: a few tries at naming it all.
        const NAME_ATTEMPTS: usize = 4;
        for _ in 0..NAME_ATTEMPTS {
            let unnamed: Vec<u64> = {
                let state = self.state.lock().unwrap();
                if state.releasing {
                    return Err(Errno::ENOTCONN);
                }
                (offset..end)
                    .step_by(self.unit as usize)
                    .filter(|at| !state.units.contains_key(at))
                    .collect()
            };
            for at in unnamed {
                match window.fault_page(at).await {
                    Ok(()) => {}
                    Err(Errno::ENOENT) => return Err(Errno::EINVAL),
                    Err(err) => return Err(err),
                }
            }
            let start = std::time::Instant::now();
            let mut state = self.state.lock().unwrap();
            if state.releasing {
                return Err(Errno::ENOTCONN);
            }
            let mut named = 0u64;
            let mut all = true;
            for at in (offset..end).step_by(self.unit as usize) {
                match state.units.get(&at) {
                    Some(
                        Unit::Named { .. }
                        | Unit::Private(
                            PrivateState::MappedRo { .. } | PrivateState::Unmapped { .. },
                        ),
                    ) => named += 1,
                    Some(Unit::Private(PrivateState::MappedRw)) => {}
                    None => all = false,
                }
            }
            if !all {
                continue;
            }
            // Past the window's private pages, it refuses before making any unit private.
            self.privatize(&mut state, offset..end)?;
            self.count_copies(named, start);
            return Ok(());
        }
        Err(Errno::ENOMEM)
    }

    /// Makes the named units of `range` private, the stage's lock held (`state`): each copied into
    /// the private memory from its arena, its mapping in the guest replaced with the copy's,
    /// writable. `EROFS` for a window that doesn't copy, `ENOMEM`, nothing made private, past its
    /// private pages: the host pages holding private units.
    fn privatize(&self, state: &mut State, range: std::ops::Range<u64>) -> Result<(), Errno> {
        let Some((memory, most)) = self.private.get() else {
            return Err(Errno::EROFS);
        };
        let mut named: Vec<(u64, PhysLocation)> = Vec::new();
        let mut non_rw_private: Vec<(u64, PrivateState)> = Vec::new();
        for (&at, unit) in state.units.range(range) {
            match unit {
                Unit::Named { phys, .. } => named.push((at, *phys)),
                Unit::Private(
                    ps @ (PrivateState::MappedRo { .. } | PrivateState::Unmapped { .. }),
                ) => {
                    non_rw_private.push((at, *ps));
                }
                Unit::Private(PrivateState::MappedRw) => {}
            }
        }
        let mut new_pages: Vec<u64> = (named.iter())
            .map(|&(at, _)| host_page_of(at))
            .filter(|page| !state.private.contains_key(page))
            .collect();
        new_pages.dedup();
        if (state.private.len() + new_pages.len()) as u64 > *most {
            return Err(Errno::ENOMEM);
        }
        for (at, ps) in non_rw_private {
            if let PrivateState::MappedRo { dirty } = ps {
                if let Err(err) = self.guest.unmap(at, self.unit) {
                    log::error!("unmapping read-only private DAX unit at {at:#x}: {err}");
                    return Err(Errno::EIO);
                }
                // SAFETY: The private memory, mapped as long as the stage, which unmaps every unit
                // from the guest before it goes.
                let mapped = unsafe {
                    let ptr = NonNull::new_unchecked(memory.base.as_ptr().add(at as usize));
                    self.guest.map(at, ptr, self.unit, true)
                };
                if let Err(err) = mapped {
                    log::error!("remapping read-only private DAX unit at {at:#x} writable: {err}");
                    // Preserve the private copy and dirty bit instead of discarding it
                    // (board 16126).
                    state.insert_unit(at, Unit::Private(PrivateState::Unmapped { dirty }));
                    return Err(Errno::EIO);
                }
            } else {
                // SAFETY: The private memory, mapped as long as the stage, which unmaps every unit
                // from the guest before it goes.
                let mapped = unsafe {
                    let ptr = NonNull::new_unchecked(memory.base.as_ptr().add(at as usize));
                    self.guest.map(at, ptr, self.unit, true)
                };
                if let Err(err) = mapped {
                    log::error!("mapping unmapped private DAX unit at {at:#x} writable: {err}");
                    return Err(Errno::EIO);
                }
            }
            state.insert_unit(at, Unit::Private(PrivateState::MappedRw));
        }
        for (at, phys) in named {
            let Some(file) = self.memory(phys.arena) else {
                log::error!("privatizing DAX unit at {at:#x}: unknown arena {:?}", phys.arena);
                return Err(Errno::EIO);
            };
            // SAFETY: The unit's bytes of the private memory, within the window's size, which only
            // the guest reads, through the mapping made below once they are written.
            let bytes = unsafe {
                std::slice::from_raw_parts_mut(
                    memory.base.as_ptr().add(at as usize),
                    self.unit as usize,
                )
            };
            super::read_at(file.as_raw_fd(), bytes, phys.offset);
            if let Err(err) = self.guest.unmap(at, self.unit) {
                log::error!("unmapping shared DAX unit at {at:#x} for copy-on-write: {err}");
                return Err(Errno::EIO);
            }
            // SAFETY: The private memory, mapped as long as the stage, which unmaps every unit
            // from the guest before it goes.
            let mapped =
                unsafe { self.guest.map(at, NonNull::from(&mut bytes[0]), self.unit, true) };
            if let Err(err) = mapped {
                log::error!("mapping private DAX unit at {at:#x}: {err}");
                state.remove_unit(at);
                return Err(Errno::EIO);
            }
            state.insert_unit(at, Unit::Private(PrivateState::MappedRw));
            *state.private.entry(host_page_of(at)).or_insert(0) += 1;
        }
        Ok(())
    }

    /// Ends the private units at `ended`, which the guest maps no more, the stage's lock held
    /// (`state`): each host page left with none given back to the host.
    fn end_private(&self, state: &mut State, ended: &[u64]) {
        // A window that doesn't copy has none to end, as its unmaps say.
        let Some((memory, _)) = self.private.get() else {
            assert!(ended.is_empty(), "private units of a window that doesn't copy");
            return;
        };
        for &at in ended {
            let page = host_page_of(at);
            let held = state.private.get_mut(&page).expect("a private unit's host page counted");
            *held -= 1;
            if *held == 0 {
                state.private.remove(&page);
                memory.give_back(page, page_size());
            }
        }
    }

    fn count_copies(&self, units: u64, start: std::time::Instant) {
        if units == 0 {
            return;
        }
        self.copies[0].fetch_add(1, Ordering::Relaxed);
        self.copies[1].fetch_add(units, Ordering::Relaxed);
        self.copies[2].fetch_add(start.elapsed().as_nanos() as u64, Ordering::Relaxed);
    }

    fn memory(&self, arena: ArenaId) -> Option<&File> {
        self.memories.iter().find(|(given, _)| *given == arena).map(|(_, file)| file)
    }

    /// Share a host mapping across the separate faults for one slab (board 18475). The arena
    /// grows in whole slabs. Only the requested bytes enter the guest, and each unit still
    /// pins its backing until guest unmap succeeds. A run crossing slabs keeps its own mapping.
    fn backing(
        &self,
        state: &mut State,
        phys: PhysLocation,
        len: u64,
    ) -> std::io::Result<(Arc<HostRun>, NonNull<u8>)> {
        let Some(file) = self.memory(phys.arena) else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("mapping {len:#x} bytes: arena {:?} is not among the window's", phys.arena),
            ));
        };
        let delta = phys.offset % SLAB;
        if len > SLAB - delta {
            return Self::host_run(file, phys, len);
        }
        let offset = phys.offset - delta;
        let key = (phys.arena, offset);
        let run = match state.slabs.get(&key).and_then(Weak::upgrade) {
            Some(run) => {
                run.refresh(file, phys, len, state)?;
                run
            }
            None => {
                let (run, _) = Self::host_run(file, PhysLocation { offset, ..phys }, SLAB)?;
                state.slabs.insert(key, Arc::downgrade(&run));
                run
            }
        };
        // SAFETY: The slab starts on a host page boundary and contains delta..delta+len.
        let host = unsafe { NonNull::new_unchecked(run.addr.as_ptr().add(delta as usize)) };
        Ok((run, host))
    }

    /// Maps the `len` bytes of `phys`'s arena at its offset into this process: the run
    /// the guest maps them from, and where they start in it.
    ///
    /// Uses `MAP_PRIVATE` rather than `MAP_SHARED` (board 15776): VM processes receive read-only
    /// (`O_RDONLY`) arena descriptors (board 13541), and macOS Hypervisor.framework's `hv_vm_map`
    /// returns `HV_ERROR` (`0xfae94001`) on `MAP_SHARED` mappings of `O_RDONLY` files. Arena runs
    /// are written by the daemon before `StageOp::Map` and stay immutable while mapped, and each
    /// guest mapping is stage-2 read-only. Only the host can refresh stale private bytes.
    fn host_run(
        file: &File,
        phys: PhysLocation,
        len: u64,
    ) -> std::io::Result<(Arc<HostRun>, NonNull<u8>)> {
        let host_page = page_size();
        let from = phys.offset - phys.offset % host_page;
        let delta = (phys.offset - from) as usize;
        let len_usize = usize::try_from(len).map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("mapping length {len:#x} overflows usize"),
            )
        })?;
        let mapped = delta
            .checked_add(len_usize)
            .and_then(|n| n.checked_next_multiple_of(host_page as usize))
            .ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!(
                        "mapping {len:#x} bytes at {:#x} overflows host mapping size",
                        phys.offset
                    ),
                )
            })?;
        // SAFETY: A new private mapping of an open read-only descriptor, checked below.
        // Host writes refresh unaliased units and cannot modify the file. The guest only
        // receives read-only mappings of these bytes.
        let addr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                mapped,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE,
                file.as_raw_fd(),
                from as libc::off_t,
            )
        };
        if addr == libc::MAP_FAILED {
            let err = std::io::Error::last_os_error();
            return Err(std::io::Error::new(
                err.kind(),
                format!(
                    "mapping {len:#x} bytes of arena {:?} at {:#x}: {err}",
                    phys.arena, phys.offset
                ),
            ));
        }
        let Some(non_null) = NonNull::new(addr.cast()) else {
            return Err(std::io::Error::other("mmap returned null address"));
        };
        let run = Arc::new(HostRun { addr: non_null, len: mapped });
        // SAFETY: Within the run just mapped.
        let start = unsafe { NonNull::new_unchecked(run.addr.as_ptr().add(delta)) };
        Ok((run, start))
    }

    /// Coalesces sorted `units` into contiguous `(start, len)` byte runs.
    fn unit_runs(&self, units: &[u64]) -> Vec<(u64, u64)> {
        let mut runs: Vec<(u64, u64)> = Vec::new();
        for &at in units {
            match runs.last_mut() {
                Some((start, len)) if *start + *len == at => *len += self.unit,
                _ => runs.push((at, self.unit)),
            }
        }
        runs
    }

    /// The private units' runs, by window offset.
    pub fn private_runs(&self) -> Result<Vec<std::ops::Range<u64>>> {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let mut runs: Vec<std::ops::Range<u64>> = Vec::new();
        for (&at, unit) in &state.units {
            if !matches!(unit, Unit::Private(ps) if ps.is_dirty()) {
                continue;
            }
            match runs.last_mut() {
                Some(run) if run.end == at => run.end += self.unit,
                _ => runs.push(at..at + self.unit),
            }
        }
        Ok(runs)
    }

    /// How many host pages hold private units: what `private_max` bounds.
    pub fn private_pages(&self) -> u64 {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).private.len() as u64
    }

    /// What making units private cost: runs, units and nanoseconds.
    pub fn private_costs(&self) -> [u64; 3] {
        self.copies.each_ref().map(|count| count.load(Ordering::Relaxed))
    }

    /// The guest's ask to map pages ahead of its reads (`MAP_PREFAULT`): the window's pages are
    /// mapped into the guest as the window maps them, so nothing is left to do.
    pub fn prefault(&self, _offset: u64, _len: u64) {}

    /// The runs of pages it may keep mapped, which the daemon's metrics show: every unit, as the
    /// hypervisor bounds none.
    pub fn budget(&self) -> usize {
        (self.size / self.unit) as usize
    }

    /// Tells `told` as the stage's share of its process's budget changes: never, as it has all.
    pub fn on_shared(&self, _told: impl Fn() + Send + Sync + 'static) {}

    /// How many units are mapped into the guest (O(1); review 620 #3916).
    pub fn installed(&self) -> u64 {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).mapped_units
    }

    /// Runs overwritten and left out to keep within a budget: none, as it has no budget to keep.
    pub fn taken(&self) -> [u64; 2] {
        [0; 2]
    }

    /// Re-arms every dirty private unit read-only (or keeps already-unmapped dirty units unmapped)
    /// and writes a snapshot of their `(offset: u64, bytes: [u8; unit])` records into an unlinked
    /// temporary file, returning `(units, Some(fd))` — or `(0, None)` if no units are dirty.
    ///
    /// Used by `F_DAX` + `F_DISK` commits so the extent daemon can persist every dirty disk page
    /// into the cell's `BlockDevice` while concurrent guest writes trap and re-dirty into the next
    /// commit. Any mapping or I/O failure preserves every dirty unit's private bytes and dirty
    /// flag so a retry never omits committed writes (board 16126).
    pub fn snapshot_dirty_disk(&self) -> std::result::Result<(u64, Option<OwnedFd>), Errno> {
        use std::io::Write as _;
        // outside the simulation: macOS HVF stage's own unlinked temporary transfer file.
        use std::os::unix::fs::OpenOptionsExt as _;
        let mut state = self.state.lock().unwrap();
        if state.releasing {
            return Err(Errno::ENOTCONN);
        }
        let Some((memory, _)) = self.private.get() else {
            return Err(Errno::EINVAL);
        };
        let dirty: Vec<(u64, PrivateState)> = state
            .units
            .iter()
            .filter_map(|(&at, unit)| match unit {
                Unit::Private(ps) if ps.is_dirty() => Some((at, *ps)),
                _ => None,
            })
            .collect();
        if dirty.is_empty() {
            return Ok((0, None));
        }
        // HVF names are unique within the process, across VMs.
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let name = format!(
            "cladefs-disk-dirty-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        );
        let path = std::env::temp_dir().join(name);
        // outside the simulation: macOS HVF stage's own unlinked temporary transfer file.
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .map_err(|_| Errno::EIO)?;
        // outside the simulation: unlink immediately so no file remains on disk.
        let _ = std::fs::remove_file(&path);
        let mut writer = std::io::BufWriter::with_capacity(64 << 10, file);
        let unit_len = self.unit as usize;
        let mut transitioned: Vec<(u64, PrivateState)> = Vec::with_capacity(dirty.len());
        let rollback = |state: &mut State, transitioned: &[(u64, PrivateState)]| {
            for &(at, prev) in transitioned {
                match prev {
                    PrivateState::MappedRw => {
                        if let Err(err) = self.guest.unmap(at, self.unit) {
                            log::error!("rolling back snapshot_dirty_disk unmap at {at:#x}: {err}");
                            // Still mapped RO: keep dirty so the next snapshot retries it.
                            state.insert_unit(
                                at,
                                Unit::Private(PrivateState::MappedRo { dirty: true }),
                            );
                            continue;
                        }
                        // SAFETY: `at + unit_len <= memory.len` because every unit offset in
                        // `state.units` is unit-aligned within `self.size == memory.len`, and
                        // `memory` outlives the stage.
                        let mapped = unsafe {
                            let ptr = NonNull::new_unchecked(memory.base.as_ptr().add(at as usize));
                            self.guest.map(at, ptr, self.unit, true)
                        };
                        if let Err(err) = mapped {
                            log::error!("rolling back snapshot_dirty_disk map at {at:#x}: {err}");
                            // Unmapped from guest, but keep the private copy and dirty bit intact
                            // instead of calling `end_private` (board 16126).
                            state.insert_unit(
                                at,
                                Unit::Private(PrivateState::Unmapped { dirty: true }),
                            );
                            continue;
                        }
                        state.insert_unit(at, Unit::Private(PrivateState::MappedRw));
                    }
                    PrivateState::MappedRo { .. } => {
                        state
                            .insert_unit(at, Unit::Private(PrivateState::MappedRo { dirty: true }));
                    }
                    PrivateState::Unmapped { .. } => {
                        let restored = match state.units.get(&at) {
                            Some(Unit::Private(PrivateState::MappedRo { .. })) => {
                                PrivateState::MappedRo { dirty: true }
                            }
                            _ => PrivateState::Unmapped { dirty: true },
                        };
                        state.insert_unit(at, Unit::Private(restored));
                    }
                }
            }
        };
        for &(at, prev) in &dirty {
            match prev {
                PrivateState::MappedRw => {
                    // Re-arm read-only BEFORE reading the bytes so any concurrent guest store
                    // traps and waits for `self.state` rather than slipping past this commit.
                    if let Err(err) = self.guest.unmap(at, self.unit) {
                        log::error!("snapshot_dirty_disk unmap at {at:#x}: {err}");
                        rollback(&mut state, &transitioned);
                        return Err(Errno::EIO);
                    }
                    // SAFETY: `at + unit_len <= memory.len` because every unit offset in
                    // `state.units` is unit-aligned within `self.size == memory.len`, and
                    // `memory` outlives the stage.
                    let mapped = unsafe {
                        let ptr = NonNull::new_unchecked(memory.base.as_ptr().add(at as usize));
                        self.guest.map(at, ptr, self.unit, false)
                    };
                    if let Err(err) = mapped {
                        log::error!("snapshot_dirty_disk map RO at {at:#x}: {err}");
                        // Keep private bytes and dirty flag intact in `Unmapped { dirty: true }`
                        // so a retry still commits them (board 16126).
                        state
                            .insert_unit(at, Unit::Private(PrivateState::Unmapped { dirty: true }));
                        rollback(&mut state, &transitioned);
                        return Err(Errno::EIO);
                    }
                    state.insert_unit(at, Unit::Private(PrivateState::MappedRo { dirty: false }));
                    transitioned.push((at, prev));
                }
                PrivateState::MappedRo { .. } => {
                    // Already mapped read-only in the guest; clear dirty for this snapshot.
                    state.insert_unit(at, Unit::Private(PrivateState::MappedRo { dirty: false }));
                    transitioned.push((at, prev));
                }
                PrivateState::Unmapped { .. } => {
                    // Already unmapped from the guest (inaccessible to guest writes); map RO if
                    // possible so subsequent guest reads run without trapping, otherwise leave
                    // unmapped clean.
                    // SAFETY: Same bounds as above; `memory` outlives the stage.
                    let mapped = unsafe {
                        let ptr = NonNull::new_unchecked(memory.base.as_ptr().add(at as usize));
                        self.guest.map(at, ptr, self.unit, false)
                    };
                    let next = if mapped.is_ok() {
                        PrivateState::MappedRo { dirty: false }
                    } else {
                        PrivateState::Unmapped { dirty: false }
                    };
                    state.insert_unit(at, Unit::Private(next));
                    transitioned.push((at, prev));
                }
            }
            // SAFETY: Same bounds as above; now non-writable to the guest and guarded by `state`.
            let bytes = unsafe {
                std::slice::from_raw_parts(memory.base.as_ptr().add(at as usize), unit_len)
            };
            if writer.write_all(&at.to_le_bytes()).is_err() || writer.write_all(bytes).is_err() {
                rollback(&mut state, &transitioned);
                return Err(Errno::EIO);
            }
        }
        let file = match writer.into_inner() {
            Ok(file) => file,
            // Roll back the transition and return EIO below.
            Err(_) => {
                rollback(&mut state, &transitioned);
                return Err(Errno::EIO);
            }
        };
        Ok((dirty.len() as u64, Some(OwnedFd::from(file))))
    }

    /// Lets go of every page: each unmapped from the guest, which reaches nothing in the window
    /// after, as the cell's connection goes. Preserves the host backing (`HostRun` and private
    /// host pages) of any run whose `guest.unmap` fails so a subsequent [`Self::release`] call can
    /// retry unmapping without violating `GuestMemory`'s safety contract. Returns `true` iff every
    /// mapped unit was unmapped cleanly (board 16157, review 620 #3919, review 652 #4076).
    pub fn release(&self) -> bool {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.released {
            return true;
        }
        state.releasing = true;
        let units: Vec<u64> =
            state.units.iter().filter_map(|(&at, unit)| unit.is_mapped().then_some(at)).collect();
        let mut any_failed = false;
        let mut ended_private = Vec::new();
        for (start, len) in self.unit_runs(&units) {
            if let Err(err) = self.guest.unmap(start, len) {
                log::warn!("releasing DAX window run {len:#x} bytes at {start:#x}: {err}");
                any_failed = true;
                continue;
            }
            for at in (start..start + len).step_by(self.unit as usize) {
                if let Some(Unit::Private(_)) = state.remove_unit(at) {
                    ended_private.push(at);
                }
            }
        }
        let unmapped_private: Vec<u64> = state
            .units
            .iter()
            .filter_map(|(&at, unit)| {
                matches!(unit, Unit::Private(PrivateState::Unmapped { .. })).then_some(at)
            })
            .collect();
        for at in unmapped_private {
            state.remove_unit(at);
            ended_private.push(at);
        }
        self.end_private(&mut state, &ended_private);
        if !any_failed {
            state.released = true;
        }
        state.released
    }

    /// Maps `len` bytes from `phys` at `offset`, returning `Err` instead of panicking on bounds,
    /// arena, `mmap`, or `GuestMemory` failures while keeping `state.units` consistent with the
    /// guest's stage-2 mappings (board 14210).
    pub fn try_map(&self, offset: u64, phys: PhysLocation, len: u64) -> std::io::Result<()> {
        let Some(end) = offset.checked_add(len) else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("a map of {len:#x} bytes at {offset:#x} overflows u64"),
            ));
        };
        if !offset.is_multiple_of(self.unit)
            || !len.is_multiple_of(self.unit)
            || !phys.offset.is_multiple_of(self.unit)
            || end > self.size
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "a map of {len:#x} bytes at {offset:#x} from {phys:?}, units of {:#x}",
                    self.unit
                ),
            ));
        }
        let Ok(mut state) = self.state.lock() else {
            return Err(std::io::Error::other("HVF DAX stage state poisoned"));
        };
        if state.releasing {
            return Ok(());
        }
        // What the window mapped there before is taken away first, as `dax::uffd` takes it away:
        // a map names the range anew, whatever it named. A private unit stays the guest's copy.
        let replaced: Vec<u64> = (state.units.range(offset..end))
            .filter(|(_, unit)| matches!(unit, Unit::Named { .. }))
            .map(|(&at, _)| at)
            .collect();
        for (start, run_len) in self.unit_runs(&replaced) {
            self.guest.unmap(start, run_len)?;
            for at in (start..start + run_len).step_by(self.unit as usize) {
                state.remove_unit(at);
            }
        }
        let (run, host) = self.backing(&mut state, phys, len)?;
        // Collect contiguous runs of non-private units to map, then insert into `state.units` only
        // after each `guest.map` call succeeds so a failure leaves `state.units` accurate.
        let mut to_map: Vec<(u64, u64)> = Vec::new();
        for at in (offset..end).step_by(self.unit as usize) {
            if matches!(state.units.get(&at), Some(Unit::Private(_))) {
                continue;
            }
            match to_map.last_mut() {
                Some((start, run_len)) if *start + *run_len == at => *run_len += self.unit,
                _ => to_map.push((at, self.unit)),
            }
        }
        for (start, run_len) in to_map {
            // SAFETY: Of the run, which each unit mapped holds until it is unmapped.
            unsafe {
                let at = NonNull::new_unchecked(host.as_ptr().add((start - offset) as usize));
                self.guest.map(start, at, run_len, false)?;
            }
            for at in (start..start + run_len).step_by(self.unit as usize) {
                let unit_phys =
                    PhysLocation { arena: phys.arena, offset: phys.offset + (at - offset) };
                state.insert_unit(at, Unit::Named { _run: run.clone(), phys: unit_phys });
            }
        }
        Ok(())
    }

    /// Unmaps `len` bytes at `offset`, returning `Err` instead of panicking on bounds or
    /// `GuestMemory` failures while keeping `state.units` consistent (board 14210).
    pub fn try_unmap(&self, offset: u64, len: u64, private: Private) -> std::io::Result<()> {
        let Some(end) = offset.checked_add(len) else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("an unmap of {len:#x} bytes at {offset:#x} overflows u64"),
            ));
        };
        if end > self.size {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "an unmap of {len:#x} bytes at {offset:#x} exceeds window {:#x}",
                    self.size
                ),
            ));
        }
        let Ok(mut state) = self.state.lock() else {
            return Err(std::io::Error::other("HVF DAX stage state poisoned"));
        };
        if state.released {
            return Ok(());
        }
        // The window maps and unmaps whole host pages: an unmap of some units of one takes its
        // other units away too, which the window has let go of (a composed page's slab freed),
        // keeping their private copies, as `dax::uffd`'s replaced memory does. Only the units
        // asked end their private copies (board 14436).
        let host_page = page_size();
        let whole = offset - offset % host_page..end.next_multiple_of(host_page).min(self.size);
        if state.releasing {
            // Teardown started but some runs failed `guest.unmap` and remain mapped in the guest:
            // never acknowledge an unmap for a range that still holds a guest mapping (board
            // 16157, review 652 #4076).
            if state.units.range(whole).any(|(_, unit)| unit.is_mapped()) {
                return Err(std::io::Error::other(
                    "HVF DAX stage release incomplete; guest mapping still retained",
                ));
            }
            return Ok(());
        }
        let mut gone = Vec::new();
        let mut unmapped_private = Vec::new();
        for (&at, unit) in state.units.range(whole) {
            match (unit, private) {
                (Unit::Named { .. }, _) => gone.push((at, false)),
                (Unit::Private(ps), Private::End) if (offset..end).contains(&at) => {
                    if ps.is_mapped() {
                        gone.push((at, true));
                    } else {
                        unmapped_private.push(at);
                    }
                }
                (Unit::Private(_), _) => {}
            }
        }
        let gone_offsets: Vec<u64> = gone.iter().map(|&(at, _)| at).collect();
        let mut idx = 0;
        let mut ended = Vec::new();
        for (start, run_len) in self.unit_runs(&gone_offsets) {
            if let Err(err) = self.guest.unmap(start, run_len) {
                self.end_private(&mut state, &ended);
                return Err(err);
            }
            let run_end = start + run_len;
            while idx < gone.len() && gone[idx].0 < run_end {
                let (at, was_private) = gone[idx];
                state.remove_unit(at);
                if was_private {
                    ended.push(at);
                }
                idx += 1;
            }
        }
        for at in unmapped_private {
            state.remove_unit(at);
            ended.push(at);
        }
        self.end_private(&mut state, &ended);
        state.unmaps += 1;
        Ok(())
    }

    /// Unmaps `offset..offset + len` and applies `anew`, returning `Err` on failure (board 14210).
    pub fn try_remap(
        &self,
        offset: u64,
        len: u64,
        private: Private,
        anew: &[Anew],
    ) -> std::io::Result<()> {
        self.try_unmap(offset, len, private)?;
        for anew in anew {
            match *anew {
                Anew::Mapped { offset, len } => self.window_mapped(offset, len),
                Anew::Map { offset, phys, len } => self.try_map(offset, phys, len)?,
            }
        }
        Ok(())
    }
}

impl SecondStage for HvfSecondStage {
    fn map(&self, offset: u64, phys: PhysLocation, len: u64) {
        self.try_map(offset, phys, len).unwrap_or_else(|err| panic!("{err}"));
    }

    fn unmap(&self, offset: u64, len: u64, private: Private) {
        self.try_unmap(offset, len, private).unwrap_or_else(|err| panic!("{err}"));
    }
}

/// The offset of the host page holding the window's offset `at`.
fn host_page_of(at: u64) -> u64 {
    at - at % page_size()
}

impl Drop for HvfSecondStage {
    fn drop(&mut self) {
        self.release();
        let state = self.state.get_mut().unwrap_or_else(|e| e.into_inner());
        if !state.released {
            // Some guest mappings refused `guest.unmap` even on drop: preserve their host
            // backing mappings (leaking only the still-mapped `HostRun`s and, if any private unit
            // remains mapped, `PrivateMemory`) rather than violating `GuestMemory`'s safety
            // contract by `munmap`ping host pages the guest may still reference (board 16157,
            // review 620 #3919).
            let has_mapped_private = state
                .units
                .values()
                .any(|unit| matches!(unit, Unit::Private(ps) if ps.is_mapped()));
            for unit in std::mem::take(&mut state.units).into_values() {
                if let Unit::Named { _run, .. } = unit {
                    std::mem::forget(_run);
                }
            }
            if has_mapped_private && let Some(private) = self.private.take() {
                std::mem::forget(private);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct Guest(Mutex<BTreeMap<u64, (usize, u8)>>);

    impl GuestMemory for Guest {
        unsafe fn map(
            &self,
            offset: u64,
            host: NonNull<u8>,
            len: u64,
            write: bool,
        ) -> std::io::Result<()> {
            assert!(!write);
            assert_eq!(len, map_unit());
            // SAFETY: GuestMemory::map gives us a readable unit for this call.
            let byte = unsafe { host.as_ptr().read_volatile() };
            self.0.lock().unwrap().insert(offset, (host.as_ptr() as usize, byte));
            Ok(())
        }

        fn unmap(&self, offset: u64, len: u64) -> std::io::Result<()> {
            self.0
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .retain(|at, _| !(offset..offset + len).contains(at));
            Ok(())
        }
    }

    #[test]
    fn separate_faults_share_one_slab_and_see_recycled_pages() {
        let file = tempfile::NamedTempFile::new().unwrap();
        file.as_file().set_len(SLAB).unwrap();
        let reader = std::fs::File::open(file.path()).unwrap();
        let guest = Arc::new(Guest::default());
        let stage =
            HvfSecondStage::new(SLAB, vec![(ArenaId::DEFAULT, reader.into())], guest.clone())
                .unwrap();
        let unit = map_unit();
        let run = |state: &State, at| match &state.units[&at] {
            Unit::Named { _run, .. } => Arc::as_ptr(_run),
            _ => panic!("expected arena backing"),
        };
        let fault = |offset| {
            stage.try_map(offset, PhysLocation { arena: ArenaId::DEFAULT, offset }, unit).unwrap()
        };
        for offset in (0..SLAB / unit).rev().map(|i| i * unit) {
            file.as_file().write_all_at(&[(offset / unit) as u8], offset).unwrap();
        }
        for offset in (0..SLAB / unit).rev().map(|i| i * unit) {
            fault(offset);
        }
        {
            let state = stage.state.lock().unwrap();
            let pages = guest.0.lock().unwrap();
            for (&at, &(addr, byte)) in pages.iter() {
                assert_eq!(run(&state, at), run(&state, 0), "one mapping per slab");
                assert_eq!(addr, pages[&0].0 + at as usize);
                assert_eq!(byte, (at / unit) as u8);
            }
        }
        // Keep other units live while recycling the first host page.
        stage.try_unmap(0, page_size(), Private::Keep).unwrap();
        file.as_file().write_all_at(&[99], 0).unwrap();
        fault(0);
        assert_eq!(guest.0.lock().unwrap()[&0].1, 99);
        // Interleave writes and faults so a private snapshot predates later writes.
        stage.try_unmap(0, SLAB, Private::Keep).unwrap();
        for offset in (0..SLAB / unit).rev().map(|i| i * unit) {
            let value = (offset / unit) as u8 ^ 0xff;
            file.as_file().write_all_at(&[value], offset).unwrap();
            fault(offset);
            assert_eq!(guest.0.lock().unwrap()[&offset].1, value);
            let state = stage.state.lock().unwrap();
            assert_eq!(
                run(&state, offset),
                run(&state, SLAB - unit),
                "interleaved fills share the slab"
            );
        }

        // Two guest offsets alias the same refreshed unit. Removing one must not allow
        // a stale fill to rewrite the other. Keep the rest of the slab live throughout.
        let alias = page_size();
        let phys = PhysLocation { arena: ArenaId::DEFAULT, offset: 0 };
        stage.try_map(alias, phys, unit).unwrap();
        stage.try_unmap(0, page_size(), Private::Keep).unwrap();
        file.as_file().write_all_at(&[42], 0).unwrap();
        assert!(stage.try_map(0, phys, unit).is_err());
        let addr = guest.0.lock().unwrap()[&alias].0;
        // SAFETY: The alias is still mapped and no other thread uses this fixture.
        assert_eq!(unsafe { (addr as *const u8).read_volatile() }, 0xff);
        stage.try_unmap(alias, page_size(), Private::Keep).unwrap();
        fault(0);
        assert_eq!(guest.0.lock().unwrap()[&0].1, 42);
    }
}
