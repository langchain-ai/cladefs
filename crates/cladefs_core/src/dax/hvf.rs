// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! A DAX window's second stage in a guest's physical memory that the VMM maps itself, as
//! Hypervisor.framework's VMMs do (`hv_vm_map`), and whose faults it takes as the guest's exits
//! (board 13069): macOS's, where no userfaultfd follows host memory for the hypervisor
//! ([`super::uffd`] is Linux's).
//!
//! The window's pages are mapped into the guest as the window maps them, read-only and
//! executable, from the arenas' memory objects, mapped into this process run by run: the guest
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
use std::collections::BTreeMap;
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::ptr::NonNull;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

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

/// A run of an arena's memory object mapped into this process, read-only, which the guest maps
/// units of. Unmapped once no unit maps it.
struct HostRun {
    addr: NonNull<u8>,
    len: usize,
}

// SAFETY: An address range of this process's, which only the guest accesses through its mapping.
unsafe impl Send for HostRun {}
// SAFETY: As above.
unsafe impl Sync for HostRun {}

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
        let new_mapped = u64::from(unit.is_mapped());
        let old_mapped = self.units.insert(at, unit).map_or(0, |old| u64::from(old.is_mapped()));
        self.mapped_units = self.mapped_units + new_mapped - old_mapped;
    }

    fn remove_unit(&mut self, at: u64) -> Option<Unit> {
        let old = self.units.remove(&at)?;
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
    memories: Vec<(ArenaId, OwnedFd)>,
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
            memories,
            private: OnceLock::new(),
            state: Mutex::new(State {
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
            let Some((fd, _)) = self.memory(phys.arena) else {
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
            super::read_at(fd, bytes, phys.offset);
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

    /// The descriptor of `arena`'s memory object, and whether it is read-only.
    fn memory(&self, arena: ArenaId) -> Option<(RawFd, bool)> {
        let fd = self.memories.iter().find(|(given, _)| *given == arena)?.1.as_raw_fd();
        // SAFETY: Plain system call on a descriptor the stage holds.
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        Some((fd, flags >= 0 && flags & libc::O_ACCMODE == libc::O_RDONLY))
    }

    /// Maps the `len` bytes of `phys`'s arena at its offset into this process, read-only: the run
    /// the guest maps them from, and where they start in it.
    ///
    /// Uses `MAP_PRIVATE` rather than `MAP_SHARED` (board 15776): VM processes receive read-only
    /// (`O_RDONLY`) arena descriptors (board 13541), and macOS Hypervisor.framework's `hv_vm_map`
    /// returns `HV_ERROR` (`0xfae94001`) on `MAP_SHARED` mappings of `O_RDONLY` files. Arena runs
    /// are written by the daemon before `StageOp::Map` and stay immutable while mapped, and every
    /// `StageOp::Map` installs a fresh `HostRun` mapped `PROT_READ` and stage-2 read-only
    /// (`write = false`), so neither host nor guest writes through `HostRun`.
    fn host_run(
        &self,
        phys: PhysLocation,
        len: u64,
    ) -> std::io::Result<(Arc<HostRun>, NonNull<u8>)> {
        let Some((fd, _)) = self.memory(phys.arena) else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("mapping {len:#x} bytes: arena {:?} is not among the window's", phys.arena),
            ));
        };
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
        // SAFETY: A new read-only private mapping of an open descriptor's object, whose result is
        // checked.
        let addr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                mapped,
                libc::PROT_READ,
                libc::MAP_PRIVATE,
                fd,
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
        let (run, host) = self.host_run(phys, len)?;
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
    use std::io::Write as _;

    /// A guest's memory as a test has it: the maps and unmaps made, in order.
    #[derive(Default)]
    struct Recorded(Mutex<Vec<String>>);

    impl GuestMemory for Recorded {
        unsafe fn map(
            &self,
            offset: u64,
            _host: NonNull<u8>,
            len: u64,
            write: bool,
        ) -> std::io::Result<()> {
            let kind = if write { "map rw" } else { "map ro" };
            self.0.lock().unwrap().push(format!("{kind} {offset:#x} {len:#x}"));
            Ok(())
        }

        fn unmap(&self, offset: u64, len: u64) -> std::io::Result<()> {
            self.0.lock().unwrap().push(format!("unmap {offset:#x} {len:#x}"));
            Ok(())
        }
    }

    /// A stage of a 1 MiB window over an arena of 256 KiB of 7s, its guest's memory recorded.
    fn stage() -> (Arc<HvfSecondStage>, Arc<Recorded>) {
        let mut arena = tempfile::tempfile().unwrap();
        arena.write_all(&[7; 256 << 10]).unwrap();
        let guest = Arc::new(Recorded::default());
        let memories = vec![(ArenaId::DEFAULT, OwnedFd::from(arena))];
        let stage = HvfSecondStage::new(1 << 20, memories, guest.clone()).unwrap();
        (stage, guest)
    }

    fn at(offset: u64) -> PhysLocation {
        PhysLocation { arena: ArenaId::DEFAULT, offset }
    }

    /// A map over units mapped already names them anew, as `dax::uffd`'s does: what was there is
    /// unmapped from the guest first (board 14362, which panicked).
    #[test]
    fn a_map_over_mapped_units_replaces_them() {
        let (stage, guest) = stage();
        let unit = map_unit();
        stage.map(0, at(0), 2 * unit);
        stage.map(unit, at(4 * unit), 2 * unit);
        assert_eq!(stage.installed(), 3);
        assert_eq!(
            *guest.0.lock().unwrap(),
            [
                format!("map ro 0x0 {:#x}", 2 * unit),
                format!("unmap {unit:#x} {unit:#x}"),
                format!("map ro {unit:#x} {:#x}", 2 * unit),
            ]
        );
    }

    /// On a host whose page holds several units, the window unmaps whole host pages: the
    /// guest's `MAP` of one unit takes the page's other units away too, whose memory (a composed
    /// page's slab) the window lets go of, keeping their private copies; only the unit asked ends
    /// its own (board 14436, writes_under_rebinds read a slab reused). On a host of 4 KiB pages,
    /// the unit alone.
    #[test]
    fn a_partial_unmap_takes_its_host_pages_named_units_away() {
        let (stage, guest) = stage();
        stage.copy_on_write(4).unwrap();
        let (unit, host_page) = (map_unit(), page_size());
        let units = host_page / unit;
        stage.map(0, at(0), host_page);
        stage.map(host_page, at(host_page), unit);
        let mut state = stage.state.lock().unwrap();
        stage.privatize(&mut state, 0..unit).unwrap();
        stage.privatize(&mut state, host_page - unit..host_page).unwrap();
        drop(state);
        guest.0.lock().unwrap().clear();
        stage.unmap(0, unit, Private::End);
        // The last unit of the page, private, stays, and the next page's; the rest went.
        let (left, private) = if units > 1 { (2, 1) } else { (1, 0) };
        assert_eq!((stage.installed(), stage.private_pages()), (left, private));
        let unmapped = match units {
            1 => vec![format!("unmap 0x0 {unit:#x}")],
            _ => vec![format!("unmap 0x0 {:#x}", host_page - unit)],
        };
        assert_eq!(*guest.0.lock().unwrap(), unmapped);
        // A host's unmap keeps every private unit, the page's included.
        stage.unmap(host_page, unit, Private::Keep);
        assert_eq!((stage.installed(), stage.private_pages()), (private, private));
    }

    /// Faults whose daemon maps the unit asked for, and, for its first `racing` faults, has the
    /// guest's next change take it away again before the fault's reply, as a MAP beside it does.
    struct Racing {
        stage: OnceLock<std::sync::Weak<HvfSecondStage>>,
        racing: u64,
        asked: AtomicU64,
    }

    impl Faults for Racing {
        fn size(&self) -> u64 {
            1 << 20
        }

        fn fault_page(&self, offset: u64) -> futures::future::BoxFuture<'_, Result<(), Errno>> {
            let stage = self.stage.get().unwrap().upgrade().unwrap();
            stage.map(offset, at(0), map_unit());
            if self.asked.fetch_add(1, Ordering::Relaxed) < self.racing {
                stage.unmap(offset, map_unit(), Private::End);
            }
            Box::pin(std::future::ready(Ok(())))
        }

        fn probe(&self, offset: u64) -> futures::future::BoxFuture<'_, Result<(), Errno>> {
            self.fault_page(offset)
        }
    }

    /// A fault whose unit the guest's next change took away after the daemon named it asks the
    /// daemon again, rather than refusing the access (board 14436: a check's VM stopped on a load
    /// so); a unit the daemon says it named, gone with no unmap since, refuses it.
    #[test]
    fn a_fault_raced_by_an_unmap_asks_again() {
        for racing in [0, 1, 3] {
            let (stage, _guest) = stage();
            let faults = Arc::new(Racing { stage: OnceLock::new(), racing, asked: 0.into() });
            faults.stage.set(Arc::downgrade(&stage)).unwrap();
            let _serving = stage.serve(faults.clone()).unwrap();
            assert_eq!(stage.fault(0, Access::Read), Ok(()), "{racing} raced");
            assert_eq!(faults.asked.load(Ordering::Relaxed), racing + 1);
        }
        let (stage, _guest) = stage();
        let _serving =
            stage.serve(Arc::new(Refusing { refusal: Errno::EIO, lost: false })).unwrap();
        assert_eq!(stage.fault(0, Access::Read), Err(Errno::EIO));
    }

    /// Faults whose daemon answers each, mapping nothing.
    struct Silent;

    impl Faults for Silent {
        fn size(&self) -> u64 {
            1 << 20
        }

        fn fault_page(&self, _: u64) -> futures::future::BoxFuture<'_, Result<(), Errno>> {
            Box::pin(std::future::ready(Ok(())))
        }

        fn probe(&self, _: u64) -> futures::future::BoxFuture<'_, Result<(), Errno>> {
            Box::pin(std::future::ready(Ok(())))
        }
    }

    /// A daemon that answers a fault mapping nothing there, nothing unmapped since it was asked,
    /// has the access refused, once asked again: no fault waits for good.
    #[test]
    fn a_fault_the_daemon_maps_nothing_at_is_refused() {
        let (stage, _guest) = stage();
        let _serving = stage.serve(Arc::new(Silent)).unwrap();
        assert_eq!(stage.fault(0, Access::Read), Err(Errno::ENOENT));
        assert_eq!(stage.fault(0, Access::Write), Err(Errno::ENOENT));
    }

    /// Faults whose daemon names nothing, refusing each with `refusal`, gone if `lost`.
    struct Refusing {
        refusal: Errno,
        lost: bool,
    }

    impl Faults for Refusing {
        fn size(&self) -> u64 {
            1 << 20
        }

        fn fault_page(&self, _: u64) -> futures::future::BoxFuture<'_, Result<(), Errno>> {
            Box::pin(std::future::ready(Err(self.refusal)))
        }

        fn probe(&self, _: u64) -> futures::future::BoxFuture<'_, Result<(), Errno>> {
            Box::pin(std::future::ready(Err(self.refusal)))
        }

        fn lost(&self) -> bool {
            self.lost
        }
    }

    /// A fault the daemon refuses is the guest's access refused, by its errno, which the VMM
    /// stops the machine for (libmachine's `AccessRefused`); one failing as the daemon went is
    /// `ENOTCONN`, as a stage released or not yet serving faults is: the daemon lost, nothing
    /// refused (board 14374).
    #[test]
    fn faults_say_refused_apart_from_the_daemon_gone() {
        for (refusal, lost, said) in [
            (Errno::ENOENT, false, Errno::ENOENT),
            (Errno::EIO, false, Errno::EIO),
            (Errno::EIO, true, Errno::ENOTCONN),
            (Errno::ENOENT, true, Errno::ENOTCONN),
        ] {
            let (stage, _guest) = stage();
            assert_eq!(stage.fault(0, Access::Read), Err(Errno::ENOTCONN), "not serving yet");
            let _serving = stage.serve(Arc::new(Refusing { refusal, lost })).unwrap();
            assert_eq!(stage.fault(0, Access::Read), Err(said), "{refusal:?}, lost {lost}");
            assert_eq!(stage.fault(0, Access::Write), Err(said), "{refusal:?}, lost {lost}");
            stage.release();
            assert_eq!(stage.fault(0, Access::Read), Err(Errno::ENOTCONN), "released");
        }
    }

    /// A unit made private stays the guest's copy through a map over it and a host's unmap
    /// (`Private::Keep`); the guest's unmap (`Private::End`) ends it.
    #[test]
    fn private_units_stay_through_maps_until_the_guest_unmaps_them() {
        let (stage, guest) = stage();
        stage.copy_on_write(4).unwrap();
        let unit = map_unit();
        stage.map(0, at(0), unit);
        let mut state = stage.state.lock().unwrap();
        stage.privatize(&mut state, 0..unit).unwrap();
        drop(state);
        stage.map(0, at(unit), 2 * unit);
        stage.unmap(0, 2 * unit, Private::Keep);
        assert_eq!(stage.private_pages(), 1);
        stage.unmap(0, 2 * unit, Private::End);
        assert_eq!((stage.private_pages(), stage.installed()), (0, 0));
        assert_eq!(
            *guest.0.lock().unwrap(),
            [
                format!("map ro 0x0 {unit:#x}"),
                format!("unmap 0x0 {unit:#x}"),
                format!("map rw 0x0 {unit:#x}"),
                format!("map ro {unit:#x} {unit:#x}"),
                format!("unmap {unit:#x} {unit:#x}"),
                format!("unmap 0x0 {unit:#x}"),
            ]
        );
    }

    /// Faults of a window whose every unit written is mapped already: none reaches it.
    struct Mapped;

    impl Faults for Mapped {
        fn size(&self) -> u64 {
            1 << 20
        }

        fn fault_page(&self, _: u64) -> futures::future::BoxFuture<'_, Result<(), Errno>> {
            Box::pin(async { Err(Errno::ENOENT) })
        }

        fn probe(&self, _: u64) -> futures::future::BoxFuture<'_, Result<(), Errno>> {
            Box::pin(async { Err(Errno::ENOENT) })
        }
    }

    /// The bytes of `stage`'s private memory resident in this process, by `mincore`.
    fn resident(stage: &HvfSecondStage) -> u64 {
        let (memory, _) = stage.private.get().unwrap();
        let host_page = page_size() as usize;
        let mut pages = vec![0 as libc::c_char; memory.len / host_page];
        // SAFETY: The stage's own mapping, whole, and a byte for each of its pages.
        let ret =
            unsafe { libc::mincore(memory.base.as_ptr().cast(), memory.len, pages.as_mut_ptr()) };
        assert_eq!(ret, 0, "mincore: {}", std::io::Error::last_os_error());
        let incore = pages.iter().filter(|&&page| page & libc::MINCORE_INCORE as libc::c_char != 0);
        (incore.count() * host_page) as u64
    }

    /// A guest that writes a unit, has it ended (a `MAP` or `UNMAP` over it, `Private::End`) and
    /// writes elsewhere, a unit of every host page of the window in turn, holds no more private
    /// memory resident than `private_max` pages: each host page whose last private unit ends is
    /// given back (board 14348, which kept every one). The host's unmap (`Private::Keep`) keeps it.
    #[test]
    fn private_units_ended_give_their_memory_back() {
        let (stage, _guest) = stage();
        stage.copy_on_write(2).unwrap();
        let _serving = stage.serve(Arc::new(Mapped)).unwrap();
        let (unit, host_page) = (map_unit(), page_size());
        for offset in (0..stage.size()).step_by(host_page as usize) {
            stage.map(offset, at(0), unit);
            stage.fault(offset, Access::Write).unwrap();
            stage.unmap(offset, unit, Private::Keep);
            assert_eq!((stage.private_pages(), resident(&stage)), (1, host_page));
            stage.unmap(offset, unit, Private::End);
            assert_eq!((stage.private_pages(), resident(&stage)), (0, 0), "at {offset:#x}");
        }
        assert_eq!(stage.installed(), 0);
    }

    /// `private_max` counts the host pages holding private units, what the private memory holds
    /// resident: the units of one host page take one, and a unit of another past it is refused,
    /// `ENOMEM`, until the first page's units end.
    #[test]
    fn private_max_counts_host_pages() {
        let (stage, _guest) = stage();
        stage.copy_on_write(1).unwrap();
        let _serving = stage.serve(Arc::new(Mapped)).unwrap();
        let (unit, host_page) = (map_unit(), page_size());
        stage.map(0, at(0), 2 * host_page);
        for offset in (0..host_page).step_by(unit as usize) {
            stage.fault(offset, Access::Write).unwrap();
        }
        assert_eq!(stage.private_pages(), 1);
        assert_eq!(stage.fault(host_page, Access::Write), Err(Errno::ENOMEM));
        stage.unmap(0, host_page, Private::End);
        assert_eq!((stage.private_pages(), resident(&stage)), (0, 0));
        assert_eq!(stage.fault(host_page, Access::Write), Ok(()));
        assert_eq!((stage.private_pages(), resident(&stage)), (1, host_page));
        stage.release();
        assert_eq!((stage.private_pages(), resident(&stage)), (0, 0));
    }

    /// `snapshot_dirty_disk` re-arms dirty private units read-only (`CleanPrivate`), writes their
    /// `(offset, bytes)` records into a temporary file, leaves subsequent reads fault-free, flips
    /// re-written units back to `Private`, and lets `Private::End` (discard) free `CleanPrivate`.
    #[test]
    fn snapshot_dirty_disk_rearms_and_re_dirties() {
        use std::io::Read as _;
        let (stage, guest) = stage();
        stage.copy_on_write(4).unwrap();
        let _serving = stage.serve(Arc::new(Mapped)).unwrap();
        let unit = map_unit();
        stage.map(0, at(0), 2 * unit);
        stage.fault(0, Access::Write).unwrap();
        stage.fault(unit, Access::Write).unwrap();
        // Write distinct markers into the two private units.
        {
            let (memory, _) = stage.private.get().unwrap();
            // SAFETY: Within the stage's private memory.
            unsafe {
                *memory.base.as_ptr() = 0xAA;
                *memory.base.as_ptr().add(unit as usize) = 0xBB;
            }
        }
        guest.0.lock().unwrap().clear();
        let (count, fd) = stage.snapshot_dirty_disk().unwrap();
        assert_eq!(count, 2);
        assert_eq!(
            *guest.0.lock().unwrap(),
            [
                format!("unmap 0x0 {unit:#x}"),
                format!("map ro 0x0 {unit:#x}"),
                format!("unmap {unit:#x} {unit:#x}"),
                format!("map ro {unit:#x} {unit:#x}"),
            ]
        );
        // Verify snapshot file contents.
        let mut file = std::fs::File::from(fd.unwrap());
        let mut buf = Vec::new();
        std::io::Seek::seek(&mut file, std::io::SeekFrom::Start(0)).unwrap();
        file.read_to_end(&mut buf).unwrap();
        let rec = 8 + unit as usize;
        assert_eq!(buf.len(), 2 * rec);
        assert_eq!(u64::from_le_bytes(buf[..8].try_into().unwrap()), 0);
        assert_eq!(buf[8], 0xAA);
        assert_eq!(u64::from_le_bytes(buf[rec..rec + 8].try_into().unwrap()), unit);
        assert_eq!(buf[rec + 8], 0xBB);
        // Second snapshot immediately sees 0 dirty units.
        let (count2, fd2) = stage.snapshot_dirty_disk().unwrap();
        assert_eq!(count2, 0);
        assert!(fd2.is_none());
        // Read on CleanPrivate succeeds without remapping; write flips only unit 0 back to RW.
        guest.0.lock().unwrap().clear();
        stage.fault(0, Access::Read).unwrap();
        assert!(guest.0.lock().unwrap().is_empty());
        stage.fault(0, Access::Write).unwrap();
        assert_eq!(
            *guest.0.lock().unwrap(),
            [format!("unmap 0x0 {unit:#x}"), format!("map rw 0x0 {unit:#x}")]
        );
        let (count3, fd3) = stage.snapshot_dirty_disk().unwrap();
        assert_eq!(count3, 1);
        assert!(fd3.is_some());
        // Host unmap keeps CleanPrivate; guest discard (`Private::End`) ends them and frees RAM.
        stage.unmap(0, 2 * unit, Private::Keep);
        assert_eq!(stage.private_pages(), 1);
        stage.unmap(0, 2 * unit, Private::End);
        assert_eq!((stage.private_pages(), stage.installed(), resident(&stage)), (0, 0, 0));
    }

    #[test]
    fn snapshot_dirty_disk_preserves_dirty_units_on_write_error() {
        const CHILD_ENV: &str = "CLADEFS_HVF_SNAPSHOT_FSIZE_CHILD";
        if std::env::var_os(CHILD_ENV).is_none() {
            let exe = std::env::current_exe().expect("current test executable");
            let out = std::process::Command::new(exe)
                .args([
                    "--exact",
                    "dax::hvf::tests::snapshot_dirty_disk_preserves_dirty_units_on_write_error",
                    "--include-ignored",
                    "--nocapture",
                ])
                .env(CHILD_ENV, "1")
                .output()
                .expect("spawn isolated RLIMIT_FSIZE child");
            assert!(
                out.status.success(),
                "isolated child failed ({}):\nstdout:\n{}\nstderr:\n{}",
                out.status,
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr),
            );
            return;
        }

        let (stage, _guest) = stage();
        stage.copy_on_write(4).unwrap();
        let _serving = stage.serve(Arc::new(Mapped)).unwrap();
        let unit = map_unit();
        stage.map(0, at(0), 2 * unit);
        stage.fault(0, Access::Write).unwrap();
        stage.fault(unit, Access::Write).unwrap();
        {
            let (memory, _) = stage.private.get().unwrap();
            // SAFETY: Within the stage's private memory.
            unsafe {
                *memory.base.as_ptr() = 0xAA;
                *memory.base.as_ptr().add(unit as usize) = 0xBB;
            }
        }

        // Ignore SIGXFSZ and cap RLIMIT_FSIZE below one record so `writer.write_all` /
        // `writer.into_inner()` fails with EFBIG -> Err(Errno::EIO).
        let mut orig = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        // SAFETY: Valid pointer to `rlimit` struct.
        assert_eq!(unsafe { libc::getrlimit(libc::RLIMIT_FSIZE, &raw mut orig) }, 0);
        // SAFETY: Setting SIGXFSZ disposition to SIG_IGN in this isolated child process.
        unsafe {
            libc::signal(libc::SIGXFSZ, libc::SIG_IGN);
        }
        let low = libc::rlimit { rlim_cur: 1024, rlim_max: orig.rlim_max };
        // SAFETY: Valid `rlimit` lowering only the soft limit.
        assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_FSIZE, &raw const low) }, 0);

        let failed = stage.snapshot_dirty_disk();

        // Restore RLIMIT_FSIZE before asserting or retrying.
        // SAFETY: Restoring previously queried soft/hard limits.
        assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_FSIZE, &raw const orig) }, 0);
        assert_eq!(
            failed.map(|(n, _)| n),
            Err(Errno::EIO),
            "expected EIO when RLIMIT_FSIZE rejects temp-file writes"
        );

        // Retry after the transient temp-file write error: both dirty units must still be dirty
        // and returned instead of silently dropped as `Unit::CleanPrivate`.
        let (count, fd) = stage.snapshot_dirty_disk().expect("retry snapshot_dirty_disk");
        assert_eq!(
            count, 2,
            "snapshot_dirty_disk silently lost dirty units on EIO (converted Unit::Private to CleanPrivate before write/flush succeeded)"
        );
        assert!(fd.is_some());
    }

    /// Board 14210: `fault_until` must unblock immediately when cancelled while waiting on a
    /// stalled daemon fault, and must return `Interrupted` without calling `fault_page` when
    /// already cancelled.
    #[test]
    fn fault_until_unblocks_promptly_when_cancelled() {
        use std::sync::mpsc;
        use std::time::Duration;

        struct StalledFaults {
            entered: mpsc::Sender<u64>,
            calls: AtomicU64,
        }

        impl Faults for StalledFaults {
            fn size(&self) -> u64 {
                1 << 20
            }

            fn fault_page(&self, offset: u64) -> futures::future::BoxFuture<'_, Result<(), Errno>> {
                self.calls.fetch_add(1, Ordering::SeqCst);
                let _ = self.entered.send(offset);
                Box::pin(std::future::pending())
            }

            fn probe(&self, offset: u64) -> futures::future::BoxFuture<'_, Result<(), Errno>> {
                self.fault_page(offset)
            }
        }

        let (stage, _guest) = stage();
        let (entered_tx, entered_rx) = mpsc::channel();
        let faults = Arc::new(StalledFaults { entered: entered_tx, calls: AtomicU64::new(0) });
        let _serving = stage.serve(faults.clone()).unwrap();

        // Already-cancelled fault returns `Interrupted` without issuing a fault RPC.
        assert_eq!(
            stage.fault_until(0, Access::Read, std::future::ready(())),
            Ok(FaultOutcome::Interrupted)
        );
        assert_eq!(faults.calls.load(Ordering::SeqCst), 0);

        // In-flight stalled fault unblocks promptly once the cancel future resolves.
        let (cancel_tx, cancel_rx) = futures::channel::oneshot::channel::<()>();
        let (done_tx, done_rx) = mpsc::channel();
        let stage_t = stage.clone();
        let worker = std::thread::spawn(move || {
            let res = stage_t.fault_until(0, Access::Read, async move {
                let _ = cancel_rx.await;
            });
            let _ = done_tx.send(res);
        });

        assert_eq!(entered_rx.recv_timeout(Duration::from_secs(5)).unwrap(), 0);
        cancel_tx.send(()).unwrap();
        let res = done_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("fault_until hung after cancel fired");
        assert_eq!(res, Ok(FaultOutcome::Interrupted));
        worker.join().unwrap();
    }

    /// Board 14210: `try_map` returns `Err` instead of panicking when `GuestMemory::map` fails,
    /// leaves `state.units` consistent with what actually mapped, and allows clean `release()`.
    #[test]
    fn try_map_failure_returns_err_without_poisoning_state() {
        struct FailOnSecondMap {
            maps: AtomicU64,
            unmapped: Mutex<Vec<(u64, u64)>>,
        }

        impl GuestMemory for FailOnSecondMap {
            unsafe fn map(
                &self,
                _offset: u64,
                _host: NonNull<u8>,
                _len: u64,
                _write: bool,
            ) -> std::io::Result<()> {
                if self.maps.fetch_add(1, Ordering::SeqCst) == 2 {
                    return Err(std::io::Error::other("simulated hv_vm_map HV_ERROR"));
                }
                Ok(())
            }

            fn unmap(&self, offset: u64, len: u64) -> std::io::Result<()> {
                self.unmapped.lock().unwrap().push((offset, len));
                Ok(())
            }
        }

        let mut arena = tempfile::tempfile().unwrap();
        arena.write_all(&[7; 256 << 10]).unwrap();
        let guest =
            Arc::new(FailOnSecondMap { maps: AtomicU64::new(0), unmapped: Mutex::new(Vec::new()) });
        let stage = HvfSecondStage::new(
            1 << 20,
            vec![(ArenaId::DEFAULT, OwnedFd::from(arena))],
            guest.clone(),
        )
        .unwrap();
        stage.copy_on_write(4).unwrap();
        let unit = map_unit();

        // Map and privatize `unit` (maps #0 and #1), splitting a 3-unit map into two guest.map
        // calls: `[0, unit)` (map #2 -> fails!) and `[2*unit, 3*unit)`.
        stage.try_map(unit, at(unit), unit).unwrap();
        {
            let mut state = stage.state.lock().unwrap();
            stage.privatize(&mut state, unit..2 * unit).unwrap();
        }
        let err = stage.try_map(0, at(0), 3 * unit).unwrap_err();
        assert!(err.to_string().contains("HV_ERROR"), "{err}");
        // Only the previously privatized unit at `unit` should remain tracked (no failed unit 0).
        assert_eq!(stage.installed(), 1);
        guest.unmapped.lock().unwrap().clear();
        stage.release();
        assert_eq!(*guest.unmapped.lock().unwrap(), vec![(unit, unit)]);
        assert_eq!(stage.installed(), 0);
    }

    /// Board 16126: `snapshot_dirty_disk` and its rollback must never discard private dirty bytes
    /// or lose dirty ownership when `guest.map` (RO or RW) or `guest.unmap` fails.
    #[test]
    fn snapshot_dirty_disk_preserves_dirty_units_across_map_and_rollback_failures() {
        use std::io::{Read as _, Seek as _, SeekFrom};
        use std::sync::atomic::AtomicBool;

        struct FaultyGuest {
            fail_map_ro: AtomicBool,
            fail_map_rw: AtomicBool,
            fail_unmap_at: Mutex<Option<u64>>,
            fail_map_ro_at: Mutex<Option<u64>>,
            unmapped: Mutex<Vec<(u64, u64)>>,
        }

        impl Default for FaultyGuest {
            fn default() -> Self {
                Self {
                    fail_map_ro: AtomicBool::new(false),
                    fail_map_rw: AtomicBool::new(false),
                    fail_unmap_at: Mutex::new(None),
                    fail_map_ro_at: Mutex::new(None),
                    unmapped: Mutex::new(Vec::new()),
                }
            }
        }

        impl GuestMemory for FaultyGuest {
            unsafe fn map(
                &self,
                offset: u64,
                _host: NonNull<u8>,
                _len: u64,
                write: bool,
            ) -> std::io::Result<()> {
                if !write
                    && (self.fail_map_ro.load(Ordering::SeqCst)
                        || *self.fail_map_ro_at.lock().unwrap() == Some(offset))
                {
                    return Err(std::io::Error::other("simulated RO map failure"));
                }
                if write && self.fail_map_rw.load(Ordering::SeqCst) {
                    return Err(std::io::Error::other("simulated RW map failure"));
                }
                Ok(())
            }

            fn unmap(&self, offset: u64, len: u64) -> std::io::Result<()> {
                if *self.fail_unmap_at.lock().unwrap() == Some(offset) {
                    return Err(std::io::Error::other("simulated unmap failure"));
                }
                self.unmapped.lock().unwrap().push((offset, len));
                Ok(())
            }
        }

        let unit = map_unit();
        let make_stage = || {
            let mut arena = tempfile::tempfile().unwrap();
            arena.write_all(&[7; 256 << 10]).unwrap();
            let guest = Arc::new(FaultyGuest::default());
            let stage = HvfSecondStage::new(
                1 << 20,
                vec![(ArenaId::DEFAULT, OwnedFd::from(arena))],
                guest.clone(),
            )
            .unwrap();
            stage.copy_on_write(8).unwrap();
            stage.serve(Arc::new(Silent)).unwrap();
            (stage, guest)
        };

        let read_records = |fd: OwnedFd, count: u64| -> Vec<(u64, u8)> {
            let mut f = std::fs::File::from(fd);
            f.seek(SeekFrom::Start(0)).unwrap();
            let mut out = Vec::new();
            let mut off_buf = [0u8; 8];
            let mut page_buf = vec![0u8; unit as usize];
            for _ in 0..count {
                f.read_exact(&mut off_buf).unwrap();
                f.read_exact(&mut page_buf).unwrap();
                out.push((u64::from_le_bytes(off_buf), page_buf[0]));
            }
            out
        };

        // Case 1: RO remap fails during `snapshot_dirty_disk` on the sole private unit of its
        // host page. Its private memory and dirty state must survive for retry.
        {
            let (stage, guest) = make_stage();
            stage.map(0, at(0), unit);
            {
                let mut state = stage.state.lock().unwrap();
                stage.privatize(&mut state, 0..unit).unwrap();
            }
            let (memory, _) = stage.private.get().unwrap();
            // SAFETY: Unit 0 is private within `memory`.
            unsafe { *memory.base.as_ptr() = 0xA5 };

            guest.fail_map_ro.store(true, Ordering::SeqCst);
            assert_eq!(stage.snapshot_dirty_disk().map(|(n, _)| n), Err(Errno::EIO));
            assert_eq!(
                stage.private_pages(),
                1,
                "private page must not be given back on RO failure"
            );
            assert_eq!(stage.private_runs().unwrap(), vec![0..unit]);

            // Retry once RO mapping works again: unit 0 with byte 0xA5 must be snapshotted.
            guest.fail_map_ro.store(false, Ordering::SeqCst);
            let (count, fd) = stage.snapshot_dirty_disk().unwrap();
            assert_eq!(count, 1);
            assert_eq!(read_records(fd.unwrap(), count), vec![(0, 0xA5)]);
            assert_eq!(stage.snapshot_dirty_disk().unwrap().0, 0);
        }

        // Case 2: Unit 0 transitions to RO clean, unit 1 fails RO remap, and rollback's `unmap`
        // fails on unit 0 -> unit 0 stays `MappedRo { dirty: true }`, unit 1 stays
        // `Unmapped { dirty: true }`, and retry snapshots BOTH with original bytes.
        {
            struct RollbackUnmapFailGuest {
                unmaps_0: AtomicU64,
                fail_map_ro_at: u64,
            }
            impl GuestMemory for RollbackUnmapFailGuest {
                unsafe fn map(
                    &self,
                    offset: u64,
                    _host: NonNull<u8>,
                    _len: u64,
                    write: bool,
                ) -> std::io::Result<()> {
                    if !write && offset == self.fail_map_ro_at {
                        return Err(std::io::Error::other("RO map failure on unit 1"));
                    }
                    Ok(())
                }
                fn unmap(&self, offset: u64, _len: u64) -> std::io::Result<()> {
                    // First unmap of 0 is privatize, second is snapshot, third is rollback -> fail!
                    if offset == 0 && self.unmaps_0.fetch_add(1, Ordering::SeqCst) == 2 {
                        return Err(std::io::Error::other("rollback unmap failure on unit 0"));
                    }
                    Ok(())
                }
            }

            let mut arena = tempfile::tempfile().unwrap();
            arena.write_all(&[7; 256 << 10]).unwrap();
            let g2 = Arc::new(RollbackUnmapFailGuest {
                unmaps_0: AtomicU64::new(0),
                fail_map_ro_at: unit,
            });
            let stage2 =
                HvfSecondStage::new(1 << 20, vec![(ArenaId::DEFAULT, OwnedFd::from(arena))], g2)
                    .unwrap();
            stage2.copy_on_write(8).unwrap();
            stage2.serve(Arc::new(Silent)).unwrap();
            stage2.map(0, at(0), 2 * unit);
            {
                let mut state = stage2.state.lock().unwrap();
                stage2.privatize(&mut state, 0..2 * unit).unwrap();
            }
            let (mem2, _) = stage2.private.get().unwrap();
            // SAFETY: Units 0 and 1 are private within `mem2`.
            unsafe {
                *mem2.base.as_ptr() = 0x33;
                *mem2.base.as_ptr().add(unit as usize) = 0x44;
            }
            assert_eq!(stage2.snapshot_dirty_disk().map(|(n, _)| n), Err(Errno::EIO));
            assert_eq!(stage2.private_runs().unwrap(), vec![0..2 * unit]);
            // Even while RO map on unit 1 still fails, unit 0 is MappedRo{dirty:true} and unit 1
            // is Unmapped{dirty:true}, so retrying `snapshot_dirty_disk` succeeds and snapshots BOTH!
            let (count, fd) = stage2.snapshot_dirty_disk().unwrap();
            assert_eq!(count, 2);
            assert_eq!(read_records(fd.unwrap(), count), vec![(0, 0x33), (unit, 0x44)]);
        }

        // Case 3: Rollback's RW `guest.map` fails on unit 0 -> unit 0 becomes `Unmapped { dirty:
        // true }`, private bytes stay intact, guest read fault remaps it RO while preserving
        // dirty=true, and retry snapshots BOTH units.
        {
            let (stage, guest) = make_stage();
            stage.map(0, at(0), 2 * unit);
            {
                let mut state = stage.state.lock().unwrap();
                stage.privatize(&mut state, 0..2 * unit).unwrap();
            }
            let (memory, _) = stage.private.get().unwrap();
            // SAFETY: Units 0 and 1 are private within `memory`.
            unsafe {
                *memory.base.as_ptr() = 0x55;
                *memory.base.as_ptr().add(unit as usize) = 0x66;
            }
            *guest.fail_map_ro_at.lock().unwrap() = Some(unit);
            guest.fail_map_rw.store(true, Ordering::SeqCst);
            assert_eq!(stage.snapshot_dirty_disk().map(|(n, _)| n), Err(Errno::EIO));
            assert_eq!(stage.installed(), 0, "both units unmapped after RO+rollback RW failures");
            assert_eq!(stage.private_runs().unwrap(), vec![0..2 * unit]);

            // Guest read fault on unmapped dirty unit 0 remaps RO without losing dirty bit!
            *guest.fail_map_ro_at.lock().unwrap() = None;
            guest.fail_map_rw.store(false, Ordering::SeqCst);
            assert_eq!(stage.fault(0, Access::Read), Ok(()));
            assert_eq!(stage.installed(), 1);
            assert_eq!(stage.private_runs().unwrap(), vec![0..2 * unit]);

            let (count, fd) = stage.snapshot_dirty_disk().unwrap();
            assert_eq!(count, 2);
            assert_eq!(read_records(fd.unwrap(), count), vec![(0, 0x55), (unit, 0x66)]);

            // Releasing unmaps only mapped units (unit 0 and unit 1 were mapped RO by retry).
            guest.unmapped.lock().unwrap().clear();
            stage.release();
            assert_eq!(stage.installed(), 0);
        }
    }

    /// Board 16157 (review 620 #3919): when `guest.unmap` fails for some runs during `release()`,
    /// `HvfSecondStage` must preserve the host backing (`HostRun` and private host pages) of the
    /// failed runs, free only the runs that unmapped cleanly, refuse new faults/snapshots while
    /// releasing, and allow a subsequent `release()` call to retry and finish unmapping once the
    /// fault clears.
    #[test]
    fn release_preserves_failed_runs_and_retries_cleanly() {
        use std::collections::BTreeSet;

        struct SelectiveFailGuest {
            fail_unmap_starts: Mutex<BTreeSet<u64>>,
            unmapped: Mutex<Vec<(u64, u64)>>,
        }

        impl GuestMemory for SelectiveFailGuest {
            unsafe fn map(
                &self,
                _offset: u64,
                _host: NonNull<u8>,
                _len: u64,
                _write: bool,
            ) -> std::io::Result<()> {
                Ok(())
            }

            fn unmap(&self, offset: u64, len: u64) -> std::io::Result<()> {
                if self.fail_unmap_starts.lock().unwrap().contains(&offset) {
                    return Err(std::io::Error::other(format!(
                        "simulated release unmap failure at {offset:#x}"
                    )));
                }
                self.unmapped.lock().unwrap().push((offset, len));
                Ok(())
            }
        }

        let unit = map_unit();
        let stride = page_size().max(unit);
        // Place four separate runs on distinct host pages so `unit_runs` produces four distinct
        // unmap calls and each private unit owns a distinct host page.
        let named_fail = 0;
        let priv_fail = 2 * stride;
        let named_ok = 4 * stride;
        let priv_ok = 6 * stride;

        let mut arena = tempfile::tempfile().unwrap();
        arena.write_all(&[0x5A; 256 << 10]).unwrap();
        let guest = Arc::new(SelectiveFailGuest {
            fail_unmap_starts: Mutex::new(BTreeSet::new()),
            unmapped: Mutex::new(Vec::new()),
        });
        let stage = HvfSecondStage::new(
            1 << 20,
            vec![(ArenaId::DEFAULT, OwnedFd::from(arena))],
            guest.clone(),
        )
        .unwrap();
        stage.copy_on_write(8).unwrap();
        stage.serve(Arc::new(Silent)).unwrap();

        stage.map(named_fail, at(0), unit);
        stage.map(priv_fail, at(unit), unit);
        stage.map(named_ok, at(2 * unit), unit);
        stage.map(priv_ok, at(3 * unit), unit);
        {
            let mut state = stage.state.lock().unwrap();
            stage.privatize(&mut state, priv_fail..priv_fail + unit).unwrap();
            stage.privatize(&mut state, priv_ok..priv_ok + unit).unwrap();
        }
        assert_eq!(stage.installed(), 4);
        assert_eq!(stage.private_pages(), 2);

        let (run_fail_weak, run_ok_weak) = {
            let state = stage.state.lock().unwrap();
            let weak_at = |off: u64| match state.units.get(&off) {
                Some(Unit::Named { _run, .. }) => Arc::downgrade(_run),
                _ => panic!("expected named unit at {off:#x}"),
            };
            (weak_at(named_fail), weak_at(named_ok))
        };

        // First release: `named_ok` and `priv_ok` unmap cleanly, while `named_fail` and
        // `priv_fail` fail and MUST retain their `HostRun` and private page backing.
        guest.fail_unmap_starts.lock().unwrap().extend([named_fail, priv_fail]);
        guest.unmapped.lock().unwrap().clear();
        assert!(!stage.release(), "partial unmap failure must report incomplete release");

        assert_eq!(
            guest.unmapped.lock().unwrap().as_slice(),
            &[(named_ok, unit), (priv_ok, unit)],
            "only the non-failing runs should have been unmapped"
        );
        assert_eq!(stage.installed(), 2, "failed runs must remain tracked as mapped");
        assert_eq!(
            stage.private_pages(),
            1,
            "failed private unit's host page must stay resident while succeeded page is given back"
        );
        assert!(
            run_fail_weak.upgrade().is_some(),
            "failed named run's HostRun must stay alive while guest mapping remains"
        );
        assert!(run_ok_weak.upgrade().is_none(), "succeeded named run's HostRun must be released");
        {
            let state = stage.state.lock().unwrap();
            assert!(state.releasing && !state.released);
        }
        assert_eq!(stage.fault(named_fail, Access::Read), Err(Errno::ENOTCONN));
        assert_eq!(stage.snapshot_dirty_disk().map(|(n, _)| n), Err(Errno::ENOTCONN));
        // Review 656 #4141: `make_private` during incomplete release must return `ENOTCONN`
        // rather than acknowledging `Ok(())` while the named unit remains shared.
        assert_eq!(
            futures::executor::block_on(stage.make_private(&Silent, named_fail, unit)),
            Err(Errno::ENOTCONN)
        );
        // Review 652 #4076: wire `try_unmap` during incomplete release must NOT acknowledge a
        // range that still contains a retained guest mapping, while already-unmapped ranges pass.
        assert!(
            stage.try_unmap(named_fail, unit, Private::End).is_err(),
            "try_unmap must not acknowledge a retained guest mapping during incomplete release"
        );
        assert!(
            stage.try_unmap(named_ok, unit, Private::End).is_ok(),
            "try_unmap of an already-unmapped range may succeed during incomplete release"
        );

        // Clear the unmap faults and retry `release()`: remaining runs unmap and all backing frees.
        guest.fail_unmap_starts.lock().unwrap().clear();
        guest.unmapped.lock().unwrap().clear();
        assert!(stage.release(), "retry after fault clears must report complete release");

        assert_eq!(
            guest.unmapped.lock().unwrap().as_slice(),
            &[(named_fail, unit), (priv_fail, unit)],
            "retry must unmap the previously failed runs"
        );
        assert_eq!(stage.installed(), 0);
        assert_eq!(stage.private_pages(), 0);
        assert!(
            run_fail_weak.upgrade().is_none(),
            "retried named run's HostRun must be released once unmap succeeds"
        );
        {
            let state = stage.state.lock().unwrap();
            assert!(state.released && state.units.is_empty());
        }
    }
}
