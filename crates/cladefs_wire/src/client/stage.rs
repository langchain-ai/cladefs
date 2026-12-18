// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! The cell window's second stage, fault handling and teardown.

use super::connection::WindowWork;
use super::*;
#[cfg(any(test, feature = "testing"))]
use crate::codec::StageCounts;
use crate::codec::{Fault, Made};
#[cfg(target_os = "linux")]
use cladefs_core::Prefault;
use cladefs_core::SecondStage;
use cladefs_core::dax::Faults;
#[cfg(target_os = "macos")]
use cladefs_core::dax::hvf::{
    FaultThread, GuestMemory, GuestRam, HvfRamStage, HvfSecondStage, HvfStage as PlatformStage,
};
#[cfg(target_os = "linux")]
use cladefs_core::dax::uffd::{FaultThread, UffdSecondStage as PlatformStage};
use cladefs_core::dax::{Anew, Private};
use cladefs_core::pages::{ArenaId, PhysLocation};
#[cfg(target_os = "linux")]
use std::ptr::NonNull;

/// Custom cross-platform DAX second stage attached to a [`CellClient`]
/// ([`CellClient::attach_custom_window`]), mapping `cladefsd`'s shared arena pages directly into
/// a caller-managed DAX window on both macOS and Linux.
pub trait CustomStage: Send + Sync {
    /// Total DAX window size in bytes.
    fn size(&self) -> u64;
    /// Whether this stage requests a writable (`copying`) DAX window (`false` for read-only
    /// mounts and immutable version exports).
    fn copying(&self) -> bool {
        true
    }
    /// Maps `len` bytes of arena physical memory at `phys` into `offset` in the window.
    fn map(&self, offset: u64, phys: PhysLocation, len: u64) -> std::io::Result<()>;
    /// Unmaps `len` bytes at `offset` (`Private::Keep` preserves dirty/private COW pages).
    /// Returning `Err` aborts the `STAGE_UNMAP` without sending `Made::Ack` so `cladefsd`
    /// never recycles an arena page still mapped by the client.
    fn unmap(&self, offset: u64, len: u64, private: Private) -> std::io::Result<()>;
    /// Atomically unmaps `offset..offset + len` and applies `anew`.
    fn remap(&self, offset: u64, len: u64, private: Private, anew: &[Anew]) -> std::io::Result<()>;
    /// Records that `offset..offset + len` is logically mapped in the window.
    fn window_mapped(&self, _offset: u64, _len: u64) {}
    /// Releases all arena mappings when the [`CellClient`] disconnects or drops.
    fn release(&self) {}
    /// Called by the receiver thread BEFORE shutting down the socket when the daemon connection
    /// is lost or a stage operation fails, so the stage can immediately detach every active
    /// `arena_fd` mapping before `cladefsd` observes EOF and recycles its arena slots.
    fn on_daemon_lost(&self) {}
    /// Current count of installed shared mappings.
    fn installed(&self) -> u64 {
        0
    }
    /// Current count of private COW pages.
    fn private_pages(&self) -> u64 {
        0
    }
    /// Mapping count budget reported to `cladefsd`.
    fn budget(&self) -> usize {
        1 << 20
    }
}

/// Detachable slot holding the active [`CustomStage`] for a [`CellClient`] so a custom DAX
/// attachment can cleanly drain receiver callbacks on detach, roll back on partial setup failure,
/// and reattach to the same-sized `cladefsd` window.
pub(super) struct CustomStageSlot {
    size: u64,
    budget: usize,
    window_registered: std::sync::atomic::AtomicBool,
    active: Mutex<Option<Arc<dyn CustomStage>>>,
}

impl CustomStageSlot {
    fn new(stage: Arc<dyn CustomStage>) -> Self {
        let size = stage.size();
        let budget = stage.budget();
        Self {
            size,
            budget,
            window_registered: std::sync::atomic::AtomicBool::new(false),
            active: Mutex::new(Some(stage)),
        }
    }

    fn current(&self) -> Option<Arc<dyn CustomStage>> {
        self.active.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    fn take(&self) -> Option<Arc<dyn CustomStage>> {
        self.active.lock().unwrap_or_else(|e| e.into_inner()).take()
    }

    fn set_if_empty(&self, stage: Arc<dyn CustomStage>) -> Result<(), Errno> {
        if stage.size() != self.size {
            return Err(Errno::EINVAL);
        }
        let mut active = self.active.lock().unwrap_or_else(|e| e.into_inner());
        if active.is_some() {
            return Err(Errno::EEXIST);
        }
        *active = Some(stage);
        Ok(())
    }
}

/// Platform (`HvfStage` / `Arc<UffdSecondStage>`) or custom (`CustomStage`) second stage held by a
/// [`CellClient`].
pub(super) enum WindowStage {
    #[cfg(target_os = "macos")]
    Platform(PlatformStage),
    #[cfg(target_os = "linux")]
    Platform(Arc<PlatformStage>),
    Custom(Arc<CustomStageSlot>),
}

impl WindowStage {
    pub(super) fn size(&self) -> u64 {
        match self {
            Self::Platform(s) => s.size(),
            Self::Custom(s) => s.size,
        }
    }

    pub(super) fn budget(&self) -> usize {
        match self {
            Self::Platform(s) => s.budget(),
            Self::Custom(s) => s.current().map_or(s.budget, |c| c.budget()),
        }
    }

    pub(super) fn taken(&self) -> [u64; 2] {
        match self {
            Self::Platform(s) => s.taken(),
            Self::Custom(_) => [0; 2],
        }
    }

    pub(super) fn installed(&self) -> u64 {
        match self {
            Self::Platform(s) => s.installed(),
            Self::Custom(s) => s.current().map_or(0, |c| c.installed()),
        }
    }

    pub(super) fn private_pages(&self) -> u64 {
        match self {
            Self::Platform(s) => s.private_pages(),
            Self::Custom(s) => s.current().map_or(0, |c| c.private_pages()),
        }
    }

    pub(super) fn private_costs(&self) -> [u64; 3] {
        match self {
            Self::Platform(s) => s.private_costs(),
            Self::Custom(_) => [0; 3],
        }
    }

    fn private_runs(&self) -> Result<Vec<std::ops::Range<u64>>> {
        match self {
            Self::Platform(s) => s.private_runs(),
            Self::Custom(_) => Ok(Vec::new()),
        }
    }

    fn prefault(&self, offset: u64, len: u64) {
        if let Self::Platform(s) = self {
            s.prefault(offset, len);
        }
    }

    pub(super) fn on_daemon_lost(&self) -> bool {
        match self {
            #[cfg(target_os = "macos")]
            Self::Platform(PlatformStage::Window(stage)) => stage.release(),
            #[cfg(target_os = "macos")]
            Self::Platform(PlatformStage::Ram(_)) => true,
            #[cfg(target_os = "linux")]
            Self::Platform(_) => true,
            Self::Custom(slot) => {
                if let Some(stage) = slot.current() {
                    stage.on_daemon_lost();
                }
                true
            }
        }
    }

    async fn make_private(&self, faults: &dyn Faults, offset: u64, len: u64) -> Result<()> {
        match self {
            Self::Platform(s) => s.make_private(faults, offset, len).await,
            Self::Custom(_) => Err(Errno::ENOTSUP),
        }
    }

    #[cfg(target_os = "macos")]
    fn snapshot_dirty_disk(&self) -> std::result::Result<(u64, Option<OwnedFd>), Errno> {
        match self {
            Self::Platform(s) => s.snapshot_dirty_disk(),
            Self::Custom(_) => Err(Errno::ENOTSUP),
        }
    }

    fn release(&self) -> bool {
        match self {
            Self::Platform(s) => s.release(),
            Self::Custom(s) => {
                if let Some(c) = s.take() {
                    c.release();
                }
                true
            }
        }
    }

    pub(super) fn map(&self, offset: u64, phys: PhysLocation, len: u64) -> std::io::Result<()> {
        match self {
            #[cfg(target_os = "macos")]
            Self::Platform(s) => s.try_map(offset, phys, len),
            #[cfg(target_os = "linux")]
            Self::Platform(s) => {
                s.map(offset, phys, len);
                Ok(())
            }
            Self::Custom(s) => {
                if let Some(c) = s.current() {
                    c.map(offset, phys, len)
                } else {
                    Ok(())
                }
            }
        }
    }

    pub(super) fn unmap(&self, offset: u64, len: u64, private: Private) -> std::io::Result<()> {
        match self {
            #[cfg(target_os = "macos")]
            Self::Platform(s) => s.try_unmap(offset, len, private),
            #[cfg(target_os = "linux")]
            Self::Platform(s) => {
                s.unmap(offset, len, private);
                Ok(())
            }
            Self::Custom(s) => {
                if let Some(c) = s.current() {
                    c.unmap(offset, len, private)
                } else {
                    Ok(())
                }
            }
        }
    }

    pub(super) fn remap(
        &self,
        offset: u64,
        len: u64,
        private: Private,
        anew: &[Anew],
    ) -> std::io::Result<()> {
        match self {
            #[cfg(target_os = "macos")]
            Self::Platform(s) => s.try_remap(offset, len, private, anew),
            #[cfg(target_os = "linux")]
            Self::Platform(s) => {
                s.remap(offset, len, private, anew);
                Ok(())
            }
            Self::Custom(s) => {
                if let Some(c) = s.current() {
                    c.remap(offset, len, private, anew)
                } else {
                    Ok(())
                }
            }
        }
    }

    pub(super) fn window_mapped(&self, offset: u64, len: u64) {
        match self {
            Self::Platform(s) => s.window_mapped(offset, len),
            Self::Custom(s) => {
                if let Some(c) = s.current() {
                    c.window_mapped(offset, len);
                }
            }
        }
    }
}

/// Fault-serving handle held while a window is attached (`External` when the caller drives faults
/// itself, such as V8's `fault_cb`).
pub(super) enum FaultHandle {
    #[allow(dead_code, reason = "held for its drop")]
    Thread(FaultThread),
    External,
}

impl CellClient {
    /// cladefs: makes `len` bytes of the window at `window_offset` private now, as writes to each
    /// of their pages would, mapped writable (doc-4's `PRIVATE`, backlog doc-13): here, in this
    /// process's memory, the pages the window names nothing at read in through the daemon first
    /// (doc-26). `ENOMEM` past its private pages, none made private; `EINVAL` unless the window
    /// copies on write.
    pub fn make_private(&self, window_offset: u64, len: u64) -> Result<()> {
        blocking(self.make_private_async(window_offset, len))
    }

    /// [`CellClient::make_private`], waiting for the daemon holding no thread.
    pub async fn make_private_async(&self, window_offset: u64, len: u64) -> Result<()> {
        let (Some(stage), Some(faults)) = (self.client.stage(), self.window_faults.get()) else {
            return Err(Errno::EINVAL);
        };
        let start = std::time::Instant::now();
        let made = stage.make_private(faults.as_ref(), window_offset, len).await;
        // cladefs: what serving it took (TASK-164.10).
        self.client.stage_counts.private_request_since(start);
        made
    }

    /// cladefs: the runs of its window's private pages, by offset, in order: none without a
    /// window that copies on write (TASK-456.3).
    pub fn private_runs(&self) -> Result<Vec<std::ops::Range<u64>>> {
        match self.client.stage() {
            Some(stage) => stage.private_runs(),
            None => Ok(Vec::new()),
        }
    }

    /// cladefs: how many of its window's pages are private now (backlog doc-13), this process's
    /// memory, which it alone knows of (doc-26): a snapshot of its VM is refused while any is.
    pub fn private_pages(&self) -> u64 {
        self.client.stage().map_or(0, |stage| stage.private_pages())
    }

    /// cladefs: whether it has a window, which copies on write
    /// ([`create_dax_window_in_host_memory`](Self::create_dax_window_in_host_memory)).
    pub fn copies_on_write(&self) -> bool {
        self.copying.load(Ordering::Acquire)
    }

    /// cladefs: maps the pages of the window's `len` bytes at `window_offset` for the guest ahead
    /// of its accesses: the pages a guest maps read-only to read next (doc-4's `MAP_PREFAULT`),
    /// installed in the VM process's memory, then mapped for the guest through the window's
    /// `Prefault`, which the window leaves to the guest's first touches otherwise (TASK-112.1,
    /// TASK-276.6). Without a window, nothing.
    pub fn prefault(&self, window_offset: u64, len: u64) {
        if let Some(stage) = self.client.stage() {
            stage.prefault(window_offset, len);
        }
    }

    /// cladefs: the stage operations this process made of the cell's window so far, and the
    /// nanoseconds they took, which it tells the daemon ([`STAGE_COUNTS`]).
    #[cfg(any(test, feature = "testing"))]
    pub fn stage_counts(&self) -> StageCounts {
        self.client.stage_counts()
    }

    /// Creates the cell's window in the `size` bytes of this process's memory at `base`, which a
    /// hypervisor such as KVM maps as guest memory: the daemon maps its pages there, read-only, and
    /// the guest's faults there go to it. `prefault`, if any, is told of the pages mapped for the
    /// guest ahead of its accesses. cladefs: a writer's copies on write (backlog doc-13), of
    /// `private_max` private pages at most, one at least, this process's memory, which it bounds
    /// itself, and the daemon reserves nothing for (TASK-501, doc-26): a write to a page, by the
    /// guest's own threads ([`crate::guest_thread_started`]), or one of a page mapped here, makes
    /// the page private, a copy of what the daemon maps there. `EINVAL` of a `private_max` of 0.
    ///
    /// # Safety
    ///
    /// The memory must be a page-aligned mapping that nothing else in the process uses, and that
    /// outlives the cell.
    #[cfg(target_os = "linux")]
    pub unsafe fn create_dax_window_in_host_memory(
        &self,
        base: NonNull<u8>,
        size: u64,
        prefault: Option<Arc<dyn Prefault>>,
        private_max: u64,
    ) -> Result<(), Error> {
        // SAFETY: As the caller promises.
        unsafe { self.create_window(base, size, prefault, private_max, None, true) }
    }

    /// Creates a DAX window for an in-process caller (such as `sqlite_cladefs`) whose unresolved
    /// faults after daemon loss must fail promptly rather than parking forever waiting for a VMM
    /// exit handler to terminate the process (board 2610, review 483 #3047).
    ///
    /// # Safety
    ///
    /// As [`Self::create_dax_window_in_host_memory`]'s.
    #[cfg(target_os = "linux")]
    pub unsafe fn create_in_process_dax_window_in_host_memory(
        &self,
        base: NonNull<u8>,
        size: u64,
        prefault: Option<Arc<dyn Prefault>>,
        private_max: u64,
    ) -> Result<(), Error> {
        // SAFETY: As the caller promises.
        unsafe { self.create_window(base, size, prefault, private_max, None, false) }
    }

    /// cladefs: creates the cell's window as [`Self::create_dax_window_in_host_memory`] does, a
    /// writer's, copying on write, of as many private pages as it has, over a VM's memory, whose
    /// faults on a page the daemon may not have mapped yet have `unmapped` map it first: a memory
    /// cell's (TASK-456.3), whose window nothing else maps.
    ///
    /// # Safety
    ///
    /// As [`Self::create_dax_window_in_host_memory`]'s.
    #[cfg(target_os = "linux")]
    pub unsafe fn create_memory_window_in_host_memory(
        &self,
        base: NonNull<u8>,
        size: u64,
        prefault: Option<Arc<dyn Prefault>>,
        unmapped: Arc<dyn Unmapped>,
    ) -> Result<(), Error> {
        let pages = size / cladefs_core::pages::page_size();
        // SAFETY: As the caller promises.
        unsafe { self.create_window(base, size, prefault, pages, Some(unmapped), true) }
    }

    /// The window of [`Self::create_dax_window_in_host_memory`], its faults on what isn't mapped
    /// yet first given to `unmapped`, if any.
    ///
    /// # Safety
    ///
    /// As [`Self::create_dax_window_in_host_memory`]'s.
    #[cfg(target_os = "linux")]
    unsafe fn create_window(
        &self,
        base: NonNull<u8>,
        size: u64,
        prefault: Option<Arc<dyn Prefault>>,
        private_max: u64,
        unmapped: Option<Arc<dyn Unmapped>>,
        wait_on_lost: bool,
    ) -> Result<(), Error> {
        let copying = !self.read_only;
        if copying && private_max == 0 {
            return Err(Error::new(Errno::EINVAL));
        }
        if !copying && private_max != 0 {
            return Err(Error::new(Errno::EINVAL));
        }
        let mut faults = self.faults.lock().unwrap();
        if faults.is_some() {
            return Err(Error::new(Errno::EEXIST));
        }
        let memories = (self.memories.iter())
            .map(|(arena, fd)| Ok((*arena, fd.as_fd().try_clone_to_owned()?)))
            .collect::<std::io::Result<_>>()
            .map_err(Error::new)?;
        let phys = cladefs_core::dax::uffd::Memories::Given(memories);
        // SAFETY: As the caller promises.
        let stage = unsafe {
            PlatformStage::new(base.as_ptr() as usize, size, phys, prefault, self.max_map_count)
        }?;
        let budget = if copying {
            stage.copy_on_write(private_max)?;
            // cladefs: a VM's memory's window, every write a guest's (TASK-456.3).
            if unmapped.is_some() {
                stage.writes_are_guests();
            }
            // cladefs: one of an attempt that failed before holds it: refused, never served stale.
            let budget = stage.budget() as u64;
            let client_weak = Arc::downgrade(&self.client);
            stage.on_shared(move || {
                if let Some(client) = client_weak.upgrade() {
                    client.tell_budget();
                }
            });
            budget
        } else {
            0
        };
        let faults_of =
            Arc::new(DaemonFaults { client: self.client.clone(), size, unmapped, wait_on_lost });
        let fault_thread = stage.serve(faults_of.clone())?;
        let wrapped = Arc::new(WindowStage::Platform(stage));
        self.client.set_stage(wrapped.clone()).map_err(Error::new)?;
        if let Err(err) = self.client.request_blocking(&Request::Window { size, copying, budget }) {
            self.client.clear_stage();
            wrapped.release();
            return Err(Error::from(err));
        }
        if !wait_on_lost {
            self.in_process_window.store(size, Ordering::Release);
        }
        if copying {
            self.client.tell_budget();
            self.copying.store(true, Ordering::Release);
        }
        self.window_faults.set(faults_of.clone()).map_err(|_| Error::new(Errno::EEXIST))?;
        self.start_window_worker(wrapped, faults_of)?;
        *faults = Some(FaultHandle::Thread(fault_thread));
        Ok(())
    }

    /// Spawns the dedicated worker that runs `stage.make_private` and `stage.prefault` for
    /// daemon-forwarded [`crate::codec::Told::MakePrivate`] and [`crate::codec::Told::Prefault`] operations off the receiving
    /// thread (board 15014).
    fn start_window_worker(
        &self,
        stage: Arc<WindowStage>,
        faults: Arc<DaemonFaults>,
    ) -> Result<(), Error> {
        let (tx, rx) = std::sync::mpsc::channel::<WindowWork>();
        let client = self.client.clone();
        let thread = cladefs_core::thread::spawn("cladefs window_work", move || {
            while let Ok(work) = rx.recv() {
                match work {
                    WindowWork::MakePrivate { id, offset, len } => {
                        let start = std::time::Instant::now();
                        let status = blocking(stage.make_private(faults.as_ref(), offset, len));
                        client.stage_counts.private_request_since(start);
                        let (header, payload) = Made::PrivateAck { id, status }.encode();
                        if let Err(err) = client.sender.send(header, &payload, &[]) {
                            if !client.closing.load(Ordering::Acquire) && !client.lost.happened() {
                                log::error!(
                                    "acknowledging make_private to the extent daemon: {err}"
                                );
                            }
                            break;
                        }
                    }
                    WindowWork::Prefault { offset, len } => {
                        stage.prefault(offset, len);
                    }
                    WindowWork::DiskDirty { id } => {
                        #[cfg(target_os = "macos")]
                        let snapshot = stage.snapshot_dirty_disk();
                        #[cfg(not(target_os = "macos"))]
                        let snapshot: std::result::Result<
                            (u64, Option<OwnedFd>),
                            Errno,
                        > = Err(Errno::ENOTSUP);
                        let (status, file) = match snapshot {
                            Ok((units, file)) => (Ok(units), file),
                            Err(errno) => (Err(errno), None),
                        };
                        let (header, payload) = Made::DiskDirtyAck { id, status }.encode();
                        let fd = file.as_ref().map(AsFd::as_fd);
                        if let Err(err) = client.sender.send(header, &payload, fd.as_slice()) {
                            if !client.closing.load(Ordering::Acquire) && !client.lost.happened() {
                                log::error!("acknowledging disk_dirty to the extent daemon: {err}");
                            }
                            break;
                        }
                    }
                }
            }
        })
        .map_err(Error::new)?;
        *self.client.window_work.lock().unwrap() = Some(tx);
        *self.make_private_thread.lock().unwrap() = Some(thread);
        Ok(())
    }
}

impl CellClient {
    /// Cloned arena memory objects `(ArenaId, OwnedFd)` received from `cladefsd` via `SCM_RIGHTS`.
    pub fn arena_memories(&self) -> Result<Vec<(ArenaId, OwnedFd)>, Error> {
        (self.memories.iter())
            .map(|(arena, fd)| Ok((*arena, fd.as_fd().try_clone_to_owned()?)))
            .collect::<std::io::Result<_>>()
            .map_err(Error::new)
    }

    /// Attaches a custom cross-platform DAX second stage to this cell's `cladefsd` connection so
    /// `cladefsd` serves `STAGE_MAP`, `STAGE_REMAP`, and `STAGE_UNMAP` directly out of its shared
    /// `ExtentCache` and arena FDs.
    ///
    /// Rolls back cleanly if setup fails partway, and supports detaching
    /// ([`Self::detach_custom_window`]) and reattaching a same-sized custom stage.
    pub fn attach_custom_window(&self, stage: Arc<dyn CustomStage>) -> Result<(), Error> {
        let mut faults = self.faults.lock().unwrap();
        if faults.is_some() {
            return Err(Error::new(Errno::EEXIST));
        }
        let size = stage.size();
        let copying = stage.copying();
        let budget = stage.budget() as u64;

        let (wrapped, slot, inserted) = if let Some(existing) = self.client.stage() {
            let WindowStage::Custom(slot) = &*existing else {
                return Err(Error::new(Errno::EEXIST));
            };
            slot.set_if_empty(stage).map_err(Error::new)?;
            let slot = Arc::clone(slot);
            (existing, slot, false)
        } else {
            let slot = Arc::new(CustomStageSlot::new(stage));
            let wrapped = Arc::new(WindowStage::Custom(Arc::clone(&slot)));
            self.client.set_stage(wrapped.clone()).map_err(Error::new)?;
            (wrapped, slot, true)
        };

        if !slot.window_registered.load(Ordering::Acquire) {
            if let Err(err) =
                self.client.request_blocking(&Request::Window { size, copying, budget })
            {
                slot.take();
                if inserted {
                    self.client.clear_stage();
                }
                return Err(Error::from(err));
            }
            slot.window_registered.store(true, Ordering::Release);
            self.copying.store(copying, Ordering::Release);
        }

        if self.window_faults.get().is_none() {
            let faults_of = Arc::new(DaemonFaults {
                client: self.client.clone(),
                size,
                unmapped: None,
                wait_on_lost: true,
            });
            if let Err(err) = self.start_window_worker(wrapped, faults_of.clone()) {
                // Return the worker startup error even if rollback fails.
                let _ = self.unmap_window_for_release(size);
                slot.take();
                return Err(err);
            }
            // Once initialized, keep the first registration.
            let _ = self.window_faults.set(faults_of);
        }

        *faults = Some(FaultHandle::External);
        Ok(())
    }

    /// Detaches the active [`CustomStage`], unmaps all pages in `cladefsd` and completes a
    /// synchronous round-trip so every receiver-thread callback has finished and been ACKed before
    /// returning. Allows a subsequent same-sized [`Self::attach_custom_window`].
    pub fn detach_custom_window(&self) -> Result<(), Error> {
        let mut faults = self.faults.lock().unwrap();
        if !matches!(*faults, Some(FaultHandle::External)) {
            return Ok(());
        }
        let size = if let Some(existing) = self.client.stage() {
            if let WindowStage::Custom(slot) = &*existing {
                if let Some(old) = slot.take() {
                    old.release();
                }
                Some(slot.size)
            } else {
                None
            }
        } else {
            None
        };
        let res = match size {
            Some(len) => self.unmap_window_for_release(len).map_err(Error::from),
            None => Ok(()),
        };
        *faults = None;
        res
    }

    /// Faults the window's page at `offset` in through the daemon, as a guest's access would:
    /// its mapping comes back before the reply. `EINVAL` without a window.
    pub fn fault_in(&self, offset: u64) -> Result<()> {
        let faults = self.window_faults.get().ok_or(Errno::EINVAL)?;
        blocking(cladefs_core::dax::Faults::fault_page(faults.as_ref(), offset))
    }
}

#[cfg(target_os = "macos")]
impl CellClient {
    /// Creates the cell's window in the guest memory of a VMM that maps it itself, as
    /// Hypervisor.framework's do (`dax::hvf`, board 13069): the daemon's pages are mapped into the
    /// guest through `guest` as the window maps them, read-only, and the guest's faults there,
    /// which the VMM hands to the stage returned ([`WindowStage::fault`]), go to the daemon. A
    /// writer's copies on write, of `private_max` private pages at most, as on Linux. `EINVAL` of
    /// a `private_max` of 0.
    pub fn create_dax_window_in_guest(
        &self,
        size: u64,
        guest: Arc<dyn GuestMemory>,
        private_max: u64,
    ) -> Result<Arc<HvfSecondStage>, Error> {
        if private_max == 0 {
            return Err(Error::new(Errno::EINVAL));
        }
        let stage = HvfSecondStage::new(size, self.arena_memories()?, guest)?;
        stage.copy_on_write(private_max)?;
        self.serve_window(PlatformStage::Window(stage.clone()))?;
        Ok(stage)
    }

    /// cladefs: creates the cell's window as the guest's RAM, `ram`, whose host memory the VMM's
    /// devices access as the guest does (`dax::hvf::ram`, board 13994): the daemon's pages mapped
    /// copy-on-write there as the window maps them, every write of the guest's or the VMM's a
    /// private copy, the kernel's. A memory cell's (TASK-456.3), whose window nothing else maps.
    pub fn create_memory_window_in_guest_ram(
        &self,
        ram: Arc<dyn GuestRam>,
    ) -> Result<Arc<HvfRamStage>, Error> {
        let stage = HvfRamStage::new(ram, self.arena_memories()?)?;
        self.serve_window(PlatformStage::Ram(stage.clone()))?;
        Ok(stage)
    }

    /// cladefs: the window's stage as the guest's RAM, once it is
    /// ([`Self::create_memory_window_in_guest_ram`]).
    pub fn guest_ram_stage(&self) -> Option<&Arc<HvfRamStage>> {
        self.client.ram_stage.get()
    }

    /// Makes `stage` the cell's window, which the daemon is told of, its faults served.
    fn serve_window(&self, stage: PlatformStage) -> Result<(), Error> {
        let mut faults = self.faults.lock().unwrap();
        if faults.is_some() {
            return Err(Error::new(Errno::EEXIST));
        }
        let size = stage.size();
        let budget = stage.budget() as u64;
        let faults_of = Arc::new(DaemonFaults {
            client: self.client.clone(),
            size,
            unmapped: None,
            wait_on_lost: true,
        });
        let fault_thread = match &stage {
            PlatformStage::Window(window) => window.serve(faults_of.clone())?,
            // Its faults are the VMM's to serve, every page there before the guest runs.
            PlatformStage::Ram(_) => FaultThread,
        };
        let ram = match &stage {
            PlatformStage::Ram(ram) => Some(ram.clone()),
            PlatformStage::Window(_) => None,
        };
        let wrapped = Arc::new(WindowStage::Platform(stage));
        self.client.set_stage(wrapped.clone()).map_err(Error::new)?;
        if let Err(err) =
            self.client.request_blocking(&Request::Window { size, copying: true, budget })
        {
            // Board 16002 / review 556 #3587: roll back the locally staged window when the daemon
            // rejects `Request::Window` so the VM process can retry on the same connection.
            self.client.clear_stage();
            wrapped.release();
            return Err(Error::from(err));
        }
        if let Some(ram) = ram {
            // Once initialized, keep the first registration.
            let _ = self.client.ram_stage.set(ram);
        }
        self.client.tell_budget();
        self.copying.store(true, Ordering::Release);
        self.window_faults.set(faults_of.clone()).map_err(|_| Error::new(Errno::EEXIST))?;
        self.start_window_worker(wrapped, faults_of)?;
        *faults = Some(FaultHandle::Thread(fault_thread));
        Ok(())
    }
}

impl Drop for CellClient {
    fn drop(&mut self) {
        // Long-lived host processes (e.g. `sqlite_cladefs` / `libsqlite_cladefs_ext.so` and
        // `CustomStage` embedders such as `cladefs_gofer`) keep running after closing a cell:
        // unmap the window on `cladefsd` and flush its `Made::Ack` before releasing the stage and
        // closing the socket, so `Peer::gone` sees no mapped pages and does not SIGKILL the
        // process after `EXITING` (board 16949).
        let in_process = *self.in_process_window.get_mut();
        if in_process != 0
            && !self.daemon_lost()
            && let Err(err) = self.unmap_window_for_release(in_process)
            && !self.daemon_lost()
        {
            log::warn!(
                "cladefs: unmapping in-process DAX window ({in_process} bytes) on drop: {err:?}"
            );
        }
        let has_custom = matches!(*self.faults.get_mut().unwrap(), Some(FaultHandle::External));
        if has_custom
            && !self.daemon_lost()
            && let Err(err) = self.detach_custom_window()
            && !self.daemon_lost()
        {
            log::warn!("cladefs: detaching custom DAX window on drop: {err:?}");
        }
        // cladefs: the window lets go of the daemon's pages first, which the daemon frees once the
        // connection goes, for other VMs' extents, and makes none of the changes the daemon sent
        // before (TASK-79.8): the guest reaches nothing there until another connection's window
        // takes the memory over. If HVF teardown failed to unmap any guest range, do NOT close the
        // daemon socket so `cladefsd` keeps those arena slots pinned until this VM process exits
        // (board 16157, review 652 #4076).
        let released = self.client.stage().is_none_or(|stage| stage.release());
        // The faults stop being served: the daemon stops serving them once disconnected.
        self.faults.get_mut().unwrap().take();
        // cladefs: what the window's changes cost, all of it, which the daemon counts (TASK-91.16).
        self.client.tell_stage_counts();
        if released {
            self.client.close();
            if let Some(thread) = self.make_private_thread.get_mut().unwrap().take() {
                // Joining for teardown. A panicked worker has already stopped.
                let _ = thread.join();
            }
        } else {
            log::error!(
                "cladefs: DAX stage release incomplete on CellClient drop; pinning daemon \
                 connection until VM exit"
            );
            // Disconnect `window_work` so an idle worker exits, and detach `make_private_thread`
            // without joining: if the worker is awaiting a fault reply on the pinned socket,
            // joining here would hang VM teardown indefinitely (review 656 #4140, review 661
            // #4158). When any in-flight fault resolves, `make_private`'s post-await
            // `state.releasing` check returns `Err(Errno::ENOTCONN)` and the worker exits.
            self.client.window_work.lock().unwrap_or_else(|e| e.into_inner()).take();
            drop(self.make_private_thread.get_mut().unwrap().take());
            std::mem::forget(Arc::clone(&self.client));
        }
    }
}

/// The window's faults, which the daemon resolves.
pub(super) struct DaemonFaults {
    client: Arc<Client>,
    size: u64,
    /// cladefs: what maps a page the daemon may not have mapped yet, before its fault goes to the
    /// daemon: a VM's memory's (TASK-456.3).
    unmapped: Option<Arc<dyn Unmapped>>,
    /// Whether an unresolved fault after daemon loss should wait forever for a VMM exit handler
    /// to terminate the process (TASK-231). `false` for in-process callers (such as SQLite) so
    /// faults never wedge locks even when a notification `on_lost` callback is registered
    /// (board 2610, review 483 #3047).
    wait_on_lost: bool,
}

/// cladefs: what maps a window's pages as faults first reach them, the daemon told nothing of
/// them before: a VM's memory cell's (TASK-456.3), whose window maps what its tree names of a
/// page only once the guest touches it.
pub trait Unmapped: Send + Sync {
    /// Maps, if it hasn't, what the window has at `offset`, a fault's page, resolving once the
    /// daemon has the mapping: the fault goes to the daemon then.
    fn reach(&self, offset: u64) -> BoxFuture<'static, Result<()>>;
}

impl DaemonFaults {
    fn fault_with(&self, fault: Fault) -> BoxFuture<'_, Result<()>> {
        let Some(unmapped) = &self.unmapped else {
            let reply = self.client.request(&Request::Fault(fault));
            return Box::pin(async move { reply.await.map(drop) });
        };
        let reached = unmapped.reach(fault.offset);
        Box::pin(async move {
            reached.await?;
            self.client.request(&Request::Fault(fault)).await.map(drop)
        })
    }
}

impl Faults for DaemonFaults {
    fn size(&self) -> u64 {
        self.size
    }

    fn fault_page(&self, offset: u64) -> BoxFuture<'_, Result<()>> {
        self.fault_with(Fault { offset, probe: false })
    }

    fn probe(&self, offset: u64) -> BoxFuture<'_, Result<()>> {
        self.fault_with(Fault { offset, probe: true })
    }

    fn lost(&self) -> bool {
        self.wait_on_lost && self.client.lost.happened()
    }
}
