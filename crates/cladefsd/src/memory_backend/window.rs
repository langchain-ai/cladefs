// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! A VM's DAX windows, each a virtio-pmem region of its memory backend's (board 14696): what the
//! guest maps there, its MAP and UNMAP requests, arrives on its extent device's stream (board
//! 14804), whose server hands each to the VM's memory backend as a [`Window::map`]. The backend
//! turns it into a map of the window's region, file entries of the extents' placed parts, and
//! answers once Firecracker has applied it.
//!
//! A stream finds its VM's windows by its VM process ([`Windows::of`]), which both ends know by
//! their socket's peer: the backend registers its windows as its handshake ends, and they go with
//! it. The VM process is named by its pidfd's inode (pidfs), which no other process ever has, as a
//! PID recycled might.

use super::handler::Bell;
use cladefs_core::open_cell::OpenCell;
use cladefs_core::{Errno, ExtentId};
use std::collections::HashMap;
#[cfg(target_os = "linux")]
use std::os::fd::{AsRawFd, BorrowedFd};
use std::sync::{Arc, Mutex, mpsc};

/// A change to a window, its range in bytes from the window's start, whole host pages.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WindowEntry {
    /// `len` bytes of extent `extent` of the stream's cell, from its byte `offset`: its parts
    /// placed and mapped, shared, read-only until the guest stores to a page, which the VM
    /// process's kernel copies.
    Extent { at: u64, len: u64, extent: ExtentId, offset: u64 },
    /// Anonymous memory of the VM process's, zeros.
    Zeros { at: u64, len: u64 },
    /// Nothing: the guest's access faults.
    Unmap { at: u64, len: u64 },
}

impl WindowEntry {
    /// Where in the window it is, and how long.
    pub fn range(&self) -> (u64, u64) {
        match *self {
            Self::Extent { at, len, .. } | Self::Zeros { at, len } | Self::Unmap { at, len } => {
                (at, len)
            }
        }
    }
}

/// A change to a VM's window, waiting for its memory backend, which answers it.
pub(super) struct Request {
    /// The extent device's ID, which its window's pmem device has too.
    pub device: String,
    /// The cell the device serves, whose extents the change names.
    pub cell: Arc<OpenCell>,
    pub change: Change,
    pub answer: tokio::sync::oneshot::Sender<Result<(), Errno>>,
}

/// What a request changes.
pub(super) enum Change {
    /// Maps its entries, in order ([`Window::map`]).
    Map(Vec<WindowEntry>),
    /// Maps the extents a restored window's record names ([`Window::restore`]).
    Restore,
    /// Installs the pages its window maps at `at`, `len` bytes, ahead of the guest's touches
    /// ([`Window::prefault`]).
    Prefault { at: u64, len: u64 },
    /// Serves its window as its cell's block device, from then on ([`Window::disk`]).
    Disk,
    /// Commits its disk ([`Window::commit`]).
    Commit,
    /// Discards its disk's `len` bytes at `at` ([`Window::discard`]).
    Discard { at: u64, len: u64 },
}

/// A VM's windows, as its extent devices' streams change them: its memory backend, reached.
#[derive(Clone)]
pub struct Window {
    /// Each window's length, by its extent device's ID: its pmem region's size.
    lens: Arc<HashMap<String, u64>>,
    requests: mpsc::Sender<Request>,
    /// What its memory backend's fault thread waits on with its faults, rung as a request comes.
    bell: Arc<Bell>,
}

impl Window {
    pub(super) fn new(
        lens: HashMap<String, u64>,
        requests: mpsc::Sender<Request>,
        bell: Arc<Bell>,
    ) -> Self {
        Self { lens: Arc::new(lens), requests, bell }
    }

    /// The length of extent device `device`'s window, in bytes, whole host pages: none if the VM
    /// has no window of its.
    pub fn len(&self, device: &str) -> Option<u64> {
        self.lens.get(device).copied()
    }

    /// Changes the window of extent device `device`, which serves `cell`, as `entries` say, in
    /// order: answered once the VM process has applied it. One VM's changes are applied one at a
    /// time, in the order they are asked, so that a guest's overlapping requests land in its own
    /// order. `ENOENT` if the VM has no window of `device`'s, `EINVAL` for an entry of no whole
    /// pages or past it, `EIO` if its memory backend is gone or fails it.
    /// `ENOMEM` if the VM's windows would map more than their budget (board 14703).
    pub async fn map(
        &self,
        device: &str,
        cell: Arc<OpenCell>,
        entries: Vec<WindowEntry>,
    ) -> Result<(), Errno> {
        self.ask(device, cell, Change::Map(entries)).await
    }

    /// Maps what the window of extent device `device`, restored, maps of the extents of `cell`,
    /// the cell the device serves, the restored VM's (a fork of the one its record's extents are
    /// of): what the persist it was restored from recorded (board 14696). What its stream asks as
    /// it starts, before the guest runs. Nothing if the window maps none, or wasn't restored.
    pub async fn restore(&self, device: &str, cell: Arc<OpenCell>) -> Result<(), Errno> {
        self.ask(device, cell, Change::Restore).await
    }

    /// Has the pages extent device `device`'s window maps from `at`, `len` bytes, installed ahead
    /// of the guest's touches, which then fault on nothing: its `MAP_PREFAULT`. Asked, not waited
    /// for, as a hint is.
    pub fn prefault(&self, device: &str, cell: Arc<OpenCell>, at: u64, len: u64) {
        let (answer, _) = tokio::sync::oneshot::channel();
        let change = Change::Prefault { at, len };
        let request = Request { device: device.to_owned(), cell, change, answer };
        // Its memory backend gone, none is installed, as none is needed.
        if self.requests.send(request).is_ok() {
            self.bell.ring();
        }
    }

    /// cladefs board 14870: serves the window of extent device `device` as the block device of
    /// `cell`, the cell the device serves, byte for byte, from then on: its image's nodes mapped as
    /// the guest touches them, the image made the window's length if new, of zeros. What its
    /// stream asks before any of its guest's requests; asked again, nothing. `EBUSY` if the window
    /// is another cell's, or maps extents; `EINVAL` if the image is of another length than the
    /// window.
    pub async fn disk(&self, device: &str, cell: Arc<OpenCell>) -> Result<(), Errno> {
        self.ask(device, cell, Change::Disk).await
    }

    /// Commits the disk of extent device `device`, serving `cell` ([`Window::disk`]): what its
    /// guest wrote in its window since the last, written into its image, which is committed.
    /// `EINVAL` if the window is no disk.
    pub async fn commit(&self, device: &str, cell: Arc<OpenCell>) -> Result<(), Errno> {
        self.ask(device, cell, Change::Commit).await
    }

    /// Discards `len` bytes at `at` of the disk of extent device `device`, serving `cell`, whole
    /// pages: they read zeros from then on, in the window and in the image, once committed.
    /// `EINVAL` if the window is no disk, or the range not whole pages of it.
    pub async fn discard(
        &self,
        device: &str,
        cell: Arc<OpenCell>,
        at: u64,
        len: u64,
    ) -> Result<(), Errno> {
        self.ask(device, cell, Change::Discard { at, len }).await
    }

    /// Asks its memory backend for `change` of extent device `device`'s window, and waits for its
    /// answer.
    async fn ask(&self, device: &str, cell: Arc<OpenCell>, change: Change) -> Result<(), Errno> {
        let (answer, answered) = tokio::sync::oneshot::channel();
        let request = Request { device: device.to_owned(), cell, change, answer };
        self.requests.send(request).map_err(|_| Errno::EIO)?;
        self.bell.ring();
        answered.await.unwrap_or(Err(Errno::EIO))
    }
}

/// A tenant's VMs' windows, by VM process.
#[derive(Default)]
pub struct Windows(Mutex<HashMap<u64, Window>>);

impl Windows {
    /// The windows of the VM process whose pidfd is `pidfd`, if its memory backend serves it.
    #[cfg(target_os = "linux")]
    pub fn of(&self, pidfd: BorrowedFd<'_>) -> std::io::Result<Option<Window>> {
        let identity = identity(pidfd)?;
        Ok(self.0.lock().unwrap().get(&identity).cloned())
    }

    /// Registers `window` as the windows of the VM process `identity` names, until the returned
    /// registration is dropped: none if that VM process has windows already, connected to a
    /// second memory backend, which serves none of its.
    pub(super) fn register(self: &Arc<Self>, identity: u64, window: Window) -> Option<Registered> {
        match self.0.lock().unwrap().entry(identity) {
            std::collections::hash_map::Entry::Occupied(_) => None,
            std::collections::hash_map::Entry::Vacant(vacant) => {
                vacant.insert(window);
                Some(Registered { windows: self.clone(), identity })
            }
        }
    }
}

/// A VM process's windows, registered until this is dropped, as its memory backend ends.
pub(super) struct Registered {
    windows: Arc<Windows>,
    identity: u64,
}

impl Drop for Registered {
    fn drop(&mut self) {
        self.windows.0.lock().unwrap().remove(&self.identity);
    }
}

/// `PIDFS_MAGIC` (`include/uapi/linux/magic.h`).
#[cfg(target_os = "linux")]
const PIDFS_MAGIC: libc::c_long = 0x5049_4446;

/// What names the process `pidfd` is a pidfd of, among all processes ever: its inode, of pidfs
/// (Linux 6.9 and later), which numbers each process's anew. Refused for a pidfd of an older
/// kernel's, whose pidfds share one inode.
#[cfg(target_os = "linux")]
pub(super) fn identity(pidfd: BorrowedFd<'_>) -> std::io::Result<u64> {
    // SAFETY: Fills `fs` from the descriptor's filesystem, which the call outlives.
    let mut fs: libc::statfs = unsafe { std::mem::zeroed() };
    // SAFETY: Fills `fs`, which outlives the call, from the descriptor's filesystem.
    if unsafe { libc::fstatfs(pidfd.as_raw_fd(), &mut fs) } < 0 {
        return Err(std::io::Error::last_os_error());
    }
    if fs.f_type as libc::c_long != PIDFS_MAGIC {
        return Err(std::io::Error::other(format!(
            "a pidfd not of pidfs (filesystem {:#x}): a kernel before 6.9's",
            fs.f_type
        )));
    }
    // SAFETY: Fills `stat`, which outlives the call, from the descriptor.
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: Fills `stat`, which outlives the call, from the descriptor.
    if unsafe { libc::fstat(pidfd.as_raw_fd(), &mut stat) } < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(stat.st_ino)
}
