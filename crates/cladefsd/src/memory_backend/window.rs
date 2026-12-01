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
//! it. On Linux 6.9 and later the VM process is named by its pidfd's inode (`pidfs`), which no
//! other process ever has; on Linux 6.5–6.8 (where pidfds live on `anon_inodefs` and share one
//! inode) it is named by `(pid, starttime)` from procfs verified against the live pidfd, and
//! backed by the registered pidfd in [`Windows`] so PID reuse can never match another process.

use super::handler::Bell;
use crate::stats::Report;
use cladefs_core::open_cell::{OpenCell, WindowMapping};
use cladefs_core::{Errno, ExtentId};
use std::collections::HashMap;
#[cfg(target_os = "linux")]
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};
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
    pub answer: tokio::sync::oneshot::Sender<Result<u64, Errno>>,
}

/// What a request changes.
pub(super) enum Change {
    /// Maps its entries, in order ([`Window::map`]).
    Map(Vec<WindowEntry>),
    /// Maps its entries unbudgeted in restore chunks ([`Window::restore_entries`]).
    RestoreEntries(Vec<WindowEntry>),
    /// Maps the extents a restored window's record names ([`Window::restore`]).
    Restore,
    /// Attaches the extent connection's stats report to this window ([`Window::attach_report`]).
    #[cfg_attr(not(target_os = "linux"), allow(dead_code, reason = "pmem windows are Linux-only"))]
    AttachReport(Arc<Report>),
    /// Scans the window's private pages and pushes fresh stats into its attached report
    /// ([`Window::refresh_stats`]).
    RefreshStats,
    /// Captures the window's mappings (refusing private/image pages with `EBUSY`) and optionally
    /// unmaps the window and drops all extent placements ([`Window::snapshot`]).
    Snapshot {
        release: bool,
        mappings: tokio::sync::oneshot::Sender<Result<Vec<WindowMapping>, Errno>>,
    },
    /// Resets the window to unmapped (`Entry::None`) and clears pending restore entries
    /// ([`Window::reset`]).
    Reset,
    /// Serves its window as its cell's block device, from then on ([`Window::disk`]).
    Disk,
    /// Grows its attached disk to `new_size` bytes ([`Window::resize_disk`]).
    ResizeDisk { new_size: u64 },
    /// Commits its disk ([`Window::commit`] or [`Window::commit_dirty`]).
    Commit { runs: Option<Vec<std::ops::Range<u64>>> },
    /// Discards its disk's `len` bytes at `at` ([`Window::discard`]).
    Discard { at: u64, len: u64 },
    /// Detaches its disk, remapping the window to `Entry::None` and dropping its `OpenCell` and
    /// `BlockDevice` handles so the cell can be closed or handed over ([`Window::detach_disk`]).
    DetachDisk,
}

/// Maximum queued fire-and-forget prefault hints per VM ([`Window::prefault`], board 15132).
/// Excess hints are dropped when full so a prefault flood stays bounded in memory and cannot
/// starve synchronous window requests or `Persist`.
pub(super) const MAX_PREFAULT_HINTS: usize = 64;

/// A fire-and-forget prefault hint queued by [`Window::prefault`].
pub(super) struct PrefaultHint {
    pub(super) device: String,
    pub(super) at: u64,
    pub(super) len: u64,
}

/// Bounded FIFO queue of fire-and-forget prefault hints shared between [`Window`] and `Vm`.
pub(super) type PrefaultQueue = Arc<Mutex<std::collections::VecDeque<PrefaultHint>>>;

/// A VM's windows, as its extent devices' streams change them: its memory backend, reached.
#[derive(Clone)]
pub struct Window {
    /// Each window's length, by its extent device's ID: its pmem region's size.
    lens: Arc<HashMap<String, u64>>,
    requests: mpsc::Sender<Request>,
    /// Bounded low-priority queue for fire-and-forget `prefault` hints (board 15132).
    prefaults: PrefaultQueue,
    /// What its memory backend's fault thread waits on with its faults, rung as a request comes.
    bell: Arc<Bell>,
}

impl Window {
    pub(super) fn new(
        lens: HashMap<String, u64>,
        requests: mpsc::Sender<Request>,
        prefaults: PrefaultQueue,
        bell: Arc<Bell>,
    ) -> Self {
        Self { lens: Arc::new(lens), requests, prefaults, bell }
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

    /// Maps `entries` over `device`'s window unbudgeted in restore chunks (board 15204: migration
    /// restore or abort reopen).
    pub async fn restore_entries(
        &self,
        device: &str,
        cell: Arc<OpenCell>,
        entries: Vec<WindowEntry>,
    ) -> Result<(), Errno> {
        self.ask(device, cell, Change::RestoreEntries(entries)).await
    }

    /// Attaches the extent connection's stats `report` to `device`'s window so `cladefsctl stats`
    /// and `/metrics` report the window's live mappings, host VMA count, budget, and stage ops.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code, reason = "pmem windows are Linux-only"))]
    pub(crate) async fn attach_report(
        &self,
        device: &str,
        cell: Arc<OpenCell>,
        report: Arc<Report>,
    ) -> Result<(), Errno> {
        self.ask(device, cell, Change::AttachReport(report)).await
    }

    /// Scans `device`'s window for private pages and publishes updated counts to its attached
    /// report (called on `Request::Stats`, review 268 finding 1482).
    pub async fn refresh_stats(&self, device: &str, cell: Arc<OpenCell>) -> Result<(), Errno> {
        self.ask(device, cell, Change::RefreshStats).await
    }

    /// Captures `device`'s window mappings for live migration (`EBUSY` if private or persisted
    /// image pages exist in the window) and, if `release`, synchronously unmaps the window and
    /// drops every extent placement before returning (board 15204).
    pub async fn snapshot(
        &self,
        device: &str,
        cell: Arc<OpenCell>,
        release: bool,
    ) -> Result<Vec<WindowMapping>, Errno> {
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.ask(device, cell, Change::Snapshot { release, mappings: tx }).await?;
        rx.await.unwrap_or(Err(Errno::EIO))
    }

    /// Resets `device`'s window to unmapped (`Entry::None`) and clears any pending record ranges
    /// (board 15204: `GUEST_STREAM_NO_RESTORE` before installing migration mappings).
    pub async fn reset(&self, device: &str, cell: Arc<OpenCell>) -> Result<(), Errno> {
        self.ask(device, cell, Change::Reset).await
    }

    /// Has the pages extent device `device`'s window maps from `at`, `len` bytes, installed ahead
    /// of the guest's touches, which then fault on nothing: its `MAP_PREFAULT`. Asked, not waited
    /// for, as a hint is; bounded to [`MAX_PREFAULT_HINTS`] queued hints so floods drop excess
    /// hints without growing memory or starving higher-priority backend events (board 15132).
    pub fn prefault(&self, device: &str, _cell: Arc<OpenCell>, at: u64, len: u64) {
        let queued = {
            let mut queue = self.prefaults.lock().unwrap();
            if queue.len() < MAX_PREFAULT_HINTS {
                queue.push_back(PrefaultHint { device: device.to_owned(), at, len });
                true
            } else {
                false
            }
        };
        if queued {
            self.bell.ring();
        }
    }

    /// cladefs board 14870: serves the window of extent device `device` as the block device of
    /// `cell`, the cell the device serves, byte for byte, from then on: its image's nodes mapped as
    /// the guest touches them, the image sized to `min(cell.capacity, window_len)` if new, of
    /// zeros, returning the attached disk size in bytes. What its stream asks before any of its
    /// guest's requests; asked again, returns the attached size. `EBUSY` if the window is another
    /// cell's, or maps extents; `EINVAL` if the image is past the window or not whole pages.
    pub async fn disk(&self, device: &str, cell: Arc<OpenCell>) -> Result<u64, Errno> {
        self.ask_u64(device, cell, Change::Disk).await
    }

    /// Grows the attached disk of extent device `device`, serving `cell`, to `new_size` bytes
    /// (whole host pages, `<= window_len`), committing the new size and exposing the grown tail in
    /// the VM's window. `EINVAL` if not a disk, unaligned, or past the window; `ENOTSUP` if
    /// shrinking.
    pub async fn resize_disk(
        &self,
        device: &str,
        cell: Arc<OpenCell>,
        new_size: u64,
    ) -> Result<(), Errno> {
        self.ask(device, cell, Change::ResizeDisk { new_size }).await
    }

    /// Commits the disk of extent device `device`, serving `cell` ([`Window::disk`]): what its
    /// guest wrote in its window since the last, written into its image, which is committed.
    /// `EINVAL` if the window is no disk.
    pub async fn commit(&self, device: &str, cell: Arc<OpenCell>) -> Result<(), Errno> {
        self.ask(device, cell, Change::Commit { runs: None }).await
    }

    /// Commits the disk of extent device `device`, serving `cell`, persisting the guest-reported
    /// dirty byte ranges `runs` (and any pending discards).
    pub async fn commit_dirty(
        &self,
        device: &str,
        cell: Arc<OpenCell>,
        runs: Vec<std::ops::Range<u64>>,
    ) -> Result<(), Errno> {
        self.ask(device, cell, Change::Commit { runs: Some(runs) }).await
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

    /// Detaches the attached disk of extent device `device` (serving `cell`), remapping the pmem
    /// region to `Entry::None` and dropping the backend's `OpenCell`/`BlockDevice`/`Placed`
    /// handles so the cell can close cleanly on `release_cell` or connection teardown. Idempotent
    /// if already detached.
    pub async fn detach_disk(&self, device: &str, cell: Arc<OpenCell>) -> Result<(), Errno> {
        self.ask(device, cell, Change::DetachDisk).await
    }

    /// Asks its memory backend for `change` of extent device `device`'s window, and waits for its
    /// answer.
    async fn ask(&self, device: &str, cell: Arc<OpenCell>, change: Change) -> Result<(), Errno> {
        self.ask_u64(device, cell, change).await.map(|_| ())
    }

    /// Asks its memory backend for `change` of extent device `device`'s window, and returns its
    /// numeric answer.
    async fn ask_u64(
        &self,
        device: &str,
        cell: Arc<OpenCell>,
        change: Change,
    ) -> Result<u64, Errno> {
        let (answer, answered) = tokio::sync::oneshot::channel();
        let request = Request { device: device.to_owned(), cell, change, answer };
        self.requests.send(request).map_err(|_| Errno::EIO)?;
        self.bell.ring();
        answered.await.unwrap_or(Err(Errno::EIO))
    }
}

/// What names a VM process among all processes ever.
///
/// On Linux 6.9 and later (`pidfs`), a pidfd's inode number is unique across all processes ever.
/// On Linux 6.5–6.8 (where pidfds live on `anon_inodefs` and share one inode), the process is
/// identified by its PID (from `/proc/self/fdinfo/<pidfd>`) and boot-relative start time (field 22
/// of `/proc/<pid>/stat`), verified against the live pidfd (`pidfd_send_signal(0)`), and paired in
/// [`Windows`] with a handle to the registered pidfd so even sub-tick PID reuse is impossible.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum ProcessIdentity {
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    Pidfs(u64),
    #[cfg(target_os = "linux")]
    ProcStart { pid: libc::pid_t, starttime: u64 },
}

/// A VM process's identity for [`Windows::register`]: its map key, plus (on pre-6.9 kernels
/// without `pidfs`) a shared handle to its pidfd so [`Windows`] can re-verify liveness on lookup
/// and collision without consuming an extra file descriptor.
pub(super) struct PeerIdentity {
    key: ProcessIdentity,
    #[cfg(target_os = "linux")]
    pidfd: Option<Arc<OwnedFd>>,
}

struct RegisteredWindow {
    /// Unique per registration so dropping a stale/replaced [`Registered`] never removes a newer
    /// process's window that reused the same key.
    token: u64,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    window: Window,
    #[cfg(target_os = "linux")]
    pidfd: Option<Arc<OwnedFd>>,
}

#[derive(Default)]
struct Table {
    next_token: u64,
    entries: HashMap<ProcessIdentity, RegisteredWindow>,
}

/// A tenant's VMs' windows, by VM process.
#[derive(Default)]
pub struct Windows(Mutex<Table>);

impl Windows {
    /// The windows of the VM process whose pidfd is `pidfd`, if its memory backend serves it.
    #[cfg(target_os = "linux")]
    pub fn of(&self, pidfd: BorrowedFd<'_>) -> std::io::Result<Option<Window>> {
        self.of_with(pidfd, identity)
    }

    #[cfg(target_os = "linux")]
    fn of_with(
        &self,
        pidfd: BorrowedFd<'_>,
        resolve: impl FnOnce(BorrowedFd<'_>) -> std::io::Result<ProcessIdentity>,
    ) -> std::io::Result<Option<Window>> {
        let key = match resolve(pidfd) {
            Ok(key) => key,
            // A reaped process on a pre-6.9 kernel has no live windows (matches `pidfs` returning
            // `Ok(None)` once its memory backend has unregistered).
            Err(err) if err.raw_os_error() == Some(libc::ESRCH) => return Ok(None),
            Err(err) => return Err(err),
        };
        self.of_key(key, pidfd)
    }

    #[cfg(target_os = "linux")]
    fn of_key(
        &self,
        key: ProcessIdentity,
        pidfd: BorrowedFd<'_>,
    ) -> std::io::Result<Option<Window>> {
        let table = self.0.lock().unwrap();
        let Some(entry) = table.entries.get(&key) else {
            return Ok(None);
        };
        if let Some(registered_pidfd) = entry.pidfd.as_deref() {
            // Both pidfds held `pid` before this point (`register` and `identity`); verifying both
            // are still live now proves they held `pid` simultaneously and therefore name the exact
            // same process (closing even the sub-tick `starttime` PID-reuse window).
            if !pidfd_live(registered_pidfd.as_fd())? || !pidfd_live(pidfd)? {
                return Ok(None);
            }
        }
        Ok(Some(entry.window.clone()))
    }

    /// Registers `window` as the windows of the VM process `identity` names, until the returned
    /// registration is dropped: `Ok(None)` if that VM process has windows already (connected to a
    /// second memory backend, which serves none of its), or `Err` if probing an incumbent
    /// non-`pidfs` pidfd fails unexpectedly (preserving the existing registration).
    pub(super) fn register(
        self: &Arc<Self>,
        identity: PeerIdentity,
        window: Window,
    ) -> std::io::Result<Option<Registered>> {
        let mut table = self.0.lock().unwrap();
        let Table { next_token, entries } = &mut *table;
        match entries.entry(identity.key) {
            #[cfg(target_os = "linux")]
            std::collections::hash_map::Entry::Occupied(mut occupied) => {
                if let Some(existing_pidfd) = occupied.get().pidfd.as_deref() {
                    // On pre-6.9 kernels (`ProcStart`), re-verify the incumbent pidfd: if that
                    // process has already been reaped (`Ok(false)`), this is a new process that
                    // reused `(pid, starttime)` before the old backend finished tearing down.
                    // Unexpected probe errors (e.g. `EPERM`) propagate without disturbing the
                    // existing registration rather than masquerading as a duplicate backend.
                    if !pidfd_live(existing_pidfd.as_fd())? {
                        let token = *next_token;
                        *next_token = next_token.wrapping_add(1);
                        occupied.insert(RegisteredWindow { token, window, pidfd: identity.pidfd });
                        return Ok(Some(Registered {
                            windows: self.clone(),
                            key: identity.key,
                            token,
                        }));
                    }
                }
                Ok(None)
            }
            #[cfg(not(target_os = "linux"))]
            std::collections::hash_map::Entry::Occupied(_) => Ok(None),
            std::collections::hash_map::Entry::Vacant(vacant) => {
                let token = *next_token;
                *next_token = next_token.wrapping_add(1);
                vacant.insert(RegisteredWindow {
                    token,
                    window,
                    #[cfg(target_os = "linux")]
                    pidfd: identity.pidfd,
                });
                Ok(Some(Registered { windows: self.clone(), key: identity.key, token }))
            }
        }
    }
}

/// A VM process's windows, registered until this is dropped, as its memory backend ends.
pub(super) struct Registered {
    windows: Arc<Windows>,
    key: ProcessIdentity,
    token: u64,
}

impl Drop for Registered {
    fn drop(&mut self) {
        let mut table = self.windows.0.lock().unwrap();
        if let std::collections::hash_map::Entry::Occupied(occupied) = table.entries.entry(self.key)
            && occupied.get().token == self.token
        {
            occupied.remove();
        }
    }
}

/// `PIDFS_MAGIC` (`include/uapi/linux/magic.h`, Linux 6.9 and later).
#[cfg(target_os = "linux")]
const PIDFS_MAGIC: libc::c_long = 0x5049_4446;

/// `ANON_INODE_FS_MAGIC` (`include/uapi/linux/magic.h`, pidfds on Linux before 6.9).
#[cfg(target_os = "linux")]
const ANON_INODE_FS_MAGIC: libc::c_long = 0x0904_1934;

/// Whether the process `pidfd` names is still alive (or a zombie, still holding its PID).
///
/// Returns `Ok(true)` if `pidfd_send_signal(pidfd, 0)` succeeds, `Ok(false)` if the process has
/// exited and been reaped (`ESRCH`), and `Err` otherwise (e.g. `EBADF` if `pidfd` is not a pidfd).
#[cfg(target_os = "linux")]
fn pidfd_live(pidfd: BorrowedFd<'_>) -> std::io::Result<bool> {
    // SAFETY: `pidfd_send_signal` with signal 0 sends nothing; it validates that `pidfd` is a
    // pidfd and checks whether its target process still exists.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_pidfd_send_signal,
            pidfd.as_raw_fd(),
            0 as libc::c_int,
            std::ptr::null::<libc::siginfo_t>(),
            0 as libc::c_uint,
        )
    };
    if rc == 0 {
        return Ok(true);
    }
    let err = std::io::Error::last_os_error();
    if err.raw_os_error() == Some(libc::ESRCH) {
        return Ok(false);
    }
    Err(err)
}

/// Parses the `Pid:` field of `/proc/self/fdinfo/<pidfd>`.
#[cfg(target_os = "linux")]
#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
fn parse_fdinfo_pid(fdinfo: &str) -> std::io::Result<libc::pid_t> {
    let raw = fdinfo
        .lines()
        .find_map(|line| line.strip_prefix("Pid:"))
        .ok_or_else(|| std::io::Error::other("pidfd fdinfo has no Pid field"))?
        .trim();
    raw.parse::<libc::pid_t>()
        .map_err(|err| std::io::Error::other(format!("pidfd fdinfo Pid `{raw}`: {err}")))
}

/// Parses field 22 (`starttime`, in clock ticks since boot) of `/proc/<pid>/stat` from raw bytes,
/// verifying that field 1 matches `expected_pid`.
///
/// Linux emits field 2 (`comm`) as raw bytes inside `(...)`, which may contain non-UTF-8 bytes,
/// spaces, newlines, or parentheses. Fields 1 and 3..52 are pure ASCII and never contain `')'`, so
/// splitting on the last `b')'` skips `comm` without requiring it to be valid UTF-8.
#[cfg(target_os = "linux")]
#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
fn parse_proc_stat_starttime(stat: &[u8], expected_pid: libc::pid_t) -> std::io::Result<u64> {
    let close = stat
        .iter()
        .rposition(|&b| b == b')')
        .ok_or_else(|| std::io::Error::other("/proc/<pid>/stat missing ')' after comm"))?;
    let (before_comm, after_close) = stat
        .split_at_checked(close)
        .ok_or_else(|| std::io::Error::other("/proc/<pid>/stat split after comm"))?;
    let (_, after_comm) = after_close
        .split_first()
        .ok_or_else(|| std::io::Error::other("/proc/<pid>/stat missing ')' after comm"))?;
    // Field 1 (`pid`) precedes the first `b" ("` before `comm`.
    let open = before_comm
        .windows(2)
        .position(|pair| pair == b" (")
        .ok_or_else(|| std::io::Error::other("/proc/<pid>/stat missing ' (' before comm"))?;
    let (pid_bytes, _) = before_comm
        .split_at_checked(open)
        .ok_or_else(|| std::io::Error::other("/proc/<pid>/stat split before comm"))?;
    let pid_str = std::str::from_utf8(pid_bytes)
        .map_err(|err| std::io::Error::other(format!("/proc/<pid>/stat pid utf-8: {err}")))?
        .trim();
    let pid = pid_str
        .parse::<libc::pid_t>()
        .map_err(|err| std::io::Error::other(format!("/proc/<pid>/stat pid `{pid_str}`: {err}")))?;
    if pid != expected_pid {
        return Err(std::io::Error::other(format!("/proc/{expected_pid}/stat reported pid {pid}")));
    }
    let after_str = std::str::from_utf8(after_comm)
        .map_err(|err| std::io::Error::other(format!("/proc/<pid>/stat tail utf-8: {err}")))?;
    // Field 3 (`state`) is index 0 after `')'`, so field 22 (`starttime`) is index 19.
    let raw = after_str
        .split_ascii_whitespace()
        .nth(19)
        .ok_or_else(|| std::io::Error::other("/proc/<pid>/stat missing field 22 (starttime)"))?;
    raw.parse::<u64>()
        .map_err(|err| std::io::Error::other(format!("/proc/<pid>/stat starttime `{raw}`: {err}")))
}

/// Identifies a `pidfs` pidfd (Linux 6.9+) by its unique inode number.
#[cfg(target_os = "linux")]
fn pidfs_identity(pidfd: BorrowedFd<'_>) -> std::io::Result<ProcessIdentity> {
    // SAFETY: Fills `stat`, which outlives the call, from the descriptor.
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: Fills `stat`, which outlives the call, from the descriptor.
    if unsafe { libc::fstat(pidfd.as_raw_fd(), &mut stat) } < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(ProcessIdentity::Pidfs(stat.st_ino))
}

/// Identifies a non-`pidfs` pidfd (pre-6.9 kernels with `SO_PEERPIDFD`, where pidfds live on
/// `anon_inodefs` and share one inode): reads its PID from `/proc/self/fdinfo/<pidfd>` and its
/// boot-relative start time from `/proc/<pid>/stat`, verifying `pidfd` is still live
/// (`pidfd_send_signal(0)`) both before and after so non-pidfds are rejected (`EBADF`) and
/// `/proc/<pid>/stat` cannot belong to a different process that recycled the PID.
#[cfg(target_os = "linux")]
fn legacy_identity(pidfd: BorrowedFd<'_>) -> std::io::Result<ProcessIdentity> {
    if !pidfd_live(pidfd)? {
        return Err(std::io::Error::from_raw_os_error(libc::ESRCH));
    }
    let fdinfo = std::fs::read_to_string(format!("/proc/self/fdinfo/{}", pidfd.as_raw_fd()))?;
    let pid = parse_fdinfo_pid(&fdinfo)?;
    if pid <= 0 {
        if !pidfd_live(pidfd)? {
            return Err(std::io::Error::from_raw_os_error(libc::ESRCH));
        }
        return Err(std::io::Error::other(format!(
            "pidfd has non-positive Pid {pid} in fdinfo (outside this PID namespace)"
        )));
    }
    let stat = match std::fs::read(format!("/proc/{pid}/stat")) {
        Ok(stat) => stat,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            if !pidfd_live(pidfd)? {
                return Err(std::io::Error::from_raw_os_error(libc::ESRCH));
            }
            return Err(err);
        }
        Err(err) => return Err(err),
    };
    let starttime = parse_proc_stat_starttime(&stat, pid)?;
    // Re-verify `pidfd` is still live AFTER reading `/proc/<pid>/stat`: since `pidfd` held `pid`
    // before the read and is still un-reaped after it, `pid` could not have been recycled during
    // the read.
    if !pidfd_live(pidfd)? {
        return Err(std::io::Error::from_raw_os_error(libc::ESRCH));
    }
    Ok(ProcessIdentity::ProcStart { pid, starttime })
}

/// What names the process `pidfd` is a pidfd of, among all processes ever.
///
/// Uses `pidfs`'s per-process inode on Linux 6.9+ (`PIDFS_MAGIC`), and falls back to
/// `(pid, starttime)` verified against the live pidfd on Linux 6.5–6.8 (`ANON_INODE_FS_MAGIC`).
#[cfg(target_os = "linux")]
pub(super) fn identity(pidfd: BorrowedFd<'_>) -> std::io::Result<ProcessIdentity> {
    // SAFETY: Fills `fs` from the descriptor's filesystem, which the call outlives.
    let mut fs: libc::statfs = unsafe { std::mem::zeroed() };
    // SAFETY: Fills `fs`, which outlives the call, from the descriptor's filesystem.
    if unsafe { libc::fstatfs(pidfd.as_raw_fd(), &mut fs) } < 0 {
        return Err(std::io::Error::last_os_error());
    }
    match fs.f_type as libc::c_long {
        PIDFS_MAGIC => pidfs_identity(pidfd),
        ANON_INODE_FS_MAGIC => legacy_identity(pidfd),
        other => {
            Err(std::io::Error::other(format!("descriptor is not a pidfd (filesystem {other:#x})")))
        }
    }
}

/// Builds a [`PeerIdentity`] for [`Windows::register`] from a peer's owned pidfd.
#[cfg(target_os = "linux")]
pub(super) fn peer_identity(pidfd: &Arc<OwnedFd>) -> std::io::Result<PeerIdentity> {
    let key = identity(pidfd.as_fd())?;
    let held = match key {
        ProcessIdentity::Pidfs(_) => None,
        ProcessIdentity::ProcStart { .. } => Some(pidfd.clone()),
    };
    Ok(PeerIdentity { key, pidfd: held })
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use std::os::fd::FromRawFd;
    use std::process::{Command, Stdio};

    fn pidfd_open(pid: libc::pid_t) -> OwnedFd {
        // SAFETY: Opens a pidfd for `pid`; owned below if non-negative.
        let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0 as libc::c_uint) };
        assert!(fd >= 0, "pidfd_open({pid}): {}", std::io::Error::last_os_error());
        // SAFETY: Fresh descriptor returned by `pidfd_open`.
        unsafe { OwnedFd::from_raw_fd(fd as libc::c_int) }
    }

    fn make_window(tag: &str, len: u64) -> Window {
        let (tx, _rx) = mpsc::channel();
        let prefaults = Arc::default();
        let bell = Arc::new(Bell::new().expect("bell pipe"));
        Window::new(HashMap::from([(tag.to_owned(), len)]), tx, prefaults, bell)
    }

    #[test]
    fn parse_fdinfo_pid_handles_valid_and_malformed_inputs() {
        assert_eq!(
            parse_fdinfo_pid("pos:\t0\nflags:\t02004002\nPid:\t4219\nNSpid:\t4219\n").unwrap(),
            4219
        );
        assert_eq!(parse_fdinfo_pid("Pid:\t-1\n").unwrap(), -1);
        assert_eq!(parse_fdinfo_pid("Pid: 0\n").unwrap(), 0);
        assert!(parse_fdinfo_pid("pos:\t0\nNSpid:\t4219\n").is_err());
        assert!(parse_fdinfo_pid("Pid:\tnot-a-pid\n").is_err());
    }

    #[test]
    fn parse_proc_stat_starttime_handles_tricky_comm_and_malformed_inputs() {
        // Fields 3..22 after `)`: state + 18 fields + starttime (field 22 = index 19).
        let tail = "S 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 987654321 999";
        let normal = format!("1234 (firecracker) {tail}\n");
        assert_eq!(parse_proc_stat_starttime(normal.as_bytes(), 1234).unwrap(), 987_654_321);

        // `comm` containing spaces, nested parens, `" ("`, and a newline.
        let weird_comm = format!("42 (a (weird)\n (proc) ) name) {tail}\n");
        assert_eq!(parse_proc_stat_starttime(weird_comm.as_bytes(), 42).unwrap(), 987_654_321);

        // `comm` containing raw non-UTF-8 bytes (legal Linux task name via PR_SET_NAME / argv[0]).
        let mut non_utf8_comm = b"77 (vm\xff\xfe(a)\n\x80) ".to_vec();
        non_utf8_comm.extend_from_slice(tail.as_bytes());
        non_utf8_comm.push(b'\n');
        assert_eq!(parse_proc_stat_starttime(&non_utf8_comm, 77).unwrap(), 987_654_321);

        // Mismatched PID.
        assert!(parse_proc_stat_starttime(normal.as_bytes(), 1235).is_err());
        // Missing `)` or ` (`.
        assert!(parse_proc_stat_starttime(b"1234 (unterminated S 1 2", 1234).is_err());
        assert!(parse_proc_stat_starttime(b"1234 no-open) S 1 2", 1234).is_err());
        // Too few fields (only 19 fields after `)`, missing index 19 / field 22).
        let short = b"1234 (fc) S 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18";
        assert!(parse_proc_stat_starttime(short, 1234).is_err());
        // Non-numeric starttime.
        let bad_time = b"1234 (fc) S 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 oops";
        assert!(parse_proc_stat_starttime(bad_time, 1234).is_err());
        // Non-UTF-8 in the numeric tail is still rejected.
        let bad_tail = b"1234 (fc) S \xff 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 987";
        assert!(parse_proc_stat_starttime(bad_tail, 1234).is_err());
    }

    #[test]
    fn identity_works_for_host_kernel_and_rejects_non_pidfds() {
        let self_pid = std::process::id() as libc::pid_t;
        let fd1 = Arc::new(pidfd_open(self_pid));
        let fd2 = pidfd_open(self_pid);

        let id1 = identity(fd1.as_fd()).expect("self pidfd identity");
        let id2 = identity(fd2.as_fd()).expect("second self pidfd identity");
        assert_eq!(id1, id2);

        // On Linux 6.9+, `identity` uses `pidfs` (`ProcessIdentity::Pidfs`).
        let mut fs: libc::statfs = unsafe { std::mem::zeroed() };
        assert_eq!(unsafe { libc::fstatfs(fd1.as_raw_fd(), &mut fs) }, 0);
        if fs.f_type as libc::c_long == PIDFS_MAGIC {
            assert!(matches!(id1, ProcessIdentity::Pidfs(_)));
        } else if fs.f_type as libc::c_long == ANON_INODE_FS_MAGIC {
            assert!(matches!(id1, ProcessIdentity::ProcStart { pid, .. } if pid == self_pid));
        }

        // Windows registration and lookup via host identity (`pidfs` on 6.9+, `ProcStart` on 6.8).
        let windows = Arc::new(Windows::default());
        let peer_id = peer_identity(&fd1).expect("peer_identity");
        let reg = windows
            .register(peer_id, make_window("extents", 4096))
            .unwrap()
            .expect("first register");
        assert_eq!(windows.of(fd2.as_fd()).unwrap().unwrap().len("extents"), Some(4096));

        // Duplicate registration for the same process is refused with `Ok(None)`.
        let dup_id = peer_identity(&fd1).expect("dup peer_identity");
        assert!(windows.register(dup_id, make_window("extents", 8192)).unwrap().is_none());

        // Different live process gets None.
        let mut child = Command::new("/bin/sleep")
            .arg("60")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn sleep");
        let child_fd = pidfd_open(child.id() as libc::pid_t);
        assert_ne!(identity(child_fd.as_fd()).unwrap(), id1);
        assert!(windows.of(child_fd.as_fd()).unwrap().is_none());
        let _ = child.kill();
        let _ = child.wait();

        drop(reg);
        assert!(windows.of(fd2.as_fd()).unwrap().is_none());

        // Non-pidfd on `anon_inodefs` (eventfd) must be rejected (`EBADF`).
        // SAFETY: `eventfd` creates a new descriptor owned below.
        let efd = unsafe { libc::eventfd(0, libc::EFD_CLOEXEC) };
        assert!(efd >= 0, "eventfd: {}", std::io::Error::last_os_error());
        // SAFETY: Fresh descriptor returned by `eventfd`.
        let efd = unsafe { OwnedFd::from_raw_fd(efd) };
        let err = identity(efd.as_fd()).unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::EBADF), "eventfd error: {err}");
        assert!(windows.of(efd.as_fd()).is_err());

        // Non-pidfd on another filesystem (pipe) must be rejected.
        let mut pipe = [-1; 2];
        // SAFETY: Creates a pipe; both fds owned below.
        assert_eq!(unsafe { libc::pipe(pipe.as_mut_ptr()) }, 0);
        // SAFETY: Fresh descriptors returned by `pipe`.
        let (r, _w) = unsafe { (OwnedFd::from_raw_fd(pipe[0]), OwnedFd::from_raw_fd(pipe[1])) };
        assert!(identity(r.as_fd()).is_err());
        assert!(windows.of(r.as_fd()).is_err());
    }

    #[test]
    fn legacy_non_pidfs_fallback_identifies_processes_and_prevents_pid_reuse() {
        let self_pid = std::process::id() as libc::pid_t;
        let self_fd1 = Arc::new(pidfd_open(self_pid));
        let self_fd2 = pidfd_open(self_pid);

        let key1 = legacy_identity(self_fd1.as_fd()).expect("legacy self identity 1");
        let key2 = legacy_identity(self_fd2.as_fd()).expect("legacy self identity 2");
        assert_eq!(key1, key2);
        let ProcessIdentity::ProcStart { pid, starttime } = key1 else {
            panic!("expected ProcStart, got {key1:?}");
        };
        assert_eq!(pid, self_pid);
        assert!(starttime > 0, "expected non-zero starttime");

        // Matches `/proc/self/stat` directly.
        let self_stat = std::fs::read("/proc/self/stat").unwrap();
        assert_eq!(parse_proc_stat_starttime(&self_stat, self_pid).unwrap(), starttime);

        // Register using the legacy path (explicitly exercising `ProcStart` even on 6.9+ kernels).
        let windows = Arc::new(Windows::default());
        let reg = windows
            .register(
                PeerIdentity { key: key1, pidfd: Some(self_fd1.clone()) },
                make_window("extents", 16384),
            )
            .unwrap()
            .expect("legacy register");
        assert_eq!(
            windows.of_with(self_fd2.as_fd(), legacy_identity).unwrap().unwrap().len("extents"),
            Some(16384)
        );

        // Duplicate registration for the same live process is refused with `Ok(None)`.
        assert!(
            windows
                .register(
                    PeerIdentity { key: key1, pidfd: Some(self_fd1.clone()) },
                    make_window("extents", 32768),
                )
                .unwrap()
                .is_none()
        );

        // PID-reuse case 1: same PID with a different `starttime` never matches.
        let recycled_time =
            ProcessIdentity::ProcStart { pid, starttime: starttime.wrapping_add(1) };
        assert!(windows.of_key(recycled_time, self_fd2.as_fd()).unwrap().is_none());

        drop(reg);
        assert!(windows.of_with(self_fd2.as_fd(), legacy_identity).unwrap().is_none());

        // PID-reuse case 2: child process exits and is reaped while its legacy registration is
        // still in `Windows`. Even if a new live process somehow had the exact same `(pid,
        // starttime)` (sub-tick reuse), lookup MUST reject the stale entry, a new registration
        // MUST replace it, and dropping the old `Registered` MUST NOT evict the new entry.
        let mut child = Command::new("/bin/sleep")
            .arg("60")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn child");
        let child_fd = Arc::new(pidfd_open(child.id() as libc::pid_t));
        let child_key = legacy_identity(child_fd.as_fd()).expect("legacy child identity");
        assert_ne!(child_key, key1);

        let stale_reg = windows
            .register(
                PeerIdentity { key: child_key, pidfd: Some(child_fd.clone()) },
                make_window("old", 4096),
            )
            .unwrap()
            .expect("register child");
        // Verify the exact legacy resolver (`of_with(..., legacy_identity)`) finds the window
        // while the child is alive, then maps `ESRCH` to `Ok(None)` once reaped.
        assert_eq!(
            windows.of_with(child_fd.as_fd(), legacy_identity).unwrap().unwrap().len("old"),
            Some(4096)
        );

        let _ = child.kill();
        let _ = child.wait();

        assert_eq!(
            legacy_identity(child_fd.as_fd()).unwrap_err().raw_os_error(),
            Some(libc::ESRCH)
        );
        assert!(windows.of_with(child_fd.as_fd(), legacy_identity).unwrap().is_none());

        // Lookup with a live pidfd against the same `(pid, starttime)` key MUST return `Ok(None)`
        // because the registered pidfd is reaped.
        assert!(windows.of_key(child_key, self_fd1.as_fd()).unwrap().is_none());

        // Lookup with a reaped pidfd against a live registration also returns `Ok(None)`.
        let live_self = windows
            .register(
                PeerIdentity { key: key1, pidfd: Some(self_fd1.clone()) },
                make_window("self", 4096),
            )
            .unwrap()
            .expect("register self");
        assert!(windows.of_key(key1, child_fd.as_fd()).unwrap().is_none());
        drop(live_self);

        // Registering a new live process on the same key replaces the dead entry, and dropping
        // `stale_reg` leaves the new registration intact.
        let new_reg = windows
            .register(
                PeerIdentity { key: child_key, pidfd: Some(self_fd1.clone()) },
                make_window("new", 8192),
            )
            .unwrap()
            .expect("replace reaped entry");
        drop(stale_reg);
        assert_eq!(
            windows.of_key(child_key, self_fd2.as_fd()).unwrap().unwrap().len("new"),
            Some(8192)
        );
        drop(new_reg);
        assert!(windows.of_key(child_key, self_fd2.as_fd()).unwrap().is_none());

        // `legacy_identity` and `of_with` reject a non-pidfd on `anon_inodefs` (`eventfd` ->
        // `EBADF`).
        // SAFETY: Creates an eventfd; owned below.
        let efd = unsafe { libc::eventfd(0, libc::EFD_CLOEXEC) };
        assert!(efd >= 0);
        // SAFETY: Fresh descriptor returned by `eventfd`.
        let efd = Arc::new(unsafe { OwnedFd::from_raw_fd(efd) });
        assert_eq!(legacy_identity(efd.as_fd()).unwrap_err().raw_os_error(), Some(libc::EBADF));
        assert_eq!(
            windows
                .of_with(efd.as_fd(), legacy_identity)
                .err()
                .expect("eventfd lookup must fail")
                .raw_os_error(),
            Some(libc::EBADF)
        );

        // If probing an incumbent non-pidfs descriptor fails with a non-ESRCH error (e.g. `EPERM`
        // or `EBADF`), `register` propagates the error rather than reporting a duplicate (`Ok(None)`)
        // and preserves the existing registration until dropped.
        let err_key = ProcessIdentity::ProcStart { pid: self_pid, starttime: u64::MAX };
        let incumbent = windows
            .register(
                PeerIdentity { key: err_key, pidfd: Some(efd.clone()) },
                make_window("incumbent", 4096),
            )
            .unwrap()
            .expect("insert incumbent");
        let err = windows
            .register(
                PeerIdentity { key: err_key, pidfd: Some(self_fd1.clone()) },
                make_window("challenger", 8192),
            )
            .err()
            .expect("probe error must propagate");
        assert_eq!(err.raw_os_error(), Some(libc::EBADF));
        // Incumbent was preserved (still fails with the same incumbent probe error).
        let err_again = windows
            .register(
                PeerIdentity { key: err_key, pidfd: Some(self_fd1.clone()) },
                make_window("challenger", 8192),
            )
            .err()
            .expect("incumbent must still be present");
        assert_eq!(err_again.raw_os_error(), Some(libc::EBADF));
        drop(incumbent);
        let replaced = windows
            .register(
                PeerIdentity { key: err_key, pidfd: Some(self_fd1.clone()) },
                make_window("after-drop", 8192),
            )
            .unwrap()
            .expect("register after incumbent dropped");
        drop(replaced);
    }
}
