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

use super::handler::{Bell, ImageSource};
use cladefs_core::Errno;
use cladefs_core::open_cell::OpenCell;
use std::collections::HashMap;
#[cfg(target_os = "linux")]
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};
use std::sync::{Arc, Mutex, mpsc};

/// A change to a VM's window, waiting for its memory backend, which answers it.
pub(super) struct Request {
    /// The extent device's ID, which its window's pmem device has too.
    pub device: String,
    /// The cell the device serves, whose extents the change names.
    pub cell: ImageSource,
    pub change: Change,
    pub answer: tokio::sync::oneshot::Sender<Result<u64, Errno>>,
}

/// One host-page mismatch found by [`Window::verify_disk_dax`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DaxMismatchSample {
    /// Exact byte offset on the block device of the first differing byte on this page.
    pub disk_offset: u64,
    /// Host-page-aligned byte offset on the block device containing `disk_offset`.
    pub page_offset: u64,
    /// Total number of differing bytes inside this host page.
    pub differing_bytes: u32,
    /// Up to 16 live bytes from guest DAX RAM starting at `disk_offset` (clamped to page end).
    pub live_sample: Vec<u8>,
    /// Up to 16 committed bytes from `BlockDevice` at the same offset.
    pub committed_sample: Vec<u8>,
}

/// Differential verification report returned by [`Window::verify_disk_dax`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DaxVerifyReport {
    /// Logical size of the attached disk in bytes.
    pub disk_size: u64,
    /// Number of host pages found private in the VM's DAX window and compared.
    pub scanned_private_pages: u64,
    /// Number of host pages where live guest DAX RAM differed from committed `BlockDevice` state.
    pub mismatched_pages: u64,
    /// Total number of differing bytes across all mismatched pages.
    pub mismatched_bytes: u64,
    /// Bounded sample (up to 16) of mismatched pages with exact disk offsets and byte diffs.
    pub samples: Vec<DaxMismatchSample>,
}

/// What a request changes.
pub(super) enum Change {
    /// Serves its window as its cell's block device, from then on ([`Window::disk`]).
    Disk { read_only: bool },
    /// Grows its attached disk to `new_size` bytes ([`Window::resize_disk`]).
    /// Grows an attached disk to `new_size` bytes. When `set_cell_capacity` is `true` (explicit
    /// `ResizeCell`), persists `new_size` as both the disk image size and the cell quota in one
    /// atomic commit; when `false`, grows the cell quota only if `new_size` exceeds it so
    /// pre-provisioned cells are never shrunk (board 15661, review 437 #2770).
    ResizeDisk { new_size: u64, set_cell_capacity: bool },
    /// Commits its disk ([`Window::commit`], [`Window::commit_dirty`], or
    /// [`Window::commit_dirty_sync`]). When `sync` is `false` and `runs` is `Some`, the backend
    /// snapshots dirty pages from guest RAM before replying and coalesces/flushes them
    /// asynchronously into the disk's `BlockDevice` (board 15487).
    Commit { runs: Option<Vec<std::ops::Range<u64>>>, sync: bool },
    /// Discards its disk's `len` bytes at `at` ([`Window::discard`]).
    Discard { at: u64, len: u64 },
    /// Detaches its disk, remapping the window to `Entry::None` and dropping its `OpenCell` and
    /// `BlockDevice` handles so the cell can be closed or handed over ([`Window::detach_disk`]).
    DetachDisk,
    /// Verifies every live private page in the attached `F_DISK` DAX window against the committed
    /// `BlockDevice` state ([`Window::verify_disk_dax`]).
    VerifyDiskDax {
        allow_mismatch: bool,
        report: tokio::sync::oneshot::Sender<Result<DaxVerifyReport, Errno>>,
    },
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
    runtime: tokio::runtime::Handle,
    requests: mpsc::Sender<Request>,
    /// Bounded low-priority queue for fire-and-forget `prefault` hints (board 15132).
    prefaults: PrefaultQueue,
    /// What its memory backend's fault thread waits on with its faults, rung as a request comes.
    bell: Arc<Bell>,
}

impl Window {
    pub(super) fn new(
        lens: HashMap<String, u64>,
        runtime: tokio::runtime::Handle,
        requests: mpsc::Sender<Request>,
        prefaults: PrefaultQueue,
        bell: Arc<Bell>,
    ) -> Self {
        Self { lens: Arc::new(lens), runtime, requests, prefaults, bell }
    }

    /// The length of extent device `device`'s window, in bytes, whole host pages: none if the VM
    /// has no window of its.
    pub fn len(&self, device: &str) -> Option<u64> {
        self.lens.get(device).copied()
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
        self.disk_with_mode(device, cell, false).await
    }

    /// Like [`Window::disk`], with explicit `read_only` enforcement: when `read_only` is true,
    /// opens `BlockDevice` read-only without initializing or growing quota, disables direct commit
    /// virtqueue fast-path flushes, and refuses commits, discards, and resizes with `EROFS`.
    pub async fn disk_with_mode(
        &self,
        device: &str,
        cell: Arc<OpenCell>,
        read_only: bool,
    ) -> Result<u64, Errno> {
        self.ask_u64(device, cell, Change::Disk { read_only }).await
    }

    /// Grows the attached disk of extent device `device`, serving `cell`, to `new_size` bytes
    /// (whole host pages, `<= window_len`), committing the new size and exposing the grown tail in
    /// the VM's window without shrinking a larger pre-provisioned cell quota. `EINVAL` if not a
    /// disk, unaligned, or past the window; `ENOTSUP` if shrinking.
    pub async fn resize_disk(
        &self,
        device: &str,
        cell: Arc<OpenCell>,
        new_size: u64,
    ) -> Result<(), Errno> {
        self.ask(device, cell, Change::ResizeDisk { new_size, set_cell_capacity: false }).await
    }

    /// Like [`Window::resize_disk`], atomically committing `new_size` as both the `BlockDevice`
    /// image size and the cell's quota in a single commit (used by `ResizeCell`; board 15661,
    /// review 437 #2770).
    pub async fn resize_disk_and_capacity(
        &self,
        device: &str,
        cell: Arc<OpenCell>,
        new_size: u64,
    ) -> Result<(), Errno> {
        self.ask(device, cell, Change::ResizeDisk { new_size, set_cell_capacity: true }).await
    }

    /// Commits the disk of extent device `device`, serving `cell` ([`Window::disk`]): drains any
    /// queued asynchronous ordered commits, scans all materialized private pages, writes them into
    /// its image, and flushes synchronously. `EINVAL` if the window is no disk.
    pub async fn commit(&self, device: &str, cell: Arc<OpenCell>) -> Result<(), Errno> {
        self.ask(device, cell, Change::Commit { runs: None, sync: true }).await
    }

    /// Commits the disk of extent device `device`, serving `cell`, persisting the guest-reported
    /// dirty byte ranges `runs` (and any pending discards). Snapshots the dirty bytes out of guest
    /// RAM before replying and coalesces/flushes them asynchronously into `BlockDevice` when
    /// eligible (board 15487).
    pub async fn commit_dirty(
        &self,
        device: &str,
        cell: Arc<OpenCell>,
        runs: Vec<std::ops::Range<u64>>,
    ) -> Result<(), Errno> {
        self.ask(device, cell, Change::Commit { runs: Some(runs), sync: false }).await
    }

    /// Like [`Window::commit_dirty`], but waits until `runs` (and any earlier queued async
    /// commits) have been flushed into `BlockDevice` before returning (used before
    /// `COMMIT_UPLOADED` barriers).
    pub async fn commit_dirty_sync(
        &self,
        device: &str,
        cell: Arc<OpenCell>,
        runs: Vec<std::ops::Range<u64>>,
    ) -> Result<(), Errno> {
        self.ask(device, cell, Change::Commit { runs: Some(runs), sync: true }).await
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

    /// Compares every live private anonymous page in extent device `device`'s attached `F_DISK`
    /// DAX window against the committed `BlockDevice` state of `cell` after draining queued async
    /// commits. Read-only on both VM and cell state.
    pub async fn verify_disk_dax(
        &self,
        device: &str,
        cell: Arc<OpenCell>,
        allow_mismatch: bool,
    ) -> Result<DaxVerifyReport, Errno> {
        let (report_tx, report_rx) = tokio::sync::oneshot::channel();
        self.ask(device, cell, Change::VerifyDiskDax { allow_mismatch, report: report_tx }).await?;
        report_rx.await.unwrap_or(Err(Errno::EIO))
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
        self.request(device, ImageSource::live(cell, self.runtime.clone()), change).await
    }

    #[cfg(target_os = "linux")]
    pub(crate) async fn attach_version(
        &self,
        device: &str,
        owner: Arc<crate::server::Tenant>,
    ) -> Result<u64, Errno> {
        self.request(device, ImageSource::version(owner)?, Change::Disk { read_only: true }).await
    }

    #[cfg(target_os = "linux")]
    pub(crate) async fn detach_version(
        &self,
        device: &str,
        owner: Arc<crate::server::Tenant>,
    ) -> Result<(), Errno> {
        self.request(device, ImageSource::version(owner)?, Change::DetachDisk).await.map(drop)
    }

    async fn request(&self, device: &str, cell: ImageSource, change: Change) -> Result<u64, Errno> {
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
#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
pub(super) fn parse_fdinfo_pid(fdinfo: &str) -> std::io::Result<libc::pid_t> {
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
#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
pub(super) fn parse_proc_stat_starttime(
    stat: &[u8],
    expected_pid: libc::pid_t,
) -> std::io::Result<u64> {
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
    // Reading procfs pidfd fdinfo runs outside the simulation.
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
    // Reading procfs process stat runs outside the simulation.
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

#[cfg(all(test, target_os = "linux", not(madsim)))]
impl Windows {
    /// Register this process's pmem window for a guest stream test. Only attachment and
    /// detachment need a memory backend when the guest never touches the disk's pages.
    pub(crate) fn test_disk(
        self: &Arc<Self>,
        device: &str,
        size: u64,
    ) -> std::thread::JoinHandle<()> {
        let (socket, _peer) = std::os::unix::net::UnixStream::pair().unwrap();
        let identity = super::peer::Peer::of(&socket).unwrap().identity().unwrap();
        let (send, requests) = mpsc::channel();
        let window = Window::new(
            HashMap::from([(device.to_owned(), size)]),
            crate::daemon::Daemon::process().runtime().handle().clone(),
            send,
            Default::default(),
            Arc::new(Bell::new().unwrap()),
        );
        let registered = self.register(identity, window).unwrap().unwrap();
        std::thread::spawn(move || {
            let attach = requests.recv().unwrap();
            let Change::Disk { read_only } = attach.change else {
                panic!("expected disk attachment")
            };
            if matches!(&attach.cell, ImageSource::Version { .. }) {
                assert!(read_only);
            }
            attach.answer.send(Ok(size)).unwrap();
            while let Ok(req) = requests.recv() {
                match req.change {
                    Change::Commit { .. } => req.answer.send(Ok(0)).unwrap(),
                    Change::DetachDisk => {
                        assert_eq!(req.device, attach.device);
                        assert!(attach.cell.same(&req.cell));
                        req.answer.send(Ok(0)).unwrap();
                        break;
                    }
                    _ => panic!("unexpected change on test_disk"),
                }
            }
            drop(registered);
        })
    }
}
