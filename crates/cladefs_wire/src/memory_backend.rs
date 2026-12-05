// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! The `Mappings` memory backend's protocol, which cladefsd's memory backend serves a VM process's
//! memory by: frames of a little-endian `u32` length and that many bytes of JSON, a frame's file
//! descriptors attached to its first bytes (`SCM_RIGHTS`). What the VM process sends is untrusted:
//! checked as it is used.
//!
//! Two VM processes speak it, which fill their memory two ways (board 15017):
//!
//! - **Firecracker** (vendor/firecracker/src/vmm/src/memory_backend.rs), on Linux, attaches its
//!   userfaultfd to its handshake: the backend lists guest memory lazy, serves its faults, and
//!   reads its private pages itself at a persist (`PAGEMAP_SCAN`, `process_vm_readv`).
//! - **libmachine-firecracker**, on macOS, which has no userfaultfd, and whose devices touch guest
//!   memory as the guest does, so that nothing of it may be missing: its handshake carries no
//!   descriptor, the backend lists every region resolved (file and zeros entries) before it says
//!   the VM may start, and the VM process reads its own private pages at a persist, sending them
//!   with it ([`PrivatePages`]), as no process reads another's memory there.

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::fs::File;
use std::io::{Read, Write};
use std::ops::Range;
use std::os::fd::{AsRawFd, FromRawFd, RawFd};
use std::os::unix::fs::FileExt as _;
use std::os::unix::net::UnixStream;

/// A message of the protocol's, one way or the other.
pub trait Message: Serialize + DeserializeOwned {
    /// The most bytes its frame's JSON may have.
    const MAX: usize;
}

/// The most file descriptors a frame may carry.
pub const MAX_FDS: usize = 64;

/// A region the VM's memory backend serves, as Firecracker's handshake describes it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuestRegion {
    /// Where its host memory starts in the VM process.
    pub base_host_virt_addr: u64,
    /// Its size.
    pub size: usize,
    /// Where it starts in the backend's layout: guest memory's regions laid out one after
    /// another, as a memory file is, then the pmem devices'.
    pub offset: u64,
    /// Its page size.
    pub page_size: usize,
    /// Of a pmem device's memory, the device's ID; none of guest memory's.
    #[serde(default)]
    pub pmem_id: Option<String>,
    /// Starting guest physical address of a guest memory region (for translating direct commit
    /// virtqueue descriptor GPAs without `MAP_SHARED`); none for pmem regions or VMMs that do not
    /// use direct commit virtqueues.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guest_phys_addr: Option<u64>,
}

/// What the VM process sends.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum FromVmm {
    /// The regions, with the userfaultfd attached, if the VM process has one (see the module
    /// docs).
    Handshake { regions: Vec<GuestRegion> },
    /// A map applied.
    Mapped { id: u64 },
    /// A map refused, nothing of it applied.
    MapRefused { id: u64, error: String },
    /// Device state saved, the vCPUs paused: persist guest memory. From a VM process with no
    /// userfaultfd, its private pages, in the file attached. Optional `id` is echoed in
    /// [`ToVmm::Persisted`] to correlate replies strictly with their request (review 555 #3580).
    Persist {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        id: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        private: Option<PrivatePages>,
    },
    /// Attach a direct `F_DISK` commit virtqueue (queue 0, `F_COMMIT_VQ`) for pmem region
    /// `device`. Carries 2 file descriptors via `SCM_RIGHTS`: `[kick_fd (ioeventfd), call_fd (irqfd)]`.
    AttachCommitQueue {
        id: u64,
        device: String,
        size: u16,
        desc_table: u64,
        avail_ring: u64,
        used_ring: u64,
        next_avail: u16,
        next_used: u16,
    },
    /// Drain pending entries on `device`'s direct commit virtqueue and return its ring indices
    /// without detaching (used before saving device state for a snapshot).
    SyncCommitQueue { id: u64, device: String },
    /// Drain and detach `device`'s direct commit virtqueue (reset, deactivate, or handover).
    DetachCommitQueue { id: u64, device: String },
}

/// The private pages a VM process with no userfaultfd read itself for a persist: the frame's file
/// holds `runs` runs, each its offset and length in the backend's layout (little-endian `u64`s,
/// whole host pages, in order, none overlapping), then, from the next host page, each run's bytes
/// one after another ([`write_private`], [`read_private_runs`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrivatePages {
    pub runs: u64,
}

/// Where a private pages file of `runs` runs has its first run's bytes: past its runs, at a page
/// of `page_size` bytes.
pub fn private_bytes_at(runs: u64, page_size: u64) -> u64 {
    (runs * 16).next_multiple_of(page_size)
}

/// Writes `runs` into `file` as a persist's private pages ([`PrivatePages`]), each run's bytes
/// those `bytes` gives of it: what to send with the persist.
pub fn write_private<'a>(
    file: &File,
    runs: &[Range<u64>],
    page_size: u64,
    mut bytes: impl FnMut(&Range<u64>) -> &'a [u8],
) -> std::io::Result<PrivatePages> {
    let mut table = Vec::with_capacity(runs.len() * 16);
    for run in runs {
        table.extend_from_slice(&run.start.to_le_bytes());
        table.extend_from_slice(&(run.end - run.start).to_le_bytes());
    }
    file.write_all_at(&table, 0)?;
    let mut at = private_bytes_at(runs.len() as u64, page_size);
    for run in runs {
        let run_bytes = bytes(run);
        assert_eq!(run_bytes.len() as u64, run.end - run.start, "a run's bytes, of its length");
        file.write_all_at(run_bytes, at)?;
        at += run_bytes.len() as u64;
    }
    file.set_len(at)?;
    Ok(PrivatePages { runs: runs.len() as u64 })
}

/// Streams the runs a persist's private pages file `file` holds, `pages` says how many, calling
/// `visit(layout_range, file_offset)` for each in order with bounded O(1) metadata memory (64 KiB
/// chunk buffer regardless of `pages.runs`; review 242 finding 1260). `EINVAL` for runs not whole
/// pages of `page_size`, overlapping, out of order, past `layout_end`, or past the file's end.
#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
pub fn for_each_private_run(
    file: &File,
    pages: PrivatePages,
    page_size: u64,
    layout_end: u64,
    mut visit: impl FnMut(Range<u64>, u64) -> std::io::Result<()>,
) -> std::io::Result<()> {
    const TABLE_CHUNK_RUNS: usize = 4096;
    let invalid = |what: String| std::io::Error::new(std::io::ErrorKind::InvalidInput, what);
    if page_size == 0 {
        return Err(invalid("zero page size".into()));
    }
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(invalid("private pages descriptor is not a regular file".into()));
    }
    let file_len = meta.len();
    // Every valid run is at least one whole page within `0..layout_end`, so there can be no more
    // runs than pages in the layout.
    let max_runs = layout_end.checked_div(page_size).unwrap_or(0);
    if pages.runs > max_runs {
        return Err(invalid(format!("{} runs past layout of {layout_end:#x}", pages.runs)));
    }
    let table_len = pages
        .runs
        .checked_mul(16)
        .filter(|len| *len <= file_len)
        .ok_or_else(|| invalid(format!("{} runs", pages.runs)))?;
    let mut at = table_len
        .checked_next_multiple_of(page_size)
        .filter(|start| *start <= file_len)
        .ok_or_else(|| invalid(format!("{} runs past the file's end", pages.runs)))?;
    let chunk_cap = usize::try_from(pages.runs.min(TABLE_CHUNK_RUNS as u64)).unwrap_or(0);
    let buf_bytes =
        chunk_cap.checked_mul(16).ok_or_else(|| invalid("run table overflow".into()))?;
    let mut buf = vec![0u8; buf_bytes];
    let mut remaining = pages.runs;
    let mut table_offset = 0u64;
    let mut last_end = 0u64;
    while remaining > 0 {
        let take = remaining.min(TABLE_CHUNK_RUNS as u64);
        let take_bytes = usize::try_from(
            take.checked_mul(16).ok_or_else(|| invalid("run table overflow".into()))?,
        )
        .map_err(|_| invalid("run table overflow".into()))?;
        let Some(chunk) = buf.get_mut(..take_bytes) else {
            return Err(invalid("run table buffer short".into()));
        };
        file.read_exact_at(chunk, table_offset)?;
        table_offset = table_offset
            .checked_add(take_bytes as u64)
            .ok_or_else(|| invalid("run table offset overflow".into()))?;
        remaining = remaining
            .checked_sub(take)
            .ok_or_else(|| invalid("remaining runs underflow".into()))?;
        for pair in chunk.chunks_exact(16) {
            let Some((lo, hi)) = pair.split_at_checked(8) else {
                return Err(invalid("short private run entry".into()));
            };
            let offset =
                u64::from_le_bytes(lo.try_into().map_err(|_| invalid("bad offset".into()))?);
            let len = u64::from_le_bytes(hi.try_into().map_err(|_| invalid("bad length".into()))?);
            let end = offset.checked_add(len).filter(|end| *end <= layout_end);
            let whole =
                offset.is_multiple_of(page_size) && len.is_multiple_of(page_size) && len > 0;
            let Some(end) = end.filter(|_| whole && offset >= last_end) else {
                return Err(invalid(format!("a private run of {len} bytes at {offset:#x}")));
            };
            let Some(bytes_end) = at.checked_add(len).filter(|bytes_end| *bytes_end <= file_len)
            else {
                return Err(invalid(format!("a private run at {offset:#x} past the file's end")));
            };
            visit(offset..end, at)?;
            at = bytes_end;
            last_end = end;
        }
    }
    Ok(())
}

/// Collects all runs from [`for_each_private_run`], for callers and tests with small tables.
pub fn read_private_runs(
    file: &File,
    pages: PrivatePages,
    page_size: u64,
    layout_end: u64,
) -> std::io::Result<Vec<(Range<u64>, u64)>> {
    let mut runs = Vec::new();
    for_each_private_run(file, pages, page_size, layout_end, |range, at| {
        runs.push((range, at));
        Ok(())
    })?;
    Ok(runs)
}

/// What the VM process sends is small: its regions, and answers. A frame past this is refused, as
/// it is read, so that a VM process can't make the daemon hold much of its making.
impl Message for FromVmm {
    const MAX: usize = 1 << 20;
}

/// What the handler sends Firecracker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ToVmm {
    /// Map `entries` over region `region`.
    Map { id: u64, region: usize, entries: Vec<Entry> },
    /// Every region mapped: the VM may start.
    Ready,
    /// Guest memory persisted, as `result` says (echoing `id` from [`FromVmm::Persist`] when
    /// supplied; review 555 #3580).
    Persisted {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        id: Option<u64>,
        result: serde_json::Value,
    },
    /// Answer to [`FromVmm::AttachCommitQueue`]: accepted.
    CommitQueueAttached { id: u64 },
    /// Answer to [`FromVmm::AttachCommitQueue`], [`FromVmm::SyncCommitQueue`], or
    /// [`FromVmm::DetachCommitQueue`]: refused or drain failed.
    CommitQueueRefused { id: u64, error: String },
    /// Answer to [`FromVmm::SyncCommitQueue`] or [`FromVmm::DetachCommitQueue`].
    /// `dirty_pages` lists page-aligned guest physical addresses written outside KVM (e.g.
    /// `VqCommitResp` pages) since the last sync/attach so diff snapshots mark them dirty.
    /// If `dirty_all` is true, the tracked page set exceeded its cap and the VMM must mark all
    /// guest RAM dirty.
    CommitQueueState {
        id: u64,
        next_avail: u16,
        next_used: u16,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        dirty_pages: Vec<u64>,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        dirty_all: bool,
    },
}

/// A map has an entry for each run of an image node: many, of a fragmented one.
impl Message for ToVmm {
    const MAX: usize = 64 << 20;
}

/// A mapping of `len` bytes at `offset` in a region, both whole host pages.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Entry {
    /// The frame's `fd`th descriptor's file from `file_offset`, mapped private.
    File { fd: usize, file_offset: u64, offset: u64, len: u64 },
    /// Anonymous memory.
    Zeros { offset: u64, len: u64 },
    /// Nothing: an access fails.
    None { offset: u64, len: u64 },
    /// Anonymous memory whose first touch faults here: mapped anew then.
    Lazy { offset: u64, len: u64 },
}

/// A frame's error: the socket's, the frame's, or the peer gone.
#[derive(Debug)]
pub enum FrameError {
    Io(std::io::Error),
    Size(usize),
    Message(serde_json::Error),
    Gone,
}

impl std::fmt::Display for FrameError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FrameError::Io(err) => write!(f, "the memory backend's socket: {err}"),
            FrameError::Size(len) => write!(f, "a frame of {len} bytes, past the most"),
            FrameError::Message(err) => write!(f, "a message not understood: {err}"),
            FrameError::Gone => write!(f, "the VM process went"),
        }
    }
}

/// Sends `message` as a frame, with `fds` attached.
pub fn send<M: Message>(stream: &UnixStream, message: &M, fds: &[RawFd]) -> Result<(), FrameError> {
    let body = serde_json::to_vec(message).map_err(FrameError::Message)?;
    if body.len() > M::MAX {
        return Err(FrameError::Size(body.len()));
    }
    let header = body.len() as u32;
    let mut frame = Vec::with_capacity(4 + body.len());
    frame.extend_from_slice(&header.to_le_bytes());
    frame.extend_from_slice(&body);
    let sent = send_with_fds(stream, &frame, fds, 0).map_err(FrameError::Io)?;
    // The descriptors went with the first bytes: the rest go as a stream's do.
    (&*stream).write_all(&frame[sent..]).map_err(FrameError::Io)
}

/// Sends `message` as a frame with `fds` attached using per-syscall `MSG_DONTWAIT`, invoking
/// `on_step(need_poll)` on every iteration (short transfer, `Interrupted`, or `WouldBlock`) so
/// callers strictly enforce an absolute deadline and drain checks while preserving partial
/// progress without mutating socket flags or timeouts (board 15085, review 281 findings 1609 &
/// 1610, review 283 finding 1636).
pub fn send_nonblocking<M: Message>(
    stream: &UnixStream,
    message: &M,
    fds: &[RawFd],
    mut on_step: impl FnMut(bool) -> Result<(), String>,
) -> Result<(), String> {
    let body = serde_json::to_vec(message).map_err(|e| FrameError::Message(e).to_string())?;
    if body.len() > M::MAX {
        return Err(FrameError::Size(body.len()).to_string());
    }
    let header = body.len() as u32;
    let mut frame = Vec::with_capacity(4 + body.len());
    frame.extend_from_slice(&header.to_le_bytes());
    frame.extend_from_slice(&body);
    let mut sent = loop {
        on_step(false)?;
        match send_with_fds(stream, &frame, fds, libc::MSG_DONTWAIT) {
            Ok(0) => return Err(FrameError::Gone.to_string()),
            Ok(n) => break n,
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => on_step(true)?,
            Err(err) => return Err(FrameError::Io(err).to_string()),
        }
    };
    while sent < frame.len() {
        on_step(false)?;
        match send_with_fds(stream, &frame[sent..], &[], libc::MSG_DONTWAIT) {
            Ok(0) => return Err(FrameError::Gone.to_string()),
            Ok(n) => sent += n,
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => on_step(true)?,
            Err(err) => return Err(FrameError::Io(err).to_string()),
        }
    }
    Ok(())
}

/// Receives a frame: its message, and the descriptors attached to it.
pub fn recv<M: Message>(stream: &UnixStream) -> Result<(M, Vec<File>), FrameError> {
    let mut header = [0u8; 4];
    let (read, fds) = recv_with_fds(stream, &mut header, 0).map_err(FrameError::Io)?;
    if read == 0 {
        return Err(FrameError::Gone);
    }
    (&*stream).read_exact(&mut header[read..]).map_err(eof_gone)?;
    let len = u32::from_le_bytes(header) as usize;
    if len > M::MAX {
        return Err(FrameError::Size(len));
    }
    let mut body = vec![0u8; len];
    (&*stream).read_exact(&mut body).map_err(eof_gone)?;
    let message = serde_json::from_slice(&body).map_err(FrameError::Message)?;
    Ok((message, fds))
}

/// Receives a frame using per-syscall `MSG_DONTWAIT`, invoking `on_step(need_poll)` on every
/// iteration (short read, `Interrupted`, or `WouldBlock`) so callers strictly enforce an absolute
/// deadline and drain checks while preserving partial progress across slow or split frames
/// (board 15085, review 281 finding 1609, review 283 finding 1636).
pub fn recv_nonblocking<M: Message>(
    stream: &UnixStream,
    mut on_step: impl FnMut(bool) -> Result<(), String>,
) -> Result<(M, Vec<File>), String> {
    let mut header = [0u8; 4];
    let (mut got, fds) = loop {
        on_step(false)?;
        match recv_with_fds(stream, &mut header, libc::MSG_DONTWAIT) {
            Ok((0, _)) => return Err(FrameError::Gone.to_string()),
            Ok(res) => break res,
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => on_step(true)?,
            Err(err) => return Err(FrameError::Io(err).to_string()),
        }
    };
    let mut read_all = |buf: &mut [u8]| -> Result<(), String> {
        let mut pos = 0;
        while pos < buf.len() {
            on_step(false)?;
            // SAFETY: Plain `recv(MSG_DONTWAIT)` into `buf[pos..]` on the valid `stream` fd.
            let n = unsafe {
                libc::recv(
                    stream.as_raw_fd(),
                    buf[pos..].as_mut_ptr().cast(),
                    buf.len() - pos,
                    libc::MSG_DONTWAIT,
                )
            };
            if n == 0 {
                return Err(FrameError::Gone.to_string());
            }
            if n > 0 {
                pos += n as usize;
                continue;
            }
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            if err.kind() == std::io::ErrorKind::WouldBlock {
                on_step(true)?;
                continue;
            }
            return Err(FrameError::Io(err).to_string());
        }
        Ok(())
    };
    if got < header.len() {
        read_all(&mut header[got..])?;
        got = header.len();
    }
    debug_assert_eq!(got, 4);
    let len = u32::from_le_bytes(header) as usize;
    if len > M::MAX {
        return Err(FrameError::Size(len).to_string());
    }
    let mut body = vec![0u8; len];
    read_all(&mut body)?;
    let message = serde_json::from_slice(&body).map_err(|e| FrameError::Message(e).to_string())?;
    Ok((message, fds))
}

fn eof_gone(err: std::io::Error) -> FrameError {
    match err.kind() {
        std::io::ErrorKind::UnexpectedEof => FrameError::Gone,
        _ => FrameError::Io(err),
    }
}

/// `sendmsg` of `bytes` with `fds` attached: how many bytes went.
fn send_with_fds(
    stream: &UnixStream,
    bytes: &[u8],
    fds: &[RawFd],
    extra_flags: libc::c_int,
) -> std::io::Result<usize> {
    assert!(fds.len() <= MAX_FDS, "{} descriptors in a frame", fds.len());
    let mut iov =
        libc::iovec { iov_base: bytes.as_ptr() as *mut libc::c_void, iov_len: bytes.len() };
    // SAFETY: The size of the control message for the descriptors, computed by the C macro.
    let space = unsafe { libc::CMSG_SPACE(std::mem::size_of_val(fds) as u32) } as usize;
    let mut control = vec![0u8; space];
    // SAFETY: A zeroed msghdr, filled in below with buffers that outlive the call.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    if !fds.is_empty() {
        msg.msg_control = control.as_mut_ptr().cast();
        msg.msg_controllen = space as _;
        // SAFETY: The control buffer holds one message of the descriptors' size, as computed.
        unsafe {
            let cmsg = libc::CMSG_FIRSTHDR(&msg);
            (*cmsg).cmsg_level = libc::SOL_SOCKET;
            (*cmsg).cmsg_type = libc::SCM_RIGHTS;
            (*cmsg).cmsg_len = libc::CMSG_LEN(std::mem::size_of_val(fds) as u32) as _;
            std::ptr::copy_nonoverlapping(fds.as_ptr(), libc::CMSG_DATA(cmsg).cast(), fds.len());
        }
    }
    // macOS has no MSG_NOSIGNAL: the socket's own option keeps a peer gone from raising SIGPIPE.
    #[cfg(target_os = "macos")]
    let flags = {
        let on: libc::c_int = 1;
        // SAFETY: Sets an option of the stream's socket from `on`, which outlives the call.
        let set = unsafe {
            libc::setsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_NOSIGPIPE,
                (&raw const on).cast(),
                size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        if set < 0 {
            return Err(std::io::Error::last_os_error());
        }
        extra_flags
    };
    #[cfg(not(target_os = "macos"))]
    let flags = libc::MSG_NOSIGNAL | extra_flags;
    // SAFETY: Sends the message built above on the stream's socket.
    let sent = unsafe { libc::sendmsg(stream.as_raw_fd(), &msg, flags) };
    if sent < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(sent as usize)
}

/// Non-blocking `recvmsg(..., MSG_DONTWAIT)` into `buf`, returning bytes read and any attached
/// `SCM_RIGHTS` descriptors for async `AsyncFd` readers.
pub fn try_recv_with_fds(
    stream: &UnixStream,
    buf: &mut [u8],
) -> std::io::Result<(usize, Vec<File>)> {
    recv_with_fds(stream, buf, libc::MSG_DONTWAIT)
}

/// `recvmsg` into `buf`: how many bytes came, and the descriptors attached, each this process's.
fn recv_with_fds(
    stream: &UnixStream,
    buf: &mut [u8],
    extra_flags: libc::c_int,
) -> std::io::Result<(usize, Vec<File>)> {
    let mut iov = libc::iovec { iov_base: buf.as_mut_ptr().cast(), iov_len: buf.len() };
    // SAFETY: The size of a control message of MAX_FDS descriptors, computed by the C macro.
    let space = unsafe { libc::CMSG_SPACE((MAX_FDS * size_of::<RawFd>()) as u32) } as usize;
    let mut control = vec![0u8; space];
    // SAFETY: A zeroed msghdr, filled in below with buffers that outlive the call.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.as_mut_ptr().cast();
    msg.msg_controllen = space as _;
    // macOS has no MSG_CMSG_CLOEXEC: each descriptor is made to close on exec as it comes.
    #[cfg(target_os = "macos")]
    let flags = extra_flags;
    #[cfg(not(target_os = "macos"))]
    let flags = libc::MSG_CMSG_CLOEXEC | extra_flags;
    // SAFETY: Receives into the buffers above; descriptors close on exec (below, on macOS).
    let read = unsafe { libc::recvmsg(stream.as_raw_fd(), &mut msg, flags) };
    if read < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let mut fds = Vec::new();
    // SAFETY: Walks the control messages the kernel wrote, within their lengths.
    unsafe {
        let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
        while !cmsg.is_null() {
            if (*cmsg).cmsg_level == libc::SOL_SOCKET && (*cmsg).cmsg_type == libc::SCM_RIGHTS {
                let data = libc::CMSG_DATA(cmsg).cast::<RawFd>();
                let header = libc::CMSG_LEN(0) as usize;
                let count = ((*cmsg).cmsg_len as usize - header) / size_of::<RawFd>();
                for at in 0..count {
                    let fd = data.add(at).read_unaligned();
                    #[cfg(target_os = "macos")]
                    libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
                    fds.push(File::from_raw_fd(fd));
                }
            }
            cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
        }
    }
    Ok((read as usize, fds))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Messages read as Firecracker writes them, and a frame's descriptors come with it.
    #[test]
    fn frames_carry_messages_and_descriptors() {
        let (a, b) = UnixStream::pair().unwrap();
        let handshake: FromVmm = serde_json::from_str(
            r#"{"type": "handshake", "regions": [{"base_host_virt_addr": 4096, "size": 8192,
                "offset": 0, "page_size": 4096, "page_size_kib": 4096},
                {"base_host_virt_addr": 65536, "size": 4096, "offset": 8192, "page_size": 4096,
                "page_size_kib": 4096, "pmem_id": "window"}]}"#,
        )
        .unwrap();
        let FromVmm::Handshake { regions } = &handshake else { panic!("{handshake:?}") };
        assert_eq!(regions[1].pmem_id.as_deref(), Some("window"));
        let file = tempfile::tempfile().unwrap();
        let map =
            ToVmm::Map { id: 3, region: 0, entries: vec![Entry::Lazy { offset: 0, len: 8192 }] };
        send(&a, &map, &[file.as_raw_fd()]).unwrap();
        let (got, fds) = recv::<ToVmm>(&b).unwrap();
        assert_eq!(got, map);
        assert_eq!(fds.len(), 1);
        assert_eq!(
            serde_json::to_value(&map).unwrap(),
            serde_json::json!({"type": "map", "id": 3, "region": 0,
                "entries": [{"kind": "lazy", "offset": 0, "len": 8192}]})
        );
        drop(a);
        assert!(matches!(recv::<ToVmm>(&b), Err(FrameError::Gone)));
    }

    /// A persist is Firecracker's, with no pages, or a VM process's that read its own, and its
    /// private pages file reads as it was written; one that lies about its runs is refused.
    #[test]
    fn persists_carry_private_pages() {
        let firecracker: FromVmm = serde_json::from_str(r#"{"type": "persist"}"#).unwrap();
        assert_eq!(firecracker, FromVmm::Persist { id: None, private: None });
        assert_eq!(serde_json::to_string(&firecracker).unwrap(), r#"{"type":"persist"}"#);

        let ps = 4096;
        let memory: Vec<u8> = (0..8 * ps).map(|at| (at / ps) as u8 + 1).collect();
        let runs = [ps..3 * ps, 5 * ps..6 * ps];
        let file = tempfile::tempfile().unwrap();
        let pages =
            write_private(&file, &runs, ps, |run| &memory[run.start as usize..run.end as usize])
                .unwrap();
        let persist = FromVmm::Persist { id: Some(7), private: Some(pages) };
        assert_eq!(
            serde_json::to_value(&persist).unwrap(),
            serde_json::json!({"type": "persist", "id": 7, "private": {"runs": 2}})
        );
        let read = read_private_runs(&file, pages, ps, 8 * ps).unwrap();
        let at = private_bytes_at(2, ps);
        assert_eq!(read, vec![(ps..3 * ps, at), (5 * ps..6 * ps, at + 2 * ps)]);
        let mut bytes = vec![0; ps as usize];
        file.read_exact_at(&mut bytes, at + 2 * ps).unwrap();
        assert_eq!(bytes, vec![6; ps as usize]);

        // Past the layout, past the file, and more runs than it holds.
        let past_layout = read_private_runs(&file, pages, ps, 5 * ps).unwrap_err();
        assert_eq!(past_layout.kind(), std::io::ErrorKind::InvalidInput);
        file.set_len(at + ps).unwrap();
        let past_file = read_private_runs(&file, pages, ps, 8 * ps).unwrap_err();
        assert_eq!(past_file.kind(), std::io::ErrorKind::InvalidInput);
        let lying = read_private_runs(&file, PrivatePages { runs: 1 << 40 }, ps, 8 * ps);
        assert_eq!(lying.unwrap_err().kind(), std::io::ErrorKind::InvalidInput);
        // Zero page size, and a huge sparse file claiming more runs than pages in the layout.
        let zero_ps = read_private_runs(&file, pages, 0, 8 * ps).unwrap_err();
        assert_eq!(zero_ps.kind(), std::io::ErrorKind::InvalidInput);
        let sparse = tempfile::tempfile().unwrap();
        sparse.set_len(1 << 40).unwrap();
        let too_many =
            read_private_runs(&sparse, PrivatePages { runs: 9 }, ps, 8 * ps).unwrap_err();
        assert_eq!(too_many.kind(), std::io::ErrorKind::InvalidInput);
        // Overlapping, out-of-order, unaligned, and zero-length runs are refused.
        for bad in [
            vec![(ps, 2 * ps), (2 * ps, ps)],
            vec![(3 * ps, ps), (ps, ps)],
            vec![(ps + 1, ps)],
            vec![(ps, 0)],
        ] {
            let f = tempfile::tempfile().unwrap();
            let mut tbl = Vec::new();
            for (off, len) in &bad {
                tbl.extend_from_slice(&off.to_le_bytes());
                tbl.extend_from_slice(&len.to_le_bytes());
            }
            f.write_all_at(&tbl, 0).unwrap();
            f.set_len(private_bytes_at(bad.len() as u64, ps) + 8 * ps).unwrap();
            let err = read_private_runs(&f, PrivatePages { runs: bad.len() as u64 }, ps, 8 * ps)
                .unwrap_err();
            assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput, "bad runs {bad:?}");
        }
    }
}
