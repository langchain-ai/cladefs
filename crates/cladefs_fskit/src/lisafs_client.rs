// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Checked synchronous LISAFS client over any `Read + Write` stream (`VsockStream`, `UnixStream`,
//! or in-memory test pipe).
//!
//! All untrusted guest wire responses are parsed through [`Cursor`] with checked arithmetic and
//! checked slicing (`#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]`) and
//! bounded by `max_message_size`.

#![deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]

use crate::errno::linux_errno_to_host;
use cladefs_lisafs_guest::wire::{
    CreateCommon, Cursor, DEFAULT_MAX_MESSAGE_SIZE, Dirent64, ErrorResp, Fdid, Inode,
    MAX_ALLOWED_MESSAGE_SIZE, MID_CLOSE, MID_ERROR, MID_FALLOCATE, MID_FGET_XATTR, MID_FLIST_XATTR,
    MID_FREMOVE_XATTR, MID_FSET_XATTR, MID_FSTAT, MID_FSTAT_FS, MID_FSYNC, MID_GETDENTS64,
    MID_INTERNAL_PREAD_SHM, MID_INTERNAL_PWRITE_SHM, MID_INTERNAL_SHM_INIT, MID_INTERNAL_SHUTDOWN,
    MID_INTERNAL_SYNCFS, MID_LINK_AT, MID_MKDIR_AT, MID_MOUNT, MID_OPEN_AT, MID_OPEN_CREATE_AT,
    MID_PREAD, MID_PWRITE, MID_READ_LINK_AT, MID_RENAME_AT, MID_RENAME_AT2, MID_SET_STAT,
    MID_SYMLINK_AT, MID_UNLINK_AT, MID_WALK, MID_WALK_STAT, Mid, MountResp, SOCK_HEADER_LEN,
    SetStatReq, SetStatResp, ShmInitReq, ShmInitResp, ShmIoReq, SockHeader, StatFs, Statx,
    WALK_COMPONENT_DOES_NOT_EXIST, WALK_COMPONENT_SYMLINK, WALK_SUCCESS, Writer,
};
use std::io::{Read, Write};
use std::sync::Arc;
use unkernel_host::{ShmBacking, ShmSlotPool};

/// Minimum read/write payload size routed through `kwshm` bulk slots instead of inline vsock.
///
/// Small transfers (`<= 16 KiB`, e.g. 4 KiB random I/O and 8 KiB database pages) already fit in a
/// single `kwvsock` packet without fragmentation, so keeping them inline avoids an extra V8
/// isolate command hop while `>= 32 KiB` transfers bypass `kwvsock` packet fragmentation entirely.
pub const SHM_MIN_TRANSFER: usize = 32 * 1024;

/// Result type carrying host POSIX errno on failure.
pub type FsResult<T> = std::result::Result<T, i32>;

/// Outcome of a LISAFS `Walk` RPC.
#[derive(Debug, Clone)]
pub struct WalkResult {
    pub status: u8,
    pub inodes: Vec<Inode>,
}

/// Synchronous LISAFS client over a framed socket stream (`SockHeader` + payload).
///
/// Reuses `tx_buf` and `rx_buf` across RPCs and coalesces header + payload into a single
/// `write_all` call so each RPC triggers only one host→guest vsock wakeup with zero per-call heap
/// allocations on the steady-state I/O path.
pub struct LisafsClient<S> {
    stream: S,
    max_message_size: u32,
    tx_buf: Vec<u8>,
    rx_buf: Vec<u8>,
    shm: Option<Arc<ShmSlotPool>>,
}

impl<S: Read + Write> LisafsClient<S> {
    /// Creates a new client over `stream` prior to `mount()`.
    pub fn new(stream: S) -> Self {
        Self {
            stream,
            max_message_size: DEFAULT_MAX_MESSAGE_SIZE,
            tx_buf: Vec::with_capacity(4096),
            rx_buf: Vec::with_capacity(4096),
            shm: None,
        }
    }

    /// Negotiated maximum message payload size.
    pub fn max_message_size(&self) -> u32 {
        self.max_message_size
    }

    /// Returns `true` when `kwshm` bulk-slot transport is active for large reads/writes.
    pub fn has_shm(&self) -> bool {
        self.shm.is_some()
    }

    /// Negotiates a pinned `/dev/kwshm` bulk-slot pool with the guest `cladefs-lisafsd`.
    ///
    /// Fails hard on any error (no silent fallback to inline vsock).
    pub fn init_shm(
        &mut self,
        backing: Arc<dyn ShmBacking>,
        slot_size: u32,
        num_slots: u32,
    ) -> FsResult<()> {
        let mut w = Writer::with_capacity(ShmInitReq::WIRE_SIZE);
        ShmInitReq { slot_size, num_slots }.encode(&mut w);
        let resp_buf = self.rpc(MID_INTERNAL_SHM_INIT, w.as_slice())?;
        let mut c = Cursor::new(resp_buf);
        let resp = ShmInitResp::decode(&mut c).map_err(|_| libc::EIO)?;
        if resp.export_id == 0 || resp.slot_size < 4096 || resp.num_slots == 0 {
            return Err(libc::EIO);
        }
        let slot_usize = usize::try_from(resp.slot_size).map_err(|_| libc::EIO)?;
        let pool = ShmSlotPool::new(backing, resp.export_id, slot_usize, resp.num_slots)
            .map_err(|_| libc::EIO)?;
        self.shm = Some(Arc::new(pool));
        Ok(())
    }

    /// Writes `self.tx_buf` (already framed with `SockHeader` + payload) in a single `write_all`
    /// and reads the framed reply into `self.rx_buf`.
    ///
    /// Returns `Ok(payload)` on success, `Err((errno, true))` when the guest replied with
    /// `MID_ERROR` (confirming it finished handling the request), or `Err((errno, false))` on
    /// transport/framing failure (where the guest may still be accessing an in-flight SHM slot).
    fn send_framed_and_recv_checked(&mut self, mid: Mid) -> Result<&[u8], (i32, bool)> {
        self.stream.write_all(&self.tx_buf).map_err(|_| (libc::EIO, false))?;

        let mut resp_hdr_bytes = [0u8; SOCK_HEADER_LEN];
        self.stream.read_exact(&mut resp_hdr_bytes).map_err(|_| (libc::EIO, false))?;
        let resp_hdr = SockHeader::decode(&resp_hdr_bytes);
        let limit =
            self.max_message_size.max(DEFAULT_MAX_MESSAGE_SIZE).min(MAX_ALLOWED_MESSAGE_SIZE);
        if resp_hdr.payload_len > limit {
            return Err((libc::EIO, false));
        }
        let resp_len = resp_hdr.payload_len as usize;
        self.rx_buf.resize(resp_len, 0);
        if resp_len > 0 {
            self.stream.read_exact(&mut self.rx_buf).map_err(|_| (libc::EIO, false))?;
        }
        if resp_hdr.mid == MID_ERROR {
            let mut c = Cursor::new(&self.rx_buf);
            let err = ErrorResp::decode(&mut c).map_err(|_| (libc::EIO, true))?;
            let linux_err = i32::try_from(err.errno).unwrap_or(libc::EIO);
            return Err((linux_errno_to_host(linux_err), true));
        }
        if resp_hdr.mid != mid {
            return Err((libc::EIO, false));
        }
        Ok(&self.rx_buf)
    }

    /// Writes `self.tx_buf` (already framed with `SockHeader` + payload) in a single `write_all`
    /// and reads the framed reply into `self.rx_buf`, returning a slice of the reply payload.
    fn send_framed_and_recv(&mut self, mid: Mid) -> FsResult<&[u8]> {
        self.send_framed_and_recv_checked(mid).map_err(|(errno, _)| errno)
    }

    /// Sends one LISAFS request and returns the raw response payload, distinguishing guest
    /// protocol errors (`reply_seen = true`) from transport failures (`reply_seen = false`).
    fn rpc_checked(&mut self, mid: Mid, payload: &[u8]) -> Result<&[u8], (i32, bool)> {
        let payload_len = u32::try_from(payload.len()).map_err(|_| (libc::EINVAL, true))?;
        if payload_len > self.max_message_size.max(DEFAULT_MAX_MESSAGE_SIZE) {
            return Err((libc::EMSGSIZE, true));
        }
        let total = SOCK_HEADER_LEN.checked_add(payload.len()).ok_or((libc::EINVAL, true))?;
        self.tx_buf.clear();
        self.tx_buf.reserve(total);
        self.tx_buf.extend_from_slice(&SockHeader { payload_len, mid }.encode());
        self.tx_buf.extend_from_slice(payload);
        self.send_framed_and_recv_checked(mid)
    }

    /// Sends one LISAFS request and returns the raw response payload, mapping `MID_ERROR` into
    /// a host POSIX errno.
    fn rpc(&mut self, mid: Mid, payload: &[u8]) -> FsResult<&[u8]> {
        self.rpc_checked(mid, payload).map_err(|(errno, _)| errno)
    }

    pub fn mount(&mut self) -> FsResult<MountResp> {
        let resp = {
            let resp_buf = self.rpc(MID_MOUNT, &[])?;
            let mut c = Cursor::new(resp_buf);
            MountResp::decode(&mut c).map_err(|_| libc::EIO)?
        };
        if resp.max_message_size >= 4096 {
            self.max_message_size = resp.max_message_size.min(MAX_ALLOWED_MESSAGE_SIZE);
        }
        Ok(resp)
    }

    pub fn fstat(&mut self, fd: Fdid) -> FsResult<Statx> {
        let mut w = Writer::with_capacity(8);
        w.u64(fd);
        let resp_buf = self.rpc(MID_FSTAT, w.as_slice())?;
        let mut c = Cursor::new(resp_buf);
        Statx::decode(&mut c).map_err(|_| libc::EIO)
    }

    pub fn set_stat(&mut self, req: &SetStatReq) -> FsResult<SetStatResp> {
        let mut w = Writer::with_capacity(64);
        req.encode(&mut w);
        let resp_buf = self.rpc(MID_SET_STAT, w.as_slice())?;
        let mut c = Cursor::new(resp_buf);
        let resp = SetStatResp::decode(&mut c).map_err(|_| libc::EIO)?;
        if resp.failure_mask != 0 {
            let linux_err = i32::try_from(resp.failure_errno).unwrap_or(libc::EIO);
            return Err(linux_errno_to_host(linux_err));
        }
        Ok(resp)
    }

    pub fn walk(&mut self, dir_fd: Fdid, components: &[&[u8]]) -> FsResult<WalkResult> {
        let mut w = Writer::with_capacity(64);
        w.u64(dir_fd);
        w.string_array(components).map_err(|_| libc::ENAMETOOLONG)?;
        let resp_buf = self.rpc(MID_WALK, w.as_slice())?;
        let mut c = Cursor::new(resp_buf);
        let status = c.u8().map_err(|_| libc::EIO)?;
        if status != WALK_SUCCESS
            && status != WALK_COMPONENT_DOES_NOT_EXIST
            && status != WALK_COMPONENT_SYMLINK
        {
            return Err(libc::EIO);
        }
        let count = usize::from(c.u16().map_err(|_| libc::EIO)?);
        if count > components.len() {
            return Err(libc::EIO);
        }
        let mut inodes = Vec::with_capacity(count);
        for _ in 0..count {
            inodes.push(Inode::decode(&mut c).map_err(|_| libc::EIO)?);
        }
        Ok(WalkResult { status, inodes })
    }

    /// Walks `components` starting at `dir_fd` and returns each component's [`Statx`] without
    /// allocating or leaking any guest `control_fd`.
    pub fn walk_stat(&mut self, dir_fd: Fdid, components: &[&[u8]]) -> FsResult<Vec<Statx>> {
        let mut w = Writer::with_capacity(64);
        w.u64(dir_fd);
        w.string_array(components).map_err(|_| libc::ENAMETOOLONG)?;
        let resp_buf = self.rpc(MID_WALK_STAT, w.as_slice())?;
        let mut c = Cursor::new(resp_buf);
        let count = usize::from(c.u16().map_err(|_| libc::EIO)?);
        if count > components.len() {
            return Err(libc::EIO);
        }
        let mut stats = Vec::with_capacity(count);
        for _ in 0..count {
            stats.push(Statx::decode(&mut c).map_err(|_| libc::EIO)?);
        }
        Ok(stats)
    }

    pub fn open_at(&mut self, control_fd: Fdid, linux_flags: u32) -> FsResult<Fdid> {
        let mut w = Writer::with_capacity(16);
        w.u64(control_fd);
        w.u32(linux_flags);
        w.u32(0);
        let resp_buf = self.rpc(MID_OPEN_AT, w.as_slice())?;
        let mut c = Cursor::new(resp_buf);
        c.u64().map_err(|_| libc::EIO)
    }

    pub fn open_create_at(
        &mut self,
        common: CreateCommon,
        linux_flags: u32,
        name: &[u8],
    ) -> FsResult<(Inode, Fdid)> {
        let mut w = Writer::with_capacity(64);
        common.encode(&mut w);
        w.u32(linux_flags);
        w.sized_bytes(name).map_err(|_| libc::ENAMETOOLONG)?;
        let resp_buf = self.rpc(MID_OPEN_CREATE_AT, w.as_slice())?;
        let mut c = Cursor::new(resp_buf);
        let inode = Inode::decode(&mut c).map_err(|_| libc::EIO)?;
        let open_fd = c.u64().map_err(|_| libc::EIO)?;
        Ok((inode, open_fd))
    }

    pub fn close(&mut self, fds: &[Fdid]) -> FsResult<()> {
        if fds.is_empty() {
            return Ok(());
        }
        let mut w = Writer::with_capacity(2usize.saturating_add(fds.len().saturating_mul(8)));
        w.fd_array(fds).map_err(|_| libc::EINVAL)?;
        self.rpc(MID_CLOSE, w.as_slice())?;
        Ok(())
    }

    pub fn fsync(&mut self, fds: &[Fdid]) -> FsResult<()> {
        if fds.is_empty() {
            return Ok(());
        }
        let mut w = Writer::with_capacity(2usize.saturating_add(fds.len().saturating_mul(8)));
        w.fd_array(fds).map_err(|_| libc::EINVAL)?;
        self.rpc(MID_FSYNC, w.as_slice())?;
        Ok(())
    }

    /// Reads up to `dst.len()` bytes from `open_fd` starting at `offset`, using `kwshm` bulk slots
    /// for transfers `>= SHM_MIN_TRANSFER` when negotiated and transparently chunking otherwise.
    pub fn pread(&mut self, open_fd: Fdid, offset: u64, dst: &mut [u8]) -> FsResult<usize> {
        if dst.len() >= SHM_MIN_TRANSFER
            && let Some(pool) = self.shm.clone()
        {
            return self.pread_shm(&pool, open_fd, offset, dst);
        }
        let max_chunk =
            usize::try_from(self.max_message_size.saturating_sub(64)).unwrap_or(4096).max(4096);
        let mut total_read: usize = 0;
        while total_read < dst.len() {
            let rem = dst.len().checked_sub(total_read).ok_or(libc::EIO)?;
            let want = rem.min(max_chunk);
            let want_u32 = u32::try_from(want).map_err(|_| libc::EINVAL)?;
            let off = offset
                .checked_add(u64::try_from(total_read).map_err(|_| libc::EINVAL)?)
                .ok_or(libc::EINVAL)?;

            let mut req_bytes = [0u8; 24];
            req_bytes.get_mut(0..8).ok_or(libc::EIO)?.copy_from_slice(&off.to_le_bytes());
            req_bytes.get_mut(8..16).ok_or(libc::EIO)?.copy_from_slice(&open_fd.to_le_bytes());
            req_bytes.get_mut(16..20).ok_or(libc::EIO)?.copy_from_slice(&want_u32.to_le_bytes());
            let resp_buf = self.rpc(MID_PREAD, &req_bytes)?;
            let mut c = Cursor::new(resp_buf);
            let got_u64 = c.u64().map_err(|_| libc::EIO)?;
            let got = usize::try_from(got_u64).map_err(|_| libc::EIO)?;
            if got > want {
                return Err(libc::EIO);
            }
            let data = c.take(got).map_err(|_| libc::EIO)?;
            let end = total_read.checked_add(got).ok_or(libc::EIO)?;
            let target = dst.get_mut(total_read..end).ok_or(libc::EIO)?;
            target.copy_from_slice(data);
            total_read = end;
            if got < want {
                break;
            }
        }
        Ok(total_read)
    }

    fn pread_shm(
        &mut self,
        pool: &Arc<ShmSlotPool>,
        open_fd: Fdid,
        offset: u64,
        dst: &mut [u8],
    ) -> FsResult<usize> {
        let mut lease = pool.acquire().map_err(|_| libc::EIO)?;
        let slot_cap = pool.slot_size();
        let mut total_read: usize = 0;
        while total_read < dst.len() {
            let rem = dst.len().checked_sub(total_read).ok_or(libc::EIO)?;
            let want = rem.min(slot_cap);
            let want_u32 = u32::try_from(want).map_err(|_| libc::EINVAL)?;
            let off = offset
                .checked_add(u64::try_from(total_read).map_err(|_| libc::EINVAL)?)
                .ok_or(libc::EINVAL)?;

            let mut w = Writer::with_capacity(ShmIoReq::WIRE_SIZE);
            ShmIoReq { offset: off, fd: open_fd, count: want_u32, slot_idx: lease.slot_idx() }
                .encode(&mut w);
            lease.mark_in_flight();
            let resp_buf = match self.rpc_checked(MID_INTERNAL_PREAD_SHM, w.as_slice()) {
                Ok(buf) => {
                    lease.mark_idle();
                    buf
                }
                Err((errno, reply_seen)) => {
                    if reply_seen {
                        lease.mark_idle();
                    }
                    return Err(errno);
                }
            };
            let mut c = Cursor::new(resp_buf);
            let got_u64 = c.u64().map_err(|_| libc::EIO)?;
            let got = usize::try_from(got_u64).map_err(|_| libc::EIO)?;
            if got > want {
                return Err(libc::EIO);
            }
            let end = total_read.checked_add(got).ok_or(libc::EIO)?;
            if got > 0 {
                let target = dst.get_mut(total_read..end).ok_or(libc::EIO)?;
                lease.read_into(target).map_err(|_| libc::EIO)?;
            }
            total_read = end;
            if got < want {
                break;
            }
        }
        Ok(total_read)
    }

    /// Writes `src` to `open_fd` starting at `offset`, using `kwshm` bulk slots for transfers
    /// `>= SHM_MIN_TRANSFER` when negotiated and transparently chunking directly in `self.tx_buf`
    /// otherwise.
    pub fn pwrite(&mut self, open_fd: Fdid, offset: u64, src: &[u8]) -> FsResult<usize> {
        if src.len() >= SHM_MIN_TRANSFER
            && let Some(pool) = self.shm.clone()
        {
            return self.pwrite_shm(&pool, open_fd, offset, src);
        }
        let max_chunk =
            usize::try_from(self.max_message_size.saturating_sub(64)).unwrap_or(4096).max(4096);
        let mut total_written: usize = 0;
        while total_written < src.len() {
            let rem = src.len().checked_sub(total_written).ok_or(libc::EIO)?;
            let want = rem.min(max_chunk);
            let end = total_written.checked_add(want).ok_or(libc::EIO)?;
            let chunk = src.get(total_written..end).ok_or(libc::EIO)?;
            let want_u32 = u32::try_from(want).map_err(|_| libc::EINVAL)?;
            let off = offset
                .checked_add(u64::try_from(total_written).map_err(|_| libc::EINVAL)?)
                .ok_or(libc::EINVAL)?;
            let payload_len = 20u32.checked_add(want_u32).ok_or(libc::EINVAL)?;
            let total = SOCK_HEADER_LEN.checked_add(payload_len as usize).ok_or(libc::EINVAL)?;

            self.tx_buf.clear();
            self.tx_buf.reserve(total);
            self.tx_buf.extend_from_slice(&SockHeader { payload_len, mid: MID_PWRITE }.encode());
            self.tx_buf.extend_from_slice(&off.to_le_bytes());
            self.tx_buf.extend_from_slice(&open_fd.to_le_bytes());
            self.tx_buf.extend_from_slice(&want_u32.to_le_bytes());
            self.tx_buf.extend_from_slice(chunk);

            let resp_buf = self.send_framed_and_recv(MID_PWRITE)?;
            let mut c = Cursor::new(resp_buf);
            let written_u64 = c.u64().map_err(|_| libc::EIO)?;
            let written = usize::try_from(written_u64).map_err(|_| libc::EIO)?;
            if written > want {
                return Err(libc::EIO);
            }
            total_written = total_written.checked_add(written).ok_or(libc::EIO)?;
            if written == 0 {
                break;
            }
        }
        Ok(total_written)
    }

    fn pwrite_shm(
        &mut self,
        pool: &Arc<ShmSlotPool>,
        open_fd: Fdid,
        offset: u64,
        src: &[u8],
    ) -> FsResult<usize> {
        let mut lease = pool.acquire().map_err(|_| libc::EIO)?;
        let slot_cap = pool.slot_size();
        let mut total_written: usize = 0;
        while total_written < src.len() {
            let rem = src.len().checked_sub(total_written).ok_or(libc::EIO)?;
            let want = rem.min(slot_cap);
            let end = total_written.checked_add(want).ok_or(libc::EIO)?;
            let chunk = src.get(total_written..end).ok_or(libc::EIO)?;
            let want_u32 = u32::try_from(want).map_err(|_| libc::EINVAL)?;
            let off = offset
                .checked_add(u64::try_from(total_written).map_err(|_| libc::EINVAL)?)
                .ok_or(libc::EINVAL)?;

            lease.write_from(chunk).map_err(|_| libc::EIO)?;
            let mut w = Writer::with_capacity(ShmIoReq::WIRE_SIZE);
            ShmIoReq { offset: off, fd: open_fd, count: want_u32, slot_idx: lease.slot_idx() }
                .encode(&mut w);
            lease.mark_in_flight();
            let resp_buf = match self.rpc_checked(MID_INTERNAL_PWRITE_SHM, w.as_slice()) {
                Ok(buf) => {
                    lease.mark_idle();
                    buf
                }
                Err((errno, reply_seen)) => {
                    if reply_seen {
                        lease.mark_idle();
                    }
                    return Err(errno);
                }
            };
            let mut c = Cursor::new(resp_buf);
            let written_u64 = c.u64().map_err(|_| libc::EIO)?;
            let written = usize::try_from(written_u64).map_err(|_| libc::EIO)?;
            if written > want {
                return Err(libc::EIO);
            }
            total_written = total_written.checked_add(written).ok_or(libc::EIO)?;
            if written == 0 {
                break;
            }
        }
        Ok(total_written)
    }

    pub fn mkdir_at(&mut self, common: CreateCommon, name: &[u8]) -> FsResult<Inode> {
        let mut w = Writer::with_capacity(64);
        common.encode(&mut w);
        w.sized_bytes(name).map_err(|_| libc::ENAMETOOLONG)?;
        let resp_buf = self.rpc(MID_MKDIR_AT, w.as_slice())?;
        let mut c = Cursor::new(resp_buf);
        Inode::decode(&mut c).map_err(|_| libc::EIO)
    }

    pub fn symlink_at(
        &mut self,
        dir_fd: Fdid,
        uid: u32,
        gid: u32,
        name: &[u8],
        target: &[u8],
    ) -> FsResult<Inode> {
        let mut w = Writer::with_capacity(128);
        w.u64(dir_fd);
        w.u32(uid);
        w.u32(gid);
        w.sized_bytes(name).map_err(|_| libc::ENAMETOOLONG)?;
        w.sized_bytes(target).map_err(|_| libc::ENAMETOOLONG)?;
        let resp_buf = self.rpc(MID_SYMLINK_AT, w.as_slice())?;
        let mut c = Cursor::new(resp_buf);
        Inode::decode(&mut c).map_err(|_| libc::EIO)
    }

    pub fn link_at(&mut self, dir_fd: Fdid, target_fd: Fdid, name: &[u8]) -> FsResult<Inode> {
        let mut w = Writer::with_capacity(64);
        w.u64(dir_fd);
        w.u64(target_fd);
        w.sized_bytes(name).map_err(|_| libc::ENAMETOOLONG)?;
        let resp_buf = self.rpc(MID_LINK_AT, w.as_slice())?;
        let mut c = Cursor::new(resp_buf);
        Inode::decode(&mut c).map_err(|_| libc::EIO)
    }

    pub fn fstat_fs(&mut self, control_fd: Fdid) -> FsResult<StatFs> {
        let mut w = Writer::with_capacity(8);
        w.u64(control_fd);
        let resp_buf = self.rpc(MID_FSTAT_FS, w.as_slice())?;
        let mut c = Cursor::new(resp_buf);
        StatFs::decode(&mut c).map_err(|_| libc::EIO)
    }

    pub fn fallocate(
        &mut self,
        open_fd: Fdid,
        mode: u64,
        offset: u64,
        length: u64,
    ) -> FsResult<()> {
        let mut w = Writer::with_capacity(32);
        w.u64(open_fd);
        w.u64(mode);
        w.u64(offset);
        w.u64(length);
        self.rpc(MID_FALLOCATE, w.as_slice())?;
        Ok(())
    }

    pub fn read_link_at(&mut self, control_fd: Fdid) -> FsResult<Vec<u8>> {
        let mut w = Writer::with_capacity(8);
        w.u64(control_fd);
        let resp_buf = self.rpc(MID_READ_LINK_AT, w.as_slice())?;
        let mut c = Cursor::new(resp_buf);
        Ok(c.sized_bytes().map_err(|_| libc::EIO)?.to_vec())
    }

    pub fn unlink_at(&mut self, dir_fd: Fdid, name: &[u8], linux_flags: u32) -> FsResult<()> {
        let mut w = Writer::with_capacity(64);
        w.u64(dir_fd);
        w.u32(linux_flags);
        w.sized_bytes(name).map_err(|_| libc::ENAMETOOLONG)?;
        self.rpc(MID_UNLINK_AT, w.as_slice())?;
        Ok(())
    }

    pub fn rename_at(
        &mut self,
        old_dir: Fdid,
        old_name: &[u8],
        new_dir: Fdid,
        new_name: &[u8],
        linux_flags: u32,
    ) -> FsResult<()> {
        let mut w = Writer::with_capacity(128);
        w.u64(old_dir);
        w.u64(new_dir);
        w.sized_bytes(old_name).map_err(|_| libc::ENAMETOOLONG)?;
        w.sized_bytes(new_name).map_err(|_| libc::ENAMETOOLONG)?;
        let mid = if linux_flags == 0 {
            MID_RENAME_AT
        } else {
            w.u32(linux_flags);
            MID_RENAME_AT2
        };
        self.rpc(mid, w.as_slice())?;
        Ok(())
    }

    pub fn getdents64(&mut self, open_dir_fd: Fdid, count: i32) -> FsResult<Vec<Dirent64>> {
        let mut w = Writer::with_capacity(16);
        w.u64(open_dir_fd);
        w.i32(count);
        w.u32(0);
        let resp_buf = self.rpc(MID_GETDENTS64, w.as_slice())?;
        let mut c = Cursor::new(resp_buf);
        let n = usize::from(c.u16().map_err(|_| libc::EIO)?);
        // Each wire dirent is at least 27 bytes; bound allocation against remaining bytes.
        let min_bytes = n.checked_mul(27).ok_or(libc::EIO)?;
        if min_bytes > c.remaining() {
            return Err(libc::EIO);
        }
        let mut out = Vec::with_capacity(n);
        for _ in 0..n {
            out.push(Dirent64::decode(&mut c).map_err(|_| libc::EIO)?);
        }
        Ok(out)
    }

    pub fn fget_xattr(
        &mut self,
        control_fd: Fdid,
        name: &[u8],
        buf_size: u32,
    ) -> FsResult<Vec<u8>> {
        let mut w = Writer::with_capacity(64);
        w.u64(control_fd);
        w.u32(buf_size);
        w.sized_bytes(name).map_err(|_| libc::ENAMETOOLONG)?;
        let resp_buf = self.rpc(MID_FGET_XATTR, w.as_slice())?;
        let mut c = Cursor::new(resp_buf);
        Ok(c.sized_bytes().map_err(|_| libc::EIO)?.to_vec())
    }

    pub fn fset_xattr(
        &mut self,
        control_fd: Fdid,
        name: &[u8],
        value: &[u8],
        linux_flags: u32,
    ) -> FsResult<()> {
        let mut w = Writer::with_capacity(64usize.saturating_add(value.len()));
        w.u64(control_fd);
        w.u32(linux_flags);
        w.sized_bytes(name).map_err(|_| libc::ENAMETOOLONG)?;
        w.sized_bytes(value).map_err(|_| libc::E2BIG)?;
        self.rpc(MID_FSET_XATTR, w.as_slice())?;
        Ok(())
    }

    pub fn flist_xattr(&mut self, control_fd: Fdid, req_size: u64) -> FsResult<Vec<Vec<u8>>> {
        let mut w = Writer::with_capacity(16);
        w.u64(control_fd);
        w.u64(req_size);
        let resp_buf = self.rpc(MID_FLIST_XATTR, w.as_slice())?;
        let mut c = Cursor::new(resp_buf);
        let items = c.string_array(4096).map_err(|_| libc::EIO)?;
        Ok(items.into_iter().map(|s| s.to_vec()).collect())
    }

    pub fn fremove_xattr(&mut self, control_fd: Fdid, name: &[u8]) -> FsResult<()> {
        let mut w = Writer::with_capacity(64);
        w.u64(control_fd);
        w.sized_bytes(name).map_err(|_| libc::ENAMETOOLONG)?;
        self.rpc(MID_FREMOVE_XATTR, w.as_slice())?;
        Ok(())
    }

    pub fn internal_syncfs(&mut self) -> FsResult<()> {
        self.rpc(MID_INTERNAL_SYNCFS, &[])?;
        Ok(())
    }

    pub fn internal_shutdown(&mut self) -> FsResult<()> {
        self.rpc(MID_INTERNAL_SHUTDOWN, &[])?;
        Ok(())
    }
}
