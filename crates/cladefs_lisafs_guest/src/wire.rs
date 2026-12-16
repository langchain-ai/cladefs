// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! gVisor LISAFS wire protocol types, constants, and checked encoder/decoder (board 16864).
//!
//! Matches upstream `gvisor.dev/gvisor/pkg/lisafs` (`message.go`, `statx.go`, `sock.go`,
//! `channel.go`). All untrusted wire bytes are parsed through [`Cursor`] with checked arithmetic
//! and checked slicing (`#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]`).

#![deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]

/// LISAFS message ID (`uint16` on the wire).
pub type Mid = u16;

/// LISAFS file descriptor identifier (`uint64` on the wire; `0` is invalid).
pub type Fdid = u64;

/// Invalid `FDID` sentinel.
pub const INVALID_FDID: Fdid = 0;

/// Sentinel for an unset UID in `SetStatReq` / create requests (`math.MaxUint32`).
pub const NO_UID: u32 = u32::MAX;

/// Sentinel for an unset GID in `SetStatReq` / create requests (`math.MaxUint32`).
pub const NO_GID: u32 = u32::MAX;

/// Size of the LISAFS Unix-socket frame header (`payload_len: u32, mid: u16, _pad: u16`).
pub const SOCK_HEADER_LEN: usize = 8;

/// Size of the LISAFS `flipcall` channel header (`mid: u16, num_fds: u8, _pad: u8`).
pub const CHANNEL_HEADER_LEN: usize = 4;

/// Default maximum message payload size (1 MiB, well within a 2 MiB huge page).
pub const DEFAULT_MAX_MESSAGE_SIZE: u32 = 1 << 20;

/// Hard upper bound on any single LISAFS payload accepted on a socket frame (4 MiB).
pub const MAX_ALLOWED_MESSAGE_SIZE: u32 = 4 << 20;

/// Size of wire-encoded [`StatxTimestamp`] in bytes.
pub const STATX_TIMESTAMP_WIRE_SIZE: usize = 16;

/// Size of wire-encoded [`Statx`] in bytes.
pub const STATX_WIRE_SIZE: usize = 144;

/// Size of wire-encoded [`Inode`] in bytes (`FDID` + `Statx`).
pub const INODE_WIRE_SIZE: usize = 8 + STATX_WIRE_SIZE;

// LISAFS message IDs (`pkg/lisafs/message.go`).
pub const MID_ERROR: Mid = 0;
pub const MID_MOUNT: Mid = 1;
pub const MID_CHANNEL: Mid = 2;
pub const MID_FSTAT: Mid = 3;
pub const MID_SET_STAT: Mid = 4;
pub const MID_WALK: Mid = 5;
pub const MID_WALK_STAT: Mid = 6;
pub const MID_OPEN_AT: Mid = 7;
pub const MID_OPEN_CREATE_AT: Mid = 8;
pub const MID_CLOSE: Mid = 9;
pub const MID_FSYNC: Mid = 10;
pub const MID_PWRITE: Mid = 11;
pub const MID_PREAD: Mid = 12;
pub const MID_MKDIR_AT: Mid = 13;
pub const MID_MKNOD_AT: Mid = 14;
pub const MID_SYMLINK_AT: Mid = 15;
pub const MID_LINK_AT: Mid = 16;
pub const MID_FSTAT_FS: Mid = 17;
pub const MID_FALLOCATE: Mid = 18;
pub const MID_READ_LINK_AT: Mid = 19;
pub const MID_FLUSH: Mid = 20;
pub const MID_CONNECT: Mid = 21;
pub const MID_UNLINK_AT: Mid = 22;
pub const MID_RENAME_AT: Mid = 23;
pub const MID_GETDENTS64: Mid = 24;
pub const MID_FGET_XATTR: Mid = 25;
pub const MID_FSET_XATTR: Mid = 26;
pub const MID_FLIST_XATTR: Mid = 27;
pub const MID_FREMOVE_XATTR: Mid = 28;
pub const MID_BIND_AT: Mid = 29;
pub const MID_LISTEN: Mid = 30;
pub const MID_ACCEPT: Mid = 31;
pub const MID_CONNECT_WITH_CREDS: Mid = 32;
pub const MID_RENAME_AT2: Mid = 33;
pub const MID_CONNECT_WITH_GROUPS: Mid = 34;

/// Private host↔guest opcode (`cladefs-gofer` ↔ `cladefs-lisafsd`) querying an open regular
/// file's physical block-device extent map (`FS_IOC_FIEMAP`).
///
/// NEVER advertised in `SUPPORTED_GUEST_MIDS` and explicitly rejected by `cladefs-gofer`'s
/// untrusted Sentry-facing transport boundary (`transport.rs`).
pub const MID_INTERNAL_FIEMAP: Mid = 0xFF01;

/// Private host↔guest opcode (`cladefs-gofer` ↔ `cladefs-lisafsd`) requesting clean session drain,
/// filesystem sync + unmount (when booted with `--init-xfs` / `--init-dev`), and server exit.
///
/// NEVER advertised in `SUPPORTED_GUEST_MIDS` and explicitly rejected by `cladefs-gofer`'s
/// untrusted Sentry-facing transport boundary (`transport.rs`).
pub const MID_INTERNAL_SHUTDOWN: Mid = 0xFF02;

/// Private host↔guest opcode (`cladefs_fskit` ↔ `cladefs-lisafsd`) issuing a single `syncfs(2)`
/// on the exported filesystem root to flush all dirty data and metadata in one syscall.
///
/// NEVER advertised in `SUPPORTED_GUEST_MIDS` and explicitly rejected by `cladefs-gofer`'s
/// untrusted Sentry-facing transport boundary (`transport.rs`).
pub const MID_INTERNAL_SYNCFS: Mid = 0xFF03;

/// Private host↔guest opcode (`unkernel_host` ↔ `cladefs-lisafsd`) initializing a guest-exported
/// `/dev/kwshm` sealed `memfd` bulk-slot pool for zero-fragmentation `PRead`/`PWrite` transfers.
///
/// NEVER advertised in `SUPPORTED_GUEST_MIDS` and explicitly rejected by `cladefs-gofer`'s
/// untrusted Sentry-facing transport boundary (`transport.rs`).
pub const MID_INTERNAL_SHM_INIT: Mid = 0xFF04;

/// Private host↔guest opcode performing `pread(2)` directly into a negotiated `kwshm` slot.
///
/// NEVER advertised in `SUPPORTED_GUEST_MIDS` and explicitly rejected by `cladefs-gofer`'s
/// untrusted Sentry-facing transport boundary (`transport.rs`).
pub const MID_INTERNAL_PREAD_SHM: Mid = 0xFF05;

/// Private host↔guest opcode performing `pwrite(2)` directly from a negotiated `kwshm` slot.
///
/// NEVER advertised in `SUPPORTED_GUEST_MIDS` and explicitly rejected by `cladefs-gofer`'s
/// untrusted Sentry-facing transport boundary (`transport.rs`).
pub const MID_INTERNAL_PWRITE_SHM: Mid = 0xFF06;

/// Maximum `kwshm` bulk slot size accepted by `MID_INTERNAL_SHM_INIT` (2 MiB).
pub const MAX_SHM_SLOT_SIZE: u32 = 2 << 20;

/// Maximum number of `kwshm` bulk slots accepted by `MID_INTERNAL_SHM_INIT`.
pub const MAX_SHM_SLOTS: u32 = 16;

/// Maximum total `kwshm` bulk pool bytes accepted by `MID_INTERNAL_SHM_INIT` (16 MiB).
pub const MAX_SHM_TOTAL_BYTES: usize = 16 << 20;

/// Maximum extents returned in a single `MID_INTERNAL_FIEMAP` response.
pub const MAX_FIEMAP_EXTENTS: u32 = 256;

// Linux `FIEMAP_EXTENT_*` flags (`include/uapi/linux/fiemap.h`).
pub const FIEMAP_EXTENT_LAST: u32 = 0x0000_0001;
pub const FIEMAP_EXTENT_UNKNOWN: u32 = 0x0000_0002;
pub const FIEMAP_EXTENT_DELALLOC: u32 = 0x0000_0004;
pub const FIEMAP_EXTENT_ENCODED: u32 = 0x0000_0008;
pub const FIEMAP_EXTENT_DATA_ENCRYPTED: u32 = 0x0000_0080;
pub const FIEMAP_EXTENT_NOT_ALIGNED: u32 = 0x0000_0100;
pub const FIEMAP_EXTENT_DATA_INLINE: u32 = 0x0000_0200;
pub const FIEMAP_EXTENT_DATA_TAIL: u32 = 0x0000_0400;
pub const FIEMAP_EXTENT_UNWRITTEN: u32 = 0x0000_0800;
pub const FIEMAP_EXTENT_MERGED: u32 = 0x0000_1000;
pub const FIEMAP_EXTENT_SHARED: u32 = 0x0000_2000;

// `WalkStatus` values (`pkg/lisafs/message.go`).
pub const WALK_SUCCESS: u8 = 0;
pub const WALK_COMPONENT_DOES_NOT_EXIST: u8 = 1;
pub const WALK_COMPONENT_SYMLINK: u8 = 2;

// Linux `STATX_*` mask bits used in `Statx.mask` and `SetStatReq.mask`.
pub const STATX_TYPE: u32 = 0x0000_0001;
pub const STATX_MODE: u32 = 0x0000_0002;
pub const STATX_NLINK: u32 = 0x0000_0004;
pub const STATX_UID: u32 = 0x0000_0008;
pub const STATX_GID: u32 = 0x0000_0010;
pub const STATX_ATIME: u32 = 0x0000_0020;
pub const STATX_MTIME: u32 = 0x0000_0040;
pub const STATX_CTIME: u32 = 0x0000_0080;
pub const STATX_INO: u32 = 0x0000_0100;
pub const STATX_SIZE: u32 = 0x0000_0200;
pub const STATX_BLOCKS: u32 = 0x0000_0400;
pub const STATX_BASIC_STATS: u32 = 0x0000_07ff;

/// Mask of `SetStatReq.mask` bits accepted by LISAFS.
pub const SET_STAT_SUPPORTED_MASK: u32 =
    STATX_MODE | STATX_UID | STATX_GID | STATX_SIZE | STATX_ATIME | STATX_MTIME;

/// Special `tv_nsec` values for `SetStatReq` timestamps (matching Linux `UTIME_NOW`/`UTIME_OMIT`).
pub const UTIME_NOW: i64 = (1 << 30) - 1;
pub const UTIME_OMIT: i64 = (1 << 30) - 2;

/// Maximum path components accepted in a single `Walk` or `WalkStat` request.
pub const MAX_WALK_COMPONENTS: usize = 4096;

/// Maximum FDs accepted in a single `Close` or `FSync` batch request.
pub const MAX_BATCH_FDS: usize = 4096;

/// Wire decoding error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WireError {
    Truncated,
    Overflow,
    TooLarge,
    OutOfRange,
    InvalidUtf8,
}

impl std::fmt::Display for WireError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Truncated => write!(f, "truncated LISAFS message"),
            Self::Overflow => write!(f, "integer overflow decoding LISAFS message"),
            Self::TooLarge => write!(f, "LISAFS field exceeds protocol limit"),
            Self::OutOfRange => write!(f, "LISAFS field outside its protocol range"),
            Self::InvalidUtf8 => write!(f, "non-UTF-8 string in LISAFS message"),
        }
    }
}

/// The smallest message-size limit a LISAFS peer may negotiate: one page.
pub const MIN_MESSAGE_SIZE: u32 = 4096;

/// A LISAFS message-size limit in bytes, always within
/// `MIN_MESSAGE_SIZE..=MAX_ALLOWED_MESSAGE_SIZE`.
///
/// A mount reply's limit is the peer's word, and its holders size buffers and bound reads by it,
/// so it is checked once, as the reply is decoded (board 17731: a FIEMAP bypass that took the raw
/// `u32` allocated what a hostile reply's `u32::MAX` let a `PRead` ask for, ~4 GiB).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct MessageLimit(u32);

impl MessageLimit {
    /// The limit a session holds before its mount reply says otherwise.
    pub const DEFAULT: Self = Self(DEFAULT_MAX_MESSAGE_SIZE);

    /// The limit of `bytes`, or `None` outside `MIN_MESSAGE_SIZE..=MAX_ALLOWED_MESSAGE_SIZE`.
    pub const fn new(bytes: u32) -> Option<Self> {
        if bytes >= MIN_MESSAGE_SIZE && bytes <= MAX_ALLOWED_MESSAGE_SIZE {
            Some(Self(bytes))
        } else {
            None
        }
    }

    /// The limit in bytes.
    pub const fn bytes(self) -> u32 {
        self.0
    }
}

impl Default for MessageLimit {
    fn default() -> Self {
        Self::DEFAULT
    }
}

impl std::error::Error for WireError {}

/// Checked little-endian byte reader for untrusted LISAFS wire payloads.
pub struct Cursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    pub fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    pub fn take(&mut self, n: usize) -> Result<&'a [u8], WireError> {
        let end = self.pos.checked_add(n).ok_or(WireError::Overflow)?;
        let slice = self.buf.get(self.pos..end).ok_or(WireError::Truncated)?;
        self.pos = end;
        Ok(slice)
    }

    pub fn u8(&mut self) -> Result<u8, WireError> {
        let b = self.take(1)?;
        b.first().copied().ok_or(WireError::Truncated)
    }

    pub fn u16(&mut self) -> Result<u16, WireError> {
        let b: [u8; 2] = self.take(2)?.try_into().map_err(|_| WireError::Truncated)?;
        Ok(u16::from_le_bytes(b))
    }

    pub fn u32(&mut self) -> Result<u32, WireError> {
        let b: [u8; 4] = self.take(4)?.try_into().map_err(|_| WireError::Truncated)?;
        Ok(u32::from_le_bytes(b))
    }

    pub fn i32(&mut self) -> Result<i32, WireError> {
        let b: [u8; 4] = self.take(4)?.try_into().map_err(|_| WireError::Truncated)?;
        Ok(i32::from_le_bytes(b))
    }

    pub fn u64(&mut self) -> Result<u64, WireError> {
        let b: [u8; 8] = self.take(8)?.try_into().map_err(|_| WireError::Truncated)?;
        Ok(u64::from_le_bytes(b))
    }

    pub fn i64(&mut self) -> Result<i64, WireError> {
        let b: [u8; 8] = self.take(8)?.try_into().map_err(|_| WireError::Truncated)?;
        Ok(i64::from_le_bytes(b))
    }

    /// Reads a LISAFS `SizedString` (`u16` byte length followed by raw bytes).
    pub fn sized_bytes(&mut self) -> Result<&'a [u8], WireError> {
        let len = usize::from(self.u16()?);
        self.take(len)
    }

    /// Reads a LISAFS `SizedString` as UTF-8.
    pub fn sized_str(&mut self) -> Result<&'a str, WireError> {
        let bytes = self.sized_bytes()?;
        std::str::from_utf8(bytes).map_err(|_| WireError::InvalidUtf8)
    }

    /// Reads a LISAFS `StringArray` (`u16` element count followed by `SizedString`s).
    pub fn string_array(&mut self, max_items: usize) -> Result<Vec<&'a [u8]>, WireError> {
        let count = usize::from(self.u16()?);
        if count > max_items {
            return Err(WireError::TooLarge);
        }
        // Each item occupies at least 2 bytes on the wire.
        let min_bytes = count.checked_mul(2).ok_or(WireError::Overflow)?;
        if min_bytes > self.remaining() {
            return Err(WireError::Truncated);
        }
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            out.push(self.sized_bytes()?);
        }
        Ok(out)
    }

    /// Reads a LISAFS `FdArray` (`u16` element count followed by `FDID`s).
    pub fn fd_array(&mut self, max_items: usize) -> Result<Vec<Fdid>, WireError> {
        let count = usize::from(self.u16()?);
        if count > max_items {
            return Err(WireError::TooLarge);
        }
        let need = count.checked_mul(8).ok_or(WireError::Overflow)?;
        if need > self.remaining() {
            return Err(WireError::Truncated);
        }
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            out.push(self.u64()?);
        }
        Ok(out)
    }
}

/// Little-endian wire encoder for LISAFS payloads.
#[derive(Default)]
pub struct Writer {
    buf: Vec<u8>,
}

impl Writer {
    pub fn new() -> Self {
        Self { buf: Vec::new() }
    }

    pub fn with_capacity(cap: usize) -> Self {
        Self { buf: Vec::with_capacity(cap) }
    }

    pub fn len(&self) -> usize {
        self.buf.len()
    }

    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.buf
    }

    pub fn into_vec(self) -> Vec<u8> {
        self.buf
    }

    pub fn u8(&mut self, v: u8) {
        self.buf.push(v);
    }

    pub fn u16(&mut self, v: u16) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub fn u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub fn i32(&mut self, v: i32) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub fn u64(&mut self, v: u64) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub fn i64(&mut self, v: i64) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub fn bytes(&mut self, b: &[u8]) {
        self.buf.extend_from_slice(b);
    }

    pub fn sized_bytes(&mut self, b: &[u8]) -> Result<(), WireError> {
        let len = u16::try_from(b.len()).map_err(|_| WireError::TooLarge)?;
        self.u16(len);
        self.bytes(b);
        Ok(())
    }

    pub fn string_array(&mut self, items: &[&[u8]]) -> Result<(), WireError> {
        let count = u16::try_from(items.len()).map_err(|_| WireError::TooLarge)?;
        self.u16(count);
        for item in items {
            self.sized_bytes(item)?;
        }
        Ok(())
    }

    pub fn fd_array(&mut self, fds: &[Fdid]) -> Result<(), WireError> {
        let count = u16::try_from(fds.len()).map_err(|_| WireError::TooLarge)?;
        self.u16(count);
        for &fd in fds {
            self.u64(fd);
        }
        Ok(())
    }
}

/// Decoded LISAFS Unix-socket frame header (`pkg/lisafs/sock.go`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SockHeader {
    pub payload_len: u32,
    pub mid: Mid,
}

impl SockHeader {
    pub fn decode(bytes: &[u8; SOCK_HEADER_LEN]) -> Self {
        let mut c = Cursor::new(bytes);
        // SAFETY-free: `bytes` has exact length `SOCK_HEADER_LEN` (8).
        let payload_len = c.u32().unwrap_or(0);
        let mid = c.u16().unwrap_or(0);
        Self { payload_len, mid }
    }

    pub fn encode(self) -> [u8; SOCK_HEADER_LEN] {
        let mut out = [0u8; SOCK_HEADER_LEN];
        let p = self.payload_len.to_le_bytes();
        let m = self.mid.to_le_bytes();
        if let Some(dst) = out.get_mut(0..4) {
            dst.copy_from_slice(&p);
        }
        if let Some(dst) = out.get_mut(4..6) {
            dst.copy_from_slice(&m);
        }
        out
    }
}

/// Decoded LISAFS `flipcall` channel header (`pkg/lisafs/channel.go`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChannelHeader {
    pub mid: Mid,
    pub num_fds: u8,
}

impl ChannelHeader {
    pub fn decode(bytes: &[u8; CHANNEL_HEADER_LEN]) -> Self {
        let mut c = Cursor::new(bytes);
        let mid = c.u16().unwrap_or(0);
        let num_fds = c.u8().unwrap_or(0);
        Self { mid, num_fds }
    }

    pub fn encode(self) -> [u8; CHANNEL_HEADER_LEN] {
        let mut out = [0u8; CHANNEL_HEADER_LEN];
        let m = self.mid.to_le_bytes();
        if let Some(dst) = out.get_mut(0..2) {
            dst.copy_from_slice(&m);
        }
        if let Some(dst) = out.get_mut(2) {
            *dst = self.num_fds;
        }
        out
    }
}

/// Wire-stable `struct statx_timestamp` (`pkg/lisafs/statx.go`, 16 bytes).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StatxTimestamp {
    pub sec: i64,
    pub nsec: u32,
}

impl StatxTimestamp {
    pub fn encode(&self, w: &mut Writer) {
        w.i64(self.sec);
        w.u32(self.nsec);
        w.i32(0);
    }

    pub fn decode(c: &mut Cursor<'_>) -> Result<Self, WireError> {
        let sec = c.i64()?;
        let nsec = c.u32()?;
        let _pad = c.i32()?;
        Ok(Self { sec, nsec })
    }
}

/// Wire-stable `lisafs.Statx` (`pkg/lisafs/statx.go`, 144 bytes).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Statx {
    pub mask: u32,
    pub blksize: u32,
    pub attributes: u64,
    pub nlink: u32,
    pub uid: u32,
    pub gid: u32,
    pub mode: u16,
    pub ino: u64,
    pub size: u64,
    pub blocks: u64,
    pub attributes_mask: u64,
    pub atime: StatxTimestamp,
    pub btime: StatxTimestamp,
    pub ctime: StatxTimestamp,
    pub mtime: StatxTimestamp,
    pub rdev_major: u32,
    pub rdev_minor: u32,
    pub dev_major: u32,
    pub dev_minor: u32,
}

impl Statx {
    pub fn encode(&self, w: &mut Writer) {
        w.u32(self.mask);
        w.u32(self.blksize);
        w.u64(self.attributes);
        w.u32(self.nlink);
        w.u32(self.uid);
        w.u32(self.gid);
        w.u16(self.mode);
        w.u16(0);
        w.u64(self.ino);
        w.u64(self.size);
        w.u64(self.blocks);
        w.u64(self.attributes_mask);
        self.atime.encode(w);
        self.btime.encode(w);
        self.ctime.encode(w);
        self.mtime.encode(w);
        w.u32(self.rdev_major);
        w.u32(self.rdev_minor);
        w.u32(self.dev_major);
        w.u32(self.dev_minor);
    }

    pub fn decode(c: &mut Cursor<'_>) -> Result<Self, WireError> {
        let mask = c.u32()?;
        let blksize = c.u32()?;
        let attributes = c.u64()?;
        let nlink = c.u32()?;
        let uid = c.u32()?;
        let gid = c.u32()?;
        let mode = c.u16()?;
        let _pad = c.u16()?;
        let ino = c.u64()?;
        let size = c.u64()?;
        let blocks = c.u64()?;
        let attributes_mask = c.u64()?;
        let atime = StatxTimestamp::decode(c)?;
        let btime = StatxTimestamp::decode(c)?;
        let ctime = StatxTimestamp::decode(c)?;
        let mtime = StatxTimestamp::decode(c)?;
        let rdev_major = c.u32()?;
        let rdev_minor = c.u32()?;
        let dev_major = c.u32()?;
        let dev_minor = c.u32()?;
        Ok(Self {
            mask,
            blksize,
            attributes,
            nlink,
            uid,
            gid,
            mode,
            ino,
            size,
            blocks,
            attributes_mask,
            atime,
            btime,
            ctime,
            mtime,
            rdev_major,
            rdev_minor,
            dev_major,
            dev_minor,
        })
    }
}

/// Wire-stable `lisafs.Inode` (`FDID` + `Statx`, 152 bytes).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Inode {
    pub control_fd: Fdid,
    pub stat: Statx,
}

impl Inode {
    pub fn encode(&self, w: &mut Writer) {
        w.u64(self.control_fd);
        self.stat.encode(w);
    }

    pub fn decode(c: &mut Cursor<'_>) -> Result<Self, WireError> {
        let control_fd = c.u64()?;
        let stat = Statx::decode(c)?;
        Ok(Self { control_fd, stat })
    }
}

/// Wire-stable `lisafs.MountResp`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MountResp {
    pub root: Inode,
    pub max_message_size: MessageLimit,
    pub supported_ms: Vec<Mid>,
}

impl MountResp {
    pub fn encode(&self, w: &mut Writer) -> Result<(), WireError> {
        self.root.encode(w);
        w.u32(self.max_message_size.bytes());
        let n = u16::try_from(self.supported_ms.len()).map_err(|_| WireError::TooLarge)?;
        w.u16(n);
        for &m in &self.supported_ms {
            w.u16(m);
        }
        Ok(())
    }

    pub fn decode(c: &mut Cursor<'_>) -> Result<Self, WireError> {
        let root = Inode::decode(c)?;
        let max_message_size = MessageLimit::new(c.u32()?).ok_or(WireError::OutOfRange)?;
        let count = usize::from(c.u16()?);
        let need = count.checked_mul(2).ok_or(WireError::Overflow)?;
        if need > c.remaining() {
            return Err(WireError::Truncated);
        }
        let mut supported_ms = Vec::with_capacity(count);
        for _ in 0..count {
            supported_ms.push(c.u16()?);
        }
        Ok(Self { root, max_message_size, supported_ms })
    }
}

/// Wire-stable `lisafs.ChannelResp` (16 bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChannelResp {
    pub data_offset: i64,
    pub data_length: u64,
}

impl ChannelResp {
    pub fn encode(&self, w: &mut Writer) {
        w.i64(self.data_offset);
        w.u64(self.data_length);
    }

    pub fn decode(c: &mut Cursor<'_>) -> Result<Self, WireError> {
        Ok(Self { data_offset: c.i64()?, data_length: c.u64()? })
    }
}

/// Wire-stable `lisafs.ErrorResp` (4 bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ErrorResp {
    pub errno: u32,
}

impl ErrorResp {
    pub fn encode(&self, w: &mut Writer) {
        w.u32(self.errno);
    }

    pub fn decode(c: &mut Cursor<'_>) -> Result<Self, WireError> {
        Ok(Self { errno: c.u32()? })
    }
}

/// Wire-stable `lisafs.SetStatReq` (64 bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SetStatReq {
    pub fd: Fdid,
    pub mask: u32,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub size: u64,
    pub atime_sec: i64,
    pub atime_nsec: i64,
    pub mtime_sec: i64,
    pub mtime_nsec: i64,
}

impl SetStatReq {
    pub fn encode(&self, w: &mut Writer) {
        w.u64(self.fd);
        w.u32(self.mask);
        w.u32(self.mode);
        w.u32(self.uid);
        w.u32(self.gid);
        w.u64(self.size);
        w.i64(self.atime_sec);
        w.i64(self.atime_nsec);
        w.i64(self.mtime_sec);
        w.i64(self.mtime_nsec);
    }

    pub fn decode(c: &mut Cursor<'_>) -> Result<Self, WireError> {
        Ok(Self {
            fd: c.u64()?,
            mask: c.u32()?,
            mode: c.u32()?,
            uid: c.u32()?,
            gid: c.u32()?,
            size: c.u64()?,
            atime_sec: c.i64()?,
            atime_nsec: c.i64()?,
            mtime_sec: c.i64()?,
            mtime_nsec: c.i64()?,
        })
    }
}

/// Wire-stable `lisafs.SetStatResp` (8 bytes).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SetStatResp {
    pub failure_mask: u32,
    pub failure_errno: u32,
}

impl SetStatResp {
    pub fn encode(&self, w: &mut Writer) {
        w.u32(self.failure_mask);
        w.u32(self.failure_errno);
    }

    pub fn decode(c: &mut Cursor<'_>) -> Result<Self, WireError> {
        Ok(Self { failure_mask: c.u32()?, failure_errno: c.u32()? })
    }
}

/// Request payload for [`MID_INTERNAL_FIEMAP`] (20 bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FiemapReq {
    pub fd: Fdid,
    pub start: u64,
    pub max_extents: u32,
}

impl FiemapReq {
    pub fn encode(&self, w: &mut Writer) {
        w.u64(self.fd);
        w.u64(self.start);
        w.u32(self.max_extents);
    }

    pub fn decode(c: &mut Cursor<'_>) -> Result<Self, WireError> {
        Ok(Self { fd: c.u64()?, start: c.u64()?, max_extents: c.u32()? })
    }
}

/// Single physical extent entry in [`FiemapResp`] (28 bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FiemapExtentWire {
    pub logical: u64,
    pub physical: u64,
    pub length: u64,
    pub flags: u32,
}

impl FiemapExtentWire {
    pub const WIRE_SIZE: usize = 28;

    pub fn encode(&self, w: &mut Writer) {
        w.u64(self.logical);
        w.u64(self.physical);
        w.u64(self.length);
        w.u32(self.flags);
    }

    pub fn decode(c: &mut Cursor<'_>) -> Result<Self, WireError> {
        Ok(Self { logical: c.u64()?, physical: c.u64()?, length: c.u64()?, flags: c.u32()? })
    }
}

/// Response payload for [`MID_INTERNAL_FIEMAP`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FiemapResp {
    pub dev_major: u32,
    pub dev_minor: u32,
    pub ino: u64,
    pub file_size: u64,
    pub complete: bool,
    pub extents: Vec<FiemapExtentWire>,
}

impl FiemapResp {
    pub fn encode(&self, w: &mut Writer) -> Result<(), WireError> {
        let count = u32::try_from(self.extents.len()).map_err(|_| WireError::Overflow)?;
        if count > MAX_FIEMAP_EXTENTS {
            return Err(WireError::TooLarge);
        }
        w.u32(self.dev_major);
        w.u32(self.dev_minor);
        w.u64(self.ino);
        w.u64(self.file_size);
        w.u8(u8::from(self.complete));
        w.u8(0);
        w.u16(0);
        w.u32(count);
        for ext in &self.extents {
            ext.encode(w);
        }
        Ok(())
    }

    pub fn decode(c: &mut Cursor<'_>) -> Result<Self, WireError> {
        let dev_major = c.u32()?;
        let dev_minor = c.u32()?;
        let ino = c.u64()?;
        let file_size = c.u64()?;
        let complete = c.u8()? != 0;
        let _pad1 = c.u8()?;
        let _pad2 = c.u16()?;
        let count = c.u32()?;
        if count > MAX_FIEMAP_EXTENTS {
            return Err(WireError::TooLarge);
        }
        let count_usize = count as usize;
        let need =
            count_usize.checked_mul(FiemapExtentWire::WIRE_SIZE).ok_or(WireError::Overflow)?;
        if need > c.remaining() {
            return Err(WireError::Truncated);
        }
        let mut extents = Vec::with_capacity(count_usize);
        for _ in 0..count_usize {
            extents.push(FiemapExtentWire::decode(c)?);
        }
        Ok(Self { dev_major, dev_minor, ino, file_size, complete, extents })
    }
}

/// Request payload for `MID_INTERNAL_SHM_INIT` (8 bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShmInitReq {
    pub slot_size: u32,
    pub num_slots: u32,
}

impl ShmInitReq {
    pub const WIRE_SIZE: usize = 8;

    pub fn encode(&self, w: &mut Writer) {
        w.u32(self.slot_size);
        w.u32(self.num_slots);
    }

    pub fn decode(c: &mut Cursor<'_>) -> Result<Self, WireError> {
        let slot_size = c.u32()?;
        let num_slots = c.u32()?;
        Ok(Self { slot_size, num_slots })
    }
}

/// Response payload for `MID_INTERNAL_SHM_INIT` (16 bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShmInitResp {
    pub export_id: u32,
    pub slot_size: u32,
    pub num_slots: u32,
    pub flags: u32,
}

impl ShmInitResp {
    pub const WIRE_SIZE: usize = 16;

    pub fn encode(&self, w: &mut Writer) {
        w.u32(self.export_id);
        w.u32(self.slot_size);
        w.u32(self.num_slots);
        w.u32(self.flags);
    }

    pub fn decode(c: &mut Cursor<'_>) -> Result<Self, WireError> {
        let export_id = c.u32()?;
        let slot_size = c.u32()?;
        let num_slots = c.u32()?;
        let flags = c.u32()?;
        Ok(Self { export_id, slot_size, num_slots, flags })
    }
}

/// Request payload for `MID_INTERNAL_PREAD_SHM` and `MID_INTERNAL_PWRITE_SHM` (24 bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShmIoReq {
    pub offset: u64,
    pub fd: Fdid,
    pub count: u32,
    pub slot_idx: u32,
}

impl ShmIoReq {
    pub const WIRE_SIZE: usize = 24;

    pub fn encode(&self, w: &mut Writer) {
        w.u64(self.offset);
        w.u64(self.fd);
        w.u32(self.count);
        w.u32(self.slot_idx);
    }

    pub fn decode(c: &mut Cursor<'_>) -> Result<Self, WireError> {
        let offset = c.u64()?;
        let fd = c.u64()?;
        let count = c.u32()?;
        let slot_idx = c.u32()?;
        Ok(Self { offset, fd, count, slot_idx })
    }
}

/// Wire-stable `lisafs.createCommon` (24 bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CreateCommon {
    pub dir_fd: Fdid,
    pub uid: u32,
    pub gid: u32,
    pub mode: u16,
}

impl CreateCommon {
    pub fn encode(&self, w: &mut Writer) {
        w.u64(self.dir_fd);
        w.u32(self.uid);
        w.u32(self.gid);
        w.u16(self.mode);
        w.u16(0);
        w.u32(0);
    }

    pub fn decode(c: &mut Cursor<'_>) -> Result<Self, WireError> {
        let dir_fd = c.u64()?;
        let uid = c.u32()?;
        let gid = c.u32()?;
        let mode = c.u16()?;
        let _pad1 = c.u16()?;
        let _pad2 = c.u32()?;
        Ok(Self { dir_fd, uid, gid, mode })
    }
}

/// Wire-stable `lisafs.StatFS` (64 bytes).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StatFs {
    pub fs_type: u64,
    pub block_size: i64,
    pub blocks: u64,
    pub blocks_free: u64,
    pub blocks_available: u64,
    pub files: u64,
    pub files_free: u64,
    pub name_length: u64,
}

impl StatFs {
    pub fn encode(&self, w: &mut Writer) {
        w.u64(self.fs_type);
        w.i64(self.block_size);
        w.u64(self.blocks);
        w.u64(self.blocks_free);
        w.u64(self.blocks_available);
        w.u64(self.files);
        w.u64(self.files_free);
        w.u64(self.name_length);
    }

    pub fn decode(c: &mut Cursor<'_>) -> Result<Self, WireError> {
        Ok(Self {
            fs_type: c.u64()?,
            block_size: c.i64()?,
            blocks: c.u64()?,
            blocks_free: c.u64()?,
            blocks_available: c.u64()?,
            files: c.u64()?,
            files_free: c.u64()?,
            name_length: c.u64()?,
        })
    }
}

/// Wire-stable `lisafs.Dirent64`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dirent64 {
    pub ino: u64,
    pub dev_minor: u32,
    pub dev_major: u32,
    pub off: u64,
    pub d_type: u8,
    pub name: Vec<u8>,
}

impl Dirent64 {
    pub fn encoded_len(&self) -> Result<usize, WireError> {
        // 8 (ino) + 4 (dev_minor) + 4 (dev_major) + 8 (off) + 1 (type) + 2 (name len) + name.len()
        if self.name.len() > usize::from(u16::MAX) {
            return Err(WireError::TooLarge);
        }
        27usize.checked_add(self.name.len()).ok_or(WireError::Overflow)
    }

    pub fn encode(&self, w: &mut Writer) -> Result<(), WireError> {
        w.u64(self.ino);
        w.u32(self.dev_minor);
        w.u32(self.dev_major);
        w.u64(self.off);
        w.u8(self.d_type);
        w.sized_bytes(&self.name)
    }

    pub fn decode(c: &mut Cursor<'_>) -> Result<Self, WireError> {
        let ino = c.u64()?;
        let dev_minor = c.u32()?;
        let dev_major = c.u32()?;
        let off = c.u64()?;
        let d_type = c.u8()?;
        let name = c.sized_bytes()?.to_vec();
        Ok(Self { ino, dev_minor, dev_major, off, d_type, name })
    }
}

/// Validates a single LISAFS path component (`pkg/lisafs/handlers.go:checkSafeName`), rejecting
/// empty names, `.`, `..`, `/`, and embedded NUL bytes.
pub fn is_safe_name(name: &[u8]) -> bool {
    !name.is_empty() && name != b"." && name != b".." && !name.contains(&b'/') && !name.contains(&0)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A mount reply decodes only with a limit inside `MIN_MESSAGE_SIZE..=MAX_ALLOWED_MESSAGE_SIZE`:
    /// its edges and their neighbours, and `u32::MAX` (board 17731's hostile reply).
    #[test]
    fn mount_reply_limit_is_checked_as_it_is_decoded() {
        let edges = [
            0,
            1,
            MIN_MESSAGE_SIZE - 1,
            MIN_MESSAGE_SIZE,
            MIN_MESSAGE_SIZE + 1,
            DEFAULT_MAX_MESSAGE_SIZE,
            MAX_ALLOWED_MESSAGE_SIZE - 1,
            MAX_ALLOWED_MESSAGE_SIZE,
            MAX_ALLOWED_MESSAGE_SIZE + 1,
            u32::MAX,
        ];
        for raw in edges {
            let mut w = Writer::new();
            Inode { control_fd: 1, stat: Statx::default() }.encode(&mut w);
            w.u32(raw);
            w.u16(0);
            let got = MountResp::decode(&mut Cursor::new(w.as_slice())).map(|m| m.max_message_size);
            let expected = if (MIN_MESSAGE_SIZE..=MAX_ALLOWED_MESSAGE_SIZE).contains(&raw) {
                Ok(MessageLimit::new(raw).expect("in range"))
            } else {
                Err(WireError::OutOfRange)
            };
            assert_eq!(got, expected, "limit {raw}");
        }
    }
}
