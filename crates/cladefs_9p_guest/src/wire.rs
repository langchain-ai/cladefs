// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Checked 9P2000.L wire codec (board 16073).
//!
//! Every untrusted frame entering from a remote 9P client is validated here once before any
//! filesystem operation runs. Arithmetic overflow and unchecked indexing are denied at compile
//! time.

#![deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]

/// 9P2000.L protocol version string.
pub const VERSION_9P2000_L: &str = "9P2000.L";

/// Minimum valid 9P frame header: `size[4] + type[1] + tag[2]`.
pub const HEADER_SIZE: usize = 7;

/// Minimum negotiated `msize` (matches Linux `v9fs` minimum).
pub const MIN_MSIZE: u32 = 4096;

/// Maximum negotiated `msize`: 1 MiB + 24 bytes of 9P header headroom so a full 1 MiB `Tread` /
/// `Twrite` payload fits in a single message.
pub const MAX_MSIZE: u32 = (1 << 20) + 24;

/// Maximum number of path components in a single `Twalk` (9P2000 `MAXWELEM`).
pub const MAX_WELEM: u16 = 16;

/// Maximum single path-component or string length accepted in 9P control fields.
pub const MAX_NAME_BYTES: usize = 4096;

/// Linux `V9FS_MAGIC`.
pub const V9FS_MAGIC: u32 = 0x0102_1997;

// 9P2000.L message types (Linux `include/net/9p/9p.h`).
pub const RLERROR: u8 = 7;
pub const TSTATFS: u8 = 8;
pub const RSTATFS: u8 = 9;
pub const TLOPEN: u8 = 12;
pub const RLOPEN: u8 = 13;
pub const TLCREATE: u8 = 14;
pub const RLCREATE: u8 = 15;
pub const TSYMLINK: u8 = 16;
pub const RSYMLINK: u8 = 17;
pub const TMKNOD: u8 = 18;
pub const RMKNOD: u8 = 19;
pub const TRENAME: u8 = 20;
pub const RRENAME: u8 = 21;
pub const TREADLINK: u8 = 22;
pub const RREADLINK: u8 = 23;
pub const TGETATTR: u8 = 24;
pub const RGETATTR: u8 = 25;
pub const TSETATTR: u8 = 26;
pub const RSETATTR: u8 = 27;
pub const TXATTRWALK: u8 = 30;
pub const RXATTRWALK: u8 = 31;
pub const TXATTRCREATE: u8 = 32;
pub const RXATTRCREATE: u8 = 33;
pub const TREADDIR: u8 = 40;
pub const RREADDIR: u8 = 41;
pub const TFSYNC: u8 = 50;
pub const RFSYNC: u8 = 51;
pub const TLOCK: u8 = 52;
pub const RLOCK: u8 = 53;
pub const TGETLOCK: u8 = 54;
pub const RGETLOCK: u8 = 55;
pub const TLINK: u8 = 70;
pub const RLINK: u8 = 71;
pub const TMKDIR: u8 = 72;
pub const RMKDIR: u8 = 73;
pub const TRENAMEAT: u8 = 74;
pub const RRENAMEAT: u8 = 75;
pub const TUNLINKAT: u8 = 76;
pub const RUNLINKAT: u8 = 77;
pub const TVERSION: u8 = 100;
pub const RVERSION: u8 = 101;
pub const TAUTH: u8 = 102;
pub const TATTACH: u8 = 104;
pub const RATTACH: u8 = 105;
pub const TFLUSH: u8 = 108;
pub const RFLUSH: u8 = 109;
pub const TWALK: u8 = 110;
pub const RWALK: u8 = 111;
pub const TREAD: u8 = 116;
pub const RREAD: u8 = 117;
pub const TWRITE: u8 = 118;
pub const RWRITE: u8 = 119;
pub const TCLUNK: u8 = 120;
pub const RCLUNK: u8 = 121;
pub const TREMOVE: u8 = 122;
pub const RREMOVE: u8 = 123;

// Qid types.
pub const QTDIR: u8 = 0x80;
pub const QTSYMLINK: u8 = 0x02;
pub const QTFILE: u8 = 0x00;

// Linux 9P2000.L open flags (architecture-independent wire constants from Linux `net/9p/9p.h`).
pub const P9_DOTL_RDONLY: u32 = 0o0000_0000;
pub const P9_DOTL_WRONLY: u32 = 0o0000_0001;
pub const P9_DOTL_RDWR: u32 = 0o0000_0002;
pub const P9_DOTL_ACCMODE: u32 = 0o0000_0003;
pub const P9_DOTL_CREAT: u32 = 0o0000_0100;
pub const P9_DOTL_EXCL: u32 = 0o0000_0200;
pub const P9_DOTL_TRUNC: u32 = 0o0000_1000;
pub const P9_DOTL_APPEND: u32 = 0o0000_2000;
pub const P9_DOTL_NONBLOCK: u32 = 0o0000_4000;
pub const P9_DOTL_DSYNC: u32 = 0o0001_0000;
pub const P9_DOTL_FASYNC: u32 = 0o0002_0000;
pub const P9_DOTL_DIRECT: u32 = 0o0004_0000;
pub const P9_DOTL_LARGEFILE: u32 = 0o0010_0000;
pub const P9_DOTL_DIRECTORY: u32 = 0o0020_0000;
pub const P9_DOTL_NOFOLLOW: u32 = 0o0040_0000;
pub const P9_DOTL_NOATIME: u32 = 0o0100_0000;
pub const P9_DOTL_CLOEXEC: u32 = 0o0200_0000;
pub const P9_DOTL_SYNC: u32 = 0o0400_0000;

/// Mask of 9P2000.L open flags recognized by this server.
pub const P9_DOTL_KNOWN_OPEN_FLAGS: u32 = P9_DOTL_ACCMODE
    | P9_DOTL_CREAT
    | P9_DOTL_EXCL
    | P9_DOTL_TRUNC
    | P9_DOTL_APPEND
    | P9_DOTL_NONBLOCK
    | P9_DOTL_DSYNC
    | P9_DOTL_FASYNC
    | P9_DOTL_DIRECT
    | P9_DOTL_LARGEFILE
    | P9_DOTL_DIRECTORY
    | P9_DOTL_NOFOLLOW
    | P9_DOTL_NOATIME
    | P9_DOTL_CLOEXEC
    | P9_DOTL_SYNC;

// `Tgetattr` / `Rgetattr` mask bits (`P9_STATS_*`).
pub const P9_STATS_BASIC: u64 = 0x0000_07ff;

// `Tsetattr` valid bitmask (`P9_SETATTR_*`).
pub const P9_SETATTR_MODE: u32 = 0x0000_0001;
pub const P9_SETATTR_UID: u32 = 0x0000_0002;
pub const P9_SETATTR_GID: u32 = 0x0000_0004;
pub const P9_SETATTR_SIZE: u32 = 0x0000_0008;
pub const P9_SETATTR_ATIME: u32 = 0x0000_0010;
pub const P9_SETATTR_MTIME: u32 = 0x0000_0020;
pub const P9_SETATTR_CTIME: u32 = 0x0000_0040;
pub const P9_SETATTR_ATIME_SET: u32 = 0x0000_0080;
pub const P9_SETATTR_MTIME_SET: u32 = 0x0000_0100;

// `Tunlinkat` flag.
pub const P9_DOTL_AT_REMOVEDIR: u32 = 0x200;

// `Tlock` / `Rlock` status codes.
pub const P9_LOCK_SUCCESS: u8 = 0;
pub const P9_LOCK_TYPE_UNLCK: u8 = 2;

/// Unique server-side file identifier on the 9P wire (`13` bytes).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Qid {
    pub qtype: u8,
    pub version: u32,
    pub path: u64,
}

/// Wire decoding error mapped to a Linux errno on `Rlerror`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WireError(pub u32);

impl WireError {
    pub const EPROTO: Self = Self(71);
    pub const EINVAL: Self = Self(22);
    pub const EILSEQ: Self = Self(84);
}

/// Checked little-endian cursor over an untrusted 9P frame body.
pub struct Cursor<'a> {
    buf: &'a [u8],
}

impl<'a> Cursor<'a> {
    /// Creates a cursor positioned at the payload immediately following the 7-byte 9P header.
    pub fn from_frame(frame: &'a [u8]) -> Result<(u8, u16, Self), WireError> {
        let (hdr, body) = frame.split_at_checked(HEADER_SIZE).ok_or(WireError::EPROTO)?;
        let size = u32::from_le_bytes(
            hdr.get(0..4).and_then(|s| s.try_into().ok()).ok_or(WireError::EPROTO)?,
        );
        if usize::try_from(size).ok() != Some(frame.len()) {
            return Err(WireError::EPROTO);
        }
        let msg_type = *hdr.get(4).ok_or(WireError::EPROTO)?;
        let tag = u16::from_le_bytes(
            hdr.get(5..7).and_then(|s| s.try_into().ok()).ok_or(WireError::EPROTO)?,
        );
        Ok((msg_type, tag, Self { buf: body }))
    }

    pub fn remaining(&self) -> usize {
        self.buf.len()
    }

    pub fn read_u8(&mut self) -> Result<u8, WireError> {
        let (head, rest) = self.buf.split_at_checked(1).ok_or(WireError::EPROTO)?;
        self.buf = rest;
        head.first().copied().ok_or(WireError::EPROTO)
    }

    pub fn read_u16(&mut self) -> Result<u16, WireError> {
        let (head, rest) = self.buf.split_at_checked(2).ok_or(WireError::EPROTO)?;
        self.buf = rest;
        let bytes: [u8; 2] = head.try_into().map_err(|_| WireError::EPROTO)?;
        Ok(u16::from_le_bytes(bytes))
    }

    pub fn read_u32(&mut self) -> Result<u32, WireError> {
        let (head, rest) = self.buf.split_at_checked(4).ok_or(WireError::EPROTO)?;
        self.buf = rest;
        let bytes: [u8; 4] = head.try_into().map_err(|_| WireError::EPROTO)?;
        Ok(u32::from_le_bytes(bytes))
    }

    pub fn read_u64(&mut self) -> Result<u64, WireError> {
        let (head, rest) = self.buf.split_at_checked(8).ok_or(WireError::EPROTO)?;
        self.buf = rest;
        let bytes: [u8; 8] = head.try_into().map_err(|_| WireError::EPROTO)?;
        Ok(u64::from_le_bytes(bytes))
    }

    pub fn read_bytes(&mut self, len: usize) -> Result<&'a [u8], WireError> {
        let (head, rest) = self.buf.split_at_checked(len).ok_or(WireError::EPROTO)?;
        self.buf = rest;
        Ok(head)
    }

    pub fn read_str(&mut self) -> Result<&'a str, WireError> {
        let len = usize::from(self.read_u16()?);
        if len > MAX_NAME_BYTES {
            return Err(WireError::EINVAL);
        }
        let raw = self.read_bytes(len)?;
        std::str::from_utf8(raw).map_err(|_| WireError::EILSEQ)
    }

    /// Reads a raw byte string (`u16` length + bytes), bounded by [`MAX_NAME_BYTES`], without
    /// requiring UTF-8 (for Linux filenames/symlinks/xattr names). Rejects embedded NUL bytes.
    pub fn read_cstr_bytes(&mut self) -> Result<&'a [u8], WireError> {
        let len = usize::from(self.read_u16()?);
        if len > MAX_NAME_BYTES {
            return Err(WireError::EINVAL);
        }
        let raw = self.read_bytes(len)?;
        if raw.contains(&0) {
            return Err(WireError::EINVAL);
        }
        Ok(raw)
    }
}

/// Validates a single directory entry name component (non-empty, not `.` or `..`, no `/` or NUL).
pub fn validate_entry_name(name: &[u8]) -> Result<(), WireError> {
    if name.is_empty() || name == b"." || name == b".." || name.contains(&b'/') || name.contains(&0)
    {
        return Err(WireError::EINVAL);
    }
    Ok(())
}

/// Validates a single `Twalk` path element (`..` is allowed and handled explicitly by the walker;
/// empty, `.`, `/`, and NUL are rejected).
pub fn validate_walk_name(name: &[u8]) -> Result<(), WireError> {
    if name.is_empty() || name == b"." || name.contains(&b'/') || name.contains(&0) {
        return Err(WireError::EINVAL);
    }
    Ok(())
}

/// Little-endian 9P2000.L reply encoder.
pub struct Writer {
    buf: Vec<u8>,
}

impl Writer {
    pub fn with_capacity(payload_cap: usize) -> Self {
        let mut buf = Vec::with_capacity(HEADER_SIZE.saturating_add(payload_cap));
        buf.resize(HEADER_SIZE, 0);
        Self { buf }
    }

    pub fn write_u8(&mut self, v: u8) {
        self.buf.push(v);
    }

    pub fn write_u16(&mut self, v: u16) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub fn write_u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub fn write_u64(&mut self, v: u64) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub fn write_raw(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    pub fn write_bytes_str(&mut self, bytes: &[u8]) -> Result<(), WireError> {
        let len = u16::try_from(bytes.len()).map_err(|_| WireError::EINVAL)?;
        self.write_u16(len);
        self.write_raw(bytes);
        Ok(())
    }

    pub fn write_str(&mut self, s: &str) -> Result<(), WireError> {
        self.write_bytes_str(s.as_bytes())
    }

    pub fn write_qid(&mut self, qid: Qid) {
        self.write_u8(qid.qtype);
        self.write_u32(qid.version);
        self.write_u64(qid.path);
    }

    /// Finalizes the 7-byte 9P header and returns the complete frame.
    pub fn finish(mut self, msg_type: u8, tag: u16) -> Result<Vec<u8>, WireError> {
        let size = u32::try_from(self.buf.len()).map_err(|_| WireError::EINVAL)?;
        let hdr = self.buf.get_mut(0..HEADER_SIZE).ok_or(WireError::EPROTO)?;
        if let Some(slot) = hdr.get_mut(0..4) {
            slot.copy_from_slice(&size.to_le_bytes());
        }
        if let Some(slot) = hdr.get_mut(4) {
            *slot = msg_type;
        }
        if let Some(slot) = hdr.get_mut(5..7) {
            slot.copy_from_slice(&tag.to_le_bytes());
        }
        Ok(self.buf)
    }
}

/// Builds an `Rlerror` frame with Linux `errno`.
pub fn error_reply(tag: u16, errno: u32) -> Vec<u8> {
    let mut w = Writer::with_capacity(4);
    w.write_u32(errno);
    // 11 bytes always fits in `u32`.
    w.finish(RLERROR, tag).expect("Rlerror fits in u32")
}

/// Reads one length-prefixed 9P frame from `reader`, bounded by `max_frame_size`.
/// Returns `Ok(None)` on clean EOF at a frame boundary.
pub fn read_frame(
    reader: &mut impl std::io::Read,
    max_frame_size: u32,
) -> std::io::Result<Option<Vec<u8>>> {
    let mut size_buf = [0u8; 4];
    let mut got = 0usize;
    while got < 4 {
        let Some(dst) = size_buf.get_mut(got..4) else {
            return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "short header"));
        };
        match reader.read(dst) {
            Ok(0) if got == 0 => return Ok(None),
            Ok(0) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "truncated 9P frame size",
                ));
            }
            Ok(n) => {
                got = got.checked_add(n).ok_or_else(|| {
                    std::io::Error::new(std::io::ErrorKind::InvalidData, "size overflow")
                })?;
            }
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }
    let frame_size = u32::from_le_bytes(size_buf);
    let min_size = u32::try_from(HEADER_SIZE).unwrap_or(7);
    if frame_size < min_size || frame_size > max_frame_size {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("invalid 9P frame size {frame_size} (allowed {min_size}..={max_frame_size})"),
        ));
    }
    let total = usize::try_from(frame_size)
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "frame size overflow"))?;
    let mut frame = vec![0u8; total];
    if let Some(slot) = frame.get_mut(0..4) {
        slot.copy_from_slice(&size_buf);
    }
    if let Some(rest) = frame.get_mut(4..) {
        reader.read_exact(rest)?;
    }
    Ok(Some(frame))
}

/// Non-blocking/interruptible variant of [`read_frame`] for raw file descriptors that wakes
/// promptly when `stop` becomes true (review 575 #3702).
#[cfg(target_os = "linux")]
pub fn read_frame_interruptible(
    fd: std::os::fd::RawFd,
    max_frame_size: u32,
    stop: &std::sync::atomic::AtomicBool,
) -> std::io::Result<Option<Vec<u8>>> {
    use std::sync::atomic::Ordering;

    fn read_exact_or_eof(
        fd: std::os::fd::RawFd,
        buf: &mut [u8],
        allow_clean_eof: bool,
        stop: &std::sync::atomic::AtomicBool,
    ) -> std::io::Result<bool> {
        let mut got = 0usize;
        while got < buf.len() {
            if stop.load(Ordering::Acquire) {
                return Ok(false);
            }
            let mut pfd = libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
            // SAFETY: `pfd` is a valid single-element `pollfd` array for this call.
            let ready = unsafe { libc::poll(&mut pfd, 1, 100) };
            if ready < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
            if ready == 0 {
                continue;
            }
            let Some(dst) = buf.get_mut(got..) else {
                return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "slice bounds"));
            };
            // SAFETY: `dst` is a valid writable byte slice of length `dst.len()`.
            let n = unsafe {
                libc::recv(fd, dst.as_mut_ptr().cast(), dst.len(), libc::MSG_DONTWAIT)
            };
            if n < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::Interrupted
                    || err.kind() == std::io::ErrorKind::WouldBlock
                {
                    continue;
                }
                return Err(err);
            }
            if n == 0 {
                if allow_clean_eof && got == 0 {
                    return Ok(false);
                }
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "truncated 9P frame",
                ));
            }
            let n_usize = usize::try_from(n).map_err(|_| {
                std::io::Error::new(std::io::ErrorKind::InvalidData, "negative read")
            })?;
            got = got.checked_add(n_usize).ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::InvalidData, "read overflow")
            })?;
        }
        Ok(true)
    }

    let mut size_buf = [0u8; 4];
    if !read_exact_or_eof(fd, &mut size_buf, true, stop)? {
        return Ok(None);
    }
    let frame_size = u32::from_le_bytes(size_buf);
    let min_size = u32::try_from(HEADER_SIZE).unwrap_or(7);
    if frame_size < min_size || frame_size > max_frame_size {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("invalid 9P frame size {frame_size} (allowed {min_size}..={max_frame_size})"),
        ));
    }
    let total = usize::try_from(frame_size)
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "frame size overflow"))?;
    let mut frame = vec![0u8; total];
    if let Some(slot) = frame.get_mut(0..4) {
        slot.copy_from_slice(&size_buf);
    }
    if let Some(rest) = frame.get_mut(4..)
        && !read_exact_or_eof(fd, rest, false, stop)?
    {
        return Ok(None);
    }
    Ok(Some(frame))
}

/// Non-blocking/interruptible socket write for raw descriptors that wakes promptly when `stop`
/// becomes true instead of wedging shutdown on a full send buffer (review 587 #3743).
/// Returns `Ok(true)` when all bytes were sent, or `Ok(false)` if interrupted by `stop`.
#[cfg(target_os = "linux")]
pub fn write_all_interruptible(
    fd: std::os::fd::RawFd,
    data: &[u8],
    stop: &std::sync::atomic::AtomicBool,
) -> std::io::Result<bool> {
    use std::sync::atomic::Ordering;

    let mut written = 0usize;
    while written < data.len() {
        if stop.load(Ordering::Acquire) {
            return Ok(false);
        }
        let mut pfd = libc::pollfd { fd, events: libc::POLLOUT, revents: 0 };
        // SAFETY: `pfd` is a valid single-element `pollfd` array for this call.
        let ready = unsafe { libc::poll(&mut pfd, 1, 100) };
        if ready < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        if ready == 0 {
            continue;
        }
        let Some(src) = data.get(written..) else {
            return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "slice bounds"));
        };
        // SAFETY: `src` is a valid readable byte slice of length `src.len()`.
        let n = unsafe {
            libc::send(fd, src.as_ptr().cast(), src.len(), libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL)
        };
        if n < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted
                || err.kind() == std::io::ErrorKind::WouldBlock
            {
                continue;
            }
            return Err(err);
        }
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "failed to write 9P reply frame",
            ));
        }
        let n_usize = usize::try_from(n).map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidData, "negative write")
        })?;
        written = written.checked_add(n_usize).ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::InvalidData, "write overflow")
        })?;
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_header_and_error() {
        let frame = error_reply(42, 13);
        let (ty, tag, mut cur) = Cursor::from_frame(&frame).unwrap();
        assert_eq!(ty, RLERROR);
        assert_eq!(tag, 42);
        assert_eq!(cur.read_u32().unwrap(), 13);
        assert_eq!(cur.remaining(), 0);
    }

    #[test]
    fn refuses_truncated_and_oversized_frames() {
        assert_eq!(Cursor::from_frame(&[0, 1, 2]).err(), Some(WireError::EPROTO));
        // Wrong embedded size.
        let bad = [100, 0, 0, 0, TVERSION, 1, 0];
        assert_eq!(Cursor::from_frame(&bad).err(), Some(WireError::EPROTO));

        let mut slice: &[u8] = &[6, 0, 0, 0, 0, 0];
        assert!(read_frame(&mut slice, MAX_MSIZE).is_err());

        let oversized = (MAX_MSIZE + 1).to_le_bytes();
        let mut over_slice: &[u8] = &oversized;
        assert!(read_frame(&mut over_slice, MAX_MSIZE).is_err());
    }

    #[test]
    fn validates_names_and_rejects_escapes() {
        assert!(validate_entry_name(b"hello.txt").is_ok());
        assert!(validate_entry_name(b"").is_err());
        assert!(validate_entry_name(b".").is_err());
        assert!(validate_entry_name(b"..").is_err());
        assert!(validate_entry_name(b"a/b").is_err());
        assert!(validate_entry_name(b"a\0b").is_err());

        assert!(validate_walk_name(b"..").is_ok());
        assert!(validate_walk_name(b".").is_err());
        assert!(validate_walk_name(b"a/b").is_err());
    }
}
