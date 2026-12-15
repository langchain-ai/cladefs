// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Guest helpers shared by DAX disk tests.

use nix::libc;
use std::ffi::CString;
use std::fs;
use std::os::fd::AsRawFd;

/// The driver's counters cover bytes of the disk with struct pages and the
/// time spent creating them. `made` is not the size of the metadata itself.
#[derive(Debug)]
pub(crate) struct DiskWindow {
    pub made: u64,
    pub made_ns: u64,
}

pub(crate) fn disk_window(len: u64) -> DiskWindow {
    let stats = fs::read_to_string("/sys/block/vext0/device/window").unwrap();
    let field = |key| {
        stats.lines().find_map(|line| line.strip_prefix(key)).unwrap().parse::<u64>().unwrap()
    };
    assert_eq!(field("len "), len);
    DiskWindow { made: field("made "), made_ns: field("made_ns ") }
}

pub(crate) fn fs_bytes(mount: &str) -> u64 {
    let target = CString::new(mount).unwrap();
    // SAFETY: zeroed `statvfs` filled by kernel for valid C string `target`.
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    // SAFETY: `target` and `stat` are valid for the call.
    assert_eq!(unsafe { libc::statvfs(target.as_ptr(), &mut stat) }, 0, "statvfs");
    stat.f_blocks * stat.f_frsize
}

/// Whether the kernel accesses `path` through the DAX window: STATX_ATTR_DAX.
pub fn is_dax(path: &str) -> bool {
    const STATX_ATTR_DAX: u64 = 0x200000;
    // struct statx: stx_attributes at byte 8, stx_attributes_mask at 56.
    let mut buf = [0u64; 32];
    let c_path = CString::new(path).unwrap();
    let ret = unsafe {
        libc::syscall(
            libc::SYS_statx,
            libc::AT_FDCWD,
            c_path.as_ptr(),
            0,
            0x7ff, // STATX_BASIC_STATS
            buf.as_mut_ptr(),
        )
    };
    assert_eq!(ret, 0, "statx: {}", std::io::Error::last_os_error());
    let (attributes, mask) = (buf[1], buf[7]);
    assert_ne!(mask & STATX_ATTR_DAX, 0, "the kernel does not report DAX");
    attributes & STATX_ATTR_DAX != 0
}

/// Connects to host CID 2 on `port` over AF_VSOCK and returns the socket as a `File`.
pub fn try_vsock_connect(port: u32) -> std::io::Result<fs::File> {
    use nix::sys::socket::{AddressFamily, SockFlag, SockType, VsockAddr, connect, socket};
    use std::os::fd::{FromRawFd as _, IntoRawFd as _};
    let fd = socket(AddressFamily::Vsock, SockType::Stream, SockFlag::empty(), None)
        .expect("a vsock socket");
    connect(fd.as_raw_fd(), &VsockAddr::new(2, port))?;
    // SAFETY: `fd` is an open socket owned by the returned File.
    Ok(unsafe { fs::File::from_raw_fd(fd.into_raw_fd()) })
}

/// Reconnects to host vsock `port` until the host sends a role line, returning `(role, conn)`.
pub fn role_from_host(port: u32) -> (String, fs::File) {
    use std::io::{BufRead as _, BufReader};
    let mut conn = None;
    let role = crate::reconnect::exchange(
        || try_vsock_connect(port),
        |host| {
            let mut line = String::new();
            match BufReader::new(host.try_clone()?).read_line(&mut line)? {
                0 => Err(std::io::ErrorKind::UnexpectedEof.into()),
                _ => {
                    conn = Some(host.try_clone()?);
                    Ok(line)
                }
            }
        },
    )
    .expect("reading role from host");
    (role.trim_end().to_owned(), conn.unwrap())
}

/// A shared view of a fixed-size test file. Copy bytes in and out so a positional
/// write through another descriptor never invalidates a borrowed Rust slice.
/// Callers keep the file at least this long until the mapping is dropped.
pub(crate) struct SharedMapping {
    base: *mut u8,
    len: usize,
}

impl SharedMapping {
    pub(crate) fn new(file: &fs::File, offset: usize, len: usize) -> Self {
        assert!(offset.checked_add(len).unwrap() as u64 <= file.metadata().unwrap().len());
        // SAFETY: the kernel chooses a fresh address and the file covers the entire range.
        let base = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                file.as_raw_fd(),
                offset.try_into().unwrap(),
            )
        };
        assert_ne!(base, libc::MAP_FAILED, "mmap: {}", std::io::Error::last_os_error());
        Self { base: base.cast(), len }
    }

    pub(crate) fn write(&mut self, offset: usize, data: &[u8]) {
        assert!(offset.checked_add(data.len()).unwrap() <= self.len);
        // SAFETY: in bounds, writable and disjoint from the caller's buffer.
        unsafe { std::ptr::copy_nonoverlapping(data.as_ptr(), self.base.add(offset), data.len()) };
    }

    pub(crate) fn read(&self, offset: usize, data: &mut [u8]) {
        assert!(offset.checked_add(data.len()).unwrap() <= self.len);
        // SAFETY: in bounds, readable and disjoint from the caller's buffer.
        unsafe {
            std::ptr::copy_nonoverlapping(self.base.add(offset), data.as_mut_ptr(), data.len())
        };
    }

    pub(crate) fn sync(&self) {
        // SAFETY: the mapping is live and starts at a page boundary.
        let rc = unsafe { libc::msync(self.base.cast(), self.len, libc::MS_SYNC) };
        assert_eq!(rc, 0, "msync: {}", std::io::Error::last_os_error());
    }
}

impl Drop for SharedMapping {
    fn drop(&mut self) {
        // SAFETY: this object owns the mapping and never lends out its address.
        let rc = unsafe { libc::munmap(self.base.cast(), self.len) };
        assert_eq!(rc, 0, "munmap: {}", std::io::Error::last_os_error());
    }
}

/// Guest client for the host-side Untracked DAX Mutation Oracle (`dax_oracle.rs`).
pub struct DaxOracleClient {
    conn: fs::File,
}

impl DaxOracleClient {
    /// Connects to the host-side DAX oracle listener on AF_VSOCK port `port`.
    pub fn connect(port: u32) -> Self {
        let conn = crate::reconnect::exchange(|| try_vsock_connect(port), |f| f.try_clone())
            .expect("connecting to host DAX oracle");
        Self { conn }
    }

    /// Triggers a host-side differential verification barrier (`VerifyDiskDax`) after a clean
    /// `sync` + `umount`, panicking immediately if the host reports an untracked DAX mutation.
    pub fn verify_clean(&mut self, label: &str) {
        self.send_and_expect_ok(&format!("verify {label}"));
    }

    /// Negative self-test barrier: asks the host oracle to confirm it detects a deliberate
    /// unsynced `MAP_SHARED` mutation at `disk_offset`.
    pub fn expect_dirty(&mut self, label: &str, disk_offset: u64, live: u8, committed: u8) {
        self.send_and_expect_ok(&format!(
            "expect-dirty {label} {disk_offset:#x} {live:#04x} {committed:#04x}"
        ));
    }

    /// Cleanly terminates the oracle session before VM shutdown.
    pub fn finish(mut self) {
        self.send_and_expect_ok("done");
    }

    fn send_and_expect_ok(&mut self, cmd: &str) {
        use std::io::{BufRead as _, BufReader, Write as _};
        writeln!(self.conn, "{cmd}").expect("writing DAX oracle barrier");
        self.conn.flush().expect("flushing DAX oracle barrier");
        let mut reply = String::new();
        let n = BufReader::new(self.conn.try_clone().expect("cloning oracle stream"))
            .read_line(&mut reply)
            .expect("reading DAX oracle reply");
        assert!(n > 0, "host DAX oracle closed connection during {cmd:?}");
        let trimmed = reply.trim();
        assert_eq!(trimmed, "ok", "host DAX oracle failed on {cmd:?}: {trimmed}");
    }
}
