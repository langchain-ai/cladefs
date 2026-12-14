// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! WASI preview 1 subset imported by `unkernel.wasm` (`arch/wasm/kernel/wasi.c`).
//!
//! Pure-Rust implementation with checked linear-memory access over `0..ram_bytes`.

#![deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use v8_wasm::PromiseId;

pub const ERRNO_SUCCESS: i32 = 0;
pub const ERRNO_AGAIN: i32 = 6;
pub const ERRNO_BADF: i32 = 8;
pub const ERRNO_FAULT: i32 = 21;
pub const ERRNO_INVAL: i32 = 28;
pub const ERRNO_NOENT: i32 = 44;
pub const ERRNO_NOTDIR: i32 = 54;
pub const ERRNO_ROFS: i32 = 69;

const CLOCK_REALTIME: u32 = 0;
const CLOCK_THREAD_CPUTIME: u32 = 3;

const EVENTTYPE_CLOCK: u8 = 0;
const EVENTTYPE_FD_READ: u8 = 1;
const EVENTTYPE_FD_WRITE: u8 = 2;
const SUBCLOCK_ABSTIME: u16 = 1;

const FILETYPE_CHARACTER_DEVICE: u8 = 2;
const FILETYPE_DIRECTORY: u8 = 3;
const FILETYPE_REGULAR_FILE: u8 = 4;

const OFLAGS_CREAT: u32 = 1;
const OFLAGS_DIRECTORY: u32 = 2;
const OFLAGS_TRUNC: u32 = 8;

pub const EXIT_PANIC: u32 = 253;

enum OpenFd {
    Stdin,
    Stdout,
    Stderr,
    Dir { name: Vec<u8>, files: HashMap<String, Arc<[u8]>> },
    File { data: Arc<[u8]>, pos: usize },
}

#[derive(Clone, Debug)]
pub struct Subscription {
    pub userdata: u64,
    pub tag: u8,
    pub clock_id: u32,
    pub deadline_ns: u64,
    pub fd: u32,
}

#[derive(Clone, Debug)]
struct PollEvent {
    userdata: u64,
    event_type: u8,
    error: u16,
    nbytes: u64,
}

pub struct PendingPoll {
    pub promise_id: PromiseId,
    pub out_ptr: usize,
    pub nevents_ptr: usize,
    pub subs: Vec<Subscription>,
    pub wake_at: Option<Instant>,
}

/// Checked view of the guest RAM prefix (`0..ram_bytes`) inside the Wasm memory.
pub struct RamSlice {
    ptr: *mut u8,
    len: usize,
}

impl RamSlice {
    /// Creates a checked RAM slice view.
    ///
    /// # Safety
    /// `ptr` must point to a mapped readable/writable region of at least `len` bytes
    /// for the entire time this `RamSlice` is accessed.
    pub unsafe fn new(ptr: *mut u8, len: usize) -> Self {
        Self { ptr, len }
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn get(&self, offset: usize, len: usize) -> Option<&[u8]> {
        let end = offset.checked_add(len)?;
        if end > self.len {
            return None;
        }
        // SAFETY: `[offset..end]` is within `self.len` of the mapped RAM prefix.
        Some(unsafe { std::slice::from_raw_parts(self.ptr.add(offset), len) })
    }

    pub fn get_mut(&mut self, offset: usize, len: usize) -> Option<&mut [u8]> {
        let end = offset.checked_add(len)?;
        if end > self.len {
            return None;
        }
        // SAFETY: `[offset..end]` is within `self.len` of the mapped RAM prefix and `&mut self`
        // ensures no other Rust reference aliases this view on the V8 isolate thread.
        Some(unsafe { std::slice::from_raw_parts_mut(self.ptr.add(offset), len) })
    }

    pub fn checked_ptr(&self, offset: usize, len: usize) -> Option<*mut u8> {
        let end = offset.checked_add(len)?;
        if end > self.len {
            return None;
        }
        // SAFETY: `[offset..end]` is within `self.len` of the mapped RAM prefix.
        Some(unsafe { self.ptr.add(offset) })
    }

    pub fn write_bytes(&self, offset: usize, src: &[u8]) -> Option<()> {
        let dst = self.checked_ptr(offset, src.len())?;
        if !src.is_empty() {
            // SAFETY: `[offset..offset+src.len()]` is within guest RAM and does not overlap `src`.
            unsafe { std::ptr::copy_nonoverlapping(src.as_ptr(), dst, src.len()) };
        }
        Some(())
    }

    pub fn atomic_or_u32(&self, offset: usize, mask: u32) -> Option<()> {
        if !offset.is_multiple_of(std::mem::align_of::<std::sync::atomic::AtomicU32>()) {
            return None;
        }
        let ptr = self.checked_ptr(offset, 4)?;
        // SAFETY: `ptr` is 4-byte aligned and points inside mapped guest RAM.
        let atom = unsafe { &*ptr.cast::<std::sync::atomic::AtomicU32>() };
        atom.fetch_or(mask, std::sync::atomic::Ordering::AcqRel);
        Some(())
    }

    /// One WASI iovec consists of a guest pointer followed by a byte count.
    fn iovec(&self, array: usize, index: usize) -> Option<(usize, usize)> {
        let base = array.checked_add(index.checked_mul(8)?)?;
        Some((self.read_u32(base)? as usize, self.read_u32(base.checked_add(4)?)? as usize))
    }

    pub fn read_u8(&self, off: usize) -> Option<u8> {
        self.get(off, 1)?.first().copied()
    }

    pub fn read_u16(&self, off: usize) -> Option<u16> {
        self.get(off, 2)?.first_chunk::<2>().copied().map(u16::from_le_bytes)
    }

    pub fn read_u32(&self, off: usize) -> Option<u32> {
        self.get(off, 4)?.first_chunk::<4>().copied().map(u32::from_le_bytes)
    }

    pub fn read_u64(&self, off: usize) -> Option<u64> {
        self.get(off, 8)?.first_chunk::<8>().copied().map(u64::from_le_bytes)
    }

    pub fn write_u8(&self, off: usize, v: u8) -> Option<()> {
        self.write_bytes(off, &[v])
    }

    pub fn write_u16(&self, off: usize, v: u16) -> Option<()> {
        self.write_bytes(off, &v.to_le_bytes())
    }

    pub fn write_u32(&self, off: usize, v: u32) -> Option<()> {
        self.write_bytes(off, &v.to_le_bytes())
    }

    pub fn write_i32(&self, off: usize, v: i32) -> Option<()> {
        self.write_bytes(off, &v.to_le_bytes())
    }

    pub fn write_u64(&self, off: usize, v: u64) -> Option<()> {
        self.write_bytes(off, &v.to_le_bytes())
    }

    pub fn read_cstr(&self, off: usize, max_len: usize) -> String {
        let avail = self.len.saturating_sub(off).min(max_len);
        let Some(slice) = self.get(off, avail) else {
            return String::new();
        };
        let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
        String::from_utf8_lossy(slice.split_at(end).0).into_owned()
    }
}

pub type ConsoleSink = Arc<dyn Fn(&[u8]) + Send + Sync>;

pub struct WasiHost {
    args: Vec<Vec<u8>>,
    fds: HashMap<u32, OpenFd>,
    stdin: VecDeque<u8>,
    stderr_tail: String,
    console_sink: Option<ConsoleSink>,
    boot_instant: Instant,
    pub idle_wait: Option<PendingPoll>,
    pub yield_waiters: VecDeque<PromiseId>,
    pub idles: u64,
    pub yields: u64,
}

impl WasiHost {
    pub fn new(
        args: Vec<String>,
        files: HashMap<String, Arc<[u8]>>,
        console_sink: Option<ConsoleSink>,
    ) -> Self {
        let encoded_args = args
            .into_iter()
            .map(|mut s| {
                s.push('\0');
                s.into_bytes()
            })
            .collect();
        let mut fds = HashMap::new();
        fds.insert(0, OpenFd::Stdin);
        fds.insert(1, OpenFd::Stdout);
        fds.insert(2, OpenFd::Stderr);
        fds.insert(3, OpenFd::Dir { name: b"/".to_vec(), files });
        Self {
            args: encoded_args,
            fds,
            stdin: VecDeque::new(),
            stderr_tail: String::new(),
            console_sink,
            boot_instant: Instant::now(),
            idle_wait: None,
            yield_waiters: VecDeque::new(),
            idles: 0,
            yields: 0,
        }
    }

    pub fn stderr_tail(&self) -> &str {
        self.stderr_tail.trim()
    }

    pub fn push_stdin(&mut self, data: &[u8]) {
        self.stdin.extend(data);
    }

    pub fn clock_ns(&self, id: u32) -> u64 {
        if id == CLOCK_REALTIME {
            // Guest WASI runs outside the simulation.
            SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos() as u64)
        } else {
            self.boot_instant.elapsed().as_nanos() as u64
        }
    }

    pub fn args_sizes_get(&self, ram: &RamSlice, argc_ptr: usize, size_ptr: usize) -> i32 {
        let total: usize = self.args.iter().map(Vec::len).sum();
        if ram.write_u32(argc_ptr, self.args.len() as u32).is_none()
            || ram.write_u32(size_ptr, total as u32).is_none()
        {
            return ERRNO_FAULT;
        }
        ERRNO_SUCCESS
    }

    pub fn args_get(&self, ram: &RamSlice, argv_ptr: usize, mut buf_ptr: usize) -> i32 {
        for (i, arg) in self.args.iter().enumerate() {
            let Some(slot) = i.checked_mul(4).and_then(|n| argv_ptr.checked_add(n)) else {
                return ERRNO_FAULT;
            };
            if ram.write_u32(slot, buf_ptr as u32).is_none() {
                return ERRNO_FAULT;
            }
            if ram.write_bytes(buf_ptr, arg).is_none() {
                return ERRNO_FAULT;
            }
            buf_ptr = match buf_ptr.checked_add(arg.len()) {
                Some(n) => n,
                None => return ERRNO_FAULT,
            };
        }
        ERRNO_SUCCESS
    }

    pub fn clock_time_get(&self, ram: &RamSlice, id: u32, time_ptr: usize) -> i32 {
        if id > CLOCK_THREAD_CPUTIME {
            return ERRNO_INVAL;
        }
        let ns = self.clock_ns(id);
        if ram.write_u64(time_ptr, ns).is_none() {
            return ERRNO_FAULT;
        }
        ERRNO_SUCCESS
    }

    pub fn random_get(&self, ram: &RamSlice, buf_ptr: usize, len: usize) -> i32 {
        if ram.checked_ptr(buf_ptr, len).is_none() {
            return ERRNO_FAULT;
        }
        let mut tmp = vec![0u8; len];
        if fill_random(&mut tmp).is_err() {
            return ERRNO_INVAL;
        }
        if ram.write_bytes(buf_ptr, &tmp).is_none() {
            return ERRNO_FAULT;
        }
        ERRNO_SUCCESS
    }

    pub fn fd_write(
        &mut self,
        ram: &RamSlice,
        fd: u32,
        iovs_ptr: usize,
        iovs_len: usize,
        nwritten_ptr: usize,
    ) -> i32 {
        let is_stdout = match self.fds.get(&fd) {
            Some(OpenFd::Stdout) => true,
            Some(OpenFd::Stderr) => false,
            _ => return ERRNO_BADF,
        };
        let mut total = 0u32;
        for i in 0..iovs_len {
            let Some((ptr, len)) = ram.iovec(iovs_ptr, i) else {
                return ERRNO_FAULT;
            };
            let Some(next) = total.checked_add(len as u32) else {
                return ERRNO_FAULT;
            };
            total = next;
            if len == 0 {
                continue;
            }
            let Some(bytes) = ram.get(ptr, len) else {
                return ERRNO_FAULT;
            };
            if is_stdout {
                if let Some(sink) = &self.console_sink {
                    sink(bytes);
                }
            } else {
                self.stderr_tail.push_str(&String::from_utf8_lossy(bytes));
                if self.stderr_tail.len() > 4096 {
                    let cut = self.stderr_tail.len().saturating_sub(4096);
                    let start = self
                        .stderr_tail
                        .char_indices()
                        .find(|&(idx, _)| idx >= cut)
                        .map_or(self.stderr_tail.len(), |(idx, _)| idx);
                    self.stderr_tail.drain(..start);
                }
            }
        }
        if ram.write_u32(nwritten_ptr, total).is_none() {
            return ERRNO_FAULT;
        }
        ERRNO_SUCCESS
    }

    pub fn fd_read(
        &mut self,
        ram: &RamSlice,
        fd: u32,
        iovs_ptr: usize,
        iovs_len: usize,
        nread_ptr: usize,
    ) -> i32 {
        let mut total = 0u32;
        match self.fds.get_mut(&fd) {
            Some(OpenFd::Stdin) => {
                for i in 0..iovs_len {
                    let Some((ptr, want)) = ram.iovec(iovs_ptr, i) else {
                        return ERRNO_FAULT;
                    };
                    if ram.checked_ptr(ptr, want).is_none() {
                        return ERRNO_FAULT;
                    }
                    let take = want.min(self.stdin.len());
                    let Some(next) = total.checked_add(take as u32) else {
                        return ERRNO_FAULT;
                    };
                    total = next;
                    if take > 0 {
                        let mut tmp = Vec::with_capacity(take);
                        for _ in 0..take {
                            tmp.push(self.stdin.pop_front().unwrap_or(0));
                        }
                        if ram.write_bytes(ptr, &tmp).is_none() {
                            return ERRNO_FAULT;
                        }
                    }

                    if take < want {
                        break;
                    }
                }
                if total == 0 && iovs_len > 0 {
                    return ERRNO_AGAIN;
                }
            }
            Some(OpenFd::File { data, pos }) => {
                for i in 0..iovs_len {
                    let Some((ptr, want)) = ram.iovec(iovs_ptr, i) else {
                        return ERRNO_FAULT;
                    };
                    let avail = data.len().saturating_sub(*pos);
                    let take = want.min(avail);
                    let Some(next) = total.checked_add(take as u32) else {
                        return ERRNO_FAULT;
                    };
                    total = next;
                    if take > 0 {
                        let Some(end) = pos.checked_add(take) else { return ERRNO_FAULT };
                        let Some(chunk) = data.get(*pos..end) else { return ERRNO_FAULT };
                        if ram.write_bytes(ptr, chunk).is_none() {
                            return ERRNO_FAULT;
                        }
                        *pos = end;
                    }
                    if take < want {
                        break;
                    }
                }
            }
            _ => return ERRNO_BADF,
        }
        if ram.write_u32(nread_ptr, total).is_none() {
            return ERRNO_FAULT;
        }
        ERRNO_SUCCESS
    }

    pub fn fd_close(&mut self, fd: u32) -> i32 {
        match self.fds.get(&fd) {
            Some(OpenFd::File { .. }) => {
                self.fds.remove(&fd);
                ERRNO_SUCCESS
            }
            _ => ERRNO_BADF,
        }
    }

    pub fn fd_filestat_get(&self, ram: &RamSlice, fd: u32, buf_ptr: usize) -> i32 {
        let Some(entry) = self.fds.get(&fd) else {
            return ERRNO_BADF;
        };
        let mut buf = [0u8; 64];
        let (ft, size) = match entry {
            OpenFd::File { data, .. } => (FILETYPE_REGULAR_FILE, data.len() as u64),
            OpenFd::Dir { .. } => (FILETYPE_DIRECTORY, 0),
            OpenFd::Stdin | OpenFd::Stdout | OpenFd::Stderr => (FILETYPE_CHARACTER_DEVICE, 0),
        };
        buf[16] = ft;
        buf[24..32].copy_from_slice(&1u64.to_le_bytes());
        buf[32..40].copy_from_slice(&size.to_le_bytes());
        if ram.write_bytes(buf_ptr, &buf).is_none() {
            return ERRNO_FAULT;
        }
        ERRNO_SUCCESS
    }

    pub fn fd_prestat_get(&self, ram: &RamSlice, fd: u32, buf_ptr: usize) -> i32 {
        let Some(OpenFd::Dir { name, .. }) = self.fds.get(&fd) else {
            return ERRNO_BADF;
        };
        if ram.write_u32(buf_ptr, 0).is_none()
            || buf_ptr.checked_add(4).and_then(|p| ram.write_u32(p, name.len() as u32)).is_none()
        {
            return ERRNO_FAULT;
        }
        ERRNO_SUCCESS
    }

    pub fn fd_prestat_dir_name(
        &self,
        ram: &RamSlice,
        fd: u32,
        path_ptr: usize,
        path_len: usize,
    ) -> i32 {
        let Some(OpenFd::Dir { name, .. }) = self.fds.get(&fd) else {
            return ERRNO_BADF;
        };
        let copy_len = path_len.min(name.len());
        if ram.write_bytes(path_ptr, name.split_at(copy_len).0).is_none() {
            return ERRNO_FAULT;
        }
        ERRNO_SUCCESS
    }

    pub fn path_open(
        &mut self,
        ram: &RamSlice,
        dirfd: u32,
        path_ptr: usize,
        path_len: usize,
        oflags: u32,
        opened_fd_ptr: usize,
    ) -> i32 {
        let data = match self.fds.get(&dirfd) {
            None => return ERRNO_BADF,
            Some(OpenFd::Dir { files, .. }) => {
                if (oflags & (OFLAGS_CREAT | OFLAGS_TRUNC)) != 0 {
                    return ERRNO_ROFS;
                }
                let Some(raw_path) = ram.get(path_ptr, path_len) else {
                    return ERRNO_FAULT;
                };
                let path_str = String::from_utf8_lossy(raw_path);
                let clean = trim_leading_dot_slashes(&path_str);
                let Some(d) = files.get(clean) else {
                    return ERRNO_NOENT;
                };
                if (oflags & OFLAGS_DIRECTORY) != 0 {
                    return ERRNO_NOTDIR;
                }
                Arc::clone(d)
            }
            Some(_) => return ERRNO_NOTDIR,
        };

        let mut fd = 4u32;
        while self.fds.contains_key(&fd) {
            fd = match fd.checked_add(1) {
                Some(n) => n,
                None => return ERRNO_INVAL,
            };
        }
        self.fds.insert(fd, OpenFd::File { data, pos: 0 });
        if ram.write_u32(opened_fd_ptr, fd).is_none() {
            self.fds.remove(&fd);
            return ERRNO_FAULT;
        }
        ERRNO_SUCCESS
    }

    pub fn parse_subscriptions(
        &self,
        ram: &RamSlice,
        inp: usize,
        nsubs: usize,
    ) -> Option<Vec<Subscription>> {
        // The count comes from guest RAM. Check the complete array (including
        // padding) before reserving host memory or advancing a cursor.
        ram.checked_ptr(inp, nsubs.checked_mul(48)?)?;
        let mut out = Vec::new();
        // Allocation failure returns None so the WASI syscall rejects the request.
        out.try_reserve_exact(nsubs).ok()?;
        for i in 0..nsubs {
            let b = inp.checked_add(i.checked_mul(48)?)?;
            let userdata = ram.read_u64(b)?;
            let tag = ram.read_u8(b.checked_add(8)?)?;
            if tag == EVENTTYPE_CLOCK {
                let clock_id = ram.read_u32(b.checked_add(16)?)?;
                let timeout = ram.read_u64(b.checked_add(24)?)?;
                let flags = ram.read_u16(b.checked_add(40)?)?;
                let deadline_ns = if (flags & SUBCLOCK_ABSTIME) != 0 {
                    timeout
                } else {
                    self.clock_ns(clock_id).saturating_add(timeout)
                };
                out.push(Subscription { userdata, tag, clock_id, deadline_ns, fd: 0 });
            } else {
                let fd = ram.read_u32(b.checked_add(16)?)?;
                out.push(Subscription { userdata, tag, clock_id: 0, deadline_ns: 0, fd });
            }
        }
        Some(out)
    }

    fn ready_events(&self, subs: &[Subscription]) -> Vec<PollEvent> {
        let mut events = Vec::new();
        for s in subs {
            if s.tag == EVENTTYPE_CLOCK {
                if self.clock_ns(s.clock_id) >= s.deadline_ns {
                    events.push(PollEvent {
                        userdata: s.userdata,
                        event_type: s.tag,
                        error: 0,
                        nbytes: 0,
                    });
                }
                continue;
            }
            let mut ev = PollEvent { userdata: s.userdata, event_type: s.tag, error: 0, nbytes: 0 };
            match self.fds.get(&s.fd) {
                None | Some(OpenFd::Dir { .. }) => ev.error = ERRNO_BADF as u16,
                Some(entry) if s.tag == EVENTTYPE_FD_READ => match entry {
                    OpenFd::Stdin => {
                        if self.stdin.is_empty() {
                            continue;
                        }
                        ev.nbytes = self.stdin.len() as u64;
                    }
                    OpenFd::File { data, pos } => {
                        ev.nbytes = data.len().saturating_sub(*pos) as u64;
                    }
                    _ => ev.error = ERRNO_BADF as u16,
                },
                Some(entry) if s.tag == EVENTTYPE_FD_WRITE => {
                    if matches!(entry, OpenFd::Stdin) {
                        ev.error = ERRNO_BADF as u16;
                    }
                }
                Some(_) => ev.error = ERRNO_BADF as u16,
            }
            events.push(ev);
        }
        events
    }

    pub fn write_events(
        &self,
        ram: &RamSlice,
        out_ptr: usize,
        nevents_ptr: usize,
        subs: &[Subscription],
    ) -> i32 {
        let events = self.ready_events(subs);
        for (i, ev) in events.iter().enumerate() {
            let Some(b) = i.checked_mul(32).and_then(|n| out_ptr.checked_add(n)) else {
                return ERRNO_FAULT;
            };
            let mut slot = [0u8; 32];
            slot[0..8].copy_from_slice(&ev.userdata.to_le_bytes());
            slot[8..10].copy_from_slice(&ev.error.to_le_bytes());
            slot[10] = ev.event_type;
            slot[16..24].copy_from_slice(&ev.nbytes.to_le_bytes());
            if ram.write_bytes(b, &slot).is_none() {
                return ERRNO_FAULT;
            }
        }
        if ram.write_u32(nevents_ptr, events.len() as u32).is_none() {
            return ERRNO_FAULT;
        }
        ERRNO_SUCCESS
    }

    /// Evaluates `poll_oneoff`: returns `Some(errno)` if ready immediately, or
    /// `None` if parked in `self.idle_wait`.
    pub fn poll_oneoff(
        &mut self,
        ram: &RamSlice,
        promise_id: PromiseId,
        inp: usize,
        out_ptr: usize,
        nsubs: usize,
        nevents_ptr: usize,
    ) -> Option<i32> {
        if nsubs == 0 {
            return Some(ERRNO_INVAL);
        }
        let Some(subs) = self.parse_subscriptions(ram, inp, nsubs) else {
            return Some(ERRNO_FAULT);
        };
        let ready = self.ready_events(&subs);
        if !ready.is_empty() {
            return Some(self.write_events(ram, out_ptr, nevents_ptr, &subs));
        }

        self.idles = self.idles.saturating_add(1);
        let now = Instant::now();
        let mut earliest: Option<Instant> = None;
        for s in &subs {
            if s.tag == EVENTTYPE_CLOCK {
                let cur = self.clock_ns(s.clock_id);
                let delta_ns = s.deadline_ns.saturating_sub(cur);
                let Some(at) = now.checked_add(Duration::from_nanos(delta_ns)) else {
                    return Some(ERRNO_INVAL);
                };
                earliest = Some(match earliest {
                    Some(prev) => prev.min(at),
                    None => at,
                });
            }
        }
        self.idle_wait =
            Some(PendingPoll { promise_id, out_ptr, nevents_ptr, subs, wake_at: earliest });
        None
    }
}

fn trim_leading_dot_slashes(mut s: &str) -> &str {
    loop {
        if let Some(rest) = s.strip_prefix("./") {
            s = rest;
        } else if let Some(rest) = s.strip_prefix('/') {
            s = rest;
        } else {
            return s;
        }
    }
}

fn fill_random(dst: &mut [u8]) -> std::io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        let mut dst = dst;
        while !dst.is_empty() {
            // SAFETY: `dst` is a valid mutable byte slice passed to Linux `getrandom`.
            let n = unsafe { libc::getrandom(dst.as_mut_ptr().cast(), dst.len(), 0) };
            if n < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
            dst = dst
                .get_mut(n as usize..)
                .ok_or_else(|| std::io::Error::from_raw_os_error(libc::EIO))?;
        }
        Ok(())
    }
    #[cfg(not(target_os = "linux"))]
    {
        use std::io::Read as _;
        // The WASI entropy device lives outside the simulation.
        let mut f = std::fs::File::open("/dev/urandom")?;
        f.read_exact(dst)
    }
}

#[cfg(test)]
mod bounds {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        #[test]
        fn subscriptions_require_the_whole_array(
            offset in prop_oneof![Just(0usize), Just(1), Just(48), Just(49), Just(usize::MAX), 0usize..100],
            count in prop_oneof![Just(0usize), Just(1), Just(2), Just(3), Just(usize::MAX), any::<usize>()],
        ) {
            let mut bytes = [0u8; 96];
            // SAFETY: the fixed buffer stays live and is accessed only through ram.
            let ram = unsafe { RamSlice::new(bytes.as_mut_ptr(), bytes.len()) };
            let host = WasiHost::new(Vec::new(), HashMap::new(), None);
            let result = host.parse_subscriptions(&ram, offset, count);
            let fits = offset <= 96 && count <= 96usize.saturating_sub(offset) / 48;
            prop_assert_eq!(result.map(|subs| subs.len()), fits.then_some(count));
        }
    }
}
