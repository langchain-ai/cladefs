// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Client for `cladefsd`'s `ServeMemory` (`Mappings`) memory backend on macOS (Hypervisor.framework).
//!
//! Connects to a `cladefsd` memory backend Unix socket, reserves guest RAM (`GuestRam::reserve`),
//! applies all initial arena/zero mappings until `ToVmm::Ready`, tracks balloon give-backs so
//! zeroed pages stay zeroed across persists, and supports `persist()` while paused to write
//! private/given-back pages into the memory cell and remap them shared.

use std::collections::BTreeMap;
use std::fs::File;
use std::net::Shutdown;
use std::ops::Range;
use std::os::fd::{AsFd as _, AsRawFd as _, FromRawFd as _, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

use cladefs::memory_backend::{
    self as protocol, Entry, FromVmm, GuestRegion, ToVmm, write_private,
};

use crate::{Backing, GuestRam, QuiescedRam};

/// Maximum time [`MemoryBackend::connect`] waits for the backend handshake (`ToVmm::Ready`)
/// before failing so a stalled backend cannot wedge VM startup (review 541 #3514).
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);

/// Maximum time [`MemoryBackend::persist`] waits for `ToVmm::Persisted` (matching `cladefsd`'s
/// default persist deadline) before failing and tearing down the backend socket (review 541 #3514).
const PERSIST_TIMEOUT: Duration = Duration::from_secs(120);

/// Maximum time a single framed write to the memory backend may block.
const WRITE_TIMEOUT: Duration = Duration::from_secs(30);

pub use protocol::PersistedMemory;

/// Disjoint, coalesced `[start, end)` interval set backed by a `BTreeMap` for O(log N) coverage
/// tracking across initial `ToVmm::Map` frames (review 283 finding 1642).
#[derive(Default)]
struct IntervalSet(BTreeMap<u64, u64>);

impl IntervalSet {
    fn insert(&mut self, mut start: u64, mut end: u64) {
        if start >= end {
            return;
        }
        if let Some((&prev_start, &prev_end)) = self.0.range(..=start).next_back()
            && prev_end >= start
        {
            self.0.remove(&prev_start);
            start = prev_start;
            end = end.max(prev_end);
        }
        let overlapping: Vec<u64> = self.0.range(start..=end).map(|(&k, _)| k).collect();
        for k in overlapping {
            let v = self.0.remove(&k).expect("key found in range");
            end = end.max(v);
        }
        self.0.insert(start, end);
    }

    fn remove(&mut self, start: u64, end: u64) {
        if start >= end {
            return;
        }
        if let Some((&prev_start, &prev_end)) = self.0.range(..start).next_back()
            && prev_end > start
        {
            self.0.insert(prev_start, start);
            if prev_end > end {
                self.0.insert(end, prev_end);
                return;
            }
        }
        let overlapping: Vec<(u64, u64)> =
            self.0.range(start..end).map(|(&k, &v)| (k, v)).collect();
        for (k, v) in overlapping {
            self.0.remove(&k);
            if v > end {
                self.0.insert(end, v);
            }
        }
    }

    fn intersect(&self, start: u64, end: u64) -> Vec<Range<u64>> {
        if start >= end {
            return Vec::new();
        }
        let mut out = Vec::new();
        if let Some((&_prev_start, &prev_end)) = self.0.range(..start).next_back()
            && prev_end > start
        {
            out.push(start..prev_end.min(end));
        }
        for (&k, &v) in self.0.range(start..end) {
            out.push(k..v.min(end));
        }
        out
    }

    fn clear(&mut self) {
        self.0.clear();
    }

    fn to_vec(&self) -> Vec<Range<u64>> {
        self.0.iter().map(|(&k, &v)| k..v).collect()
    }

    fn covers_all(&self, size: u64) -> bool {
        self.0.len() == 1 && self.0.first_key_value() == Some((&0, &size))
    }

    fn len(&self) -> usize {
        self.0.len()
    }

    fn first_gap(&self, size: u64) -> u64 {
        match self.0.first_key_value() {
            Some((&0, &end)) => end.min(size),
            _ => 0,
        }
    }
}

/// Tracks which ranges of guest RAM are currently backed by arena files (`Entry::File`) and which
/// of those ranges the guest balloon has given back since the last remap (review 242 finding 1265,
/// review 286 finding 1646).
#[derive(Default)]
struct Tracked {
    file_backed: IntervalSet,
    given_back: IntervalSet,
}

impl Tracked {
    fn map_file(&mut self, range: Range<u64>) {
        self.file_backed.insert(range.start, range.end);
        self.given_back.remove(range.start, range.end);
    }

    fn map_non_file(&mut self, range: Range<u64>) {
        self.file_backed.remove(range.start, range.end);
        self.given_back.remove(range.start, range.end);
    }

    fn give_back(&mut self, range: Range<u64>) {
        for overlap in self.file_backed.intersect(range.start, range.end) {
            self.given_back.insert(overlap.start, overlap.end);
        }
        self.file_backed.remove(range.start, range.end);
    }
}

type PendingPersist = Mutex<Option<(u64, mpsc::SyncSender<PersistedResult>)>>;

/// Guest RAM served by `cladefsd`'s `ServeMemory` memory backend (`Mappings` protocol).
pub struct MemoryBackend {
    ram: Arc<GuestRam>,
    writer: Arc<Mutex<UnixStream>>,
    tracked: Arc<Mutex<Tracked>>,
    lost: Arc<AtomicBool>,
    /// Monotonic request ID assigned to each `FromVmm::Persist` so a delayed duplicate
    /// `ToVmm::Persisted` from an earlier request can never satisfy a later snapshot (review 555
    /// #3580).
    next_persist_id: u64,
    /// Single-slot `(expected_id, sender)` correlation for an in-flight `FromVmm::Persist`
    /// request; unsolicited, duplicate, or mismatched-ID `ToVmm::Persisted` replies tear down the
    /// connection (review 550 #3564, review 555 #3580).
    pending_persist: Arc<PendingPersist>,
}

/// Clears `pending_persist` on exit from [`MemoryBackend::persist_within`] so no stale sender can
/// outlive the call.
struct PendingPersistGuard<'a> {
    slot: &'a PendingPersist,
}

impl Drop for PendingPersistGuard<'_> {
    fn drop(&mut self) {
        self.slot.lock().unwrap_or_else(|e| e.into_inner()).take();
    }
}

enum PersistedResult {
    Ok(PersistedMemory),
    Err(String),
    /// Malformed or invalid protocol reply: tears down the backend connection as lost.
    ProtocolErr(String),
}

fn parse_persisted(result: &serde_json::Value) -> PersistedResult {
    let Some(obj) = result.as_object() else {
        return PersistedResult::ProtocolErr(format!(
            "the memory backend sent a non-object Persisted result: {result}"
        ));
    };
    if let Some(err) = obj.get("error") {
        // Require a clean single-key string error object; malformed values or mixed error+success
        // objects are protocol errors that tear down the connection (review 550 #3568).
        if obj.len() != 1 {
            return PersistedResult::ProtocolErr(format!(
                "the memory backend's error Persisted reply contained unexpected fields: {result}"
            ));
        }
        let Some(msg) = err.as_str() else {
            return PersistedResult::ProtocolErr(format!(
                "the memory backend's Persisted error field is not a string: {result}"
            ));
        };
        return PersistedResult::Err(format!("the memory backend's persist failed: {msg}"));
    }
    use protocol::PersistedMemoryError::*;
    let problem = match PersistedMemory::from_reply(result) {
        Ok(memory) => return PersistedResult::Ok(memory),
        Err(MissingInteger(field)) => format!("is missing integer field {field:?}"),
        Err(MissingEphemeral) => "is missing boolean field \"ephemeral\"".into(),
        Err(ZeroCell) => "named cell 0".into(),
        Err(EphemeralVersion(version)) => {
            format!("reported ephemeral=true with non-zero version {version}")
        }
        Err(MissingVersion) => "reported ephemeral=false with version 0".into(),
    };
    PersistedResult::ProtocolErr(format!(
        "the memory backend's Persisted reply {problem}: {result}"
    ))
}

fn check_deadline(deadline: Instant, what: &str) -> Result<Duration, String> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or_else(|| format!("timed out {what}"))
}

fn poll_fd(fd: RawFd, events: libc::c_short, deadline: Instant, what: &str) -> Result<(), String> {
    loop {
        let remaining = check_deadline(deadline, what)?;
        let timeout_ms = remaining.as_millis().clamp(1, i32::MAX as u128) as libc::c_int;
        let mut pfd = libc::pollfd { fd, events, revents: 0 };
        // SAFETY: `pfd` points to a valid single `pollfd` for the duration of `poll`.
        let rc = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
        if rc > 0 {
            return Ok(());
        }
        if rc == 0 {
            if Instant::now() >= deadline {
                return Err(format!("timed out {what}"));
            }
            continue;
        }
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::Interrupted {
            continue;
        }
        return Err(format!("polling memory backend socket while {what}: {err}"));
    }
}

/// Connects to Unix domain socket `path` without blocking past `deadline` (review 550 #3562).
fn connect_unix_within(path: &Path, deadline: Instant) -> Result<UnixStream, String> {
    let what = format!("connecting to the memory backend at {}", path.display());
    check_deadline(deadline, &what)?;
    let bytes = path.as_os_str().as_bytes();
    if bytes.is_empty() || bytes.contains(&0) {
        return Err(format!("invalid memory backend socket path: {}", path.display()));
    }
    // SAFETY: `sockaddr_un` is plain-old-data; zero-initializing it is valid.
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    if bytes.len() >= addr.sun_path.len() {
        return Err(format!("memory backend socket path too long: {}", path.display()));
    }
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    for (dst, &b) in addr.sun_path.iter_mut().zip(bytes.iter()) {
        *dst = b as libc::c_char;
    }

    // SAFETY: Creates an `AF_UNIX` stream socket and immediately wraps it in `OwnedFd`.
    let raw = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0) };
    if raw < 0 {
        return Err(format!("creating socket for {what}: {}", std::io::Error::last_os_error()));
    }
    // SAFETY: `raw` is a fresh open file descriptor owned exclusively here.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    // Set close-on-exec and non-blocking before `connect`.
    // SAFETY: Valid `fcntl` calls on our owned socket descriptor.
    unsafe {
        if libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) < 0 {
            return Err(format!("setting FD_CLOEXEC: {}", std::io::Error::last_os_error()));
        }
        let flags = libc::fcntl(fd.as_raw_fd(), libc::F_GETFL);
        if flags < 0 || libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) < 0 {
            return Err(format!("setting O_NONBLOCK: {}", std::io::Error::last_os_error()));
        }
    }

    let addr_len =
        (std::mem::offset_of!(libc::sockaddr_un, sun_path) + bytes.len() + 1) as libc::socklen_t;
    loop {
        // SAFETY: `addr` is a valid initialized `sockaddr_un` of length `addr_len`.
        let rc = unsafe {
            libc::connect(
                fd.as_raw_fd(),
                (&addr as *const libc::sockaddr_un).cast::<libc::sockaddr>(),
                addr_len,
            )
        };
        if rc == 0 {
            break;
        }
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::Interrupted {
            check_deadline(deadline, &what)?;
            continue;
        }
        let raw_errno = err.raw_os_error();
        if raw_errno == Some(libc::EINPROGRESS) || err.kind() == std::io::ErrorKind::WouldBlock {
            poll_fd(fd.as_raw_fd(), libc::POLLOUT, deadline, &what)?;
            let mut so_err: libc::c_int = 0;
            let mut len = size_of::<libc::c_int>() as libc::socklen_t;
            // SAFETY: `so_err` is a valid out-parameter of size `len`.
            let rc = unsafe {
                libc::getsockopt(
                    fd.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_ERROR,
                    (&mut so_err as *mut libc::c_int).cast(),
                    &mut len,
                )
            };
            if rc < 0 {
                return Err(format!(
                    "checking connect status: {}",
                    std::io::Error::last_os_error()
                ));
            }
            if so_err != 0 {
                return Err(format!("{what}: {}", std::io::Error::from_raw_os_error(so_err)));
            }
            break;
        }
        return Err(format!("{what}: {err}"));
    }
    Ok(UnixStream::from(fd))
}

// Preserve the two wire contracts during consolidation (boards 17748–17750).
enum Handshake {
    Timed(Instant),
    Firecracker(mpsc::Sender<serde_json::Value>),
}

impl Handshake {
    fn send(&self, stream: &UnixStream, message: &FromVmm) -> Result<(), String> {
        match self {
            Self::Firecracker(_) => protocol::send(stream, message, &[]).map_err(|e| e.to_string()),
            Self::Timed(deadline) => {
                protocol::send_nonblocking(stream, message, &[], |need_poll| {
                    let what = "writing to the memory backend during handshake";
                    check_deadline(*deadline, what)?;
                    if need_poll {
                        poll_fd(stream.as_raw_fd(), libc::POLLOUT, *deadline, what)?;
                    }
                    Ok(())
                })
            }
        }
    }

    fn receive(&self, stream: &UnixStream) -> Result<(ToVmm, Vec<File>), String> {
        match self {
            Self::Firecracker(_) => protocol::recv(stream).map_err(|e| e.to_string()),
            Self::Timed(deadline) => protocol::recv_nonblocking(stream, |need_poll| {
                let what = "waiting for the memory backend handshake";
                check_deadline(*deadline, what)?;
                if need_poll {
                    poll_fd(stream.as_raw_fd(), libc::POLLIN, *deadline, what)?;
                }
                Ok(())
            }),
        }
    }

    fn map_ram(
        &self,
        stream: &UnixStream,
        ram: &GuestRam,
        tracked: &Mutex<Tracked>,
        size: usize,
    ) -> Result<(), String> {
        let region = GuestRegion {
            base_host_virt_addr: ram.host().as_ptr() as u64,
            size,
            offset: 0,
            page_size: cladefs::pages::page_size() as usize,
            pmem_id: None,
            guest_phys_addr: None,
        };
        let hello = FromVmm::Handshake { regions: vec![region] };
        self.send(stream, &hello)?;
        // Firecracker requires complete coverage across all initial frames (board 15106).
        let mut covered = IntervalSet::default();
        loop {
            let (message, fds) = self.receive(stream)?;
            match message {
                ToVmm::Map { id, region, entries } => {
                    let applied = apply(ram, tracked, region, &entries, &fds);
                    let answer = match &applied {
                        Ok(()) => FromVmm::Mapped { id },
                        Err(error) => FromVmm::MapRefused { id, error: error.clone() },
                    };
                    match self {
                        Self::Timed(_) => {
                            // Final notification only. Disconnect also tells the peer to stop.
                            let _ = self.send(stream, &answer);
                            applied?;
                        }
                        Self::Firecracker(_) => {
                            self.send(stream, &answer)?;
                            applied?;
                            for entry in &entries {
                                match *entry {
                                    Entry::File { offset, len, .. }
                                    | Entry::Zeros { offset, len } => {
                                        covered.insert(offset, offset + len);
                                    }
                                    Entry::None { offset, len } => {
                                        covered.remove(offset, offset + len);
                                    }
                                    Entry::Lazy { .. } => {}
                                }
                            }
                        }
                    }
                }
                ToVmm::Ready => {
                    match self {
                        Self::Timed(deadline) => {
                            check_deadline(*deadline, "waiting for the memory backend handshake")?;
                        }
                        Self::Firecracker(_) => {
                            if size > 0 && !covered.covers_all(size as u64) {
                                let gap = covered.first_gap(size as u64);
                                return Err(format!(
                                    "the memory backend sent Ready before covering all {size} bytes of \
                                     guest RAM ({} mapped span(s), first gap at {gap:#x})",
                                    covered.len()
                                ));
                            }
                        }
                    }
                    return Ok(());
                }
                other => {
                    return Err(format!("the memory backend sent {other:?} before it was ready"));
                }
            }
        }
    }
}

impl MemoryBackend {
    /// Connects to the `ServeMemory` socket at `path`, reserves `size` bytes of guest RAM,
    /// applies the backend's initial mappings until `Ready` (bounded by [`HANDSHAKE_TIMEOUT`]),
    /// and spawns a reader thread watching for remaps and backend disconnect (invoking `on_lost`
    /// on disconnect or remap failure).
    pub fn connect(
        path: &Path,
        size: usize,
        on_lost: impl Fn() + Send + Sync + 'static,
    ) -> Result<Self, String> {
        Self::connect_with(
            path,
            size,
            Handshake::Timed(Instant::now() + HANDSHAKE_TIMEOUT),
            on_lost,
        )
    }

    fn connect_with(
        path: &Path,
        size: usize,
        handshake: Handshake,
        on_lost: impl Fn() + Send + Sync + 'static,
    ) -> Result<Self, String> {
        let ram = GuestRam::reserve(size).map_err(|e| e.to_string())?;
        let stream = match &handshake {
            Handshake::Timed(deadline) => connect_unix_within(path, *deadline)?,
            Handshake::Firecracker(_) => UnixStream::connect(path).map_err(|e| {
                format!("connecting to the memory backend at {}: {e}", path.display())
            })?,
        };
        let tracked = Arc::new(Mutex::new(Tracked::default()));
        handshake.map_ram(&stream, &ram, &tracked, size)?;
        if matches!(handshake, Handshake::Timed(_)) {
            // Switch back to blocking mode for the long-lived reader loop, with a bounded write
            // timeout so writes cannot block indefinitely on a wedged backend (review 541 #3514).
            stream
                .set_nonblocking(false)
                .map_err(|e| format!("setting memory backend blocking mode: {e}"))?;
            stream
                .set_read_timeout(None)
                .map_err(|e| format!("clearing memory backend read timeout: {e}"))?;
            stream
                .set_write_timeout(Some(WRITE_TIMEOUT))
                .map_err(|e| format!("setting memory backend write timeout: {e}"))?;
        }

        // Balloon give-back replaces only currently-accessible subranges with fresh anonymous
        // zeros (preserving `Entry::None` holes under the RAM lock) and records any previously
        // file-backed pages so persist zeroes them in the memory cell instead of letting old
        // snapshot bytes reappear (review 242 finding 1265, review 367 #2168).
        let given_ram = Arc::downgrade(&ram);
        let given_tracked = Arc::clone(&tracked);
        ram.on_given_back(move |offset, len| {
            let Some(ram) = given_ram.upgrade() else {
                return Ok(0);
            };
            let mut state = given_tracked.lock().unwrap_or_else(|e| e.into_inner());
            // SAFETY: The guest gave these whole host pages back via the balloon; discard ONLY
            // currently-accessible subranges so `Entry::None` holes stay revoked (review 366 #2154).
            let discarded =
                unsafe { ram.discard_mapped(offset, len) }.map_err(|e| e.to_string())?;
            let mut bytes = 0u64;
            for r in discarded {
                bytes += r.end - r.start;
                state.give_back(r);
            }
            Ok(bytes)
        });

        let writer = Arc::new(Mutex::new(
            stream.try_clone().map_err(|e| format!("cloning memory backend socket: {e}"))?,
        ));
        let lost = Arc::new(AtomicBool::new(false));
        let pending_persist: Arc<PendingPersist> = Arc::new(Mutex::new(None));
        let reader_ram = Arc::clone(&ram);
        let reader_tracked = Arc::clone(&tracked);
        let reader_writer = Arc::clone(&writer);
        let reader_lost = Arc::clone(&lost);
        let reader_pending = Arc::clone(&pending_persist);
        std::thread::Builder::new()
            .name(match handshake {
                Handshake::Timed(_) => "libmachine-memory-backend".into(),
                Handshake::Firecracker(_) => "memory-backend-reader".into(),
            })
            .spawn(move || {
                loop {
                    let Ok((message, fds)) = protocol::recv::<ToVmm>(&stream) else {
                        break;
                    };
                    match message {
                        ToVmm::Map { id, region, entries } => {
                            let applied =
                                apply(&reader_ram, &reader_tracked, region, &entries, &fds);
                            let failed = applied.is_err();
                            let answer = match applied {
                                Ok(()) => FromVmm::Mapped { id },
                                Err(error) => FromVmm::MapRefused { id, error },
                            };
                            let sent = protocol::send(
                                &reader_writer.lock().unwrap_or_else(|e| e.into_inner()),
                                &answer,
                                &[],
                            );
                            if failed || sent.is_err() {
                                break;
                            }
                        }
                        ToVmm::Persisted { id, result } => {
                            if let Handshake::Firecracker(tx) = &handshake {
                                if tx.send(result).is_err() {
                                    break;
                                }
                                continue;
                            }
                            let pending =
                                reader_pending.lock().unwrap_or_else(|e| e.into_inner()).take();
                            let Some((expected_id, tx)) = pending else {
                                // Unsolicited or duplicate `Persisted` reply with no outstanding
                                // persist request: treat as protocol violation and disconnect
                                // (review 550 #3564).
                                break;
                            };
                            if id != Some(expected_id) {
                                // Delayed duplicate or mismatched-ID reply from a prior persist:
                                // fail the current persist as a protocol violation and tear down
                                // the connection (review 555 #3580).
                                let _ = tx.send(PersistedResult::ProtocolErr(format!(
                                    "memory backend Persisted id mismatch: expected {expected_id}, \
                                     got {id:?}"
                                )));
                                break;
                            }
                            let parsed = parse_persisted(&result);
                            let protocol_err = matches!(parsed, PersistedResult::ProtocolErr(_));
                            if tx.send(parsed).is_err() || protocol_err {
                                break;
                            }
                        }
                        ToVmm::Ready
                        | ToVmm::CommitQueueAttached { .. }
                        | ToVmm::CommitQueueRefused { .. }
                        | ToVmm::CommitQueueState { .. } => break,
                    }
                }
                reader_lost.store(true, Ordering::Release);
                if matches!(handshake, Handshake::Timed(_)) {
                    reader_pending.lock().unwrap_or_else(|e| e.into_inner()).take();
                    // Final notification only. Disconnect also tells the peer to stop.
                    let _ = reader_writer
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .shutdown(Shutdown::Both);
                }
                on_lost();
            })
            .map_err(|e| format!("spawning memory backend reader: {e}"))?;

        Ok(Self { ram, writer, tracked, lost, next_persist_id: 1, pending_persist })
    }

    /// The guest RAM mapped by this backend.
    pub fn ram(&self) -> &Arc<GuestRam> {
        &self.ram
    }

    /// Whether the memory backend connection has been lost or a remap failed.
    pub fn is_lost(&self) -> bool {
        self.lost.load(Ordering::Acquire)
    }

    /// Persists private and balloon-discarded pages into the memory cell while the machine is
    /// quiesced inside [`Machine::snapshot_quiesced`](crate::Machine::snapshot_quiesced)
    /// (verified via `quiesced`; review 541 #3512), waits for the backend to remap them shared
    /// (bounded by [`PERSIST_TIMEOUT`]; review 541 #3514), and returns the resulting cell version.
    pub fn persist(&mut self, quiesced: &QuiescedRam<'_>) -> Result<PersistedMemory, String> {
        if !quiesced.matches(&self.ram) {
            return Err(
                "MemoryBackend::persist called with a QuiescedRam token for a different Machine"
                    .into(),
            );
        }
        self.persist_within(PERSIST_TIMEOUT)
    }

    fn persist_within(&mut self, timeout: Duration) -> Result<PersistedMemory, String> {
        if self.is_lost() {
            return Err("the memory backend went".into());
        }
        let given_back = self.given_back();
        let file = tempfile::tempfile()
            .map_err(|e| format!("creating temporary file for private RAM pages: {e}"))?;
        let (pages, ()) = self.write_pages(&file, &given_back, |_| ())?;
        let req_id = self.next_persist_id;
        self.next_persist_id = self
            .next_persist_id
            .checked_add(1)
            .ok_or_else(|| "memory backend persist request ID space exhausted".to_owned())?;
        let (tx, rx) = mpsc::sync_channel(1);
        {
            let mut slot = self.pending_persist.lock().unwrap_or_else(|e| e.into_inner());
            if self.is_lost() {
                return Err("the memory backend went".into());
            }
            *slot = Some((req_id, tx));
        }
        let _pending_guard = PendingPersistGuard { slot: &self.pending_persist };
        let sent = self.send_persist(Some(req_id), pages, file);
        if let Err(e) = sent {
            self.mark_lost();
            return Err(e.to_string());
        }
        let result = match rx.recv_timeout(timeout) {
            Ok(PersistedResult::Ok(res)) => res,
            Ok(PersistedResult::Err(err)) => return Err(err),
            Ok(PersistedResult::ProtocolErr(err)) => {
                self.mark_lost();
                return Err(err);
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                self.mark_lost();
                return Err(format!(
                    "timed out after {timeout:?} waiting for the memory backend to persist"
                ));
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                self.mark_lost();
                return Err("the memory backend went".into());
            }
        };
        self.tracked.lock().unwrap_or_else(|e| e.into_inner()).given_back.clear();
        Ok(result)
    }

    fn send_persist(
        &self,
        id: Option<u64>,
        pages: protocol::PrivatePages,
        file: File,
    ) -> Result<(), protocol::FrameError> {
        let persist = FromVmm::Persist { id, private: Some(pages) };
        protocol::send(
            &self.writer.lock().unwrap_or_else(|e| e.into_inner()),
            &persist,
            &[file.as_raw_fd()],
        )
    }

    fn given_back(&self) -> Vec<Range<u64>> {
        self.tracked.lock().unwrap_or_else(|e| e.into_inner()).given_back.to_vec()
    }

    fn write_pages<T>(
        &self,
        file: &File,
        given_back: &[Range<u64>],
        capture: impl FnOnce(&[Range<u64>]) -> T,
    ) -> Result<(protocol::PrivatePages, T), String> {
        let host = self.ram.host().as_ptr();
        let page = cladefs::pages::page_size();
        // Hold `GuestRam`'s read lock across private-run discovery and `write_private` so no
        // concurrent `Entry::None` remap can introduce `PROT_NONE` under the read (review 366 #2153).
        self.ram
            .with_private_runs(given_back, |runs| {
                write_private(file, runs, page, |run| {
                    // SAFETY: `run` is guaranteed non-`PROT_NONE` under `GuestRam`'s read lock,
                    // and `QuiescedRam` guarantees vCPUs and virtio devices are quiesced.
                    unsafe {
                        std::slice::from_raw_parts(
                            host.add(run.start as usize),
                            (run.end - run.start) as usize,
                        )
                    }
                })
                .map(|pages| (pages, capture(runs)))
            })
            .map_err(|e| format!("writing the RAM's private pages: {e}"))
    }

    fn mark_lost(&self) {
        self.lost.store(true, Ordering::Release);
        // The peer may already have disconnected during teardown.
        let _ = self.writer.lock().unwrap_or_else(|e| e.into_inner()).shutdown(Shutdown::Both);
    }
}

impl Drop for MemoryBackend {
    fn drop(&mut self) {
        // The peer may already have disconnected during teardown.
        let _ = self.writer.lock().unwrap_or_else(|e| e.into_inner()).shutdown(Shutdown::Both);
    }
}

fn apply(
    ram: &GuestRam,
    tracked: &Mutex<Tracked>,
    region: usize,
    entries: &[Entry],
    fds: &[File],
) -> Result<(), String> {
    if region != 0 {
        return Err(format!("a map of region {region}: the RAM is region 0 alone"));
    }
    let mut state = tracked.lock().unwrap_or_else(|e| e.into_inner());
    for entry in entries {
        let (offset, len, backing, is_file) = match *entry {
            Entry::File { fd, file_offset, offset, len } => {
                let file = fds.get(fd).ok_or_else(|| format!("no descriptor {fd}"))?;
                let file_len =
                    file.metadata().map_err(|e| format!("stating descriptor {fd}: {e}"))?.len();
                let end = file_offset.checked_add(len).ok_or_else(|| {
                    format!("file mapping {file_offset:#x}+{len:#x} overflows u64")
                })?;
                if end > file_len {
                    return Err(format!(
                        "file mapping {file_offset:#x}..{end:#x} extends past EOF ({file_len:#x})"
                    ));
                }
                (offset, len, Backing::File { fd: file.as_fd(), offset: file_offset }, true)
            }
            Entry::Zeros { offset, len, .. } => (offset, len, Backing::Zeros, false),
            Entry::None { offset, len } => (offset, len, Backing::None, false),
            Entry::Lazy { .. } => {
                return Err("a lazy entry, of a VM process with no userfaultfd".into());
            }
        };
        // SAFETY: The backend maps the RAM before the machine starts, and while it is paused for
        // a persist, anew as what the guest wrote.
        unsafe { ram.map(offset, len, backing) }.map_err(|e| e.to_string())?;
        if is_file {
            state.map_file(offset..offset + len);
        } else {
            state.map_non_file(offset..offset + len);
        }
    }
    Ok(())
}

/// Firecracker's Mappings protocol returns the raw JSON for its snapshot API.
pub struct FirecrackerMemory {
    client: MemoryBackend,
    persisted: mpsc::Receiver<serde_json::Value>,
}

impl FirecrackerMemory {
    /// The shared connection for observing backend loss while running.
    pub fn backend(&self) -> &MemoryBackend {
        &self.client
    }

    pub fn connect(
        path: &Path,
        size: usize,
        on_lost: impl Fn() + Send + Sync + 'static,
    ) -> Result<Self, String> {
        let (tx, persisted) = mpsc::channel();
        let client = MemoryBackend::connect_with(path, size, Handshake::Firecracker(tx), on_lost)?;
        Ok(Self { client, persisted })
    }

    pub fn ram(&self) -> &Arc<GuestRam> {
        self.client.ram()
    }

    pub fn is_lost(&self) -> bool {
        self.client.is_lost()
    }

    /// Read before taking the RAM lock for a file snapshot.
    pub fn given_back(&self) -> Vec<Range<u64>> {
        self.client.given_back()
    }

    /// Persists the memory, the microVM paused, its devices held: its private pages (and any
    /// previously file-backed pages discarded by the balloon) sent, and the RAM mapped anew as
    /// the backend lists it, until it answers what it made, as Firecracker answers
    /// `/snapshot/create` of a `Mappings` backend (quiescence verified via `quiesced`; review 550
    /// #3553).
    pub fn persist(
        &mut self,
        record: impl FnOnce(Vec<Range<u64>>),
        quiesced: &QuiescedRam<'_>,
    ) -> Result<serde_json::Value, String> {
        if !quiesced.matches(&self.client.ram) {
            return Err(
                "Backend::persist called with a QuiescedRam token for a different Machine".into()
            );
        }

        if self.is_lost() {
            return Err("the memory backend went".into());
        }
        let given_back = self.given_back();
        let file =
            tempfile::tempfile().map_err(|e| format!("a file for the RAM's private pages: {e}"))?;
        let (pages, persisted_runs) =
            self.client.write_pages(&file, &given_back, |runs| runs.to_vec())?;
        // Record candidate runs BEFORE sending `FromVmm::Persist`: the daemon remaps committed
        // pages file-backed shared even when version creation subsequently fails and replies with
        // an error on a live connection (cladefsd's `Vm::persist_inner`; review 371 #2208,
        // review 374 #2251). Preserving them in `extra_scan` ensures the next `Diff` still scans and emits
        // every page changed since the last file snapshot.
        record(persisted_runs);
        let sent = self.client.send_persist(None, pages, file);
        if let Err(e) = sent {
            self.client.lost.store(true, Ordering::Release);
            return Err(e.to_string());
        }
        let result = match self.persisted.recv() {
            Ok(result) => result,
            // Translate the failure to the caller's error type.
            Err(_) => {
                self.client.lost.store(true, Ordering::Release);
                return Err("the memory backend went".into());
            }
        };
        if result.get("error").is_some() {
            return Err(format!("the memory backend's persist failed: {result}"));
        }
        self.client.tracked.lock().unwrap_or_else(|e| e.into_inner()).given_back.clear();
        Ok(result)
    }
}
