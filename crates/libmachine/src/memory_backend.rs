// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Client for `cladefsd`'s `ServeMemory` (`Mappings`) memory backend on macOS (Hypervisor.framework).
//!
//! Connects to a `cladefsd` memory backend Unix socket, reserves guest RAM (`GuestRam::reserve`),
//! applies all initial arena/zero mappings until `ToVmm::Ready`, tracks balloon give-backs so
//! zeroed pages stay zeroed across persists, and supports `persist()` while paused to write
//! private/given-back pages into the memory cell and remap them shared.

use std::fs::File;
use std::net::Shutdown;
use std::ops::Range;
use std::os::fd::AsFd as _;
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

/// Result returned by `cladefsd`'s memory backend after [`MemoryBackend::persist`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PersistedMemory {
    pub tenant: u64,
    pub cell: u64,
    pub version: u64,
    pub ephemeral: bool,
}

#[derive(Default)]
struct Tracked {
    file_backed: Vec<Range<u64>>,
    given_back: Vec<Range<u64>>,
}

impl Tracked {
    fn map_file(&mut self, range: Range<u64>) {
        add_range(&mut self.file_backed, range.clone());
        remove_range(&mut self.given_back, range);
    }

    fn map_non_file(&mut self, range: Range<u64>) {
        remove_range(&mut self.file_backed, range.clone());
        remove_range(&mut self.given_back, range);
    }

    fn give_back(&mut self, range: Range<u64>) {
        for overlap in intersect_ranges(&self.file_backed, range.clone()) {
            add_range(&mut self.given_back, overlap);
        }
        remove_range(&mut self.file_backed, range);
    }
}

/// Guest RAM served by `cladefsd`'s `ServeMemory` memory backend (`Mappings` protocol).
pub struct MemoryBackend {
    ram: Arc<GuestRam>,
    writer: Arc<Mutex<UnixStream>>,
    tracked: Arc<Mutex<Tracked>>,
    lost: Arc<AtomicBool>,
    persisted: mpsc::Receiver<PersistedResult>,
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
        return PersistedResult::Err(format!("the memory backend's persist failed: {err}"));
    }
    let Some(tenant) = obj.get("tenant").and_then(serde_json::Value::as_u64) else {
        return PersistedResult::ProtocolErr(format!(
            "the memory backend's Persisted reply is missing integer field \"tenant\": {result}"
        ));
    };
    let Some(cell) = obj.get("cell").and_then(serde_json::Value::as_u64) else {
        return PersistedResult::ProtocolErr(format!(
            "the memory backend's Persisted reply is missing integer field \"cell\": {result}"
        ));
    };
    let Some(version) = obj.get("version").and_then(serde_json::Value::as_u64) else {
        return PersistedResult::ProtocolErr(format!(
            "the memory backend's Persisted reply is missing integer field \"version\": {result}"
        ));
    };
    let Some(ephemeral) = obj.get("ephemeral").and_then(serde_json::Value::as_bool) else {
        return PersistedResult::ProtocolErr(format!(
            "the memory backend's Persisted reply is missing boolean field \"ephemeral\": {result}"
        ));
    };
    if cell == 0 {
        return PersistedResult::ProtocolErr(format!(
            "the memory backend's Persisted reply named cell 0: {result}"
        ));
    }
    if ephemeral && version != 0 {
        return PersistedResult::ProtocolErr(format!(
            "the memory backend's Persisted reply reported ephemeral=true with non-zero version {version}: {result}"
        ));
    }
    if !ephemeral && version == 0 {
        return PersistedResult::ProtocolErr(format!(
            "the memory backend's Persisted reply reported ephemeral=false with version 0: {result}"
        ));
    }
    PersistedResult::Ok(PersistedMemory { tenant, cell, version, ephemeral })
}

fn set_handshake_timeouts(stream: &UnixStream, deadline: Instant) -> Result<(), String> {
    let remaining = deadline
        .checked_duration_since(Instant::now())
        .ok_or_else(|| "timed out waiting for the memory backend handshake".to_owned())?;
    let remaining = remaining.max(Duration::from_millis(1));
    stream
        .set_read_timeout(Some(remaining))
        .map_err(|e| format!("setting memory backend read timeout: {e}"))?;
    stream
        .set_write_timeout(Some(remaining))
        .map_err(|e| format!("setting memory backend write timeout: {e}"))?;
    Ok(())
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
        Self::connect_within(path, size, HANDSHAKE_TIMEOUT, on_lost)
    }

    fn connect_within(
        path: &Path,
        size: usize,
        handshake_timeout: Duration,
        on_lost: impl Fn() + Send + Sync + 'static,
    ) -> Result<Self, String> {
        let deadline = Instant::now() + handshake_timeout;
        let ram = GuestRam::reserve(size).map_err(|e| e.to_string())?;
        let stream = UnixStream::connect(path)
            .map_err(|e| format!("connecting to the memory backend at {}: {e}", path.display()))?;
        let tracked = Arc::new(Mutex::new(Tracked::default()));
        let region = GuestRegion {
            base_host_virt_addr: ram.host().as_ptr() as u64,
            size,
            offset: 0,
            page_size: cladefs::pages::page_size() as usize,
            pmem_id: None,
            guest_phys_addr: None,
        };
        let handshake = FromVmm::Handshake { regions: vec![region] };
        set_handshake_timeouts(&stream, deadline)?;
        protocol::send(&stream, &handshake, &[]).map_err(|e| e.to_string())?;
        loop {
            set_handshake_timeouts(&stream, deadline)?;
            let (message, fds) = protocol::recv::<ToVmm>(&stream).map_err(|e| e.to_string())?;
            match message {
                ToVmm::Map { id, region, entries } => {
                    let applied = apply(&ram, &tracked, region, &entries, &fds);
                    let answer = match &applied {
                        Ok(()) => FromVmm::Mapped { id },
                        Err(error) => FromVmm::MapRefused { id, error: error.clone() },
                    };
                    set_handshake_timeouts(&stream, deadline)?;
                    let _ = protocol::send(&stream, &answer, &[]);
                    applied?;
                }
                ToVmm::Ready => break,
                other => {
                    return Err(format!("the memory backend sent {other:?} before it was ready"));
                }
            }
        }
        // Clear read timeout for the long-lived reader loop, and keep a bounded write timeout so
        // writes cannot block indefinitely on a wedged backend (review 541 #3514).
        stream
            .set_read_timeout(None)
            .map_err(|e| format!("clearing memory backend read timeout: {e}"))?;
        stream
            .set_write_timeout(Some(WRITE_TIMEOUT))
            .map_err(|e| format!("setting memory backend write timeout: {e}"))?;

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
        let (persisted_tx, persisted_rx) = mpsc::channel();
        let reader_ram = Arc::clone(&ram);
        let reader_tracked = Arc::clone(&tracked);
        let reader_writer = Arc::clone(&writer);
        let reader_lost = Arc::clone(&lost);
        std::thread::Builder::new()
            .name("libmachine-memory-backend".into())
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
                        ToVmm::Persisted { result } => {
                            let parsed = parse_persisted(&result);
                            let protocol_err = matches!(parsed, PersistedResult::ProtocolErr(_));
                            if persisted_tx.send(parsed).is_err() || protocol_err {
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
                on_lost();
            })
            .map_err(|e| format!("spawning memory backend reader: {e}"))?;

        Ok(Self { ram, writer, tracked, lost, persisted: persisted_rx })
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
        let given_back = self.tracked.lock().unwrap_or_else(|e| e.into_inner()).given_back.clone();
        let file = tempfile::tempfile()
            .map_err(|e| format!("creating temporary file for private RAM pages: {e}"))?;
        let host = self.ram.host().as_ptr();
        let page = cladefs::pages::page_size();
        // Hold `GuestRam`'s read lock across private-run discovery and `write_private` so no
        // concurrent `Entry::None` remap can introduce `PROT_NONE` under the read (review 366 #2153).
        let pages = self
            .ram
            .with_private_runs(&given_back, |runs| {
                write_private(&file, runs, page, |run| {
                    // SAFETY: `run` is guaranteed non-`PROT_NONE` under `GuestRam`'s read lock,
                    // and `QuiescedRam` guarantees vCPUs and virtio devices are quiesced.
                    unsafe {
                        std::slice::from_raw_parts(
                            host.add(run.start as usize),
                            (run.end - run.start) as usize,
                        )
                    }
                })
            })
            .map_err(|e| format!("writing the RAM's private pages: {e}"))?;
        let persist = FromVmm::Persist { private: Some(pages) };
        let sent = protocol::send(
            &self.writer.lock().unwrap_or_else(|e| e.into_inner()),
            &persist,
            &[std::os::fd::AsRawFd::as_raw_fd(&file)],
        );
        drop(file);
        if let Err(e) = sent {
            self.mark_lost();
            return Err(e.to_string());
        }
        let result = match self.persisted.recv_timeout(timeout) {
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

    fn mark_lost(&self) {
        self.lost.store(true, Ordering::Release);
        let _ = self.writer.lock().unwrap_or_else(|e| e.into_inner()).shutdown(Shutdown::Both);
    }
}

impl Drop for MemoryBackend {
    fn drop(&mut self) {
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

fn add_range(list: &mut Vec<Range<u64>>, range: Range<u64>) {
    if range.start >= range.end {
        return;
    }
    list.push(range);
    coalesce(list);
}

fn remove_range(list: &mut Vec<Range<u64>>, range: Range<u64>) {
    if range.start >= range.end {
        return;
    }
    let mut out = Vec::with_capacity(list.len() + 1);
    for r in list.drain(..) {
        if r.end <= range.start || r.start >= range.end {
            out.push(r);
        } else {
            if r.start < range.start {
                out.push(r.start..range.start);
            }
            if r.end > range.end {
                out.push(range.end..r.end);
            }
        }
    }
    *list = out;
}

fn intersect_ranges(list: &[Range<u64>], range: Range<u64>) -> Vec<Range<u64>> {
    if range.start >= range.end {
        return Vec::new();
    }
    list.iter()
        .filter_map(|r| {
            let start = r.start.max(range.start);
            let end = r.end.min(range.end);
            (start < end).then_some(start..end)
        })
        .collect()
}

fn coalesce(list: &mut Vec<Range<u64>>) {
    list.retain(|r| r.start < r.end);
    list.sort_by_key(|r| (r.start, r.end));
    let mut merged: Vec<Range<u64>> = Vec::with_capacity(list.len());
    for r in list.drain(..) {
        match merged.last_mut() {
            Some(last) if r.start <= last.end => last.end = last.end.max(r.end),
            _ => merged.push(r),
        }
    }
    *list = merged;
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;

    /// review 541 #3511: `parse_persisted` rejects missing fields, wrong types, cell 0, and
    /// inconsistent `(ephemeral, version)` pairs instead of defaulting them to 0 / false.
    #[test]
    fn parse_persisted_rejects_malformed_and_inconsistent_replies() {
        // Valid bucket-backed version.
        assert!(matches!(
            parse_persisted(&serde_json::json!({
                "tenant": 7, "cell": 42, "version": 3, "ephemeral": false
            })),
            PersistedResult::Ok(PersistedMemory {
                tenant: 7,
                cell: 42,
                version: 3,
                ephemeral: false
            })
        ));
        // Valid ephemeral checkpoint.
        assert!(matches!(
            parse_persisted(&serde_json::json!({
                "tenant": 0, "cell": 42, "version": 0, "ephemeral": true
            })),
            PersistedResult::Ok(PersistedMemory {
                tenant: 0,
                cell: 42,
                version: 0,
                ephemeral: true
            })
        ));
        // Recoverable backend error JSON.
        assert!(matches!(
            parse_persisted(&serde_json::json!({ "error": "transient failure" })),
            PersistedResult::Err(_)
        ));
        // Malformed / invalid replies must be ProtocolErr.
        for bad in [
            serde_json::json!(null),
            serde_json::json!({}),
            serde_json::json!({ "tenant": 1, "cell": 2, "ephemeral": false }), // missing version
            serde_json::json!({ "tenant": 1, "cell": 2, "version": 1 }),       // missing ephemeral
            serde_json::json!({ "tenant": 1, "cell": 0, "version": 1, "ephemeral": false }), // cell 0
            serde_json::json!({ "tenant": 1, "cell": 2, "version": 0, "ephemeral": false }), // non-ephemeral v0
            serde_json::json!({ "tenant": 1, "cell": 2, "version": 5, "ephemeral": true }), // ephemeral v5
            serde_json::json!({ "tenant": "1", "cell": 2, "version": 1, "ephemeral": false }), // wrong type
        ] {
            assert!(
                matches!(parse_persisted(&bad), PersistedResult::ProtocolErr(_)),
                "expected ProtocolErr for {bad}"
            );
        }
    }

    /// review 541 #3514: a backend that accepts a connection and stalls during handshake fails
    /// within the bounded handshake timeout instead of hanging indefinitely.
    #[test]
    fn connect_within_times_out_on_stalled_backend() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("stalled.sock");
        let listener = UnixListener::bind(&sock).unwrap();
        let server = std::thread::spawn(move || {
            let (_stream, _) = listener.accept().unwrap();
            std::thread::sleep(Duration::from_secs(2));
        });
        let started = Instant::now();
        let err = MemoryBackend::connect_within(
            &sock,
            cladefs::pages::page_size() as usize,
            Duration::from_millis(200),
            || {},
        )
        .err()
        .expect("stalled handshake must fail");
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "connect_within waited too long: {:?} ({err})",
            started.elapsed()
        );
        drop(server);
    }

    /// review 541 #3514: a backend that stops replying to `Persist` fails within the bounded
    /// persist timeout, marks itself lost, and tears down the socket.
    #[test]
    fn persist_within_times_out_and_marks_lost_on_stalled_backend() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("stalled-persist.sock");
        let listener = UnixListener::bind(&sock).unwrap();
        let server = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let (_hs, _) = protocol::recv::<FromVmm>(&stream).unwrap();
            protocol::send(&stream, &ToVmm::Ready, &[]).unwrap();
            // Read the Persist request and intentionally never answer.
            let _ = protocol::recv::<FromVmm>(&stream);
            std::thread::sleep(Duration::from_secs(2));
        });
        let lost_called = Arc::new(AtomicBool::new(false));
        let lost_flag = Arc::clone(&lost_called);
        let mut backend = MemoryBackend::connect_within(
            &sock,
            cladefs::pages::page_size() as usize,
            Duration::from_secs(2),
            move || {
                lost_flag.store(true, Ordering::Release);
            },
        )
        .unwrap();
        let started = Instant::now();
        let err = backend
            .persist_within(Duration::from_millis(200))
            .expect_err("stalled persist must time out");
        assert!(err.contains("timed out"), "unexpected error: {err}");
        assert!(backend.is_lost(), "backend must be marked lost on persist timeout");
        assert!(started.elapsed() < Duration::from_secs(1));
        drop(backend);
        drop(server);
    }
}
