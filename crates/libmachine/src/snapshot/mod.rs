// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Snapshots: a stopped machine written to a file, and machines restored
//! from it, as many as wanted, each with the guest's RAM a copy-on-write
//! mapping of the file.
//!
//! # The file (format version [`FORMAT_VERSION`])
//!
//! ```text
//! 0       header (64 bytes): magic "lmsnap\0\0", format version (u32),
//!         0 (u32), the state's length (u64), the RAM's offset (u64; 0 for
//!         RAM in a file of its own), the state's SHA-256 (32 bytes)
//! 64      the state: what the machine is (CPU fingerprint, vCPU count, RAM
//!         size, the memory layout, its balloon, disks and extent store
//!         devices, the caller's data), then the backend's: the GIC's and the
//!         host's clock, every vCPU's, the UART's, the RTC's and every PCI
//!         function's with its device's (snapshot::codec)
//! RAM     each RAM region in address order, each at a multiple of 2 MiB,
//!         pages of zeroes left as holes
//! ```
//!
//! Or the RAM is in a file of its own ([`Machine::snapshot_with`]), as a
//! Firecracker snapshot's memory file is: the guest's RAM regions one after
//! the other from its start, pages of zeroes left as holes. Or its caller
//! keeps it ([`SnapshotRam::Kept`]), as a memory cell's version: the file
//! holds none, and a restore is given it (`Machine::restore_onto`).
//!
//! Version 3 added the devices and the caller's data to what the machine is,
//! the RAM file of its own, and Hypervisor.framework's state. Version 4 left
//! out the CPU model, which Hypervisor.framework has one of, and the vsock's
//! host end's identity.
//!
//! Formats are never converted (AGENTS.md): a file of another version, or
//! one whose state another version of libmachine wrote, is refused with an
//! error that says so. So is one whose machine differs from the one a
//! restore asks for: another CPU (by the fingerprint, on this host), vCPU
//! count or address map.
//!
//! The file is written beside its path and renamed over it, read-only for
//! its owner: machines restored from it map it, so it must not change while
//! they run (a file written in place would show its new pages to them).
//!
//! [`Machine::snapshot_with`]: crate::Machine::snapshot_with

pub(crate) mod codec;

use std::ffi::OsStr;
use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::AsRawFd as _;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::ptr::NonNull;
use std::sync::Arc;

use sha2::{Digest, Sha256};
use vm_memory::{GuestAddress, GuestMemoryBackend, GuestMemoryMmap, GuestMemoryRegion};

use crate::error::{Error, Result};
use crate::extent::{ExtentCache, ExtentCell, ExtentStore};
use crate::machine::MachineConfig;
use crate::memory::{MemoryLayout, MemoryRegion, RegionKind};
use codec::{Decoder, Encoder};

/// The snapshot format this libmachine writes and reads; any other is
/// refused.
pub const FORMAT_VERSION: u32 = 6;

const MAGIC: [u8; 8] = *b"lmsnap\0\0";
const HEADER_LEN: usize = 64;
/// RAM regions start at multiples of this in the file, so that the host
/// can map them with huge pages.
const RAM_ALIGN: u64 = 2 << 20;
const PAGE: usize = 4096;

/// Read-only `MAP_PRIVATE` mapping of a legacy v6 snapshot's `caller_data` slice so large
/// integrity-verified caller data stays file-backed without allocating anonymous heap
/// (review 370 #2193).
pub(crate) struct MappedBytes {
    base: NonNull<u8>,
    map_len: usize,
    offset: usize,
    len: usize,
}

// SAFETY: The mapping is immutable (`PROT_READ | MAP_PRIVATE`) and owned exclusively by this
// struct until `Drop` unmaps it.
unsafe impl Send for MappedBytes {}
// SAFETY: As above; only shared immutable `&[u8]` views are ever exposed.
unsafe impl Sync for MappedBytes {}

impl MappedBytes {
    fn as_slice(&self) -> &[u8] {
        // SAFETY: `offset + len <= map_len` was validated when creating the mapping.
        unsafe { std::slice::from_raw_parts(self.base.as_ptr().add(self.offset), self.len) }
    }
}

impl Drop for MappedBytes {
    fn drop(&mut self) {
        // SAFETY: `base..base + map_len` is the mapping created by `CallerData::map_file`.
        unsafe {
            libc::munmap(self.base.as_ptr().cast(), self.map_len);
        }
    }
}

/// Snapshot caller metadata: owned `Vec<u8>` for bounded snapshots, or a read-only file mapping
/// for genuine legacy v6 snapshots exceeding `MAX_STATE_LEN` (review 370 #2193).
#[derive(Clone)]
pub(crate) enum CallerData {
    Owned(Vec<u8>),
    Mapped(Arc<MappedBytes>),
}

impl CallerData {
    pub(crate) fn as_slice(&self) -> &[u8] {
        match self {
            Self::Owned(v) => v,
            Self::Mapped(m) => m.as_slice(),
        }
    }

    /// Copies `len` bytes from `file` at `file_offset` into a private unlinked temporary file,
    /// verifies their SHA-256 matches `expected_hash`, and maps the private inode read-only so
    /// verified legacy `caller_data` remains immutable and immune to external truncation or
    /// modification of the original snapshot file (review 371 #2206).
    fn copy_verified_private(
        file: &File,
        path: &Path,
        file_offset: u64,
        len: usize,
        expected_hash: &[u8; 32],
    ) -> Result<Self> {
        if len == 0 {
            return Ok(Self::Owned(Vec::new()));
        }
        let io = |source| Error::Io { path: path.to_owned(), source };
        let mut tmp = tempfile::tempfile().map_err(io)?;
        let mut hasher = Sha256::new();
        let mut buf = [0u8; 64 * 1024];
        let mut pos = file_offset;
        let mut remaining = len;
        while remaining > 0 {
            let want = remaining.min(buf.len());
            file.read_exact_at(&mut buf[..want], pos)
                .map_err(|_| not_a_snapshot(path, "it ends inside its state"))?;
            hasher.update(&buf[..want]);
            tmp.write_all(&buf[..want]).map_err(io)?;
            pos += want as u64;
            remaining -= want;
        }
        if hasher.finalize()[..] != *expected_hash {
            return Err(not_a_snapshot(path, "its state's checksum does not match"));
        }
        // SAFETY: `tmp` is a private unlinked file owned exclusively by this process with length
        // `len > 0`; after `mmap` succeeds, dropping `tmp` closes the last writable descriptor so
        // the backing inode is permanently immutable until `MappedBytes::drop` unmaps it.
        let ptr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                len,
                libc::PROT_READ,
                libc::MAP_PRIVATE,
                tmp.as_raw_fd(),
                0,
            )
        };
        if ptr == libc::MAP_FAILED {
            return Err(io(std::io::Error::last_os_error()));
        }
        let base = NonNull::new(ptr.cast::<u8>()).expect("mmap returned non-null");
        Ok(Self::Mapped(Arc::new(MappedBytes { base, map_len: len, offset: 0, len })))
    }
}

impl Default for CallerData {
    fn default() -> Self {
        Self::Owned(Vec::new())
    }
}

impl From<Vec<u8>> for CallerData {
    fn from(v: Vec<u8>) -> Self {
        Self::Owned(v)
    }
}

impl std::fmt::Debug for CallerData {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_list().entries(self.as_slice().iter().take(16)).finish()
    }
}

impl PartialEq for CallerData {
    fn eq(&self, other: &Self) -> bool {
        self.as_slice() == other.as_slice()
    }
}

impl Eq for CallerData {}

/// What a snapshot's machine is, at the head of its state: what a restore
/// builds again before it puts the state back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MachineHeader {
    pub(crate) cpu_fingerprint: String,
    pub(crate) vcpus: u32,
    pub(crate) mem_size: u64,
    pub(crate) layout: MemoryLayout,
    /// Whether it has a balloon.
    pub(crate) balloon: bool,
    /// Whether it has a virtio-net card.
    pub(crate) network: bool,
    /// Its disks, in their order.
    pub(crate) disks: Vec<crate::Disk>,
    /// Its extent store devices, in their order, as virtio_extent saves each once its snapshot
    /// is taken: its configuration, its cell's version (or a migration's), its window's mappings.
    pub(crate) extent_stores: Vec<virtio_extent::persist::State>,
    /// What the caller keeps with the snapshot ([`Snapshot::caller_data`]).
    pub(crate) caller_data: CallerData,
}

fn kind_code(kind: RegionKind) -> u8 {
    match kind {
        RegionKind::Ram => 0,
        RegionKind::Mmio32 => 1,
        RegionKind::Platform => 2,
        RegionKind::Mmio64 => 3,
        RegionKind::Pmem => 4,
    }
}

fn kind_of(code: u8) -> Result<RegionKind> {
    Ok(match code {
        0 => RegionKind::Ram,
        1 => RegionKind::Mmio32,
        2 => RegionKind::Platform,
        3 => RegionKind::Mmio64,
        4 => RegionKind::Pmem,
        _ => return Err(Error::Snapshot(format!("unknown region kind {code}"))),
    })
}

impl MachineHeader {
    #[cfg(test)]
    pub(crate) fn encode(&self, e: &mut Encoder) {
        self.encode_with_caller_data(e, self.caller_data.as_slice());
    }

    pub(crate) fn encode_with_caller_data(&self, e: &mut Encoder, caller_data: &[u8]) {
        e.str(&self.cpu_fingerprint);
        e.u32(self.vcpus);
        e.u64(self.mem_size);
        e.count(self.layout.regions.len());
        for r in &self.layout.regions {
            e.u64(r.start);
            e.u64(r.size);
            e.u8(kind_code(r.kind));
        }
        e.bool(self.balloon);
        e.bool(self.network);
        e.count(self.disks.len());
        for disk in &self.disks {
            e.bytes(disk.path.as_os_str().as_bytes());
            e.bool(disk.read_only);
            e.bool(disk.unsafe_flushes);
            e.str(&disk.id);
        }
        e.count(self.extent_stores.len());
        for store in &self.extent_stores {
            if e.has_error() {
                return;
            }
            // Preflight nested serialization against the remaining writer budget (reserving
            // 4 bytes for the byte-slice length prefix + 1 byte for `disk`; review 370 #2194).
            let max_store =
                e.remaining_budget().map(|rem| rem.saturating_sub(5)).unwrap_or(u64::MAX);
            match store.encode_bounded(max_store) {
                Ok(bytes) => {
                    e.bytes(&bytes);
                    e.bool(store.config.disk);
                }
                Err(err) => {
                    e.fail(Error::Snapshot(format!("the snapshot's extent store device: {err}")));
                    return;
                }
            }
        }
        e.bytes(caller_data);
    }

    pub(crate) fn decode(d: &mut Decoder<'_>) -> Result<Self> {
        let cpu_fingerprint = d.str()?;
        let vcpus = d.u32()?;
        let mem_size = d.u64()?;
        let n = d.count(17)?;
        let regions = (0..n)
            .map(|_| Ok(MemoryRegion::new(d.u64()?, d.u64()?, kind_of(d.u8()?)?)))
            .collect::<Result<_>>()?;
        let balloon = d.bool()?;
        let network = d.bool()?;
        let n = d.count(10)?;
        let disks = (0..n)
            .map(|_| {
                let path = PathBuf::from(OsStr::from_bytes(d.bytes()?));
                Ok(crate::Disk {
                    path,
                    read_only: d.bool()?,
                    unsafe_flushes: d.bool()?,
                    id: d.str()?,
                })
            })
            .collect::<Result<_>>()?;
        let n = d.count(4)?;
        let extent_stores = (0..n)
            .map(|_| {
                let mut state = virtio_extent::persist::State::decode(d.bytes()?).map_err(|e| {
                    Error::Snapshot(format!("the snapshot's extent store device: {e}"))
                })?;
                state.config.disk = d.bool()?;
                Ok(state)
            })
            .collect::<Result<_>>()?;
        let caller_data = CallerData::Owned(d.bytes()?.to_vec());
        let layout = MemoryLayout { regions };
        validate_layout(&layout)?;
        Ok(Self {
            cpu_fingerprint,
            vcpus,
            mem_size,
            layout,
            balloon,
            network,
            disks,
            extent_stores,
            caller_data,
        })
    }
}

/// Validates that no region's address range (`start + size`) or total RAM size overflows `u64`,
/// regardless of whether the snapshot is opened inline, split, or without RAM.
fn validate_layout(layout: &MemoryLayout) -> Result<()> {
    let mut ram_total = 0u64;
    for r in &layout.regions {
        r.start
            .checked_add(r.size)
            .ok_or_else(|| Error::Snapshot("snapshot memory region address overflows".into()))?;
        if r.kind == RegionKind::Ram {
            ram_total = ram_total
                .checked_add(r.size)
                .ok_or_else(|| Error::Snapshot("snapshot total RAM size overflows".into()))?;
        }
    }
    Ok(())
}

/// Upper bound on newly written encoded snapshot state size (`state_len`), and the fast-path
/// threshold below which `Snapshot::open_parts` reads state in a single pass before verifying
/// its SHA-256 (board 15100, review 367 #2164/#2171).
pub(crate) const MAX_STATE_LEN: u64 = 16 << 20;

/// Where each RAM region of `layout` goes in the file, from `ram_offset`.
pub(crate) fn ram_offsets(
    layout: &MemoryLayout,
    ram_offset: u64,
) -> Result<Vec<(MemoryRegion, u64)>> {
    let mut at = ram_offset;
    let mut out = Vec::new();
    for r in layout.of_kind(RegionKind::Ram) {
        let offset = at;
        r.start
            .checked_add(r.size)
            .ok_or_else(|| Error::Snapshot("snapshot RAM region address overflows".into()))?;
        let end = at
            .checked_add(r.size)
            .ok_or_else(|| Error::Snapshot("snapshot RAM offsets overflow".into()))?;
        at = end
            .checked_next_multiple_of(RAM_ALIGN)
            .ok_or_else(|| Error::Snapshot("snapshot RAM offset alignment overflows".into()))?;
        out.push((*r, offset));
    }
    Ok(out)
}

/// Where each RAM region of `layout` goes in a RAM file of its own: one after the other from its
/// start, as Firecracker's memory files hold them.
fn flat_offsets(layout: &MemoryLayout) -> Result<Vec<(MemoryRegion, u64)>> {
    let mut at = 0u64;
    let mut out = Vec::new();
    for r in layout.of_kind(RegionKind::Ram) {
        let offset = at;
        r.start
            .checked_add(r.size)
            .ok_or_else(|| Error::Snapshot("snapshot RAM region address overflows".into()))?;
        at = at
            .checked_add(r.size)
            .ok_or_else(|| Error::Snapshot("snapshot RAM offsets overflow".into()))?;
        out.push((*r, offset));
    }
    Ok(out)
}

/// Where a snapshot's RAM goes ([`SnapshotOptions::ram`](crate::SnapshotOptions::ram)).
#[derive(Debug, Clone, Copy, Default)]
pub enum SnapshotRam<'a> {
    /// In the snapshot's file, after its state ([`Snapshot::open`]).
    #[default]
    Inline,
    /// In a file of its own, at this path, as a Firecracker snapshot's memory file holds it
    /// ([`Snapshot::open_split`]).
    File(&'a Path),
    /// Nowhere: its caller keeps it, as a memory cell's version holds it, and gives it to the
    /// machines restored ([`Snapshot::open_without_ram`]).
    Kept,
}

/// Encoded, checksummed snapshot state ready to publish to disk, allowing callers to complete
/// RAM/diff/persist work before atomically publishing the state file (review 370 #2191/#2192).
pub(crate) struct Prepared {
    header: [u8; HEADER_LEN],
    all: Vec<u8>,
    regions: Vec<(MemoryRegion, u64)>,
}

impl Prepared {
    pub(crate) fn new(
        machine: &MachineHeader,
        caller_data: &[u8],
        state: &[u8],
        ram: SnapshotRam<'_>,
    ) -> Result<Self> {
        validate_layout(&machine.layout)?;
        let preflight = (caller_data.len() as u64).checked_add(state.len() as u64);
        if preflight.is_none_or(|n| n > MAX_STATE_LEN) {
            return Err(Error::Snapshot(format!(
                "snapshot state exceeds limit of {MAX_STATE_LEN} bytes"
            )));
        }
        let mut enc = Encoder::capped(MAX_STATE_LEN as usize);
        machine.encode_with_caller_data(&mut enc, caller_data);
        enc.raw_tail(state);
        let all = enc.finish_checked()?;
        let (ram_offset, regions) = match ram {
            SnapshotRam::Inline => {
                let at = (HEADER_LEN as u64)
                    .checked_add(all.len() as u64)
                    .and_then(|end| end.checked_next_multiple_of(RAM_ALIGN))
                    .ok_or_else(|| Error::Snapshot("snapshot state length overflows".into()))?;
                (at, ram_offsets(&machine.layout, at)?)
            }
            SnapshotRam::File(_) | SnapshotRam::Kept => (0, flat_offsets(&machine.layout)?),
        };

        let mut header = [0u8; HEADER_LEN];
        header[0..8].copy_from_slice(&MAGIC);
        header[8..12].copy_from_slice(&FORMAT_VERSION.to_le_bytes());
        header[12..16].copy_from_slice(&0u32.to_le_bytes());
        header[16..24].copy_from_slice(&(all.len() as u64).to_le_bytes());
        header[24..32].copy_from_slice(&ram_offset.to_le_bytes());
        header[32..64].copy_from_slice(&Sha256::digest(&all));
        Ok(Self { header, all, regions })
    }

    pub(crate) fn stage_state_file(&self, path: &Path) -> Result<StagedFile> {
        StagedFile::create(path, |file| {
            let mut file = file;
            file.write_all(&self.header)?;
            file.write_all(&self.all)
        })
    }

    pub(crate) fn stage_ram_file(
        &self,
        ram_path: &Path,
        mem: &GuestMemoryMmap,
    ) -> Result<StagedFile> {
        StagedFile::create(ram_path, |file| write_ram(file, mem, &self.regions))
    }

    pub(crate) fn stage_inline(&self, path: &Path, mem: &GuestMemoryMmap) -> Result<StagedFile> {
        StagedFile::create(path, |file| {
            let mut file = file;
            file.write_all(&self.header)?;
            file.write_all(&self.all)?;
            write_ram(file, mem, &self.regions)
        })
    }
}

/// Writes a snapshot of a machine: `machine`, `caller_data`, and `state` (encoded by the
/// machine), and the guest's RAM from `mem`, where `ram` says. Every vCPU is
/// stopped and nothing writes guest memory while this runs.
#[cfg(test)]
pub(crate) fn write(
    path: &Path,
    machine: &MachineHeader,
    caller_data: &[u8],
    state: &[u8],
    mem: &GuestMemoryMmap,
    ram: SnapshotRam<'_>,
) -> Result<()> {
    let prepared = Prepared::new(machine, caller_data, state, ram)?;
    match ram {
        SnapshotRam::Inline => prepared.stage_inline(path, mem)?.publish(),
        // Stage both files before renaming so a state-directory error never leaves RAM replaced.
        SnapshotRam::File(ram_path) => {
            let staged_state = prepared.stage_state_file(path)?;
            let staged_ram = prepared.stage_ram_file(ram_path, mem)?;
            staged_ram.publish()?;
            staged_state.publish()
        }
        SnapshotRam::Kept => prepared.stage_state_file(path)?.publish(),
    }
}

/// Writes guest RAM from `mem` into `file` where `regions` say, and sizes the file to their end.
/// Callers guarantee `mem` has no `Backing::None` holes before writing inline or split RAM
/// (review 367 #2167).
fn write_ram(
    file: &File,
    mem: &GuestMemoryMmap,
    regions: &[(MemoryRegion, u64)],
) -> std::io::Result<()> {
    let end = regions.last().map_or(0, |(r, offset)| offset + r.size);
    file.set_len(end.max(file.metadata()?.len()))?;
    for (region, offset) in regions {
        let region_end = region.start + region.size;
        for mapped in mem.iter() {
            let m_start = mapped.start_addr().0;
            let m_end = m_start.saturating_add(mapped.len());
            let from = region.start.max(m_start);
            let to = region_end.min(m_end);
            if from >= to {
                continue;
            }
            let host = mem.get_host_address(GuestAddress(from)).map_err(std::io::Error::other)?;
            // SAFETY: `from..to` lies within a mapped region of `mem` (no `PROT_NONE` holes),
            // and nothing writes it while a snapshot is taken (every vCPU is stopped, the device
            // thread held off, and `GuestRam`'s read lock is held if backed by `GuestRam`).
            let ram = unsafe { std::slice::from_raw_parts(host, (to - from) as usize) };
            write_sparse(file, ram, *offset + (from - region.start))?;
        }
    }
    Ok(())
}

/// A read-only (`0o400`) snapshot file written and synced beside its destination path, ready to
/// publish atomically via [`publish`](Self::publish). Automatically removed on drop if not
/// published so failed multi-file snapshots leave previous files intact (review 371 #2207).
pub(crate) struct StagedFile {
    temp: PathBuf,
    dest: PathBuf,
    dir: PathBuf,
    published: bool,
}

impl StagedFile {
    fn create(dest: &Path, fill: impl FnOnce(&File) -> std::io::Result<()>) -> Result<Self> {
        let io = |source| Error::Io { path: dest.to_owned(), source };
        let dir = match dest.parent() {
            Some(p) if !p.as_os_str().is_empty() => p.to_owned(),
            _ => PathBuf::from("."),
        };
        let name = dest
            .file_name()
            .ok_or_else(|| Error::InvalidConfig(format!("{} names no file", dest.display())))?;
        let mut nonce = [0u8; 8];
        crate::sys::getrandom(&mut nonce);
        let temp =
            dir.join(format!(".{}.{:016x}.tmp", name.to_string_lossy(), u64::from_le_bytes(nonce)));
        let staged = (|| -> std::io::Result<()> {
            let file =
                std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&temp)?;
            fill(&file)?;
            file.sync_data()?;
            file.set_permissions(std::fs::Permissions::from_mode(0o400))?;
            Ok(())
        })();
        if let Err(e) = staged {
            // The write's error is the one to report; a temporary file left behind is only that.
            let _ = std::fs::remove_file(&temp);
            return Err(io(e));
        }
        Ok(Self { temp, dest: dest.to_owned(), dir, published: false })
    }

    pub(crate) fn publish(mut self) -> Result<()> {
        let io = |source| Error::Io { path: self.dest.clone(), source };
        std::fs::rename(&self.temp, &self.dest).map_err(io)?;
        self.published = true;
        File::open(&self.dir).and_then(|d| d.sync_all()).map_err(io)?;
        Ok(())
    }
}

impl Drop for StagedFile {
    fn drop(&mut self) {
        if !self.published {
            let _ = std::fs::remove_file(&self.temp);
        }
    }
}

/// Writes `data` at `offset`, leaving pages of zeroes as holes.
fn write_sparse(file: &File, data: &[u8], offset: u64) -> std::io::Result<()> {
    let zero = |page: &[u8]| {
        let (head, words, tail) = as_words(page);
        head.iter().all(|&b| b == 0)
            && words.iter().all(|&w| w == 0)
            && tail.iter().all(|&b| b == 0)
    };
    let mut run: Option<usize> = None;
    let pages = data.len().div_ceil(PAGE);
    for i in 0..=pages {
        let page = data.get(i * PAGE..((i + 1) * PAGE).min(data.len()));
        let keep = page.is_some_and(|p| !zero(p));
        match (keep, run) {
            (true, None) => run = Some(i),
            (false, Some(start)) => {
                let bytes = &data[start * PAGE..(i * PAGE).min(data.len())];
                file.write_all_at(bytes, offset + (start * PAGE) as u64)?;
                run = None;
            }
            _ => {}
        }
    }
    Ok(())
}

/// `bytes` as unaligned head, aligned `u64`s and tail.
fn as_words(bytes: &[u8]) -> (&[u8], &[u64], &[u8]) {
    // SAFETY: any bit pattern is a valid u64; align_to only reinterprets
    // the aligned middle.
    unsafe { bytes.align_to::<u64>() }
}

/// A snapshot file, opened and checked; restore machines from it with
/// [`Machine::restore`](crate::Machine::restore), as many as wanted, from
/// any thread. Opening reads and checks its state once; each restore maps
/// its RAM.
pub struct Snapshot {
    path: PathBuf,
    /// The file holding its RAM: the snapshot's own, or its RAM file; none if its caller keeps
    /// it ([`SnapshotRam::Kept`]).
    ram: Option<Arc<File>>,
    machine: MachineHeader,
    /// Each RAM region's offset in its file, in the layout's order.
    ram_offsets: Vec<u64>,
    /// The state after the machine's header, which a restore decodes.
    state: Vec<u8>,
}

impl std::fmt::Debug for Snapshot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Snapshot")
            .field("path", &self.path)
            .field("vcpus", &self.machine.vcpus)
            .field("mem_size", &self.machine.mem_size)
            .finish_non_exhaustive()
    }
}

impl Snapshot {
    /// Opens the snapshot at `path` and checks it: its format version, its
    /// state's checksum, and that the file holds all of its RAM. One whose
    /// RAM is in a file of its own is opened with [`open_split`](Self::open_split).
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        Self::open_parts(path.as_ref(), RamPart::Inline)
    }

    /// Opens the snapshot at `path` whose RAM is in the file `ram`
    /// ([`Machine::snapshot_with`](crate::Machine::snapshot_with)), and checks
    /// them as [`open`](Self::open) does.
    pub fn open_split(path: impl AsRef<Path>, ram: impl AsRef<Path>) -> Result<Self> {
        Self::open_parts(path.as_ref(), RamPart::File(ram.as_ref()))
    }

    /// Opens the snapshot at `path` without its RAM, which its caller keeps ([`SnapshotRam::Kept`])
    /// or has from its RAM file another way, and checks it as [`open`](Self::open) does: machines
    /// are restored from it onto RAM given them (`Machine::restore_onto`).
    pub fn open_without_ram(path: impl AsRef<Path>) -> Result<Self> {
        Self::open_parts(path.as_ref(), RamPart::Without)
    }

    fn open_parts(path: &Path, ram_path: RamPart<'_>) -> Result<Self> {
        let io = |source| Error::Io { path: path.to_owned(), source };
        let mut file = File::open(path).map_err(io)?;
        let mut header = [0u8; HEADER_LEN];
        file.read_exact(&mut header).map_err(|e| {
            if e.kind() == std::io::ErrorKind::UnexpectedEof {
                not_a_snapshot(path, "it is shorter than a snapshot's header")
            } else {
                io(e)
            }
        })?;
        if header[..8] != MAGIC {
            return Err(not_a_snapshot(path, "it does not start as a snapshot does"));
        }
        let u64_at = |at: usize| u64::from_le_bytes(header[at..at + 8].try_into().unwrap());
        let version = u32::from_le_bytes(header[8..12].try_into().unwrap());
        if version != FORMAT_VERSION {
            return Err(Error::Snapshot(format!(
                "{} is a snapshot of format version {version}; this libmachine reads version \
                 {FORMAT_VERSION} only (snapshots are never converted: take a new one)",
                path.display()
            )));
        }
        let (state_len, ram_offset) = (u64_at(16), u64_at(24));
        let file_len = file.metadata().map_err(io)?.len();
        let inline = ram_offset != 0;
        let state_end = (HEADER_LEN as u64).checked_add(state_len);
        if state_end.is_none_or(|end| end > file_len || (inline && end > ram_offset)) {
            return Err(not_a_snapshot(path, "its header is damaged"));
        }
        let (machine, rest) = if state_len <= MAX_STATE_LEN {
            let mut state = vec![0; state_len as usize];
            file.read_exact(&mut state)
                .map_err(|_| not_a_snapshot(path, "it ends inside its state"))?;
            if Sha256::digest(&state)[..] != header[32..64] {
                return Err(not_a_snapshot(path, "its state's checksum does not match"));
            }
            let mut d = Decoder::new(&state);
            let machine = MachineHeader::decode(&mut d)?;
            let machine_len = state.len() - d.remaining();
            let rest = state.split_off(machine_len);
            (machine, rest)
        } else {
            // Retain readability for genuine older v6 snapshots whose `caller_data` exceeded
            // `MAX_STATE_LEN`: stream-decode header fields and bounded device state under an
            // explicit memory budget while verifying SHA-256, keeping large `caller_data`
            // file-backed so even checksum-consistent invalid files cannot exhaust host memory
            // (board 15100, review 367 #2164, review 370 #2193).
            open_legacy_state(&mut file, path, state_len, &header[32..64])?
        };
        let (ram, ram_path, regions) = match (inline, ram_path) {
            (true, RamPart::Inline) => (file, path, ram_offsets(&machine.layout, ram_offset)?),
            (false, RamPart::File(ram_path)) => {
                let ram = File::open(ram_path)
                    .map_err(|source| Error::Io { path: ram_path.to_owned(), source })?;
                (ram, ram_path, flat_offsets(&machine.layout)?)
            }
            (_, RamPart::Without) => {
                return Ok(Self {
                    path: path.to_owned(),
                    ram: None,
                    machine,
                    ram_offsets: Vec::new(),
                    state: rest,
                });
            }
            (false, RamPart::Inline) => {
                return Err(not_a_snapshot(
                    path,
                    "its RAM is in a file of its own (open it with Snapshot::open_split)",
                ));
            }
            (true, RamPart::File(ram_path)) => {
                return Err(not_a_snapshot(
                    path,
                    &format!("its RAM is in its own file, not in {}", ram_path.display()),
                ));
            }
        };
        let ram_len =
            ram.metadata().map_err(|source| Error::Io { path: ram_path.into(), source })?;
        let end = regions.last().map_or(Ok(0), |(r, offset)| {
            offset
                .checked_add(r.size)
                .ok_or_else(|| not_a_snapshot(path, "its RAM region offsets overflow"))
        })?;
        if ram_len.len() < end {
            return Err(not_a_snapshot(
                path,
                &format!(
                    "{} ends at {} bytes, before its RAM's end at {end}",
                    ram_path.display(),
                    ram_len.len()
                ),
            ));
        }
        let page = crate::sys::page_size() as u64;
        if let Some((r, offset)) = regions.iter().find(|(_, offset)| !offset.is_multiple_of(page)) {
            return Err(not_a_snapshot(
                path,
                &format!(
                    "its RAM at {:#x} is at {offset} bytes in {}, which this host's {page}-byte \
                     pages cannot map",
                    r.start,
                    ram_path.display()
                ),
            ));
        }
        let ram_offsets = regions.iter().map(|&(_, offset)| offset).collect();
        Ok(Self {
            path: path.to_owned(),
            ram: Some(Arc::new(ram)),
            machine,
            ram_offsets,
            state: rest,
        })
    }

    /// The file's path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The configuration of the machine the snapshot was taken of: its
    /// devices (its balloon, disks, and extent store devices, each on the cell
    /// it had, which a restore may change), and no network (a machine with
    /// one is never snapshotted). Host-side settings the snapshot does not
    /// record, such as the extent daemon and
    /// [`serial_capture_limit`](MachineConfig::serial_capture_limit), are
    /// the defaults; a restore chooses them.
    pub fn config(&self) -> MachineConfig {
        MachineConfig {
            mem_size: self.machine.mem_size as usize,
            vcpus: self.machine.vcpus,
            network: None,
            serial_capture_limit: MachineConfig::DEFAULT_SERIAL_CAPTURE_LIMIT,
            extent_daemon: None,
            extent_stores: self.machine.extent_stores.iter().map(extent_store).collect(),
            nested_virtualization: false,
            balloon: self.machine.balloon,
            disks: self.machine.disks.clone(),
            pmems: Vec::new(),
        }
    }

    /// Whether the snapshotted machine had a virtio-net card: if true, a restore must supply a
    /// `NetworkConfig` in `MachineConfig::network` (with the target host's egress policy).
    pub fn has_network(&self) -> bool {
        self.machine.network
    }

    /// What the caller kept with the snapshot as it took it
    /// ([`Machine::snapshot_with`](crate::Machine::snapshot_with)): empty if nothing.
    pub fn caller_data(&self) -> &[u8] {
        self.machine.caller_data.as_slice()
    }

    /// The fingerprint of the CPU the guest saw
    /// ([`Machine::cpu_fingerprint`](crate::Machine::cpu_fingerprint)): a
    /// restore needs the same on its host.
    pub fn cpu_fingerprint(&self) -> &str {
        &self.machine.cpu_fingerprint
    }

    /// The guest's memory map when the snapshot was taken.
    pub fn memory_layout(&self) -> &MemoryLayout {
        &self.machine.layout
    }

    /// The file the guest's RAM is in: an error if the snapshot was opened without it, whose
    /// restores are given their RAM.
    pub(crate) fn file(&self) -> Result<&Arc<File>> {
        self.ram.as_ref().ok_or_else(|| {
            Error::Snapshot(format!(
                "{} was opened without its RAM (Snapshot::open_without_ram): restore it onto RAM \
                 of its own (Machine::restore_onto)",
                self.path.display()
            ))
        })
    }

    pub(crate) fn ram_offsets(&self) -> &[u64] {
        &self.ram_offsets
    }

    /// Its extent store devices' saved state, in their order.
    pub(crate) fn extent_states(&self) -> &[virtio_extent::persist::State] {
        &self.machine.extent_stores
    }

    /// The state past the machine's header.
    pub(crate) fn state(&self) -> Decoder<'_> {
        Decoder::new(&self.state)
    }

    /// Checks that a machine of `config` is the snapshot's: what a restore
    /// can tell before it builds one (the CPU fingerprint is checked on the
    /// machine it builds). Its devices are the snapshot's but for where they
    /// are on the host: a disk's file, an extent store device's cell.
    pub(crate) fn check(&self, config: &MachineConfig, layout: &MemoryLayout) -> Result<()> {
        let m = &self.machine;
        if config.network.is_some() != m.network {
            return Err(Error::Snapshot(format!(
                "the snapshot's machine {} a network; this one would {}",
                if m.network { "has" } else { "has no" },
                if config.network.is_some() { "have one" } else { "have none" },
            )));
        }
        if config.vcpus != m.vcpus {
            return Err(Error::Snapshot(format!(
                "the snapshot was taken of a machine with {} vCPUs; this one would have {}",
                m.vcpus, config.vcpus
            )));
        }
        if *layout != m.layout {
            return Err(Error::Snapshot(format!(
                "the snapshot's memory map ({} bytes of RAM) differs from this machine's ({} \
                 bytes): {:x?} against {:x?}",
                m.mem_size, config.mem_size, m.layout.regions, layout.regions
            )));
        }
        if config.balloon != m.balloon {
            return Err(Error::Snapshot(format!(
                "the snapshot's machine {} a balloon; this one would {}",
                if m.balloon { "has" } else { "has no" },
                if config.balloon { "have one" } else { "have none" },
            )));
        }
        let unplaced = |disk: &crate::Disk| crate::Disk { path: PathBuf::new(), ..disk.clone() };
        if config.disks.iter().map(unplaced).ne(m.disks.iter().map(unplaced)) {
            return Err(Error::Snapshot(format!(
                "the snapshot's disks are {:?}; this machine's would be {:?} (a restore may move \
                 their files, nothing else)",
                m.disks, config.disks
            )));
        }
        let snapshot: Vec<ExtentStore> = m.extent_stores.iter().map(extent_store).collect();
        let unplaced = |store: &ExtentStore| ExtentStore {
            cell: ExtentCell::Directory(PathBuf::new()),
            stream_port: None,
            ..store.clone()
        };
        if config.extent_stores.iter().map(unplaced).ne(snapshot.iter().map(unplaced)) {
            return Err(Error::Snapshot(format!(
                "the snapshot's extent store devices are {snapshot:?}; this machine's would be \
                 {:?} (a restore may open them on other cells, nothing else)",
                config.extent_stores
            )));
        }
        Ok(())
    }

    /// Checks the fingerprint of the CPU a restored machine shows.
    pub(crate) fn check_cpu(&self, fingerprint: &str) -> Result<()> {
        if fingerprint != self.machine.cpu_fingerprint {
            return Err(Error::Snapshot(format!(
                "the snapshot's guest saw a CPU with fingerprint {}; this host's gives \
                 {fingerprint}",
                self.machine.cpu_fingerprint
            )));
        }
        Ok(())
    }
}

/// Where [`Snapshot::open_parts`] finds a snapshot's RAM.
#[derive(Clone, Copy)]
enum RamPart<'a> {
    /// In its own file.
    Inline,
    /// In a file of its own.
    File(&'a Path),
    /// Nowhere: its restores are given it.
    Without,
}

/// The extent store device a snapshot's `state` is of, on the cell it had.
fn extent_store(state: &virtio_extent::persist::State) -> ExtentStore {
    let config = &state.config;
    ExtentStore {
        id: config.id.clone(),
        tag: config.tag.clone(),
        cell: ExtentCell::from_path_on_host(&config.path_on_host),
        capacity: config.capacity,
        dax_window_size: config.dax_window_size,
        dax_private_max_bytes: config.dax_private_max_bytes,
        cache: match config.cache_type {
            virtio_extent::CacheType::Writeback => ExtentCache::Writeback,
            virtio_extent::CacheType::Unsafe => ExtentCache::Unsafe,
        },
        stream_port: config.stream.as_ref().map(|stream| stream.port),
        disk: config.disk,
    }
}

/// Streaming decoder over a snapshot file's state section that hashes every byte into `Sha256`
/// while enforcing an explicit memory budget (`MAX_STATE_LEN`) on non-`caller_data` fields
/// (review 370 #2193).
struct HashingFileDecoder<'a> {
    file: &'a mut File,
    path: &'a Path,
    remaining: u64,
    read_total: u64,
    budget_left: u64,
    hasher: Sha256,
}

impl<'a> HashingFileDecoder<'a> {
    fn new(file: &'a mut File, path: &'a Path, state_len: u64, budget: u64) -> Self {
        Self {
            file,
            path,
            remaining: state_len,
            read_total: 0,
            budget_left: budget,
            hasher: Sha256::new(),
        }
    }

    fn read_exact_budgeted(&mut self, buf: &mut [u8]) -> Result<()> {
        let len = buf.len() as u64;
        if len > self.remaining {
            return Err(Error::Snapshot("the snapshot's state is damaged: it ends early".into()));
        }
        if len > self.budget_left {
            return Err(not_a_snapshot(
                self.path,
                "its header metadata exceeds the maximum allowed size",
            ));
        }
        self.file
            .read_exact(buf)
            .map_err(|_| not_a_snapshot(self.path, "it ends inside its state"))?;
        self.hasher.update(&*buf);
        self.remaining -= len;
        self.read_total += len;
        self.budget_left -= len;
        Ok(())
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        let mut buf = [0u8; N];
        self.read_exact_budgeted(&mut buf)?;
        Ok(buf)
    }

    fn u8(&mut self) -> Result<u8> {
        Ok(self.array::<1>()?[0])
    }

    fn bool(&mut self) -> Result<bool> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            v => Err(Error::Snapshot(format!(
                "the snapshot's state is damaged: {v} is not a boolean"
            ))),
        }
    }

    fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_le_bytes(self.array()?))
    }

    fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_le_bytes(self.array()?))
    }

    fn count(&mut self, min_item: usize) -> Result<usize> {
        let n = self.u32()? as usize;
        let bound = self.budget_left.min(self.remaining);
        if (n as u64).saturating_mul(min_item.max(1) as u64) > bound {
            return Err(Error::Snapshot(
                "the snapshot's state is damaged: a list is longer than the state".into(),
            ));
        }
        Ok(n)
    }

    fn bytes(&mut self) -> Result<Vec<u8>> {
        let n = self.u32()? as usize;
        let len = n as u64;
        if len > self.remaining {
            return Err(Error::Snapshot("the snapshot's state is damaged: it ends early".into()));
        }
        if len > self.budget_left {
            return Err(not_a_snapshot(
                self.path,
                "its header metadata exceeds the maximum allowed size",
            ));
        }
        let mut buf = vec![0u8; n];
        self.read_exact_budgeted(&mut buf)?;
        Ok(buf)
    }

    fn str(&mut self) -> Result<String> {
        String::from_utf8(self.bytes()?).map_err(|_| {
            Error::Snapshot("the snapshot's state is damaged: a string is not UTF-8".into())
        })
    }

    /// Streams `len` bytes from `file` into `hasher` (and a per-field `Sha256`) in 64 KiB chunks
    /// without heap allocation, returning the field's SHA-256 digest (review 371 #2205/#2206).
    fn skip_and_hash(&mut self, mut len: u64) -> Result<[u8; 32]> {
        if len > self.remaining {
            return Err(Error::Snapshot("the snapshot's state is damaged: it ends early".into()));
        }
        let mut field_hasher = Sha256::new();
        let mut buf = [0u8; 64 * 1024];
        while len > 0 {
            let want = (len as usize).min(buf.len());
            let n = match self.file.read(&mut buf[..want]) {
                Ok(0) => return Err(not_a_snapshot(self.path, "it ends inside its state")),
                Ok(n) => n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(source) => return Err(Error::Io { path: self.path.to_owned(), source }),
            };
            self.hasher.update(&buf[..n]);
            field_hasher.update(&buf[..n]);
            let n64 = n as u64;
            len -= n64;
            self.remaining -= n64;
            self.read_total += n64;
        }
        Ok(field_hasher.finalize().into())
    }
}

/// Maximum number of extent stores admitted in a legacy v6 snapshot (a PCI bus has 32 slots).
const MAX_LEGACY_EXTENT_STORES: usize = 64;

/// Decodes and verifies a legacy v6 snapshot whose `state_len > MAX_STATE_LEN`:
/// 1. Pass 1 streams through the file under an explicit memory budget, validating structure,
///    extent-store format limits (`virtio_extent::persist::MAX_STATE_BYTES`), trailing device
///    state (`<= MAX_STATE_LEN`), and the full SHA-256 BEFORE allocating any large buffers.
/// 2. Pass 2 loads each verified extent store (re-checking its per-store digest) and retains
///    verified `caller_data` in owned memory (`<= MAX_STATE_LEN`) or a private, immutable,
///    unlinked file mapping (`> MAX_STATE_LEN`) so external file mutations or truncations cannot
///    corrupt or SIGBUS readers (review 370 #2193, review 371 #2205/#2206).
fn open_legacy_state(
    file: &mut File,
    path: &Path,
    state_len: u64,
    expected_hash: &[u8],
) -> Result<(MachineHeader, Vec<u8>)> {
    let mut d = HashingFileDecoder::new(file, path, state_len, MAX_STATE_LEN);
    let cpu_fingerprint = d.str()?;
    let vcpus = d.u32()?;
    let mem_size = d.u64()?;
    let n = d.count(17)?;
    let regions = (0..n)
        .map(|_| Ok(MemoryRegion::new(d.u64()?, d.u64()?, kind_of(d.u8()?)?)))
        .collect::<Result<Vec<_>>>()?;
    let layout = MemoryLayout { regions };
    validate_layout(&layout)?;
    let balloon = d.bool()?;
    let network = d.bool()?;
    let n = d.count(10)?;
    let disks = (0..n)
        .map(|_| {
            let path_bytes = d.bytes()?;
            let path = PathBuf::from(OsStr::from_bytes(&path_bytes));
            Ok(crate::Disk { path, read_only: d.bool()?, unsafe_flushes: d.bool()?, id: d.str()? })
        })
        .collect::<Result<Vec<_>>>()?;
    let store_count = d.u32()? as usize;
    if store_count > MAX_LEGACY_EXTENT_STORES
        || (store_count as u64).saturating_mul(5) > d.remaining
    {
        return Err(Error::Snapshot(
            "the snapshot's state is damaged: a list is longer than the state".into(),
        ));
    }
    let mut store_spans: Vec<(u64, usize, bool, [u8; 32])> = Vec::with_capacity(store_count);
    for _ in 0..store_count {
        let store_len = d.u32()? as u64;
        if store_len > virtio_extent::persist::MAX_STATE_BYTES {
            return Err(Error::Snapshot(format!(
                "the snapshot's extent store device: {store_len} bytes exceeds maximum {}",
                virtio_extent::persist::MAX_STATE_BYTES
            )));
        }
        if store_len.checked_add(1).is_none_or(|need| need > d.remaining) {
            return Err(Error::Snapshot("the snapshot's state is damaged: it ends early".into()));
        }
        let store_off = (HEADER_LEN as u64)
            .checked_add(d.read_total)
            .ok_or_else(|| not_a_snapshot(path, "its header is damaged"))?;
        let store_hash = d.skip_and_hash(store_len)?;
        let disk = d.bool()?;
        store_spans.push((store_off, store_len as usize, disk, store_hash));
    }
    let caller_len = d.u32()? as u64;
    if caller_len > d.remaining {
        return Err(Error::Snapshot("the snapshot's state is damaged: it ends early".into()));
    }
    let rest_len = d.remaining - caller_len;
    if rest_len > MAX_STATE_LEN {
        return Err(not_a_snapshot(path, "its device state exceeds the maximum allowed size"));
    }
    let caller_file_offset = (HEADER_LEN as u64)
        .checked_add(d.read_total)
        .ok_or_else(|| not_a_snapshot(path, "its header is damaged"))?;
    let caller_hash = d.skip_and_hash(caller_len)?;
    let mut rest = vec![0u8; rest_len as usize];
    if !rest.is_empty() {
        d.budget_left = rest_len;
        d.read_exact_budgeted(&mut rest)?;
    }
    if d.hasher.finalize()[..] != *expected_hash {
        return Err(not_a_snapshot(path, "its state's checksum does not match"));
    }

    // Pass 2: decode each verified extent store and retain verified caller_data privately.
    let mut extent_stores = Vec::with_capacity(store_spans.len());
    for (store_off, store_len, disk, store_hash) in store_spans {
        let mut raw = vec![0u8; store_len];
        file.read_exact_at(&mut raw, store_off)
            .map_err(|_| not_a_snapshot(path, "it ends inside its state"))?;
        if Sha256::digest(&raw)[..] != store_hash {
            return Err(not_a_snapshot(path, "its state's checksum does not match"));
        }
        let mut state = virtio_extent::persist::State::decode(&raw)
            .map_err(|e| Error::Snapshot(format!("the snapshot's extent store device: {e}")))?;
        state.config.disk = disk;
        extent_stores.push(state);
    }

    let caller_len_usize =
        usize::try_from(caller_len).map_err(|_| not_a_snapshot(path, "its header is damaged"))?;
    let caller_data = if caller_len <= MAX_STATE_LEN {
        let mut buf = vec![0u8; caller_len_usize];
        if !buf.is_empty() {
            file.read_exact_at(&mut buf, caller_file_offset)
                .map_err(|_| not_a_snapshot(path, "it ends inside its state"))?;
            if Sha256::digest(&buf)[..] != caller_hash {
                return Err(not_a_snapshot(path, "its state's checksum does not match"));
            }
        }
        CallerData::Owned(buf)
    } else {
        CallerData::copy_verified_private(
            file,
            path,
            caller_file_offset,
            caller_len_usize,
            &caller_hash,
        )?
    };
    Ok((
        MachineHeader {
            cpu_fingerprint,
            vcpus,
            mem_size,
            layout,
            balloon,
            network,
            disks,
            extent_stores,
            caller_data,
        },
        rest,
    ))
}

fn not_a_snapshot(path: &Path, why: &str) -> Error {
    Error::Snapshot(format!("{} is not a usable snapshot: {why}", path.display()))
}

#[cfg(test)]
mod tests;
