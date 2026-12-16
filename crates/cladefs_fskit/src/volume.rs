// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Mounted FSKit volume backed by `unkernel` running `cladefs-lisafsd` over `AF_VSOCK`
//! (hardened `wasm2c` AOT subprocess `unkernel-fs-hardened` by default for untrusted ext4/XFS
//! images, optional in-process `libunkernel_w2c.a` FFI, or an external Unix-socket LISAFS proxy).

use crate::backing::BlockBacking;
use crate::errno::{
    LINUX_AT_REMOVEDIR, LINUX_O_RDONLY, LINUX_O_RDWR, LINUX_O_TRUNC, POSIX_S_IFDIR, POSIX_S_IFLNK,
    POSIX_S_IFMT, POSIX_S_IFREG,
};
use crate::lisafs_client::{FsResult, LisafsClient};
use anyhow::{Context, Result, bail, ensure};
use cladefs_lisafs_guest::DEFAULT_VSOCK_PORT;
use cladefs_lisafs_guest::wire::{
    CreateCommon, Dirent64, Fdid, MAX_BATCH_FDS, NO_GID, NO_UID, SetStatReq, StatFs, Statx,
    WALK_SUCCESS,
};
use std::collections::{HashMap, HashSet};
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use unkernel_host::{
    BlockDisk, ConsoleSink, CpioBuilder, ExitResult, SandboxMode, VsockStream, W2cDiskSpec,
    W2cLibConfig, W2cLibVm, W2cProcessConfig, W2cProcessVm, is_native_w2c_binary,
};

fn now_sec_nsec() -> (i64, u32) {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(d) => (d.as_secs().min(i64::MAX as u64) as i64, d.subsec_nanos()),
        // Clamp pre-epoch host clocks to the Unix epoch for cached stat timestamps.
        Err(_) => (0, 0),
    }
}

fn touch_stat_times(stat: &mut Statx) {
    let (sec, nsec) = now_sec_nsec();
    stat.mtime.sec = sec;
    stat.mtime.nsec = nsec;
    stat.ctime.sec = sec;
    stat.ctime.nsec = nsec;
}

struct BackingBlockDisk {
    backing: Arc<dyn BlockBacking>,
    read_only: bool,
}

impl BlockDisk for BackingBlockDisk {
    fn size(&self) -> u64 {
        self.backing.disk_size()
    }

    fn read_only(&self) -> bool {
        self.read_only || self.backing.read_only()
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<()> {
        self.backing.read_at(offset, buf)
    }

    fn read_vectored_at(
        &self,
        offset: u64,
        bufs: &mut [std::io::IoSliceMut<'_>],
    ) -> std::io::Result<()> {
        self.backing.read_vectored_at(offset, bufs)
    }

    fn write_at(&self, offset: u64, data: &[u8]) -> std::io::Result<()> {
        if self.read_only() {
            return Err(std::io::Error::from_raw_os_error(libc::EROFS));
        }
        self.backing.write_at(offset, data)
    }

    fn write_vectored_at(&self, offset: u64, bufs: &[std::io::IoSlice<'_>]) -> std::io::Result<()> {
        if self.read_only() {
            return Err(std::io::Error::from_raw_os_error(libc::EROFS));
        }
        self.backing.write_vectored_at(offset, bufs)
    }

    fn flush(&self) -> std::io::Result<()> {
        if self.read_only() {
            return Ok(());
        }
        self.backing.flush()
    }

    fn discard(&self, offset: u64, len: u64) -> std::io::Result<()> {
        if self.read_only() {
            return Ok(());
        }
        self.backing.discard(offset, len)
    }
}

/// FSKit's reserved root directory item identifier (`FSItem.Identifier.rootDirectory = 2`).
pub const FSKIT_ROOT_ID: u64 = 2;

/// First non-reserved FSKit item identifier (above FSKit's reserved 0..=2).
const FIRST_DYNAMIC_ITEM_ID: u64 = 3;

/// Deterministic bijection from a guest filesystem's Linux `ino` to an FSKit `FSItem.Identifier`.
///
/// Maps `root_ino -> FSKIT_ROOT_ID (2)` and swaps any non-root inode `2 -> root_ino` (when
/// `root_ino >= 3`) so `readdir`, `stat_child`, `lookup`, and `create` always assign the exact
/// same collision-free, mount-persistent item ID without sequential counters. Reserved FSKit IDs
/// `0` (`.invalid`) and `1` (`.parentOfRoot`) are never returned.
pub(crate) fn ino_to_item_id(root_ino: u64, ino: u64) -> u64 {
    if ino == root_ino {
        return FSKIT_ROOT_ID;
    }
    let id = if ino == FSKIT_ROOT_ID && root_ino >= FIRST_DYNAMIC_ITEM_ID { root_ino } else { ino };
    match id {
        0 => u64::MAX,
        1 => u64::MAX - 1,
        FSKIT_ROOT_ID => u64::MAX - 2,
        other => other,
    }
}

const BOOT_READY_TIMEOUT: Duration = Duration::from_secs(30);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_CONSOLE_TAIL: usize = 8192;

/// Prefix Linux requires for user-space extended attributes on ext4/xfs/btrfs.
const LINUX_USER_XATTR_PREFIX: &[u8] = b"user.";

/// Selects which `unkernel` execution backend boots the guest Linux kernel.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum MountBackend {
    /// Auto-detect from `kernel_path`:
    /// - Native Mach-O/ELF binary (e.g. `unkernel-fs-hardened`) -> [`Self::W2cProcess`] (or
    ///   [`Self::W2cLib`] for non-FD backings when `w2c_lib` is linked).
    /// - Empty `kernel_path` with `w2c_lib` linked -> [`Self::W2cLib`].
    #[default]
    Auto,
    /// Hardened AOT `wasm2c` standalone subprocess (`unkernel-fs-hardened --blk-fd --vsock-fd`).
    W2cProcess,
    /// In-process `libunkernel_w2c.a` FFI (`unkernel_host` `w2c_lib` feature).
    W2cLib,
}

/// Runtime configuration for booting an `unkernel` volume.
#[derive(Clone, Debug)]
pub struct MountConfig {
    /// Path to the hardened AOT `wasm2c` helper binary (`unkernel-fs-hardened`). May be empty when
    /// using [`MountBackend::W2cLib`].
    pub kernel_path: PathBuf,
    /// Static Linux PID 1 executable, or a private initramfs tree with that executable as `init`.
    pub lisafsd_path: PathBuf,
    /// Reserved legacy field retained for C ABI compatibility (ignored by `wasm2c` backends).
    pub wasm_cache_path: Option<PathBuf>,
    /// Guest RAM in MiB (default: 256; minimum: 64).
    pub memory_mib: u64,
    /// Mount read-only.
    pub read_only: bool,
    /// Pass `--grow` alongside `--init-dev` so `cladefs-lisafsd` runs the mounted filesystem's
    /// online kernel grow ioctl (`XFS_IOC_FSGROWFSDATA`, `EXT4_IOC_RESIZE_FS`, or
    /// `BTRFS_IOC_RESIZE`) to expand a newly seeded filesystem to fill the full device capacity.
    /// Must stay `false` for normal mounts so existing user disk images are never grown unexpectedly.
    pub grow_fs: bool,
    /// Execution backend selection (default: [`MountBackend::Auto`]).
    pub backend: MountBackend,
    /// OS-level sandbox policy for [`MountBackend::W2cProcess`] (default: [`SandboxMode::Auto`]).
    pub sandbox: SandboxMode,
    /// Negotiate `/dev/kwshm` bulk-transfer slots with `cladefs-lisafsd` (default: `false`;
    /// unsupported on out-of-process `wasm2c` helpers and fails hard with `ENOTSUP` if enabled).
    pub enable_shm: bool,
}

impl MountConfig {
    pub fn new(kernel_path: PathBuf, lisafsd_path: PathBuf) -> Self {
        Self {
            kernel_path,
            lisafsd_path,
            wasm_cache_path: None,
            memory_mib: 256,
            read_only: false,
            grow_fs: false,
            backend: MountBackend::Auto,
            sandbox: SandboxMode::Auto,
            enable_shm: false,
        }
    }
}

/// Running guest VM handle behind a [`MountedVolume`].
enum MountedVm {
    W2cProcess(Arc<W2cProcessVm>),
    W2cLib(Arc<W2cLibVm>),
}

impl MountedVm {
    fn backend_name(&self) -> &'static str {
        match self {
            Self::W2cProcess(_) => "w2c-process",
            Self::W2cLib(_) => "w2c-lib",
        }
    }

    fn is_sandboxed(&self) -> bool {
        match self {
            Self::W2cProcess(vm) => vm.sandboxed(),
            Self::W2cLib(_) => false,
        }
    }

    fn exit_result(&self) -> Option<ExitResult> {
        match self {
            Self::W2cProcess(vm) => vm.exit_result(),
            Self::W2cLib(vm) => vm.exit_result(),
        }
    }

    fn connect_vsock(&self, port: u32, timeout: Duration) -> Result<VsockStream> {
        match self {
            Self::W2cProcess(vm) => vm.connect_vsock(port, timeout),
            Self::W2cLib(vm) => vm.connect_vsock(port, timeout),
        }
    }

    fn stop(&self) -> Result<Option<ExitResult>> {
        match self {
            Self::W2cProcess(vm) => vm.stop(),
            Self::W2cLib(vm) => vm.stop(),
        }
    }
}

/// Captures guest console output and wakes the host immediately when `cladefs-lisafsd` prints its
/// readiness line (`cladefs-lisafsd: ready vsock:`).
struct ConsoleReadySignal {
    needle: String,
    state: Mutex<ConsoleReadyState>,
    cv: Condvar,
}

struct ConsoleReadyState {
    tail: String,
    ready: bool,
    exited: bool,
}

impl ConsoleReadySignal {
    fn new(needle: String) -> Arc<Self> {
        Arc::new(Self {
            needle,
            state: Mutex::new(ConsoleReadyState {
                tail: String::new(),
                ready: false,
                exited: false,
            }),
            cv: Condvar::new(),
        })
    }

    fn wait(&self, vm: &MountedVm, timeout: Duration) -> Result<()> {
        let deadline = Instant::now() + timeout;
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        while !st.ready {
            if let Some(exit) = vm.exit_result() {
                bail!("unkernel guest exited before ready ({exit:?}); console:\n{}", st.tail);
            }
            if st.exited {
                bail!("unkernel console closed before ready; console:\n{}", st.tail);
            }
            let now = Instant::now();
            if now >= deadline {
                bail!("timed out waiting for unkernel guest readiness; console:\n{}", st.tail);
            }
            let wait_for = (deadline - now).min(Duration::from_millis(50));
            let (guard, _) = self.cv.wait_timeout(st, wait_for).unwrap_or_else(|e| e.into_inner());
            st = guard;
        }
        Ok(())
    }

    fn tail(&self) -> String {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).tail.clone()
    }
    fn on_output(&self, bytes: &[u8]) {
        let text = String::from_utf8_lossy(bytes);
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.tail.push_str(&text);
        if st.tail.len() > MAX_CONSOLE_TAIL {
            let drain = st.tail.len() - MAX_CONSOLE_TAIL;
            let split = st.tail.ceil_char_boundary(drain);
            st.tail.drain(..split);
        }
        if !st.ready && st.tail.contains(&self.needle) {
            st.ready = true;
            self.cv.notify_all();
        }
    }

    fn into_sink(self: &Arc<Self>) -> ConsoleSink {
        let this = Arc::clone(self);
        Arc::new(move |bytes: &[u8]| this.on_output(bytes))
    }
}

/// Type-erased bidirectional byte stream (`VsockStream` for in-process `unkernel` or `UnixStream`
/// for split-process helper mode).
enum ClientStream {
    Vsock(VsockStream),
    Unix(UnixStream),
}

impl Read for ClientStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Self::Vsock(s) => s.read(buf),
            Self::Unix(s) => s.read(buf),
        }
    }
}

impl Write for ClientStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            Self::Vsock(s) => s.write(buf),
            Self::Unix(s) => s.write(buf),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            Self::Vsock(s) => s.flush(),
            Self::Unix(s) => s.flush(),
        }
    }
}

/// Validates that `bytes` looks like a 64-bit little-endian AArch64 ELF binary (`EM_AARCH64`).
fn validate_aarch64_elf(bytes: &[u8], path: &Path) -> Result<()> {
    ensure!(
        bytes.len() >= 20
            && &bytes[0..4] == b"\x7fELF"
            && bytes[4] == 2 // ELFCLASS64
            && bytes[5] == 1 // ELFDATA2LSB
            && u16::from_le_bytes([bytes[18], bytes[19]]) == 183, // EM_AARCH64
        "{} is not an aarch64 Linux ELF binary (build //crates/cladefs_lisafs_guest:cladefs-lisafsd with --config=musl-aarch64)",
        path.display()
    );
    Ok(())
}

/// Plain mounts need only PID 1. Tool boots include a small, host-prepared tree.
/// Never resolve a path from the image or unpack a package into the host filesystem here.
fn build_pid1_initrd(path: &Path, probe: &[u8], read_only: bool) -> Result<Vec<u8>> {
    let tree = path.metadata()?.is_dir();
    let executable = if tree { path.join("init") } else { path.to_owned() };
    let init = std::fs::read(&executable)
        .with_context(|| format!("reading lisafsd {}", executable.display()))?;
    validate_aarch64_elf(&init, &executable)?;
    let mut cpio = CpioBuilder::new();
    for dir in ["dev", "proc", "mnt", "mnt/cell"] {
        cpio.add_dir(dir, 0o755)?;
    }
    cpio.add_file("init", 0o755, &init)?;
    if tree {
        let mut remaining = 16_usize << 20;
        for dir in ["tools", "lib", "etc"] {
            cpio.add_dir(dir, 0o755)?;
            for entry in std::fs::read_dir(path.join(dir))? {
                let entry = entry?;
                ensure!(entry.file_type()?.is_file(), "expected regular guest file");
                let name = entry
                    .file_name()
                    .into_string()
                    .map_err(|_| anyhow::anyhow!("invalid guest filename"))?;
                let mut data = Vec::new();
                std::fs::File::open(entry.path())?
                    .take(remaining as u64 + 1)
                    .read_to_end(&mut data)?;
                remaining =
                    remaining.checked_sub(data.len()).context("guest tools exceed 16 MiB")?;
                if dir == "tools" && name == "request" && data != b"ntfs-3g" {
                    ensure!(
                        !read_only && probe.iter().all(|b| *b == 0),
                        "formatter requires a fresh writable image"
                    );
                }
                cpio.add_file(&format!("{dir}/{name}"), 0o755, &data)?;
            }
        }
    }
    Ok(cpio.finish())
}

/// Batch threshold for lazily closing reclaimed guest FDs via `MID_CLOSE`.
const PENDING_CLOSE_BATCH: usize = 128;

/// TTL for caching `statfs` results on RW volumes to avoid redundant `MID_FSTAT_FS` RPCs during
/// create/unlink bursts.
const RW_STATFS_CACHE_TTL: Duration = Duration::from_millis(250);

#[derive(Debug)]
struct ItemEntry {
    control_fd: Fdid,
    open_ro: Option<Fdid>,
    open_rw: Option<Fdid>,
    file_type: u16,
    stat: Statx,
    /// `Some(false)` when the item is known to have zero `user.*` xattrs (e.g. newly created or
    /// empty `listxattr`), short-circuiting macOS's per-file `getXattr`/`listXattrs` probes.
    has_xattrs: Option<bool>,
    /// Set when the item's last directory link has been removed (unlink or rename-over) so
    /// `reclaim` flushes its guest FDs immediately instead of batching, freeing disk space at once.
    unlinked: bool,
}

struct SessionState {
    client: LisafsClient<ClientStream>,
    root_ino: u64,
    items: HashMap<u64, ItemEntry>,
    dirty_rw_items: HashSet<u64>,
    pending_closes: Vec<Fdid>,
    rw_statfs_cache: Option<(Instant, StatFs)>,
    needs_syncfs: bool,
    unmounted: bool,
}

impl SessionState {
    fn register_inode(
        &mut self,
        control_fd: Fdid,
        stat: &Statx,
        known_no_xattrs: bool,
    ) -> (u64, Option<Fdid>) {
        let id = ino_to_item_id(self.root_ino, stat.ino);
        if let Some(existing) = self.items.get_mut(&id) {
            existing.stat = *stat;
            existing.unlinked = stat.nlink == 0;
            if known_no_xattrs {
                existing.has_xattrs = Some(false);
            }
            // Item already tracked (e.g., hardlink or repeated lookup); return existing ID and
            // tell the caller to close the duplicate control_fd.
            let dup = (existing.control_fd != control_fd).then_some(control_fd);
            return (id, dup);
        }
        let file_type = stat.mode & POSIX_S_IFMT;
        self.items.insert(
            id,
            ItemEntry {
                control_fd,
                open_ro: None,
                open_rw: None,
                file_type,
                stat: *stat,
                has_xattrs: known_no_xattrs.then_some(false),
                unlinked: stat.nlink == 0,
            },
        );
        (id, None)
    }

    fn flush_pending_closes(&mut self, force: bool) {
        if self.unmounted || self.pending_closes.is_empty() {
            return;
        }
        if !force && self.pending_closes.len() < PENDING_CLOSE_BATCH {
            return;
        }
        let fds = std::mem::take(&mut self.pending_closes);
        for chunk in fds.chunks(MAX_BATCH_FDS) {
            // Best-effort batched guest FD release.
            let _ = self.client.close(chunk);
        }
    }

    fn control_fd(&self, item_id: u64) -> FsResult<Fdid> {
        if self.unmounted {
            return Err(libc::ENXIO);
        }
        self.items.get(&item_id).map(|e| e.control_fd).ok_or(libc::ENOENT)
    }

    fn ensure_open_fd(&mut self, item_id: u64, writable: bool) -> FsResult<Fdid> {
        if self.unmounted {
            return Err(libc::ENXIO);
        }
        let (control_fd, existing, is_dir) = {
            let entry = self.items.get(&item_id).ok_or(libc::ENOENT)?;
            let fd = if writable { entry.open_rw } else { entry.open_rw.or(entry.open_ro) };
            (entry.control_fd, fd, entry.file_type == POSIX_S_IFDIR)
        };
        if let Some(fd) = existing {
            return Ok(fd);
        }
        if writable && is_dir {
            return Err(libc::EISDIR);
        }
        let flags = if writable { LINUX_O_RDWR } else { LINUX_O_RDONLY };
        let open_fd = self.client.open_at(control_fd, flags)?;
        if let Some(entry) = self.items.get_mut(&item_id) {
            if writable {
                entry.open_rw = Some(open_fd);
            } else {
                entry.open_ro = Some(open_fd);
            }
        }
        Ok(open_fd)
    }
}

/// Attributes returned to FSKit / callers for any mounted item.
#[derive(Debug, Clone, Copy)]
pub struct ItemAttr {
    pub item_id: u64,
    pub stat: Statx,
}

/// Directory entry returned by [`MountedVolume::readdir`].
#[derive(Debug, Clone)]
pub struct DirEntry {
    pub item_id: u64,
    pub name: Vec<u8>,
    pub d_type: u8,
    pub cookie: u64,
}

/// Bounded metadata cache for immutable read-only volumes. Checked under a shared `RwLock` before
/// taking [`MountedVolume::state`] so Finder's repeated `getattr`, `lookup` (including `.DS_Store`
/// and `._*` misses), `stat_child`, `readdir`, `readlink`, and `getxattr`/`listxattr` probes never
/// block on V8.
///
/// Lock hierarchy invariant: fast-path readers take `ro_cache.read()` only; every `ro_cache.write()`
/// mutation/eviction runs while holding `self.state` so `reclaim`/`unmount` can never race with
/// `lookup` and leave a reclaimed `item_id` cached in `lookups`.
const RO_CACHE_MAX_ITEMS: usize = 65_536;
const RO_CACHE_MAX_DIRS: usize = 4_096;
/// Strict total byte budget for `RoMetaCache` (16 MiB).
pub(crate) const RO_CACHE_MAX_BYTES: usize = 16 * 1024 * 1024;
/// Maximum single cached entry size (2 MiB) so one giant directory or xattr cannot thrash the cache.
const RO_CACHE_MAX_ENTRY_BYTES: usize = 2 * 1024 * 1024;
/// Hard per-directory limits for `readdir` against unbounded guest memory consumption.
const MAX_READDIR_ENTRIES: usize = 262_144;
const MAX_READDIR_BYTES: usize = 32 * 1024 * 1024;

#[derive(Default)]
struct CachedDir {
    entries: Vec<DirEntry>,
    name_to_id: HashMap<Vec<u8>, u64>,
    approx_bytes: usize,
}

#[derive(Default)]
pub(crate) struct RoMetaCache {
    statfs: Option<StatFs>,
    attrs: HashMap<u64, Statx>,
    lookups: HashMap<(u64, Vec<u8>), FsResult<ItemAttr>>,
    dirs: HashMap<u64, CachedDir>,
    symlinks: HashMap<u64, Vec<u8>>,
    xattr_lists: HashMap<u64, Vec<Vec<u8>>>,
    xattrs: HashMap<(u64, Vec<u8>), FsResult<Vec<u8>>>,
    approx_bytes: usize,
}

impl RoMetaCache {
    fn clear(&mut self) {
        self.statfs = None;
        self.attrs.clear();
        self.lookups.clear();
        self.dirs.clear();
        self.symlinks.clear();
        self.xattr_lists.clear();
        self.xattrs.clear();
        self.approx_bytes = 0;
    }

    fn reserve(&mut self, bytes: usize) -> bool {
        if bytes > RO_CACHE_MAX_ENTRY_BYTES {
            return false;
        }
        if self.approx_bytes.saturating_add(bytes) > RO_CACHE_MAX_BYTES {
            self.clear();
        }
        self.approx_bytes = self.approx_bytes.saturating_add(bytes);
        true
    }

    #[cfg(test)]
    pub(crate) fn approx_bytes(&self) -> usize {
        self.approx_bytes
    }

    pub(crate) fn insert_attr(&mut self, item_id: u64, stat: Statx) {
        if self.attrs.contains_key(&item_id) {
            self.attrs.insert(item_id, stat);
            return;
        }
        if self.attrs.len() >= RO_CACHE_MAX_ITEMS {
            self.clear();
        }
        let cost = std::mem::size_of::<u64>() + std::mem::size_of::<Statx>() + 32;
        if self.reserve(cost) {
            self.attrs.insert(item_id, stat);
        }
    }

    pub(crate) fn insert_lookup(
        &mut self,
        dir_id: u64,
        name: Vec<u8>,
        outcome: FsResult<ItemAttr>,
    ) {
        let key = (dir_id, name);
        if self.lookups.contains_key(&key) {
            self.lookups.insert(key, outcome);
            return;
        }
        if self.lookups.len() >= RO_CACHE_MAX_ITEMS {
            self.clear();
        }
        let cost = key.1.len() + std::mem::size_of::<FsResult<ItemAttr>>() + 64;
        if self.reserve(cost) {
            self.lookups.insert(key, outcome);
        }
    }

    pub(crate) fn insert_dir(&mut self, dir_id: u64, entries: Vec<DirEntry>) {
        if let Some(prev) = self.dirs.remove(&dir_id) {
            self.approx_bytes = self.approx_bytes.saturating_sub(prev.approx_bytes);
        }
        if self.dirs.len() >= RO_CACHE_MAX_DIRS {
            self.clear();
        }
        let approx_bytes = entries
            .iter()
            .map(|e| e.name.len().saturating_mul(2) + std::mem::size_of::<DirEntry>() + 48)
            .sum::<usize>()
            .saturating_add(128);
        if !self.reserve(approx_bytes) {
            return;
        }
        let name_to_id = entries.iter().map(|e| (e.name.clone(), e.item_id)).collect();
        self.dirs.insert(dir_id, CachedDir { entries, name_to_id, approx_bytes });
    }

    fn insert_symlink(&mut self, item_id: u64, target: Vec<u8>) {
        if let Some(prev) = self.symlinks.remove(&item_id) {
            self.approx_bytes = self.approx_bytes.saturating_sub(prev.len().saturating_add(48));
        }
        if self.symlinks.len() >= RO_CACHE_MAX_ITEMS {
            self.clear();
        }
        let cost = target.len().saturating_add(48);
        if self.reserve(cost) {
            self.symlinks.insert(item_id, target);
        }
    }

    fn insert_xattr_list(&mut self, item_id: u64, list: Vec<Vec<u8>>) {
        if let Some(prev) = self.xattr_lists.remove(&item_id) {
            let prev_cost = prev.iter().map(|n| n.len().saturating_add(32)).sum::<usize>() + 48;
            self.approx_bytes = self.approx_bytes.saturating_sub(prev_cost);
        }
        if self.xattr_lists.len() >= RO_CACHE_MAX_ITEMS {
            self.clear();
        }
        let cost = list.iter().map(|n| n.len().saturating_add(32)).sum::<usize>() + 48;
        if self.reserve(cost) {
            self.xattr_lists.insert(item_id, list);
        }
    }

    fn insert_xattr(&mut self, item_id: u64, name: Vec<u8>, val: FsResult<Vec<u8>>) {
        let key = (item_id, name);
        if let Some(prev) = self.xattrs.remove(&key) {
            let prev_len = prev.as_ref().map_or(0, Vec::len);
            self.approx_bytes = self
                .approx_bytes
                .saturating_sub(key.1.len().saturating_add(prev_len).saturating_add(64));
        }
        if self.xattrs.len() >= RO_CACHE_MAX_ITEMS {
            self.clear();
        }
        let val_len = val.as_ref().map_or(0, Vec::len);
        let cost = key.1.len().saturating_add(val_len).saturating_add(64);
        if self.reserve(cost) {
            self.xattrs.insert(key, val);
        }
    }

    pub(crate) fn evict_item(&mut self, item_id: u64) {
        if self.attrs.remove(&item_id).is_some() {
            let cost = std::mem::size_of::<u64>() + std::mem::size_of::<Statx>() + 32;
            self.approx_bytes = self.approx_bytes.saturating_sub(cost);
        }
        if let Some(dir) = self.dirs.remove(&item_id) {
            self.approx_bytes = self.approx_bytes.saturating_sub(dir.approx_bytes);
        }
        if let Some(target) = self.symlinks.remove(&item_id) {
            self.approx_bytes = self.approx_bytes.saturating_sub(target.len().saturating_add(48));
        }
        if let Some(list) = self.xattr_lists.remove(&item_id) {
            let cost = list.iter().map(|n| n.len().saturating_add(32)).sum::<usize>() + 48;
            self.approx_bytes = self.approx_bytes.saturating_sub(cost);
        }
        let mut freed: usize = 0;
        self.xattrs.retain(|(id, name), val| {
            if *id == item_id {
                let vlen = val.as_ref().map_or(0, Vec::len);
                freed = freed.saturating_add(name.len().saturating_add(vlen).saturating_add(64));
                false
            } else {
                true
            }
        });
        self.lookups.retain(|(dir_id, name), res| {
            let drop_entry =
                *dir_id == item_id || matches!(res, Ok(attr) if attr.item_id == item_id);
            if drop_entry {
                freed = freed.saturating_add(
                    name.len()
                        .saturating_add(std::mem::size_of::<FsResult<ItemAttr>>())
                        .saturating_add(64),
                );
                false
            } else {
                true
            }
        });
        self.approx_bytes = self.approx_bytes.saturating_sub(freed);
    }
}

#[cfg(target_os = "macos")]
const HOST_ENOATTR: i32 = libc::ENOATTR;
#[cfg(not(target_os = "macos"))]
const HOST_ENOATTR: i32 = libc::ENODATA;

/// Resolves [`MountConfig::backend`] from explicit configuration or `kernel_path` magic bytes.
fn resolve_mount_backend(config: &MountConfig, backing: &dyn BlockBacking) -> Result<MountBackend> {
    match config.backend {
        MountBackend::W2cProcess => Ok(MountBackend::W2cProcess),
        MountBackend::W2cLib => Ok(MountBackend::W2cLib),
        MountBackend::Auto => {
            if config.kernel_path.as_os_str().is_empty() {
                if unkernel_host::w2c_lib::is_available() {
                    return Ok(MountBackend::W2cLib);
                }
                bail!("missing kernel_path (pass unkernel-fs-hardened binary or link w2c_lib)");
            }
            let native = is_native_w2c_binary(&config.kernel_path).with_context(|| {
                format!("probing kernel image {}", config.kernel_path.display())
            })?;
            ensure!(
                native,
                "kernel image {} is not a native wasm2c executable (V8 unkernel.wasm backend was removed)",
                config.kernel_path.display()
            );
            if backing.raw_file_fd().is_some() {
                Ok(MountBackend::W2cProcess)
            } else if unkernel_host::w2c_lib::is_available() {
                Ok(MountBackend::W2cLib)
            } else {
                Ok(MountBackend::W2cProcess)
            }
        }
    }
}

/// Live mounted volume bridging FSKit calls to `cladefs-lisafsd` inside an `unkernel` VM
/// (hardened `wasm2c` AOT subprocess, optional `libunkernel_w2c.a`, or Unix-socket proxy).
pub struct MountedVolume {
    vm: Option<MountedVm>,
    console: Option<Arc<ConsoleReadySignal>>,
    read_only: bool,
    ro_cache: Option<RwLock<RoMetaCache>>,
    state: Mutex<SessionState>,
}

impl MountedVolume {
    /// Boots an `unkernel` VM over `backing` and mounts the Linux filesystem inside it.
    pub fn mount_in_process(backing: Arc<dyn BlockBacking>, config: &MountConfig) -> Result<Self> {
        let read_only = config.read_only || backing.read_only();
        // Verify the backing is readable before booting the guest kernel so backing I/O or
        // sandbox errors surface directly instead of turning into opaque guest block I/O panics.
        let mut probe = [0u8; 4096];
        backing.read_at(0, &mut probe).context("probing initial 4 KiB block of backing device")?;
        let initrd = build_pid1_initrd(&config.lisafsd_path, &probe, read_only)?;

        let vsock_port = DEFAULT_VSOCK_PORT;
        let ready_needle = format!("cladefs-lisafsd: ready vsock:{vsock_port}");
        let console = ConsoleReadySignal::new(ready_needle);

        let ro_flag = if read_only { " --read-only" } else { "" };
        let grow_flag = if config.grow_fs && !read_only { " --grow" } else { "" };
        let owner = match backing.image_owner() {
            Some((uid, gid)) => format!(" --image-owner {uid}:{gid}"),
            None => String::new(),
        };
        let cmdline = format!(
            "console=hvc0 quiet rdinit=/init -- --init-dev /dev/wda{grow_flag} --root /mnt/cell --vsock {vsock_port}{ro_flag}{owner}"
        );

        let selected = resolve_mount_backend(config, backing.as_ref())?;
        let vm = match selected {
            MountBackend::W2cProcess | MountBackend::Auto => {
                let raw_fd = backing.raw_file_fd().ok_or_else(|| {
                    anyhow::anyhow!(
                        "wasm2c helper {} requires a seekable file-backed disk FD; use w2c_lib for callback/cell backings",
                        config.kernel_path.display()
                    )
                })?;
                let disk = W2cDiskSpec::dup_from(raw_fd, read_only)
                    .context("duplicating disk image FD for wasm2c helper")?;
                let mut w2c_cfg = W2cProcessConfig::new(config.kernel_path.clone());
                w2c_cfg.initrd = Some(initrd);
                w2c_cfg.cmdline = Some(cmdline);
                w2c_cfg.memory_mib = config.memory_mib.max(64);
                w2c_cfg.sandbox = config.sandbox;
                w2c_cfg.console_sink = Some(console.into_sink());
                w2c_cfg.disks.push(disk);
                MountedVm::W2cProcess(Arc::new(
                    W2cProcessVm::boot(w2c_cfg).context("booting hardened wasm2c unkernel")?,
                ))
            }
            MountBackend::W2cLib => {
                let disk = BackingBlockDisk { backing, read_only };
                let mut w2c_cfg = W2cLibConfig::new();
                w2c_cfg.initrd = Some(initrd);
                w2c_cfg.cmdline = Some(cmdline);
                w2c_cfg.memory_mib = config.memory_mib.max(64);
                w2c_cfg.console_sink = Some(console.into_sink());
                w2c_cfg.disks.push(Box::new(disk));
                MountedVm::W2cLib(Arc::new(
                    W2cLibVm::boot(w2c_cfg).context("booting in-process libunkernel_w2c")?,
                ))
            }
        };

        if let Err(err) = console.wait(&vm, BOOT_READY_TIMEOUT) {
            // Undo partial startup while preserving the original error.
            let _ = vm.stop();
            return Err(err);
        }

        let vsock = match vm.connect_vsock(vsock_port, CONNECT_TIMEOUT) {
            Ok(s) => s,
            Err(err) => {
                let tail = console.tail();
                // Undo partial startup while preserving the original error.
                let _ = vm.stop();
                return Err(err)
                    .with_context(|| format!("connecting vsock:{vsock_port}; console:\n{tail}"));
            }
        };

        Self::from_stream(
            ClientStream::Vsock(vsock),
            Some(vm),
            Some(console),
            read_only,
            config.enable_shm,
        )
    }

    /// Connects to an already-running LISAFS Unix socket proxy (split-process helper fallback).
    pub fn mount_unix_proxy(socket_path: &Path, read_only: bool) -> Result<Self> {
        let stream = UnixStream::connect(socket_path)
            .with_context(|| format!("connecting to LISAFS proxy {}", socket_path.display()))?;
        Self::from_stream(ClientStream::Unix(stream), None, None, read_only, false)
    }

    fn from_stream(
        stream: ClientStream,
        vm: Option<MountedVm>,
        console: Option<Arc<ConsoleReadySignal>>,
        read_only: bool,
        enable_shm: bool,
    ) -> Result<Self> {
        let mut client = LisafsClient::new(stream);
        let mount_resp = client.mount().map_err(|errno| {
            anyhow::anyhow!("LISAFS Mount failed: {}", std::io::Error::from_raw_os_error(errno))
        })?;
        if enable_shm && let Some(vm_ref) = &vm {
            // Fail hard rather than silently falling back when kwshm is explicitly requested
            // on a wasm2c backend that does not expose in-process shared guest memory.
            let _ = vm_ref.stop();
            anyhow::bail!(
                "cladefs_fskit: kwshm bulk transport is not supported on {} backend: {}",
                vm_ref.backend_name(),
                std::io::Error::from_raw_os_error(libc::ENOTSUP)
            );
        }
        let root_stat = mount_resp.root.stat;
        let root_ino = root_stat.ino;
        let mut items = HashMap::new();
        items.insert(
            FSKIT_ROOT_ID,
            ItemEntry {
                control_fd: mount_resp.root.control_fd,
                open_ro: None,
                open_rw: None,
                file_type: POSIX_S_IFDIR,
                stat: root_stat,
                has_xattrs: None,
                unlinked: false,
            },
        );

        let ro_cache = if read_only {
            let mut cache = RoMetaCache::default();
            cache.insert_attr(FSKIT_ROOT_ID, root_stat);
            Some(RwLock::new(cache))
        } else {
            None
        };

        Ok(Self {
            vm,
            console,
            read_only,
            ro_cache,
            state: Mutex::new(SessionState {
                client,
                root_ino,
                items,
                dirty_rw_items: HashSet::new(),
                pending_closes: Vec::new(),
                rw_statfs_cache: None,
                needs_syncfs: false,
                unmounted: false,
            }),
        })
    }

    pub fn read_only(&self) -> bool {
        self.read_only
    }

    /// Returns which backend is serving this mount (`"w2c-process"`, `"w2c-lib"`, or
    /// `"unix-proxy"`).
    pub fn backend_name(&self) -> &'static str {
        self.vm.as_ref().map_or("unix-proxy", MountedVm::backend_name)
    }

    /// Returns `true` when the mount's guest runs in an OS-level `--sandbox` helper process.
    pub fn is_sandboxed(&self) -> bool {
        self.vm.as_ref().is_some_and(MountedVm::is_sandboxed)
    }

    /// Returns `true` when the volume negotiated `/dev/kwshm` bulk slots with the guest.
    pub fn shm_enabled(&self) -> bool {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).client.has_shm()
    }

    pub fn console_tail(&self) -> String {
        self.console.as_ref().map_or_else(String::new, |c| c.tail())
    }

    pub fn statfs(&self) -> FsResult<StatFs> {
        if let Some(cache) = &self.ro_cache {
            if let Some(st) = cache.read().unwrap_or_else(|e| e.into_inner()).statfs {
                return Ok(st);
            }
        }
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((at, cached)) = st.rw_statfs_cache
            && at.elapsed() < RW_STATFS_CACHE_TTL
        {
            return Ok(cached);
        }
        let root_fd = st.control_fd(FSKIT_ROOT_ID)?;
        let res = st.client.fstat_fs(root_fd)?;
        if let Some(cache) = &self.ro_cache {
            cache.write().unwrap_or_else(|e| e.into_inner()).statfs = Some(res);
        } else {
            st.rw_statfs_cache = Some((Instant::now(), res));
        }
        Ok(res)
    }

    /// Returns the last-observed [`Statx`] cached on `item_id` (falling back to an RPC only if
    /// absent), avoiding extra `MID_FSTAT` round-trips for FSKit v3 inline result attributes.
    pub fn cached_stat(&self, item_id: u64) -> FsResult<Statx> {
        if let Some(cache) = &self.ro_cache {
            if let Some(&stat) = cache.read().unwrap_or_else(|e| e.into_inner()).attrs.get(&item_id)
            {
                return Ok(stat);
            }
        }
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if st.unmounted {
            return Err(libc::ENXIO);
        }
        if let Some(entry) = st.items.get(&item_id) {
            return Ok(entry.stat);
        }
        drop(st);
        self.getattr(item_id)
    }

    pub fn getattr(&self, item_id: u64) -> FsResult<Statx> {
        if let Some(cache) = &self.ro_cache {
            if let Some(&stat) = cache.read().unwrap_or_else(|e| e.into_inner()).attrs.get(&item_id)
            {
                return Ok(stat);
            }
        }
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let fd = st.control_fd(item_id)?;
        let stat = st.client.fstat(fd)?;
        if let Some(entry) = st.items.get_mut(&item_id) {
            entry.stat = stat;
        }
        if let Some(cache) = &self.ro_cache {
            cache.write().unwrap_or_else(|e| e.into_inner()).insert_attr(item_id, stat);
        }
        Ok(stat)
    }

    pub fn setattr(&self, item_id: u64, mut req: SetStatReq) -> FsResult<Statx> {
        if self.read_only {
            return Err(libc::EROFS);
        }
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let fd = st.control_fd(item_id)?;
        req.fd = fd;
        let resized = (req.mask & cladefs_lisafs_guest::wire::STATX_SIZE) != 0;
        st.client.set_stat(&req)?;
        st.needs_syncfs = true;
        if resized {
            st.rw_statfs_cache = None;
        }
        let stat = st.client.fstat(fd)?;
        if let Some(entry) = st.items.get_mut(&item_id) {
            entry.stat = stat;
        }
        Ok(stat)
    }

    pub fn lookup(&self, dir_id: u64, name: &[u8]) -> FsResult<ItemAttr> {
        if name == b"." {
            let stat = self.getattr(dir_id)?;
            return Ok(ItemAttr { item_id: dir_id, stat });
        }
        if let Some(cache) = &self.ro_cache {
            let r = cache.read().unwrap_or_else(|e| e.into_inner());
            if let Some(&hit) = r.lookups.get(&(dir_id, name.to_vec())) {
                return hit;
            }
            if let Some(dir) = r.dirs.get(&dir_id)
                && !dir.name_to_id.contains_key(name)
            {
                return Err(libc::ENOENT);
            }
        }
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let dir_fd = st.control_fd(dir_id)?;
        let res = st.client.walk(dir_fd, &[name]);
        let outcome = match res {
            Ok(w) if w.status == WALK_SUCCESS && !w.inodes.is_empty() => {
                let inode = w.inodes[0];
                let (item_id, dup_fd) = st.register_inode(inode.control_fd, &inode.stat, false);
                if let Some(dup) = dup_fd {
                    st.pending_closes.push(dup);
                    st.flush_pending_closes(false);
                }
                Ok(ItemAttr { item_id, stat: inode.stat })
            }
            Ok(_) => Err(libc::ENOENT),
            Err(errno) => Err(errno),
        };
        if let Some(cache) = &self.ro_cache
            && matches!(outcome, Ok(_) | Err(libc::ENOENT))
        {
            let mut w = cache.write().unwrap_or_else(|e| e.into_inner());
            w.insert_lookup(dir_id, name.to_vec(), outcome);
            if let Ok(attr) = outcome {
                w.insert_attr(attr.item_id, attr.stat);
            }
        }
        outcome
    }

    /// Stats a child of `dir_id` without registering or leaking any guest `control_fd`.
    /// Used by `enumerateDirectory` when FSKit asks for packed entry attributes.
    pub fn stat_child(&self, dir_id: u64, name: &[u8]) -> FsResult<ItemAttr> {
        if name == b"." {
            let stat = self.getattr(dir_id)?;
            return Ok(ItemAttr { item_id: dir_id, stat });
        }
        if let Some(cache) = &self.ro_cache {
            let r = cache.read().unwrap_or_else(|e| e.into_inner());
            if let Some(&hit) = r.lookups.get(&(dir_id, name.to_vec())) {
                return hit;
            }
            if let Some(dir) = r.dirs.get(&dir_id) {
                let Some(&item_id) = dir.name_to_id.get(name) else {
                    return Err(libc::ENOENT);
                };
                if let Some(&stat) = r.attrs.get(&item_id) {
                    return Ok(ItemAttr { item_id, stat });
                }
            }
        }
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let dir_fd = st.control_fd(dir_id)?;
        let outcome = match st.client.walk_stat(dir_fd, &[name]) {
            Ok(stats) if !stats.is_empty() => {
                let stat = stats[0];
                let item_id = ino_to_item_id(st.root_ino, stat.ino);
                Ok(ItemAttr { item_id, stat })
            }
            Ok(_) => Err(libc::ENOENT),
            Err(errno) => Err(errno),
        };
        if let Some(cache) = &self.ro_cache {
            match outcome {
                Ok(attr) => {
                    // Cache attributes only (not `lookups`, because `stat_child` did not open a
                    // guest `control_fd` in `st.items`).
                    cache
                        .write()
                        .unwrap_or_else(|e| e.into_inner())
                        .insert_attr(attr.item_id, attr.stat);
                }
                Err(libc::ENOENT) => {
                    cache.write().unwrap_or_else(|e| e.into_inner()).insert_lookup(
                        dir_id,
                        name.to_vec(),
                        Err(libc::ENOENT),
                    );
                }
                // The original operation already failed and supplies the error.
                Err(_) => {}
            }
        }
        outcome
    }

    pub fn create_file(
        &self,
        dir_id: u64,
        name: &[u8],
        mode: u16,
        uid: u32,
        gid: u32,
    ) -> FsResult<ItemAttr> {
        if self.read_only {
            return Err(libc::EROFS);
        }
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let dir_fd = st.control_fd(dir_id)?;
        let common = CreateCommon {
            dir_fd,
            uid: if uid == u32::MAX { NO_UID } else { uid },
            gid: if gid == u32::MAX { NO_GID } else { gid },
            mode: mode & 0o7777,
        };
        let (inode, open_fd) =
            st.client.open_create_at(common, LINUX_O_RDWR | LINUX_O_TRUNC, name)?;
        let (item_id, dup_fd) = st.register_inode(inode.control_fd, &inode.stat, true);
        if let Some(dup) = dup_fd {
            st.pending_closes.push(dup);
        }
        if let Some(entry) = st.items.get_mut(&item_id) {
            if let Some(prev) = entry.open_rw.replace(open_fd) {
                st.pending_closes.push(prev);
            }
            st.dirty_rw_items.insert(item_id);
        } else {
            st.pending_closes.push(open_fd);
        }
        st.flush_pending_closes(false);
        if let Some(dir) = st.items.get_mut(&dir_id) {
            touch_stat_times(&mut dir.stat);
        }
        st.needs_syncfs = true;
        Ok(ItemAttr { item_id, stat: inode.stat })
    }

    pub fn mkdir(
        &self,
        dir_id: u64,
        name: &[u8],
        mode: u16,
        uid: u32,
        gid: u32,
    ) -> FsResult<ItemAttr> {
        if self.read_only {
            return Err(libc::EROFS);
        }
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let dir_fd = st.control_fd(dir_id)?;
        let common = CreateCommon {
            dir_fd,
            uid: if uid == u32::MAX { NO_UID } else { uid },
            gid: if gid == u32::MAX { NO_GID } else { gid },
            mode: mode & 0o7777,
        };
        let inode = st.client.mkdir_at(common, name)?;
        let (item_id, dup_fd) = st.register_inode(inode.control_fd, &inode.stat, true);
        if let Some(dup) = dup_fd {
            st.pending_closes.push(dup);
            st.flush_pending_closes(false);
        }
        if let Some(dir) = st.items.get_mut(&dir_id) {
            dir.stat.nlink = dir.stat.nlink.saturating_add(1);
            touch_stat_times(&mut dir.stat);
        }
        st.needs_syncfs = true;
        Ok(ItemAttr { item_id, stat: inode.stat })
    }

    pub fn symlink(
        &self,
        dir_id: u64,
        name: &[u8],
        target: &[u8],
        uid: u32,
        gid: u32,
    ) -> FsResult<ItemAttr> {
        if self.read_only {
            return Err(libc::EROFS);
        }
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let dir_fd = st.control_fd(dir_id)?;
        let inode = st.client.symlink_at(
            dir_fd,
            if uid == u32::MAX { NO_UID } else { uid },
            if gid == u32::MAX { NO_GID } else { gid },
            name,
            target,
        )?;
        let (item_id, dup_fd) = st.register_inode(inode.control_fd, &inode.stat, true);
        if let Some(dup) = dup_fd {
            st.pending_closes.push(dup);
            st.flush_pending_closes(false);
        }
        if let Some(dir) = st.items.get_mut(&dir_id) {
            touch_stat_times(&mut dir.stat);
        }
        st.needs_syncfs = true;
        Ok(ItemAttr { item_id, stat: inode.stat })
    }

    pub fn readlink(&self, item_id: u64) -> FsResult<Vec<u8>> {
        if let Some(cache) = &self.ro_cache {
            if let Some(target) =
                cache.read().unwrap_or_else(|e| e.into_inner()).symlinks.get(&item_id)
            {
                return Ok(target.clone());
            }
        }
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let fd = st.control_fd(item_id)?;
        let target = st.client.read_link_at(fd)?;
        if let Some(cache) = &self.ro_cache {
            cache
                .write()
                .unwrap_or_else(|e| e.into_inner())
                .insert_symlink(item_id, target.clone());
        }
        Ok(target)
    }

    pub fn link(&self, dir_id: u64, target_id: u64, name: &[u8]) -> FsResult<ItemAttr> {
        if self.read_only {
            return Err(libc::EROFS);
        }
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let dir_fd = st.control_fd(dir_id)?;
        let target_fd = st.control_fd(target_id)?;
        let inode = st.client.link_at(dir_fd, target_fd, name)?;
        let (item_id, dup_fd) = st.register_inode(inode.control_fd, &inode.stat, false);
        if let Some(dup) = dup_fd {
            st.pending_closes.push(dup);
            st.flush_pending_closes(false);
        }
        if let Some(dir) = st.items.get_mut(&dir_id) {
            touch_stat_times(&mut dir.stat);
        }
        st.needs_syncfs = true;
        Ok(ItemAttr { item_id, stat: inode.stat })
    }

    pub fn unlink(&self, dir_id: u64, name: &[u8], is_dir: bool) -> FsResult<()> {
        self.unlink_item(dir_id, name, is_dir, None)
    }

    pub fn unlink_item(
        &self,
        dir_id: u64,
        name: &[u8],
        is_dir: bool,
        target_id: Option<u64>,
    ) -> FsResult<()> {
        if self.read_only {
            return Err(libc::EROFS);
        }
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let dir_fd = st.control_fd(dir_id)?;
        let flags = if is_dir { LINUX_AT_REMOVEDIR } else { 0 };
        st.client.unlink_at(dir_fd, name, flags)?;
        if let Some(dir) = st.items.get_mut(&dir_id) {
            if is_dir {
                dir.stat.nlink = dir.stat.nlink.saturating_sub(1);
            }
            touch_stat_times(&mut dir.stat);
        }
        if let Some(tid) = target_id
            && let Some(target) = st.items.get_mut(&tid)
        {
            if is_dir {
                target.stat.nlink = 0;
                target.unlinked = true;
            } else {
                target.stat.nlink = target.stat.nlink.saturating_sub(1);
                if target.stat.nlink == 0 {
                    target.unlinked = true;
                }
            }
            touch_stat_times(&mut target.stat);
        }
        st.rw_statfs_cache = None;
        st.needs_syncfs = true;
        Ok(())
    }

    pub fn rename(
        &self,
        old_dir_id: u64,
        old_name: &[u8],
        new_dir_id: u64,
        new_name: &[u8],
    ) -> FsResult<()> {
        self.rename_item(old_dir_id, old_name, new_dir_id, new_name, None, None)
    }

    pub fn rename_item(
        &self,
        old_dir_id: u64,
        old_name: &[u8],
        new_dir_id: u64,
        new_name: &[u8],
        moved_id: Option<u64>,
        over_id: Option<u64>,
    ) -> FsResult<()> {
        if self.read_only {
            return Err(libc::EROFS);
        }
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let old_dir = st.control_fd(old_dir_id)?;
        let new_dir = st.control_fd(new_dir_id)?;
        st.client.rename_at(old_dir, old_name, new_dir, new_name, 0)?;

        let moved_is_dir =
            moved_id.and_then(|id| st.items.get(&id)).is_some_and(|e| e.file_type == POSIX_S_IFDIR);
        let over_is_dir =
            over_id.and_then(|id| st.items.get(&id)).is_some_and(|e| e.file_type == POSIX_S_IFDIR);

        if let Some(dir) = st.items.get_mut(&old_dir_id) {
            if old_dir_id != new_dir_id && moved_is_dir {
                dir.stat.nlink = dir.stat.nlink.saturating_sub(1);
            } else if old_dir_id == new_dir_id && over_is_dir {
                dir.stat.nlink = dir.stat.nlink.saturating_sub(1);
            }
            touch_stat_times(&mut dir.stat);
        }
        if new_dir_id != old_dir_id
            && let Some(dir) = st.items.get_mut(&new_dir_id)
        {
            if moved_is_dir && !over_is_dir {
                dir.stat.nlink = dir.stat.nlink.saturating_add(1);
            }
            touch_stat_times(&mut dir.stat);
        }
        if let Some(mid) = moved_id
            && let Some(moved) = st.items.get_mut(&mid)
        {
            touch_stat_times(&mut moved.stat);
        }
        if let Some(oid) = over_id
            && let Some(over) = st.items.get_mut(&oid)
        {
            if over_is_dir {
                over.stat.nlink = 0;
                over.unlinked = true;
            } else {
                over.stat.nlink = over.stat.nlink.saturating_sub(1);
                if over.stat.nlink == 0 {
                    over.unlinked = true;
                }
            }
            touch_stat_times(&mut over.stat);
            st.rw_statfs_cache = None;
        }
        st.needs_syncfs = true;
        Ok(())
    }

    pub fn read(&self, item_id: u64, offset: u64, dst: &mut [u8]) -> FsResult<usize> {
        self.read_with_stat(item_id, offset, dst).map(|(n, _)| n)
    }

    /// Reads up to `dst.len()` bytes and returns the item's cached [`Statx`] without an extra
    /// `MID_FSTAT` RPC.
    pub fn read_with_stat(
        &self,
        item_id: u64,
        offset: u64,
        dst: &mut [u8],
    ) -> FsResult<(usize, Statx)> {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if dst.is_empty() {
            let stat = st.items.get(&item_id).ok_or(libc::ENOENT)?.stat;
            return Ok((0, stat));
        }
        let open_fd = st.ensure_open_fd(item_id, false)?;
        let n = st.client.pread(open_fd, offset, dst)?;
        let stat = st.items.get(&item_id).ok_or(libc::ENOENT)?.stat;
        Ok((n, stat))
    }

    pub fn write(&self, item_id: u64, offset: u64, src: &[u8]) -> FsResult<usize> {
        self.write_with_stat(item_id, offset, src).map(|(n, _)| n)
    }

    /// Writes `src` at `offset`, updates the item's cached `size`/`blocks` in memory, and returns
    /// `(written, updated_stat)` without an extra `MID_FSTAT` RPC.
    pub fn write_with_stat(
        &self,
        item_id: u64,
        offset: u64,
        src: &[u8],
    ) -> FsResult<(usize, Statx)> {
        if self.read_only {
            return Err(libc::EROFS);
        }
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if src.is_empty() {
            let stat = st.items.get(&item_id).ok_or(libc::ENOENT)?.stat;
            return Ok((0, stat));
        }
        let open_fd = st.ensure_open_fd(item_id, true)?;
        let written = st.client.pwrite(open_fd, offset, src)?;
        if written > 0 {
            st.dirty_rw_items.insert(item_id);
        }
        let mut grew = false;
        let stat = if let Some(entry) = st.items.get_mut(&item_id) {
            let end = offset.saturating_add(written as u64);
            if end > entry.stat.size {
                entry.stat.size = end;
                grew = true;
                let min_blocks = end.div_ceil(4096).saturating_mul(8);
                if min_blocks > entry.stat.blocks {
                    entry.stat.blocks = min_blocks;
                }
            }
            if written > 0 {
                touch_stat_times(&mut entry.stat);
            }
            entry.stat
        } else {
            return Err(libc::ENOENT);
        };
        if grew {
            st.rw_statfs_cache = None;
        }
        Ok((written, stat))
    }

    /// Reads all non-`.`/`..` entries of `dir_id`, assigning the same deterministic `ino`-based
    /// FSKit item ID as `lookup` and `stat_child`, bounded by [`MAX_READDIR_ENTRIES`] and
    /// [`MAX_READDIR_BYTES`].
    pub fn readdir(&self, dir_id: u64) -> FsResult<Vec<DirEntry>> {
        if let Some(cache) = &self.ro_cache {
            if let Some(dir) = cache.read().unwrap_or_else(|e| e.into_inner()).dirs.get(&dir_id) {
                return Ok(dir.entries.clone());
            }
        }
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let open_fd = st.ensure_open_fd(dir_id, false)?;
        let mut all: Vec<Dirent64> = Vec::new();
        let mut total_bytes: usize = 0;
        let mut first = true;
        loop {
            // Negative count resets directory cursor to 0 on the first batch.
            let req = if first { -65536 } else { 65536 };
            first = false;
            let batch = st.client.getdents64(open_fd, req)?;
            if batch.is_empty() {
                break;
            }
            for d in batch {
                if all.len() >= MAX_READDIR_ENTRIES {
                    return Err(libc::ENOMEM);
                }
                total_bytes = total_bytes
                    .saturating_add(d.name.len().saturating_add(std::mem::size_of::<Dirent64>()));
                if total_bytes > MAX_READDIR_BYTES {
                    return Err(libc::ENOMEM);
                }
                all.push(d);
            }
        }

        let root_ino = st.root_ino;
        let mut out = Vec::with_capacity(all.len());
        let mut cookie: u64 = 1;
        for d in all {
            if d.name == b"." || d.name == b".." {
                continue;
            }
            let item_id = ino_to_item_id(root_ino, d.ino);
            out.push(DirEntry { item_id, name: d.name, d_type: d.d_type, cookie });
            cookie = cookie.saturating_add(1);
        }
        if let Some(cache) = &self.ro_cache {
            cache.write().unwrap_or_else(|e| e.into_inner()).insert_dir(dir_id, out.clone());
        }
        Ok(out)
    }

    pub fn reclaim(&self, item_id: u64) {
        if item_id == FSKIT_ROOT_ID {
            return;
        }
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        // Evict from `ro_cache` while holding `self.state` so no concurrent `lookup` can
        // re-publish a reclaimed `item_id` into `ro_cache.lookups`.
        if let Some(cache) = &self.ro_cache {
            cache.write().unwrap_or_else(|e| e.into_inner()).evict_item(item_id);
        }
        let Some(entry) = st.items.remove(&item_id) else {
            return;
        };
        if st.dirty_rw_items.remove(&item_id) {
            // Reclaimed item still had unflushed writes in the guest page cache; ensure the next
            // `sync()` flushes them via `syncfs`.
            st.needs_syncfs = true;
        }
        let force_close = entry.unlinked || entry.stat.nlink == 0;
        st.pending_closes.push(entry.control_fd);
        if let Some(fd) = entry.open_ro {
            st.pending_closes.push(fd);
        }
        if let Some(fd) = entry.open_rw {
            st.pending_closes.push(fd);
        }
        st.flush_pending_closes(force_close);
        if force_close {
            st.rw_statfs_cache = None;
        }
    }

    pub fn getxattr(&self, item_id: u64, macos_name: &[u8]) -> FsResult<Vec<u8>> {
        if let Some(cache) = &self.ro_cache {
            let r = cache.read().unwrap_or_else(|e| e.into_inner());
            if let Some(hit) = r.xattrs.get(&(item_id, macos_name.to_vec())) {
                return hit.clone();
            }
            if let Some(list) = r.xattr_lists.get(&item_id)
                && !list.iter().any(|n| n.as_slice() == macos_name)
            {
                return Err(HOST_ENOATTR);
            }
        }
        let linux_name = to_linux_xattr_name(macos_name);
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if st.unmounted {
            return Err(libc::ENXIO);
        }
        if let Some(entry) = st.items.get(&item_id)
            && entry.has_xattrs == Some(false)
        {
            return Err(HOST_ENOATTR);
        }
        let fd = st.control_fd(item_id)?;
        let res = st.client.fget_xattr(fd, &linux_name, 0);
        if let Some(cache) = &self.ro_cache
            && (res.is_ok() || res == Err(HOST_ENOATTR) || res == Err(libc::ENOTSUP))
        {
            cache.write().unwrap_or_else(|e| e.into_inner()).insert_xattr(
                item_id,
                macos_name.to_vec(),
                res.clone(),
            );
        }
        res
    }

    pub fn setxattr(
        &self,
        item_id: u64,
        macos_name: &[u8],
        value: &[u8],
        linux_flags: u32,
    ) -> FsResult<()> {
        if self.read_only {
            return Err(libc::EROFS);
        }
        let linux_name = to_linux_xattr_name(macos_name);
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let fd = st.control_fd(item_id)?;
        st.client.fset_xattr(fd, &linux_name, value, linux_flags)?;
        if let Some(entry) = st.items.get_mut(&item_id) {
            entry.has_xattrs = Some(true);
        }
        st.needs_syncfs = true;
        Ok(())
    }

    pub fn removexattr(&self, item_id: u64, macos_name: &[u8]) -> FsResult<()> {
        if self.read_only {
            return Err(libc::EROFS);
        }
        let linux_name = to_linux_xattr_name(macos_name);
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let fd = st.control_fd(item_id)?;
        st.client.fremove_xattr(fd, &linux_name)?;
        if let Some(entry) = st.items.get_mut(&item_id) {
            entry.has_xattrs = None;
        }
        st.needs_syncfs = true;
        Ok(())
    }

    pub fn listxattr(&self, item_id: u64) -> FsResult<Vec<Vec<u8>>> {
        if let Some(cache) = &self.ro_cache {
            if let Some(list) =
                cache.read().unwrap_or_else(|e| e.into_inner()).xattr_lists.get(&item_id)
            {
                return Ok(list.clone());
            }
        }
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if st.unmounted {
            return Err(libc::ENXIO);
        }
        if let Some(entry) = st.items.get(&item_id)
            && entry.has_xattrs == Some(false)
        {
            return Ok(Vec::new());
        }
        let fd = st.control_fd(item_id)?;
        let raw = st.client.flist_xattr(fd, 0)?;
        let list: Vec<Vec<u8>> =
            raw.into_iter().filter_map(|n| from_linux_xattr_name(&n)).collect();
        if let Some(entry) = st.items.get_mut(&item_id) {
            entry.has_xattrs = Some(!list.is_empty());
        }
        if let Some(cache) = &self.ro_cache {
            cache
                .write()
                .unwrap_or_else(|e| e.into_inner())
                .insert_xattr_list(item_id, list.clone());
        }
        Ok(list)
    }

    /// Flushes dirty guest writes and metadata to the backing store.
    ///
    /// Tracks dirty items so repeated `synchronize` calls without intervening writes are O(1)
    /// no-ops, single/few-file write workloads (`fio --fsync=1`, WAL commits) flush only the
    /// dirty FDs, and multi-file or metadata flushes (`initdb`, checkpoints) issue one guest
    /// `syncfs(2)` instead of O(N^2) per-FD `fsync` loops.
    pub fn sync(&self) -> FsResult<()> {
        if self.read_only {
            return Ok(());
        }
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if st.unmounted {
            return Err(libc::ENXIO);
        }
        st.rw_statfs_cache = None;
        st.flush_pending_closes(true);
        if st.dirty_rw_items.is_empty() && !st.needs_syncfs {
            return Ok(());
        }
        const DIRECT_FSYNC_THRESHOLD: usize = 4;
        if !st.needs_syncfs && st.dirty_rw_items.len() <= DIRECT_FSYNC_THRESHOLD {
            let mut dirty_fds = Vec::with_capacity(st.dirty_rw_items.len());
            let mut all_open = true;
            for &id in &st.dirty_rw_items {
                if let Some(fd) = st.items.get(&id).and_then(|e| e.open_rw) {
                    dirty_fds.push(fd);
                } else {
                    all_open = false;
                    break;
                }
            }
            if all_open && !dirty_fds.is_empty() {
                st.client.fsync(&dirty_fds)?;
                st.dirty_rw_items.clear();
                return Ok(());
            }
        }
        st.client.internal_syncfs()?;
        st.dirty_rw_items.clear();
        st.needs_syncfs = false;
        Ok(())
    }

    /// Cleanly syncs, unmounts the guest filesystem via `MID_INTERNAL_SHUTDOWN`, and stops the
    /// in-process `UnkernelVm` committing all dirty pages to the backing store.
    pub fn unmount(&self) -> FsResult<()> {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(cache) = &self.ro_cache {
            cache.write().unwrap_or_else(|e| e.into_inner()).clear();
        }
        if st.unmounted {
            return Ok(());
        }
        st.unmounted = true;

        let mut all_fds = std::mem::take(&mut st.pending_closes);
        for entry in st.items.values() {
            if let Some(fd) = entry.open_ro {
                all_fds.push(fd);
            }
            if let Some(fd) = entry.open_rw {
                all_fds.push(fd);
            }
            all_fds.push(entry.control_fd);
        }
        st.items.clear();
        st.dirty_rw_items.clear();
        st.rw_statfs_cache = None;
        st.needs_syncfs = false;

        for chunk in all_fds.chunks(MAX_BATCH_FDS) {
            // Best-effort close before shutdown RPC.
            let _ = st.client.close(chunk);
        }
        let shutdown_res = if self.vm.is_some() { st.client.internal_shutdown() } else { Ok(()) };
        drop(st);

        if let Some(vm) = &self.vm {
            vm.stop().map_err(|err| {
                log::error!("cladefs_fskit: MountedVm::stop failed: {err:#}");
                libc::EIO
            })?;
        }
        shutdown_res
    }
}

impl Drop for MountedVolume {
    fn drop(&mut self) {
        // Ensure guest unmount + DAX commit runs even if caller dropped without calling `unmount`.
        let _ = self.unmount();
    }
}

/// Maps a macOS xattr name (e.g. `com.apple.FinderInfo`) into Linux's `user.*` namespace.
pub(crate) fn to_linux_xattr_name(macos_name: &[u8]) -> Vec<u8> {
    if macos_name.starts_with(LINUX_USER_XATTR_PREFIX) {
        macos_name.to_vec()
    } else {
        let mut out = Vec::with_capacity(LINUX_USER_XATTR_PREFIX.len() + macos_name.len());
        out.extend_from_slice(LINUX_USER_XATTR_PREFIX);
        out.extend_from_slice(macos_name);
        out
    }
}

/// Maps a Linux `user.*` xattr name back to a bare macOS xattr name (ignoring non-`user.` attrs).
pub(crate) fn from_linux_xattr_name(linux_name: &[u8]) -> Option<Vec<u8>> {
    linux_name.strip_prefix(LINUX_USER_XATTR_PREFIX).filter(|s| !s.is_empty()).map(|s| s.to_vec())
}

/// Helper for mapping Linux `mode & S_IFMT` to FSKit item type constants (`1=file, 2=dir, 3=symlink`).
pub fn mode_to_fskit_type(mode: u16) -> u32 {
    match mode & POSIX_S_IFMT {
        POSIX_S_IFREG => 1,
        POSIX_S_IFDIR => 2,
        POSIX_S_IFLNK => 3,
        _ => 0,
    }
}

#[cfg(test)]
mod sync_tests {
    use super::*;
    use cladefs_lisafs_guest::wire::{
        Cursor, ErrorResp, Inode, MID_CLOSE, MID_ERROR, MID_FGET_XATTR, MID_FLIST_XATTR,
        MID_FREMOVE_XATTR, MID_FSET_XATTR, MID_FSTAT, MID_FSTAT_FS, MID_FSYNC, MID_INTERNAL_SYNCFS,
        MID_LINK_AT, MID_MKDIR_AT, MID_MOUNT, MID_OPEN_AT, MID_OPEN_CREATE_AT, MID_PWRITE,
        MID_RENAME_AT, MID_SET_STAT, MID_SYMLINK_AT, MID_UNLINK_AT, MessageLimit, Mid, MountResp,
        SOCK_HEADER_LEN, SetStatResp, SockHeader, StatFs, Statx, Writer,
    };
    use std::collections::BTreeMap;
    use std::sync::atomic::{AtomicU32, Ordering};

    struct MockLog {
        rpcs: Mutex<Vec<(Mid, Vec<u8>)>>,
        fail_next_sync_errno: AtomicU32,
    }

    impl MockLog {
        fn take(&self) -> Vec<(Mid, Vec<u8>)> {
            std::mem::take(&mut *self.rpcs.lock().unwrap())
        }

        fn mids(&self) -> Vec<Mid> {
            self.take().into_iter().map(|(m, _)| m).collect()
        }
    }

    fn spawn_mock_volume() -> (MountedVolume, Arc<MockLog>, std::thread::JoinHandle<()>) {
        let (client_sock, mut server_sock) = UnixStream::pair().expect("socketpair");
        let log = Arc::new(MockLog {
            rpcs: Mutex::new(Vec::new()),
            fail_next_sync_errno: AtomicU32::new(0),
        });
        let log_srv = Arc::clone(&log);

        let handle = std::thread::spawn(move || {
            let mut next_fd: u64 = 10;
            let mut next_ino: u64 = 100;
            let mut fd_stats: HashMap<u64, Statx> = HashMap::new();
            let mut xattrs: HashMap<u64, BTreeMap<Vec<u8>, Vec<u8>>> = HashMap::new();
            let mut hdr_buf = [0u8; SOCK_HEADER_LEN];
            while server_sock.read_exact(&mut hdr_buf).is_ok() {
                let hdr = SockHeader::decode(&hdr_buf);
                let mut payload = vec![0u8; hdr.payload_len as usize];
                if !payload.is_empty() && server_sock.read_exact(&mut payload).is_err() {
                    break;
                }
                log_srv.rpcs.lock().unwrap().push((hdr.mid, payload.clone()));

                let mut w = Writer::with_capacity(256);
                let mut resp_mid = hdr.mid;
                match hdr.mid {
                    MID_MOUNT => {
                        let mut root_stat = Statx::default();
                        root_stat.ino = 1;
                        root_stat.mode = POSIX_S_IFDIR | 0o755;
                        root_stat.nlink = 2;
                        fd_stats.insert(1, root_stat);
                        MountResp {
                            root: Inode { control_fd: 1, stat: root_stat },
                            max_message_size: MessageLimit::DEFAULT,
                            supported_ms: vec![],
                        }
                        .encode(&mut w)
                        .unwrap();
                    }
                    MID_OPEN_CREATE_AT => {
                        let control_fd = next_fd;
                        next_fd += 1;
                        let open_fd = next_fd;
                        next_fd += 1;
                        let ino = next_ino;
                        next_ino += 1;
                        let mut stat = Statx::default();
                        stat.ino = ino;
                        stat.mode = POSIX_S_IFREG | 0o644;
                        stat.nlink = 1;
                        fd_stats.insert(control_fd, stat);
                        Inode { control_fd, stat }.encode(&mut w);
                        w.u64(open_fd);
                    }
                    MID_OPEN_AT => {
                        let open_fd = next_fd;
                        next_fd += 1;
                        w.u64(open_fd);
                    }
                    MID_MKDIR_AT => {
                        let control_fd = next_fd;
                        next_fd += 1;
                        let ino = next_ino;
                        next_ino += 1;
                        let mut stat = Statx::default();
                        stat.ino = ino;
                        stat.mode = POSIX_S_IFDIR | 0o755;
                        stat.nlink = 2;
                        fd_stats.insert(control_fd, stat);
                        Inode { control_fd, stat }.encode(&mut w);
                    }
                    MID_SYMLINK_AT => {
                        let control_fd = next_fd;
                        next_fd += 1;
                        let ino = next_ino;
                        next_ino += 1;
                        let mut stat = Statx::default();
                        stat.ino = ino;
                        stat.mode = POSIX_S_IFLNK | 0o777;
                        stat.nlink = 1;
                        fd_stats.insert(control_fd, stat);
                        Inode { control_fd, stat }.encode(&mut w);
                    }
                    MID_LINK_AT => {
                        let mut c = Cursor::new(&payload);
                        let _dir_fd = c.u64().unwrap();
                        let target_fd = c.u64().unwrap();
                        let control_fd = next_fd;
                        next_fd += 1;
                        let stat = fd_stats
                            .get_mut(&target_fd)
                            .map(|s| {
                                s.nlink = s.nlink.saturating_add(1);
                                *s
                            })
                            .unwrap_or_else(|| {
                                let mut s = Statx::default();
                                s.ino = next_ino;
                                next_ino += 1;
                                s.mode = POSIX_S_IFREG | 0o644;
                                s.nlink = 2;
                                s
                            });
                        fd_stats.insert(control_fd, stat);
                        Inode { control_fd, stat }.encode(&mut w);
                    }
                    MID_FSTAT => {
                        let mut c = Cursor::new(&payload);
                        let fd = c.u64().unwrap();
                        let stat = fd_stats.get(&fd).copied().unwrap_or_default();
                        stat.encode(&mut w);
                    }
                    MID_FSTAT_FS => {
                        let stfs = StatFs {
                            fs_type: 0xef53,
                            block_size: 4096,
                            blocks: 65536,
                            blocks_free: 32768,
                            blocks_available: 32768,
                            files: 16384,
                            files_free: 16000,
                            name_length: 255,
                        };
                        stfs.encode(&mut w);
                    }
                    MID_PWRITE => {
                        let mut c = Cursor::new(&payload);
                        let _off = c.u64().unwrap();
                        let _fd = c.u64().unwrap();
                        let count = c.u32().unwrap();
                        w.u64(u64::from(count));
                    }
                    MID_SET_STAT => {
                        SetStatResp { failure_mask: 0, failure_errno: 0 }.encode(&mut w);
                    }
                    MID_FSET_XATTR => {
                        let mut c = Cursor::new(&payload);
                        let fd = c.u64().unwrap();
                        let _flags = c.u32().unwrap();
                        let name = c.sized_bytes().unwrap().to_vec();
                        let val = c.sized_bytes().unwrap().to_vec();
                        let ino = fd_stats.get(&fd).map(|s| s.ino).unwrap_or(fd);
                        xattrs.entry(ino).or_default().insert(name, val);
                    }
                    MID_FREMOVE_XATTR => {
                        let mut c = Cursor::new(&payload);
                        let fd = c.u64().unwrap();
                        let name = c.sized_bytes().unwrap().to_vec();
                        let ino = fd_stats.get(&fd).map(|s| s.ino).unwrap_or(fd);
                        let removed = xattrs.get_mut(&ino).and_then(|m| m.remove(&name)).is_some();
                        if !removed {
                            resp_mid = MID_ERROR;
                            ErrorResp { errno: 61 /* Linux ENODATA */ }.encode(&mut w);
                        }
                    }
                    MID_FGET_XATTR => {
                        let mut c = Cursor::new(&payload);
                        let fd = c.u64().unwrap();
                        let _buf_size = c.u32().unwrap();
                        let name = c.sized_bytes().unwrap().to_vec();
                        let ino = fd_stats.get(&fd).map(|s| s.ino).unwrap_or(fd);
                        if let Some(val) = xattrs.get(&ino).and_then(|m| m.get(&name)) {
                            w.sized_bytes(val).unwrap();
                        } else {
                            resp_mid = MID_ERROR;
                            ErrorResp { errno: 61 /* Linux ENODATA */ }.encode(&mut w);
                        }
                    }
                    MID_FLIST_XATTR => {
                        let mut c = Cursor::new(&payload);
                        let fd = c.u64().unwrap();
                        let _buf_size = c.u64().unwrap();
                        let ino = fd_stats.get(&fd).map(|s| s.ino).unwrap_or(fd);
                        let names: Vec<&[u8]> = xattrs
                            .get(&ino)
                            .map(|m| m.keys().map(Vec::as_slice).collect())
                            .unwrap_or_default();
                        w.string_array(&names).unwrap();
                    }
                    MID_FSYNC | MID_INTERNAL_SYNCFS => {
                        let err = log_srv.fail_next_sync_errno.swap(0, Ordering::AcqRel);
                        if err != 0 {
                            resp_mid = MID_ERROR;
                            ErrorResp { errno: err }.encode(&mut w);
                        }
                    }
                    MID_CLOSE | MID_UNLINK_AT | MID_RENAME_AT => {}
                    other => panic!("unexpected mock LISAFS mid: {other}"),
                }

                let resp_hdr = SockHeader {
                    payload_len: u32::try_from(w.as_slice().len()).unwrap(),
                    mid: resp_mid,
                }
                .encode();
                if server_sock.write_all(&resp_hdr).is_err() {
                    break;
                }
                if !w.as_slice().is_empty() && server_sock.write_all(w.as_slice()).is_err() {
                    break;
                }
            }
        });

        let vol =
            MountedVolume::from_stream(ClientStream::Unix(client_sock), None, None, false, false)
                .expect("mount mock volume");
        log.take();
        (vol, log, handle)
    }

    #[test]
    fn sync_tracks_dirty_fds_syncfs_fallback_and_retries_after_error() {
        let (vol, log, handle) = spawn_mock_volume();

        // 1. Clean volume: sync() is a zero-RPC no-op.
        vol.sync().unwrap();
        assert!(log.take().is_empty(), "clean sync should issue no RPCs");

        // 2. Create 5 files (metadata mutations mark needs_syncfs) -> sync() uses MID_INTERNAL_SYNCFS.
        let mut ids = Vec::new();
        for i in 0..5u32 {
            let name = format!("f{i}.bin");
            let attr = vol.create_file(FSKIT_ROOT_ID, name.as_bytes(), 0o644, 0, 0).unwrap();
            ids.push(attr.item_id);
        }
        log.take();
        vol.sync().unwrap();
        assert_eq!(log.mids(), vec![MID_INTERNAL_SYNCFS]);

        // 3. Repeated sync without new writes is a no-op.
        vol.sync().unwrap();
        assert!(log.take().is_empty());

        // 4. Write to 2 files (<= threshold of 4, no metadata mutation): sync() uses direct MID_FSYNC.
        vol.write(ids[0], 0, b"hello").unwrap();
        vol.write(ids[1], 0, b"world").unwrap();
        log.take();
        vol.sync().unwrap();
        assert_eq!(log.mids(), vec![MID_FSYNC]);

        // 5. Failed direct MID_FSYNC preserves dirty_rw_items so a retry still flushes.
        vol.write(ids[0], 5, b"!").unwrap();
        log.take();
        log.fail_next_sync_errno.store(libc::EIO as u32, Ordering::Release);
        assert!(vol.sync().is_err());
        log.take();
        vol.sync().unwrap();
        assert_eq!(log.mids(), vec![MID_FSYNC]);

        // 6. Write to 5 files (> threshold of 4): sync() collapses to one MID_INTERNAL_SYNCFS.
        for &id in &ids {
            vol.write(id, 0, b"bulk").unwrap();
        }
        log.take();
        vol.sync().unwrap();
        assert_eq!(log.mids(), vec![MID_INTERNAL_SYNCFS]);

        // 7. Reclaiming a dirty linked item queues its closes and forces MID_INTERNAL_SYNCFS on sync().
        vol.write(ids[4], 0, b"before-reclaim").unwrap();
        vol.reclaim(ids[4]);
        log.take();
        // Inject EIO once to verify failed MID_INTERNAL_SYNCFS preserves needs_syncfs for retry.
        log.fail_next_sync_errno.store(libc::EIO as u32, Ordering::Release);
        assert!(vol.sync().is_err());
        assert_eq!(log.mids(), vec![MID_CLOSE, MID_INTERNAL_SYNCFS]);
        vol.sync().unwrap();
        assert_eq!(log.mids(), vec![MID_INTERNAL_SYNCFS]);

        // 8. Metadata mutators each mark needs_syncfs.
        vol.mkdir(FSKIT_ROOT_ID, b"dir", 0o755, 0, 0).unwrap();
        log.take();
        vol.sync().unwrap();
        assert_eq!(log.mids(), vec![MID_INTERNAL_SYNCFS]);

        vol.unlink(FSKIT_ROOT_ID, b"f0.bin", false).unwrap();
        log.take();
        vol.sync().unwrap();
        assert_eq!(log.mids(), vec![MID_INTERNAL_SYNCFS]);

        vol.rename(FSKIT_ROOT_ID, b"f1.bin", FSKIT_ROOT_ID, b"f1_renamed.bin").unwrap();
        log.take();
        vol.sync().unwrap();
        assert_eq!(log.mids(), vec![MID_INTERNAL_SYNCFS]);

        vol.symlink(FSKIT_ROOT_ID, b"sym", b"f1_renamed.bin", 0, 0).unwrap();
        log.take();
        vol.sync().unwrap();
        assert_eq!(log.mids(), vec![MID_INTERNAL_SYNCFS]);

        vol.link(FSKIT_ROOT_ID, ids[2], b"hardlink").unwrap();
        log.take();
        vol.sync().unwrap();
        // `link` queues the duplicate control_fd in `pending_closes`, flushed by `sync()`.
        assert_eq!(log.mids(), vec![MID_CLOSE, MID_INTERNAL_SYNCFS]);

        vol.setxattr(ids[2], b"com.example.k", b"v", 0).unwrap();
        log.take();
        vol.sync().unwrap();
        assert_eq!(log.mids(), vec![MID_INTERNAL_SYNCFS]);

        vol.removexattr(ids[2], b"com.example.k").unwrap();
        log.take();
        vol.sync().unwrap();
        assert_eq!(log.mids(), vec![MID_INTERNAL_SYNCFS]);

        vol.unmount().unwrap();
        drop(vol);
        handle.join().unwrap();
    }

    #[test]
    fn negative_xattr_cache_skips_probes_and_invalidates_correctly() {
        let (vol, log, handle) = spawn_mock_volume();
        let f = vol.create_file(FSKIT_ROOT_ID, b"xattr.txt", 0o644, 0, 0).unwrap();
        log.take();

        // Freshly created file has has_xattrs=Some(false): getxattr and listxattr skip RPCs.
        assert_eq!(vol.getxattr(f.item_id, b"com.apple.quarantine"), Err(HOST_ENOATTR));
        assert_eq!(vol.listxattr(f.item_id).unwrap(), Vec::<Vec<u8>>::new());
        assert!(log.take().is_empty(), "negative xattr cache should avoid guest RPCs");

        // Setting two xattrs invalidates the negative cache.
        vol.setxattr(f.item_id, b"com.example.a", b"alpha", 0).unwrap();
        vol.setxattr(f.item_id, b"com.example.b", b"beta", 0).unwrap();
        log.take();

        assert_eq!(vol.getxattr(f.item_id, b"com.example.a").unwrap(), b"alpha");
        assert_eq!(
            vol.listxattr(f.item_id).unwrap(),
            vec![b"com.example.a".to_vec(), b"com.example.b".to_vec()]
        );
        assert_eq!(log.mids(), vec![MID_FGET_XATTR, MID_FLIST_XATTR]);

        // Removing one xattr while another remains must NOT falsely set has_xattrs=Some(false).
        vol.removexattr(f.item_id, b"com.example.a").unwrap();
        log.take();
        assert_eq!(vol.getxattr(f.item_id, b"com.example.b").unwrap(), b"beta");
        assert_eq!(vol.listxattr(f.item_id).unwrap(), vec![b"com.example.b".to_vec()]);
        assert_eq!(log.mids(), vec![MID_FGET_XATTR, MID_FLIST_XATTR]);

        // Removing the last xattr + an empty listxattr re-arms the negative cache.
        vol.removexattr(f.item_id, b"com.example.b").unwrap();
        log.take();
        assert_eq!(vol.listxattr(f.item_id).unwrap(), Vec::<Vec<u8>>::new());
        assert_eq!(log.mids(), vec![MID_FLIST_XATTR]);

        assert_eq!(vol.getxattr(f.item_id, b"com.example.b"), Err(HOST_ENOATTR));
        assert_eq!(vol.listxattr(f.item_id).unwrap(), Vec::<Vec<u8>>::new());
        assert!(log.take().is_empty(), "empty listxattr should restore negative xattr cache");

        vol.unmount().unwrap();
        drop(vol);
        handle.join().unwrap();
    }

    #[test]
    fn reclaim_batches_linked_closes_but_flushes_unlinked_immediately() {
        let (vol, log, handle) = spawn_mock_volume();

        // Linked files stay batched on reclaim until PENDING_CLOSE_BATCH or sync/unmount.
        let linked = vol.create_file(FSKIT_ROOT_ID, b"linked.bin", 0o644, 0, 0).unwrap();
        log.take();
        vol.reclaim(linked.item_id);
        assert!(log.take().is_empty(), "linked reclaim should defer MID_CLOSE");

        // Unlinked file (nlink 1 -> 0) flushes MID_CLOSE immediately on reclaim so blocks free now.
        let big = vol.create_file(FSKIT_ROOT_ID, b"big.bin", 0o644, 0, 0).unwrap();
        vol.write(big.item_id, 0, b"ten gigabytes").unwrap();
        vol.unlink_item(FSKIT_ROOT_ID, b"big.bin", false, Some(big.item_id)).unwrap();
        assert_eq!(vol.cached_stat(big.item_id).unwrap().nlink, 0);
        log.take();
        vol.reclaim(big.item_id);
        assert_eq!(
            log.mids(),
            vec![MID_CLOSE],
            "unlinked reclaim must flush MID_CLOSE immediately"
        );

        // Multiply-linked file: first unlink decrements nlink 2 -> 1 (still linked -> stays batched);
        // second unlink decrements nlink 1 -> 0 (unlinked -> flushes MID_CLOSE immediately).
        let hl = vol.create_file(FSKIT_ROOT_ID, b"hl1", 0o644, 0, 0).unwrap();
        vol.link(FSKIT_ROOT_ID, hl.item_id, b"hl2").unwrap();
        assert_eq!(vol.cached_stat(hl.item_id).unwrap().nlink, 2);
        vol.unlink_item(FSKIT_ROOT_ID, b"hl1", false, Some(hl.item_id)).unwrap();
        assert_eq!(vol.cached_stat(hl.item_id).unwrap().nlink, 1);
        vol.unlink_item(FSKIT_ROOT_ID, b"hl2", false, Some(hl.item_id)).unwrap();
        assert_eq!(vol.cached_stat(hl.item_id).unwrap().nlink, 0);
        log.take();
        vol.reclaim(hl.item_id);
        assert_eq!(log.mids(), vec![MID_CLOSE]);

        // Rename over an existing file decrements over_id's nlink to 0 and flushes on reclaim.
        let src = vol.create_file(FSKIT_ROOT_ID, b"src", 0o644, 0, 0).unwrap();
        let dst = vol.create_file(FSKIT_ROOT_ID, b"dst", 0o644, 0, 0).unwrap();
        vol.rename_item(
            FSKIT_ROOT_ID,
            b"src",
            FSKIT_ROOT_ID,
            b"dst",
            Some(src.item_id),
            Some(dst.item_id),
        )
        .unwrap();
        assert_eq!(vol.cached_stat(dst.item_id).unwrap().nlink, 0);
        log.take();
        vol.reclaim(dst.item_id);
        assert_eq!(log.mids(), vec![MID_CLOSE]);

        vol.unmount().unwrap();
        drop(vol);
        handle.join().unwrap();
    }

    #[test]
    fn rw_statfs_cache_and_directory_nlink_updates() {
        let (vol, log, handle) = spawn_mock_volume();

        // Back-to-back statfs() within 250ms serves from cache with a single MID_FSTAT_FS.
        vol.statfs().unwrap();
        vol.statfs().unwrap();
        assert_eq!(log.mids(), vec![MID_FSTAT_FS]);

        // Extending write invalidates statfs cache.
        let f = vol.create_file(FSKIT_ROOT_ID, b"grow.bin", 0o644, 0, 0).unwrap();
        vol.write(f.item_id, 0, b"payload").unwrap();
        log.take();
        vol.statfs().unwrap();
        assert_eq!(log.mids(), vec![MID_FSTAT_FS]);

        // Unlink invalidates statfs cache.
        vol.unlink_item(FSKIT_ROOT_ID, b"grow.bin", false, Some(f.item_id)).unwrap();
        log.take();
        vol.statfs().unwrap();
        assert_eq!(log.mids(), vec![MID_FSTAT_FS]);

        // Cross-parent directory rename updates both parents' cached nlink for '..'.
        let d1 = vol.mkdir(FSKIT_ROOT_ID, b"d1", 0o755, 0, 0).unwrap();
        let d2 = vol.mkdir(FSKIT_ROOT_ID, b"d2", 0o755, 0, 0).unwrap();
        let sub = vol.mkdir(d1.item_id, b"sub", 0o755, 0, 0).unwrap();
        assert_eq!(vol.cached_stat(d1.item_id).unwrap().nlink, 3);
        assert_eq!(vol.cached_stat(d2.item_id).unwrap().nlink, 2);

        vol.rename_item(d1.item_id, b"sub", d2.item_id, b"sub", Some(sub.item_id), None).unwrap();
        assert_eq!(vol.cached_stat(d1.item_id).unwrap().nlink, 2);
        assert_eq!(vol.cached_stat(d2.item_id).unwrap().nlink, 3);

        // Moving sub back over an existing empty subdir keeps d1's nlink stable and zeros replaced subdir.
        let existing = vol.mkdir(d1.item_id, b"existing", 0o755, 0, 0).unwrap();
        assert_eq!(vol.cached_stat(d1.item_id).unwrap().nlink, 3);
        vol.rename_item(
            d2.item_id,
            b"sub",
            d1.item_id,
            b"existing",
            Some(sub.item_id),
            Some(existing.item_id),
        )
        .unwrap();
        assert_eq!(vol.cached_stat(d2.item_id).unwrap().nlink, 2);
        assert_eq!(vol.cached_stat(d1.item_id).unwrap().nlink, 3);
        assert_eq!(vol.cached_stat(existing.item_id).unwrap().nlink, 0);

        vol.unmount().unwrap();
        drop(vol);
        handle.join().unwrap();
    }
}
