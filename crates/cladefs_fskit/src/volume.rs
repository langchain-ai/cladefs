// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Mounted FSKit volume backed by an in-process V8 `unkernel` running `cladefs-lisafsd` over
//! `AF_VSOCK` (or an external Unix-socket LISAFS proxy for split-process helper mode).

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
use std::time::{Duration, Instant};
use unkernel_host::{BlockDisk, ConsoleSink, CpioBuilder, UnkernelVm, VmConfig, VsockStream};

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

    fn write_at(&self, offset: u64, data: &[u8]) -> std::io::Result<()> {
        if self.read_only() {
            return Err(std::io::Error::from_raw_os_error(libc::EROFS));
        }
        self.backing.write_at(offset, data)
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

/// Runtime configuration for booting an in-process `unkernel` volume.
#[derive(Clone, Debug)]
pub struct MountConfig {
    /// Path to `unkernel.wasm` (Linux 7.3 Wasm64 kernel).
    pub kernel_path: PathBuf,
    /// Static Linux PID 1 executable, or a private initramfs tree with that executable as `init`.
    pub lisafsd_path: PathBuf,
    /// Optional on-disk V8 compiled Wasm module cache file for ~90ms warm boots.
    pub wasm_cache_path: Option<PathBuf>,
    /// Guest RAM in MiB (default: 256).
    pub memory_mib: u64,
    /// Mount read-only.
    pub read_only: bool,
    /// Pass `--grow` alongside `--init-dev` so `cladefs-lisafsd` runs the mounted filesystem's
    /// online kernel grow ioctl (`XFS_IOC_FSGROWFSDATA`, `EXT4_IOC_RESIZE_FS`, or
    /// `BTRFS_IOC_RESIZE`) to expand a newly seeded filesystem to fill the full device capacity.
    /// Must stay `false` for normal mounts so existing user disk images are never grown unexpectedly.
    pub grow_fs: bool,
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

    fn wait(&self, vm: &UnkernelVm, timeout: Duration) -> Result<()> {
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

#[derive(Debug)]
struct ItemEntry {
    control_fd: Fdid,
    open_ro: Option<Fdid>,
    open_rw: Option<Fdid>,
    file_type: u16,
}

struct SessionState {
    client: LisafsClient<ClientStream>,
    root_ino: u64,
    items: HashMap<u64, ItemEntry>,
    dirty_rw_items: HashSet<u64>,
    needs_syncfs: bool,
    unmounted: bool,
}

impl SessionState {
    fn register_inode(&mut self, control_fd: Fdid, stat: &Statx) -> (u64, Option<Fdid>) {
        let id = ino_to_item_id(self.root_ino, stat.ino);
        if let Some(existing) = self.items.get(&id) {
            // Item already tracked (e.g., hardlink or repeated lookup); return existing ID and
            // tell the caller to close the duplicate control_fd.
            let dup = (existing.control_fd != control_fd).then_some(control_fd);
            return (id, dup);
        }
        let file_type = stat.mode & POSIX_S_IFMT;
        self.items.insert(id, ItemEntry { control_fd, open_ro: None, open_rw: None, file_type });
        (id, None)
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

/// Live mounted volume bridging FSKit calls to `cladefs-lisafsd` inside an in-process `UnkernelVm`
/// (or over a Unix-socket proxy).
pub struct MountedVolume {
    vm: Option<Arc<UnkernelVm>>,
    console: Option<Arc<ConsoleReadySignal>>,
    read_only: bool,
    ro_cache: Option<RwLock<RoMetaCache>>,
    state: Mutex<SessionState>,
}

impl MountedVolume {
    /// Boots an in-process V8 `unkernel` over `backing` and mounts the Linux filesystem inside it.
    pub fn mount_in_process(backing: Arc<dyn BlockBacking>, config: &MountConfig) -> Result<Self> {
        let read_only = config.read_only || backing.read_only();
        // Verify the backing is readable before booting the guest kernel so backing I/O or
        // sandbox errors surface directly instead of turning into opaque guest block I/O panics.
        let mut probe = [0u8; 4096];
        backing.read_at(0, &mut probe).context("probing initial 4 KiB block of backing device")?;
        let kernel_bytes = std::fs::read(&config.kernel_path)
            .with_context(|| format!("reading kernel {}", config.kernel_path.display()))?;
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

        let disk = BackingBlockDisk { backing, read_only };
        let mut vm_cfg = VmConfig::new(kernel_bytes);
        vm_cfg.initrd = Some(initrd);
        vm_cfg.cmdline = Some(cmdline);
        vm_cfg.memory_mib = config.memory_mib.max(64);
        vm_cfg.wasm_cache = config.wasm_cache_path.clone();
        vm_cfg.console_sink = Some(console.into_sink());
        vm_cfg.block.push(Box::new(disk));

        let vm = Arc::new(UnkernelVm::boot(vm_cfg).context("booting in-process unkernel")?);
        if let Err(err) = console.wait(&vm, BOOT_READY_TIMEOUT) {
            // Undo partial startup while preserving the original error.
            let _ = vm.stop(false);
            return Err(err);
        }

        let vsock = match vm.connect_vsock(vsock_port, CONNECT_TIMEOUT) {
            Ok(s) => s,
            Err(err) => {
                let tail = console.tail();
                // Undo partial startup while preserving the original error.
                let _ = vm.stop(false);
                return Err(err)
                    .with_context(|| format!("connecting vsock:{vsock_port}; console:\n{tail}"));
            }
        };

        Self::from_stream(ClientStream::Vsock(vsock), Some(vm), Some(console), read_only)
    }

    /// Connects to an already-running LISAFS Unix socket proxy (split-process helper fallback).
    pub fn mount_unix_proxy(socket_path: &Path, read_only: bool) -> Result<Self> {
        let stream = UnixStream::connect(socket_path)
            .with_context(|| format!("connecting to LISAFS proxy {}", socket_path.display()))?;
        Self::from_stream(ClientStream::Unix(stream), None, None, read_only)
    }

    fn from_stream(
        stream: ClientStream,
        vm: Option<Arc<UnkernelVm>>,
        console: Option<Arc<ConsoleReadySignal>>,
        read_only: bool,
    ) -> Result<Self> {
        let mut client = LisafsClient::new(stream);
        let mount_resp = client.mount().map_err(|errno| {
            anyhow::anyhow!("LISAFS Mount failed: {}", std::io::Error::from_raw_os_error(errno))
        })?;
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
                needs_syncfs: false,
                unmounted: false,
            }),
        })
    }

    pub fn read_only(&self) -> bool {
        self.read_only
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
        let root_fd = st.control_fd(FSKIT_ROOT_ID)?;
        let res = st.client.fstat_fs(root_fd)?;
        if let Some(cache) = &self.ro_cache {
            cache.write().unwrap_or_else(|e| e.into_inner()).statfs = Some(res);
        }
        Ok(res)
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
        st.client.set_stat(&req)?;
        st.needs_syncfs = true;
        st.client.fstat(fd)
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
                let (item_id, dup_fd) = st.register_inode(inode.control_fd, &inode.stat);
                if let Some(dup) = dup_fd {
                    // Intentionally ignore duplicate close error on already-tracked inode.
                    let _ = st.client.close(&[dup]);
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
        let (item_id, dup_fd) = st.register_inode(inode.control_fd, &inode.stat);
        if let Some(dup) = dup_fd {
            // Intentionally ignore duplicate control_fd cleanup.
            let _ = st.client.close(&[dup]);
        }
        if let Some(entry) = st.items.get_mut(&item_id) {
            if let Some(prev) = entry.open_rw.replace(open_fd) {
                // Release a spare handle without replacing the operation's result.
                let _ = st.client.close(&[prev]);
            }
            st.dirty_rw_items.insert(item_id);
        } else {
            // Release a spare handle without replacing the operation's result.
            let _ = st.client.close(&[open_fd]);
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
        let (item_id, dup_fd) = st.register_inode(inode.control_fd, &inode.stat);
        if let Some(dup) = dup_fd {
            // Release a spare handle without replacing the operation's result.
            let _ = st.client.close(&[dup]);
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
        let (item_id, dup_fd) = st.register_inode(inode.control_fd, &inode.stat);
        if let Some(dup) = dup_fd {
            // Release a spare handle without replacing the operation's result.
            let _ = st.client.close(&[dup]);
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
        let (item_id, dup_fd) = st.register_inode(inode.control_fd, &inode.stat);
        if let Some(dup) = dup_fd {
            // Release a spare handle without replacing the operation's result.
            let _ = st.client.close(&[dup]);
        }
        st.needs_syncfs = true;
        Ok(ItemAttr { item_id, stat: inode.stat })
    }

    pub fn unlink(&self, dir_id: u64, name: &[u8], is_dir: bool) -> FsResult<()> {
        if self.read_only {
            return Err(libc::EROFS);
        }
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let dir_fd = st.control_fd(dir_id)?;
        let flags = if is_dir { LINUX_AT_REMOVEDIR } else { 0 };
        st.client.unlink_at(dir_fd, name, flags)?;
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
        if self.read_only {
            return Err(libc::EROFS);
        }
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let old_dir = st.control_fd(old_dir_id)?;
        let new_dir = st.control_fd(new_dir_id)?;
        st.client.rename_at(old_dir, old_name, new_dir, new_name, 0)?;
        st.needs_syncfs = true;
        Ok(())
    }

    pub fn read(&self, item_id: u64, offset: u64, dst: &mut [u8]) -> FsResult<usize> {
        if dst.is_empty() {
            return Ok(0);
        }
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let open_fd = st.ensure_open_fd(item_id, false)?;
        st.client.pread(open_fd, offset, dst)
    }

    pub fn write(&self, item_id: u64, offset: u64, src: &[u8]) -> FsResult<usize> {
        if self.read_only {
            return Err(libc::EROFS);
        }
        if src.is_empty() {
            return Ok(0);
        }
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let open_fd = st.ensure_open_fd(item_id, true)?;
        let written = st.client.pwrite(open_fd, offset, src)?;
        if written > 0 {
            st.dirty_rw_items.insert(item_id);
        }
        Ok(written)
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
        let mut to_close = Vec::with_capacity(3);
        to_close.push(entry.control_fd);
        if let Some(fd) = entry.open_ro {
            to_close.push(fd);
        }
        if let Some(fd) = entry.open_rw {
            to_close.push(fd);
        }
        if !st.unmounted {
            // Best-effort guest FD release during kernel vnode reclaim.
            let _ = st.client.close(&to_close);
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
        let fd = st.control_fd(item_id)?;
        let raw = st.client.flist_xattr(fd, 0)?;
        let list: Vec<Vec<u8>> =
            raw.into_iter().filter_map(|n| from_linux_xattr_name(&n)).collect();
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

        let mut all_fds = Vec::new();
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
        st.needs_syncfs = false;

        for chunk in all_fds.chunks(MAX_BATCH_FDS) {
            // Best-effort close before shutdown RPC.
            let _ = st.client.close(chunk);
        }
        let shutdown_res = if self.vm.is_some() { st.client.internal_shutdown() } else { Ok(()) };
        drop(st);

        if let Some(vm) = &self.vm {
            vm.stop(!self.read_only).map_err(|err| {
                log::error!("cladefs_fskit: UnkernelVm::stop failed: {err:#}");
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
        Cursor, ErrorResp, Inode, MID_CLOSE, MID_ERROR, MID_FREMOVE_XATTR, MID_FSET_XATTR,
        MID_FSYNC, MID_INTERNAL_SYNCFS, MID_LINK_AT, MID_MKDIR_AT, MID_MOUNT, MID_OPEN_AT,
        MID_OPEN_CREATE_AT, MID_PWRITE, MID_RENAME_AT, MID_SET_STAT, MID_SYMLINK_AT, MID_UNLINK_AT,
        Mid, MountResp, SOCK_HEADER_LEN, SetStatResp, SockHeader, Statx, Writer,
    };
    use std::sync::atomic::{AtomicU32, Ordering};

    struct MockLog {
        rpcs: Mutex<Vec<(Mid, Vec<u8>)>>,
        fail_next_sync_errno: AtomicU32,
    }

    impl MockLog {
        fn take(&self) -> Vec<(Mid, Vec<u8>)> {
            std::mem::take(&mut *self.rpcs.lock().unwrap())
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
                        MountResp {
                            root: Inode { control_fd: 1, stat: root_stat },
                            max_message_size: 1024 * 1024,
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
                        Inode { control_fd, stat }.encode(&mut w);
                    }
                    MID_SYMLINK_AT | MID_LINK_AT => {
                        let control_fd = next_fd;
                        next_fd += 1;
                        let ino = next_ino;
                        next_ino += 1;
                        let mut stat = Statx::default();
                        stat.ino = ino;
                        stat.mode = if hdr.mid == MID_SYMLINK_AT {
                            POSIX_S_IFLNK | 0o777
                        } else {
                            POSIX_S_IFREG | 0o644
                        };
                        stat.nlink = 1;
                        Inode { control_fd, stat }.encode(&mut w);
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
                    MID_FSYNC | MID_INTERNAL_SYNCFS => {
                        let err = log_srv.fail_next_sync_errno.swap(0, Ordering::AcqRel);
                        if err != 0 {
                            resp_mid = MID_ERROR;
                            ErrorResp { errno: err }.encode(&mut w);
                        }
                    }
                    MID_CLOSE | MID_UNLINK_AT | MID_RENAME_AT | MID_FSET_XATTR
                    | MID_FREMOVE_XATTR => {}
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

        let vol = MountedVolume::from_stream(ClientStream::Unix(client_sock), None, None, false)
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
        let rpcs = log.take();
        assert_eq!(rpcs.len(), 1);
        assert_eq!(rpcs[0].0, MID_INTERNAL_SYNCFS);

        // 3. Repeated sync without new writes is a no-op.
        vol.sync().unwrap();
        assert!(log.take().is_empty());

        // 4. Write to 2 files (<= threshold of 4, no metadata mutation): sync() uses direct MID_FSYNC.
        vol.write(ids[0], 0, b"hello").unwrap();
        vol.write(ids[1], 0, b"world").unwrap();
        log.take();
        vol.sync().unwrap();
        let rpcs = log.take();
        assert_eq!(rpcs.len(), 1);
        assert_eq!(rpcs[0].0, MID_FSYNC);

        // 5. Failed direct MID_FSYNC preserves dirty_rw_items so a retry still flushes.
        vol.write(ids[0], 5, b"!").unwrap();
        log.take();
        log.fail_next_sync_errno.store(libc::EIO as u32, Ordering::Release);
        assert!(vol.sync().is_err());
        log.take();
        vol.sync().unwrap();
        let rpcs = log.take();
        assert_eq!(rpcs.len(), 1);
        assert_eq!(rpcs[0].0, MID_FSYNC);

        // 6. Write to 5 files (> threshold of 4): sync() collapses to one MID_INTERNAL_SYNCFS.
        for &id in &ids {
            vol.write(id, 0, b"bulk").unwrap();
        }
        log.take();
        vol.sync().unwrap();
        let rpcs = log.take();
        assert_eq!(rpcs.len(), 1);
        assert_eq!(rpcs[0].0, MID_INTERNAL_SYNCFS);

        // 7. Reclaiming a dirty item before sync() forces MID_INTERNAL_SYNCFS so data is not dropped.
        vol.write(ids[4], 0, b"before-reclaim").unwrap();
        vol.reclaim(ids[4]);
        log.take();
        // Inject EIO once to verify failed MID_INTERNAL_SYNCFS preserves needs_syncfs for retry.
        log.fail_next_sync_errno.store(libc::EIO as u32, Ordering::Release);
        assert!(vol.sync().is_err());
        log.take();
        vol.sync().unwrap();
        let rpcs = log.take();
        assert_eq!(rpcs.len(), 1);
        assert_eq!(rpcs[0].0, MID_INTERNAL_SYNCFS);

        // 8. Metadata mutators each mark needs_syncfs.
        vol.mkdir(FSKIT_ROOT_ID, b"dir", 0o755, 0, 0).unwrap();
        log.take();
        vol.sync().unwrap();
        assert_eq!(log.take().iter().map(|r| r.0).collect::<Vec<_>>(), vec![MID_INTERNAL_SYNCFS]);

        vol.unlink(FSKIT_ROOT_ID, b"f0.bin", false).unwrap();
        log.take();
        vol.sync().unwrap();
        assert_eq!(log.take().iter().map(|r| r.0).collect::<Vec<_>>(), vec![MID_INTERNAL_SYNCFS]);

        vol.rename(FSKIT_ROOT_ID, b"f1.bin", FSKIT_ROOT_ID, b"f1_renamed.bin").unwrap();
        log.take();
        vol.sync().unwrap();
        assert_eq!(log.take().iter().map(|r| r.0).collect::<Vec<_>>(), vec![MID_INTERNAL_SYNCFS]);

        vol.symlink(FSKIT_ROOT_ID, b"sym", b"f1_renamed.bin", 0, 0).unwrap();
        log.take();
        vol.sync().unwrap();
        assert_eq!(log.take().iter().map(|r| r.0).collect::<Vec<_>>(), vec![MID_INTERNAL_SYNCFS]);

        vol.link(FSKIT_ROOT_ID, ids[2], b"hardlink").unwrap();
        log.take();
        vol.sync().unwrap();
        assert_eq!(log.take().iter().map(|r| r.0).collect::<Vec<_>>(), vec![MID_INTERNAL_SYNCFS]);

        vol.setxattr(ids[2], b"com.example.k", b"v", 0).unwrap();
        log.take();
        vol.sync().unwrap();
        assert_eq!(log.take().iter().map(|r| r.0).collect::<Vec<_>>(), vec![MID_INTERNAL_SYNCFS]);

        vol.removexattr(ids[2], b"com.example.k").unwrap();
        log.take();
        vol.sync().unwrap();
        assert_eq!(log.take().iter().map(|r| r.0).collect::<Vec<_>>(), vec![MID_INTERNAL_SYNCFS]);

        vol.unmount().unwrap();
        drop(vol);
        handle.join().unwrap();
    }
}
