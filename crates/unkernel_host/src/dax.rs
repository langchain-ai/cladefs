// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Host side of `kwdax` (`drivers/block/kwdax.c`) over V8 `memory64` linear memory.

pub mod dirty;

use crate::wasi::RamSlice;
use anyhow::{Result, bail, ensure};
use std::sync::{Arc, Mutex};
use v8_wasm::{Isolate, WasmMemory};

pub const IRQ_DAX: u32 = 15;
pub const DAX_F_RO: u32 = 1;
/// Advertises that `commit()` persists all dirty pages in one atomic COW root update, allowing
/// `kwdax_submit_bio` to coalesce `REQ_PREFLUSH | REQ_FUA` writes into a single commit (board 17008).
pub const DAX_F_ATOMIC_COMMIT: u32 = 1 << 1;
pub const DAX_DEFAULT_BASE: u64 = 4 * 1024 * 1024 * 1024; // 4 GiB
/// Maximum Wasm64 linear memory size supported by `arch/wasm` (`MAX_PHYSMEM_BITS = 40`), V8
/// (`!V8_ENABLE_SANDBOX` `kSpecMaxMemory64Pages = 16,777,216`), and `//gpl:unkernel-vmlinux-dax`
/// (board 17016).
pub const DAX_MAX_LINEAR_BYTES: u64 = 1u64 << 40; // 1 TiB
pub const DAX_SECTION_SIZE: u64 = 128 * 1024 * 1024; // 128 MiB
pub const DAX_SUBSECTION_SIZE: u64 = 2 * 1024 * 1024; // 2 MiB
pub const DAX_PAGE_SIZE: u64 = 4096;
pub const WASM_PAGE_SIZE: u64 = 65536;
const MAX_DEVS: usize = 16;
const COMMAND_LINE_SIZE: usize = 2048;

const EIO: i32 = 5;
const ENODEV: i32 = 19;
const EINVAL: i32 = 22;
const EROFS: i32 = 30;

pub const DAX_REQUIRED_IMPORTS: &[&str] = &[
    "wasm_driver_dax_info",
    "wasm_driver_dax_commit",
    "wasm_driver_dax_unmap",
    "wasm_driver_dax_reap",
    "wasm_driver_dax_changed",
];

/// Linear-memory layout handed to [`DaxDevice::attach_memory`].
#[derive(Clone, Copy, Debug)]
pub struct DaxMemoryLayout {
    pub ram_bytes: u64,
    pub ram_limit: u64,
    pub phys_base: u64,
    pub window_len: u64,
    pub total_bytes: u64,
}

/// Host backing device exposed to the guest as `/dev/kwdaxN`.
pub trait DaxDevice: Send {
    fn window_len(&self) -> u64;
    fn disk_size(&self) -> u64;
    fn page_size(&self) -> u32 {
        DAX_PAGE_SIZE as u32
    }
    fn phys_base(&self) -> Option<u64> {
        None
    }
    fn read_only(&self) -> bool {
        false
    }
    /// Whether `commit()` persists all dirty pages atomically in a single transaction, enabling
    /// `REQ_PREFLUSH | REQ_FUA` commit coalescing in guest `kwdax` (board 17008).
    fn atomic_commit(&self) -> bool {
        false
    }

    /// Optionally supply an externally `mmap`'d `memory64` [`WasmMemory`].
    fn create_memory(
        &mut self,
        _iso: &Isolate,
        _ram_bytes: u64,
        _total_bytes: u64,
        _shared: bool,
    ) -> Result<Option<WasmMemory>> {
        Ok(None)
    }

    /// Called once after the Wasm instance is created and before `_start` runs.
    fn attach_memory(&mut self, _mem: &WasmMemory, _layout: DaxMemoryLayout) -> Result<()> {
        Ok(())
    }

    /// Persist dirty writes in `[0, disk_size)` to durable storage.
    fn commit(&mut self, _mem: &WasmMemory, _disk_size: u64) -> Result<()> {
        Ok(())
    }

    /// Opportunistically reclaim clean private DAX pages between VM turns (off the `fsync` reply
    /// path) when a device enforces a private-memory cap (board 17007).
    fn maybe_reclaim(&mut self, _mem: &WasmMemory) -> Result<()> {
        Ok(())
    }

    /// Discard `[offset, offset + len)` in backing storage and zero/unmap the window.
    fn unmap(&mut self, _mem: &WasmMemory, _offset: u64, _len: u64) -> Result<()> {
        Ok(())
    }

    /// Detach instrumentation from `mem` and release resources.
    /// If `commit_dirty` is `true` and the device is writable, commits dirty pages first.
    fn detach_and_close(&mut self, _mem: &WasmMemory, _commit_dirty: bool) -> Result<()> {
        Ok(())
    }
}

/// Simple in-memory [`DaxDevice`] backed by the V8-allocated `memory64` window (for tests).
pub struct MemoryDaxDisk {
    window_len: u64,
    disk_size: u64,
    phys_base: Option<u64>,
    read_only: bool,
    initial: Option<Vec<u8>>,
    committed: Arc<Mutex<Vec<u8>>>,
    layout: Option<DaxMemoryLayout>,
}

impl MemoryDaxDisk {
    pub fn new(disk_size: u64, initial: Option<Vec<u8>>, read_only: bool) -> Self {
        let window_len = align_up(disk_size, DAX_SUBSECTION_SIZE).max(DAX_SECTION_SIZE);
        let init = initial.unwrap_or_else(|| vec![0u8; disk_size as usize]);
        let committed = Arc::new(Mutex::new(init.clone()));
        Self {
            window_len,
            disk_size,
            phys_base: None,
            read_only,
            initial: Some(init),
            committed,
            layout: None,
        }
    }

    pub fn committed_handle(&self) -> Arc<Mutex<Vec<u8>>> {
        Arc::clone(&self.committed)
    }
}

impl DaxDevice for MemoryDaxDisk {
    fn window_len(&self) -> u64 {
        self.window_len
    }

    fn disk_size(&self) -> u64 {
        self.disk_size
    }

    fn phys_base(&self) -> Option<u64> {
        self.phys_base
    }

    fn read_only(&self) -> bool {
        self.read_only
    }

    fn attach_memory(&mut self, mem: &WasmMemory, layout: DaxMemoryLayout) -> Result<()> {
        let span = mem.span();
        let end = layout
            .phys_base
            .checked_add(layout.window_len)
            .ok_or_else(|| anyhow::anyhow!("DAX window overflow"))? as usize;
        ensure!(
            !span.data.is_null() && end <= span.byte_length,
            "MemoryDaxDisk window [{:#x}, {:#x}) exceeds memory length {:#x}",
            layout.phys_base,
            end,
            span.byte_length
        );
        if let Some(init) = self.initial.take() {
            let copy_len = init.len().min(self.disk_size as usize);
            // SAFETY: `[phys_base..phys_base + copy_len]` is verified within `span.byte_length`.
            unsafe {
                std::ptr::copy_nonoverlapping(
                    init.as_ptr(),
                    span.data.add(layout.phys_base as usize),
                    copy_len,
                );
            }
        }
        self.layout = Some(layout);
        Ok(())
    }

    fn commit(&mut self, mem: &WasmMemory, disk_size: u64) -> Result<()> {
        if self.read_only {
            return Ok(());
        }
        let Some(layout) = self.layout else {
            return Ok(());
        };
        let span = mem.span();
        let len = disk_size.min(self.window_len) as usize;
        ensure!(
            !span.data.is_null() && (layout.phys_base as usize) + len <= span.byte_length,
            "MemoryDaxDisk commit out of bounds"
        );
        let mut out = vec![0u8; len];
        // SAFETY: Verified within `span.byte_length`.
        unsafe {
            std::ptr::copy_nonoverlapping(
                span.data.add(layout.phys_base as usize),
                out.as_mut_ptr(),
                len,
            );
        }
        *self.committed.lock().unwrap_or_else(|e| e.into_inner()) = out;
        Ok(())
    }

    fn unmap(&mut self, mem: &WasmMemory, offset: u64, len: u64) -> Result<()> {
        if self.read_only {
            bail!("read-only DAX device");
        }
        let Some(layout) = self.layout else {
            return Ok(());
        };
        let span = mem.span();
        let start = (layout.phys_base + offset) as usize;
        let len = len as usize;
        ensure!(
            !span.data.is_null() && start.checked_add(len).is_some_and(|e| e <= span.byte_length),
            "MemoryDaxDisk unmap out of bounds"
        );
        // SAFETY: Verified within `span.byte_length`.
        unsafe {
            std::ptr::write_bytes(span.data.add(start), 0, len);
        }
        Ok(())
    }

    fn detach_and_close(&mut self, mem: &WasmMemory, commit_dirty: bool) -> Result<()> {
        if commit_dirty && !self.read_only {
            self.commit(mem, self.disk_size)?;
        }
        self.layout = None;
        Ok(())
    }
}

struct DaxEntry {
    device: Box<dyn DaxDevice>,
    phys_base: u64,
    window_len: u64,
    page_size: u32,
    flags: u32,
    attached: bool,
}

pub struct DaxHost {
    entries: Vec<DaxEntry>,
    changed_mask: u32,
}

impl DaxHost {
    pub fn new(devices: Vec<Box<dyn DaxDevice>>) -> Result<Self> {
        ensure!(
            devices.len() <= MAX_DEVS,
            "dax: at most {MAX_DEVS} DAX devices supported (got {})",
            devices.len()
        );
        let mut entries = Vec::with_capacity(devices.len());
        let mut cursor = DAX_DEFAULT_BASE;
        let mut spans: Vec<(usize, u64, u64)> = Vec::new();

        for (i, dev) in devices.into_iter().enumerate() {
            let page_size = dev.page_size();
            ensure!(
                u64::from(page_size) >= DAX_PAGE_SIZE && page_size.is_power_of_two(),
                "dax: pageSize {page_size} must be a power of two >= {DAX_PAGE_SIZE}"
            );
            let window_len = dev.window_len();
            let disk_size = dev.disk_size();
            ensure!(
                window_len >= DAX_SUBSECTION_SIZE
                    && window_len.is_multiple_of(DAX_SUBSECTION_SIZE)
                    && window_len.is_multiple_of(u64::from(page_size)),
                "dax: windowLen {window_len} must be a multiple of 2 MiB and {page_size}"
            );
            ensure!(
                disk_size > 0
                    && disk_size <= window_len
                    && disk_size.is_multiple_of(u64::from(page_size)),
                "dax: diskSize {disk_size} must be in (0, {window_len}] and page-aligned"
            );
            let phys_base = dev.phys_base().unwrap_or(cursor);
            ensure!(
                phys_base >= DAX_DEFAULT_BASE && phys_base.is_multiple_of(DAX_SECTION_SIZE),
                "dax: physBase {phys_base:#x} must be 128 MiB aligned and >= 4 GiB"
            );
            let span_end = align_up(
                phys_base
                    .checked_add(window_len)
                    .ok_or_else(|| anyhow::anyhow!("dax: phys_base + window_len overflow"))?,
                DAX_SECTION_SIZE,
            );
            for &(prev_idx, start, end) in &spans {
                ensure!(
                    !(phys_base < end && span_end > start),
                    "dax: kwdax{i} [{phys_base:#x}, {span_end:#x}) overlaps kwdax{prev_idx} [{start:#x}, {end:#x})"
                );
            }
            spans.push((i, phys_base, span_end));
            let mut flags = if dev.read_only() { DAX_F_RO } else { 0 };
            if dev.atomic_commit() {
                flags |= DAX_F_ATOMIC_COMMIT;
            }
            entries.push(DaxEntry {
                device: dev,
                phys_base,
                window_len,
                page_size,
                flags,
                attached: false,
            });
            cursor = cursor.max(span_end);
        }

        Ok(Self { entries, changed_mask: 0 })
    }

    pub fn enabled(&self) -> bool {
        !self.entries.is_empty()
    }

    pub fn required_bytes(&self, ram_bytes: u64) -> Result<u64> {
        let mut end = ram_bytes;
        for e in &self.entries {
            ensure!(
                ram_bytes <= e.phys_base,
                "dax: guest RAM ({ram_bytes} bytes) overlaps DAX window at {:#x}",
                e.phys_base
            );
            let dev_end = e
                .phys_base
                .checked_add(e.window_len)
                .ok_or_else(|| anyhow::anyhow!("dax: window end overflow"))?;
            end = end.max(dev_end);
        }
        let total = align_up(end, WASM_PAGE_SIZE);
        ensure!(
            total <= DAX_MAX_LINEAR_BYTES,
            "dax: required linear memory ({total} bytes) exceeds 1 TiB ceiling ({DAX_MAX_LINEAR_BYTES} bytes)"
        );
        Ok(total)
    }

    pub fn create_memory(
        &mut self,
        iso: &Isolate,
        ram_bytes: u64,
        total_bytes: u64,
        shared: bool,
    ) -> Result<Option<WasmMemory>> {
        let mut created: Option<WasmMemory> = None;
        for e in &mut self.entries {
            if let Some(mem) = e.device.create_memory(iso, ram_bytes, total_bytes, shared)? {
                ensure!(created.is_none(), "dax: multiple devices cannot each supply a WasmMemory");
                created = Some(mem);
            }
        }
        Ok(created)
    }

    pub fn attach_all(&mut self, mem: &WasmMemory, ram_bytes: u64) -> Result<()> {
        if self.entries.is_empty() {
            return Ok(());
        }
        // Keep V8's fast-path `ram_limit` strictly bounded by `ram_bytes` (the mapped RW RAM
        // prefix), NOT `phys_base`, so any guest access into a `PROT_NONE` hole `[ram_bytes,
        // phys_base)` enters the DAX fault path and traps cleanly instead of SIGSEGVing the host.
        let min_phys_base = self.entries.iter().map(|e| e.phys_base).min().unwrap_or(ram_bytes);
        let ram_limit = ram_bytes.min(min_phys_base);
        let total_bytes =
            self.entries.iter().map(|e| e.phys_base + e.window_len).max().unwrap_or(ram_bytes);
        for e in &mut self.entries {
            let layout = DaxMemoryLayout {
                ram_bytes,
                ram_limit,
                phys_base: e.phys_base,
                window_len: e.window_len,
                total_bytes,
            };
            e.device.attach_memory(mem, layout)?;
            e.attached = true;
        }
        Ok(())
    }

    pub fn commit_all(&mut self, mem: &WasmMemory) -> Result<()> {
        for e in &mut self.entries {
            if e.attached && !e.device.read_only() {
                let sz = e.device.disk_size();
                e.device.commit(mem, sz)?;
            }
        }
        Ok(())
    }

    pub fn maybe_reclaim_all(&mut self, mem: &WasmMemory) -> Result<()> {
        for e in &mut self.entries {
            if e.attached && !e.device.read_only() {
                e.device.maybe_reclaim(mem)?;
            }
        }
        Ok(())
    }

    pub fn close_all(&mut self, mem: &WasmMemory, commit_dirty: bool) -> Result<()> {
        let mut first_err: Option<anyhow::Error> = None;
        for e in &mut self.entries {
            if !e.attached {
                continue;
            }
            e.attached = false;
            if let Err(err) = e.device.detach_and_close(mem, commit_dirty) {
                if first_err.is_none() {
                    first_err = Some(err);
                }
            }
        }
        match first_err {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }

    pub fn driver_info(&self, ram: &RamSlice, idx: u32, info_ptr: usize) -> i32 {
        let Some(e) = self.entries.get(idx as usize) else {
            return -ENODEV;
        };
        if ram.write_u64(info_ptr, e.phys_base).is_none()
            || ram.write_u64(info_ptr + 8, e.window_len).is_none()
            || ram.write_u64(info_ptr + 16, e.device.disk_size()).is_none()
            || ram.write_u32(info_ptr + 24, e.page_size).is_none()
            || ram.write_u32(info_ptr + 28, e.flags).is_none()
        {
            return -EINVAL;
        }
        0
    }

    pub fn driver_commit(&mut self, mem: &WasmMemory, idx: u32) -> i32 {
        let Some(e) = self.entries.get_mut(idx as usize) else {
            return -ENODEV;
        };
        if e.device.read_only() {
            return 0;
        }
        let sz = e.device.disk_size();
        match e.device.commit(mem, sz) {
            Ok(()) => 0,
            Err(err) => {
                log::error!("unkernel_host: kwdax{idx} commit failed: {err:#}");
                -EIO
            }
        }
    }

    pub fn driver_unmap(&mut self, mem: &WasmMemory, idx: u32, off: u64, len: u64) -> i32 {
        let Some(e) = self.entries.get_mut(idx as usize) else {
            return -ENODEV;
        };
        if e.device.read_only() {
            return -EROFS;
        }
        if len == 0 {
            return 0;
        }
        if !off.is_multiple_of(DAX_PAGE_SIZE) || !len.is_multiple_of(DAX_PAGE_SIZE) {
            return -EINVAL;
        }
        let Some(end) = off.checked_add(len) else {
            return -EINVAL;
        };
        if end > e.device.disk_size() {
            return -EINVAL;
        }
        match e.device.unmap(mem, off, len) {
            Ok(()) => 0,
            Err(err) => {
                log::error!("unkernel_host: kwdax{idx} unmap @{off}+{len} failed: {err:#}");
                -EIO
            }
        }
    }

    pub fn driver_reap(&mut self) -> i32 {
        // All in-process commits and unmaps complete synchronously.
        0
    }

    pub fn driver_changed(&mut self) -> i32 {
        let mask = self.changed_mask;
        self.changed_mask = 0;
        mask as i32
    }
}

pub fn align_up(n: u64, align: u64) -> u64 {
    let rem = n % align;
    if rem == 0 { n } else { n.saturating_add(align - rem) }
}

/// Prepends `mem=<K>K` to the kernel cmdline so Linux caps RAM below the DAX window.
pub fn apply_dax_mem_limit(cmdline: &str, ram_bytes: u64) -> Result<String> {
    let trimmed = cmdline.trim();
    for tok in trimmed.split_whitespace() {
        if tok == "--" {
            break;
        }
        ensure!(
            !tok.starts_with("mem="),
            "cmdline must not specify custom mem= alongside DAX (got {tok:?})"
        );
    }
    let prefix = format!("mem={}K", ram_bytes / 1024);
    let out = if trimmed.is_empty() { prefix } else { format!("{prefix} {trimmed}") };
    ensure!(
        out.len() < COMMAND_LINE_SIZE,
        "cmdline exceeds arch/wasm COMMAND_LINE_SIZE ({COMMAND_LINE_SIZE})"
    );
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct SizingStubDax {
        window_len: u64,
        disk_size: u64,
        phys_base: Option<u64>,
    }

    impl DaxDevice for SizingStubDax {
        fn window_len(&self) -> u64 {
            self.window_len
        }
        fn disk_size(&self) -> u64 {
            self.disk_size
        }
        fn phys_base(&self) -> Option<u64> {
            self.phys_base
        }
    }

    #[test]
    fn required_bytes_allows_512gib_window_and_rejects_above_1tib() {
        let ram = 256 * 1024 * 1024;
        // 512 GiB cell (cladefs_core::protocol::MAX_WINDOW) at 4 GiB base -> 516 GiB <= 1 TiB.
        let win_512g = 512u64 << 30;
        let host = DaxHost::new(vec![Box::new(SizingStubDax {
            window_len: win_512g,
            disk_size: win_512g,
            phys_base: Some(DAX_DEFAULT_BASE),
        })])
        .unwrap();
        assert_eq!(host.required_bytes(ram).unwrap(), DAX_DEFAULT_BASE + win_512g);

        // Exact 1 TiB ceiling (1020 GiB window at 4 GiB base) succeeds.
        let win_max = DAX_MAX_LINEAR_BYTES - DAX_DEFAULT_BASE;
        let host_max = DaxHost::new(vec![Box::new(SizingStubDax {
            window_len: win_max,
            disk_size: win_max,
            phys_base: Some(DAX_DEFAULT_BASE),
        })])
        .unwrap();
        assert_eq!(host_max.required_bytes(ram).unwrap(), DAX_MAX_LINEAR_BYTES);

        // Exceeding 1 TiB fails cleanly up front.
        let win_over = win_max + DAX_SUBSECTION_SIZE;
        let host_over = DaxHost::new(vec![Box::new(SizingStubDax {
            window_len: win_over,
            disk_size: win_over,
            phys_base: Some(DAX_DEFAULT_BASE),
        })])
        .unwrap();
        let err = host_over.required_bytes(ram).unwrap_err();
        assert!(err.to_string().contains("1 TiB"), "unexpected error: {err:#}");
    }
}
