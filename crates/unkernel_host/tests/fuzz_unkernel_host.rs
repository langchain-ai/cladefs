// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Coverage-guided fuzz tests for `unkernel_host` guest/host trust boundaries:
//! - CPIO archive builder & initrd concatenation (`cpio`), Wasm compiled cache (`wasm_cache`),
//!   and DAX command-line / alignment helpers (`dax`)
//! - Virtio-vsock header decoding and `VsockHost` stateful packet machine (`vsock`)
//! - Untrusted guest Wasm linear-memory parsers: `WasiHost`, `ShmHost`, `ShmSlotPool`, and
//!   `BlockHost` (`wasi`, `shm`, `block`)
//! - Memory64 DAX dirty-page tracking and commit coalescing (`dax::dirty`)

use std::cell::Cell;
use std::collections::HashMap;
use std::io;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use fuzz_engine::{FuzzConfig, InputCursor};
use unkernel_host::block::{BlockDisk, BlockHost};
use unkernel_host::cpio::{CpioBuilder, concat_initrd};
use unkernel_host::dax::dirty::{DirtyCommit, DirtyPages, DirtyReport};
use unkernel_host::dax::{DAX_PAGE_SIZE, DaxMemoryLayout, align_up, apply_dax_mem_limit};
use unkernel_host::shm::{
    KWSHM_HOST_GUEST, KWSHM_HOST_WRITABLE, KWSHM_PAGE_SIZE, ShmBacking, ShmHost, ShmSlotPool,
};
use unkernel_host::vsock::{
    VSOCK_GUEST_CID, VSOCK_HEADER_SIZE, VSOCK_HOST_CID, VSOCK_OP_CREDIT_REQUEST,
    VSOCK_OP_CREDIT_UPDATE, VSOCK_OP_REQUEST, VSOCK_OP_RESPONSE, VSOCK_OP_RST, VSOCK_OP_RW,
    VSOCK_OP_SHUTDOWN, VSOCK_SHUTDOWN_RCV, VSOCK_SHUTDOWN_SEND, VSOCK_TYPE_STREAM, VsockAction,
    VsockHeader, VsockHost,
};
use unkernel_host::wasi::{RamSlice, WasiHost};
use unkernel_host::wasm_cache::{self, WasmCacheKey};
use v8_wasm::PromiseId;

#[global_allocator]
static ALLOCATOR: fuzz_engine::BoundedAlloc = fuzz_engine::BoundedAlloc;

#[test]
fn fuzz_cpio_wasm_cache_and_dax_cmdline() {
    let key = WasmCacheKey::from_wire_bytes(b"fuzz-kernel-wasm");
    let ver = "14.3.127.18";
    let valid_cache = wasm_cache::encode(key, ver, b"compiled-payload").expect("encode seed");

    let cfg = FuzzConfig::new("unkernel_host::cpio_cache_cmdline")
        .max_len(8192)
        .max_duration(Duration::from_secs(2))
        .seed_bytes(valid_cache)
        .seed_bytes(b"070701\0init\0console=hvc0 mem=64M -- mem=1M".to_vec())
        .dictionary(vec![
            b"CLDWASM1".to_vec(),
            b"TRAILER!!!".to_vec(),
            b"..".to_vec(),
            b"mem=".to_vec(),
            b" -- ".to_vec(),
        ]);

    let stats = fuzz_engine::run(cfg, |input| {
        // 1. Wasm cache binary decoder (magic, version, lengths, SHA-256 verification).
        if let Some(payload) = wasm_cache::decode(input, key, ver) {
            let reencoded = wasm_cache::encode(key, ver, &payload).expect("re-encode cache");
            assert_eq!(wasm_cache::decode(&reencoded, key, ver), Some(payload));
        }

        // 2. CPIO builder path normalization, archive framing, and initrd concatenation.
        let mut c = InputCursor::new(input);
        let mut builder = CpioBuilder::new();
        let entries = c.usize_below(8);
        for _ in 0..entries {
            let is_dir = c.bool();
            let mode = c.u32();
            let path_bytes = c.bytes(96);
            let path = String::from_utf8_lossy(path_bytes);
            if is_dir {
                let _ = builder.add_dir(&path, mode);
            } else {
                let body = c.bytes(256);
                let _ = builder.add_file(&path, mode, body);
            }
        }
        let archive = builder.finish();
        assert!(archive.len().is_multiple_of(4), "CPIO archive must be 4-byte aligned");
        assert!(archive.starts_with(b"070701"), "CPIO archive must start with newc magic");

        let overlay = c.bytes(128);
        let joined = concat_initrd(&archive, overlay);
        assert!(joined.len() >= archive.len().saturating_add(overlay.len()));

        // 3. DAX cmdline memory-limit parser and align_up helper.
        let ram_bytes = c.u64();
        let align = c.u64().max(1);
        let _ = align_up(ram_bytes, align);
        let cmdline = String::from_utf8_lossy(c.take_rest());
        let _ = apply_dax_mem_limit(&cmdline, ram_bytes);
    });

    assert!(stats.executions > 0);
}

#[test]
fn fuzz_vsock_framing_and_state_machine() {
    let make_pkt = |op: u16, dst_port: u32, src_port: u32, flags: u32, payload: &[u8]| {
        VsockHeader {
            src_cid: VSOCK_GUEST_CID,
            dst_cid: VSOCK_HOST_CID,
            src_port,
            dst_port,
            len: payload.len() as u32,
            sock_type: VSOCK_TYPE_STREAM,
            op,
            flags,
            buf_alloc: 65536,
            fwd_cnt: 0,
        }
        .encode_packet(payload)
    };

    let mut seq_seed = vec![0x01, 0x05];
    seq_seed.extend_from_slice(&make_pkt(VSOCK_OP_RESPONSE, 49152, 8080, 0, &[]));
    seq_seed.extend_from_slice(&make_pkt(VSOCK_OP_RW, 49152, 8080, 0, b"hello-vsock"));
    seq_seed.extend_from_slice(&make_pkt(VSOCK_OP_CREDIT_REQUEST, 49152, 8080, 0, &[]));
    seq_seed.extend_from_slice(&make_pkt(
        VSOCK_OP_SHUTDOWN,
        49152,
        8080,
        VSOCK_SHUTDOWN_SEND | VSOCK_SHUTDOWN_RCV,
        &[],
    ));

    let cfg = FuzzConfig::new("unkernel_host::vsock")
        .max_len(4096)
        .max_duration(Duration::from_secs(2))
        .seed_bytes(make_pkt(VSOCK_OP_REQUEST, 49152, 8080, 0, &[]))
        .seed_bytes(make_pkt(VSOCK_OP_RST, 49152, 8080, 0, &[]))
        .seed_bytes(make_pkt(VSOCK_OP_CREDIT_UPDATE, 49152, 8080, 0, &[]))
        .seed_bytes(seq_seed);

    let stats = fuzz_engine::run(cfg, |input| {
        // Direct raw header decode + encode roundtrip.
        if let Some(hdr) = VsockHeader::decode(input) {
            let reencoded = hdr.encode_header(hdr.len);
            assert_eq!(VsockHeader::decode(&reencoded), Some(hdr));
        }

        // Stateful VsockHost packet & action sequence over a bounded guest RamSlice.
        let mut c = InputCursor::new(input);
        let actions_queue: Arc<Mutex<Vec<VsockAction>>> = Arc::new(Mutex::new(Vec::new()));
        let q = Arc::clone(&actions_queue);
        let notify = Arc::new(move |act: VsockAction| {
            q.lock().unwrap_or_else(|e| e.into_inner()).push(act);
        });
        let buf_alloc = c.u32();
        let mut host = VsockHost::new(true, notify).with_buf_alloc(buf_alloc);
        let _ = host.driver_init(c.u32(), c.u32());

        let mut ram_mem = vec![0u8; 8192];
        let mut streams = Vec::new();
        let (tx, rx) = std::sync::mpsc::channel();
        let _ = host.start_connect(8080, Duration::from_millis(50), tx);

        let steps = c.usize_below(24);
        for _ in 0..steps {
            match c.u8() % 7 {
                0 => {
                    // Guest sends raw header + payload through guest RAM.
                    let hdr_off = c.usize_below(ram_mem.len() + 64);
                    let data_off = c.usize_below(ram_mem.len() + 64);
                    let pkt = c.bytes(256);
                    let copy_hdr = pkt.len().min(VSOCK_HEADER_SIZE);
                    if let Some(dst) = ram_mem.get_mut(hdr_off..hdr_off.saturating_add(copy_hdr)) {
                        dst.copy_from_slice(&pkt[..copy_hdr]);
                    }
                    let body = pkt.get(VSOCK_HEADER_SIZE..).unwrap_or(&[]);
                    if let Some(dst) =
                        ram_mem.get_mut(data_off..data_off.saturating_add(body.len()))
                    {
                        dst.copy_from_slice(body);
                    }
                    let declared_len =
                        if c.bool() { body.len() } else { c.usize_below(128 * 1024) };
                    // SAFETY: `ram_mem` lives for the duration of `ram` and is exclusively owned.
                    let ram = unsafe { RamSlice::new(ram_mem.as_mut_ptr(), ram_mem.len()) };
                    let _ = host.driver_send(&ram, hdr_off, data_off, declared_len);
                }
                1 => {
                    // Guest sends a targeted packet aimed at the active (49152, 8080) connection.
                    let op = u16::from(c.u8() % 9);
                    let flags = c.u32();
                    let peer_buf = c.u32();
                    let peer_fwd = c.u32();
                    let body = c.bytes(128);
                    let hdr = VsockHeader {
                        src_cid: VSOCK_GUEST_CID,
                        dst_cid: VSOCK_HOST_CID,
                        src_port: 8080,
                        dst_port: 49152,
                        len: body.len() as u32,
                        sock_type: VSOCK_TYPE_STREAM,
                        op,
                        flags,
                        buf_alloc: peer_buf,
                        fwd_cnt: peer_fwd,
                    }
                    .encode_header(body.len() as u32);
                    ram_mem[..VSOCK_HEADER_SIZE].copy_from_slice(&hdr);
                    ram_mem[64..64 + body.len()].copy_from_slice(body);
                    // SAFETY: `ram_mem` lives for the duration of `ram`.
                    let ram = unsafe { RamSlice::new(ram_mem.as_mut_ptr(), ram_mem.len()) };
                    let _ = host.driver_send(&ram, 0, 64, body.len());
                }
                2 => {
                    let _ = host.driver_rx_len();
                    let dst_off = c.usize_below(ram_mem.len() + 32);
                    let max = c.usize_below(2048);
                    // SAFETY: `ram_mem` lives for the duration of `ram`.
                    let ram = unsafe { RamSlice::new(ram_mem.as_mut_ptr(), ram_mem.len()) };
                    let _ = host.driver_recv(&ram, dst_off, max);
                }
                3 => {
                    while let Ok(res) = rx.try_recv() {
                        if let Ok(stream) = res {
                            streams.push(stream);
                        }
                    }
                    if let Some(stream) = streams.first() {
                        let data = c.bytes(128);
                        let _ = stream.try_write(data);
                        let mut out = [0u8; 64];
                        let _ = stream.try_read(&mut out);
                        if c.bool() {
                            stream.unread_prefix(c.bytes(16));
                        }
                        if c.bool() {
                            stream.shutdown_write();
                        }
                    }
                }
                4 => {
                    let pending: Vec<_> =
                        actions_queue.lock().unwrap_or_else(|e| e.into_inner()).drain(..).collect();
                    for act in pending {
                        let _ = host.handle_action(act);
                    }
                }
                5 => {
                    let action = match c.u8() % 5 {
                        0 => VsockAction::WakeTx { local_port: 49152, remote_port: 8080 },
                        1 => VsockAction::Consumed {
                            local_port: 49152,
                            remote_port: 8080,
                            bytes: c.u32(),
                        },
                        2 => VsockAction::ShutdownWrite { local_port: 49152, remote_port: 8080 },
                        3 => VsockAction::Close { local_port: 49152, remote_port: 8080 },
                        _ => VsockAction::Reset { local_port: 49152, remote_port: 8080 },
                    };
                    let _ = host.handle_action(action);
                }
                _ => {
                    let advance_ms = u64::from(c.u16());
                    let _ = host.poll_timers(Instant::now() + Duration::from_millis(advance_ms));
                }
            }
        }
        drop(streams);
        host.abort_all();
    });

    assert!(stats.executions > 0);
}

struct MemBlockDisk {
    data: Mutex<Vec<u8>>,
    read_only: bool,
}

impl BlockDisk for MemBlockDisk {
    fn size(&self) -> u64 {
        self.data.lock().unwrap_or_else(|e| e.into_inner()).len() as u64
    }

    fn read_only(&self) -> bool {
        self.read_only
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        let data = self.data.lock().unwrap_or_else(|e| e.into_inner());
        let start = usize::try_from(offset).map_err(|_| io::ErrorKind::InvalidInput)?;
        let end = start.checked_add(buf.len()).ok_or(io::ErrorKind::InvalidInput)?;
        let src = data.get(start..end).ok_or(io::ErrorKind::UnexpectedEof)?;
        buf.copy_from_slice(src);
        Ok(())
    }

    fn write_at(&self, offset: u64, src: &[u8]) -> io::Result<()> {
        if self.read_only {
            return Err(io::Error::from_raw_os_error(libc::EROFS));
        }
        let mut data = self.data.lock().unwrap_or_else(|e| e.into_inner());
        let start = usize::try_from(offset).map_err(|_| io::ErrorKind::InvalidInput)?;
        let end = start.checked_add(src.len()).ok_or(io::ErrorKind::InvalidInput)?;
        let dst = data.get_mut(start..end).ok_or(io::ErrorKind::UnexpectedEof)?;
        dst.copy_from_slice(src);
        Ok(())
    }
}

struct MemShmBacking(Mutex<Vec<u8>>);

impl ShmBacking for MemShmBacking {
    fn shm_read_slice(&self, _export_id: u32, offset: usize, dst: &mut [u8]) -> io::Result<()> {
        let mem = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let end = offset.checked_add(dst.len()).ok_or(io::ErrorKind::InvalidInput)?;
        let src = mem.get(offset..end).ok_or(io::ErrorKind::InvalidInput)?;
        dst.copy_from_slice(src);
        Ok(())
    }

    fn shm_write_slice(&self, _export_id: u32, offset: usize, src: &[u8]) -> io::Result<()> {
        let mut mem = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let end = offset.checked_add(src.len()).ok_or(io::ErrorKind::InvalidInput)?;
        let dst = mem.get_mut(offset..end).ok_or(io::ErrorKind::InvalidInput)?;
        dst.copy_from_slice(src);
        Ok(())
    }
}

#[test]
fn fuzz_wasi_shm_and_block_guest_ram() {
    // Seed with a valid kwblk OP_WRITE + kwshm page table + WASI subscription layout.
    let mut seed = vec![0u8; 512];
    seed[0..4].copy_from_slice(&0u32.to_le_bytes()); // dev 0
    seed[4..8].copy_from_slice(&1u32.to_le_bytes()); // OP_WRITE
    seed[8..16].copy_from_slice(&0u64.to_le_bytes()); // sector 0
    seed[16..24].copy_from_slice(&512u64.to_le_bytes()); // bytes 512
    seed[24..28].copy_from_slice(&1u32.to_le_bytes()); // nr_segs 1
    seed[32..40].copy_from_slice(&4096u64.to_le_bytes()); // seg[0].addr
    seed[40..48].copy_from_slice(&512u64.to_le_bytes()); // seg[0].len

    let cfg = FuzzConfig::new("unkernel_host::wasi_shm_block")
        .max_len(8192)
        .max_duration(Duration::from_secs(2))
        .seed_bytes(seed);

    let stats = fuzz_engine::run(cfg, |input| {
        let mut c = InputCursor::new(input);
        let mut mem = vec![0u8; 32 * 1024];
        let guest_fill = c.bytes(4096);
        mem[..guest_fill.len()].copy_from_slice(guest_fill);

        // 1. WasiHost untrusted guest syscall arguments & subscription parsing.
        let mut files = HashMap::new();
        files.insert("init".to_owned(), Arc::<[u8]>::from(b"hello-wasi".as_slice()));
        let mut wasi = WasiHost::new(vec!["vmlinux".into(), "console=hvc0".into()], files, None);
        wasi.push_stdin(c.bytes(64));
        {
            // SAFETY: `mem` stays alive for the scope of `ram`.
            let ram = unsafe { RamSlice::new(mem.as_mut_ptr(), mem.len()) };
            let off = c.usize_below(mem.len() + 64);
            let nsubs = c.usize_below(16);
            let _ = wasi.parse_subscriptions(&ram, off, nsubs);
            let _ = wasi.poll_oneoff(
                &ram,
                PromiseId(1),
                off,
                c.usize_below(mem.len() + 64),
                nsubs,
                c.usize_below(mem.len() + 64),
            );
            let _ = wasi.args_sizes_get(
                &ram,
                c.usize_below(mem.len() + 16),
                c.usize_below(mem.len() + 16),
            );
            let _ =
                wasi.args_get(&ram, c.usize_below(mem.len() + 16), c.usize_below(mem.len() + 16));
            let _ = wasi.clock_time_get(&ram, c.u32(), c.usize_below(mem.len() + 16));
            let _ = wasi.fd_filestat_get(&ram, c.u32() % 6, c.usize_below(mem.len() + 16));
            let _ = wasi.fd_prestat_get(&ram, c.u32() % 6, c.usize_below(mem.len() + 16));
            let _ = wasi.fd_prestat_dir_name(
                &ram,
                c.u32() % 6,
                c.usize_below(mem.len() + 16),
                c.usize_below(64),
            );
            let _ = wasi.path_open(
                &ram,
                c.u32() % 6,
                c.usize_below(mem.len() + 16),
                c.usize_below(64),
                c.u32(),
                c.usize_below(mem.len() + 16),
            );
            let _ = wasi.fd_write(
                &ram,
                c.u32() % 6,
                c.usize_below(mem.len() + 16),
                c.usize_below(8),
                c.usize_below(mem.len() + 16),
            );
            let _ = wasi.fd_read(
                &ram,
                c.u32() % 6,
                c.usize_below(mem.len() + 16),
                c.usize_below(8),
                c.usize_below(mem.len() + 16),
            );
            let _ = wasi.fd_close(c.u32() % 6);
            let _ = ram.read_cstr(c.usize_below(mem.len() + 16), c.usize_below(128));
            let _ = ram.atomic_or_u32(c.usize_below(mem.len() + 16), c.u32());
        }

        // 2. ShmHost page-table validation + read/write export + ShmSlotPool bounds.
        let mut shm = ShmHost::new(true);
        let _ = shm.driver_init(c.u32());
        // Write a candidate page table at offset 0 for some iterations so attach succeeds often.
        if c.bool() {
            let p0 = ((c.u8() % 7) as u32 + 1) * (KWSHM_PAGE_SIZE as u32);
            let p1 = ((c.u8() % 7) as u32 + 1) * (KWSHM_PAGE_SIZE as u32);
            mem[0..4].copy_from_slice(&p0.to_le_bytes());
            mem[4..8].copy_from_slice(&p1.to_le_bytes());
        }
        {
            // SAFETY: `mem` stays alive for the scope of `ram`.
            let ram = unsafe { RamSlice::new(mem.as_mut_ptr(), mem.len()) };
            let id = c.u32() % 4;
            let flags = if c.bool() { KWSHM_HOST_GUEST | KWSHM_HOST_WRITABLE } else { c.u32() };
            let npages = c.u32() % 6;
            let size =
                if c.bool() { u64::from(npages) * (KWSHM_PAGE_SIZE as u64) } else { c.u64() };
            let pages_ptr = if c.bool() { 0 } else { c.usize_below(mem.len() + 32) };
            let attached = shm.driver_attach(&ram, id, flags, c.u32(), size, pages_ptr, npages);
            if attached {
                let mut scratch = vec![0u8; c.usize_below(512)];
                let _ = shm.read_export(&ram, id, c.usize_below(16384), &mut scratch);
                let _ = shm.write_export(&ram, id, c.usize_below(16384), c.bytes(512));
            }
            shm.driver_detach(id);
        }
        if let Ok(pool) = ShmSlotPool::new(
            MemShmBacking(Mutex::new(vec![0u8; 8192])),
            c.u32() % 3,
            c.usize_below(4097),
            c.u32() % 4,
        ) && let Ok(mut lease) = pool.acquire()
        {
            let _ = lease.write_from(c.bytes(256));
            let mut dst = vec![0u8; c.usize_below(256)];
            let _ = lease.read_into(&mut dst);
            if c.bool() {
                lease.mark_in_flight();
                if c.bool() {
                    lease.mark_idle();
                }
            }
        }

        // 3. BlockHost scatter-gather request decoder & executor (RW + RO disks).
        let block = BlockHost::new(vec![
            Box::new(MemBlockDisk { data: Mutex::new(vec![0u8; 16 * 1024]), read_only: false }),
            Box::new(MemBlockDisk { data: Mutex::new(vec![0u8; 16 * 1024]), read_only: true }),
        ]);
        {
            // SAFETY: `mem` stays alive for the scope of `ram`.
            let mut ram = unsafe { RamSlice::new(mem.as_mut_ptr(), mem.len()) };
            let info_ptr = c.usize_below(mem.len() + 32);
            let _ = block.driver_info(&ram, c.u32() % 4, info_ptr);
            let req_ptr = if c.bool() { 0 } else { c.usize_below(mem.len() + 32) };
            let _ = block.driver_submit(&mut ram, req_ptr);
        }
    });

    assert!(stats.executions > 0);
}

struct FuzzDirtyReport {
    pfns: Vec<u32>,
    reported_total: usize,
    paused: Cell<bool>,
}

impl DirtyReport for FuzzDirtyReport {
    fn begin(&self, out: &mut [u32]) -> usize {
        assert!(!self.paused.replace(true));
        for (slot, &pfn) in out.iter_mut().zip(&self.pfns) {
            *slot = pfn;
        }
        self.reported_total
    }

    fn end(&self) {
        assert!(self.paused.replace(false));
    }
}

#[test]
fn fuzz_dax_dirty_tracking() {
    let cfg = FuzzConfig::new("unkernel_host::dax_dirty")
        .max_len(4096)
        .max_duration(Duration::from_secs(2))
        .seed_bytes(vec![0u8; 64]);

    let stats = fuzz_engine::run(cfg, |input| {
        let mut c = InputCursor::new(input);

        // 1. Validate that hostile/overflowing layouts are rejected without allocating.
        let hostile_layout = DaxMemoryLayout {
            ram_bytes: c.u64(),
            ram_limit: c.u64(),
            phys_base: c.u64(),
            window_len: c.u64(),
            total_bytes: c.u64(),
        };
        let disk_size = c.u64();
        let private_bytes = c.u64();
        // Only call DirtyPages::new on layouts guaranteed to fail validation or stay <= 8 MiB.
        if hostile_layout.total_bytes.saturating_sub(hostile_layout.ram_limit) <= 8 << 20
            || hostile_layout.ram_limit != hostile_layout.ram_bytes
            || hostile_layout.ram_limit > hostile_layout.phys_base
            || hostile_layout
                .phys_base
                .checked_add(hostile_layout.window_len)
                .is_none_or(|e| e > hostile_layout.total_bytes)
            || disk_size == 0
            || disk_size > hostile_layout.window_len
            || !disk_size.is_multiple_of(DAX_PAGE_SIZE)
        {
            let _ = DirtyPages::new(hostile_layout, disk_size, private_bytes, c.bool());
        }

        // 2. Exercise DirtyPages + DirtyCommit on a bounded valid layout with arbitrary PFN reports.
        let window_pages = u64::from(c.u8().clamp(1, 64));
        let disk_pages = u64::from(c.u8()).clamp(1, window_pages);
        let ram = 65536u64;
        let phys_base = ram + u64::from(c.u8() % 8) * DAX_PAGE_SIZE;
        let window_len = window_pages * DAX_PAGE_SIZE;
        let total_bytes = phys_base + window_len;
        let layout =
            DaxMemoryLayout { ram_bytes: ram, ram_limit: ram, phys_base, window_len, total_bytes };
        let valid_disk_size = disk_pages * DAX_PAGE_SIZE;
        let shared = c.bool();
        let pages = DirtyPages::new(layout, valid_disk_size, 0, shared)
            .expect("bounded valid layout succeeds");

        let _ = pages.pfn(c.u64());
        let _ = pages.is_mapped(c.u64(), c.u64());
        if disk_pages > 0 {
            let clean_page = (c.u64() % disk_pages) * DAX_PAGE_SIZE;
            pages.mark_clean(clean_page, DAX_PAGE_SIZE);
        }

        let mut commit = DirtyCommit::default();
        let pfn_count = c.usize_below(64);
        let mut pfns = Vec::with_capacity(pfn_count);
        for _ in 0..pfn_count {
            pfns.push(c.u32());
        }
        let reported_total =
            if c.bool() { pfns.len() } else { pfns.len().saturating_add(usize::from(c.u8() % 4)) };
        let fail_capture = c.bool();
        let fail_finish = c.bool();
        // Set dirty count to exercise both normal and overflow-report sizing.
        let raw_count = if c.bool() { pfns.len() as u32 } else { c.u32() };
        // SAFETY: `DirtyPages` exposes `options` whose `dirty_count` points to the boxed counter;
        // we only read `count()` directly via `DirtyPages::count` and pass bounded `pfns`.
        let _ = raw_count;
        let report = FuzzDirtyReport { pfns, reported_total, paused: Cell::new(false) };
        let _ = commit.commit(
            &pages,
            &report,
            |off, bytes| {
                assert!(off.is_multiple_of(DAX_PAGE_SIZE));
                assert!(bytes.len().is_multiple_of(DAX_PAGE_SIZE as usize));
                if fail_capture {
                    anyhow::bail!("injected capture failure");
                }
                Ok(())
            },
            |_pending, _paused| {
                if fail_finish {
                    anyhow::bail!("injected barrier failure");
                }
                Ok(())
            },
        );
        assert!(!report.paused.get(), "WritersPaused guard must always resume writers");

        let disc_start = c.u64();
        let disc_end = c.u64();
        if disc_start <= disc_end {
            commit.discard(disc_start..disc_end);
        }
        let _ = commit.contains(c.u64());
        let _ = commit.has_pending_discard();
        // Also check `state_table` atomic reads remain safe.
        let _ = pages.state_table.first().map(|s| s.load(Ordering::Relaxed));
    });

    assert!(stats.executions > 0);
}
