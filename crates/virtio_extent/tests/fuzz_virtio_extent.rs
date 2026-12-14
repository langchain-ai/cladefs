// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Coverage-guided fuzz tests for `virtio_extent`:
//! - Frozen VM snapshot extent state (`persist::State::decode` / `encode` / `encode_bounded`),
//!   seeded from `formats/snapshot-extent-state`
//! - Untrusted VMM configuration JSON (`Config::validate`, `private_max`, `features`) and DAX
//!   window placement (`validate_window_placement`, `ConfigSpace::read`, `Bounds`)
//! - Virtio extent guest request framing and interpreter (`handle` with `Guest` dialect)

use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};
use std::time::Duration;

use cladefs::{
    Commit, Errno, ExtentId, ExtentInfo, VolatileSlice, VolatileSliceMut, WindowMapping,
    WriteBarriers,
};
use fuzz_engine::{FuzzConfig, InputCursor};
use virtio_extent::persist::{MAX_STATE_BYTES, Snapshot, State};
use virtio_extent::protocol::{
    Bounds, CommitArgs, ConfigSpace, DAX_WINDOW_ALIGNMENT, DirtyRun, ExtentIdLe, IoArgs, MapArgs,
    MapEntry, RequestHeader, ReserveArgs, ResizedArgs, Response, StatsArgs, UnmapArgs,
    VIRTIO_EXTENT_COMMIT_DIRTY, VIRTIO_EXTENT_COMMIT_ROOT, VIRTIO_EXTENT_FREE_MANY,
    VIRTIO_EXTENT_MAP_MANY, VIRTIO_EXTENT_MAP_PREFAULT, VIRTIO_EXTENT_MAP_ZEROS,
    VIRTIO_EXTENT_T_COMMIT, VIRTIO_EXTENT_T_FREE, VIRTIO_EXTENT_T_FREEZE, VIRTIO_EXTENT_T_INFO,
    VIRTIO_EXTENT_T_MAP, VIRTIO_EXTENT_T_PRIVATE, VIRTIO_EXTENT_T_READ, VIRTIO_EXTENT_T_RESERVE,
    VIRTIO_EXTENT_T_RESIZED, VIRTIO_EXTENT_T_ROOT, VIRTIO_EXTENT_T_STATS, VIRTIO_EXTENT_T_UNMAP,
    VIRTIO_EXTENT_T_WRITE, VIRTIO_EXTENT_VERSION, VIRTIO_EXTENT_WRITE_BARRIER,
    VIRTIO_EXTENT_WRITE_COMMIT, VIRTIO_EXTENT_WRITE_ROOT, check_acked, check_version, known_flags,
    ordered_only, write_barriers,
};
use virtio_extent::{
    Backend, Buffers, Config, Guest, GuestBackend, GuestNotices, handle, private_max,
    validate_window_placement,
};
use zerocopy::{FromZeros, IntoBytes};

#[global_allocator]
static ALLOCATOR: fuzz_engine::BoundedAlloc = fuzz_engine::BoundedAlloc;

fn poll_ready_once<F: Future>(fut: F) -> F::Output {
    fn clone(_: *const ()) -> RawWaker {
        RawWaker::new(std::ptr::null(), &VTABLE)
    }
    fn noop(_: *const ()) {}
    static VTABLE: RawWakerVTable = RawWakerVTable::new(clone, noop, noop, noop);
    // SAFETY: No-op vtable never dereferences the null data pointer.
    let waker = unsafe { Waker::from_raw(RawWaker::new(std::ptr::null(), &VTABLE)) };
    let mut cx = Context::from_waker(&waker);
    let mut fut = std::pin::pin!(fut);
    match Pin::as_mut(&mut fut).poll(&mut cx) {
        Poll::Ready(out) => out,
        Poll::Pending => panic!("mock virtio_extent backend future unexpectedly returned Pending"),
    }
}

#[derive(Default)]
struct MockNotices;

impl GuestNotices for MockNotices {
    fn set_frozen(&self, _frozen: bool) {}
    fn resize_answered(&self, _capacity: u64, _took: bool) {}
}

struct MockBackend {
    cow: bool,
    fail_err: Option<Errno>,
}

impl Backend for MockBackend {
    fn cell(&self) -> u64 {
        42
    }

    fn copies_on_write(&self) -> bool {
        self.cow
    }

    async fn read(
        &self,
        _extent: ExtentId,
        _offset: u64,
        buffers: &mut [VolatileSliceMut<'_>],
    ) -> Result<(), Errno> {
        if let Some(err) = self.fail_err {
            return Err(err);
        }
        let pattern = [0xA5u8; 256];
        for slice in buffers {
            let mut written = 0;
            let total = slice.len();
            while written < total {
                let take = (total - written).min(pattern.len());
                let n = slice.copy_from(&pattern[..take]);
                if n == 0 {
                    break;
                }
                written += n;
            }
        }
        Ok(())
    }

    async fn write(
        &self,
        _extent: ExtentId,
        _offset: u64,
        buffers: &[VolatileSlice<'_>],
        _barriers: WriteBarriers<'_>,
    ) -> Result<(), Errno> {
        if let Some(err) = self.fail_err {
            return Err(err);
        }
        let mut scratch = [0u8; 256];
        for slice in buffers {
            let take = slice.len().min(scratch.len());
            let _ = slice.copy_to(&mut scratch[..take]);
        }
        Ok(())
    }

    async fn free_many(&self, _extents: &[ExtentId]) -> Result<(), Errno> {
        self.fail_err.map_or(Ok(()), Err)
    }

    async fn map_many(&self, _mappings: &[WindowMapping], _warm: bool) -> Result<(), Errno> {
        self.fail_err.map_or(Ok(()), Err)
    }

    async fn unmap(&self, _window_offset: u64, _len: u64) -> Result<(), Errno> {
        self.fail_err.map_or(Ok(()), Err)
    }

    async fn commit(&self, _root: Option<&[u8]>, _commit: Commit) -> Result<(), Errno> {
        self.fail_err.map_or(Ok(()), Err)
    }

    async fn commit_dirty(
        &self,
        _runs: &[std::ops::Range<u64>],
        _commit: Commit,
    ) -> Result<(), Errno> {
        self.fail_err.map_or(Ok(()), Err)
    }

    async fn root(&self) -> Result<Vec<u8>, Errno> {
        if let Some(err) = self.fail_err {
            return Err(err);
        }
        Ok(b"mock-root".to_vec())
    }

    async fn info(&self) -> Result<ExtentInfo, Errno> {
        if let Some(err) = self.fail_err {
            return Err(err);
        }
        Ok(ExtentInfo {
            capacity: 64 << 20,
            used: 4 << 20,
            available: 60 << 20,
            next_sequence: 10,
            sequence_floor: 1,
        })
    }
}

impl GuestBackend for MockBackend {
    fn prefault(&self, _window_offset: u64, _len: u64) {}

    async fn make_private(&self, _window_offset: u64, _len: u64) -> Result<(), Errno> {
        self.fail_err.map_or(Ok(()), Err)
    }

    async fn answer_stats(&self, _ask: u64, _guest: Option<&str>) -> Result<(), Errno> {
        self.fail_err.map_or(Ok(()), Err)
    }

    async fn grant(&self, _ceiling: u64) -> Result<(), Errno> {
        self.fail_err.map_or(Ok(()), Err)
    }

    async fn resized(&self, _capacity: u64, _took: bool) -> Result<(), Errno> {
        self.fail_err.map_or(Ok(()), Err)
    }
}

#[test]
fn fuzz_snapshot_extent_state() {
    let cfg = FuzzConfig::new("virtio_extent::persist_state")
        .max_len(16 * 1024)
        .max_duration(Duration::from_secs(2))
        .seed_dir("formats/snapshot-extent-state")
        .dictionary(vec![
            2u32.to_le_bytes().to_vec(),
            3u32.to_le_bytes().to_vec(),
            0u32.to_le_bytes().to_vec(),
            u32::MAX.to_le_bytes().to_vec(),
        ]);

    let stats = fuzz_engine::run(cfg, |input| {
        if let Ok(state) = State::decode(input) {
            let reencoded = state.encode();
            let roundtrip = State::decode(&reencoded)
                .expect("decoded snapshot extent state must re-encode and decode cleanly");
            assert_eq!(roundtrip, state);

            let _ = state.encode_bounded(MAX_STATE_BYTES);
            let _ = state.encode_bounded(reencoded.len().saturating_sub(1) as u64);
            let _ = Snapshot::from(&state);

            let cfg = Config::from(&state.config);
            let _ = cfg.validate();
            let _ = cfg.features();
            if let Some(size) = cfg.dax_window_size {
                let _ = validate_window_placement(size, state.window_addr);
            }
        }
    });

    assert!(stats.executions > 0);
}

#[test]
fn fuzz_config_and_window_validation() {
    let sample_json = br#"{"id":"ext0","tag":"root","path_on_host":"/cell","capacity":67108864,"dax_window_size":67108864,"dax_private_max_bytes":4194304,"cladefsd_socket":"/run/cladefsd.sock","cache_type":"Writeback","stream":{"port":5000,"listener":"/tmp/v.sock_5000"},"disk":true}"#;
    let mut seed_a = vec![0u8; 64];
    seed_a[0..8].copy_from_slice(&DAX_WINDOW_ALIGNMENT.to_le_bytes());
    seed_a[8..16].copy_from_slice(&(1u64 << 30).to_le_bytes());
    seed_a.extend_from_slice(sample_json);

    let cfg = FuzzConfig::new("virtio_extent::config_window")
        .max_len(4096)
        .max_duration(Duration::from_secs(2))
        .seed_bytes(seed_a)
        .seed_bytes(sample_json.to_vec())
        .dictionary(vec![
            b"dax_window_size".to_vec(),
            b"dax_private_max_bytes".to_vec(),
            b"Writeback".to_vec(),
            b"Unsafe".to_vec(),
            b"stream".to_vec(),
            b"disk".to_vec(),
            DAX_WINDOW_ALIGNMENT.to_le_bytes().to_vec(),
            u64::MAX.to_le_bytes().to_vec(),
        ]);

    let stats = fuzz_engine::run(cfg, |input| {
        let mut c = InputCursor::new(input);
        let len = c.u64();
        let has_at = c.bool();
        let at = has_at.then(|| c.u64());
        let _ = validate_window_placement(len, at);
        let _ = private_max(len, at);

        let offered = c.u64();
        let acked = c.u64();
        let _ = check_acked(offered, acked);
        let proto = c.u32();
        let _ = check_version(proto);
        let req_type = c.u32();
        let req_flags = c.u32();
        let _ = known_flags(req_type);
        let _ = ordered_only(req_type, req_flags);
        let _ = write_barriers(req_flags);

        let mut cfg_space = ConfigSpace::new_zeroed();
        cfg_space.version = VIRTIO_EXTENT_VERSION.to_le();
        cfg_space.block_size = 4096u32.to_le();
        cfg_space.map_alignment = 4096u32.to_le();
        cfg_space.max_extent = (64u64 << 20).to_le();
        let read_off = c.u64();
        let read_len = c.usize_below(256);
        let mut out = vec![0u8; read_len];
        cfg_space.read(read_off, &mut out);

        let bounds = Bounds {
            block_size: c.u64(),
            max_extent: c.u64(),
            map_alignment: c.u64(),
            window: c.u64(),
        };
        let off = c.u64();
        let io_len = c.u64();
        let _ = bounds.io(off, io_len);
        let _ = bounds.mapped(off, io_len);
        let _ = bounds.window(off, io_len);

        let rest = c.take_rest();
        if let Ok(config) = serde_json::from_slice::<Config>(rest) {
            let _ = config.validate();
            let _ = config.features();
        }
    });

    assert!(stats.executions > 0);
}

fn build_req_seed(ctrl: [u8; 4], parts: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::from(ctrl);
    for p in parts {
        out.extend_from_slice(p);
    }
    out
}

#[test]
fn fuzz_virtio_extent_requests() {
    let mut seeds = Vec::new();

    // Seed each doc-4 virtio request type so SanCov immediately explores every opcode branch.
    let hdr = |t: u32, f: u32| RequestHeader { type_: t.to_le(), flags: f.to_le(), unique: 1 };
    seeds.push(build_req_seed(
        [0x03, 0x00, 0x00, 0x01],
        &[
            hdr(VIRTIO_EXTENT_T_READ, 0).as_bytes(),
            IoArgs {
                id: ExtentIdLe { cell: 1, sequence: 1 },
                offset: 0,
                len: 4096u32.to_le(),
                root_len: 0,
            }
            .as_bytes(),
        ],
    ));
    seeds.push(build_req_seed(
        [0x03, 0x00, 0x01, 0x01],
        &[
            hdr(
                VIRTIO_EXTENT_T_WRITE,
                VIRTIO_EXTENT_WRITE_BARRIER | VIRTIO_EXTENT_WRITE_COMMIT | VIRTIO_EXTENT_WRITE_ROOT,
            )
            .as_bytes(),
            IoArgs {
                id: ExtentIdLe { cell: 1, sequence: 2 },
                offset: 0,
                len: 4096u32.to_le(),
                root_len: 4u32.to_le(),
            }
            .as_bytes(),
            &[0x11u8; 64],
        ],
    ));
    seeds.push(build_req_seed(
        [0x01, 0x00, 0x00, 0x01],
        &[
            hdr(VIRTIO_EXTENT_T_FREE, VIRTIO_EXTENT_FREE_MANY).as_bytes(),
            ExtentIdLe { cell: 1, sequence: 3 }.as_bytes(),
            ExtentIdLe { cell: 1, sequence: 4 }.as_bytes(),
        ],
    ));
    seeds.push(build_req_seed(
        [0x03, 0x00, 0x00, 0x01],
        &[
            hdr(
                VIRTIO_EXTENT_T_MAP,
                VIRTIO_EXTENT_MAP_MANY | VIRTIO_EXTENT_MAP_PREFAULT | VIRTIO_EXTENT_MAP_ZEROS,
            )
            .as_bytes(),
            MapArgs {
                id: ExtentIdLe { cell: 1, sequence: 5 },
                offset: 0,
                len: 4096u64.to_le(),
                window_offset: 0,
            }
            .as_bytes(),
            MapEntry {
                map: MapArgs {
                    id: ExtentIdLe { cell: 1, sequence: 6 },
                    offset: 4096u64.to_le(),
                    len: 4096u64.to_le(),
                    window_offset: 4096u64.to_le(),
                },
                flags: VIRTIO_EXTENT_MAP_PREFAULT.to_le(),
                reserved: 0,
            }
            .as_bytes(),
        ],
    ));
    seeds.push(build_req_seed(
        [0x03, 0x00, 0x00, 0x01],
        &[
            hdr(VIRTIO_EXTENT_T_UNMAP, 0).as_bytes(),
            UnmapArgs { window_offset: 0, len: 4096u64.to_le() }.as_bytes(),
        ],
    ));
    seeds.push(build_req_seed(
        [0x03, 0x00, 0x00, 0x01],
        &[
            hdr(VIRTIO_EXTENT_T_COMMIT, VIRTIO_EXTENT_COMMIT_DIRTY).as_bytes(),
            CommitArgs { root_len: 0, reserved: 0 }.as_bytes(),
            DirtyRun { offset: 0, len: 4096u64.to_le() }.as_bytes(),
        ],
    ));
    seeds.push(build_req_seed(
        [0x03, 0x00, 0x00, 0x01],
        &[
            hdr(VIRTIO_EXTENT_T_COMMIT, VIRTIO_EXTENT_COMMIT_ROOT).as_bytes(),
            CommitArgs { root_len: 8u32.to_le(), reserved: 0 }.as_bytes(),
            b"rootdata",
        ],
    ));
    seeds
        .push(build_req_seed([0x03, 0x01, 0x00, 0x01], &[hdr(VIRTIO_EXTENT_T_ROOT, 0).as_bytes()]));
    seeds
        .push(build_req_seed([0x03, 0x00, 0x00, 0x01], &[hdr(VIRTIO_EXTENT_T_INFO, 0).as_bytes()]));
    seeds.push(build_req_seed(
        [0x03, 0x00, 0x00, 0x01],
        &[
            hdr(VIRTIO_EXTENT_T_PRIVATE, 0).as_bytes(),
            UnmapArgs { window_offset: 0, len: 4096u64.to_le() }.as_bytes(),
        ],
    ));
    seeds.push(build_req_seed(
        [0x03, 0x00, 0x00, 0x01],
        &[hdr(VIRTIO_EXTENT_T_FREEZE, 1).as_bytes()],
    ));
    seeds.push(build_req_seed(
        [0x03, 0x00, 0x00, 0x01],
        &[hdr(VIRTIO_EXTENT_T_STATS, 0).as_bytes(), StatsArgs { asked: 1 }.as_bytes(), b"k 1\n"],
    ));
    seeds.push(build_req_seed(
        [0x03, 0x00, 0x00, 0x01],
        &[
            hdr(VIRTIO_EXTENT_T_RESERVE, 0).as_bytes(),
            ReserveArgs { grant: 4096u64.to_le() }.as_bytes(),
        ],
    ));
    seeds.push(build_req_seed(
        [0x03, 0x00, 0x00, 0x01],
        &[
            hdr(VIRTIO_EXTENT_T_RESIZED, 1).as_bytes(),
            ResizedArgs { capacity: (64u64 << 20).to_le() }.as_bytes(),
        ],
    ));

    let cfg = FuzzConfig::new("virtio_extent::requests")
        .max_len(16 * 1024)
        .max_duration(Duration::from_secs(2))
        .seeds(seeds);

    let stats = fuzz_engine::run(cfg, |input| {
        let mut c = InputCursor::new(input);
        let flags_byte = c.u8();
        let cow = (flags_byte & 1) != 0;
        let ordered_only = (flags_byte & 2) != 0;
        let fail_err = if (flags_byte & 4) != 0 { Some(Errno::EIO) } else { None };
        let writable_mode = c.u8();
        let read_splits = usize::from(c.u8() % 4) + 1;
        let write_splits = usize::from(c.u8() % 3) + 1;
        let payload = c.take_rest();

        let mut readable_backing = payload.to_vec();
        let writable_len = match writable_mode {
            0 => 0,
            1 => 4,
            2 => size_of::<Response>(),
            3 => 64 + size_of::<Response>(),
            4 => 4096 + size_of::<Response>(),
            _ => (usize::from(writable_mode) * 64).min(8192) + size_of::<Response>(),
        };
        let mut writable_backing = vec![0u8; writable_len];

        let mut buffers = Buffers::new();
        // Split readable and writable backing into multiple scatter-gather segments.
        let mut pos = 0;
        let step = (readable_backing.len() / read_splits).max(1);
        while pos < readable_backing.len() {
            let end = (pos + step).min(readable_backing.len());
            // SAFETY: `readable_backing` stays alive and unmodified until `handle` completes.
            unsafe {
                buffers.push_readable(readable_backing.as_mut_ptr().add(pos), end - pos);
            }
            pos = end;
        }
        let mut wpos = 0;
        let wstep = (writable_backing.len() / write_splits).max(1);
        while wpos < writable_backing.len() {
            let end = (wpos + wstep).min(writable_backing.len());
            // SAFETY: `writable_backing` stays exclusively owned by `buffers` until `handle` ends.
            unsafe {
                buffers
                    .push_writable(writable_backing.as_mut_ptr().add(wpos), end - wpos)
                    .expect("bounded writable length fits in u32");
            }
            wpos = end;
        }

        let _ = buffers.header();
        let bounds = Bounds {
            block_size: 4096,
            max_extent: 64 << 20,
            map_alignment: 4096,
            window: 64 << 20,
        };
        let backend = MockBackend { cow, fail_err };
        let notices = MockNotices;
        let dialect = Guest { notices: &notices, ordered_only };
        let handled = poll_ready_once(handle(&backend, &dialect, bounds, buffers));
        if writable_len < size_of::<Response>() {
            assert_eq!(handled.len, 0);
            assert_eq!(handled.status, Err(Errno::EINVAL));
        } else {
            assert_eq!(handled.len as usize, writable_len);
        }
    });

    assert!(stats.executions > 0);
}
