// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Coverage-guided fuzz tests for `cladefs_core`:
//! - Extent request interpreter (`extent_requests::handle`) across both `Process` and `Guest`
//!   dialects with multi-segment `Buffers`
//! - Canonical protocol validators (`protocol::*`, `extent_requests::protocol::*`) and boot
//!   read-evidence prediction/measurement (`evidence`)
//! - Frozen `ephemeral_host` record decoding (`ephemeral_host::decode`, seeded from
//!   `formats/ephemeral-host`) and `cell_dir::Marker::read` (seeded from `formats/cell-records`)

use std::future::Future;
use std::path::Path;
use std::pin::Pin;
use std::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};
use std::time::Duration;

use bucket_cell::evidence::Unit;
use cladefs_core::cell_dir::Marker;
use cladefs_core::ephemeral_host::{self, Entry};
use cladefs_core::evidence::fuzz_hooks::exercise_boot_and_measure;
use cladefs_core::extent_requests::protocol::{
    Bounds, CommitArgs, ConfigSpace, DirtyRun, EXTENT_RING_MAP_WARM, ExtentIdLe, IoArgs, MapArgs,
    MapEntry, RequestHeader, ReserveArgs, ResizedArgs, Response, StatsArgs, UnmapArgs,
    VIRTIO_EXTENT_COMMIT_DIRTY, VIRTIO_EXTENT_COMMIT_ROOT, VIRTIO_EXTENT_FREE_MANY,
    VIRTIO_EXTENT_MAP_MANY, VIRTIO_EXTENT_MAP_PREFAULT, VIRTIO_EXTENT_MAP_ZEROS,
    VIRTIO_EXTENT_T_COMMIT, VIRTIO_EXTENT_T_FREE, VIRTIO_EXTENT_T_FREEZE, VIRTIO_EXTENT_T_INFO,
    VIRTIO_EXTENT_T_MAP, VIRTIO_EXTENT_T_PRIVATE, VIRTIO_EXTENT_T_READ, VIRTIO_EXTENT_T_RESERVE,
    VIRTIO_EXTENT_T_RESIZED, VIRTIO_EXTENT_T_ROOT, VIRTIO_EXTENT_T_STATS, VIRTIO_EXTENT_T_UNMAP,
    VIRTIO_EXTENT_T_WRITE, VIRTIO_EXTENT_WRITE_BARRIER, VIRTIO_EXTENT_WRITE_COMMIT,
    VIRTIO_EXTENT_WRITE_ROOT, check_acked, check_version, known_flags, ordered_only,
    write_barriers,
};
use cladefs_core::extent_requests::{
    Backend, Buffers, Guest, GuestBackend, GuestNotices, Process, handle,
};
use cladefs_core::protocol::{
    check_extent_id, check_mapping, check_range_ends, check_range_within, check_root_len,
    check_stats_text, check_window_range, decode_commit_flags, decode_write_barriers,
};
use cladefs_core::{
    CellId, Commit, Errno, ExtentId, ExtentInfo, MappingContents, VolatileSlice, VolatileSliceMut,
    WindowMapping, WriteBarriers,
};
use fuzz_engine::{FuzzConfig, InputCursor};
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
        Poll::Pending => panic!("mock cladefs_core backend future unexpectedly returned Pending"),
    }
}

#[derive(Default)]
struct NoopNotices;

impl GuestNotices for NoopNotices {
    fn set_frozen(&self, _frozen: bool) {}
    fn resize_answered(&self, _capacity: u64, _took: bool) {}
}

struct StubBackend {
    cow: bool,
    err: Option<Errno>,
}

impl Backend for StubBackend {
    fn cell(&self) -> u64 {
        7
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
        if let Some(err) = self.err {
            return Err(err);
        }
        let pat = [0x5Au8; 128];
        for s in buffers {
            let mut pos = 0;
            while pos < s.len() {
                let take = (s.len() - pos).min(pat.len());
                let n = s.copy_from(&pat[..take]);
                if n == 0 {
                    break;
                }
                pos += n;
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
        if let Some(err) = self.err {
            return Err(err);
        }
        let mut scratch = [0u8; 128];
        for s in buffers {
            let take = s.len().min(scratch.len());
            let _ = s.copy_to(&mut scratch[..take]);
        }
        Ok(())
    }

    async fn free_many(&self, _extents: &[ExtentId]) -> Result<(), Errno> {
        self.err.map_or(Ok(()), Err)
    }

    async fn map_many(&self, _mappings: &[WindowMapping], _warm: bool) -> Result<(), Errno> {
        self.err.map_or(Ok(()), Err)
    }

    async fn unmap(&self, _window_offset: u64, _len: u64) -> Result<(), Errno> {
        self.err.map_or(Ok(()), Err)
    }

    async fn commit(&self, _root: Option<&[u8]>, _commit: Commit) -> Result<(), Errno> {
        self.err.map_or(Ok(()), Err)
    }

    async fn commit_dirty(
        &self,
        _runs: &[std::ops::Range<u64>],
        _commit: Commit,
    ) -> Result<(), Errno> {
        self.err.map_or(Ok(()), Err)
    }

    async fn root(&self) -> Result<Vec<u8>, Errno> {
        self.err.map_or_else(|| Ok(b"root-v1".to_vec()), Err)
    }

    async fn info(&self) -> Result<ExtentInfo, Errno> {
        self.err.map_or(
            Ok(ExtentInfo {
                capacity: 128 << 20,
                used: 8 << 20,
                available: 120 << 20,
                next_sequence: 9,
                sequence_floor: 1,
            }),
            Err,
        )
    }
}

impl GuestBackend for StubBackend {
    fn prefault(&self, _window_offset: u64, _len: u64) {}

    async fn make_private(&self, _window_offset: u64, _len: u64) -> Result<(), Errno> {
        self.err.map_or(Ok(()), Err)
    }

    async fn answer_stats(&self, _ask: u64, _guest: Option<&str>) -> Result<(), Errno> {
        self.err.map_or(Ok(()), Err)
    }

    async fn grant(&self, _ceiling: u64) -> Result<(), Errno> {
        self.err.map_or(Ok(()), Err)
    }

    async fn resized(&self, _capacity: u64, _took: bool) -> Result<(), Errno> {
        self.err.map_or(Ok(()), Err)
    }
}

fn seed_with_ctrl(ctrl: [u8; 4], parts: &[&[u8]]) -> Vec<u8> {
    let mut v = Vec::from(ctrl);
    for p in parts {
        v.extend_from_slice(p);
    }
    v
}

#[test]
fn fuzz_extent_requests_interpret() {
    let hdr = |t: u32, f: u32| RequestHeader { type_: t.to_le(), flags: f.to_le(), unique: 7 };
    let seeds = vec![
        seed_with_ctrl(
            [0x01, 0x04, 0x01, 0x01],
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
        ),
        seed_with_ctrl(
            [0x00, 0x02, 0x02, 0x01],
            &[
                hdr(
                    VIRTIO_EXTENT_T_WRITE,
                    VIRTIO_EXTENT_WRITE_BARRIER
                        | VIRTIO_EXTENT_WRITE_COMMIT
                        | VIRTIO_EXTENT_WRITE_ROOT,
                )
                .as_bytes(),
                IoArgs {
                    id: ExtentIdLe { cell: 1, sequence: 2 },
                    offset: 0,
                    len: 4096u32.to_le(),
                    root_len: 8u32.to_le(),
                }
                .as_bytes(),
            ],
        ),
        seed_with_ctrl(
            [0x09, 0x02, 0x01, 0x01],
            &[
                hdr(VIRTIO_EXTENT_T_MAP, VIRTIO_EXTENT_MAP_MANY | EXTENT_RING_MAP_WARM).as_bytes(),
                MapArgs {
                    id: ExtentIdLe { cell: 1, sequence: 3 },
                    offset: 0,
                    len: 4096u64.to_le(),
                    window_offset: 0,
                }
                .as_bytes(),
                MapEntry {
                    map: MapArgs {
                        id: ExtentIdLe { cell: 1, sequence: 4 },
                        offset: 4096u64.to_le(),
                        len: 4096u64.to_le(),
                        window_offset: 4096u64.to_le(),
                    },
                    flags: VIRTIO_EXTENT_MAP_ZEROS.to_le(),
                    reserved: 0,
                }
                .as_bytes(),
            ],
        ),
        seed_with_ctrl(
            [0x01, 0x02, 0x01, 0x01],
            &[
                hdr(VIRTIO_EXTENT_T_FREE, VIRTIO_EXTENT_FREE_MANY).as_bytes(),
                ExtentIdLe { cell: 1, sequence: 1 }.as_bytes(),
                ExtentIdLe { cell: 1, sequence: 2 }.as_bytes(),
            ],
        ),
        seed_with_ctrl(
            [0x01, 0x02, 0x01, 0x01],
            &[
                hdr(VIRTIO_EXTENT_T_COMMIT, VIRTIO_EXTENT_COMMIT_DIRTY).as_bytes(),
                CommitArgs { root_len: 0, reserved: 0 }.as_bytes(),
                DirtyRun { offset: 0, len: 4096u64.to_le() }.as_bytes(),
            ],
        ),
        seed_with_ctrl(
            [0x01, 0x02, 0x01, 0x01],
            &[
                hdr(VIRTIO_EXTENT_T_COMMIT, VIRTIO_EXTENT_COMMIT_ROOT).as_bytes(),
                CommitArgs { root_len: 4u32.to_le(), reserved: 0 }.as_bytes(),
                b"abcd",
            ],
        ),
        seed_with_ctrl(
            [0x01, 0x03, 0x01, 0x01],
            &[
                hdr(VIRTIO_EXTENT_T_UNMAP, 0).as_bytes(),
                UnmapArgs { window_offset: 0, len: 4096u64.to_le() }.as_bytes(),
            ],
        ),
        seed_with_ctrl([0x01, 0x04, 0x01, 0x01], &[hdr(VIRTIO_EXTENT_T_ROOT, 0).as_bytes()]),
        seed_with_ctrl([0x01, 0x03, 0x01, 0x01], &[hdr(VIRTIO_EXTENT_T_INFO, 0).as_bytes()]),
        seed_with_ctrl(
            [0x01, 0x02, 0x01, 0x01],
            &[
                hdr(VIRTIO_EXTENT_T_PRIVATE, 0).as_bytes(),
                UnmapArgs { window_offset: 0, len: 4096u64.to_le() }.as_bytes(),
            ],
        ),
        seed_with_ctrl([0x01, 0x02, 0x01, 0x01], &[hdr(VIRTIO_EXTENT_T_FREEZE, 1).as_bytes()]),
        seed_with_ctrl(
            [0x01, 0x02, 0x01, 0x01],
            &[hdr(VIRTIO_EXTENT_T_STATS, 0).as_bytes(), StatsArgs { asked: 1 }.as_bytes(), b"a 1"],
        ),
        seed_with_ctrl(
            [0x01, 0x02, 0x01, 0x01],
            &[
                hdr(VIRTIO_EXTENT_T_RESERVE, 0).as_bytes(),
                ReserveArgs { grant: 8192u64.to_le() }.as_bytes(),
            ],
        ),
        seed_with_ctrl(
            [0x01, 0x02, 0x01, 0x01],
            &[
                hdr(VIRTIO_EXTENT_T_RESIZED, 1).as_bytes(),
                ResizedArgs { capacity: (64u64 << 20).to_le() }.as_bytes(),
            ],
        ),
        seed_with_ctrl(
            [0x01, 0x02, 0x01, 0x01],
            &[
                hdr(VIRTIO_EXTENT_T_MAP, VIRTIO_EXTENT_MAP_PREFAULT).as_bytes(),
                MapArgs {
                    id: ExtentIdLe { cell: 1, sequence: 5 },
                    offset: 0,
                    len: 4096u64.to_le(),
                    window_offset: 0,
                }
                .as_bytes(),
            ],
        ),
    ];

    let cfg = FuzzConfig::new("cladefs_core::extent_requests")
        .max_len(16 * 1024)
        .max_duration(Duration::from_secs(2))
        .seeds(seeds);

    let stats = fuzz_engine::run(cfg, |input| {
        let mut c = InputCursor::new(input);
        let mode = c.u8();
        let cow = (mode & 1) != 0;
        let ordered = (mode & 2) != 0;
        let err = if (mode & 4) != 0 { Some(Errno::EIO) } else { None };
        let use_process = (mode & 8) != 0;
        let writable_sel = c.u8();
        let r_parts = usize::from(c.u8() % 4) + 1;
        let w_parts = usize::from(c.u8() % 3) + 1;
        let payload = c.take_rest();

        let mut rbuf = payload.to_vec();
        let wlen = match writable_sel {
            0 => 0,
            1 => 4,
            2 => size_of::<Response>(),
            3 => 128 + size_of::<Response>(),
            4 => 4096 + size_of::<Response>(),
            _ => (usize::from(writable_sel) * 32).min(8192) + size_of::<Response>(),
        };
        let mut wbuf = vec![0u8; wlen];
        let mut buffers = Buffers::new();
        let rstep = (rbuf.len() / r_parts).max(1);
        let mut pos = 0;
        while pos < rbuf.len() {
            let end = (pos + rstep).min(rbuf.len());
            // SAFETY: `rbuf` stays alive and unmodified while `buffers` is used.
            unsafe {
                buffers.push_readable(rbuf.as_mut_ptr().add(pos), end - pos);
            }
            pos = end;
        }
        let wstep = (wbuf.len() / w_parts).max(1);
        let mut wpos = 0;
        while wpos < wbuf.len() {
            let end = (wpos + wstep).min(wbuf.len());
            // SAFETY: `wbuf` stays exclusively owned by `buffers` until `handle` completes.
            unsafe {
                buffers
                    .push_writable(wbuf.as_mut_ptr().add(wpos), end - wpos)
                    .expect("bounded writable buffer fits in u32");
            }
            wpos = end;
        }

        let bounds = Bounds {
            block_size: 4096,
            max_extent: 64 << 20,
            map_alignment: 4096,
            window: 64 << 20,
        };
        let backend = StubBackend { cow, err };
        let handled = if use_process {
            poll_ready_once(handle(&backend, &Process, bounds, buffers))
        } else {
            let notices = NoopNotices;
            let dialect = Guest { notices: &notices, ordered_only: ordered };
            poll_ready_once(handle(&backend, &dialect, bounds, buffers))
        };
        if wlen < size_of::<Response>() {
            assert_eq!(handled.len, 0);
            assert_eq!(handled.status, Err(Errno::EINVAL));
        } else {
            assert_eq!(handled.len as usize, wlen);
        }
    });

    assert!(stats.executions > 0);
}

#[test]
fn fuzz_protocol_and_evidence() {
    let cfg = FuzzConfig::new("cladefs_core::protocol_evidence")
        .max_len(4096)
        .max_duration(Duration::from_secs(2))
        .seed_bytes(vec![0u8; 128]);

    let stats = fuzz_engine::run(cfg, |input| {
        let mut c = InputCursor::new(input);

        let cell = c.u64();
        let seq = c.u64();
        let offset = c.u64();
        let len = c.u64();
        let align = c.u64();
        let most = c.u64();
        let _ = check_extent_id(cell, seq);
        let _ = check_range_ends(offset, len);
        let _ = check_range_within(offset, len, align, most);
        let _ = check_window_range(offset, len);
        let _ = check_root_len(c.usize_below(256 * 1024));
        let contents = if c.bool() {
            MappingContents::Zeros
        } else {
            MappingContents::Extent { extent: ExtentId { cell, sequence: seq }, offset: c.u64() }
        };
        let _ = check_mapping(WindowMapping { window_offset: offset, len, contents });

        let wflags = c.u32();
        let cflags = c.u32();
        let _ = decode_write_barriers(wflags);
        let _ = decode_commit_flags(cflags);
        let _ = write_barriers(wflags);
        let _ = known_flags(c.u32());
        let _ = ordered_only(c.u32(), wflags);
        let _ = check_acked(c.u64(), c.u64());
        let _ = check_version(c.u32());

        let mut cfg_space = ConfigSpace::new_zeroed();
        cfg_space.block_size = c.u32();
        cfg_space.max_extent = c.u64();
        cfg_space.map_alignment = c.u32();
        let bounds = Bounds::of(&cfg_space, c.u64());
        let _ = bounds.io(offset, len);
        let _ = bounds.mapped(offset, len);
        let _ = bounds.window(offset, len);

        let mut read_out = vec![0u8; c.usize_below(256)];
        cfg_space.read(c.u64(), &mut read_out);

        // Exercise boot read-evidence recording + prediction scoring across unbounded u64 lengths.
        let own = c.u64() % 4;
        let most_units = c.usize_below(64);
        let n_reads = c.usize_below(16);
        let mut reads = Vec::with_capacity(n_reads);
        for _ in 0..n_reads {
            let ext = ExtentId { cell: c.u64() % 4, sequence: c.u64() % 8 };
            let off = c.u64();
            let rlen = c.u64();
            reads.push((ext, off, rlen));
        }
        let n_logical = c.usize_below(16);
        let mut logical = Vec::with_capacity(n_logical);
        for _ in 0..n_logical {
            let off = c.u64();
            let rlen = c.u64() % (2 << 20);
            logical.push((off, rlen));
        }
        let n_recs = c.usize_below(4);
        let mut recordings = Vec::with_capacity(n_recs);
        for _ in 0..n_recs {
            let n_units = c.usize_below(16);
            let mut rec = Vec::with_capacity(n_units);
            for _ in 0..n_units {
                let u = Unit {
                    extent: ExtentId { cell: c.u64() % 4, sequence: c.u64() % 8 },
                    mib: c.u64(),
                    first: c.u32(),
                };
                let _ = u.byte_offset();
                rec.push(u);
            }
            recordings.push(rec);
        }
        let [hits, unread, unpredicted] =
            exercise_boot_and_measure(own, most_units, &reads, &logical, &recordings);
        let _ = (hits, unread, unpredicted);

        let _ = check_stats_text(c.take_rest());
    });

    assert!(stats.executions > 0);
}

#[test]
fn fuzz_ephemeral_host_and_cell_records() {
    let cfg = FuzzConfig::new("cladefs_core::ephemeral_host")
        .max_len(16 * 1024)
        .max_duration(Duration::from_secs(2))
        .seed_dir("formats/ephemeral-host")
        .seed_dir("formats/cell-records")
        .dictionary(vec![
            b"cladefs ephemeral host 2\n".to_vec(),
            b"cladefs ephemeral host 1\n".to_vec(),
            b"cladefs ephemeral host 3\n".to_vec(),
            b"Receiving".to_vec(),
            b"HandedOver".to_vec(),
            b"\"version\":1".to_vec(),
        ]);

    let stats = fuzz_engine::run(cfg, |input| {
        if let Ok(entry) = ephemeral_host::decode::<Entry>(input) {
            let reencoded = ephemeral_host::encode(&entry).expect("entry re-encodes");
            let roundtrip: Entry =
                ephemeral_host::decode(&reencoded).expect("re-encoded entry decodes");
            assert_eq!(roundtrip, entry);
            let _ = ephemeral_host::staging(&entry.path, entry.epoch);
        }
        if let Ok(incarnation) = ephemeral_host::decode::<u64>(input) {
            let reencoded = ephemeral_host::encode(&incarnation).expect("incarnation re-encodes");
            assert_eq!(ephemeral_host::decode::<u64>(&reencoded).unwrap(), incarnation);
            let _ = ephemeral_host::said(incarnation);
        }
        if let Ok(child) = ephemeral_host::decode::<CellId>(input) {
            let reencoded = ephemeral_host::encode(&child).expect("child re-encodes");
            assert_eq!(ephemeral_host::decode::<CellId>(&reencoded).unwrap(), child);
        }
        if let Ok(marker) = Marker::read(input) {
            let reencoded = marker.bytes();
            let roundtrip = Marker::read(&reencoded).expect("re-encoded marker decodes");
            assert_eq!(roundtrip.migration, marker.migration);
            assert_eq!(roundtrip.peer, marker.peer);
            assert_eq!(roundtrip.incarnation, marker.incarnation);
            assert_eq!(roundtrip.token, marker.token);
        }
        if let Ok(s) = std::str::from_utf8(input) {
            let _ = ephemeral_host::staging(Path::new(s), 0x1234);
        }
    });

    assert!(stats.executions > 0);
}
