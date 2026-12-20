// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Bazel-native coverage-guided fuzz tests for `cladefs_wire` trust-boundary decoders:
//! - `fuzz_codec_messages`: all VM-process <-> daemon wire codec decoders (`Request`, `Made`,
//!   `Told`, `Stage`, `Opened`, `Info`, `Forked`, and `mappings`)
//! - `fuzz_memory_backend`: JSON protocol decoders (`FromVmm`, `ToVmm`) and binary
//!   `for_each_private_run` run-table parser in `cladefs_wire::memory_backend`

use std::borrow::Cow;
use std::os::unix::fs::FileExt as _;
use std::path::PathBuf;

use bucket_cell::cell::Kind;
use cladefs_core::pages::{ArenaId, PhysLocation};
use cladefs_core::{
    Commit, Errno, ExtentId, ExtentInfo, MappingContents, WindowMapping, WriteBarriers,
};
use cladefs_wire::codec::{
    self, Data, Fault, Forked, Info, Made, Opened, Opening, ReadInto, Request, Stage, StageCounts,
    StageOp, Told,
};
use cladefs_wire::memory_backend::{self, Entry, FromVmm, GuestRegion, PrivatePages, ToVmm};
use cladefs_wire::wire::{self, Header, Message};
use fuzz_engine::{FuzzConfig, InputCursor, run};
use zerocopy::{FromBytes as _, IntoBytes as _};

#[global_allocator]
static ALLOCATOR: fuzz_engine::BoundedAlloc = fuzz_engine::BoundedAlloc;

fn pack_header_payload(header: Header, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(size_of::<Header>() + payload.len());
    out.extend_from_slice(header.as_bytes());
    out.extend_from_slice(payload);
    out
}

fn encode_request_seed(req: &Request<'_>) -> Vec<u8> {
    let enc = req.encode();
    let payload_len = enc.payload[0].len() + enc.payload[1].len();
    let mut header = enc.header;
    header.len = payload_len as u64;
    let mut out = Vec::with_capacity(size_of::<Header>() + payload_len);
    out.extend_from_slice(header.as_bytes());
    out.extend_from_slice(&enc.payload[0]);
    out.extend_from_slice(&enc.payload[1]);
    out
}

fn codec_seeds() -> Vec<Vec<u8>> {
    let ext = ExtentId::new(1, 2);
    let mapping = WindowMapping {
        window_offset: 0,
        len: 4096,
        contents: MappingContents::Extent { extent: ext, offset: 0 },
    };
    let zero_mapping =
        WindowMapping { window_offset: 4096, len: 4096, contents: MappingContents::Zeros };

    let mut seeds = vec![
        encode_request_seed(&Request::Open {
            path: PathBuf::from("cell-a"),
            opening: Opening::Existing,
            build: "dev",
        }),
        encode_request_seed(&Request::Open {
            path: PathBuf::from("cell-b"),
            opening: Opening::Create(1 << 20, Kind::Disk),
            build: "dev",
        }),
        encode_request_seed(&Request::Open {
            path: PathBuf::from("0/1"),
            opening: Opening::DiskVersion(u64::MAX),
            build: "dev",
        }),
        encode_request_seed(&Request::Open {
            path: PathBuf::from("0/1"),
            opening: Opening::SqliteVersion(u64::MAX),
            build: "dev",
        }),
        encode_request_seed(&Request::Open {
            path: PathBuf::from("cell-d"),
            opening: Opening::ForkOf { tenant: 1, cell: 2, version: 3, capacity: 1 << 20 },
            build: "dev",
        }),
        encode_request_seed(&Request::Read {
            extent: ext,
            offset: 0,
            len: 4096,
            into: ReadInto::Reply,
        }),
        encode_request_seed(&Request::Write {
            extent: ext,
            offset: 0,
            data: Data::Inline(b"hello-wire"),
            barriers: WriteBarriers { before: true, after: Some(Commit::Ordered), root: None },
        }),
        encode_request_seed(&Request::Free {
            first: ext,
            rest: Cow::Borrowed(&[ExtentId::new(1, 3)]),
        }),
        encode_request_seed(&Request::Map {
            mappings: Cow::Borrowed(&[mapping, zero_mapping]),
            warm: true,
        }),
        encode_request_seed(&Request::Unmap { window_offset: 0, len: 4096 }),
        encode_request_seed(&Request::Commit {
            commit: Commit::Uploaded,
            root: Some(b"root-bytes"),
        }),
        encode_request_seed(&Request::Root),
        encode_request_seed(&Request::Info),
        encode_request_seed(&Request::LiveSince { since: 0, limit: 64 }),
        encode_request_seed(&Request::Window { size: 1 << 20, copying: true, budget: 128 }),
        encode_request_seed(&Request::Fault(Fault { offset: 4096, probe: false })),
        encode_request_seed(&Request::Version { require_frozen: true }),
        encode_request_seed(&Request::DropVersion { version: 7 }),
        encode_request_seed(&Request::Resized { capacity: 1 << 22, took: true }),
        encode_request_seed(&Request::Mappings { quiescent: true, release: false }),
        encode_request_seed(&Request::Stats { ask: 9, guest: Some("ok") }),
        encode_request_seed(&Request::BlockAttach),
        encode_request_seed(&Request::BlockFault { offset: 0, len: 65536, read: false }),
        encode_request_seed(&Request::BlockFault { offset: 0, len: 4096, read: true }),
        encode_request_seed(&Request::BlockCommit {
            runs: Cow::Borrowed(&[codec::BlockRun { offset: 0, len: 4 }]),
            data: Data::Inline(&[1, 2, 3, 4]),
            size: Some(4096),
            sync: false,
            uploaded: false,
            more: false,
        }),
        encode_request_seed(&Request::BlockDiscard { offset: 0, len: 4096 }),
    ];

    for made in [
        Made::Ack { id: 1, counts: StageCounts::default() },
        Made::Counts {
            stage: StageCounts { budget: 32, ..StageCounts::default() },
            private: [1, 2, 3, 4, 5],
        },
        Made::PrivateAck { id: 2, status: Ok(()) },
        Made::PrivateAck { id: 3, status: Err(Errno::EIO) },
        Made::ResizedAck { id: 4 },
        Made::DiskDirtyAck { id: 5, status: Ok(0) },
    ] {
        let (h, p) = made.encode();
        seeds.push(pack_header_payload(h, &p));
    }

    let phys = PhysLocation { arena: ArenaId(0), offset: 4096 };
    for told in [
        Told::Stage(Stage { id: 1, op: StageOp::Map { offset: 0, phys, len: 4096 } }),
        Told::Stage(Stage {
            id: 2,
            op: StageOp::Unmap { offset: 0, len: 4096, keep_private: true },
        }),
        Told::Stage(Stage { id: 3, op: StageOp::Mapped { offset: 0, len: 4096 } }),
        Told::Stage(Stage {
            id: 4,
            op: StageOp::Remap {
                offset: 0,
                len: 8192,
                keep_private: false,
                anew: vec![
                    cladefs_core::dax::Anew::Mapped { offset: 0, len: 4096 },
                    cladefs_core::dax::Anew::Map { offset: 4096, phys, len: 4096 },
                ],
            },
        }),
        Told::Capacity { capacity: 1 << 24, ask: true },
        Told::Stats { ask: 11 },
        Told::Resized { id: 12, capacity: 1 << 20, took: true },
        Told::MakePrivate { id: 13, offset: 0, len: 4096 },
        Told::Prefault { offset: 0, len: 4096 },
        Told::DiskDirty { id: 14 },
        Told::Refused { reason: "overloaded".to_owned() },
    ] {
        let (h, p) = told.encode();
        seeds.push(pack_header_payload(h, &p));
    }

    let opened = Opened {
        cell: 42,
        tenant: 7,
        arena: ArenaId(0),
        max_map_count: Some(65536),
        ephemeral: false,
        snapshot: false,
        capacity: 1 << 24,
    };
    let mut opened_hdr = Header::new(wire::REPLY, 1).with_body(&opened.to_body());
    opened_hdr.len = 8;
    seeds.push(pack_header_payload(opened_hdr, &opened.capacity_bytes()));

    let info = Info(ExtentInfo {
        capacity: 1 << 24,
        used: 4096,
        available: (1 << 24) - 4096,
        next_sequence: 10,
        sequence_floor: 0,
    });
    seeds.push(pack_header_payload(Header::new(wire::REPLY, 2).with_body(&info.to_body()), &[]));

    let forked = Forked { version: 99, tenant: 7, committed: 0, ephemeral: false };
    seeds.push(pack_header_payload(Header::new(wire::REPLY, 3).with_body(&forked.to_body()), &[]));

    let mappings_bytes = codec::mappings_payload(&[mapping, zero_mapping]);
    let mut map_hdr = Header::new(wire::REPLY, 4);
    map_hdr.len = mappings_bytes.len() as u64;
    seeds.push(pack_header_payload(map_hdr, &mappings_bytes));

    seeds.push(Vec::new());
    seeds.push(vec![0u8; size_of::<Header>()]);
    seeds
}

#[test]
fn fuzz_codec_messages() {
    let mut dict = vec![wire::VERSION.to_le_bytes().to_vec()];
    for kind in [
        wire::OPEN,
        wire::READ,
        wire::WRITE,
        wire::FREE,
        wire::MAP,
        wire::UNMAP,
        wire::COMMIT,
        wire::ROOT,
        wire::INFO,
        wire::LIVE_SINCE,
        wire::WINDOW,
        wire::FAULT,
        wire::FORK,
        wire::RESIZED,
        wire::MAPPINGS,
        wire::TRANSFER,
        wire::STATS,
        wire::GUEST_STREAM,
        wire::BLOCK_ATTACH,
        wire::BLOCK_FAULT,
        wire::BLOCK_COMMIT,
        wire::BLOCK_DISCARD,
        wire::REPLY,
        wire::ACK,
        wire::STAGE_MAP,
        wire::STAGE_UNMAP,
        wire::STAGE_MAPPED,
        wire::STAGE_REMAP,
        wire::STAGE_COUNTS,
        wire::CAPACITY,
        wire::STATS_ASK,
        wire::RESIZED_TOLD,
        wire::RESIZED_ACK,
        wire::MAKE_PRIVATE,
        wire::PRIVATE_ACK,
        wire::PREFAULT,
        wire::DISK_DIRTY,
        wire::DISK_DIRTY_ACK,
        wire::REFUSED,
    ] {
        dict.push(kind.to_le_bytes().to_vec());
    }

    let cfg = FuzzConfig::new("cladefs_wire_codec")
        .max_len(16 * 1024)
        .seeds(codec_seeds())
        .dictionary(dict);

    let stats = run(cfg, |bytes| {
        let Ok((header, payload)) = Header::read_from_prefix(bytes) else { return };
        let message = Message { header, payload: payload.to_vec(), fds: Vec::new() };
        // Fuzz target: decoders reject malformed headers/payloads with Errno rather than panicking.
        let _ = Request::decode(&message);
        let _ = Made::decode(&message);
        let _ = Told::decode(&header, payload);
        let _ = Stage::decode(&header, payload);
        let _ = Opened::decode(&header, payload);
        let _ = Info::decode(&header);
        let _ = Forked::decode(&header);
        let _ = codec::mappings(payload);
        let _ = codec::version(&header);
    });

    assert!(stats.executions > 0);
    if fuzz_engine::sancov_active() {
        assert!(stats.covered_edges > 0);
    }
}

#[test]
fn fuzz_memory_backend_json() {
    let mut seeds = Vec::new();
    for msg in [
        FromVmm::Handshake {
            regions: vec![GuestRegion {
                base_host_virt_addr: 0x1000_0000,
                size: 1 << 20,
                offset: 0,
                page_size: 4096,
                pmem_id: Some("pmem0".to_owned()),
                guest_phys_addr: Some(0x8000_0000),
            }],
        },
        FromVmm::Mapped { id: 1 },
        FromVmm::MapRefused { id: 2, error: "oom".to_owned() },
        FromVmm::Persist { id: Some(3), private: Some(PrivatePages { runs: 2 }) },
        FromVmm::AttachCommitQueue {
            id: 4,
            device: "pmem0".to_owned(),
            size: 128,
            desc_table: 0x1000,
            avail_ring: 0x2000,
            used_ring: 0x3000,
            next_avail: 0,
            next_used: 0,
        },
        FromVmm::SyncCommitQueue { id: 5, device: "pmem0".to_owned() },
        FromVmm::DetachCommitQueue { id: 6, device: "pmem0".to_owned() },
    ] {
        seeds.push(serde_json::to_vec(&msg).unwrap());
    }
    for msg in [
        ToVmm::Map {
            id: 1,
            region: 0,
            entries: vec![
                Entry::File { fd: 0, file_offset: 0, offset: 0, len: 4096 },
                Entry::Zeros { offset: 4096, len: 4096 },
                Entry::None { offset: 8192, len: 4096 },
                Entry::Lazy { offset: 12288, len: 4096 },
            ],
        },
        ToVmm::Ready,
        ToVmm::Persisted { id: Some(3), result: serde_json::json!({"ok": true}) },
        ToVmm::CommitQueueAttached { id: 4 },
        ToVmm::CommitQueueRefused { id: 4, error: "busy".to_owned() },
        ToVmm::CommitQueueState {
            id: 5,
            next_avail: 1,
            next_used: 1,
            dirty_pages: vec![0x1000, 0x2000],
            dirty_all: false,
        },
    ] {
        seeds.push(serde_json::to_vec(&msg).unwrap());
    }

    let cfg = FuzzConfig::new("cladefs_wire_memory_backend_json")
        .max_len(8 * 1024)
        .seeds(seeds)
        .dictionary([
            br#""type":"handshake""#.to_vec(),
            br#""type":"persist""#.to_vec(),
            br#""type":"attach_commit_queue""#.to_vec(),
            br#""type":"map""#.to_vec(),
            br#""type":"commit_queue_state""#.to_vec(),
            br#""kind":"file""#.to_vec(),
            br#""kind":"zeros""#.to_vec(),
            br#""kind":"lazy""#.to_vec(),
        ]);

    let stats = run(cfg, |bytes| {
        // Fuzz target: invalid JSON or unknown variants must return Err cleanly.
        if let Ok(msg) = serde_json::from_slice::<FromVmm>(bytes) {
            let reencoded = serde_json::to_vec(&msg).expect("FromVmm serializes");
            assert_eq!(serde_json::from_slice::<FromVmm>(&reencoded).ok(), Some(msg));
        }
        // Fuzz target: invalid JSON or unknown variants must return Err cleanly.
        let _ = serde_json::from_slice::<ToVmm>(bytes);
    });

    assert!(stats.executions > 0);
    if fuzz_engine::sancov_active() {
        assert!(stats.covered_edges > 0);
    }
}

#[test]
fn fuzz_memory_backend_private_runs() {
    // Reuse one temporary file across iterations so the fuzz loop does not churn directory entries.
    let file = tempfile::tempfile().expect("create private-runs scratch file");

    // Build a valid 2-run private pages file seed (4 KiB page size, 64 KiB layout).
    let mut valid_seed = Vec::new();
    valid_seed.extend_from_slice(&2u64.to_le_bytes()); // runs
    valid_seed.extend_from_slice(&4096u64.to_le_bytes()); // page_size
    valid_seed.extend_from_slice(&(64u64 << 10).to_le_bytes()); // layout_end
    // Table entry 0: offset 0, len 4096; entry 1: offset 8192, len 4096.
    let mut file_bytes = vec![0u8; 4096 + 8192];
    file_bytes[0..8].copy_from_slice(&0u64.to_le_bytes());
    file_bytes[8..16].copy_from_slice(&4096u64.to_le_bytes());
    file_bytes[16..24].copy_from_slice(&8192u64.to_le_bytes());
    file_bytes[24..32].copy_from_slice(&4096u64.to_le_bytes());
    valid_seed.extend_from_slice(&file_bytes);

    let cfg = FuzzConfig::new("cladefs_wire_private_runs")
        .max_len(16 * 1024)
        .seed_bytes(valid_seed)
        .seed_bytes(vec![0u8; 24]);

    let stats = run(cfg, |bytes| {
        let mut cursor = InputCursor::new(bytes);
        let runs = cursor.u64();
        let page_size = cursor.u64();
        let layout_end = cursor.u64();
        let body = cursor.take_rest();

        file.set_len(body.len() as u64).expect("resize scratch file");
        if !body.is_empty() {
            file.write_all_at(body, 0).expect("write scratch file");
        }

        let mut last_end = 0u64;
        // Fuzz target: invalid run tables must return EINVAL without panicking or OOMing.
        let _ = memory_backend::for_each_private_run(
            &file,
            PrivatePages { runs },
            page_size,
            layout_end,
            |range, file_off| {
                assert!(range.start < range.end);
                assert!(range.start >= last_end);
                assert!(range.end <= layout_end);
                assert!(file_off.checked_add(range.end - range.start).is_some());
                last_end = range.end;
                Ok(())
            },
        );
    });

    assert!(stats.executions > 0);
    if fuzz_engine::sancov_active() {
        assert!(stats.covered_edges > 0);
    }
}
