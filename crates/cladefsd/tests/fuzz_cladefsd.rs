// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Coverage-guided fuzz tests for `cladefsd` trust boundaries:
//! - CAS on-disk/bucket pack records, tables, trailers, manifests, action results, and zstd unpack
//! - Peer live-migration protobuf wire messages and staging path/range/format validators
//! - Memory-backend procfs pidfd identity parsers, GPA translation, virtqueue commit chains/reqs,
//!   and guest dirty-run normalization.

#[global_allocator]
static ALLOCATOR: fuzz_engine::BoundedAlloc = fuzz_engine::BoundedAlloc;

use cladefs_core::extent_requests::protocol::VIRTIO_EXTENT_COMMIT_DIRTY;
use cladefs_proto::peer_v1::{
    Formats, MigrateAbortRequest, MigrateFileRequest, MigrateHandOverRequest,
    MigratePrepareRequest, MigrateReleaseRequest, MigrateRenewRequest, Range as ProtoRange,
};
use cladefsd::cas::fuzz_hooks as cas;
use cladefsd::memory_backend::fuzz_hooks as mem;
use cladefsd::migration::fuzz_hooks as mig;
use fuzz_engine::{FuzzConfig, InputCursor};
use prost::Message as _;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

const PACKS_PREFIX: &str = "cas/packs/";
const SAMPLE_PACK_KEY: &str = "cas/packs/20261213/0123456789abcdef0123456789abcdef.pack";

fn sample_raw_pack() -> Vec<u8> {
    let payload = b"cladefs-cas-fuzz-raw-payload";
    let sha = cas::sha256(payload);
    let rec = cas::Record::of(sha, payload, 1);
    let mut pack = rec.encode();
    let end = pack.len() as u64;
    let table = cas::Table { entries: vec![(sha, rec.stored_at(0))] };
    pack.extend_from_slice(&table.encode(end));
    pack
}

fn sample_zstd_pack() -> Vec<u8> {
    let payload = vec![b'A'; 4096];
    let sha = cas::sha256(&payload);
    let rec = cas::Record::of(sha, &payload, 1);
    let mut pack = rec.encode();
    let end = pack.len() as u64;
    let table = cas::Table { entries: vec![(sha, rec.stored_at(0))] };
    pack.extend_from_slice(&table.encode(end));
    pack
}

fn sample_manifest() -> Vec<u8> {
    let payload = vec![b'Z'; 512];
    let sha = cas::sha256(&payload);
    let rec = cas::Record::of(sha, &payload, 1);
    let listed = vec![cas::Listed {
        key: Arc::from(SAMPLE_PACK_KEY),
        table: cas::Table { entries: vec![(sha, rec.stored_at(0))] },
    }];
    cas::encode_manifest(&listed)
}

fn sample_action_result() -> Vec<u8> {
    let payload = vec![b'R'; 512];
    let sha = cas::sha256(&payload);
    let rec = cas::Record::of(sha, &payload, 1);
    let action = cas::ActionResult {
        result: b"action-result-bytes".to_vec(),
        outputs: vec![
            cas::Output { sha, size: payload.len() as u64, at: None },
            cas::Output {
                sha,
                size: payload.len() as u64,
                at: Some((Arc::from(SAMPLE_PACK_KEY), rec.stored_at(0))),
            },
        ],
    };
    action.encode()
}

/// Repairs the pack trailer CRC32C and/or record header CRC32C in-place so coverage-guided
/// mutations reach deep entry/body validation paths without always bouncing on outer CRCs.
fn fixup_pack_crcs(buf: &mut [u8], tag: u8) {
    // 1. Repair first record header CRC (bytes 0..60 -> 60..64).
    if buf.len() >= cas::HEADER as usize && (tag & 1) != 0 {
        let sum = cas::crc(&buf[..60]);
        buf[60..64].copy_from_slice(&sum.to_le_bytes());
    }
    // 2. Repair trailer CRC32C (last 32 bytes: [..20] + PACK_MAGIC -> [20..24]).
    let trailer_len = cas::TRAILER as usize;
    if buf.len() >= trailer_len && (tag & 2) != 0 {
        let start = buf.len() - trailer_len;
        if &buf[start + 24..start + 32] == cas::PACK_MAGIC.as_slice() {
            let mut checked = [0u8; 28];
            checked[..20].copy_from_slice(&buf[start..start + 20]);
            checked[20..28].copy_from_slice(&cas::PACK_MAGIC);
            let t_crc = cas::crc(&checked);
            buf[start + 20..start + 24].copy_from_slice(&t_crc.to_le_bytes());
        }
    }
}

/// Repairs the trailing 4-byte CRC32C used by CAS index manifests and action result wrappers.
fn fixup_trailing_crc(buf: &mut [u8]) {
    if buf.len() >= 4 {
        let split = buf.len() - 4;
        let sum = cas::crc(&buf[..split]);
        buf[split..].copy_from_slice(&sum.to_le_bytes());
    }
}

#[test]
fn fuzz_cas_pack_and_table() {
    let raw_pack = sample_raw_pack();
    let zstd_pack = sample_zstd_pack();
    let empty_table = cas::Table { entries: Vec::new() }.encode(0);

    let cfg = FuzzConfig::new("cladefsd::cas_pack")
        .max_len(16 * 1024)
        .max_duration(Duration::from_secs(2))
        .seeds(vec![raw_pack, zstd_pack, empty_table]);

    let stats = fuzz_engine::run_with_fixup(
        cfg,
        |data| {
            let size = data.len() as u64;
            let read = |at: u64, len: usize| -> Result<Vec<u8>, std::convert::Infallible> {
                let start = usize::try_from(at).unwrap_or(usize::MAX);
                let end = start.saturating_add(len).min(data.len());
                Ok(data.get(start..end).unwrap_or_default().to_vec())
            };
            let (scanned, _end) = match cas::scan_with(size, read) {
                Ok(scanned) => scanned,
                Err(never) => match never {},
            };
            for (sha, stored) in &scanned {
                let start = usize::try_from(stored.offset).unwrap_or(usize::MAX);
                let end = start.saturating_add(usize::try_from(stored.len).unwrap_or(usize::MAX));
                if let Some(slice) = data.get(start..end) {
                    let _ = stored.unpack(sha, slice);
                }
            }

            if data.len() >= cas::TRAILER as usize {
                let trailer = &data[data.len() - cas::TRAILER as usize..];
                let _ = cas::Table::suffix_len(trailer, size);
                if let Ok(table) = cas::Table::decode(data, size) {
                    for (sha, stored) in &table.entries {
                        let start = usize::try_from(stored.offset).unwrap_or(usize::MAX);
                        let end =
                            start.saturating_add(usize::try_from(stored.len).unwrap_or(usize::MAX));
                        if let Some(slice) = data.get(start..end) {
                            let _ = stored.unpack(sha, slice);
                        }
                    }
                }
            }

            // Also fuzz `Stored::checked` and `Stored::unpack` with arbitrary parameters and
            // hostile zstd frames.
            let mut u = InputCursor::new(data);
            let offset = u.u64();
            let len = u.u64();
            let raw_len = u.u64();
            let enc = if u.bool() { cas::Encoding::Zstd } else { cas::Encoding::Raw };
            let use_valid_crc = u.bool();
            let rest = u.take_rest();
            let computed_crc = cas::crc(rest);
            let crc = if use_valid_crc { computed_crc } else { computed_crc ^ 1 };
            let _ = cas::Stored::checked(offset, len, raw_len, enc, crc);

            // Force a matching-CRC Stored::unpack on raw/zstd bytes to exercise zstd decompression
            // and bounds checks.
            let bounded_raw = (raw_len % (64 * 1024)).max(rest.len() as u64 + 1);
            if let Ok(stored) = cas::Stored::checked(
                cas::HEADER,
                rest.len() as u64,
                if matches!(enc, cas::Encoding::Zstd) { bounded_raw } else { rest.len() as u64 },
                enc,
                computed_crc,
            ) {
                let sha = cas::sha256(rest);
                let _ = stored.unpack(&sha, rest);
            }
        },
        |buf, rng| {
            // Repair CRCs on ~75% of mutations while leaving ~25% raw to test CRC rejection.
            let r = rng.next_u64();
            if (r & 3) != 0 {
                fixup_pack_crcs(buf, (r >> 2) as u8 | 1);
            }
        },
    );

    assert!(stats.executions > 0);
}

#[test]
fn fuzz_cas_manifest_and_action_result() {
    let manifest_seed = sample_manifest();
    let action_seed = sample_action_result();

    let cfg = FuzzConfig::new("cladefsd::cas_manifest_action")
        .max_len(16 * 1024)
        .max_duration(Duration::from_secs(2))
        .seeds(vec![manifest_seed, action_seed]);

    let stats = fuzz_engine::run_with_fixup(
        cfg,
        |data| {
            if let Ok(listed) = cas::decode_manifest(data, PACKS_PREFIX) {
                let reencoded = cas::encode_manifest(&listed);
                let roundtripped = cas::decode_manifest(&reencoded, PACKS_PREFIX)
                    .expect("re-encoded CAS manifest must decode cleanly");
                assert_eq!(listed, roundtripped);
            }

            if let Ok(action) = cas::ActionResult::decode(data, PACKS_PREFIX) {
                let reencoded = action.encode();
                let roundtripped = cas::ActionResult::decode(&reencoded, PACKS_PREFIX)
                    .expect("re-encoded CAS action result must decode cleanly");
                assert_eq!(action, roundtripped);
            }

            if let Ok(key) = std::str::from_utf8(data) {
                let _ = cas::is_pack_key(key, PACKS_PREFIX);
            }

            let mut u = InputCursor::new(data);
            let millis = u.u64();
            let _ = cas::date(millis);
            let _ = cas::civil(millis / 86_400_000);
        },
        |buf, rng| {
            // Repair trailing CRC32C on ~75% of mutations so fuzzing penetrates past CRC checks.
            if (rng.next_u64() & 3) != 0 {
                fixup_trailing_crc(buf);
            }
        },
    );

    assert!(stats.executions > 0);
}

#[test]
fn fuzz_migration_wire_and_validators() {
    let file_seed = MigrateFileRequest {
        migration: 42,
        path: "segments/00000001.seg".to_owned(),
        offset: 0,
        bytes: vec![0x5a; 64],
        len: 4096,
        holes: vec![ProtoRange { offset: 1024, len: 512 }],
    }
    .encode_to_vec();

    let prepare_seed = MigratePrepareRequest {
        migration: 42,
        tenant: 1,
        bucket: "bucket-a".to_owned(),
        to: "/cells/cell-1".to_owned(),
        cell: 1,
        parent_tenant: 1,
        parent_cell: 2,
        at: 3,
        epoch: 4,
        versions: Some(Formats {
            cell_directory: 1,
            cell_records: 1,
            extent_frame: 1,
            bucket_layout: 1,
            cell_directory_oldest: 1,
            cell_records_oldest: 1,
            extent_frame_oldest: 1,
            bucket_layout_oldest: 1,
        }),
        ..Default::default()
    }
    .encode_to_vec();

    let handover_seed =
        MigrateHandOverRequest { migration: 42, incarnation: 7, token: 99, ..Default::default() }
            .encode_to_vec();

    let cfg = FuzzConfig::new("cladefsd::migration_wire")
        .max_len(8 * 1024)
        .max_duration(Duration::from_secs(2))
        .seeds(vec![
            file_seed,
            prepare_seed,
            handover_seed,
            b"/cells/my-cell\0segments/framing-0001".to_vec(),
            b"../escape/migrating".to_vec(),
        ]);

    let staged = Path::new("/cells/.cell.migrating-1");
    let roots = vec![PathBuf::from("/cells"), PathBuf::from("/mnt/jbod1/cells")];

    let stats = fuzz_engine::run(cfg, |data| {
        // 1. Decode all peer migration protobuf wire requests and run trust-boundary validators.
        if let Ok(req) = MigrateFileRequest::decode(data) {
            let _ = mig::validate_file_request(staged, &req);
            let _ = mig::max_file_len(&req.path);
            let _ = mig::is_segment(&req.path);
            let _ = mig::within(staged, &req.path);
        }
        if let Ok(req) = MigratePrepareRequest::decode(data) {
            let _ = mig::cell_path_in_roots(&roots, &req.to);
            let _ = mig::check_migration_formats(req.migration, req.versions);
            let _ = mig::check_site(&req.bucket);
        }
        let _ = MigrateHandOverRequest::decode(data);
        let _ = MigrateAbortRequest::decode(data);
        let _ = MigrateRenewRequest::decode(data);
        let _ = MigrateReleaseRequest::decode(data);

        // 2. Directly fuzz path/site/format validators on arbitrary UTF-8 slices.
        if let Ok(s) = std::str::from_utf8(data) {
            if let Some(p) = mig::within(staged, s) {
                assert!(p.starts_with(staged));
            }
            if let Some(p) = mig::cell_path_in_roots(&roots, s) {
                assert!(roots.iter().any(|r| p.starts_with(r)));
            }
            let _ = mig::max_file_len(s);
            let _ = mig::is_segment(s);
            let _ = mig::check_site(s);
        }

        // 3. Fuzz `gaps` and `check_migration_formats` with structured edge values.
        let mut u = InputCursor::new(data);
        let file_len = u.u64();
        let n = usize::from(u.u8() % 16);
        let mut ranges = Vec::with_capacity(n);
        for _ in 0..n {
            let a = u.u64();
            let b = u.u64();
            ranges.push((a, b));
        }
        let _ = mig::gaps(&ranges, file_len);

        let formats = Formats {
            cell_directory: u.u32(),
            cell_records: u.u32(),
            extent_frame: u.u32(),
            bucket_layout: u.u32(),
            cell_directory_oldest: u.u32(),
            cell_records_oldest: u.u32(),
            extent_frame_oldest: u.u32(),
            bucket_layout_oldest: u.u32(),
        };
        let _ = mig::check_migration_formats(u.u64(), Some(formats));
    });

    assert!(stats.executions > 0);
}

#[test]
fn fuzz_memory_backend_window_and_vq() {
    // Seed 1: valid /proc/self/fdinfo/<pidfd>
    let fdinfo_seed =
        b"pos:\t0\nflags:\t02004002\nmnt_id:\t15\nPid:\t12345\nNSpid:\t12345\n".to_vec();
    // Seed 2: valid /proc/<pid>/stat with tricky comm containing spaces & parens
    let stat_seed =
        b"12345 (firecracker (vmm)) S 1 12345 12345 0 -1 4194304 100 0 0 0 1 1 0 0 20 0 4 0 987654321 1000 50\n"
            .to_vec();
    // Seed 3: valid F_COMMIT_VQ commit request (flags=COMMIT_DIRTY, nr_runs=1, offset=0, len=4096)
    let mut vq_req_seed = Vec::new();
    vq_req_seed.extend_from_slice(&VIRTIO_EXTENT_COMMIT_DIRTY.to_le_bytes());
    vq_req_seed.extend_from_slice(&1u32.to_le_bytes());
    vq_req_seed.extend_from_slice(&0u64.to_le_bytes());
    vq_req_seed.extend_from_slice(&4096u64.to_le_bytes());

    // Seed 4: valid 2-descriptor virtqueue chain (OUT desc 0 -> WRITE desc 1)
    let mut vq_chain_seed = Vec::new();
    // desc 0: addr=0x1000, len=24, flags=NEXT(1), next=1
    vq_chain_seed.extend_from_slice(&0x1000u64.to_le_bytes());
    vq_chain_seed.extend_from_slice(&24u32.to_le_bytes());
    vq_chain_seed.extend_from_slice(&1u16.to_le_bytes());
    vq_chain_seed.extend_from_slice(&1u16.to_le_bytes());
    // desc 1: addr=0x2000, len=4, flags=WRITE(2), next=0
    vq_chain_seed.extend_from_slice(&0x2000u64.to_le_bytes());
    vq_chain_seed.extend_from_slice(&4u32.to_le_bytes());
    vq_chain_seed.extend_from_slice(&2u16.to_le_bytes());
    vq_chain_seed.extend_from_slice(&0u16.to_le_bytes());

    let cfg = FuzzConfig::new("cladefsd::memory_backend")
        .max_len(4 * 1024)
        .max_duration(Duration::from_secs(2))
        .seeds(vec![fdinfo_seed, stat_seed, vq_req_seed, vq_chain_seed]);

    let stats = fuzz_engine::run(cfg, |data| {
        // 1. Procfs fdinfo & stat parsers (untrusted/adversarial comm names, non-UTF-8 bytes).
        if let Ok(s) = std::str::from_utf8(data) {
            let _ = mem::parse_fdinfo_pid(s);
        }
        let expected_pid =
            data.get(..4).and_then(|b| b.try_into().ok()).map(i32::from_le_bytes).unwrap_or(12345);
        let _ = mem::parse_proc_stat_starttime(data, expected_pid);
        let _ = mem::parse_proc_stat_starttime(data, 12345);

        // 2. Virtqueue commit descriptor chain & request payload decoders.
        let desc_count = u16::try_from(data.len() / 16).unwrap_or(u16::MAX);
        let _ = mem::parse_vq_commit_chain(data, desc_count, 0);
        if desc_count > 0 {
            let head = u16::from(data[0]) % desc_count;
            let _ = mem::parse_vq_commit_chain(data, desc_count, head);
        }

        let _ = mem::parse_vq_commit_req(data, 64 << 20, 4096);
        let _ = mem::parse_vq_commit_req(data, 64 << 20, 16384);
        let _ = mem::parse_vq_commit_req(data, u64::MAX, 4096);
        let _ = mem::parse_vq_commit_req(data, 4096, 0);

        // 3. GPA->HVA translation & guest dirty-run normalization.
        let mut u = InputCursor::new(data);
        let n_spans = usize::from(u.u8() % 6);
        let mut spans = Vec::with_capacity(n_spans);
        for _ in 0..n_spans {
            spans.push((u.u64(), u.u64(), u.u64()));
        }
        let gpa = u.u64();
        let len = u.u64();
        let _ = mem::translate_ram_gpa(&spans, gpa, len);

        let disk_size = u.u64();
        let ps = match u.u8() % 4 {
            0 => 4096,
            1 => 16384,
            2 => 65536,
            _ => 1,
        };
        let n_runs = usize::from(u.u8() % 12);
        let mut raw_runs = Vec::with_capacity(n_runs);
        for _ in 0..n_runs {
            let s = u.u64();
            let e = u.u64();
            raw_runs.push(s..e);
        }
        let n_extra = usize::from(u.u8() % 8);
        let mut extra_pages = BTreeSet::new();
        for _ in 0..n_extra {
            extra_pages.insert(u.u64());
        }
        let n_lazy = usize::from(u.u8() % 6);
        let mut lazy_ranges = Vec::with_capacity(n_lazy);
        let mut cursor = 0u64;
        for _ in 0..n_lazy {
            let gap = u.u64() % 65536;
            let width = (u.u64() % 65536).saturating_add(1);
            let start = cursor.saturating_add(gap);
            let end = start.saturating_add(width);
            if start < end {
                lazy_ranges.push(start..end);
                cursor = end;
            }
        }
        let normalized =
            mem::normalize_guest_dirty_runs(raw_runs, &extra_pages, &lazy_ranges, disk_size, ps);
        // Verify invariants: sorted, strictly non-overlapping/non-adjacent, within 0..disk_size,
        // and disjoint from every lazy range.
        for pair in normalized.windows(2) {
            assert!(pair[0].start < pair[0].end);
            assert!(pair[0].end < pair[1].start);
        }
        for r in &normalized {
            assert!(r.start < r.end);
            assert!(r.end <= disk_size);
            for lazy in &lazy_ranges {
                assert!(
                    r.end <= lazy.start || r.start >= lazy.end,
                    "normalized run {r:?} overlaps lazy range {lazy:?}"
                );
            }
        }
    });

    assert!(stats.executions > 0);
}
