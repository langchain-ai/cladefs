// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! The snapshot file without a machine: what is written, and every way a
//! file is refused.

use std::os::unix::fs::{MetadataExt, PermissionsExt};

use super::*;
use crate::arch::aarch64::layout::{RAM_ADDR, memory_layout, ram_regions};

/// A directory of the test's own under target/, removed when dropped.
struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Self {
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/snapshot-unit-tests")
            .join(name);
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn header(mem_size: u64) -> MachineHeader {
    MachineHeader {
        cpu_fingerprint: "f00d".into(),
        vcpus: 2,
        mem_size,
        layout: memory_layout(mem_size),
        balloon: false,
        network: false,
        disks: Vec::new(),
        extent_stores: Vec::new(),
        caller_data: CallerData::default(),
    }
}

/// RAM with a few pages written, the rest zero (holes in the file where the filesystem keeps
/// them: APFS's `SEEK_HOLE` finds none, so nothing here asserts any).
fn ram(mem_size: u64) -> GuestMemoryMmap {
    let ranges: Vec<(GuestAddress, usize)> = ram_regions(mem_size)
        .into_iter()
        .map(|(start, size)| (GuestAddress(start), size as usize))
        .collect();
    let mem = GuestMemoryMmap::from_ranges(&ranges).unwrap();
    use vm_memory::Bytes;
    mem.write_slice(b"first page", GuestAddress(RAM_ADDR)).unwrap();
    mem.write_slice(b"in the middle", GuestAddress(RAM_ADDR + mem_size / 2)).unwrap();
    mem.write_slice(b"last", GuestAddress(RAM_ADDR + mem_size - 4)).unwrap();
    mem
}

#[test]
fn a_snapshot_reads_back_what_was_written() {
    let dir = Dir::new("reads-back");
    let path = dir.0.join("s");
    let mem_size = 8 << 20;
    write(&path, &header(mem_size), b"", b"the rest", &ram(mem_size), SnapshotRam::Inline).unwrap();
    let s = Snapshot::open(&path).unwrap();
    assert_eq!(s.machine, header(mem_size));
    assert_eq!(s.config().vcpus, 2);
    assert!(s.config().network.is_none());
    assert_eq!(s.cpu_fingerprint(), "f00d");
    let mut rest = s.state();
    assert_eq!(rest.remaining(), 8);
    let mut b = [0; 8];
    for x in &mut b {
        *x = rest.u8().unwrap();
    }
    assert_eq!(&b, b"the rest");
    // RAM at its offset, 2 MiB aligned; zero pages are holes.
    let offset = s.ram_offsets()[0];
    assert_eq!(offset % RAM_ALIGN, 0);
    let file = std::fs::File::open(&path).unwrap();
    let mut page = [0; 13];
    file.read_exact_at(&mut page, offset + mem_size / 2).unwrap();
    assert_eq!(&page, b"in the middle");
    file.read_exact_at(&mut page[..4], offset + mem_size - 4).unwrap();
    assert_eq!(&page[..4], b"last");
    let meta = file.metadata().unwrap();
    assert_eq!(meta.len(), offset + mem_size);
    assert_eq!(meta.mode() & 0o777, 0o400, "read-only: clones map it");
}

/// RAM is one region, at an aligned offset.
#[test]
fn every_ram_region_has_its_place() {
    let layout = memory_layout(5 << 30);
    let offsets = ram_offsets(&layout, 4 << 20).unwrap();
    assert_eq!(
        offsets.iter().map(|(r, o)| (r.start, r.size, *o)).collect::<Vec<_>>(),
        [(RAM_ADDR, 5 << 30, 4 << 20)]
    );
}

/// Writing over an existing snapshot replaces the file (a new inode):
/// machines restored from the old one keep mapping theirs.
#[test]
fn a_new_snapshot_replaces_the_old_file() {
    let dir = Dir::new("replaces");
    let path = dir.0.join("s");
    let mem_size = 4 << 20;
    write(&path, &header(mem_size), b"", b"", &ram(mem_size), SnapshotRam::Inline).unwrap();
    let old = std::fs::metadata(&path).unwrap().ino();
    let held = std::fs::File::open(&path).unwrap();
    write(&path, &header(mem_size), b"", b"again", &ram(mem_size), SnapshotRam::Inline).unwrap();
    assert_ne!(std::fs::metadata(&path).unwrap().ino(), old);
    assert_eq!(held.metadata().unwrap().ino(), old);
    assert_eq!(std::fs::read_dir(&dir.0).unwrap().count(), 1, "no temporary file left");
}

fn refused(path: &Path) -> String {
    match Snapshot::open(path) {
        Err(Error::Snapshot(m)) => m,
        other => panic!("expected a refusal, got {other:?}"),
    }
}

#[test]
fn other_versions_and_damaged_files_are_refused() {
    let dir = Dir::new("refused");
    let path = dir.0.join("s");
    let mem_size = 4 << 20;
    write(&path, &header(mem_size), b"", b"state", &ram(mem_size), SnapshotRam::Inline).unwrap();
    let good = std::fs::read(&path).unwrap();
    let put = |bytes: &[u8]| {
        let p = dir.0.join("bad");
        let _ = std::fs::remove_file(&p);
        std::fs::write(&p, bytes).unwrap();
        p
    };

    // Another format version, older or newer: never read.
    for version in [0u32, FORMAT_VERSION + 1] {
        let mut bad = good.clone();
        bad[8..12].copy_from_slice(&version.to_le_bytes());
        let m = refused(&put(&bad));
        assert!(m.contains(&format!("format version {version}")), "{m}");
        assert!(m.contains("never converted"), "{m}");
    }
    // Not a snapshot at all; too short for a header.
    assert!(refused(&put(&b"#!/bin/sh\necho no snapshot\n".repeat(8))).contains("does not start"));
    assert!(refused(&put(&good[..40])).contains("shorter"));
    // A state whose checksum fails.
    let mut bad = good.clone();
    bad[HEADER_LEN + 3] ^= 1;
    assert!(refused(&put(&bad)).contains("checksum"));
    // A state length past the file.
    let mut bad = good.clone();
    bad[16..24].copy_from_slice(&u64::MAX.to_le_bytes());
    assert!(refused(&put(&bad)).contains("damaged"));
    // Cut short in its RAM.
    assert!(refused(&put(&good[..good.len() - 4096])).contains("before its RAM's end"));
    // A missing file is the OS's error.
    assert!(matches!(Snapshot::open(dir.0.join("missing")), Err(Error::Io { .. })));
}

#[test]
fn a_restore_for_another_machine_is_refused() {
    let dir = Dir::new("mismatch");
    let path = dir.0.join("s");
    let mem_size = 4 << 20;
    write(&path, &header(mem_size), b"", b"", &ram(mem_size), SnapshotRam::Inline).unwrap();
    let s = Snapshot::open(&path).unwrap();
    let config = s.config();
    let layout = |c: &MachineConfig| memory_layout(c.mem_size as u64);
    s.check(&config, &layout(&config)).unwrap();

    let other_vcpus = MachineConfig { vcpus: 1, ..config.clone() };
    let m = match s.check(&other_vcpus, &layout(&other_vcpus)) {
        Err(Error::Snapshot(m)) => m,
        other => panic!("{other:?}"),
    };
    assert!(m.contains("2 vCPUs") && m.contains("would have 1"), "{m}");

    let other_ram = MachineConfig { mem_size: 8 << 20, ..config.clone() };
    assert!(matches!(
        s.check(&other_ram, &layout(&other_ram)),
        Err(Error::Snapshot(m)) if m.contains("memory map")
    ));
    // The same RAM with another address map (as another libmachine might
    // lay it out) is refused too: the whole map is compared.
    let mut moved = layout(&config);
    moved.regions[1].start += 4096;
    assert!(matches!(
        s.check(&config, &moved),
        Err(Error::Snapshot(m)) if m.contains("memory map")
    ));
    let networked = MachineConfig {
        network: Some(crate::net::NetworkConfig::new(crate::net::EgressPolicy::deny_all())),
        ..config.clone()
    };
    assert!(matches!(
        s.check(&networked, &layout(&networked)),
        Err(Error::Snapshot(m)) if m.contains("network")
    ));
    assert!(matches!(
        s.check_cpu("beef"),
        Err(Error::Snapshot(m)) if m.contains("f00d") && m.contains("beef")
    ));
    s.check_cpu("f00d").unwrap();
}

/// Builds a snapshot file with a valid SHA-256 checksum over `machine` + `state` and the given
/// `ram_offset` (0 for split/ramless, nonzero for inline).
fn write_crafted_snapshot(path: &Path, machine: &MachineHeader, state: &[u8], ram_offset: u64) {
    let mut head = Encoder::default();
    machine.encode(&mut head);
    let mut all = head.finish();
    all.extend_from_slice(state);
    let mut header = Vec::with_capacity(HEADER_LEN);
    header.extend_from_slice(&MAGIC);
    header.extend_from_slice(&FORMAT_VERSION.to_le_bytes());
    header.extend_from_slice(&0u32.to_le_bytes());
    header.extend_from_slice(&(all.len() as u64).to_le_bytes());
    header.extend_from_slice(&ram_offset.to_le_bytes());
    header.extend_from_slice(&Sha256::digest(&all));
    assert_eq!(header.len(), HEADER_LEN);
    let mut file = File::create(path).unwrap();
    file.write_all(&header).unwrap();
    file.write_all(&all).unwrap();
}

/// An untrusted snapshot whose RAM region sizes overflow u64 in `ram_offsets`, `flat_offsets`, or
/// `Snapshot::open_parts` must be refused with `Error::Snapshot`, never panic or wrap around
/// `ram_len < end`.
#[test]
fn snapshot_ram_region_size_overflow_is_refused() {
    let dir = Dir::new("ram-overflow");
    let page = crate::sys::page_size() as u64;

    // 1. Split snapshot: two RAM regions whose sizes sum to 2^64 (wraps to 0 in release,
    // panics in debug) against a 1-page RAM file.
    let mut split_hdr = header(4 << 20);
    split_hdr.layout = MemoryLayout {
        regions: vec![
            MemoryRegion::new(RAM_ADDR, u64::MAX - page + 1, RegionKind::Ram),
            MemoryRegion::new(RAM_ADDR + page, page, RegionKind::Ram),
        ],
    };
    let split_state = dir.0.join("split.snap");
    let split_ram = dir.0.join("split.mem");
    write_crafted_snapshot(&split_state, &split_hdr, b"", 0);
    File::create(&split_ram).unwrap().set_len(page).unwrap();
    assert!(
        matches!(Snapshot::open_split(&split_state, &split_ram), Err(Error::Snapshot(_))),
        "overflowing split RAM regions must be refused"
    );

    // 2. Inline snapshot: RAM region size near u64::MAX hits `(at + r.size).next_multiple_of(RAM_ALIGN)`
    // which panics even in release builds when `at + r.size > u64::MAX - (RAM_ALIGN - 1)`.
    let mut inline_hdr = header(4 << 20);
    inline_hdr.layout = MemoryLayout {
        regions: vec![MemoryRegion::new(RAM_ADDR, u64::MAX - RAM_ALIGN, RegionKind::Ram)],
    };
    let inline_path = dir.0.join("inline.snap");
    write_crafted_snapshot(&inline_path, &inline_hdr, b"", RAM_ALIGN);
    assert!(
        matches!(Snapshot::open(&inline_path), Err(Error::Snapshot(_))),
        "overflowing inline RAM region must be refused"
    );
}

/// This process's peak resident memory, in bytes (`ru_maxrss`: bytes on macOS, KiB on Linux).
fn peak_resident() -> u64 {
    // SAFETY: Fills a struct of this frame's.
    let usage = unsafe {
        let mut usage = std::mem::zeroed::<libc::rusage>();
        assert_eq!(libc::getrusage(libc::RUSAGE_SELF, &mut usage), 0);
        usage
    };
    let unit = if cfg!(target_os = "macos") { 1 } else { 1024 };
    usage.ru_maxrss as u64 * unit
}

/// A tiny sparse snapshot file declaring a huge `state_len` (256 MiB) must be refused without
/// allocating and faulting hundreds of MiB of heap memory before verifying the checksum.
#[test]
fn snapshot_state_len_is_bounded_before_allocating() {
    const CLAIMED_STATE: u64 = 256 << 20;
    let dir = Dir::new("huge-state");
    let path = dir.0.join("sparse.snap");
    let mut header = Vec::with_capacity(HEADER_LEN);
    header.extend_from_slice(&MAGIC);
    header.extend_from_slice(&FORMAT_VERSION.to_le_bytes());
    header.extend_from_slice(&0u32.to_le_bytes());
    header.extend_from_slice(&CLAIMED_STATE.to_le_bytes());
    header.extend_from_slice(&0u64.to_le_bytes()); // split/without-ram
    header.extend_from_slice(&[0u8; 32]); // bogus checksum
    let mut file = File::create(&path).unwrap();
    file.write_all(&header).unwrap();
    file.set_len(HEADER_LEN as u64 + CLAIMED_STATE).unwrap();
    drop(file);

    let before = peak_resident();
    let res = Snapshot::open_without_ram(&path);
    let grew_mib = peak_resident().saturating_sub(before) >> 20;
    assert!(matches!(res, Err(Error::Snapshot(_))), "expected refusal, got {res:?}");
    assert!(grew_mib < 64, "allocating untrusted state_len grew RSS by {grew_mib} MiB");
}

#[test]
fn snapshot_open_without_ram_refuses_overflowing_regions_and_total_ram() {
    let dir = Dir::new("without-ram-overflow");
    let page = crate::sys::page_size() as u64;

    // 1. Overflowing RAM total across two non-overflowing individual RAM regions.
    let mut ram_total_hdr = header(4 << 20);
    ram_total_hdr.layout = MemoryLayout {
        regions: vec![
            MemoryRegion::new(0, (1u64 << 63) + page, RegionKind::Ram),
            MemoryRegion::new(0, 1u64 << 63, RegionKind::Ram),
        ],
    };
    let p1 = dir.0.join("ram-total.snap");
    write_crafted_snapshot(&p1, &ram_total_hdr, b"", 0);
    assert!(matches!(Snapshot::open_without_ram(&p1), Err(Error::Snapshot(_))));

    // 2. Overflowing non-RAM (MMIO) region address.
    let mut mmio_hdr = header(4 << 20);
    mmio_hdr.layout.regions.push(MemoryRegion::new(u64::MAX - 15, 32, RegionKind::Mmio64));
    let p2 = dir.0.join("mmio-overflow.snap");
    write_crafted_snapshot(&p2, &mmio_hdr, b"", 0);
    assert!(matches!(Snapshot::open_without_ram(&p2), Err(Error::Snapshot(_))));
}

#[test]
fn snapshot_write_enforces_state_len_cap_without_clobbering_existing_files() {
    let dir = Dir::new("state-cap");
    let path = dir.0.join("snap");
    let ram_path = dir.0.join("snap.mem");
    let mem = ram(4 << 20);

    // Write a valid initial split snapshot.
    let initial = header(4 << 20);
    write(&path, &initial, b"", b"good", &mem, SnapshotRam::File(&ram_path)).unwrap();
    let opened = Snapshot::open_split(&path, &ram_path).unwrap();
    assert_eq!(opened.state.as_slice(), b"good");

    // Measure overhead of encoding `initial` with empty state, then test exact MAX_STATE_LEN
    // boundary and MAX_STATE_LEN + 1 refusal.
    let mut enc = Encoder::default();
    initial.encode(&mut enc);
    let head_len = enc.finish().len();
    let max_state = vec![0x55u8; (MAX_STATE_LEN as usize) - head_len];
    let exact_path = dir.0.join("exact.snap");
    write(&exact_path, &initial, b"", &max_state, &mem, SnapshotRam::Kept).unwrap();
    let exact_opened = Snapshot::open_without_ram(&exact_path).unwrap();
    assert_eq!(exact_opened.state.len(), max_state.len());

    // One byte over MAX_STATE_LEN must fail before touching either existing file.
    let too_big = vec![0x55u8; (MAX_STATE_LEN as usize) - head_len + 1];
    let err =
        write(&path, &initial, b"", &too_big, &mem, SnapshotRam::File(&ram_path)).unwrap_err();
    assert!(matches!(err, Error::Snapshot(_)), "expected Snapshot error, got {err:?}");

    // Oversized caller_data is refused before encoding or copying (review 367 #2171).
    let huge_caller = vec![0x77u8; (MAX_STATE_LEN as usize) + 1];
    let err =
        write(&path, &initial, &huge_caller, b"", &mem, SnapshotRam::File(&ram_path)).unwrap_err();
    assert!(matches!(err, Error::Snapshot(_)), "expected Snapshot error, got {err:?}");

    // Existing split snapshot remains intact and readable.
    let still_good = Snapshot::open_split(&path, &ram_path).unwrap();
    assert_eq!(still_good.state.as_slice(), b"good");
}

/// Genuine older version 6 snapshots whose checksummed state exceeded `MAX_STATE_LEN`
/// (for instance via large `caller_data`) remain readable via bounded SHA-256 verification
/// (review 367 #2164).
#[test]
fn genuine_legacy_v6_snapshot_over_max_state_len_stays_readable() {
    let dir = Dir::new("legacy-large-v6");
    let path = dir.0.join("legacy.snap");
    let mut hdr = header(4 << 20);
    hdr.caller_data = CallerData::Owned(vec![0x42u8; (MAX_STATE_LEN as usize) + 4096]);
    write_crafted_snapshot(&path, &hdr, b"tail", 0);

    let opened = Snapshot::open_without_ram(&path).unwrap();
    // Truncating and overwriting the original snapshot file must NOT corrupt or SIGBUS the
    // opened snapshot's verified legacy `caller_data` (review 371 #2206).
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::write(&path, b"truncated").unwrap();
    assert_eq!(opened.caller_data().len(), (MAX_STATE_LEN as usize) + 4096);
    assert!(opened.caller_data().iter().all(|&b| b == 0x42));
    assert_eq!(opened.state.as_slice(), b"tail");
}

/// Genuine older version 6 snapshots whose extent mapping table exceeded `MAX_STATE_LEN` (16 MiB)
/// while staying within `virtio_extent::persist::MAX_STATE_BYTES` (64 MiB) remain readable even
/// with empty `caller_data` (review 371 #2205).
#[test]
fn genuine_legacy_v6_snapshot_with_large_extent_table_stays_readable() {
    let dir = Dir::new("legacy-large-extent-v6");
    let path = dir.0.join("legacy-extent.snap");
    let mut hdr = header(4 << 20);
    // ~450_000 mappings -> ~19.8 MiB (> 16 MiB MAX_STATE_LEN, < 64 MiB MAX_STATE_BYTES).
    let mappings = vec![
        virtio_extent::persist::MappingState {
            window_offset: 0,
            len: 4096,
            contents: virtio_extent::persist::MappingContentsState::Extent {
                cell: 1,
                sequence: 1,
                offset: 0,
            },
        };
        450_000
    ];
    hdr.extent_stores.push(StoredExtentState::Decoded(virtio_extent::persist::State {
        config: virtio_extent::persist::ConfigState {
            id: "dev0".into(),
            tag: "root".into(),
            path_on_host: "cell:1:1".into(),
            capacity: 1 << 30,
            dax_window_size: Some(1 << 30),
            dax_private_max_bytes: None,
            cladefsd_socket: "/tmp/cladefsd.sock".into(),
            cache_type: virtio_extent::CacheType::Writeback,
            stream: None,
            disk: true,
        },
        window_addr: Some(0x1_0000_0000),
        target: cladefs::CellSnapshot::Version(cladefs::CellVersion {
            tenant: 1,
            cell: 1,
            version: 1,
        }),
        mappings,
        frozen: true,
    }));
    write_crafted_snapshot(&path, &hdr, b"tail", 0);

    let opened = Snapshot::open_without_ram(&path).unwrap();
    assert_eq!(opened.machine.extent_stores.len(), 1);
    assert!(
        matches!(opened.machine.extent_stores[0], StoredExtentState::Lazy { .. }),
        "large legacy extent table must be retained lazily in private file-backed storage"
    );
    assert!(opened.config().extent_stores[0].disk);
    assert!(opened.caller_data().is_empty());
    assert_eq!(opened.state.as_slice(), b"tail");

    // External truncation/overwrite after open must not affect lazy decode.
    std::fs::write(&path, b"corrupted").unwrap();
    let decoded = opened.extent_states()[0].decode().unwrap();
    assert_eq!(decoded.mappings.len(), 450_000);
    assert!(decoded.config.disk);
}

/// A checksum-consistent 256 MiB sparse file with invalid state must be rejected without
/// allocating or faulting the full buffer into host RAM (review 370 #2193).
#[test]
fn checksum_valid_sparse_state_is_rejected_without_allocating() {
    const CLAIMED_STATE: u64 = 256 << 20;
    let dir = Dir::new("valid-sha-sparse");
    let path = dir.0.join("sparse-valid-sha.snap");

    // Compute the real SHA-256 of 256 MiB of zeros in a tiny 64 KiB buffer.
    let mut hasher = Sha256::new();
    let zeros = [0u8; 64 * 1024];
    let mut left = CLAIMED_STATE;
    while left > 0 {
        let n = (left as usize).min(zeros.len());
        hasher.update(&zeros[..n]);
        left -= n as u64;
    }
    let digest = hasher.finalize();

    let mut header = Vec::with_capacity(HEADER_LEN);
    header.extend_from_slice(&MAGIC);
    header.extend_from_slice(&FORMAT_VERSION.to_le_bytes());
    header.extend_from_slice(&0u32.to_le_bytes());
    header.extend_from_slice(&CLAIMED_STATE.to_le_bytes());
    header.extend_from_slice(&0u64.to_le_bytes());
    header.extend_from_slice(&digest);
    let mut file = File::create(&path).unwrap();
    file.write_all(&header).unwrap();
    file.set_len(HEADER_LEN as u64 + CLAIMED_STATE).unwrap();
    drop(file);

    let before = peak_resident();
    let res = Snapshot::open_without_ram(&path);
    let grew_mib = peak_resident().saturating_sub(before) >> 20;
    assert!(matches!(res, Err(Error::Snapshot(_))), "expected refusal, got {res:?}");
    assert!(grew_mib < 16, "checksum-valid invalid sparse state grew RSS by {grew_mib} MiB");
}

/// An extent store whose DAX mapping table alone exceeds `MAX_STATE_LEN` must be refused by
/// `encode_bounded` preflight before allocating an oversized serialized buffer (review 370 #2194).
#[test]
fn oversized_extent_store_mappings_are_refused_before_allocating() {
    let dir = Dir::new("huge-extent-state");
    let path = dir.0.join("snap");
    let mem = ram(4 << 20);
    let mut hdr = header(4 << 20);
    // Each `MappingStateV2` serializes to 44 bytes (u64 + u64 + u32 tag + 3*u64);
    // 450_000 mappings is ~19.8 MiB > MAX_STATE_LEN (16 MiB).
    let mappings = vec![
        virtio_extent::persist::MappingState {
            window_offset: 0,
            len: 4096,
            contents: virtio_extent::persist::MappingContentsState::Extent {
                cell: 1,
                sequence: 1,
                offset: 0,
            },
        };
        450_000
    ];
    hdr.extent_stores.push(StoredExtentState::Decoded(virtio_extent::persist::State {
        config: virtio_extent::persist::ConfigState {
            id: "dev0".into(),
            tag: "root".into(),
            path_on_host: "cell:1:1".into(),
            capacity: 1 << 30,
            dax_window_size: Some(1 << 30),
            dax_private_max_bytes: None,
            cladefsd_socket: "/tmp/cladefsd.sock".into(),
            cache_type: virtio_extent::CacheType::Writeback,
            stream: None,
            disk: false,
        },
        window_addr: Some(0x1_0000_0000),
        target: cladefs::CellSnapshot::Version(cladefs::CellVersion {
            tenant: 1,
            cell: 1,
            version: 1,
        }),
        mappings,
        frozen: true,
    }));
    let err = write(&path, &hdr, b"", b"", &mem, SnapshotRam::Kept).unwrap_err();
    assert!(matches!(err, Error::Snapshot(_)), "expected Snapshot error, got {err:?}");
    assert!(!path.exists(), "refused snapshot must not create target file");
}

/// `Encoder::count` refuses lengths past `u32::MAX` cleanly via `finish_checked` instead of
/// panicking (review 367 #2171).
#[test]
fn encoder_count_overflow_returns_snapshot_error_instead_of_panicking() {
    let mut enc = Encoder::capped(1024);
    enc.count((u32::MAX as usize) + 1);
    assert!(matches!(enc.finish_checked(), Err(Error::Snapshot(_))));
}

/// Snapshots declaring more devices than PCI bus 0 holds (31, including Rng + Vsock) are refused
/// on both bounded and legacy open paths before scanning extent-store bodies (review 374 #2253).
#[test]
fn legacy_snapshot_with_impossible_pci_topology_is_refused() {
    let dir = Dir::new("impossible-pci");
    let path = dir.0.join("too-many-pci.snap");
    let mut enc = Encoder::default();
    let hdr = header(4 << 20);
    enc.str(&hdr.cpu_fingerprint);
    enc.u32(hdr.vcpus);
    enc.u64(hdr.mem_size);
    enc.count(hdr.layout.regions.len());
    for r in &hdr.layout.regions {
        enc.u64(r.start);
        enc.u64(r.size);
        enc.u8(kind_code(r.kind));
    }
    enc.bool(false); // balloon
    enc.bool(false); // network
    enc.count(0); // disks
    // 2 fixed (Rng + Vsock) + 30 extent stores = 32 > 31 max PCI devices.
    enc.count(30);
    // Pad past MAX_STATE_LEN so open_without_ram enters open_legacy_state.
    let mut payload = enc.finish();
    payload.resize((MAX_STATE_LEN as usize) + 4096, 0);
    let digest = Sha256::digest(&payload);
    let mut file = File::create(&path).unwrap();
    file.write_all(&MAGIC).unwrap();
    file.write_all(&FORMAT_VERSION.to_le_bytes()).unwrap();
    file.write_all(&0u32.to_le_bytes()).unwrap();
    file.write_all(&(payload.len() as u64).to_le_bytes()).unwrap();
    file.write_all(&0u64.to_le_bytes()).unwrap();
    file.write_all(&digest).unwrap();
    file.write_all(&payload).unwrap();
    drop(file);

    let err = Snapshot::open_without_ram(&path).unwrap_err();
    assert!(
        matches!(&err, Error::Snapshot(m) if m.contains("PCI topology")),
        "expected PCI topology refusal, got {err:?}"
    );
}

/// Two-file split snapshots refuse aliased destinations (including `./` and symlinked parent
/// dirs) and refuse overwriting existing files so a late failure never splits a snapshot pair
/// (review 374 #2250, #2256).
#[test]
fn split_snapshot_refuses_aliased_and_existing_destinations() {
    let dir = Dir::new("split-guard");
    let mem = ram(4 << 20);
    let hdr = header(4 << 20);

    // Direct aliasing and `./`-normalized aliasing must both be refused before creating files.
    let same = dir.0.join("same");
    let same_dot = dir.0.join(".").join("same");
    let err = write(&same, &hdr, b"", b"a", &mem, SnapshotRam::File(&same_dot)).unwrap_err();
    assert!(matches!(&err, Error::Snapshot(m) if m.contains("alias")), "got {err:?}");
    assert!(!same.exists());

    // First split snapshot succeeds; second write to same paths must be refused and preserve pair.
    let state_path = dir.0.join("snap");
    let ram_path = dir.0.join("snap.mem");
    write(&state_path, &hdr, b"", b"first", &mem, SnapshotRam::File(&ram_path)).unwrap();
    let err =
        write(&state_path, &hdr, b"", b"second", &mem, SnapshotRam::File(&ram_path)).unwrap_err();
    assert!(matches!(&err, Error::Snapshot(m) if m.contains("already exists")), "got {err:?}");
    let opened = Snapshot::open_split(&state_path, &ram_path).unwrap();
    assert_eq!(opened.state.as_slice(), b"first");
}

/// When `publish_pair_exclusive` fails to link `state` after `ram` was linked, `ram` is rolled
/// back cleanly and `state_published` stays false (review 374 #2250, #2252).
#[test]
fn publish_pair_exclusive_rolls_back_ram_when_state_link_fails() {
    let dir = Dir::new("pair-rollback");
    let state_path = dir.0.join("snap");
    let ram_path = dir.0.join("snap.mem");
    let (state_anchor, ram_anchor) = validate_pair_destinations(&state_path, &ram_path).unwrap();
    let staged_state =
        StagedFile::create_at_anchor(state_anchor, 0o400, |mut f| f.write_all(b"state")).unwrap();
    let staged_ram =
        StagedFile::create_at_anchor(ram_anchor, 0o400, |mut f| f.write_all(b"ram")).unwrap();

    // Race an existing file into place at `state_path` right before publication.
    std::fs::write(&state_path, b"raced").unwrap();

    let mut state_published = false;
    let err = publish_pair_exclusive(staged_ram, staged_state, &mut state_published).unwrap_err();
    assert!(matches!(&err, Error::Snapshot(m) if m.contains("already exists")), "got {err:?}");
    assert!(!state_published, "state was not published");
    assert!(!ram_path.exists(), "newly linked RAM must be rolled back when state link fails");
    assert_eq!(std::fs::read(&state_path).unwrap(), b"raced", "pre-existing file untouched");
    assert_eq!(std::fs::read_dir(&dir.0).unwrap().count(), 1, "no temporary files left behind");
}

/// A failed `openat(O_CREAT | O_EXCL)` collision must not unlink a pre-existing entry at that
/// temporary name (review 374 #2254).
#[test]
fn staged_file_collision_does_not_unlink_unowned_entry() {
    let dir = Dir::new("staged-collision");
    let dest = dir.0.join("snap");
    let collide_name = CString::new(".lmsnap.collide.tmp").unwrap();
    let collide_path = dir.0.join(".lmsnap.collide.tmp");
    std::fs::write(&collide_path, b"keep-me").unwrap();

    let anchor = DirAnchor::open(&dest).unwrap();
    let err = StagedFile::create_named_at_anchor(anchor, collide_name, 0o400, |mut f| {
        f.write_all(b"new").map_err(|source| Error::Io { path: PathBuf::new(), source })
    })
    .err()
    .expect("colliding exclusive create must fail");
    assert!(
        matches!(&err, Error::Io { source, .. } if source.kind() == std::io::ErrorKind::AlreadyExists),
        "got {err:?}"
    );
    assert_eq!(std::fs::read(&collide_path).unwrap(), b"keep-me", "pre-existing entry intact");
}

/// `StagedFile` anchors its parent directory via an open directory descriptor so renaming the
/// parent directory between staging and publish/drop still publishes or cleans up in the original
/// directory (review 374 #2255).
#[test]
fn staged_file_anchored_to_dir_fd_survives_directory_rename() {
    let root = Dir::new("anchored-rename");
    let dir_a = root.0.join("a");
    let dir_b = root.0.join("b");
    std::fs::create_dir(&dir_a).unwrap();

    let pub_anchor = DirAnchor::open(&dir_a.join("published")).unwrap();
    let staged_pub =
        StagedFile::create_at_anchor(pub_anchor, 0o400, |mut f| f.write_all(b"ok")).unwrap();
    let drop_anchor = DirAnchor::open(&dir_a.join("aborted")).unwrap();
    let staged_drop =
        StagedFile::create_at_anchor(drop_anchor, 0o400, |mut f| f.write_all(b"bye")).unwrap();

    // Move parent directory while staged files are live (simulating a callback moving cwd/paths).
    std::fs::rename(&dir_a, &dir_b).unwrap();

    let mut state_published = false;
    staged_pub.publish_replace(&mut state_published).unwrap();
    assert!(state_published);
    drop(staged_drop);

    assert_eq!(std::fs::read(dir_b.join("published")).unwrap(), b"ok");
    assert_eq!(
        std::fs::read_dir(&dir_b).unwrap().count(),
        1,
        "aborted temp file cleaned up inside renamed directory"
    );
}
