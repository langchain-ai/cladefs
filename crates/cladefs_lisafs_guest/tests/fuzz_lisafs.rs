// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Coverage-guided fuzz tests for the LISAFS wire codec, superblock parser, and stateful server.

use cladefs_lisafs_guest::wire::{
    self, CHANNEL_HEADER_LEN, ChannelHeader, ChannelResp, CreateCommon, Cursor, Dirent64,
    ErrorResp, FIEMAP_EXTENT_LAST, FIEMAP_EXTENT_SHARED, FIEMAP_EXTENT_UNWRITTEN, FiemapExtentWire,
    FiemapReq, FiemapResp, Inode, MAX_BATCH_FDS, MAX_WALK_COMPONENTS, MID_CLOSE, MID_ERROR,
    MID_FALLOCATE, MID_FGET_XATTR, MID_FLIST_XATTR, MID_FLUSH, MID_FREMOVE_XATTR, MID_FSET_XATTR,
    MID_FSTAT, MID_FSTAT_FS, MID_FSYNC, MID_GETDENTS64, MID_INTERNAL_FIEMAP,
    MID_INTERNAL_PREAD_SHM, MID_INTERNAL_PWRITE_SHM, MID_INTERNAL_SHM_INIT, MID_INTERNAL_SHUTDOWN,
    MID_INTERNAL_SYNCFS, MID_LINK_AT, MID_MKDIR_AT, MID_MKNOD_AT, MID_MOUNT, MID_OPEN_AT,
    MID_OPEN_CREATE_AT, MID_PREAD, MID_PWRITE, MID_READ_LINK_AT, MID_RENAME_AT, MID_RENAME_AT2,
    MID_SET_STAT, MID_SYMLINK_AT, MID_UNLINK_AT, MID_WALK, MID_WALK_STAT, MessageLimit, MountResp,
    SOCK_HEADER_LEN, STATX_BASIC_STATS, STATX_MODE, STATX_SIZE, SetStatReq, SetStatResp,
    ShmInitReq, ShmInitResp, ShmIoReq, SockHeader, StatFs, Statx, StatxTimestamp, Writer,
};
use cladefs_lisafs_guest::{
    EXT4_FEATURE_INCOMPAT_64BIT, EXT4_SUPER_MAGIC, compute_ext4_growfs_target_blocks,
    compute_growfs_target_blocks, parse_ext4_superblock_geometry,
};
use fuzz_engine::{FuzzConfig, InputCursor};
use std::time::Duration;

#[global_allocator]
static ALLOCATOR: fuzz_engine::BoundedAlloc = fuzz_engine::BoundedAlloc;

fn wire_seeds() -> Vec<Vec<u8>> {
    let mut seeds = vec![Vec::new(), vec![0u8; 8], vec![0xffu8; 32]];

    // Tag-prefixed seeds targeting each decoder branch directly.
    let mut w = Writer::new();
    let sample_statx = Statx {
        mask: STATX_BASIC_STATS,
        blksize: 4096,
        nlink: 1,
        mode: 0o100644,
        ino: 42,
        size: 8192,
        blocks: 16,
        atime: StatxTimestamp { sec: 1_700_000_000, nsec: 123 },
        ..Statx::default()
    };
    let sample_inode = Inode { control_fd: 1, stat: sample_statx };
    let mount = MountResp {
        root: sample_inode,
        max_message_size: MessageLimit::DEFAULT,
        supported_ms: vec![MID_MOUNT, MID_WALK, MID_OPEN_AT, MID_PREAD, MID_PWRITE],
    };
    w.u8(0);
    mount.encode(&mut w).expect("mount seed");
    seeds.push(w.into_vec());

    let mut w = Writer::new();
    w.u8(1);
    FiemapResp {
        dev_major: 253,
        dev_minor: 0,
        ino: 99,
        file_size: 65_536,
        complete: true,
        extents: vec![
            FiemapExtentWire {
                logical: 0,
                physical: 4096,
                length: 4096,
                flags: FIEMAP_EXTENT_SHARED,
            },
            FiemapExtentWire {
                logical: 4096,
                physical: 8192,
                length: 4096,
                flags: FIEMAP_EXTENT_UNWRITTEN | FIEMAP_EXTENT_LAST,
            },
        ],
    }
    .encode(&mut w)
    .expect("fiemap seed");
    seeds.push(w.into_vec());

    let mut w = Writer::new();
    w.u8(2);
    SetStatReq {
        fd: 1,
        mask: STATX_MODE | STATX_SIZE,
        mode: 0o600,
        uid: 0,
        gid: 0,
        size: 1024,
        atime_sec: 1,
        atime_nsec: 2,
        mtime_sec: 3,
        mtime_nsec: 4,
    }
    .encode(&mut w);
    seeds.push(w.into_vec());

    let mut w = Writer::new();
    w.u8(3);
    Dirent64 {
        ino: 7,
        dev_minor: 1,
        dev_major: 2,
        off: 32,
        d_type: 8,
        name: b"hello.txt".to_vec(),
    }
    .encode(&mut w)
    .expect("dirent seed");
    seeds.push(w.into_vec());

    let mut w = Writer::new();
    w.u8(4);
    w.string_array(&[b"dir", b"sub", b"file"]).expect("string array seed");
    seeds.push(w.into_vec());

    let mut w = Writer::new();
    w.u8(5);
    w.fd_array(&[1, 2, 3, 4]).expect("fd array seed");
    seeds.push(w.into_vec());

    // Valid 1024-byte ext4 superblock seed (both 32-bit and 64-bit variants).
    let mut sb = vec![0u8; 1025];
    sb[0] = 6;
    sb[1 + 0x38..1 + 0x3a].copy_from_slice(&EXT4_SUPER_MAGIC.to_le_bytes());
    sb[1 + 0x18..1 + 0x1c].copy_from_slice(&2u32.to_le_bytes());
    sb[1 + 0x04..1 + 0x08].copy_from_slice(&8192u32.to_le_bytes());
    sb[1 + 0x60..1 + 0x64].copy_from_slice(&EXT4_FEATURE_INCOMPAT_64BIT.to_le_bytes());
    sb[1 + 0x150..1 + 0x154].copy_from_slice(&1u32.to_le_bytes());
    seeds.push(sb);

    seeds
}

fn wire_dictionary() -> Vec<Vec<u8>> {
    let mut dict = vec![
        EXT4_SUPER_MAGIC.to_le_bytes().to_vec(),
        EXT4_FEATURE_INCOMPAT_64BIT.to_le_bytes().to_vec(),
        b"..".to_vec(),
        b".".to_vec(),
        b"/".to_vec(),
        vec![0],
    ];
    for &mid in &[
        MID_ERROR,
        MID_MOUNT,
        MID_FSTAT,
        MID_SET_STAT,
        MID_WALK,
        MID_WALK_STAT,
        MID_OPEN_AT,
        MID_OPEN_CREATE_AT,
        MID_CLOSE,
        MID_FSYNC,
        MID_PWRITE,
        MID_PREAD,
        MID_MKDIR_AT,
        MID_MKNOD_AT,
        MID_SYMLINK_AT,
        MID_LINK_AT,
        MID_FSTAT_FS,
        MID_FALLOCATE,
        MID_READ_LINK_AT,
        MID_FLUSH,
        MID_UNLINK_AT,
        MID_RENAME_AT,
        MID_RENAME_AT2,
        MID_GETDENTS64,
        MID_FGET_XATTR,
        MID_FSET_XATTR,
        MID_FLIST_XATTR,
        MID_FREMOVE_XATTR,
        MID_INTERNAL_FIEMAP,
        MID_INTERNAL_SHUTDOWN,
        MID_INTERNAL_SYNCFS,
        MID_INTERNAL_SHM_INIT,
        MID_INTERNAL_PREAD_SHM,
        MID_INTERNAL_PWRITE_SHM,
    ] {
        dict.push(mid.to_le_bytes().to_vec());
    }
    dict
}

#[test]
fn fuzz_lisafs_wire_and_superblock() {
    let cfg = FuzzConfig::new("cladefs_lisafs_wire")
        .max_len(16 * 1024)
        .heap_limit_bytes(32 * 1024 * 1024)
        .max_duration(Duration::from_secs(3))
        .seeds(wire_seeds())
        .dictionary(wire_dictionary());

    let stats = fuzz_engine::run(cfg, |input| {
        let Some((&selector, payload)) = input.split_first() else {
            return;
        };

        // Always exercise fixed-size framing headers and path safety check.
        if let Some((hdr, _)) = payload.split_first_chunk::<SOCK_HEADER_LEN>() {
            let decoded = SockHeader::decode(hdr);
            assert_eq!(SockHeader::decode(&decoded.encode()), decoded);
        }
        if let Some((hdr, _)) = payload.split_first_chunk::<CHANNEL_HEADER_LEN>() {
            let decoded = ChannelHeader::decode(hdr);
            assert_eq!(ChannelHeader::decode(&decoded.encode()), decoded);
        }
        if wire::is_safe_name(payload) {
            assert!(!payload.is_empty());
            assert_ne!(payload, b".");
            assert_ne!(payload, b"..");
            assert!(!payload.contains(&b'/'));
            assert!(!payload.contains(&0));
        }

        // Dispatch by selector across every LISAFS wire type and roundtrip-verify every `Ok`.
        match selector % 12 {
            0 => {
                if let Ok(v) = MountResp::decode(&mut Cursor::new(payload)) {
                    let mut w = Writer::new();
                    v.encode(&mut w).expect("decoded MountResp re-encodes");
                    let v2 = MountResp::decode(&mut Cursor::new(w.as_slice()))
                        .expect("re-encoded MountResp decodes");
                    assert_eq!(v, v2);
                }
            }
            1 => {
                if let Ok(v) = FiemapResp::decode(&mut Cursor::new(payload)) {
                    let mut w = Writer::new();
                    v.encode(&mut w).expect("decoded FiemapResp re-encodes");
                    let v2 = FiemapResp::decode(&mut Cursor::new(w.as_slice()))
                        .expect("re-encoded FiemapResp decodes");
                    assert_eq!(v, v2);
                }
                if let Ok(v) = FiemapReq::decode(&mut Cursor::new(payload)) {
                    let mut w = Writer::new();
                    v.encode(&mut w);
                    assert_eq!(FiemapReq::decode(&mut Cursor::new(w.as_slice())).unwrap(), v);
                }
            }
            2 => {
                if let Ok(v) = SetStatReq::decode(&mut Cursor::new(payload)) {
                    let mut w = Writer::new();
                    v.encode(&mut w);
                    assert_eq!(SetStatReq::decode(&mut Cursor::new(w.as_slice())).unwrap(), v);
                }
                if let Ok(v) = SetStatResp::decode(&mut Cursor::new(payload)) {
                    let mut w = Writer::new();
                    v.encode(&mut w);
                    assert_eq!(SetStatResp::decode(&mut Cursor::new(w.as_slice())).unwrap(), v);
                }
            }
            3 => {
                if let Ok(v) = Dirent64::decode(&mut Cursor::new(payload)) {
                    let mut w = Writer::new();
                    v.encode(&mut w).expect("decoded Dirent64 re-encodes");
                    assert_eq!(v.encoded_len().expect("encoded_len"), w.len());
                    assert_eq!(Dirent64::decode(&mut Cursor::new(w.as_slice())).unwrap(), v);
                }
            }
            4 => {
                if let Ok(items) = Cursor::new(payload).string_array(MAX_WALK_COMPONENTS) {
                    let mut w = Writer::new();
                    w.string_array(&items).expect("decoded string_array re-encodes");
                    let items2 = Cursor::new(w.as_slice())
                        .string_array(MAX_WALK_COMPONENTS)
                        .expect("re-encoded string_array decodes");
                    assert_eq!(items, items2);
                }
                let _s = Cursor::new(payload).sized_str();
            }
            5 => {
                if let Ok(fds) = Cursor::new(payload).fd_array(MAX_BATCH_FDS) {
                    let mut w = Writer::new();
                    w.fd_array(&fds).expect("decoded fd_array re-encodes");
                    let fds2 = Cursor::new(w.as_slice())
                        .fd_array(MAX_BATCH_FDS)
                        .expect("re-encoded fd_array decodes");
                    assert_eq!(fds, fds2);
                }
            }
            6 => {
                if let Ok((bs, blocks)) = parse_ext4_superblock_geometry(payload) {
                    assert!(bs.is_power_of_two() && (1024..=65_536).contains(&bs));
                    assert!(blocks > 0);
                }
            }
            7 => {
                if let Ok(v) = Statx::decode(&mut Cursor::new(payload)) {
                    let mut w = Writer::new();
                    v.encode(&mut w);
                    assert_eq!(Statx::decode(&mut Cursor::new(w.as_slice())).unwrap(), v);
                }
                if let Ok(v) = Inode::decode(&mut Cursor::new(payload)) {
                    let mut w = Writer::new();
                    v.encode(&mut w);
                    assert_eq!(Inode::decode(&mut Cursor::new(w.as_slice())).unwrap(), v);
                }
            }
            8 => {
                if let Ok(v) = CreateCommon::decode(&mut Cursor::new(payload)) {
                    let mut w = Writer::new();
                    v.encode(&mut w);
                    assert_eq!(CreateCommon::decode(&mut Cursor::new(w.as_slice())).unwrap(), v);
                }
                if let Ok(v) = StatFs::decode(&mut Cursor::new(payload)) {
                    let mut w = Writer::new();
                    v.encode(&mut w);
                    assert_eq!(StatFs::decode(&mut Cursor::new(w.as_slice())).unwrap(), v);
                }
            }
            9 => {
                if let Ok(v) = ChannelResp::decode(&mut Cursor::new(payload)) {
                    let mut w = Writer::new();
                    v.encode(&mut w);
                    assert_eq!(ChannelResp::decode(&mut Cursor::new(w.as_slice())).unwrap(), v);
                }
                if let Ok(v) = ErrorResp::decode(&mut Cursor::new(payload)) {
                    let mut w = Writer::new();
                    v.encode(&mut w);
                    assert_eq!(ErrorResp::decode(&mut Cursor::new(w.as_slice())).unwrap(), v);
                }
            }
            10 => {
                if let Ok(v) = ShmInitReq::decode(&mut Cursor::new(payload)) {
                    let mut w = Writer::new();
                    v.encode(&mut w);
                    assert_eq!(ShmInitReq::decode(&mut Cursor::new(w.as_slice())).unwrap(), v);
                }
                if let Ok(v) = ShmInitResp::decode(&mut Cursor::new(payload)) {
                    let mut w = Writer::new();
                    v.encode(&mut w);
                    assert_eq!(ShmInitResp::decode(&mut Cursor::new(w.as_slice())).unwrap(), v);
                }
                if let Ok(v) = ShmIoReq::decode(&mut Cursor::new(payload)) {
                    let mut w = Writer::new();
                    v.encode(&mut w);
                    assert_eq!(ShmIoReq::decode(&mut Cursor::new(w.as_slice())).unwrap(), v);
                }
            }
            _ => {
                let mut c = InputCursor::new(payload);
                let dev_bytes = c.u64();
                let blocksize = c.u32();
                let datablocks = c.u64();
                let agblocks = c.u32();
                let _xfs = compute_growfs_target_blocks(dev_bytes, blocksize, datablocks, agblocks);
                let _ext4 = compute_ext4_growfs_target_blocks(dev_bytes, blocksize, datablocks);
            }
        }
    });

    if fuzz_engine::sancov_active() {
        assert!(stats.total_edges > 0, "expected SanCov edge counters");
        assert!(stats.covered_edges > 0, "expected SanCov edge coverage");
    } else {
        assert!(stats.executions > 0);
    }
}

#[cfg(target_os = "linux")]
#[test]
fn fuzz_lisafs_stateful_session() {
    use cladefs_lisafs_guest::server::{Config, ExportRoot, Session};
    use std::sync::Arc;

    fn pack_ops(read_only: bool, ops: &[(u16, Vec<u8>)]) -> Vec<u8> {
        let mut out = vec![u8::from(read_only)];
        for (mid, payload) in ops {
            out.extend_from_slice(&mid.to_le_bytes());
            out.extend_from_slice(&(payload.len() as u16).to_le_bytes());
            out.extend_from_slice(payload);
        }
        out
    }

    let make_open_create = |name: &[u8]| {
        let mut w = Writer::new();
        CreateCommon { dir_fd: 1, uid: 0, gid: 0, mode: 0o644 }.encode(&mut w);
        w.u32(libc::O_RDWR as u32);
        w.sized_bytes(name).expect("name");
        w.into_vec()
    };
    let make_pwrite = |fd: u64, off: u64, data: &[u8]| {
        let mut w = Writer::new();
        w.u64(off);
        w.u64(fd);
        w.u32(data.len() as u32);
        w.u32(0);
        w.bytes(data);
        w.into_vec()
    };
    let make_pread = |fd: u64, off: u64, count: u32| {
        let mut w = Writer::new();
        w.u64(off);
        w.u64(fd);
        w.u32(count);
        w.u32(0);
        w.into_vec()
    };
    let make_mkdir = |name: &[u8]| {
        let mut w = Writer::new();
        CreateCommon { dir_fd: 1, uid: 0, gid: 0, mode: 0o755 }.encode(&mut w);
        w.sized_bytes(name).expect("dir");
        w.into_vec()
    };
    let make_walk = |dir_fd: u64, parts: &[&[u8]]| {
        let mut w = Writer::new();
        w.u64(dir_fd);
        w.string_array(parts).expect("parts");
        w.into_vec()
    };
    let make_close = |fds: &[u64]| {
        let mut w = Writer::new();
        w.fd_array(fds).expect("fds");
        w.into_vec()
    };

    let seeds = vec![
        pack_ops(
            false,
            &[
                (MID_MOUNT, Vec::new()),
                (MID_OPEN_CREATE_AT, make_open_create(b"a")),
                (MID_PWRITE, make_pwrite(3, 0, b"hello")),
                (MID_PREAD, make_pread(3, 0, 64)),
                (MID_FSTAT, 2u64.to_le_bytes().to_vec()),
                (MID_SET_STAT, {
                    let mut w = Writer::new();
                    SetStatReq {
                        fd: 2,
                        mask: STATX_SIZE | STATX_MODE,
                        mode: 0o600,
                        uid: 0,
                        gid: 0,
                        size: 16,
                        atime_sec: 0,
                        atime_nsec: 0,
                        mtime_sec: 0,
                        mtime_nsec: 0,
                    }
                    .encode(&mut w);
                    w.into_vec()
                }),
                (MID_FALLOCATE, {
                    let mut w = Writer::new();
                    w.u64(3);
                    w.u64(0);
                    w.u64(0);
                    w.u64(4096);
                    w.into_vec()
                }),
                (MID_FSYNC, make_close(&[3])),
                (MID_FLUSH, 3u64.to_le_bytes().to_vec()),
                (MID_INTERNAL_FIEMAP, {
                    let mut w = Writer::new();
                    FiemapReq { fd: 3, start: 0, max_extents: 16 }.encode(&mut w);
                    w.into_vec()
                }),
                (MID_CLOSE, make_close(&[3, 2])),
            ],
        ),
        pack_ops(
            false,
            &[
                (MID_MOUNT, Vec::new()),
                (MID_MKDIR_AT, make_mkdir(b"d")),
                (MID_WALK, make_walk(1, &[b"d"])),
                (MID_WALK_STAT, make_walk(1, &[b"d"])),
                (MID_OPEN_AT, {
                    let mut w = Writer::new();
                    w.u64(1);
                    w.u32(libc::O_RDONLY as u32);
                    w.u32(0);
                    w.into_vec()
                }),
                (MID_GETDENTS64, {
                    let mut w = Writer::new();
                    w.u64(4);
                    w.i32(1024);
                    w.into_vec()
                }),
                (MID_FSTAT_FS, 1u64.to_le_bytes().to_vec()),
                (MID_SYMLINK_AT, {
                    let mut w = Writer::new();
                    w.u64(1);
                    w.u32(0);
                    w.u32(0);
                    w.sized_bytes(b"s").expect("s");
                    w.sized_bytes(b"d").expect("target");
                    w.into_vec()
                }),
                (MID_READ_LINK_AT, 5u64.to_le_bytes().to_vec()),
                (MID_RENAME_AT2, {
                    let mut w = Writer::new();
                    w.u64(1);
                    w.u64(1);
                    w.u32(0);
                    w.sized_bytes(b"s").expect("old");
                    w.sized_bytes(b"s2").expect("new");
                    w.into_vec()
                }),
                (MID_UNLINK_AT, {
                    let mut w = Writer::new();
                    w.u64(1);
                    w.u32(0);
                    w.sized_bytes(b"s2").expect("s2");
                    w.into_vec()
                }),
            ],
        ),
        pack_ops(
            true,
            &[
                (MID_MOUNT, Vec::new()),
                (MID_MKNOD_AT, {
                    let mut w = Writer::new();
                    CreateCommon { dir_fd: 1, uid: 0, gid: 0, mode: libc::S_IFIFO as u16 | 0o600 }
                        .encode(&mut w);
                    w.u32(0);
                    w.u32(0);
                    w.sized_bytes(b"p").expect("p");
                    w.into_vec()
                }),
                (MID_FSET_XATTR, {
                    let mut w = Writer::new();
                    w.u64(1);
                    w.u32(0);
                    w.sized_bytes(b"user.k").expect("k");
                    w.sized_bytes(b"v").expect("v");
                    w.into_vec()
                }),
                (MID_FGET_XATTR, {
                    let mut w = Writer::new();
                    w.u64(1);
                    w.u64(64);
                    w.sized_bytes(b"user.k").expect("k");
                    w.into_vec()
                }),
                (MID_FLIST_XATTR, {
                    let mut w = Writer::new();
                    w.u64(1);
                    w.u64(64);
                    w.into_vec()
                }),
                (MID_FREMOVE_XATTR, {
                    let mut w = Writer::new();
                    w.u64(1);
                    w.sized_bytes(b"user.k").expect("k");
                    w.into_vec()
                }),
                (MID_INTERNAL_SHM_INIT, {
                    let mut w = Writer::new();
                    ShmInitReq { slot_size: 4096, num_slots: 1 }.encode(&mut w);
                    w.into_vec()
                }),
                (MID_INTERNAL_PREAD_SHM, {
                    let mut w = Writer::new();
                    ShmIoReq { offset: 0, fd: 1, count: 64, slot_idx: 0 }.encode(&mut w);
                    w.into_vec()
                }),
                (MID_INTERNAL_PWRITE_SHM, {
                    let mut w = Writer::new();
                    ShmIoReq { offset: 0, fd: 1, count: 64, slot_idx: 0 }.encode(&mut w);
                    w.into_vec()
                }),
                (MID_INTERNAL_SYNCFS, Vec::new()),
            ],
        ),
    ];

    let max_msg = MessageLimit::new(16 * 1024).expect("16 KiB limit");
    let mut dir = tempfile::tempdir().expect("tempdir");
    let mut export_rw = Arc::new(
        ExportRoot::open(
            dir.path(),
            Config { read_only: false, max_message_size: max_msg, ..Config::default() },
        )
        .expect("open ExportRoot rw"),
    );
    let mut export_ro = Arc::new(
        ExportRoot::open(
            dir.path(),
            Config { read_only: true, max_message_size: max_msg, ..Config::default() },
        )
        .expect("open ExportRoot ro"),
    );
    let mut iters: u64 = 0;

    let cfg = FuzzConfig::new("cladefs_lisafs_stateful_session")
        .max_len(8 * 1024)
        .heap_limit_bytes(64 * 1024 * 1024)
        .max_duration(Duration::from_secs(3))
        .seeds(seeds)
        .dictionary(wire_dictionary());

    let stats = fuzz_engine::run(cfg, |input| {
        iters = iters.wrapping_add(1);
        if iters.is_multiple_of(32) {
            dir = tempfile::tempdir().expect("rotate tempdir");
            export_rw = Arc::new(
                ExportRoot::open(
                    dir.path(),
                    Config { read_only: false, max_message_size: max_msg, ..Config::default() },
                )
                .expect("reopen ExportRoot rw"),
            );
            export_ro = Arc::new(
                ExportRoot::open(
                    dir.path(),
                    Config { read_only: true, max_message_size: max_msg, ..Config::default() },
                )
                .expect("reopen ExportRoot ro"),
            );
        }

        let mut cur = InputCursor::new(input);
        let read_only = cur.bool();
        let session =
            Session::new(if read_only { Arc::clone(&export_ro) } else { Arc::clone(&export_rw) });

        for _ in 0..24 {
            if cur.is_empty() {
                break;
            }
            let mid = cur.u16();
            let payload_len = usize::from(cur.u16()).min(4096);
            let payload = cur.take_exact_or_rest(payload_len);

            // Avoid host-wide `syncfs(2)` stalls or multi-GiB real `fallocate` disk reservations
            // on the test runner's tmpfs while still exercising error/overflow paths.
            if mid == MID_INTERNAL_SYNCFS && payload.is_empty() && !read_only {
                continue;
            }
            if mid == MID_FALLOCATE && payload.len() >= 32 {
                let mut fc = Cursor::new(payload);
                if fc.u64().is_ok()
                    && fc.u64().is_ok()
                    && fc.u64().is_ok()
                    && let Ok(len) = fc.u64()
                    && len > 64 * 1024
                    && len <= i64::MAX as u64
                {
                    continue;
                }
            }

            let (resp_mid, resp_body) = session.dispatch(mid, payload);
            assert!(
                resp_body.len() <= max_msg.bytes() as usize,
                "LISAFS response ({} bytes) exceeded max_message_size ({})",
                resp_body.len(),
                max_msg.bytes()
            );
            if resp_mid == MID_ERROR {
                let err = ErrorResp::decode(&mut Cursor::new(&resp_body))
                    .expect("MID_ERROR response must decode as ErrorResp");
                assert!(err.errno > 0, "MID_ERROR must carry non-zero errno");
            } else if resp_mid == MID_MOUNT {
                let _m = MountResp::decode(&mut Cursor::new(&resp_body))
                    .expect("MID_MOUNT response must decode");
            } else if resp_mid == MID_FSTAT {
                let _s = Statx::decode(&mut Cursor::new(&resp_body))
                    .expect("MID_FSTAT response must decode");
            } else if resp_mid == MID_FSTAT_FS {
                let _sf = StatFs::decode(&mut Cursor::new(&resp_body))
                    .expect("MID_FSTAT_FS response must decode");
            } else if resp_mid == MID_SET_STAT {
                let _ss = SetStatResp::decode(&mut Cursor::new(&resp_body))
                    .expect("MID_SET_STAT response must decode");
            } else if resp_mid == MID_INTERNAL_FIEMAP {
                let _fm = FiemapResp::decode(&mut Cursor::new(&resp_body))
                    .expect("MID_INTERNAL_FIEMAP response must decode");
            }
        }
    });

    if fuzz_engine::sancov_active() {
        assert!(stats.total_edges > 0, "expected SanCov edge counters");
        assert!(stats.covered_edges > 0, "expected SanCov edge coverage");
    } else {
        assert!(stats.executions > 0);
    }
}
