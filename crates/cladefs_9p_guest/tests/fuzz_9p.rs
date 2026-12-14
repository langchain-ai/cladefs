// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Coverage-guided fuzz tests for the 9P2000.L guest wire codec and stateful server.

use cladefs_9p_guest::wire::{
    self, Cursor, HEADER_SIZE, MAX_MSIZE, MAX_WELEM, MIN_MSIZE, P9_DOTL_AT_REMOVEDIR,
    P9_DOTL_CREAT, P9_DOTL_RDONLY, P9_DOTL_RDWR, P9_SETATTR_MODE, P9_SETATTR_SIZE, P9_STATS_BASIC,
    RLERROR, TATTACH, TAUTH, TCLUNK, TFLUSH, TFSYNC, TGETATTR, TGETLOCK, TLCREATE, TLINK, TLOCK,
    TLOPEN, TMKDIR, TMKNOD, TREAD, TREADDIR, TREADLINK, TREMOVE, TRENAME, TRENAMEAT, TSETATTR,
    TSTATFS, TSYMLINK, TUNLINKAT, TVERSION, TWALK, TWRITE, TXATTRCREATE, TXATTRWALK, V9FS_MAGIC,
    VERSION_9P2000_L, Writer,
};
use fuzz_engine::FuzzConfig;
use std::io::Cursor as IoCursor;
use std::time::Duration;

#[global_allocator]
static ALLOCATOR: fuzz_engine::BoundedAlloc = fuzz_engine::BoundedAlloc;

fn build_frame(msg_type: u8, tag: u16, fill: impl FnOnce(&mut Writer)) -> Vec<u8> {
    let mut w = Writer::with_capacity(64);
    fill(&mut w);
    w.finish(msg_type, tag).expect("seed frame fits in u32")
}

fn wire_seeds() -> Vec<Vec<u8>> {
    let mut seeds = vec![
        Vec::new(),
        vec![0, 0, 0, 0],
        vec![6, 0, 0, 0, TVERSION, 0],
        vec![7, 0, 0, 0, TFLUSH, 1, 0],
        vec![0xff, 0xff, 0xff, 0xff, TVERSION, 0, 0],
        build_frame(TVERSION, u16::MAX, |w| {
            w.write_u32(65_536);
            w.write_str(VERSION_9P2000_L).expect("version string");
        }),
        build_frame(TATTACH, 1, |w| {
            w.write_u32(0);
            w.write_u32(u32::MAX);
            w.write_str("root").expect("uname");
            w.write_str("/").expect("aname");
            w.write_u32(0);
        }),
        build_frame(TWALK, 2, |w| {
            w.write_u32(0);
            w.write_u32(1);
            w.write_u16(2);
            w.write_str("dir").expect("comp0");
            w.write_str("file").expect("comp1");
        }),
        build_frame(TWALK, 3, |w| {
            w.write_u32(1);
            w.write_u32(2);
            w.write_u16(1);
            w.write_str("..").expect("dotdot");
        }),
        build_frame(TLOPEN, 4, |w| {
            w.write_u32(1);
            w.write_u32(P9_DOTL_RDONLY);
        }),
        build_frame(TLCREATE, 5, |w| {
            w.write_u32(0);
            w.write_str("a").expect("name");
            w.write_u32(P9_DOTL_RDWR | P9_DOTL_CREAT);
            w.write_u32(0o644);
            w.write_u32(0);
        }),
        build_frame(TGETATTR, 6, |w| {
            w.write_u32(1);
            w.write_u64(P9_STATS_BASIC);
        }),
        build_frame(TSETATTR, 7, |w| {
            w.write_u32(1);
            w.write_u32(P9_SETATTR_MODE | P9_SETATTR_SIZE);
            w.write_u32(0o600);
            w.write_u32(0);
            w.write_u32(0);
            w.write_u64(128);
            w.write_u64(0);
            w.write_u64(0);
            w.write_u64(0);
            w.write_u64(0);
        }),
        build_frame(TREAD, 8, |w| {
            w.write_u32(1);
            w.write_u64(0);
            w.write_u32(512);
        }),
        build_frame(TWRITE, 9, |w| {
            w.write_u32(1);
            w.write_u64(0);
            w.write_u32(5);
            w.write_raw(b"hello");
        }),
        build_frame(TREADDIR, 10, |w| {
            w.write_u32(0);
            w.write_u64(0);
            w.write_u32(4096);
        }),
        build_frame(TMKDIR, 11, |w| {
            w.write_u32(0);
            w.write_str("d").expect("dir");
            w.write_u32(0o755);
            w.write_u32(0);
        }),
        build_frame(TSYMLINK, 12, |w| {
            w.write_u32(0);
            w.write_str("s").expect("sym");
            w.write_str("a").expect("target");
            w.write_u32(0);
        }),
        build_frame(TLINK, 13, |w| {
            w.write_u32(0);
            w.write_u32(1);
            w.write_str("h").expect("hardlink");
        }),
        build_frame(TREADLINK, 14, |w| w.write_u32(2)),
        build_frame(TRENAME, 15, |w| {
            w.write_u32(1);
            w.write_u32(0);
            w.write_str("r").expect("renamed");
        }),
        build_frame(TRENAMEAT, 16, |w| {
            w.write_u32(0);
            w.write_str("a").expect("old");
            w.write_u32(0);
            w.write_str("b").expect("new");
        }),
        build_frame(TUNLINKAT, 17, |w| {
            w.write_u32(0);
            w.write_str("b").expect("name");
            w.write_u32(P9_DOTL_AT_REMOVEDIR);
        }),
        build_frame(TREMOVE, 18, |w| w.write_u32(1)),
        build_frame(TCLUNK, 19, |w| w.write_u32(1)),
        build_frame(TSTATFS, 20, |w| w.write_u32(0)),
        build_frame(TFSYNC, 21, |w| {
            w.write_u32(1);
            w.write_u32(1);
        }),
        build_frame(TXATTRWALK, 22, |w| {
            w.write_u32(1);
            w.write_u32(5);
            w.write_str("user.k").expect("xattr");
        }),
        build_frame(TXATTRCREATE, 23, |w| {
            w.write_u32(1);
            w.write_str("user.k").expect("xattr");
            w.write_u64(4);
            w.write_u32(0);
        }),
        wire::error_reply(24, 22),
    ];

    // Oversized frame header boundary seed (`MAX_MSIZE + 1`).
    let mut oversized = vec![0u8; HEADER_SIZE];
    oversized[..4].copy_from_slice(&(MAX_MSIZE + 1).to_le_bytes());
    oversized[4] = TVERSION;
    seeds.push(oversized);

    seeds
}

fn wire_dictionary() -> Vec<Vec<u8>> {
    let mut dict: Vec<Vec<u8>> = vec![
        VERSION_9P2000_L.as_bytes().to_vec(),
        MIN_MSIZE.to_le_bytes().to_vec(),
        MAX_MSIZE.to_le_bytes().to_vec(),
        V9FS_MAGIC.to_le_bytes().to_vec(),
        b"..".to_vec(),
        b".".to_vec(),
        b"/".to_vec(),
        vec![0],
        b"user.test".to_vec(),
    ];
    for &msg_type in &[
        RLERROR,
        TSTATFS,
        TLOPEN,
        TLCREATE,
        TSYMLINK,
        TMKNOD,
        TRENAME,
        TREADLINK,
        TGETATTR,
        TSETATTR,
        TXATTRWALK,
        TXATTRCREATE,
        TREADDIR,
        TFSYNC,
        TLOCK,
        TGETLOCK,
        TLINK,
        TMKDIR,
        TRENAMEAT,
        TUNLINKAT,
        TVERSION,
        TAUTH,
        TATTACH,
        TFLUSH,
        TWALK,
        TREAD,
        TWRITE,
        TCLUNK,
        TREMOVE,
    ] {
        dict.push(vec![msg_type]);
    }
    dict
}

fn exercise_parsed_body(msg_type: u8, tag: u16, cur: &mut Cursor<'_>) {
    match msg_type {
        TVERSION => {
            if let (Ok(msize), Ok(ver)) = (cur.read_u32(), cur.read_str()) {
                let mut w = Writer::with_capacity(6 + ver.len());
                w.write_u32(msize);
                if w.write_str(ver).is_ok()
                    && let Ok(encoded) = w.finish(msg_type, tag)
                {
                    let (rt, rtag, mut rc) =
                        Cursor::from_frame(&encoded).expect("encoded frame parses");
                    assert_eq!(rt, msg_type);
                    assert_eq!(rtag, tag);
                    assert_eq!(rc.read_u32().expect("msize"), msize);
                    assert_eq!(rc.read_str().expect("ver"), ver);
                }
            }
        }
        TATTACH => {
            if cur.read_u32().is_ok()
                && cur.read_u32().is_ok()
                && cur.read_str().is_ok()
                && cur.read_str().is_ok()
                && cur.remaining() >= 4
            {
                let _n_uname = cur.read_u32();
            }
        }
        TWALK => {
            if cur.read_u32().is_ok()
                && cur.read_u32().is_ok()
                && let Ok(nwname) = cur.read_u16()
            {
                for _ in 0..nwname.min(MAX_WELEM) {
                    let Ok(name) = cur.read_cstr_bytes() else {
                        break;
                    };
                    let _valid = wire::validate_walk_name(name);
                }
            }
        }
        TLCREATE => {
            if cur.read_u32().is_ok()
                && let Ok(name) = cur.read_cstr_bytes()
            {
                let _valid = wire::validate_entry_name(name);
                if cur.read_u32().is_ok() && cur.read_u32().is_ok() {
                    let _gid = cur.read_u32();
                }
            }
        }
        TWRITE => {
            if cur.read_u32().is_ok()
                && cur.read_u64().is_ok()
                && let Ok(count) = cur.read_u32()
            {
                let _data = cur.read_bytes(count as usize);
            }
        }
        TSETATTR => {
            for _ in 0..5 {
                if cur.read_u32().is_err() {
                    return;
                }
            }
            for _ in 0..5 {
                if cur.read_u64().is_err() {
                    return;
                }
            }
        }
        TRENAMEAT => {
            if cur.read_u32().is_ok()
                && let Ok(old_name) = cur.read_cstr_bytes()
            {
                let _valid_old = wire::validate_entry_name(old_name);
                if cur.read_u32().is_ok()
                    && let Ok(new_name) = cur.read_cstr_bytes()
                {
                    let _valid_new = wire::validate_entry_name(new_name);
                }
            }
        }
        _ => {
            let _b = cur.read_u8();
            let _w = cur.read_u16();
            let _d = cur.read_u32();
            let _q = cur.read_u64();
            if let Ok(raw) = cur.read_cstr_bytes() {
                let _e = wire::validate_entry_name(raw);
                let _wk = wire::validate_walk_name(raw);
            }
        }
    }
}

#[test]
fn fuzz_9p_wire_codec() {
    let cfg = FuzzConfig::new("cladefs_9p_wire")
        .max_len(16 * 1024)
        .heap_limit_bytes(32 * 1024 * 1024)
        .max_duration(Duration::from_secs(3))
        .seeds(wire_seeds())
        .dictionary(wire_dictionary());

    let stats = fuzz_engine::run(cfg, |input| {
        // 1. Streaming length-prefixed frame reader bounded by MAX_MSIZE.
        let mut reader = IoCursor::new(input);
        if let Ok(Some(frame)) = wire::read_frame(&mut reader, MAX_MSIZE) {
            let (msg_type, tag, mut cur) =
                Cursor::from_frame(&frame).expect("read_frame returned invalid 9P frame");
            exercise_parsed_body(msg_type, tag, &mut cur);
        }

        // 2. Direct frame cursor validation on raw untrusted bytes.
        if let Ok((msg_type, tag, mut cur)) = Cursor::from_frame(input) {
            exercise_parsed_body(msg_type, tag, &mut cur);
        }

        // 3. Length-repaired frame so mutations inside the payload immediately exercise body
        //    decoding without stalling on the 4-byte size prefix.
        if input.len() >= HEADER_SIZE && input.len() <= MAX_MSIZE as usize {
            let mut repaired = input.to_vec();
            let repaired_len = repaired.len() as u32;
            repaired[..4].copy_from_slice(&repaired_len.to_le_bytes());
            let (msg_type, tag, mut cur) =
                Cursor::from_frame(&repaired).expect("repaired frame has matching length");
            exercise_parsed_body(msg_type, tag, &mut cur);
        }

        // 4. Component name validators directly on arbitrary byte slices.
        if wire::validate_entry_name(input).is_ok() {
            assert!(!input.is_empty());
            assert_ne!(input, b".");
            assert_ne!(input, b"..");
            assert!(!input.contains(&b'/'));
            assert!(!input.contains(&0));
        }
        if wire::validate_walk_name(input).is_ok() {
            assert!(!input.is_empty());
            assert_ne!(input, b".");
            assert!(!input.contains(&b'/'));
            assert!(!input.contains(&0));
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
fn fuzz_9p_stateful_session() {
    use cladefs_9p_guest::server::{Config, ExportRoot, Session};
    use fuzz_engine::InputCursor;

    fn pack_session(read_only: bool, frames: &[Vec<u8>]) -> Vec<u8> {
        let mut out = Vec::new();
        out.push(u8::from(read_only));
        for frame in frames {
            // Bit 0 set = auto-repair 4-byte frame length header; clear = raw frame.
            out.push(1);
            out.extend_from_slice(&(frame.len() as u16).to_le_bytes());
            out.extend_from_slice(frame);
        }
        out
    }

    let tver = build_frame(TVERSION, u16::MAX, |w| {
        w.write_u32(16_384);
        w.write_str(VERSION_9P2000_L).expect("version");
    });
    let tattach0 = build_frame(TATTACH, 1, |w| {
        w.write_u32(0);
        w.write_u32(u32::MAX);
        w.write_str("root").expect("uname");
        w.write_str("/").expect("aname");
        w.write_u32(0);
    });
    let tattach1 = build_frame(TATTACH, 2, |w| {
        w.write_u32(1);
        w.write_u32(u32::MAX);
        w.write_str("user").expect("uname");
        w.write_str("/").expect("aname");
        w.write_u32(1000);
    });

    let seeds = vec![
        pack_session(
            false,
            &[
                tver.clone(),
                tattach0.clone(),
                build_frame(TLCREATE, 3, |w| {
                    w.write_u32(0);
                    w.write_str("f").expect("f");
                    w.write_u32(P9_DOTL_RDWR | P9_DOTL_CREAT);
                    w.write_u32(0o644);
                    w.write_u32(0);
                }),
                build_frame(TWRITE, 4, |w| {
                    w.write_u32(0);
                    w.write_u64(0);
                    w.write_u32(4);
                    w.write_raw(b"data");
                }),
                build_frame(TREAD, 5, |w| {
                    w.write_u32(0);
                    w.write_u64(0);
                    w.write_u32(64);
                }),
                build_frame(TGETATTR, 6, |w| {
                    w.write_u32(0);
                    w.write_u64(P9_STATS_BASIC);
                }),
                build_frame(TSETATTR, 7, |w| {
                    w.write_u32(0);
                    w.write_u32(P9_SETATTR_SIZE | P9_SETATTR_MODE);
                    w.write_u32(0o600);
                    w.write_u32(0);
                    w.write_u32(0);
                    w.write_u64(2);
                    w.write_u64(0);
                    w.write_u64(0);
                    w.write_u64(0);
                    w.write_u64(0);
                }),
                build_frame(TFSYNC, 8, |w| {
                    w.write_u32(0);
                    w.write_u32(1);
                }),
                build_frame(TCLUNK, 9, |w| w.write_u32(0)),
            ],
        ),
        pack_session(
            false,
            &[
                tver.clone(),
                tattach0.clone(),
                build_frame(TMKDIR, 3, |w| {
                    w.write_u32(0);
                    w.write_str("d").expect("d");
                    w.write_u32(0o755);
                    w.write_u32(0);
                }),
                build_frame(TWALK, 4, |w| {
                    w.write_u32(0);
                    w.write_u32(2);
                    w.write_u16(1);
                    w.write_str("d").expect("d");
                }),
                build_frame(TSYMLINK, 5, |w| {
                    w.write_u32(2);
                    w.write_str("l").expect("l");
                    w.write_str("..").expect("target");
                    w.write_u32(0);
                }),
                build_frame(TWALK, 6, |w| {
                    w.write_u32(2);
                    w.write_u32(3);
                    w.write_u16(1);
                    w.write_str("l").expect("l");
                }),
                build_frame(TREADLINK, 7, |w| w.write_u32(3)),
                build_frame(TWALK, 8, |w| {
                    w.write_u32(2);
                    w.write_u32(4);
                    w.write_u16(1);
                    w.write_str("..").expect("up");
                }),
                build_frame(TREADDIR, 9, |w| {
                    w.write_u32(0);
                    w.write_u64(0);
                    w.write_u32(1024);
                }),
                build_frame(TSTATFS, 10, |w| w.write_u32(0)),
                build_frame(TRENAMEAT, 11, |w| {
                    w.write_u32(2);
                    w.write_str("l").expect("l");
                    w.write_u32(0);
                    w.write_str("l2").expect("l2");
                }),
                build_frame(TUNLINKAT, 12, |w| {
                    w.write_u32(0);
                    w.write_str("l2").expect("l2");
                    w.write_u32(0);
                }),
                build_frame(TREMOVE, 13, |w| w.write_u32(2)),
            ],
        ),
        pack_session(
            true,
            &[
                tver.clone(),
                tattach0.clone(),
                tattach1,
                build_frame(TXATTRCREATE, 4, |w| {
                    w.write_u32(0);
                    w.write_str("user.x").expect("x");
                    w.write_u64(3);
                    w.write_u32(0);
                }),
                build_frame(TXATTRWALK, 5, |w| {
                    w.write_u32(0);
                    w.write_u32(9);
                    w.write_str("").expect("list");
                }),
                build_frame(TFLUSH, 6, |w| w.write_u16(5)),
                build_frame(TREMOVE, 7, |w| w.write_u32(0)),
            ],
        ),
    ];

    let mut dir_rw = tempfile::tempdir().expect("tempdir rw");
    let mut root_rw =
        ExportRoot::open(dir_rw.path(), Config { read_only: false, max_msize: 16 * 1024 })
            .expect("open ExportRoot rw");
    let mut root_ro =
        ExportRoot::open(dir_rw.path(), Config { read_only: true, max_msize: 16 * 1024 })
            .expect("open ExportRoot ro");
    let mut iters: u64 = 0;

    let cfg = FuzzConfig::new("cladefs_9p_stateful_session")
        .max_len(8 * 1024)
        .heap_limit_bytes(64 * 1024 * 1024)
        .max_duration(Duration::from_secs(3))
        .seeds(seeds)
        .dictionary(wire_dictionary());

    let stats = fuzz_engine::run(cfg, |input| {
        iters = iters.wrapping_add(1);
        // Periodically rotate the backing tempdir so directory entries stay O(1) across runs.
        if iters.is_multiple_of(32) {
            dir_rw = tempfile::tempdir().expect("rotate tempdir");
            root_rw =
                ExportRoot::open(dir_rw.path(), Config { read_only: false, max_msize: 16 * 1024 })
                    .expect("reopen ExportRoot rw");
            root_ro =
                ExportRoot::open(dir_rw.path(), Config { read_only: true, max_msize: 16 * 1024 })
                    .expect("reopen ExportRoot ro");
        }

        let mut cur = InputCursor::new(input);
        let read_only = cur.bool();
        let mut session = Session::new(if read_only { &root_ro } else { &root_rw });

        for _ in 0..24 {
            if cur.is_empty() {
                break;
            }
            let repair_len = cur.bool();
            let declared_len = usize::from(cur.u16()).min(4096);
            let raw = cur.take_exact_or_rest(declared_len);
            let mut frame = raw.to_vec();
            if repair_len && frame.len() >= HEADER_SIZE {
                let frame_len = frame.len() as u32;
                frame[..4].copy_from_slice(&frame_len.to_le_bytes());
            }
            let reply = session.handle_frame(&frame);
            assert!(
                reply.len() <= session.msize() as usize,
                "9P reply ({} bytes) exceeded negotiated msize ({})",
                reply.len(),
                session.msize()
            );
            let _parsed =
                Cursor::from_frame(&reply).expect("server must always emit valid 9P reply frames");
        }
    });

    if fuzz_engine::sancov_active() {
        assert!(stats.total_edges > 0, "expected SanCov edge counters");
        assert!(stats.covered_edges > 0, "expected SanCov edge coverage");
    } else {
        assert!(stats.executions > 0);
    }
}
