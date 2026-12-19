// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Coverage-guided fuzz tests for `cladefs_gofer` flipcall framing, UDS transport, and FIEMAP
//! direct-read interception.

#![cfg(all(target_os = "linux", not(madsim)))]

use cladefs_gofer::external_dax::DaxHostReader;
use cladefs_gofer::fiemap_cache::{FiemapInterceptChannel, FiemapSessionState, MountCowState};
use cladefs_gofer::flipcall::{
    Endpoint, PacketWindowAllocator, host_page_size, round_up_to_page, validate_empty_json_object,
};
use cladefs_gofer::transport::{
    RpcBackend, RpcChannel, RpcConnection, frame_header, serve_connection,
};
use cladefs_lisafs_guest::wire::{
    CHANNEL_HEADER_LEN, ChannelHeader, CreateCommon, Cursor, DEFAULT_MAX_MESSAGE_SIZE, ErrorResp,
    FIEMAP_EXTENT_LAST, FIEMAP_EXTENT_MERGED, FIEMAP_EXTENT_SHARED, FIEMAP_EXTENT_UNWRITTEN,
    FiemapExtentWire, FiemapResp, Inode, MAX_ALLOWED_MESSAGE_SIZE, MID_CHANNEL, MID_CLOSE,
    MID_ERROR, MID_FALLOCATE, MID_INTERNAL_FIEMAP, MID_INTERNAL_PREAD_SHM, MID_INTERNAL_PWRITE_SHM,
    MID_INTERNAL_SHM_INIT, MID_INTERNAL_SHUTDOWN, MID_INTERNAL_SYNCFS, MID_LINK_AT, MID_MOUNT,
    MID_OPEN_AT, MID_OPEN_CREATE_AT, MID_PREAD, MID_PWRITE, MID_SET_STAT, MID_WALK, MessageLimit,
    Mid, MountResp, SOCK_HEADER_LEN, STATX_BASIC_STATS, STATX_SIZE, SetStatReq, SockHeader, Statx,
    Writer,
};
use fuzz_engine::{FuzzConfig, InputCursor};
use std::collections::VecDeque;
use std::io;
use std::io::Write as _;
use std::net::Shutdown;
use std::os::fd::{AsRawFd as _, OwnedFd};
use std::os::unix::net::UnixStream;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

#[global_allocator]
static ALLOCATOR: fuzz_engine::BoundedAlloc = fuzz_engine::BoundedAlloc;

#[test]
fn fuzz_gofer_flipcall_and_transport_framing() {
    let mut allocator = PacketWindowAllocator::new().expect("create flipcall memfd allocator");
    let window = allocator.allocate(host_page_size()).expect("allocate 1-page window");
    let endpoint =
        Endpoint::new_server(allocator.fd().as_raw_fd(), window).expect("map server endpoint");
    let cap = endpoint.data_cap();
    let page = host_page_size();

    let seeds: Vec<Vec<u8>> = vec![
        b"{}\n".to_vec(),
        b"  {} \r\n ".to_vec(),
        b"{ \"extra\": 1 }".to_vec(),
        vec![0xff; 16],
        SockHeader { payload_len: 0, mid: MID_MOUNT }.encode().to_vec(),
        SockHeader { payload_len: DEFAULT_MAX_MESSAGE_SIZE, mid: MID_PREAD }.encode().to_vec(),
        SockHeader { payload_len: u32::MAX, mid: MID_INTERNAL_FIEMAP }.encode().to_vec(),
        ChannelHeader { mid: MID_CHANNEL, num_fds: 2 }.encode().to_vec(),
    ];

    let dict = vec![
        b"{}\n".to_vec(),
        DEFAULT_MAX_MESSAGE_SIZE.to_le_bytes().to_vec(),
        MAX_ALLOWED_MESSAGE_SIZE.to_le_bytes().to_vec(),
        cap.to_le_bytes().to_vec(),
        MID_CHANNEL.to_le_bytes().to_vec(),
        MID_INTERNAL_FIEMAP.to_le_bytes().to_vec(),
        MID_INTERNAL_SHUTDOWN.to_le_bytes().to_vec(),
    ];

    let cfg = FuzzConfig::new("cladefs_gofer_flipcall_framing")
        .max_len(8 * 1024)
        .heap_limit_bytes(32 * 1024 * 1024)
        .max_duration(Duration::from_secs(3))
        .seeds(seeds)
        .dictionary(dict);

    let stats = fuzz_engine::run(cfg, |input| {
        // 1. Handshake JSON object validation.
        let hs = validate_empty_json_object(input);
        let expected_ok = std::str::from_utf8(input).is_ok_and(|s| s.trim() == "{}");
        assert_eq!(hs.is_ok(), expected_ok);

        // 2. UDS `SockHeader` + `frame_header` boundary enforcement.
        if let Some((hdr_bytes, rest)) = input.split_first_chunk::<SOCK_HEADER_LEN>() {
            let mut c = InputCursor::new(rest);
            let limit = match c.u8() % 5 {
                0 => 0,
                1 => 4096,
                2 => DEFAULT_MAX_MESSAGE_SIZE,
                3 => MAX_ALLOWED_MESSAGE_SIZE,
                _ => c.u32(),
            };
            let decoded = SockHeader::decode(hdr_bytes);
            let res = frame_header(hdr_bytes, limit);
            assert_eq!(res.is_ok(), decoded.payload_len <= limit);
            if let Ok(h) = res {
                assert_eq!(h, decoded);
            }
        }

        // 3. `ChannelHeader` decoding.
        if let Some((ch_bytes, _)) = input.split_first_chunk::<CHANNEL_HEADER_LEN>() {
            let ch = ChannelHeader::decode(ch_bytes);
            assert_eq!(ChannelHeader::decode(&ch.encode()), ch);
        }

        // 4. `round_up_to_page` overflow & alignment invariants.
        let mut c = InputCursor::new(input);
        let raw_size = c.u64() as usize;
        if let Some(rounded) = round_up_to_page(raw_size) {
            assert!(rounded >= raw_size);
            assert_eq!(rounded % page, 0);
        }

        // 5. `Endpoint::write_data` / `read_data` bounds and roundtrip.
        let write_res = endpoint.write_data(input);
        assert_eq!(write_res.is_ok(), input.len() <= cap as usize);
        if let Ok(written) = write_res {
            assert_eq!(written as usize, input.len());
            let read_back = endpoint.read_data(written).expect("read_data within data_cap");
            assert_eq!(read_back, input);
        }
        let read_len = c.u32();
        let read_res = endpoint.read_data(read_len);
        assert_eq!(read_res.is_ok(), read_len <= cap);
    });

    if fuzz_engine::sancov_active() {
        assert!(stats.total_edges > 0, "expected SanCov edge counters");
        assert!(stats.covered_edges > 0, "expected SanCov edge coverage");
    } else {
        assert!(stats.executions > 0);
    }
}

struct CheckingDaxReader;

impl DaxHostReader for CheckingDaxReader {
    fn read_disk_bytes(&self, disk_off: u64, out: &mut [u8]) -> io::Result<()> {
        assert!(
            disk_off.checked_add(out.len() as u64).is_some(),
            "DaxHostReader called with overflowing range ({disk_off}, {})",
            out.len()
        );
        for (i, b) in out.iter_mut().enumerate() {
            *b = ((disk_off.wrapping_add(i as u64)) & 0xff) as u8;
        }
        Ok(())
    }
}

struct ScriptedGuestChannel {
    /// Queued `(resp_mid, resp_body)` replies for `MID_INTERNAL_FIEMAP` queries.
    fiemap_replies: VecDeque<(Mid, Vec<u8>)>,
    /// Next reply `(resp_mid, resp_body)` for the current client RPC.
    next_rpc_reply: (Mid, Vec<u8>),
    /// Bound `MID_INTERNAL_FIEMAP` calls per fuzz input to catch any non-terminating loop.
    fiemap_calls: usize,
}

impl RpcChannel for ScriptedGuestChannel {
    fn call(&mut self, mid: Mid, _payload: &[u8]) -> io::Result<(Mid, Vec<u8>)> {
        if mid == MID_INTERNAL_FIEMAP {
            self.fiemap_calls += 1;
            assert!(
                self.fiemap_calls <= 64,
                "FiemapInterceptChannel must terminate FIEMAP pagination cleanly"
            );
            if let Some(reply) = self.fiemap_replies.pop_front() {
                return Ok(reply);
            }
            let mut w = Writer::new();
            ErrorResp { errno: libc::EOPNOTSUPP as u32 }.encode(&mut w);
            return Ok((MID_ERROR, w.into_vec()));
        }
        Ok(self.next_rpc_reply.clone())
    }
}

#[test]
fn fuzz_gofer_fiemap_cache_interception() {
    fn pack_step(
        req_mid: Mid,
        req_payload: &[u8],
        resp_mid: Mid,
        resp_body: &[u8],
        fiemap_body: Option<&[u8]>,
    ) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&req_mid.to_le_bytes());
        out.extend_from_slice(&(req_payload.len() as u16).to_le_bytes());
        out.extend_from_slice(req_payload);
        out.extend_from_slice(&resp_mid.to_le_bytes());
        out.extend_from_slice(&(resp_body.len() as u16).to_le_bytes());
        out.extend_from_slice(resp_body);
        if let Some(fm) = fiemap_body {
            out.push(1);
            out.extend_from_slice(&(fm.len() as u16).to_le_bytes());
            out.extend_from_slice(fm);
        } else {
            out.push(0);
        }
        out
    }

    let reg_inode = |fd: u64, ino: u64| Inode {
        control_fd: fd,
        stat: Statx {
            mask: STATX_BASIC_STATS,
            mode: (libc::S_IFREG as u16) | 0o644,
            ino,
            size: 8192,
            dev_major: 1,
            dev_minor: 0,
            ..Statx::default()
        },
    };

    // Seed 1: Mount -> OpenCreateAt -> PRead (bypass via FIEMAP) -> PWrite (inplace) -> SetStat -> Close.
    let mut seed1 = Vec::new();
    let mount_resp = {
        let mut w = Writer::new();
        MountResp {
            root: Inode {
                control_fd: 1,
                stat: Statx {
                    mask: STATX_BASIC_STATS,
                    mode: (libc::S_IFDIR as u16) | 0o755,
                    ino: 1,
                    dev_major: 1,
                    dev_minor: 0,
                    ..Statx::default()
                },
            },
            max_message_size: MessageLimit::new(16 * 1024).expect("16 KiB limit"),
            supported_ms: vec![MID_MOUNT, MID_PREAD, MID_PWRITE],
        }
        .encode(&mut w)
        .expect("mount");
        w.into_vec()
    };
    seed1.extend_from_slice(&pack_step(MID_MOUNT, &[], MID_MOUNT, &mount_resp, None));

    let open_create_req = {
        let mut w = Writer::new();
        CreateCommon { dir_fd: 1, uid: 0, gid: 0, mode: 0o644 }.encode(&mut w);
        w.u32(libc::O_RDWR as u32);
        w.sized_bytes(b"f").expect("name");
        w.into_vec()
    };
    let open_create_resp = {
        let mut w = Writer::new();
        reg_inode(2, 100).encode(&mut w);
        w.u64(3);
        w.into_vec()
    };
    seed1.extend_from_slice(&pack_step(
        MID_OPEN_CREATE_AT,
        &open_create_req,
        MID_OPEN_CREATE_AT,
        &open_create_resp,
        None,
    ));

    let pread_req = {
        let mut w = Writer::new();
        w.u64(0);
        w.u64(3);
        w.u32(4096);
        w.u32(0);
        w.into_vec()
    };
    let fiemap_ok = {
        let mut w = Writer::new();
        FiemapResp {
            dev_major: 1,
            dev_minor: 0,
            ino: 100,
            file_size: 8192,
            complete: true,
            extents: vec![
                FiemapExtentWire {
                    logical: 0,
                    physical: 16_384,
                    length: 4096,
                    flags: FIEMAP_EXTENT_MERGED,
                },
                FiemapExtentWire {
                    logical: 4096,
                    physical: 32_768,
                    length: 4096,
                    flags: FIEMAP_EXTENT_UNWRITTEN | FIEMAP_EXTENT_LAST,
                },
            ],
        }
        .encode(&mut w)
        .expect("fiemap");
        w.into_vec()
    };
    let fallback_pread = {
        let mut w = Writer::new();
        w.u64(4);
        w.bytes(b"abcd");
        w.into_vec()
    };
    seed1.extend_from_slice(&pack_step(
        MID_PREAD,
        &pread_req,
        MID_PREAD,
        &fallback_pread,
        Some(&fiemap_ok),
    ));

    let pwrite_req = {
        let mut w = Writer::new();
        w.u64(0);
        w.u64(3);
        w.u32(4);
        w.u32(0);
        w.bytes(b"wxyz");
        w.into_vec()
    };
    seed1.extend_from_slice(&pack_step(
        MID_PWRITE,
        &pwrite_req,
        MID_PWRITE,
        &4u64.to_le_bytes(),
        None,
    ));

    let set_stat_req = {
        let mut w = Writer::new();
        SetStatReq {
            fd: 2,
            mask: STATX_SIZE,
            mode: 0,
            uid: 0,
            gid: 0,
            size: 1024,
            atime_sec: 0,
            atime_nsec: 0,
            mtime_sec: 0,
            mtime_nsec: 0,
        }
        .encode(&mut w);
        w.into_vec()
    };
    seed1.extend_from_slice(&pack_step(MID_SET_STAT, &set_stat_req, MID_SET_STAT, &[0u8; 8], None));

    // Seed 2: Walk -> OpenAt(O_RDONLY) -> PRead with shared extent -> FAllocate -> LinkAt -> Close.
    let mut seed2 = Vec::new();
    let walk_resp = {
        let mut w = Writer::new();
        w.u8(0);
        w.u16(1);
        reg_inode(10, 200).encode(&mut w);
        w.into_vec()
    };
    seed2.extend_from_slice(&pack_step(MID_WALK, &[], MID_WALK, &walk_resp, None));
    let open_at_req = {
        let mut w = Writer::new();
        w.u64(10);
        w.u32(libc::O_RDONLY as u32);
        w.u32(0);
        w.into_vec()
    };
    seed2.extend_from_slice(&pack_step(
        MID_OPEN_AT,
        &open_at_req,
        MID_OPEN_AT,
        &11u64.to_le_bytes(),
        None,
    ));
    let pread_11 = {
        let mut w = Writer::new();
        w.u64(512);
        w.u64(11);
        w.u32(2048);
        w.u32(0);
        w.into_vec()
    };
    let fiemap_shared = {
        let mut w = Writer::new();
        FiemapResp {
            dev_major: 1,
            dev_minor: 0,
            ino: 200,
            file_size: 4096,
            complete: true,
            extents: vec![FiemapExtentWire {
                logical: 0,
                physical: 4096,
                length: 4096,
                flags: FIEMAP_EXTENT_SHARED | FIEMAP_EXTENT_LAST,
            }],
        }
        .encode(&mut w)
        .expect("fiemap shared");
        w.into_vec()
    };
    seed2.extend_from_slice(&pack_step(
        MID_PREAD,
        &pread_11,
        MID_PREAD,
        &fallback_pread,
        Some(&fiemap_shared),
    ));
    seed2.extend_from_slice(&pack_step(
        MID_FALLOCATE,
        &11u64.to_le_bytes(),
        MID_FALLOCATE,
        &[],
        None,
    ));
    let link_resp = {
        let mut w = Writer::new();
        reg_inode(12, 200).encode(&mut w);
        w.into_vec()
    };
    seed2.extend_from_slice(&pack_step(MID_LINK_AT, &[], MID_LINK_AT, &link_resp, None));
    let close_req = {
        let mut w = Writer::new();
        w.fd_array(&[10, 11, 12]).expect("close");
        w.into_vec()
    };
    seed2.extend_from_slice(&pack_step(MID_CLOSE, &close_req, MID_CLOSE, &[], None));

    let reader: Arc<dyn DaxHostReader> = Arc::new(CheckingDaxReader);
    let cfg = FuzzConfig::new("cladefs_gofer_fiemap_cache")
        .max_len(16 * 1024)
        .heap_limit_bytes(64 * 1024 * 1024)
        .max_duration(Duration::from_secs(3))
        .seeds(vec![seed1, seed2]);

    let stats = fuzz_engine::run(cfg, |input| {
        let mount_cow = MountCowState::new();
        let session = FiemapSessionState::with_mount_cow(Arc::clone(&reader), mount_cow);

        let mut cur = InputCursor::new(input);
        for _ in 0..24 {
            if cur.is_empty() {
                break;
            }
            let req_mid = cur.u16();
            let req_len = usize::from(cur.u16()).min(2048);
            let req_payload = cur.take_exact_or_rest(req_len);
            let resp_mid = cur.u16();
            let resp_len = usize::from(cur.u16()).min(2048);
            let resp_body = cur.take_exact_or_rest(resp_len).to_vec();

            // Optionally enqueue 0..=3 scripted FIEMAP responses (including multi-page pagination
            // or malformed/adversarial extent tables from an untrusted guest).
            let mut fiemap_replies = VecDeque::new();
            let fm_count = usize::from(cur.u8() % 4);
            for _ in 0..fm_count {
                if cur.is_empty() {
                    break;
                }
                let fm_len = usize::from(cur.u16()).min(2048);
                let fm_body = cur.take_exact_or_rest(fm_len).to_vec();
                fiemap_replies.push_back((MID_INTERNAL_FIEMAP, fm_body));
            }

            let mock = ScriptedGuestChannel {
                fiemap_replies,
                next_rpc_reply: (resp_mid, resp_body),
                fiemap_calls: 0,
            };
            let mut channel = FiemapInterceptChannel::new(mock, Arc::clone(&session));
            let before_hits = session.stats().pread_bypass_hits;
            let (out_mid, out_body) =
                channel.call(req_mid, req_payload).expect("mock channel never fails");
            let after_hits = session.stats().pread_bypass_hits;
            if after_hits > before_hits {
                assert_eq!(out_mid, MID_PREAD);
                let mut c = Cursor::new(&out_body);
                let n = c.u64().expect("bypass PRead must start with u64 byte count");
                assert_eq!(n as usize, c.remaining(), "bypass PRead length header must match body");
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

struct CheckingBackend {
    mount_reply: Vec<u8>,
}

struct CheckingConn {
    mount_reply: Vec<u8>,
}

struct CheckingChan {
    mount_reply: Vec<u8>,
}

impl RpcChannel for CheckingChan {
    fn call(&mut self, mid: Mid, _payload: &[u8]) -> io::Result<(Mid, Vec<u8>)> {
        assert!(
            !matches!(
                mid,
                MID_INTERNAL_FIEMAP
                    | MID_INTERNAL_SHUTDOWN
                    | MID_INTERNAL_SYNCFS
                    | MID_INTERNAL_SHM_INIT
                    | MID_INTERNAL_PREAD_SHM
                    | MID_INTERNAL_PWRITE_SHM
            ),
            "transport MUST block internal mid {mid:#x} at untrusted Sentry boundary"
        );
        if mid == MID_MOUNT {
            return Ok((MID_MOUNT, self.mount_reply.clone()));
        }
        let mut w = Writer::with_capacity(4);
        ErrorResp { errno: libc::EOPNOTSUPP as u32 }.encode(&mut w);
        Ok((MID_ERROR, w.into_vec()))
    }
}

impl RpcConnection for CheckingConn {
    type Channel = CheckingChan;
    fn open_channel(&self) -> io::Result<Self::Channel> {
        Ok(CheckingChan { mount_reply: self.mount_reply.clone() })
    }
}

impl RpcBackend for CheckingBackend {
    type Connection = CheckingConn;
    fn open_connection(&self) -> io::Result<Self::Connection> {
        Ok(CheckingConn { mount_reply: self.mount_reply.clone() })
    }
}

#[test]
fn fuzz_gofer_transport_uds_connection() {
    /// The longest stream of frames fuzzed, which the Sentry's side sends at once.
    const MAX_LEN: usize = 2048;
    let valid_mount_resp = {
        let mut w = Writer::new();
        MountResp {
            root: Inode {
                control_fd: 1,
                stat: Statx { mask: STATX_BASIC_STATS, mode: 0o040755, ino: 1, ..Statx::default() },
            },
            max_message_size: MessageLimit::new(16 * 1024).expect("16 KiB limit"),
            supported_ms: vec![MID_MOUNT, MID_PREAD],
        }
        .encode(&mut w)
        .expect("mount resp");
        w.into_vec()
    };

    let pack_uds = |frames: &[(Mid, &[u8])]| -> Vec<u8> {
        let mut out = Vec::new();
        for &(mid, body) in frames {
            out.extend_from_slice(&SockHeader { payload_len: body.len() as u32, mid }.encode());
            out.extend_from_slice(body);
        }
        out
    };

    let seeds = vec![
        pack_uds(&[(MID_MOUNT, &[]), (MID_PREAD, &[0u8; 24])]),
        pack_uds(&[
            (MID_INTERNAL_FIEMAP, &[]),
            (MID_INTERNAL_SHUTDOWN, &[]),
            (MID_INTERNAL_SYNCFS, &[]),
            (MID_INTERNAL_SHM_INIT, &[]),
            (MID_INTERNAL_PREAD_SHM, &[]),
            (MID_INTERNAL_PWRITE_SHM, &[]),
        ]),
        pack_uds(&[(MID_MOUNT, &[]), (MID_CHANNEL, &[])]),
        SockHeader { payload_len: u32::MAX, mid: MID_MOUNT }.encode().to_vec(),
        vec![0, 1, 2],
        // As many frames as `max_len` holds, each a header alone, each answered: more replies
        // than the socket's buffer holds, which a peer has to read (board 17911).
        pack_uds(&[(MID_MOUNT, &[][..]); MAX_LEN / SOCK_HEADER_LEN]),
    ];

    let backend = Arc::new(CheckingBackend { mount_reply: valid_mount_resp });
    let cfg = FuzzConfig::new("cladefs_gofer_transport_uds")
        .max_len(MAX_LEN)
        .heap_limit_bytes(64 * 1024 * 1024)
        .max_duration(Duration::from_secs(2))
        .seeds(seeds);

    let stats = fuzz_engine::run(cfg, |input| {
        let (server, mut sending) = UnixStream::pair().expect("socketpair");
        let reading = sending.try_clone().expect("the Sentry's reading side");
        // The Sentry's side, as a peer is: it sends the input and closes its sending side, so that
        // the server reads every frame and then its end, and meanwhile reads every reply until the
        // server closes, each on a thread of its own, as neither may wait on the other: a peer
        // that never read held the server for good once its replies filled the socket's buffer,
        // as 256 header-only frames' replies do (board 17911), and one that read only once it
        // had sent did too on a replayed input past the buffer (hotbed review 1269).
        let input = input.to_vec();
        let sender = std::thread::spawn(move || {
            // A server that refuses a frame stops reading and closes: the rest of the input finds
            // it gone (EPIPE), which a fuzzed stream may well end in.
            let _sent = sending.write_all(&input).and_then(|()| sending.shutdown(Shutdown::Write));
        });
        let replies = std::thread::spawn(move || {
            // What the server sent, read or not, is all there is once it closes (ECONNRESET).
            let _read = io::copy(&mut &reading, &mut io::sink());
        });
        let stop = Arc::new(AtomicBool::new(false));
        // Expected errors (truncated frame, EMSGSIZE, EPIPE) are normal for fuzzed wire bytes.
        let _res = serve_connection(OwnedFd::from(server), Arc::clone(&backend), stop);
        // The server's end of the socket closed as it returned: the sender's writes fail, and the
        // reader reads its end.
        sender.join().expect("the Sentry's sending side");
        replies.join().expect("the Sentry's reading side");
    });

    if fuzz_engine::sancov_active() {
        assert!(stats.total_edges > 0, "expected SanCov edge counters");
        assert!(stats.covered_edges > 0, "expected SanCov edge coverage");
    } else {
        assert!(stats.executions > 0);
    }
}
