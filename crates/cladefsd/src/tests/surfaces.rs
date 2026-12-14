// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! The managed daemon shared by the isolation and recovery suites. Every
//! variant is visited by both suites, with no separate list to keep in sync.
use super::stream::{Failure, TOKEN, guest_at_within};
use super::{BLOCK, pattern, read, write};
use crate::client::CellClient;
use crate::control::proto::{GrantRequest, Serve9pRequest, StatCellRequest, Stop9pRequest};
use crate::testing_control::Control;
use cladefs_core::{CellId, ExtentId};
use std::os::fd::AsFd;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::time::Duration;

pub(super) use crate::Surface;

pub(super) struct Services {
    pub socket: PathBuf,
    pub control: PathBuf,
    pub granted: PathBuf,
    pub peer: String,
    pub guest: PathBuf,
    pub disk: PathBuf,
    pub alice: CellId,
    pub client: CellClient,
    export: String,
    streams: std::sync::Mutex<std::sync::mpsc::Receiver<std::os::unix::net::UnixStream>>,
    vsock: std::sync::Mutex<unkernel_host::vsock::VsockHost>,
    pub disk_client: CellClient,
    window: std::thread::JoinHandle<()>,
    pub dir: tempfile::TempDir,
}

impl Services {
    pub fn start() -> Self {
        let daemon = crate::Daemon::process();
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        daemon.configure_disks(&[root.join("disk")]).unwrap();
        let parts = root.join("parts");
        std::fs::create_dir(&parts).unwrap();
        daemon.configure_part_cache(&[parts], crate::storage::DEFAULT_PART_CACHE_BYTES).unwrap();
        let mut config = cladefs_config::Config::default();
        config.cas.enabled = true;
        daemon.block_on(crate::cas::start_on(daemon, &config)).unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let peer = listener.local_addr().unwrap().to_string();
        daemon
            .block_on(crate::peers::start_on(daemon, &peer, listener, Vec::<String>::new()))
            .unwrap();
        let control = root.join("control");
        let tenant_dir = root.join("tenants");
        std::fs::create_dir(&tenant_dir).unwrap();
        let listener = UnixListener::bind(&control).unwrap();
        daemon.serving.send_replace(true);
        std::thread::spawn(move || crate::control::serve_control(listener, tenant_dir).unwrap());
        let socket = root.join("vm");
        let listener = UnixListener::bind(&socket).unwrap();
        std::thread::spawn(move || crate::server::serve(listener));
        let admin = Control::connect(&control).unwrap();
        let grant = |tenant| {
            PathBuf::from(
                admin
                    .call(async |c| c.grant(GrantRequest { tenant, ..Default::default() }).await)
                    .unwrap()
                    .socket,
            )
        };
        let client = CellClient::connect_new(grant(1), 1, 64 << 20).unwrap();
        let alice = CellId { tenant: 1, id: client.cell() };
        let granted = grant(2);
        let guest = root.join("guest");
        attach(&client, &guest, None);
        let disk = root.join("pmem");
        let window = super::default_tenant().unwrap().memory_windows().test_disk("pmem", 16 << 20);
        let disk_client = CellClient::connect_new(&socket, 0, 16 << 20).unwrap();
        attach(&disk_client, &disk, Some("pmem"));
        let (send, streams) = std::sync::mpsc::channel();
        daemon.exports.use_backend(std::sync::Arc::new(crate::export::testing::Guest(alice, send)));
        let request = Serve9pRequest {
            tenant: alice.tenant,
            cell: alice.id,
            listen_addr: "127.0.0.1:0".into(),
            ..Default::default()
        };
        let export = admin.call(async |c| c.serve9p(request).await).unwrap().address;
        let mut host = unkernel_host::vsock::VsockHost::new(true, std::sync::Arc::new(drop));
        assert_eq!(host.driver_init(3, 4096), 0);
        let vsock = std::sync::Mutex::new(host);
        Self {
            socket,
            control,
            granted,
            peer,
            guest,
            disk,
            alice,
            client,
            vsock,
            export,
            streams: std::sync::Mutex::new(streams),
            disk_client,
            window,
            dir,
        }
    }

    pub fn finish(self) {
        let request = Stop9pRequest {
            tenant: self.alice.tenant,
            cell: self.alice.id,
            version: 0,
            force: true,
        };
        Control::connect(&self.control).unwrap().call(async |c| c.stop9p(request).await).unwrap();
        assert!(std::net::TcpStream::connect(&self.export).is_err());
        drop(self.disk_client);
        self.window.join().unwrap();
    }

    pub fn export(&self, malformed: bool) -> Result<(), Failure> {
        use std::io::{Read, Write};
        let pair = || -> Result<_, Failure> {
            let tcp = std::net::TcpStream::connect(&self.export)
                .map_err(|e| Failure::Other(e.to_string()))?;
            let wait = Duration::from_secs(4);
            tcp.set_read_timeout(Some(wait)).unwrap();
            let guest = self
                .streams
                .lock()
                .unwrap()
                .recv_timeout(wait)
                .map_err(|e| Failure::Other(e.to_string()))?;
            guest.set_read_timeout(Some(wait)).unwrap();
            Ok((tcp, guest))
        };
        if malformed {
            let (mut tcp, guest) = pair()?;
            tcp.write_all(&[0xff, 0xff]).unwrap();
            drop(tcp);
            let mut partial = Vec::new();
            guest.take(3).read_to_end(&mut partial).unwrap();
            assert_eq!(partial, [0xff, 0xff]);
        }
        let (mut tcp, mut guest) = pair()?;
        let mut bytes = [0; 4];
        tcp.write_all(b"ping").unwrap();
        guest.read_exact(&mut bytes).unwrap();
        assert_eq!(&bytes, b"ping");
        guest.write_all(b"pong").unwrap();
        tcp.read_exact(&mut bytes).unwrap();
        assert_eq!(&bytes, b"pong");
        self.vsock(malformed);
        Ok(())
    }

    fn vsock(&self, malformed: bool) {
        use unkernel_host::vsock::*;
        let mut host = self.vsock.lock().unwrap();

        let mut packet = VsockHeader {
            src_cid: VSOCK_GUEST_CID,
            dst_cid: VSOCK_HOST_CID,
            src_port: 1,
            dst_port: 2,
            sock_type: VSOCK_TYPE_STREAM,
            op: VSOCK_OP_REQUEST,
            len: 0,
            flags: 0,
            buf_alloc: 4096,
            fwd_cnt: 0,
        }
        .encode_packet(&[]);
        // SAFETY: the packet lives through the synchronous driver call.
        let ram = unsafe { unkernel_host::wasi::RamSlice::new(packet.as_mut_ptr(), packet.len()) };
        if malformed {
            for off in [1, VSOCK_HEADER_SIZE, usize::MAX] {
                assert_eq!(host.driver_send(&ram, off, 0, 0), (-libc::EINVAL, false));
                assert_eq!(host.driver_send(&ram, 0, off, usize::MAX), (-libc::EINVAL, false));
            }
            assert_eq!(host.driver_rx_len(), 0);
        }
        // An unsolicited connection gets exactly one reset, even after a bad frame.
        assert_eq!(host.driver_send(&ram, 0, 0, 0), (0, true));
        let mut reply = [0u8; VSOCK_HEADER_SIZE + 1];
        // SAFETY: this buffer is exclusive until the synchronous receive returns.
        let dst = unsafe { unkernel_host::wasi::RamSlice::new(reply.as_mut_ptr(), reply.len()) };
        assert_eq!(host.driver_recv(&dst, 1, VSOCK_HEADER_SIZE), VSOCK_HEADER_SIZE as i32);
        assert_eq!(VsockHeader::decode(&reply[1..]).unwrap().op, VSOCK_OP_RST);
        assert_eq!(host.driver_rx_len(), 0);
    }

    pub fn honest(&self, sequence: u64) -> Result<(), Failure> {
        let id = ExtentId { cell: self.alice.id, sequence };
        let data = pattern(sequence as u8, BLOCK);
        write(&self.client, id, 0, &data)?;
        self.client.commit(None)?;
        assert_eq!(read(&self.client, id, 0, BLOCK)?, data);
        Ok(())
    }

    pub fn stat(&self) -> Result<(), Failure> {
        let request = StatCellRequest { tenant: 1, cell: self.alice.id };
        let stat = Control::connect(&self.control)?.call(async |c| c.stat_cell(request).await)?;
        assert_eq!(stat.capacity, 64 << 20);
        Ok(())
    }

    pub fn stream(&self, path: &Path) -> Result<(), Failure> {
        guest_at_within(path, Duration::from_secs(3)).map(drop)
    }

    pub fn peer_part(&self, home: u32) -> Result<(), tonic::Status> {
        let daemon = crate::Daemon::process();
        daemon.block_on(async {
            let (mut client, _channel) =
                crate::peers::client_on(daemon, &self.peer).map_err(tonic::Status::unavailable)?;
            let request = crate::peers::proto::GetPartRequest {
                home,
                bucket: cladefs_core::bucket::Host::from_host(&daemon.host).unwrap().bucket,
                key: bucket_cell::layout::flat::segment(self.alice, u64::MAX, 1),
                site: crate::peers::site_on(daemon).into(),
                ..Default::default()
            };
            client.get_part(request).await.map(drop)
        })
    }

    pub fn cas(&self, sha256: Vec<u8>) -> Result<Vec<crate::cas::proto::Digest>, tonic::Status> {
        use crate::cas::proto::{Digest, FindMissingBlobsRequest};
        let cas = crate::testing_control::Cas::connect(&self.control)
            .map_err(|e| tonic::Status::unavailable(e.to_string()))?;
        let req = FindMissingBlobsRequest { digests: vec![Digest { sha256, size: 1 }] };
        cas.call(async |c| c.find_missing_blobs(req).await).map(|response| response.missing)
    }
}

fn attach(cell: &CellClient, port: &Path, device: Option<&str>) {
    let bound = UnixListener::bind(port).unwrap();
    cell.guest_stream(false, false, TOKEN, device, device.is_some(), false, bound.as_fd()).unwrap();
}

#[derive(Clone, Copy, PartialEq)]
pub(super) enum Handshake {
    Valid,
    Missing,
    WrongDescriptor,
    Idle,
    WrongRegion,
}

/// The memory service accepts a single VM and unlinks its listener.
/// Keep the backing allocation live until the serving thread has exited.
pub(super) fn memory_session(path: &Path, case: Handshake) -> Result<(), Failure> {
    use crate::memory_backend::{self, Limits, Listening};
    use cladefs_wire::memory_backend::{FromVmm, GuestRegion, ToVmm, recv, send};
    use std::os::fd::AsRawFd;
    use std::os::unix::net::UnixStream;
    let daemon = crate::Daemon::process();
    let cell =
        daemon.block_on(daemon.create_embedded(0, 16 << 20, crate::embedded::Kind::Memory))?;
    let listener = UnixListener::bind(path).map_err(|e| Failure::Other(e.to_string()))?;
    let limits = Limits { connect: Duration::from_secs(2), ..Default::default() };
    let server = memory_backend::serve(
        Listening { listener, socket: path.into() },
        super::default_tenant()?,
        cell,
        limits,
    );
    let ps = super::page_size() as usize;
    let ram = vec![0u8; 2 * ps];
    let region = GuestRegion {
        base_host_virt_addr: (ram.as_ptr() as usize).next_multiple_of(ps) as u64,
        size: ps,
        offset: 0,
        page_size: ps,
        pmem_id: None,
        guest_phys_addr: Some(0),
    };
    let hello = FromVmm::Handshake { regions: vec![region] };
    let failure = |e| Failure::Other(format!("{e:?}"));
    let exchange = (|| -> Result<Option<UnixStream>, Failure> {
        let socket = UnixStream::connect(path).map_err(|e| Failure::Other(e.to_string()))?;
        socket.set_read_timeout(Some(Duration::from_secs(4))).unwrap();
        match case {
            Handshake::Missing => {
                send(&socket, &FromVmm::Mapped { id: u64::MAX }, &[]).map_err(failure)?
            }
            Handshake::WrongDescriptor => {
                send(&socket, &hello, &[socket.as_raw_fd()]).map_err(failure)?
            }
            Handshake::Idle => {
                // Leave the connection idle past the handshake deadline.
                return Ok(Some(socket));
            }
            Handshake::WrongRegion | Handshake::Valid => {
                send(&socket, &hello, &[]).map_err(failure)?;
                let (ToVmm::Map { id, .. }, _) = recv::<ToVmm>(&socket).map_err(failure)? else {
                    panic!("expected a memory map")
                };
                let id = if case != Handshake::Valid { id.wrapping_add(1) } else { id };
                send(&socket, &FromVmm::Mapped { id }, &[]).map_err(failure)?;
                if case == Handshake::Valid {
                    assert!(matches!(recv::<ToVmm>(&socket).map_err(failure)?.0, ToVmm::Ready));
                }
            }
        }
        Ok((case != Handshake::Valid).then_some(socket))
    })();
    // Keep invalid clients connected so EOF cannot be the reason for refusal.
    // Even a failed send or receive joins the server before releasing RAM.
    let served = server.join().unwrap();
    drop(ram);
    let reason = match case {
        Handshake::Valid => {
            served.map_err(Failure::Other)?;
            return exchange.map(drop);
        }
        Handshake::Missing => "in place of a handshake",
        Handshake::WrongDescriptor => "in place of a userfaultfd",
        Handshake::Idle => "timed out",
        Handshake::WrongRegion => "an answer to map 2, waiting for 1",
    };
    drop(exchange?);
    let error = served.unwrap_err();
    assert!(error.contains(reason), "{error}");
    Ok(())
}
