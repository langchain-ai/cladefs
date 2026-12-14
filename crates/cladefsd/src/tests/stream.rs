// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

use cladefs_core::Errno;
use cladefs_core::extent_requests::protocol as doc4;
use doc4::{ExtentIdLe, IoArgs, RequestHeader, Response};
use std::io::{Read as _, Write as _};
use std::os::fd::AsFd as _;
use std::os::unix::net::{UnixListener, UnixStream};
use std::time::Duration;
use zerocopy::{FromBytes as _, Immutable, IntoBytes};

pub(super) const RESPONSE: usize = size_of::<Response>();
pub(super) const TOKEN: [u8; doc4::STREAM_TOKEN_LEN] = *b"sixteen byte key";

pub(super) fn bytes<T: IntoBytes + Immutable>(
    type_: u32,
    flags: u32,
    args: Option<T>,
    data: &[u8],
) -> Vec<u8> {
    let header = RequestHeader { type_: type_.to_le(), flags: flags.to_le(), unique: 7 };
    let mut bytes = header.as_bytes().to_vec();
    if let Some(args) = &args {
        bytes.extend_from_slice(args.as_bytes());
    }
    bytes.extend_from_slice(data);
    bytes
}

pub(super) fn io(cell: u64, sequence: u64, offset: u64, len: usize) -> IoArgs {
    IoArgs {
        id: ExtentIdLe { cell: cell.to_le(), sequence: sequence.to_le() },
        offset: offset.to_le(),
        len: (len as u32).to_le(),
        root_len: 0,
    }
}

/// How a path failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Failure {
    /// With this errno, as a VM process or its guest is told.
    Errno(Errno),
    /// Otherwise: its connection lost, refused, or no answer.
    Other(String),
}

impl From<Errno> for Failure {
    fn from(errno: Errno) -> Self {
        Self::Errno(errno)
    }
}

impl From<cladefs_core::Error> for Failure {
    fn from(err: cladefs_core::Error) -> Self {
        match err.errno() {
            Some(errno) => Self::Errno(errno),
            None => Self::Other(format!("{err:#}")),
        }
    }
}

pub(super) fn guest_at_within(
    port: &std::path::Path,
    timeout: Duration,
) -> Result<UnixStream, Failure> {
    let lost = |what: &str, err: std::io::Error| Failure::Other(format!("{what}: {err}"));
    let mut stream = UnixStream::connect(port).map_err(|err| lost("connecting", err))?;
    stream.set_read_timeout(Some(timeout)).unwrap();
    stream.write_all(&TOKEN).map_err(|err| lost("its token", err))?;
    let info = bytes::<()>(doc4::VIRTIO_EXTENT_T_INFO, 0, None, &[]);
    ask(&mut stream, &info, size_of::<doc4::Info>() + RESPONSE)?;
    Ok(stream)
}

/// The reply to the request `readable` sent on `stream`, `writable` bytes for the device: what
/// the device wrote, the response apart, if its status says it succeeded.
pub(super) fn ask(
    stream: &mut UnixStream,
    readable: &[u8],
    writable: usize,
) -> Result<Vec<u8>, Failure> {
    let lost = |err: std::io::Error| Failure::Other(format!("the stream lost: {err}"));
    let head = doc4::StreamRequest {
        tag: 1u64.to_le(),
        readable: (readable.len() as u32).to_le(),
        writable: (writable as u32).to_le(),
    };
    stream.write_all(head.as_bytes()).map_err(lost)?;
    stream.write_all(readable).map_err(lost)?;
    let mut reply = doc4::StreamReply::default();
    stream.read_exact(reply.as_mut_bytes()).map_err(lost)?;
    let mut written = vec![0u8; u32::from_le(reply.written) as usize];
    stream.read_exact(&mut written).map_err(lost)?;
    // Nothing written, as the driver takes a chain returned so: `EIO`.
    let Some(at) = written.len().checked_sub(RESPONSE) else {
        return Err(Failure::Errno(Errno::EIO));
    };
    let response = doc4::Response::read_from_bytes(&written[at..]).unwrap();
    written.truncate(at);
    match u32::from_le(response.status) {
        0 => Ok(written),
        status => Err(Failure::Errno(Errno::from_raw(status.cast_signed()))),
    }
}

/// A successful configuration interrupt leaves the guest responsible for the answer. Even
/// with no filesystem stats, STATS must complete GetStats with a present guest (board 17043).
#[test]
fn disk_guest_answers_stats() {
    use crate::control::proto::{GetStatsRequest, GuestStats};
    use crate::stats::WAIT;

    super::host();
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("control");
    let listener = UnixListener::bind(&socket).unwrap();
    let tenants = dir.path().join("tenants");
    std::thread::spawn(move || crate::control::serve_control(listener, tenants).unwrap());
    let control = crate::testing_control::Control::connect(socket).unwrap();
    let tenant = super::default_tenant().unwrap();
    let disk = tenant.memory_windows().test_disk("disk", 16 << 20);
    let (cell, served) = super::connect(&dir.path().join("cell"), 16 << 20);
    let port = dir.path().join("vsock_5000");
    let bound = UnixListener::bind(&port).unwrap();
    cell.guest_stream(false, false, TOKEN, Some("disk"), true, false, bound.as_fd()).unwrap();
    drop(bound);
    let mut guest = guest_at_within(&port, WAIT).unwrap();

    // A valid FREEZE on a raw stream is still forbidden on the disk.
    let freeze = bytes::<()>(doc4::VIRTIO_EXTENT_T_FREEZE, 0, None, &[]);
    assert_eq!(ask(&mut guest, &freeze, RESPONSE), Err(Failure::Errno(Errno::EINVAL)));

    let stats = || control.call(async |c| c.get_stats(GetStatsRequest::default()).await).unwrap();
    // Before activation the VM process answers on its own.
    let inactive = stats();
    let [vm] = inactive.vms.as_slice() else { panic!("{inactive:?}") };
    assert!(vm.answered && vm.guest.is_none());

    let (interrupt, asks) = std::sync::mpsc::channel();
    cell.on_stats_asked(move |asked| interrupt.send(asked).is_ok());
    let mut answer = move |text: &str| {
        let asked = asks.recv_timeout(WAIT).unwrap();
        let args = doc4::StatsArgs { asked: asked.to_le() };
        let request = bytes(doc4::VIRTIO_EXTENT_T_STATS, 0, Some(args), text.as_bytes());
        ask(&mut guest, &request, RESPONSE)
    };
    for text in ["", "reads 42\n"] {
        let (reply, report) = std::thread::scope(|scope| {
            let answer = scope.spawn(|| answer(text));
            let report = stats();
            (answer.join().unwrap(), report)
        });
        let [vm] = report.vms.as_slice() else { panic!("{report:?}") };
        assert_eq!(vm.cell, cell.cell());
        assert_eq!((reply, vm.answered), (Ok(vec![]), true), "STATS {text:?}");
        let mut expected = GuestStats::default();
        if !text.is_empty() {
            expected.counters.insert("reads".into(), 42);
        }
        assert_eq!(vm.guest.as_ref(), Some(&expected));
    }
    drop(answer);
    drop(cell);
    served.join().unwrap();
    disk.join().unwrap();
}
