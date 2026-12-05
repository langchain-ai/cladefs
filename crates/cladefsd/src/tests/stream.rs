// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Board 14663: doc-4's stream transport, the guest's data requests over vsock, which the daemon
//! serves itself: a test plays the guest's driver and its VMM's vsock device, connecting to the
//! listener the VM process hands the daemon. A guest's reads, writes, commits, frees, root and info
//! served end to end by a real daemon's cell, replies tagged as their requests, several in flight;
//! the window's and the device's state's requests refused; a stream past the protocol's bounds
//! closed, the daemon serving on, and a guest connecting again served; a listener that is none
//! refused, and a second refused; and every stream shut down as the connection ends.

use super::{BLOCK, connect, host};
use crate::client::CellClient;
use cladefs_core::Errno;
use cladefs_core::extent_requests::protocol as doc4;
use doc4::{
    CommitArgs, ExtentIdLe, Info, IoArgs, RequestHeader, Response, RootLen, StreamReply,
    StreamRequest,
};
use std::io::{Read, Write};
use std::os::fd::AsFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::thread::JoinHandle;
use zerocopy::{FromBytes, Immutable, IntoBytes};

pub(super) const RESPONSE: usize = size_of::<Response>();
/// The token the rig's streams begin with, as a device's configuration has it.
pub(super) const TOKEN: [u8; doc4::STREAM_TOKEN_LEN] = *b"sixteen byte key";

/// A daemon's connection to a cell, and the listener its guest's streams come to.
struct Rig {
    cell: CellClient,
    served: JoinHandle<()>,
    /// Where the guest's streams connect, as a VMM's vsock device does.
    listener: PathBuf,
    _dir: tempfile::TempDir,
}

impl Rig {
    fn new() -> Self {
        Self::windowed(None)
    }

    /// Its guest's window the VM's pmem device `window`, if given (board 14804).
    fn windowed(window: Option<&str>) -> Self {
        Self::configured(window, false)
    }

    fn configured(window: Option<&str>, frozen: bool) -> Self {
        Self::configured_with_token(window, frozen, TOKEN)
    }

    fn configured_with_token(
        window: Option<&str>,
        frozen: bool,
        token: [u8; doc4::STREAM_TOKEN_LEN],
    ) -> Self {
        host();
        let dir = tempfile::tempdir().unwrap();
        let (cell, served) = connect(&dir.path().join("store"), 64 << 20);
        let listener = dir.path().join("vsock.sock_5000");
        let bound = UnixListener::bind(&listener).unwrap();
        cell.guest_stream(false, frozen, token, window, false, false, bound.as_fd()).unwrap();
        // The daemon holds its own: the VM process's closes, as a VMM's does once handed over.
        drop(bound);
        Self { cell, served, listener, _dir: dir }
    }

    /// A guest's stream, connected, its token sent, as its kernel's driver does.
    fn stream(&self) -> UnixStream {
        self.stream_with_token(&TOKEN)
    }

    fn stream_with_token(&self, token: &[u8; doc4::STREAM_TOKEN_LEN]) -> UnixStream {
        let mut stream = UnixStream::connect(&self.listener).unwrap();
        stream.write_all(token).unwrap();
        stream
    }

    /// Connects and sends `token`, asserting connection succeeds (`MAX_PENDING` is enforced after
    /// `accept()`) while permitting `BrokenPipe`/`ConnectionReset` on token write if the daemon
    /// deliberately closes connections past `MAX_PENDING` (review 306 #1791, review 308 #1805).
    fn try_stream_with_token(&self, token: &[u8; doc4::STREAM_TOKEN_LEN]) -> Option<UnixStream> {
        let mut stream = UnixStream::connect(&self.listener).unwrap();
        match stream.write_all(token) {
            Ok(()) => Some(stream),
            Err(err)
                if matches!(
                    err.kind(),
                    std::io::ErrorKind::BrokenPipe | std::io::ErrorKind::ConnectionReset
                ) =>
            {
                None
            }
            Err(err) => panic!("unexpected error writing stream token: {err}"),
        }
    }

    /// Ends the connection, and checks the daemon served it to its end.
    fn finish(self) {
        drop(self.cell);
        self.served.join().unwrap();
    }
}

/// A doc-4 request's bytes: header, arguments, data.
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

fn errno(errno: Errno) -> u32 {
    errno.raw().cast_unsigned()
}

/// Sends the request of `readable` bytes, with `writable` for the device, tagged `tag`.
fn send(stream: &mut UnixStream, tag: u64, readable: &[u8], writable: usize) {
    let head = StreamRequest {
        tag: tag.to_le(),
        readable: (readable.len() as u32).to_le(),
        writable: (writable as u32).to_le(),
    };
    stream.write_all(head.as_bytes()).unwrap();
    stream.write_all(readable).unwrap();
}

/// The next reply: its tag, what the device wrote, the response apart, and its status.
fn reply(stream: &mut UnixStream) -> (u64, Vec<u8>, u32) {
    let mut head = StreamReply::default();
    stream.read_exact(head.as_mut_bytes()).unwrap();
    let mut written = vec![0u8; u32::from_le(head.written) as usize];
    stream.read_exact(&mut written).unwrap();
    let response = Response::read_from_bytes(&written[written.len() - RESPONSE..]).unwrap();
    written.truncate(written.len() - RESPONSE);
    (u64::from_le(head.tag), written, u32::from_le(response.status))
}

/// Serves one request on `stream`: what the device wrote, the response apart, and its status.
fn request(stream: &mut UnixStream, readable: &[u8], writable: usize) -> (Vec<u8>, u32) {
    send(stream, 1, readable, writable);
    let (tag, written, status) = reply(stream);
    assert_eq!(tag, 1);
    assert_eq!(written.len(), writable - RESPONSE, "the device wrote part of what it writes");
    (written, status)
}

/// A guest's data requests on its stream, served by a daemon's cell end to end: info; writes and
/// reads; a commit setting the root, and the root read; a write committed in one request; frees;
/// several requests in flight at once, each reply tagged as its request; and the requests the
/// stream doesn't take refused, the stream serving on.
#[test]
fn a_guests_data_requests_are_served_on_its_stream() {
    let rig = Rig::new();
    let cell = rig.cell.cell();
    let mut stream = rig.stream();

    let info = bytes::<()>(doc4::VIRTIO_EXTENT_T_INFO, 0, None, &[]);
    let (written, status) = request(&mut stream, &info, size_of::<Info>() + RESPONSE);
    assert_eq!(status, 0);
    let info = Info::read_from_bytes(&written).unwrap();
    assert_eq!((u64::from_le(info.cell), u64::from_le(info.capacity)), (cell, 64 << 20));

    let data: Vec<u8> = (0..2 * BLOCK).map(|i| (i % 251) as u8).collect();
    let write = bytes(doc4::VIRTIO_EXTENT_T_WRITE, 0, Some(io(cell, 1, 0, data.len())), &data);
    assert_eq!(request(&mut stream, &write, RESPONSE), (vec![], 0));
    let read = bytes(doc4::VIRTIO_EXTENT_T_READ, 0, Some(io(cell, 1, 0, data.len())), &[]);
    assert_eq!(request(&mut stream, &read, data.len() + RESPONSE), (data.clone(), 0));
    // A commit setting the root, its write sealed: written again, refused.
    let root = b"the root".to_vec();
    let commit_args = CommitArgs { root_len: (root.len() as u32).to_le(), reserved: 0 };
    let commit = bytes(
        doc4::VIRTIO_EXTENT_T_COMMIT,
        doc4::VIRTIO_EXTENT_COMMIT_UPLOADED | doc4::VIRTIO_EXTENT_COMMIT_ROOT,
        Some(commit_args),
        &root,
    );
    assert_eq!(request(&mut stream, &commit, RESPONSE), (vec![], 0));
    // Other bytes than it holds: what it holds, written again, succeeds (the next test's).
    let other = vec![0x5a; BLOCK];
    let sealed = bytes(doc4::VIRTIO_EXTENT_T_WRITE, 0, Some(io(cell, 1, 0, BLOCK)), &other);
    assert_eq!(request(&mut stream, &sealed, RESPONSE).1, errno(Errno::EPERM));
    let read_root = bytes::<()>(doc4::VIRTIO_EXTENT_T_ROOT, 0, None, &[]);
    let returned = doc4::MAX_ROOT as usize + size_of::<RootLen>();
    let (written, status) = request(&mut stream, &read_root, returned + RESPONSE);
    assert_eq!(status, 0);
    let len = RootLen::read_from_bytes(&written[doc4::MAX_ROOT as usize..]).unwrap();
    assert_eq!(&written[..u32::from_le(len.len) as usize], &root[..]);
    // The cell holds it, as the socket reads it.
    let mut back = vec![0u8; data.len()];
    let extent = cladefs_core::ExtentId { cell, sequence: 1 };
    rig.cell.read(extent, 0, &mut [cladefs_core::VolatileSliceMut::from(&mut back[..])]).unwrap();
    assert_eq!(back, data);
    // A write committed in one request; freed, then not there.
    let committed = bytes(
        doc4::VIRTIO_EXTENT_T_WRITE,
        doc4::VIRTIO_EXTENT_WRITE_COMMIT,
        Some(io(cell, 2, 0, BLOCK)),
        &data[..BLOCK],
    );
    assert_eq!(request(&mut stream, &committed, RESPONSE), (vec![], 0));
    let id = ExtentIdLe { cell: cell.to_le(), sequence: 2u64.to_le() };
    let free = bytes(doc4::VIRTIO_EXTENT_T_FREE, 0, Some(id), &[]);
    assert_eq!(request(&mut stream, &free, RESPONSE), (vec![], 0));
    let freed = bytes(doc4::VIRTIO_EXTENT_T_READ, 0, Some(io(cell, 2, 0, BLOCK)), &[]);
    assert_eq!(request(&mut stream, &freed, BLOCK + RESPONSE).1, errno(Errno::ENOENT));

    // Many reads in flight at once, each reply tagged as its request, whatever their order.
    const IN_FLIGHT: u64 = 64;
    for tag in 0..IN_FLIGHT {
        send(&mut stream, 100 + tag, &read, data.len() + RESPONSE);
    }
    let mut tags: Vec<u64> = (0..IN_FLIGHT)
        .map(|_| {
            let (tag, written, status) = reply(&mut stream);
            assert_eq!((written == data, status), (true, 0), "tag {tag}");
            tag
        })
        .collect();
    tags.sort_unstable();
    assert_eq!(tags, (100..100 + IN_FLIGHT).collect::<Vec<_>>());

    // A window request with no window, and an unknown type, are refused; the stream serves on.
    let map = bytes(
        doc4::VIRTIO_EXTENT_T_MAP,
        0,
        Some(doc4::MapArgs {
            id: ExtentIdLe { cell: cell.to_le(), sequence: 1u64.to_le() },
            offset: 0,
            len: (BLOCK as u64).to_le(),
            window_offset: 0,
        }),
        &[],
    );
    let unknown = bytes::<()>(99, 0, None, &[]);
    for refused in [map, unknown] {
        assert_eq!(request(&mut stream, &refused, RESPONSE), (vec![], errno(Errno::EINVAL)));
    }
    // Served on still.
    assert_eq!(request(&mut stream, &read, data.len() + RESPONSE), (data, 0));
    rig.finish();
}

/// Non-disk pmem window streams (`window = Some`, `disk = false`) were Fxfs-only and are refused
/// with `ENOTSUP` (hotbed question 673).
#[test]
fn non_disk_pmem_window_stream_is_refused() {
    host();
    let dir = tempfile::tempdir().unwrap();
    let (cell, served) = connect(&dir.path().join("store"), 64 << 20);
    let listener = dir.path().join("vsock.sock_5000");
    let bound = UnixListener::bind(&listener).unwrap();
    let err = cell
        .guest_stream(false, false, TOKEN, Some("extents"), false, false, bound.as_fd())
        .unwrap_err();
    assert_eq!(err, Errno::ENOTSUP);
    drop(bound);
    drop(cell);
    served.join().unwrap();
}

/// A write sent again on a stream, as its guest does once its connection is lost, its first send
/// having sealed its extent, succeeds, changing nothing, its commit made: as a `WRITE_COMMIT`
/// sent twice. Other bytes, or bytes past what the extent holds, are refused still (`EPERM`), as a
/// write to a sealed extent is (hotbed review 200).
#[test]
fn writes_sent_again_of_what_sealed_extents_hold_succeed() {
    let rig = Rig::new();
    let cell = rig.cell.cell();
    let mut stream = rig.stream();
    let data: Vec<u8> = (0..BLOCK).map(|i| (i % 249) as u8).collect();
    let committed = bytes(
        doc4::VIRTIO_EXTENT_T_WRITE,
        doc4::VIRTIO_EXTENT_WRITE_COMMIT | doc4::VIRTIO_EXTENT_WRITE_UPLOADED,
        Some(io(cell, 5, 0, BLOCK)),
        &data,
    );
    assert_eq!(request(&mut stream, &committed, RESPONSE), (vec![], 0));
    assert_eq!(request(&mut stream, &committed, RESPONSE), (vec![], 0), "sent again");
    let mut other = data.clone();
    other[7] ^= 1;
    let otherwise = bytes(doc4::VIRTIO_EXTENT_T_WRITE, 0, Some(io(cell, 5, 0, BLOCK)), &other);
    assert_eq!(request(&mut stream, &otherwise, RESPONSE).1, errno(Errno::EPERM));
    let past = bytes(doc4::VIRTIO_EXTENT_T_WRITE, 0, Some(io(cell, 5, BLOCK as u64, BLOCK)), &data);
    assert_eq!(request(&mut stream, &past, RESPONSE).1, errno(Errno::EPERM));
    let read = bytes(doc4::VIRTIO_EXTENT_T_READ, 0, Some(io(cell, 5, 0, BLOCK)), &[]);
    assert_eq!(request(&mut stream, &read, BLOCK + RESPONSE), (data, 0));
    rig.finish();
}

/// A stream past the protocol's bounds is closed, as nothing after its request could be read in
/// step: one of more bytes to read than any request has, of more to write than any returns, or of
/// no room for its response. The daemon serves on, a guest connecting again served.
#[test]
fn streams_past_the_protocols_bounds_are_closed() {
    let rig = Rig::new();
    let info = bytes::<()>(doc4::VIRTIO_EXTENT_T_INFO, 0, None, &[]);
    let past = [
        (doc4::MAX_READABLE + 1, RESPONSE),
        (info.len(), doc4::MAX_WRITABLE + 1),
        (info.len(), RESPONSE - 1),
        (size_of::<RequestHeader>() - 1, RESPONSE),
    ];
    for (readable, writable) in past {
        let mut stream = rig.stream();
        let head = StreamRequest {
            tag: 1,
            readable: (readable as u32).to_le(),
            writable: (writable as u32).to_le(),
        };
        stream.write_all(head.as_bytes()).unwrap();
        let mut rest = Vec::new();
        assert_eq!(stream.read_to_end(&mut rest).unwrap(), 0, "{readable} {writable}");
    }
    // A guest connecting again is served.
    let mut stream = rig.stream();
    assert_eq!(request(&mut stream, &info, size_of::<Info>() + RESPONSE).1, 0);
    rig.finish();
}

#[cfg(target_os = "linux")]
#[test]
fn audit_authenticated_reconnects_spawn_unbounded_threads() {
    use std::sync::atomic::Ordering;
    use std::time::{Duration, Instant};

    const TEST_TOKEN: [u8; doc4::STREAM_TOKEN_LEN] = *b"board 15067 key!";
    let probe = crate::server::stream::test_hooks::register(TEST_TOKEN);
    let rig = Rig::configured_with_token(None, false, TEST_TOKEN);
    // Hold stream 1's request in flight by setting tenant in-flight limit to 1 byte so stream 1's
    // INFO request parks in `take_in_flight`, keeping `streaming.in_flight == 1` while we open 40
    // authenticated streams in a burst (board 15067, review 306 finding 1791).
    let info = bytes::<()>(doc4::VIRTIO_EXTENT_T_INFO, 0, None, &[]);
    let mut first = rig.stream_with_token(&TEST_TOKEN);
    // Warm up and verify the stream works.
    assert_eq!(request(&mut first, &info, size_of::<Info>() + RESPONSE).1, 0);

    let tenant = crate::server::default_tenant().unwrap();
    tenant.in_flight().set_budget(Some(1));
    tenant.in_flight().add(1);

    // Send a request on `first`; its readable+writable > 1 while `held == 1` so it parks in
    // `take_in_flight`, keeping `streaming.in_flight == 1`. Synchronize deterministically on
    // admission before launching the reconnect burst (review 306 finding 1791).
    send(&mut first, 1, &info, size_of::<Info>() + RESPONSE);
    let deadline = Instant::now() + Duration::from_secs(5);
    while probe.admitted.load(Ordering::Acquire) < 2 {
        assert!(Instant::now() < deadline, "first stream INFO was not admitted within 5s");
        std::thread::sleep(Duration::from_millis(1));
    }

    let count_stream_threads = || -> usize {
        std::fs::read_dir("/proc/self/task")
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| {
                std::fs::read_to_string(e.path().join("comm"))
                    .is_ok_and(|c| c.trim().starts_with("cladefsd stream"))
            })
            .count()
    };

    let mut extra = Vec::new();
    for _ in 0..40 {
        if let Some(stream) = rig.try_stream_with_token(&TEST_TOKEN) {
            extra.push(stream);
        }
    }
    assert!(
        !extra.is_empty(),
        "expected burst reconnects to connect and deliver tokens before enforcing MAX_PENDING"
    );
    std::thread::sleep(Duration::from_millis(150));
    let threads = count_stream_threads();

    // Release the blocked request so cleanup completes cleanly.
    tenant.in_flight().sub(1);
    tenant.in_flight().set_budget(None);
    drop(extra);
    drop(first);
    rig.finish();
    crate::server::stream::test_hooks::unregister(TEST_TOKEN);

    assert!(
        threads <= 24,
        "40 authenticated reconnects spawned {threads} concurrent stream threads (expected bounded <= 24)"
    );
}

/// A stream its guest's kernel connects, beginning with the device's token, supersedes those before
/// it, which are shut down: its guest connected again, as after a reset, and is served on the new
/// one, however many times (hotbed review 210).
#[test]
fn a_new_stream_supersedes_those_before_it() {
    let rig = Rig::new();
    let info = bytes::<()>(doc4::VIRTIO_EXTENT_T_INFO, 0, None, &[]);
    let mut old = rig.stream();
    assert_eq!(request(&mut old, &info, size_of::<Info>() + RESPONSE).1, 0);
    let mut rest = Vec::new();
    for _ in 0..32 {
        let mut new = rig.stream();
        assert_eq!(request(&mut new, &info, size_of::<Info>() + RESPONSE).1, 0);
        assert_eq!(old.read_to_end(&mut rest).unwrap(), 0, "the stream before it served on");
        old = new;
    }
    rig.finish();
}

/// A stream that begins otherwise than with the device's token, a process of the guest's but its
/// kernel connecting to the port, is closed, and supersedes nothing; as is one that sends nothing,
/// once it has waited its while; and past eight yet to send their token, one is closed at once,
/// the kernel's stream connecting after served still (hotbed review 210).
#[test]
fn streams_without_the_devices_token_are_closed() {
    let rig = Rig::new();
    let info = bytes::<()>(doc4::VIRTIO_EXTENT_T_INFO, 0, None, &[]);
    let mut kernel = rig.stream();
    assert_eq!(request(&mut kernel, &info, size_of::<Info>() + RESPONSE).1, 0);
    let mut rest = Vec::new();
    let mut other = UnixStream::connect(&rig.listener).unwrap();
    other.write_all(b"another one's ky").unwrap();
    assert_eq!(other.read_to_end(&mut rest).unwrap(), 0, "a stream of another token served");
    assert_eq!(request(&mut kernel, &info, size_of::<Info>() + RESPONSE).1, 0, "superseded");
    // Silent ones: eight wait their while; a ninth is closed at once.
    let silent: Vec<UnixStream> =
        (0..8).map(|_| UnixStream::connect(&rig.listener).unwrap()).collect();
    let mut ninth = UnixStream::connect(&rig.listener).unwrap();
    assert_eq!(ninth.read_to_end(&mut rest).unwrap(), 0);
    for mut stream in silent {
        assert_eq!(stream.read_to_end(&mut rest).unwrap(), 0, "a silent stream kept");
    }
    let mut again = rig.stream();
    assert_eq!(request(&mut again, &info, size_of::<Info>() + RESPONSE).1, 0);
    rig.finish();
}

/// A listener that is no listening Unix stream socket is refused, as is a second one, and a
/// stream before the cell is open; and every stream is shut down as its connection ends.
#[test]
fn listeners_are_checked_and_stop_with_their_connection() {
    host();
    let dir = tempfile::tempdir().unwrap();
    let (cell, served) = connect(&dir.path().join("store"), 64 << 20);
    // Neither listening, nor a stream's.
    let (unconnected, _) = UnixStream::pair().unwrap();
    assert_eq!(
        cell.guest_stream(false, false, TOKEN, None, false, false, unconnected.as_fd()).err(),
        Some(Errno::EINVAL)
    );
    let datagram = std::os::unix::net::UnixDatagram::unbound().unwrap();
    assert_eq!(
        cell.guest_stream(false, false, TOKEN, None, false, false, datagram.as_fd()).err(),
        Some(Errno::EINVAL)
    );
    let path = dir.path().join("vsock.sock_5000");
    let bound = UnixListener::bind(&path).unwrap();
    cell.guest_stream(true, false, TOKEN, None, false, false, bound.as_fd()).unwrap();
    let again = UnixListener::bind(dir.path().join("again")).unwrap();
    assert_eq!(
        cell.guest_stream(false, false, TOKEN, None, false, false, again.as_fd()).err(),
        Some(Errno::EEXIST)
    );
    drop(bound);
    let mut stream = UnixStream::connect(&path).unwrap();
    stream.write_all(&TOKEN).unwrap();
    let info = bytes::<()>(doc4::VIRTIO_EXTENT_T_INFO, 0, None, &[]);
    assert_eq!(request(&mut stream, &info, size_of::<Info>() + RESPONSE).1, 0);
    // The connection ends: its stream is shut down, and its listener accepts no more.
    drop(cell);
    served.join().unwrap();
    let mut rest = Vec::new();
    assert_eq!(stream.read_to_end(&mut rest).unwrap(), 0);
    let refused = UnixStream::connect(&path).unwrap_err();
    assert_eq!(refused.kind(), std::io::ErrorKind::ConnectionRefused, "{refused}");
}

/// An unconnected Unix stream socket, made while descriptors are left.
fn unconnected() -> std::os::fd::OwnedFd {
    use std::os::fd::FromRawFd;
    // SAFETY: Makes a socket, owned below.
    let fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    assert!(fd >= 0, "{}", std::io::Error::last_os_error());
    // SAFETY: Just made, owned here.
    unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) }
}

/// Connects `socket` to the Unix socket at `path`.
fn connect_at(socket: &std::os::fd::OwnedFd, path: &std::path::Path) -> std::io::Result<()> {
    use std::os::fd::AsRawFd;
    use std::os::unix::ffi::OsStrExt;
    // SAFETY: Zeroes are an empty address, filled below.
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    for (to, from) in addr.sun_path.iter_mut().zip(path.as_os_str().as_bytes()) {
        *to = *from as libc::c_char;
    }
    let len = size_of::<libc::sockaddr_un>() as libc::socklen_t;
    // SAFETY: Connects a socket this holds to the address above, of `len` bytes.
    let connected = unsafe { libc::connect(socket.as_raw_fd(), (&raw const addr).cast(), len) };
    match connected {
        0 => Ok(()),
        _ => Err(std::io::Error::last_os_error()),
    }
}

/// Board 14983: a daemon out of descriptors for a moment, as a guest's stream connects (`accept4`
/// failing `EMFILE`), backs off and retries instead of shutting the listener down: a guest
/// connecting again once descriptors free is served, and stopping the connection still ends the
/// accepting thread cleanly.
#[test]
fn streams_are_accepted_again_once_descriptors_free() {
    let rig = Rig::new();
    let info = bytes::<()>(doc4::VIRTIO_EXTENT_T_INFO, 0, None, &[]);
    let mut first = rig.stream();
    assert_eq!(request(&mut first, &info, size_of::<Info>() + RESPONSE).1, 0);
    let (pending, again) = (unconnected(), unconnected());
    let retries_before =
        crate::Daemon::process().stream_accept_retries.load(std::sync::atomic::Ordering::Relaxed);
    // Descriptors run out: the limit is the lowest free one, so that the next accept fails.
    let mut limit = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    // SAFETY: Reads this process's limit into `limit`.
    assert_eq!(unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) }, 0);
    // SAFETY: Duplicates standard error onto the lowest free descriptor, closed below.
    let lowest = unsafe { libc::fcntl(2, libc::F_DUPFD_CLOEXEC, 0) };
    assert!(lowest >= 0, "{}", std::io::Error::last_os_error());
    // SAFETY: Closes the descriptor just made.
    unsafe { libc::close(lowest) };
    let out = libc::rlimit { rlim_cur: lowest as libc::rlim_t, rlim_max: limit.rlim_max };
    // SAFETY: Lowers this process's limit.
    assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &out) }, 0);
    connect_at(&pending, &rig.listener).unwrap();
    // The accept task woke, hit EMFILE, recorded the retry, and backed off.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while crate::Daemon::process().stream_accept_retries.load(std::sync::atomic::Ordering::Relaxed)
        == retries_before
    {
        assert!(
            std::time::Instant::now() < deadline,
            "stream accept task did not hit EMFILE within 5s"
        );
        std::thread::yield_now();
    }
    // SAFETY: Gives this process its limit back.
    assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &limit) }, 0);
    // Descriptors free again: the guest connecting again is served.
    connect_at(&again, &rig.listener).expect("a guest's stream connecting once descriptors free");
    let mut again = UnixStream::from(again);
    again.write_all(&TOKEN).unwrap();
    assert_eq!(request(&mut again, &info, size_of::<Info>() + RESPONSE).1, 0);
    drop(pending);
    rig.finish();
}

/// A guest stream that stops reading replies while keeping its VM control socket healthy must be
/// torn down by the reply stall timeout (`STALL`), releasing its global `total_in_flight` budget
/// so other tenants are not starved (board 15124).
#[test]
fn stalled_guest_stream_pins_global_in_flight_and_starves_other_tenants() {
    use crate::client::Opening;
    use crate::server::{Tenant, serve_connection};
    use bucket_cell::cell::Kind;
    use cladefs_core::{ExtentId, VolatileSlice};
    use std::sync::mpsc;
    use std::time::{Duration, Instant};

    crate::server::STALL_GIVEN.set(Duration::from_millis(200)).unwrap();
    host();
    let dir = tempfile::tempdir().unwrap();
    let mallory_dir = dir.path().join("mallory");
    let alice_dir = dir.path().join("alice");
    std::fs::create_dir_all(&mallory_dir).unwrap();
    std::fs::create_dir_all(&alice_dir).unwrap();

    let mallory_tenant = Tenant::new(10, &mallory_dir).unwrap();
    let alice_tenant = Tenant::new(11, &alice_dir).unwrap();
    crate::memory::set_total_in_flight(Some(crate::wire::MAX_PAYLOAD)).unwrap();

    let (mallory_sock, mallory_srv) = UnixStream::pair().unwrap();
    let mallory_served = std::thread::spawn(move || serve_connection(mallory_srv, mallory_tenant));
    let mallory_cell = CellClient::over(
        mallory_sock,
        &mallory_dir.join("store"),
        Opening::Create(64 << 20, Kind::Disk),
    )
    .unwrap();
    let listener = mallory_dir.join("vsock.sock_5000");
    let bound = UnixListener::bind(&listener).unwrap();
    mallory_cell.guest_stream(false, false, TOKEN, None, false, false, bound.as_fd()).unwrap();
    drop(bound);

    let (alice_sock, alice_srv) = UnixStream::pair().unwrap();
    let alice_served = std::thread::spawn(move || serve_connection(alice_srv, alice_tenant));
    let alice_cell = CellClient::over(
        alice_sock,
        &alice_dir.join("store"),
        Opening::Create(64 << 20, Kind::Disk),
    )
    .unwrap();

    // Mallory connects a guest stream, sends 8 INFO requests each requesting ~8 MiB of writable
    // response (~64 MiB total, within STREAM_BYTES and saturating total_in_flight = MAX_PAYLOAD),
    // and never reads a single byte of the replies while keeping the VM control socket idle/healthy.
    let mut mallory_stream = UnixStream::connect(&listener).unwrap();
    mallory_stream.write_all(&TOKEN).unwrap();
    let info = bytes::<()>(doc4::VIRTIO_EXTENT_T_INFO, 0, None, &[]);
    let writable = (doc4::MAX_TRANSFER as usize) - 64;
    for tag in 1..=8u64 {
        send(&mut mallory_stream, tag, &info, writable);
    }

    let deadline = Instant::now() + Duration::from_secs(5);
    while crate::memory::in_flight_held_on(crate::Daemon::process())
        < crate::wire::MAX_PAYLOAD - 4096
    {
        assert!(
            Instant::now() < deadline,
            "stalled guest stream did not pin global in-flight budget (held {})",
            crate::memory::in_flight_held_on(crate::Daemon::process())
        );
        std::thread::sleep(Duration::from_millis(10));
    }

    // Alice (another tenant) attempts a 512 KiB write (above the 256 KiB transfer-area slot so
    // it goes through global `in_flight` accounting). The watchdog runs every 1s with
    // STALL = 200ms, so it should tear down Mallory's stalled stream well within 2.5s and let
    // Alice proceed.
    const WRITE_LEN: usize = 512 << 10;
    let (alice_done_tx, alice_done_rx) = mpsc::channel();
    let alice_thread = std::thread::spawn(move || {
        let data = vec![0xabu8; WRITE_LEN];
        let res = alice_cell.write(
            ExtentId { cell: alice_cell.cell(), sequence: 1 },
            0,
            &[VolatileSlice::from(&data[..])],
        );
        let _ = alice_done_tx.send(res);
        alice_cell
    });

    let alice_outcome = alice_done_rx.recv_timeout(Duration::from_millis(2500));
    let held_after = crate::memory::in_flight_held_on(crate::Daemon::process());

    // Tear down Mallory before asserting so Alice's thread and both server threads exit cleanly.
    drop(mallory_stream);
    drop(mallory_cell);
    mallory_served.join().unwrap();
    let alice_cell = alice_thread.join().unwrap();
    drop(alice_cell);
    alice_served.join().unwrap();

    let alice_res = alice_outcome.unwrap_or_else(|_| {
        panic!(
            "other tenant's 512 KiB write starved for >2.5s (past 200ms STALL watchdog) while \
             stalled guest stream still pinned {held_after} / {} bytes of global in-flight budget",
            crate::wire::MAX_PAYLOAD
        )
    });
    assert_eq!(alice_res, Ok(()));
}

/// cladefs board 15014: device-state requests (`FREEZE`, `RESIZED`, `STATS`) travel over the
/// stream: `FREEZE` gates `snapshot_cell_frozen` (`FORK_FROZEN`) and reports through
/// `stream_frozen` (`MAPPINGS_FROZEN`), `GUEST_STREAM_FROZEN` initializes it for restored VMs,
/// `RESIZED` notifies `CellClient::on_resized`, and `STATS` validates and records guest stats.
#[test]
fn device_state_requests_are_served_on_the_stream() {
    let rig = Rig::new();
    let (tx, rx) = std::sync::mpsc::channel();
    rig.cell.on_resized(move |capacity, took| {
        let _ = tx.send((capacity, took));
    });
    let mut stream = rig.stream();

    // Unfrozen initially: frozen snapshot refused with EPERM, stream_frozen is false.
    assert!(!rig.cell.stream_frozen().unwrap());
    assert_eq!(rig.cell.snapshot_cell_frozen().err(), Some(Errno::EPERM));

    // FREEZE(frozen): stream_frozen is true and snapshot_cell_frozen succeeds.
    let freeze =
        bytes::<()>(doc4::VIRTIO_EXTENT_T_FREEZE, doc4::VIRTIO_EXTENT_FREEZE_FROZEN, None, &[]);
    assert_eq!(request(&mut stream, &freeze, RESPONSE), (vec![], 0));
    assert!(rig.cell.stream_frozen().unwrap());
    rig.cell.snapshot_cell_frozen().unwrap();

    // FREEZE(thaw): back to unfrozen.
    let thaw = bytes::<()>(doc4::VIRTIO_EXTENT_T_FREEZE, 0, None, &[]);
    assert_eq!(request(&mut stream, &thaw, RESPONSE), (vec![], 0));
    assert!(!rig.cell.stream_frozen().unwrap());
    assert_eq!(rig.cell.snapshot_cell_frozen().err(), Some(Errno::EPERM));

    // RESIZED over the stream synchronously delivers Told::Resized and awaits Made::ResizedAck
    // before replying on the stream, so the VMM callback has already fired on return (hotbed
    // review 247).
    let resized = bytes(
        doc4::VIRTIO_EXTENT_T_RESIZED,
        doc4::VIRTIO_EXTENT_RESIZED_TOOK,
        Some(doc4::ResizedArgs { capacity: (32u64 << 20).to_le() }),
        &[],
    );
    assert_eq!(request(&mut stream, &resized, RESPONSE), (vec![], 0));
    assert_eq!(rx.try_recv().unwrap(), (32u64 << 20, true));

    // Zero-capacity RESIZED never fires on_resized or matches the asked==0 sentinel (hotbed
    // review 247).
    let zero_resized = bytes(
        doc4::VIRTIO_EXTENT_T_RESIZED,
        doc4::VIRTIO_EXTENT_RESIZED_TOOK,
        Some(doc4::ResizedArgs { capacity: 0 }),
        &[],
    );
    assert_eq!(request(&mut stream, &zero_resized, RESPONSE), (vec![], 0));
    assert!(rx.try_recv().is_err());

    // STATS over the stream accepts valid UTF-8 text and refuses invalid bytes.
    let asked = Some(doc4::StatsArgs { asked: 1u64.to_le() });
    let stats = bytes(doc4::VIRTIO_EXTENT_T_STATS, 0, asked, b"seals 1\ncommit abc\n");
    assert_eq!(request(&mut stream, &stats, RESPONSE), (vec![], 0));
    let invalid = bytes(doc4::VIRTIO_EXTENT_T_STATS, 0, asked, b"seals \xff\n");
    assert_eq!(request(&mut stream, &invalid, RESPONSE), (vec![], errno(Errno::EINVAL)));

    rig.finish();

    // GUEST_STREAM_FROZEN initializes frozen=true without needing a FREEZE message first.
    let restored = Rig::configured(None, true);
    assert!(restored.cell.stream_frozen().unwrap());
    restored.cell.snapshot_cell_frozen().unwrap();
    restored.finish();
}

/// cladefs board 15014: `PRIVATE` over the guest stream for a cell's own DAX window forwards to
/// the VM process's second stage (`Told::MakePrivate`/`Made::PrivateAck`), updating its private
/// page count and propagating `ENOMEM`/`EINVAL` back to the guest.
#[cfg(target_os = "linux")]
#[test]
fn private_on_stream_makes_dax_pages_private() {
    struct PrefaultSpy(std::sync::mpsc::Sender<(u64, u64)>);
    impl cladefs_core::Prefault for PrefaultSpy {
        fn prefault(&self, offset: u64, len: u64) {
            let _ = self.0.send((offset, len));
        }
    }

    let rig = Rig::new();
    let ps = cladefs_core::pages::page_size();
    let window_size = 8 * ps;
    // SAFETY: Anonymous private mapping of `window_size` bytes for the cell's DAX window.
    let addr = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            window_size as usize,
            libc::PROT_NONE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    assert_ne!(addr, libc::MAP_FAILED);
    let base = std::ptr::NonNull::new(addr.cast::<u8>()).unwrap();
    let (prefault_tx, prefault_rx) = std::sync::mpsc::channel();
    let spy = std::sync::Arc::new(PrefaultSpy(prefault_tx));
    // SAFETY: `base` is a dedicated page-aligned mapping outliving `rig`.
    unsafe { rig.cell.create_dax_window_in_host_memory(base, window_size, Some(spy), 2).unwrap() };

    let mut stream = rig.stream();
    let map = bytes(
        doc4::VIRTIO_EXTENT_T_MAP,
        doc4::VIRTIO_EXTENT_MAP_ZEROS | doc4::VIRTIO_EXTENT_MAP_PREFAULT,
        Some(doc4::MapArgs {
            id: ExtentIdLe { cell: 0, sequence: 0 },
            offset: 0,
            len: (3 * ps).to_le(),
            window_offset: 0,
        }),
        &[],
    );
    assert_eq!(request(&mut stream, &map, RESPONSE), (vec![], 0));
    // `MAP_PREFAULT` over the stream forwards `Told::Prefault` to the VMM's `Prefault` hook
    // (hotbed review 247).
    let (pf_off, pf_len) = prefault_rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap();
    assert_eq!((pf_off, pf_len), (0, 3 * ps));

    let make_private = |offset: u64, len: u64| {
        bytes(
            doc4::VIRTIO_EXTENT_T_PRIVATE,
            0,
            Some(doc4::UnmapArgs { window_offset: offset.to_le(), len: len.to_le() }),
            &[],
        )
    };
    // Privatize 2 mapped pages: succeeds within `private_max = 2`.
    assert_eq!(request(&mut stream, &make_private(0, 2 * ps), RESPONSE), (vec![], 0));
    assert_eq!(rig.cell.private_pages(), 2);

    // 3rd mapped page exceeds `private_max`: returns ENOMEM.
    assert_eq!(
        request(&mut stream, &make_private(2 * ps, ps), RESPONSE),
        (vec![], errno(Errno::ENOMEM))
    );
    assert_eq!(rig.cell.private_pages(), 2);

    // Unmapped page returns EINVAL.
    assert_eq!(
        request(&mut stream, &make_private(4 * ps, ps), RESPONSE),
        (vec![], errno(Errno::EINVAL))
    );

    rig.finish();
    // SAFETY: Unmaps the window created above after `rig` dropped the cell.
    assert_eq!(unsafe { libc::munmap(addr, window_size as usize) }, 0);
}

/// board 15124: a guest stream that keeps making read progress across more than `STALL` total wall
/// time is not killed prematurely, while a stream that stops reading is torn down so the guest can
/// reconnect and continue cleanly.
#[test]
fn guest_stream_stall_timeout_allows_progress_and_clean_reconnect() {
    use std::io::Read as _;
    use std::time::Duration;

    crate::server::STALL_GIVEN.set(Duration::from_millis(300)).unwrap();
    let rig = Rig::new();
    let info = bytes::<()>(doc4::VIRTIO_EXTENT_T_INFO, 0, None, &[]);
    let writable = (doc4::MAX_TRANSFER as usize) - 64;

    // 1. Slow-but-progressing reader: read an ~8 MiB reply in chunks spaced 30ms apart (~450ms
    // total, > 300ms STALL) and verify the stream stays alive and completes the reply.
    let mut progressing = rig.stream();
    send(&mut progressing, 1, &info, writable);
    let mut head = doc4::StreamReply::default();
    progressing.read_exact(head.as_mut_bytes()).unwrap();
    let body_len = u32::from_le(head.written) as usize;
    assert_eq!(body_len, writable);
    let mut remaining = body_len;
    let mut chunk = vec![0u8; 512 << 10];
    while remaining > 0 {
        let take = remaining.min(chunk.len());
        progressing.read_exact(&mut chunk[..take]).unwrap();
        remaining -= take;
        if remaining > 0 {
            std::thread::sleep(Duration::from_millis(25));
        }
    }
    // Stream is still usable for another request.
    assert_eq!(request(&mut progressing, &info, size_of::<Info>() + RESPONSE).1, 0);

    // 2. Stalled reader: send a full ~8 MiB reply and stop reading; daemon tears it down within
    // STALL so a freshly connected stream can take over without blocking.
    send(&mut progressing, 2, &info, writable);
    std::thread::sleep(Duration::from_millis(600));
    let mut reconnected = rig.stream();
    assert_eq!(request(&mut reconnected, &info, size_of::<Info>() + RESPONSE).1, 0);
    drop(progressing);
    drop(reconnected);
    rig.finish();
}

/// review 265 finding 1464: a slow-drip guest stream reading tiny slices faster than `STALL` to
/// reset the idle timer must still be torn down once its reply reservation age exceeds `4 * STALL`,
/// releasing global `total_in_flight` so other tenants are not starved.
#[test]
fn slow_drip_guest_stream_cannot_starve_other_tenants() {
    use crate::client::Opening;
    use crate::server::{Tenant, serve_connection};
    use bucket_cell::cell::Kind;
    use cladefs_core::{ExtentId, VolatileSlice};
    use std::io::Read as _;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::mpsc;
    use std::time::{Duration, Instant};

    crate::server::STALL_GIVEN.set(Duration::from_millis(200)).unwrap();
    host();
    let dir = tempfile::tempdir().unwrap();
    let mallory_dir = dir.path().join("mallory");
    let alice_dir = dir.path().join("alice");
    std::fs::create_dir_all(&mallory_dir).unwrap();
    std::fs::create_dir_all(&alice_dir).unwrap();

    let mallory_tenant = Tenant::new(12, &mallory_dir).unwrap();
    let alice_tenant = Tenant::new(13, &alice_dir).unwrap();
    crate::memory::set_total_in_flight(Some(crate::wire::MAX_PAYLOAD)).unwrap();

    let (mallory_sock, mallory_srv) = UnixStream::pair().unwrap();
    let mallory_served = std::thread::spawn(move || serve_connection(mallory_srv, mallory_tenant));
    let mallory_cell = CellClient::over(
        mallory_sock,
        &mallory_dir.join("store"),
        Opening::Create(64 << 20, Kind::Disk),
    )
    .unwrap();
    let listener = mallory_dir.join("vsock.sock_5001");
    let bound = UnixListener::bind(&listener).unwrap();
    mallory_cell.guest_stream(false, false, TOKEN, None, false, false, bound.as_fd()).unwrap();
    drop(bound);

    let (alice_sock, alice_srv) = UnixStream::pair().unwrap();
    let alice_served = std::thread::spawn(move || serve_connection(alice_srv, alice_tenant));
    let alice_cell = CellClient::over(
        alice_sock,
        &alice_dir.join("store"),
        Opening::Create(64 << 20, Kind::Disk),
    )
    .unwrap();

    let mut mallory_stream = UnixStream::connect(&listener).unwrap();
    mallory_stream.write_all(&TOKEN).unwrap();
    let info = bytes::<()>(doc4::VIRTIO_EXTENT_T_INFO, 0, None, &[]);
    let writable = (doc4::MAX_TRANSFER as usize) - 64;
    for tag in 1..=8u64 {
        send(&mut mallory_stream, tag, &info, writable);
    }

    let deadline = Instant::now() + Duration::from_secs(5);
    while crate::memory::in_flight_held_on(crate::Daemon::process())
        < crate::wire::MAX_PAYLOAD - 4096
    {
        assert!(Instant::now() < deadline, "slow-drip stream did not saturate in-flight budget");
        std::thread::sleep(Duration::from_millis(10));
    }

    // Mallory drips 1 KiB every 40ms (well under 200ms STALL) to try to keep the stream alive.
    let stop_drip = Arc::new(AtomicBool::new(false));
    let stop_flag = stop_drip.clone();
    let dripper = std::thread::spawn(move || {
        let mut buf = [0u8; 1024];
        while !stop_flag.load(Ordering::Relaxed) {
            match mallory_stream.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(_) => std::thread::sleep(Duration::from_millis(40)),
            }
        }
        mallory_stream
    });

    const WRITE_LEN: usize = 512 << 10;
    let (alice_done_tx, alice_done_rx) = mpsc::channel();
    let alice_thread = std::thread::spawn(move || {
        let data = vec![0xcdu8; WRITE_LEN];
        let res = alice_cell.write(
            ExtentId { cell: alice_cell.cell(), sequence: 1 },
            0,
            &[VolatileSlice::from(&data[..])],
        );
        let _ = alice_done_tx.send(res);
        alice_cell
    });

    // `4 * STALL = 800ms`, so Mallory must be torn down well within 3s.
    let alice_outcome = alice_done_rx.recv_timeout(Duration::from_secs(3));
    stop_drip.store(true, Ordering::Relaxed);
    let mallory_stream = dripper.join().unwrap();
    drop(mallory_stream);
    drop(mallory_cell);
    mallory_served.join().unwrap();
    let alice_cell = alice_thread.join().unwrap();
    drop(alice_cell);
    alice_served.join().unwrap();

    assert_eq!(
        alice_outcome.expect("slow-drip guest stream starved other tenant past 4*STALL"),
        Ok(())
    );
}

#[cfg(target_os = "linux")]
#[test]
fn failed_disk_guest_stream_must_not_leak_listener_or_wedge_retry() {
    use crate::client::Opening;
    use crate::server::{default_tenant, serve_connection};
    use bucket_cell::cell::Kind;
    use std::time::Duration;

    host();
    let dir = tempfile::tempdir().unwrap();
    let (stream, server) = UnixStream::pair().unwrap();
    let served = std::thread::spawn(move || serve_connection(server, default_tenant().unwrap()));
    let cell =
        CellClient::over(stream, &dir.path().join("store"), Opening::Create(64 << 20, Kind::Disk))
            .unwrap();

    // Request a disk guest stream naming a pmem window when this process has no memory backend:
    // `attach_disk_on` fails with `ENOSYS`. Before board 15314, `serve_guest_stream` had already
    // spawned the accept thread and installed `GuestStream::Listening` + `stream_disk = true`.
    let failed_path = dir.path().join("failed.sock");
    let failed_listener = UnixListener::bind(&failed_path).unwrap();
    let err = cell
        .guest_stream(false, false, TOKEN, Some("disk0"), true, false, failed_listener.as_fd())
        .expect_err("disk guest stream without a memory backend must fail");
    assert_eq!(err, Errno::ENOSYS);
    drop(failed_listener);

    // 1. A failed `GUEST_STREAM` must tear down its accept thread and listener rather than
    //    accepting connections and serving an unattached disk.
    let leaked_served = UnixStream::connect(&failed_path).ok().is_some_and(|mut stream| {
        let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
        if stream.write_all(&TOKEN).is_err() {
            return false;
        }
        let info = bytes::<()>(doc4::VIRTIO_EXTENT_T_INFO, 0, None, &[]);
        send(&mut stream, 1, &info, size_of::<Info>() + RESPONSE);
        let mut head = StreamReply::default();
        stream.read_exact(head.as_mut_bytes()).is_ok()
    });

    // 2. Retrying `GUEST_STREAM` on the same connection must re-enter setup (failing with
    //    `ENOSYS` again rather than failing permanently with `EEXIST` from a wedged
    //    `GuestStream::Listening` state).
    let retry_path = dir.path().join("retry.sock");
    let retry_listener = UnixListener::bind(&retry_path).unwrap();
    let retry_res =
        cell.guest_stream(false, false, TOKEN, Some("disk0"), true, false, retry_listener.as_fd());
    drop(retry_listener);

    drop(cell);
    served.join().unwrap();

    assert!(
        !leaked_served,
        "failed GUEST_STREAM leaked a live accept thread that still accepted and served connections"
    );
    assert_eq!(
        retry_res,
        Err(Errno::ENOSYS),
        "failed GUEST_STREAM left GuestStream::Listening installed, permanently wedging retries"
    );
}

#[test]
fn superseded_stream_must_not_execute_buffered_commit_after_takeover() {
    use std::sync::atomic::Ordering;
    use std::time::{Duration, Instant};

    let token = *b"board15315-token";
    let probe = crate::server::stream::test_hooks::register(token);
    let rig = Rig::configured_with_token(None, false, token);
    let mut stream1 = rig.stream_with_token(&token);

    // Fill Stream 1's 64 MiB `STREAM_BYTES` credit without reading any replies so `write_replies`
    // stalls on the socket send buffer and the 9th pipelined request blocks inside
    // `replies.credit.take(held)` while its body stays buffered in Stream 1's kernel recv queue.
    let info = bytes::<()>(doc4::VIRTIO_EXTENT_T_INFO, 0, None, &[]);
    let full_writable = doc4::MAX_TRANSFER as usize;
    for tag in 1..=7u64 {
        send(&mut stream1, tag, &info, full_writable);
    }
    // 7 * (16 + 8 MiB) = 56 MiB + 112; the 8th brings total held credit to exactly 64 MiB.
    let eighth_writable = full_writable - (8 * info.len());
    send(&mut stream1, 8, &info, eighth_writable);

    // Pipeline a 9th request: COMMIT setting a stale root. It must block in `credit.take()`.
    let stale_root = b"stale-root";
    let commit_args = CommitArgs { root_len: (stale_root.len() as u32).to_le(), reserved: 0 };
    let stale_commit = bytes(
        doc4::VIRTIO_EXTENT_T_COMMIT,
        doc4::VIRTIO_EXTENT_COMMIT_ROOT,
        Some(commit_args),
        stale_root,
    );
    send(&mut stream1, 9, &stale_commit, RESPONSE);

    // Synchronize directly on THIS reader entering `Credit::take`'s wait loop (review 273 #1518).
    let deadline = Instant::now() + Duration::from_secs(5);
    while probe.credit_waits.load(Ordering::Acquire) == 0 {
        assert!(Instant::now() < deadline, "stream1 reader never entered Credit::take wait");
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(
        rig.cell.root().unwrap(),
        Vec::<u8>::new(),
        "9th request should still be blocked on credit before takeover"
    );

    // Stream 2 connects with the valid token and supersedes Stream 1 (`begins()` shuts down
    // Stream 1 and waits on `streaming.wait_idle()`).
    let mut stream2 = rig.stream_with_token(&token);
    let (_, status) = request(&mut stream2, &info, size_of::<Info>() + RESPONSE);
    assert_eq!(status, 0);

    // Synchronize on Stream 1's reader thread exiting completely before asserting the root.
    let exit_deadline = Instant::now() + Duration::from_secs(5);
    while probe.readers_exited.load(Ordering::Acquire) == 0 {
        assert!(Instant::now() < exit_deadline, "superseded stream1 reader did not exit");
        std::thread::sleep(Duration::from_millis(5));
    }
    let root_after = rig.cell.root().unwrap();

    drop(stream2);
    drop(stream1);
    rig.finish();
    crate::server::stream::test_hooks::unregister(token);

    assert_eq!(
        root_after,
        Vec::<u8>::new(),
        "superseded Stream 1 executed its buffered COMMIT after shutdown(Both) + wait_idle(), \
         mutating cell root to {:?}",
        String::from_utf8_lossy(&root_after)
    );
}

#[test]
fn delayed_older_socket_cannot_supersede_replacement_stream() {
    use std::sync::atomic::Ordering;
    use std::time::{Duration, Instant};

    let token = *b"review273-1513tk";
    let probe = crate::server::stream::test_hooks::register(token);
    let rig = Rig::configured_with_token(None, false, token);
    let info = bytes::<()>(doc4::VIRTIO_EXTENT_T_INFO, 0, None, &[]);

    // Connect stream 1 first (receiving accept_seq = 1), but delay sending its token until after
    // stream 2 (accept_seq = 2) has already authenticated and served a request (review 273 #1513).
    let mut older = UnixStream::connect(&rig.listener).unwrap();
    let mut newer = rig.stream_with_token(&token);
    assert_eq!(request(&mut newer, &info, size_of::<Info>() + RESPONSE).1, 0);

    // Now the delayed older socket sends the valid token and a stale COMMIT in a single write
    // so the COMMIT is already in `sk_receive_queue` when the server checks `accept_seq`.
    let stale_root = b"delayed-older-root";
    let commit_args = CommitArgs { root_len: (stale_root.len() as u32).to_le(), reserved: 0 };
    let stale_commit = bytes(
        doc4::VIRTIO_EXTENT_T_COMMIT,
        doc4::VIRTIO_EXTENT_COMMIT_ROOT,
        Some(commit_args),
        stale_root,
    );
    let head = StreamRequest {
        tag: 1u64.to_le(),
        readable: (stale_commit.len() as u32).to_le(),
        writable: (RESPONSE as u32).to_le(),
    };
    let mut payload =
        Vec::with_capacity(token.len() + size_of::<StreamRequest>() + stale_commit.len());
    payload.extend_from_slice(&token);
    payload.extend_from_slice(head.as_bytes());
    payload.extend_from_slice(&stale_commit);
    older.write_all(&payload).unwrap();

    let deadline = Instant::now() + Duration::from_secs(5);
    while probe.readers_exited.load(Ordering::Acquire) == 0 {
        assert!(Instant::now() < deadline, "stale older reader was not rejected and closed");
        std::thread::sleep(Duration::from_millis(5));
    }

    // Newer stream must still be alive and serving, and the stale COMMIT must not have executed.
    assert_eq!(request(&mut newer, &info, size_of::<Info>() + RESPONSE).1, 0);
    assert_eq!(rig.cell.root().unwrap(), Vec::<u8>::new());

    drop(newer);
    drop(older);
    rig.finish();
    crate::server::stream::test_hooks::unregister(token);
}

/// Board 15963 / review 536 #3437 & #3438: `dax_disk_initial_capacity` derives uninitialized
/// `F_DAX` + `F_DISK` capacity from the live cell quota capped to `dax_window_size` (rounded down
/// to the map unit), returns persisted logical `BlockDevice` size for initialized disks, and
/// rejects oversized or misaligned persisted images with `EINVAL` rather than clipping them.
#[test]
fn dax_disk_initial_capacity_validates_persisted_and_uninitialized_cells() {
    use crate::server::stream::dax_disk_initial_capacity;
    use bucket_cell::cell::Kind;

    host();
    let dir = tempfile::tempdir().unwrap();
    let daemon = crate::Daemon::new();
    let unit = 4096u64;

    // 1. Uninitialized disk cell: 8 MiB quota with 2 MiB DAX window clamps to 2 MiB; growing the
    //    cell to 16 MiB with a 32 MiB window picks up the live 16 MiB quota immediately.
    let uninit = dir.path().join("uninit-dax-disk");
    daemon.block_on(async {
        crate::cells::create(
            &daemon,
            uninit.clone(),
            8 << 20,
            cladefs_core::CellId { tenant: 0, id: 0 },
            (None, Kind::Disk, None, None, true),
        )
        .await
        .unwrap();
        let open = cladefs_core::OpenCell::open_with(
            &uninit,
            cladefs_core::Opening::here_on(daemon.host.clone()).unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(dax_disk_initial_capacity(&open, 2 << 20, unit), Ok(2 << 20));
        assert_eq!(dax_disk_initial_capacity(&open, 2048, unit), Err(Errno::EINVAL));
        open.set_capacity(16 << 20).await.unwrap();
        assert_eq!(dax_disk_initial_capacity(&open, 32 << 20, unit), Ok(16 << 20));
        open.close().await;
    });

    // 2. Initialized 4 MiB disk cell (quota padded to disk_cell_capacity(4 MiB)): fits in 8 MiB
    //    window, returns logical 4 MiB (not padded quota), and rejects a 2 MiB window with EINVAL
    //    rather than clipping the persisted image.
    let init = dir.path().join("init-dax-disk");
    let logical_size = 4 << 20;
    let padded_cap = cladefs_core::memory::disk_cell_capacity(logical_size);
    daemon.block_on(async {
        crate::cells::create(
            &daemon,
            init.clone(),
            padded_cap,
            cladefs_core::CellId { tenant: 0, id: 0 },
            (None, Kind::Disk, None, None, true),
        )
        .await
        .unwrap();
        let open = std::sync::Arc::new(
            cladefs_core::OpenCell::open_with(
                &init,
                cladefs_core::Opening::here_on(daemon.host.clone()).unwrap(),
            )
            .await
            .unwrap(),
        );
        let open_bg = std::sync::Arc::clone(&open);
        tokio::task::spawn_blocking(move || {
            let dev = cladefs_fs::OpenCellDevice::new(open_bg, None).unwrap();
            let blocks = block_device::BlockDevice::open(
                storage_device::DeviceHolder::new(dev),
                Default::default(),
            )
            .unwrap();
            blocks.resize(logical_size).unwrap();
            blocks.flush().unwrap();
        })
        .await
        .unwrap();
        assert_eq!(dax_disk_initial_capacity(&open, 8 << 20, unit), Ok(logical_size));
        assert_eq!(dax_disk_initial_capacity(&open, 2 << 20, unit), Err(Errno::EINVAL));
        assert_eq!(dax_disk_initial_capacity(&open, 8 << 20, 8 << 20), Err(Errno::EINVAL));
        cladefs_core::open_cell::release(open).await;
    });
}

/// Minimal cross-platform [`crate::client::CustomStage`] for request-level `Request::Window` +
/// `Request::Fault` + `Request::GuestStream` tests (review 554 #3576).
struct NoopCustomStage {
    size: u64,
}

impl crate::client::CustomStage for NoopCustomStage {
    fn size(&self) -> u64 {
        self.size
    }

    fn map(&self, _: u64, _: cladefs_core::slabs::PhysLocation, _: u64) -> std::io::Result<()> {
        Ok(())
    }

    fn unmap(&self, _: u64, _: u64, _: cladefs_core::Private) -> std::io::Result<()> {
        Ok(())
    }

    fn remap(
        &self,
        _: u64,
        _: u64,
        _: cladefs_core::Private,
        _: &[cladefs_core::dax::Anew],
    ) -> std::io::Result<()> {
        Ok(())
    }
}

/// Request-level regression for `Request::Window` (`prepare_copying_dax_window` +
/// `install_prepared_dax`) interacting with `GuestStream` and `Request::Fault` (review 554 #3576).
#[test]
fn request_window_prepare_install_and_stream_conflict() {
    host();
    let dir = tempfile::tempdir().unwrap();
    let unit = cladefs_core::dax::map_unit();
    let window_size = 4 * unit;
    let (cell, served) = connect(&dir.path().join("store"), 64 << 20);

    // Invalid (unaligned) window fails in `prepare_copying_dax_window` with `EINVAL`.
    let (bad_cell, bad_served) = connect(&dir.path().join("store-bad"), 64 << 20);
    let bad = bad_cell.attach_custom_window(std::sync::Arc::new(NoopCustomStage { size: 1 }));
    assert_eq!(bad.err().and_then(|err| err.errno()), Some(Errno::EINVAL));
    drop(bad_cell);
    bad_served.join().unwrap();

    cell.attach_custom_window(std::sync::Arc::new(NoopCustomStage { size: window_size })).unwrap();
    futures::executor::block_on(cell.map_zeros_async(0, unit)).unwrap();
    cell.fault_in(0).unwrap();

    // A pmem `GuestStream` conflicts with the installed DAX window (`EEXIST`).
    let bound = UnixListener::bind(dir.path().join("vsock.sock_5000")).unwrap();
    assert_eq!(
        cell.guest_stream(false, false, TOKEN, Some("pmem0"), true, false, bound.as_fd()),
        Err(Errno::EEXIST)
    );

    drop(bound);
    drop(cell);
    served.join().unwrap();
}

/// Boards 16001 & 16002 / review 554 #3576: request-level macOS regression covering:
/// 1. Same-connection `Request::Window` retry after a controlled `EINVAL` DAX disk attach failure
///    followed by `Request::Fault` succeeding (board 16002, review 554 #3574).
/// 2. Concurrent `GuestStream(F_DISK)` and `Request::Window` in both `disk_resizing` acquisition
///    orders (`Window` first and `GuestStream` first) followed by `Request::Fault` succeeding
///    (board 16001).
#[cfg(target_os = "macos")]
#[test]
fn macos_dax_disk_window_retry_and_concurrent_race() {
    use bucket_cell::cell::Kind;
    use std::sync::Arc;
    use std::time::Duration;

    host();
    let dir = tempfile::tempdir().unwrap();
    let logical_size = 4 << 20;
    let padded_cap = cladefs_core::memory::disk_cell_capacity(logical_size);

    let init_disk_cell = |path: &std::path::Path| {
        let daemon = crate::Daemon::process();
        daemon.block_on(async {
            crate::cells::create(
                daemon,
                path.to_path_buf(),
                padded_cap,
                cladefs_core::CellId { tenant: 0, id: 0 },
                (None, Kind::Disk, None, None, true),
            )
            .await
            .unwrap();
            let open = Arc::new(
                cladefs_core::OpenCell::open_with(
                    path,
                    cladefs_core::Opening::here_on(daemon.host.clone()).unwrap(),
                )
                .await
                .unwrap(),
            );
            let open_bg = Arc::clone(&open);
            tokio::task::spawn_blocking(move || {
                let dev = cladefs_fs::OpenCellDevice::new(open_bg, None).unwrap();
                let blocks = block_device::BlockDevice::open(
                    storage_device::DeviceHolder::new(dev),
                    Default::default(),
                )
                .unwrap();
                blocks.resize(logical_size).unwrap();
                blocks.flush().unwrap();
            })
            .await
            .unwrap();
            cladefs_core::open_cell::release(open).await;
        });
    };

    // --- 1. Board 16002: failed DAX disk attach leaves Request::Window retryable ---
    let retry_path = dir.path().join("retry-disk");
    init_disk_cell(&retry_path);
    let (stream, server) = UnixStream::pair().unwrap();
    let served = std::thread::spawn(move || {
        super::serve_connection(server, super::default_tenant().unwrap())
    });
    let client = CellClient::over(stream, &retry_path, crate::client::Opening::Existing).unwrap();
    let bound = UnixListener::bind(dir.path().join("retry.sock")).unwrap();
    client
        .guest_stream_with_dax_window(
            false,
            false,
            *b"retry-dax-token1",
            None,
            true,
            false,
            8 << 20,
            bound.as_fd(),
        )
        .unwrap();

    // Simulate a transient storage error inside `attach_dax_disk_locked` (`EIO`).
    crate::server::stream::test_hooks::fail_next_dax_attach();
    let failed = client.attach_custom_window(Arc::new(NoopCustomStage { size: 8 << 20 }));
    assert_eq!(failed.err().and_then(|err| err.errno()), Some(Errno::EIO));

    // Once the transient error clears, retrying `Request::Window` on the SAME connection must
    // succeed (not `EEXIST`) and serve a disk fault at offset 0 (not `ENOENT`).
    client.attach_custom_window(Arc::new(NoopCustomStage { size: 8 << 20 })).unwrap();
    client.fault_in(0).unwrap();
    drop(bound);
    drop(client);
    served.join().unwrap();

    // --- 2. Board 16001: concurrent GuestStream + Request::Window in both lock orders ---
    for (idx, pause_before_resizing) in [(0u8, true), (1u8, false)] {
        let race_path = dir.path().join(format!("race-disk-{idx}"));
        init_disk_cell(&race_path);
        let token = [b'r' + idx; doc4::STREAM_TOKEN_LEN];
        let probe = crate::server::stream::test_hooks::register(token);
        let gate = Arc::new(tokio::sync::Semaphore::new(0));
        let held = Arc::new(tokio::sync::Notify::new());
        if pause_before_resizing {
            *probe.hold_before_resizing.lock().unwrap() =
                Some((Arc::clone(&gate), Arc::clone(&held)));
        } else {
            *probe.hold_before_listening.lock().unwrap() =
                Some((Arc::clone(&gate), Arc::clone(&held)));
        }

        let (stream, server) = UnixStream::pair().unwrap();
        let served = std::thread::spawn(move || {
            super::serve_connection(server, super::default_tenant().unwrap())
        });
        let client = Arc::new(
            CellClient::over(stream, &race_path, crate::client::Opening::Existing).unwrap(),
        );
        let bound = UnixListener::bind(dir.path().join(format!("race-{idx}.sock"))).unwrap();

        let gs_client = Arc::clone(&client);
        let gs_thread = std::thread::spawn(move || {
            gs_client.guest_stream_with_dax_window(
                false,
                false,
                token,
                None,
                true,
                false,
                8 << 20,
                bound.as_fd(),
            )
        });

        // Wait until `serve_guest_stream` reaches the targeted interleaving point.
        crate::Daemon::process()
            .block_on(tokio::time::timeout(Duration::from_secs(5), held.notified()))
            .unwrap();

        let win_client = Arc::clone(&client);
        let win_thread = std::thread::spawn(move || {
            win_client.attach_custom_window(Arc::new(NoopCustomStage { size: 8 << 20 }))
        });
        if pause_before_resizing {
            // Order 1: `Request::Window` acquires `disk_resizing` before `serve_guest_stream`,
            // publishes `self.window`, and returns `Ok(())` while `serve_guest_stream` is still
            // paused; releasing `gate` lets `serve_guest_stream` observe `self.window` and attach
            // `dax_disk`.
            win_thread.join().unwrap().unwrap();
            gate.add_permits(1);
            gs_thread.join().unwrap().unwrap();
        } else {
            // Order 2: `serve_guest_stream` holds `disk_resizing` (having seen no window); wait
            // until `Request::Window` enters `window_attaching` coordination, then release
            // `serve_guest_stream` so it publishes `Listening` and hands off attachment to
            // `Request::Window`.
            crate::Daemon::process()
                .block_on(tokio::time::timeout(
                    Duration::from_secs(5),
                    probe.window_attaching.notified(),
                ))
                .unwrap();
            gate.add_permits(1);
            gs_thread.join().unwrap().unwrap();
            win_thread.join().unwrap().unwrap();
        }
        client.fault_in(0).unwrap();

        drop(client);
        served.join().unwrap();
        crate::server::stream::test_hooks::unregister(token);
    }
}
