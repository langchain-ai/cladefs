// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

use crate::client::{CellClient, Opening};
use crate::server::{default_tenant, serve_connection};
use bucket_cell::cell::Kind;
#[cfg(target_os = "linux")]
use cladefs_core::pages::page_size;
use cladefs_core::{Errno, ExtentId, OpenCell, VolatileSlice, VolatileSliceMut};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
#[cfg(target_os = "linux")]
use std::ptr::NonNull;
use std::thread::JoinHandle;

/// Keep the host's real file operations, but isolate staging and recovery from
/// unrelated stalls on the CI workspace disk (board 17858).
pub(crate) fn isolated_test_dir() -> tempfile::TempDir {
    #[cfg(target_os = "linux")]
    let dir = tempfile::tempdir_in("/dev/shm");
    #[cfg(not(target_os = "linux"))]
    let dir = tempfile::tempdir();
    dir.expect("create the isolated daemon directory")
}

const BLOCK: usize = OpenCell::BLOCK_SIZE as usize;

/// Makes this process a host of the multi-node system, as the daemon's must be: its cells
/// in a bucket in its memory, as of placement 1; its log on standard error.
pub(crate) fn host() {
    let _ = crate::logging::to_stderr();
    // SAFETY: nextest runs each test in a process of its own, whose other threads don't read the
    // environment yet.
    unsafe {
        std::env::set_var("CLADEFSD_BUCKET", "memory:///cells");
        std::env::set_var("CLADEFSD_TOKEN", "1");
    }
}

/// A daemon serving one connection, on a thread, and its client, of the cell at `path`.
fn connect(path: &Path, capacity: u64) -> (CellClient, JoinHandle<()>) {
    let (stream, server) = UnixStream::pair().unwrap();
    let served = std::thread::spawn(move || serve_connection(server, default_tenant().unwrap()));
    (CellClient::over(stream, path, Opening::Create(capacity, Kind::Disk)).unwrap(), served)
}

/// A commit can arrive partway through a turn or after many idle turns. Drive the
/// real flusher with a paused clock so scheduler load cannot obscure a second full
/// batching delay after wakeup (board 18025).
#[tokio::test(start_paused = true)]
async fn idle_time_and_slow_turns_count_toward_the_next_local_flush() {
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::sync::oneshot;

    struct Arrivals {
        cell: Arc<OpenCell>,
        idle_ms: std::vec::IntoIter<u64>,
        waits: Vec<Duration>,
    }

    impl crate::server::FlushWait for &mut Arrivals {
        async fn ordered(
            &mut self,
            ordered: event_listener::EventListener,
            _: &mut oneshot::Receiver<()>,
        ) -> bool {
            let Some(idle) = self.idle_ms.next() else { return false };
            tokio::time::advance(Duration::from_millis(idle)).await;
            self.cell.commit_ordered(Some(&idle.to_le_bytes())).await.unwrap();
            ordered.await;
            true
        }

        async fn wait(&mut self, duration: Duration, _: &mut oneshot::Receiver<()>) -> bool {
            self.waits.push(duration);
            tokio::time::advance(duration).await;
            if self.waits.len() == 2 {
                // The second flush spends 30 ms waiting for its turn. Release the
                // permits only once the flusher yields at the semaphore.
                let permits = crate::Daemon::process()
                    .flush_turns
                    .try_acquire_many(crate::server::FLUSHES as u32)
                    .unwrap();
                tokio::spawn(async move {
                    tokio::time::advance(Duration::from_millis(30)).await;
                    drop(permits);
                });
            }
            true
        }
    }

    host();
    let dir = tempfile::tempdir().unwrap();
    let cell = Arc::new(OpenCell::create(dir.path().join("cell"), 1 << 30).await.unwrap());
    let mut arrivals =
        Arrivals { cell: cell.clone(), idle_ms: vec![35, 500, 5].into_iter(), waits: Vec::new() };
    let (_stop, stopped) = oneshot::channel();
    crate::server::flush_behind_with(
        crate::Daemon::process().clone(),
        cell.clone(),
        stopped,
        &mut arrivals,
    )
    .await;
    assert!(!cell.flush_pending());
    assert_eq!(cell.flush_turns(), 3);
    assert_eq!(arrivals.waits, [15, 0, 15].map(Duration::from_millis));
}

/// `len` bytes of `byte` plus their offset modulo 251.
fn pattern(byte: u8, len: usize) -> Vec<u8> {
    (0..len).map(|i| byte ^ (i % 251) as u8).collect()
}

fn write(client: &CellClient, extent: ExtentId, offset: u64, data: &[u8]) -> Result<(), Errno> {
    // In two buffers, as a request's descriptors may hold it.
    let (first, second) = data.split_at(data.len() / 2);
    client.write(extent, offset, &[VolatileSlice::from(first), VolatileSlice::from(second)])
}

fn read(client: &CellClient, extent: ExtentId, offset: u64, len: usize) -> Result<Vec<u8>, Errno> {
    let mut data = vec![0; len];
    let (first, second) = data.split_at_mut(len / 2);
    client.read(
        extent,
        offset,
        &mut [VolatileSliceMut::from(first), VolatileSliceMut::from(second)],
    )?;
    Ok(data)
}

/// `pages` pages of anonymous memory, for a window.
#[cfg(target_os = "linux")]
fn memory(pages: usize) -> NonNull<u8> {
    // SAFETY: Maps anonymous memory, which the test owns.
    let memory = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            pages * page_size() as usize,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    assert_ne!(memory, libc::MAP_FAILED);
    NonNull::new(memory.cast()).unwrap()
}

/// Runs `call`, a cell operation of the control API's, on a runtime of its own, as the API does:
/// a sync test's outermost entry. Called from a test's task, on its runtime, the thread handing
/// its other tasks to another meanwhile.
#[allow(clippy::disallowed_methods, reason = "a test's thread, waiting for the call alone")]
fn control<T>(call: impl std::future::Future<Output = T>) -> T {
    match tokio::runtime::Handle::try_current() {
        Ok(runtime) => tokio::task::block_in_place(|| runtime.block_on(call)),
        Err(_) => {
            let runtime =
                tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
            runtime.block_on(call)
        }
    }
}

/// A parked thread can be woken early. Keep each test's original waiting primitive.
enum Poll {
    Sleep(u64),
    #[cfg(target_os = "linux")]
    Park(u64),
}

/// Check immediately, then after each pause, including the last one crossing the deadline.
fn eventually(wait: std::time::Duration, poll: Poll, mut ready: impl FnMut() -> bool) -> bool {
    use std::time::{Duration, Instant};
    let deadline = Instant::now() + wait;
    while !ready() {
        if Instant::now() >= deadline {
            return false;
        }
        match poll {
            Poll::Sleep(ms) => std::thread::sleep(Duration::from_millis(ms)),
            #[cfg(target_os = "linux")]
            Poll::Park(ms) => std::thread::park_timeout(Duration::from_millis(ms)),
        }
    }
    true
}

/// What `work` returns, run on a thread of its own, unless it takes longer than `wait`: what a
/// test that would otherwise hang for good waits for.
#[cfg(target_os = "linux")]
fn within<T: Send + 'static>(
    wait: std::time::Duration,
    work: impl FnOnce() -> T + Send + 'static,
) -> Result<T, std::sync::mpsc::RecvTimeoutError> {
    let (done, finished) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        // Unheard if the test stopped waiting.
        let _ = done.send(work());
    });
    finished.recv_timeout(wait)
}

/// Board 17168. Lose the result of the daemon task after it binds but
/// before the VM connects, just as a cancelled embedded startup does.
#[test]
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn unclaimed_memory_listener_releases_its_cell() {
    use std::os::unix::fs::MetadataExt as _;
    use std::time::Duration;
    host();
    let daemon = crate::Daemon::process();
    let dir = tempfile::tempdir().unwrap();
    let root = host_fs::canonicalize(dir.path()).unwrap();
    daemon.configure_disks(&[root.join("disk")]).unwrap();
    let owner = std::fs::metadata(&root).unwrap();
    let socket = root.join("mem.sock");
    control(async {
        let cell = daemon.create_ephemeral_memory_cell(0, 8 << 20).await.unwrap();
        let path = host_fs::blocking_async(|| daemon.cell_path(cell)).await.unwrap();
        let listening = socket.clone();
        let (ready, bound) = tokio::sync::oneshot::channel();
        let task = daemon.spawn(async move {
            let served =
                daemon.serve_memory_cell(cell, listening, owner.uid(), owner.gid()).await.unwrap();
            ready.send(()).unwrap();
            served
        });
        bound.await.unwrap();
        assert!(socket.exists());
        drop(task);
        tokio::time::timeout(Duration::from_secs(3), async {
            while socket.exists() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            daemon.embedded_work.done().await;
            daemon.delete_managed_cell(cell).await.unwrap();
        })
        .await
        .expect("listener retained a cancelled start's cell");
        assert!(!path.exists());
    });
}

/// Board 17167. Disconnect after sizing fails and another request has
/// claimed the child. Even a rollback that must wait has to finish.
#[test]
fn disconnected_failed_local_fork_retires_child() {
    host();
    let daemon = crate::Daemon::process();
    let dir = tempfile::tempdir().unwrap();
    let root = host_fs::canonicalize(dir.path()).unwrap();
    let pool = crate::disks::DiskPool::from_roots(daemon.host.bucket_host(), &[root.join("disk")])
        .unwrap();
    let disk = pool.pick_disk().unwrap();
    let children = crate::disks::DiskPool::ensure_tenant_dir(&disk, 0).unwrap();
    let base = root.join("base");
    let (client, served) = connect(&base, 1 << 24);
    let parent = cladefs_core::CellId { tenant: 0, id: client.cell() };
    write(&client, ExtentId { cell: parent.id, sequence: 1 }, 0, &pattern(3, BLOCK)).unwrap();
    client.commit(None).unwrap();
    drop(client);
    served.join().unwrap();
    let version = control(crate::cells::make_version(daemon, base.clone(), None)).unwrap();
    control(crate::cells::sync(daemon, base)).unwrap();
    let (retiring, started) = std::sync::mpsc::channel();
    fail::cfg_callback("cladefsd::retiring_fork", move || {
        retiring.send(()).unwrap();
        futures::executor::block_on(cladefs_core::caller::gone());
    })
    .unwrap();
    fail::cfg("cladefsd::sizing_fork_err", "return").unwrap();
    // Its child unborn as it is deleted, as on a loaded host: its making held until ForkCell has
    // answered, the deletion answering once its tombstone is durable, its directory going after
    // the making, so that the checks below wait for the daemon's cleanup (board 17917).
    let (release, released) = std::sync::mpsc::channel::<()>();
    let released = std::sync::Mutex::new(released);
    fail::cfg_callback("upload::making_fork", move || {
        // Released, or the test gone: either way the making goes on.
        let _ = released.lock().unwrap().recv_timeout(std::time::Duration::from_secs(30));
    })
    .unwrap();
    let (done, finished) = std::sync::mpsc::channel();
    let runtime =
        tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
    let call = {
        let _entered = runtime.enter();
        cladefs_core::caller::detached(async move {
            let result = crate::cells::fork_local(
                daemon,
                (parent, version, None),
                (&disk, 0),
                (None, 1 << 25),
            )
            .await;
            done.send(result.map_err(|err| err.errno)).unwrap();
        })
    };
    let wait = std::time::Duration::from_secs(30);
    started.recv_timeout(wait).unwrap();
    let mut dirs = host_fs::read_dir(&children).unwrap();
    let child = dirs.next().unwrap().unwrap().path();
    assert!(dirs.next().is_none());
    let key = crate::cells::cell_dir_key(&child);
    let other_request = daemon.table.try_hold(&key).unwrap();
    drop(call);
    assert!(
        eventually(wait, Poll::Sleep(1), || daemon.table.is_waited_for(&key)),
        "rollback never waited for the child"
    );
    drop(other_request);
    assert_eq!(finished.recv_timeout(wait).unwrap(), Err(Errno::ENOSPC));
    fail::remove("cladefsd::retiring_fork");
    fail::remove("cladefsd::sizing_fork_err");
    // Deleted unborn: answered, its directory still there behind the making.
    assert_eq!(host_fs::read_dir(&children).unwrap().count(), 1);
    release.send(()).unwrap();
    fail::remove("upload::making_fork");
    let cleaned = runtime
        .block_on(async { tokio::time::timeout(wait, daemon.cleanup_work.done()).await.is_ok() });
    assert!(cleaned, "the failed fork's cleanup stalled");
    assert_eq!(host_fs::read_dir(children).unwrap().count(), 0);
    let bucket = crate::cells::daemon_bucket().unwrap();
    runtime.block_on(async {
        let mut gc = bucket_cell::collector::Collector::new();
        gc.collect(&*bucket, 1).await.unwrap();
        assert!(bucket_cell::cleanup::list_refs(&*bucket, parent).await.unwrap().ats.is_empty());
    });
}

/// Board 16943: an ephemeral fork of a version whose image this process mounts, as a FUSE disk
/// file's, records what its device reads of the version as the version's evidence of its tenant's,
/// not its own cell's, which no later fork is: written as its boot goes on, while its cell is still
/// open, as a container destroyed seconds after it served leaves it. The next ephemeral fork of the
/// version, on a host that kept nothing of it, predicts those reads and reads them ahead.
#[test]
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn ephemeral_forks_mounted_here_predict_from_earlier_forks_of_their_version() {
    use bucket_cell::evidence::UNIT;
    use extent_device::Device as _;
    // Keep the last sample even if the recording window has just closed.
    fn during_recording<T>(sample: impl Fn() -> T, ready: impl Fn(&T) -> bool) -> T {
        let deadline = std::time::Instant::now() + cladefs_core::evidence::RECORDED_FOR;
        loop {
            let value = sample();
            if ready(&value) || std::time::Instant::now() > deadline {
                return value;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    }

    host();
    let daemon = crate::Daemon::process();
    let dir = tempfile::tempdir().unwrap();
    let root = host_fs::canonicalize(dir.path()).unwrap();
    let parts = root.join("parts");
    std::fs::create_dir_all(&parts).unwrap();
    daemon.configure_part_cache(&[parts], crate::storage::DEFAULT_PART_CACHE_BYTES).unwrap();
    control(cladefs_core::ephemeral_host::open_on(&daemon.host, &root.join("ephemeral"))).unwrap();
    let base = root.join("base");
    let (client, served) = connect(&base, 1 << 24);
    let base_cell = cladefs_core::CellId { tenant: 0, id: client.cell() };
    let extent = ExtentId { cell: base_cell.id, sequence: 1 };
    let data = pattern(5, 2 * UNIT as usize);
    for (at, chunk) in data.chunks(64 << 10).enumerate() {
        write(&client, extent, at as u64 * (64 << 10), chunk).unwrap();
    }
    client.commit(None).unwrap();
    drop(client);
    served.join().unwrap();
    let version = control(crate::cells::make_version(daemon, base.clone(), None)).unwrap();
    control(crate::cells::sync(daemon, base)).unwrap();
    // An ephemeral fork of the version, made; then open in this process as a FUSE disk file's
    // cell is.
    let make_fork = |name: &str| {
        let path = root.join(name);
        let to = path.clone();
        let forking = crate::cells::fork_ephemeral_of_version(daemon, base_cell, version, to, None);
        control(forking).unwrap();
        path
    };
    let embedded = |path: &Path| {
        let arena = default_tenant().unwrap().memory_arena().clone();
        control(crate::embedded::embed_at(daemon, path, arena)).unwrap()
    };
    let fork = |name: &str| embedded(&make_fork(name));
    // Reads the block at `offset` of the version's extent through `embedded`'s device.
    let read_through = |embedded: &std::sync::Arc<crate::embedded::EmbeddedCell>, offset: u64| {
        let device = embedded.device().unwrap();
        control(async {
            let mut buffer = device.allocate_buffer(BLOCK).await;
            device.read(extent, offset, buffer.as_mut()).await.unwrap();
            buffer.as_slice().to_vec()
        })
    };
    let block = |offset: u64| &data[offset as usize..][..BLOCK];
    let units = |read: &bucket_cell::evidence::Read| {
        let mut units: Vec<(ExtentId, u64)> =
            read.recordings.concat().iter().map(|unit| (unit.extent, unit.mib)).collect();
        units.sort();
        units
    };

    let one = fork("first");
    assert_eq!(read_through(&one, 0), block(0));
    assert_eq!(read_through(&one, UNIT), block(UNIT));
    let forked = one.open_cell().evidence().unwrap().forked().clone();
    let of = bucket_cell::evidence::Of { origin: forked.origin, tenant: base_cell.tenant };
    let bucket = crate::cells::daemon_bucket().unwrap();
    let keys = forked.ring.of(of.cell().id);
    // Written within its window, its cell still open: never by its closing.
    let recorded = during_recording(
        || control(bucket_cell::evidence::read(&*bucket, of, &keys)).unwrap(),
        |read| !read.recordings.is_empty(),
    );
    assert_eq!((units(&recorded), recorded.refused), (vec![(extent, 0), (extent, 1)], 0));
    assert!(one.open_cell().records_reads(), "written before its boot's window ended");
    // Nothing of its own cell's, as a FUSE disk file's cell records of a persistent cell: no
    // later opening is of it.
    assert!(one.open_cell().open_disk_evidence().is_none());
    drop(one);
    control(daemon.embedded_work.done());

    // A fresh host's fork: it predicts both units and has them ahead in the part cache, which its
    // device's reads read, never in memory, which they read around (board 16958). Its reads
    // were predicted, as the host's counters say while its boot goes on, a container's host gone
    // before its window ends.
    cladefs_core::evidence::forget();
    let before = cladefs_core::stats::stats();
    let second = make_fork("second");
    // Its prediction read as the fork was made, before its child opened, its parts fetched behind
    // it (board 16958).
    let predicted = cladefs_core::evidence::predicted_on(&daemon.host, of).expect("read at fork");
    let predicted = control(predicted).expect("a prediction of the first boot's recording");
    assert_eq!(predicted.units.len(), 2);
    let two = embedded(&second);
    control(two.open_cell().evidence().unwrap().prefetched());
    assert_eq!(read_through(&two, UNIT + BLOCK as u64), block(UNIT + BLOCK as u64));
    assert_eq!(read_through(&two, 2 * BLOCK as u64), block(2 * BLOCK as u64));
    // Its prediction's units counted as it goes, as what it read of them is (board 16968).
    let measured = |counted: &cladefs_core::stats::Stats| {
        let read = (counted.predicted_read, counted.predicted_unread, counted.read_unpredicted);
        (counted.predicted_units, read)
    };
    let counted = during_recording(
        || cladefs_core::stats::stats().since(&before),
        |counted| counted.predicted_read >= 2,
    );
    assert_eq!(measured(&counted), (2, (2, 0, 0)));
    assert_eq!(counted.prefetch_page_ins, 0, "nothing read into memory for a device");
    assert!(two.open_cell().records_reads(), "counted before its boot's window ended");
    drop(two);
    control(daemon.embedded_work.done());
    assert_eq!(measured(&cladefs_core::stats::stats().since(&before)), (2, (2, 0, 0)));
}

/// A VM process's connection to the daemon at `socket`, made by hand, as one that keeps to no
/// protocol makes it: its cell at `path` opened, created with `capacity` bytes, and its cell.
fn raw_connection(
    socket: &Path,
    path: &Path,
    capacity: u64,
) -> (crate::wire::Sender, crate::wire::Receiver, UnixStream, u64) {
    use crate::wire::*;
    raw_opening(socket, path, OPEN_CREATE | OPEN_DISK, capacity)
}

/// A VM process's connection made by hand, as [`raw_connection`] makes it, its cell at `path`
/// opened as `flags` say, with `capacity` bytes if they create it.
fn raw_opening(
    socket: &Path,
    path: &Path,
    flags: u32,
    capacity: u64,
) -> (crate::wire::Sender, crate::wire::Receiver, UnixStream, u64) {
    use crate::wire::*;
    let stream = UnixStream::connect(socket).unwrap();
    let (sender, mut receiver) = (
        Sender::new(stream.try_clone().unwrap()).unwrap(),
        Receiver::new(stream.try_clone().unwrap()),
    );
    let open = Header::new(OPEN, 1)
        .with_body(&OpenBody { capacity, version: VERSION, ..Default::default() })
        .with_flags(flags);
    let mut payload = std::os::unix::ffi::OsStrExt::as_bytes(path.as_os_str()).to_vec();
    payload.push(0);
    payload.extend_from_slice(cladefs_core::BUILD_COMMIT.as_bytes());
    sender.send(open, &payload, &[]).unwrap();
    let opened = receiver.receive(|| 0).unwrap().unwrap();
    assert_eq!(opened.header.status, 0);
    (sender, receiver, stream, opened.header.read_body::<OpenedBody>().cell)
}

/// Sends `requests`, of no payload, until the daemon lets the VM process go, as it may before the
/// last is sent: what it leaves unread passes what a connection may hold while the test still
/// sends (TASK-240). A send failing so ends them; whether the daemon let it go is the test's to
/// check, with [`assert_let_go`].
#[cfg(target_os = "linux")]
fn send_until_let_go(
    sender: &crate::wire::Sender,
    requests: impl IntoIterator<Item = crate::wire::Header>,
) {
    for request in requests {
        match sender.send(request, &[], &[]) {
            Ok(()) => {}
            Err(error) if shut(&error) => return,
            Err(error) => panic!("sending request {}: {error}", request.id),
        }
    }
}

/// Whether `error`, a send's, says the daemon shut the connection.
#[cfg(target_os = "linux")]
fn shut(error: &std::io::Error) -> bool {
    use std::io::ErrorKind::{BrokenPipe, ConnectionReset};
    matches!(error.kind(), BrokenPipe | ConnectionReset)
}

/// Asserts the daemon let go of the VM process whose connection `sender` sends on and `stream` is,
/// `within` what the caller's case allows for what it has the daemon do first: it hangs up, and
/// shuts the connection, so that what the VM process sends then fails, as a send of
/// [`send_until_let_go`]'s may (TASK-240).
#[cfg(target_os = "linux")]
fn assert_let_go(sender: &crate::wire::Sender, stream: &UnixStream, within: std::time::Duration) {
    use crate::wire::{Header, INFO};
    assert_hung_up(stream, within);
    // cladefs: on macOS (a BSD), the daemon's shutting its end down fails no send of the VM
    // process's, which goes into the socket's buffer, read by none; the VM process sees the
    // daemon hang up, as above, and its client shuts its own end down then (`client`, board
    // 13065).
    #[cfg(target_os = "linux")]
    {
        let sent = sender.send(Header::new(INFO, u64::MAX), &[], &[]);
        assert!(sent.as_ref().is_err_and(shut), "sent once let go: {sent:?}");
    }
    #[cfg(not(target_os = "linux"))]
    let _ = (sender, Header::new(INFO, u64::MAX));
}

#[cfg(target_os = "linux")]
fn poll_hangup(stream: &UnixStream, within: std::time::Duration) -> (libc::c_int, libc::pollfd) {
    use std::os::fd::AsRawFd;
    #[cfg(target_os = "linux")]
    let events = libc::POLLRDHUP;
    #[cfg(not(target_os = "linux"))]
    let events = libc::POLLIN;
    let mut hung_up = libc::pollfd { fd: stream.as_raw_fd(), events, revents: 0 };
    let within = libc::c_int::try_from(within.as_millis()).unwrap();
    // SAFETY: Polls the stream, which the caller keeps open, for `within` at most.
    let ready = unsafe { libc::poll(&mut hung_up, 1, within) };
    (ready, hung_up)
}

/// Asserts the daemon at the other end of `stream` hangs up within `within`, though this end may
/// not have read what it sent: `POLLRDHUP` on Linux; on macOS, which has none, the stream
/// readable within `within`, then its kqueue's end of what the daemon sends (`wire::hung_up`).
#[cfg(target_os = "linux")]
pub(super) fn assert_hung_up(stream: &UnixStream, within: std::time::Duration) {
    let (ready, hung_up) = poll_hangup(stream, within);
    assert_eq!(ready, 1, "the daemon holds what the VM process leaves unread");
    #[cfg(target_os = "linux")]
    assert_ne!(hung_up.revents & libc::POLLRDHUP, 0, "{:#x}", hung_up.revents);
    #[cfg(not(target_os = "linux"))]
    {
        use std::os::fd::AsFd;
        let hung = crate::wire::hung_up(stream.as_fd());
        assert!(hung, "readable, but not hung up: {:#x}", hung_up.revents);
    }
}

/// A memory bucket whose reads wait while they are held ([`GatedReads::hold`]): what
/// makes a page-in's fetch from object storage wait as long as a test needs.
#[cfg(target_os = "linux")]
#[derive(Debug)]
struct GatedReads {
    memory: object_store::memory::InMemory,
    held: tokio::sync::watch::Sender<bool>,
    /// The reads waiting.
    waiting: std::sync::atomic::AtomicUsize,
}

#[cfg(target_os = "linux")]
impl std::fmt::Display for GatedReads {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "gated reads")
    }
}

#[cfg(target_os = "linux")]
impl GatedReads {
    fn new() -> Self {
        Self {
            memory: object_store::memory::InMemory::new(),
            held: tokio::sync::watch::channel(false).0,
            waiting: Default::default(),
        }
    }

    /// Holds the reads from now on, if `held`, or lets them go.
    fn hold(&self, held: bool) {
        self.held.send_replace(held);
    }

    fn waiting(&self) -> usize {
        self.waiting.load(std::sync::atomic::Ordering::Relaxed)
    }
}

#[cfg(target_os = "linux")]
#[async_trait::async_trait]
impl object_store::ObjectStore for GatedReads {
    async fn put_opts(
        &self,
        location: &object_store::path::Path,
        payload: object_store::PutPayload,
        opts: object_store::PutOptions,
    ) -> object_store::Result<object_store::PutResult> {
        self.memory.put_opts(location, payload, opts).await
    }

    async fn put_multipart_opts(
        &self,
        location: &object_store::path::Path,
        opts: object_store::PutMultipartOptions,
    ) -> object_store::Result<Box<dyn object_store::MultipartUpload>> {
        self.memory.put_multipart_opts(location, opts).await
    }

    async fn get_opts(
        &self,
        location: &object_store::path::Path,
        options: object_store::GetOptions,
    ) -> object_store::Result<object_store::GetResult> {
        use std::sync::atomic::Ordering;
        if *self.held.borrow() {
            let mut held = self.held.subscribe();
            self.waiting.fetch_add(1, Ordering::Relaxed);
            let _ = held.wait_for(|held| !*held).await;
            self.waiting.fetch_sub(1, Ordering::Relaxed);
        }
        self.memory.get_opts(location, options).await
    }

    fn delete_stream(
        &self,
        locations: futures::stream::BoxStream<
            'static,
            object_store::Result<object_store::path::Path>,
        >,
    ) -> futures::stream::BoxStream<'static, object_store::Result<object_store::path::Path>> {
        self.memory.delete_stream(locations)
    }

    fn list(
        &self,
        prefix: Option<&object_store::path::Path>,
    ) -> futures::stream::BoxStream<'static, object_store::Result<object_store::ObjectMeta>> {
        self.memory.list(prefix)
    }

    async fn list_with_delimiter(
        &self,
        prefix: Option<&object_store::path::Path>,
    ) -> object_store::Result<object_store::ListResult> {
        self.memory.list_with_delimiter(prefix).await
    }

    async fn copy_opts(
        &self,
        from: &object_store::path::Path,
        to: &object_store::path::Path,
        options: object_store::CopyOptions,
    ) -> object_store::Result<()> {
        self.memory.copy_opts(from, to, options).await
    }
}

/// Sends `header` and `payload`, a request, through `sender`, and returns its reply, which
/// `receiver` receives, the stage operations before it acknowledged, as a VM process makes them.
#[cfg(target_os = "linux")]
fn call(
    sender: &crate::wire::Sender,
    receiver: &mut crate::wire::Receiver,
    header: crate::wire::Header,
    payload: &[u8],
) -> crate::wire::Message {
    let reply =
        exchange(sender, receiver, header, payload, true, None, "the daemon let the VM process go");
    assert_eq!(reply.header.id, header.id, "a reply out of order");
    reply
}

/// Receive through the reply, optionally recording stage operations and acknowledging them.
fn exchange(
    sender: &crate::wire::Sender,
    receiver: &mut crate::wire::Receiver,
    header: crate::wire::Header,
    payload: &[u8],
    ack: bool,
    mut staged: Option<&mut Vec<crate::wire::Header>>,
    disconnected: &str,
) -> crate::wire::Message {
    use crate::wire::*;
    sender.send(header, payload, &[]).unwrap();
    loop {
        let message = receiver.receive(|| 0).unwrap().expect(disconnected);
        if message.header.kind == REPLY {
            return message;
        }
        if ack && message.header.flags & STAGE_ACK != 0 {
            sender.send(Header::new(ACK, message.header.id), &[], &[]).unwrap();
        }
        if let Some(headers) = &mut staged {
            headers.push(message.header);
        }
    }
}

/// A VM process made by hand ([`raw_connection`]), of its cell open: it acknowledges the stage
/// operations it is sent only when told, so that it may stay frozen with an unmap unacknowledged.
struct HandVm {
    sender: crate::wire::Sender,
    receiver: crate::wire::Receiver,
    stream: UnixStream,
    cell: u64,
    /// Its next request's ID.
    next: u64,
}

impl HandVm {
    /// A VM process of the daemon at `socket`, its cell at `path` created.
    fn open(socket: &Path, path: &Path) -> Self {
        let (sender, receiver, stream, cell) = raw_connection(socket, path, 1 << 26);
        Self { sender, receiver, stream, cell, next: 2 }
    }

    /// Sends the request `kind`, of `body` and `payload`, and returns its reply, which must
    /// succeed, and the stage operations sent before it, acknowledged if `ack`.
    fn call<T: zerocopy::IntoBytes + zerocopy::Immutable>(
        &mut self,
        kind: u32,
        body: &T,
        payload: &[u8],
        ack: bool,
    ) -> (crate::wire::Message, Vec<crate::wire::Header>) {
        self.call_flagged(kind, 0, body, payload, ack)
    }

    /// As [`HandVm::call`], the request of `flags`.
    fn call_flagged<T: zerocopy::IntoBytes + zerocopy::Immutable>(
        &mut self,
        kind: u32,
        flags: u32,
        body: &T,
        payload: &[u8],
        ack: bool,
    ) -> (crate::wire::Message, Vec<crate::wire::Header>) {
        use crate::wire::*;
        let header = Header::new(kind, self.next).with_body(body).with_flags(flags);
        self.next += 1;
        let mut staged = Vec::new();
        let message = exchange(
            &self.sender,
            &mut self.receiver,
            header,
            payload,
            ack,
            Some(&mut staged),
            "the daemon let it go",
        );
        assert_eq!(message.header.status, 0, "request {kind}");
        (message, staged)
    }

    /// Acknowledges the stage operations up to `id`.
    fn ack(&self, id: u64) {
        let ack = crate::wire::Header::new(crate::wire::ACK, id);
        self.sender.send(ack, &[], &[]).unwrap();
    }

    /// Writes its cell's extent 1, `len` bytes, and commits it: the extent.
    fn write_an_extent(&mut self, len: u64) -> ExtentId {
        use crate::wire::*;
        let cell = self.cell;
        self.call(
            WRITE,
            &WriteBody { cell, sequence: 1, data_len: len, ..Default::default() },
            &pattern(1, len as usize),
            true,
        );
        self.call(COMMIT, &(), &[], true);
        ExtentId { cell, sequence: 1 }
    }

    /// Reads `extent`'s `len` bytes, which pages them in, and maps them into a window of its own,
    /// acknowledging what it is sent: where its pages are, as its STAGE_MAPs said.
    fn map_an_extent(
        &mut self,
        extent: ExtentId,
        len: u64,
    ) -> Vec<cladefs_core::pages::PhysLocation> {
        use crate::wire::*;
        let (cell, sequence) = (extent.cell, extent.sequence);
        self.call(READ, &ReadBody { cell, sequence, offset: 0, len, transfer_at: 0 }, &[], true);
        self.call_flagged(WINDOW, WINDOW_COPYING, &WindowBody { size: len, budget: 0 }, &[], true);
        let mapping = cladefs_core::WindowMapping {
            window_offset: 0,
            len,
            contents: cladefs_core::MappingContents::Extent { extent, offset: 0 },
        };
        let (_, staged) = self.call(MAP, &(), &crate::codec::mappings_payload(&[mapping]), true);
        (staged.into_iter())
            .filter(|header| header.kind == STAGE_MAP)
            .map(|header| {
                let mapped = header.read_body::<StageMapBody>();
                cladefs_core::pages::PhysLocation {
                    arena: cladefs_core::pages::ArenaId(mapped.arena),
                    offset: mapped.phys_offset,
                }
            })
            .collect()
    }

    /// Maps `extent` again over its window's first `len` bytes, as its guest rebinding it does,
    /// acknowledging nothing it is sent: then frozen, an unmap unacknowledged. The last stage
    /// operation it was sent.
    fn freeze_with_an_unmap(&mut self, extent: ExtentId, len: u64) -> u64 {
        use crate::wire::*;
        let mapping = cladefs_core::WindowMapping {
            window_offset: 0,
            len,
            contents: cladefs_core::MappingContents::Extent { extent, offset: 0 },
        };
        let (_, staged) = self.call(MAP, &(), &crate::codec::mappings_payload(&[mapping]), false);
        assert!(
            staged.iter().any(|header| matches!(header.kind, STAGE_UNMAP | STAGE_REMAP)),
            "{staged:?}"
        );
        staged.iter().map(|header| header.id).max().unwrap()
    }
}

/// Serve a tenant in an already created directory at its own socket.
fn serve_tenant_in(
    dir: &Path,
    name: &str,
    id: u64,
) -> (std::path::PathBuf, std::path::PathBuf, std::sync::Arc<crate::server::Tenant>) {
    let cells = dir.join(name);
    let tenant = crate::server::Tenant::new(id, &cells).unwrap();
    let socket = dir.join(format!("{name}.sock"));
    let listener = UnixListener::bind(&socket).unwrap();
    let served = tenant.clone();
    std::thread::spawn(move || crate::server::serve_tenant(listener, served));
    (cells, socket, tenant)
}

/// The socket of a daemon serving tenant `id`, whose cells are in `dir`'s directory `id`.
fn serve_tenant_at(dir: &Path, id: u64) -> std::path::PathBuf {
    let name = id.to_string();
    std::fs::create_dir_all(dir.join(&name)).unwrap();
    serve_tenant_in(dir, &name, id).1
}

/// Board 6208 (doc-26, spec rule scopedWaits): a VM process of tenant 1's, frozen with an unmap
/// unacknowledged, holds none of tenant 2's memory: a shrink of tenant 2's, whose VM process
/// acknowledges what it is sent, frees what it evicts and returns at once, the frozen VM process
/// served still, long before the daemon would let it go ([`super::server::UNRESPONSIVE`]). Every
/// VM process connected held every slab freed, a tenant's frozen VM every other tenant's memory.
#[tokio::test(flavor = "multi_thread")]
async fn frozen_vm_processes_hold_no_other_tenants_memory() {
    const EXTENT: u64 = 2 << 20;
    host();
    let dir = tempfile::tempdir().unwrap();
    let (one, two) = (serve_tenant_at(dir.path(), 1), serve_tenant_at(dir.path(), 2));
    let mut frozen = HandVm::open(&one, &dir.path().join("1").join("store"));
    let its = frozen.write_an_extent(EXTENT);
    frozen.map_an_extent(its, EXTENT);
    frozen.freeze_with_an_unmap(its, EXTENT);
    let mut live = HandVm::open(&two, &dir.path().join("2").join("store"));
    let its = live.write_an_extent(EXTENT);
    live.map_an_extent(its, EXTENT);

    let started = std::time::Instant::now();
    let shrinking = tokio::spawn(crate::memory::shrink(Some(2), 0));
    // It acknowledges the unmaps it is sent, as it makes them, until the test is done with it.
    let stream = live.stream.try_clone().unwrap();
    let acking = std::thread::spawn(move || {
        while let Ok(Some(message)) = live.receiver.receive(|| 0) {
            if message.header.flags & crate::wire::STAGE_ACK != 0 {
                live.ack(message.header.id);
            }
        }
    });
    assert_eq!(shrinking.await.unwrap(), Ok(0));
    let took = started.elapsed();
    assert!(took < crate::server::UNRESPONSIVE, "tenant 2's shrink took {took:?}");
    // Served still: not let go.
    frozen.call(crate::wire::INFO, &(), &[], false);
    stream.shutdown(std::net::Shutdown::Both).unwrap();
    acking.join().unwrap();
}

/// How a [`whatever_a_vm_process_says_harms_no_other`] sequence ends.
#[derive(Debug, Clone, Copy)]
#[cfg(target_os = "linux")]
enum LastWords {
    /// Closes the connection between messages.
    Nothing,
    /// A part of a header.
    PartOfAHeader,
    /// A header of more payload than comes.
    MissingPayload(u64),
    /// A header of more descriptors than come.
    MissingDescriptors(u32),
}

/// The locks shared beyond one cell a VM process's requests take ([`child_panics_holding`]): the
/// extent cache's and its extents', a window's and its change's, its connection's, and those of
/// `local_cell`'s cell, which the cells a base is attached to share (TASK-149.24).
#[cfg(target_os = "linux")]
const SHARED_LOCKS: &[&str] = &[
    "extent cache",
    "cached extent holders",
    "cached extent parts",
    "window",
    "stage change",
    "connection phase",
    "connection window",
    "connection requests",
    "store state",
    "store commit",
    "store durability",
    "store flush",
];

/// What [`child_panics_holding`] panics holding, as its parent says.
#[cfg(target_os = "linux")]
const PANIC_HOLDING: &str = "CLADEFSD_TEST_PANIC_HOLDING";

#[test]
#[ignore = "child process for a_panic_holding_a_shared_lock_stops_the_daemon"]
#[cfg(target_os = "linux")]
fn child_panics_holding() {
    let Ok(lock) = std::env::var(PANIC_HOLDING) else { return };
    // Its abort is what its parent looks for, no crash to keep: no core dump, which a host's
    // systemd-coredump took 5 s to write for each child, its parent's twelve past its minute
    // (asahimbp, board 2944).
    let none = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    // SAFETY: setrlimit reads `none` alone.
    assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_CORE, &none) }, 0);
    local_cell::shared::abort_on_panics();
    host();
    let ps = page_size() as usize;
    let dir = tempfile::tempdir().unwrap();
    let (client, served) = connect(&dir.path().join("store"), 1 << 24);
    let memory = memory(1);
    // SAFETY: The memory is the test's, and outlives the cell.
    unsafe { client.create_dax_window_in_host_memory(memory, ps as u64, None, 1) }.unwrap();
    let extent = ExtentId { cell: client.cell(), sequence: 1 };
    local_cell::shared::testing::panic_holding(lock.leak());
    let written = write(&client, extent, 0, &pattern(3, ps));
    let committed = client.commit(None);
    let mapped = client.map(extent, 0, ps as u64, 0);
    // SAFETY: The window's memory, whose faults the cell serves.
    let loaded = unsafe { memory.as_ptr().read_volatile() };
    drop(client);
    let closed = served.join();
    println!("THE END: {written:?} {committed:?} {mapped:?} {loaded} {closed:?}");
}

/// TASK-149.24: a panic holding a lock shared beyond one cell stops the daemon at once, saying
/// which: an abort, from its panic hook, before anything unwinds; not a halt, which contains only
/// its cell, while the lock's poison, or what it guards half changed, reaches every user after,
/// nor an abort from a drop panicking as it unwinds.
#[test]
#[cfg(target_os = "linux")]
fn a_panic_holding_a_shared_lock_stops_the_daemon() {
    use std::os::unix::process::ExitStatusExt;
    for lock in SHARED_LOCKS {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "tests::child_panics_holding", "--ignored", "--nocapture"])
            .env(PANIC_HOLDING, lock)
            .output()
            .unwrap();
        let said =
            String::from_utf8_lossy(&output.stdout) + String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.signal(), Some(libc::SIGABRT), "{lock}: {said}");
        assert!(local_cell::shared::aborted_holding(&said, lock), "{lock}: {said}");
        assert!(!said.contains("THE END"), "{lock}: {said}");
        assert!(!said.contains("panic in a destructor"), "{lock}: {said}");
    }
}

/// TASK-149.17: a compromised VM process beside other tenants, checked against invariants.
#[cfg(target_os = "linux")]
mod hostile;

/// TASK-330.3: the daemon against a degraded bucket, for a long while.
mod soak;

/// Board 15000: the daemon through a host's trouble for a while, and after it: its descriptors run
/// out, its disk full or failing, its bucket out of reach.
#[cfg(all(target_os = "linux", not(madsim)))]
mod transient;

#[cfg(all(target_os = "linux", not(madsim)))]
mod stream;

#[cfg(all(target_os = "linux", not(madsim)))]
mod f_disk;

#[cfg(all(target_os = "linux", not(madsim)))]
mod surfaces;

mod vsock;

/// A VM still holds the shared reader after the writer and mount disappear.
/// A local cell hold alone cannot keep the collector from deleting its data.
#[test]
fn named_reader_survives_drop_and_collection() {
    use crate::cells;
    host();
    let daemon = crate::Daemon::process();
    let dir = tempfile::tempdir().unwrap();
    let root = host_fs::canonicalize(dir.path()).unwrap();
    control(cladefs_core::ephemeral_host::open_on(&daemon.host, &root.join("ephemeral"))).unwrap();
    let path = root.join("base");
    let (client, served) = connect(&path, 1 << 24);
    let cell = cladefs_core::CellId { tenant: 0, id: client.cell() };
    let extent = ExtentId { cell: cell.id, sequence: 1 };
    let data = pattern(42, BLOCK);
    write(&client, extent, 0, &data).unwrap();
    client.commit(None).unwrap();
    drop(client);
    served.join().unwrap();

    daemon.block_on(async {
        let bucket = crate::storage::daemon_bucket_on(daemon).unwrap();
        let version = cells::make_version(daemon, path.clone(), None).await.unwrap();
        let key = (cell, version);
        let reader = cells::pin_version(daemon, key).await.unwrap();
        let scoped = default_tenant().unwrap().scoped_to_cells(vec![], [(cell, version)].into());
        let open = |tenant, how| {
            let (stream, server) = UnixStream::pair().unwrap();
            let served = std::thread::spawn(move || serve_connection(server, tenant));
            (CellClient::over(stream, Path::new(&cell.to_string()), how), served)
        };
        for how in [
            Opening::Existing,
            Opening::Create(0, Kind::Disk),
            Opening::DiskVersion(version.wrapping_add(1)),
        ] {
            let (refused, served) = open(scoped.clone(), how);
            assert!(refused.is_err());
            served.join().unwrap();
        }
        let (a, served_a) = open(scoped.clone(), Opening::DiskVersion(version));
        let (b, served_b) = open(default_tenant().unwrap(), Opening::DiskVersion(version));
        let (a, b) = (a.unwrap(), b.unwrap());
        #[cfg(target_os = "linux")]
        let window = {
            use std::os::fd::AsFd;
            let window = scoped.memory_windows().test_disk("disk", 1 << 24);
            let listener = UnixListener::bind(root.join("guest")).unwrap();
            a.guest_stream(
                false,
                false,
                stream::TOKEN,
                Some("disk"),
                true,
                false,
                listener.as_fd(),
            )
            .unwrap();
            let base = memory(1);
            // SAFETY: the anonymous mapping belongs to the test. The refused request
            // must not register a window or retain the mapping.
            let error = unsafe { a.create_dax_window_in_host_memory(base, page_size(), None, 0) }
                .unwrap_err();
            assert_eq!(error.errno(), Some(Errno::ENOTSUP));
            // SAFETY: this releases the entire unused mapping above.
            assert_eq!(unsafe { libc::munmap(base.as_ptr().cast(), page_size() as usize) }, 0);
            window
        };
        assert_eq!(a.commit(None), Err(Errno::EROFS));
        assert_eq!(write(&b, extent, 0, &data), Err(Errno::EROFS));
        cells::drop_versions(daemon, path.clone(), [version].into()).await.unwrap();
        assert!(
            matches!(cells::pin_version(daemon, key).await, Err(e) if e.errno == Errno::ENOENT)
        );
        cells::delete(daemon, path).await.unwrap();
        bucket_cell::collector::collect_cell(&*bucket, cell, 77).await.unwrap();
        let (late, served_late) = open(scoped, Opening::DiskVersion(version));
        assert!(late.is_err());
        served_late.join().unwrap();
        assert_eq!(read(&a, extent, 0, BLOCK).unwrap(), data);
        drop(a);
        served_a.join().unwrap();
        #[cfg(target_os = "linux")]
        window.join().unwrap();
        let mut got = vec![0; BLOCK];
        reader.read_uncached(extent, 0, &mut got).await.unwrap();
        assert_eq!(got, data);
        assert_eq!(bucket_cell::cleanup::list_refs(&*bucket, cell).await.unwrap().ats.len(), 1);
        let weak = std::sync::Arc::downgrade(&reader);
        drop(reader);
        assert!(weak.upgrade().is_some(), "second VM still owns the shared reader");
        assert_eq!(read(&b, extent, 0, BLOCK).unwrap(), data);
        weak.upgrade().unwrap().retire();
        assert_eq!(read(&b, extent, 0, BLOCK), Err(Errno::ESTALE));
        drop(b);
        served_b.join().unwrap();
        assert!(weak.upgrade().is_none());
        tokio::time::timeout(std::time::Duration::from_secs(10), async {
            while !bucket_cell::cleanup::list_refs(&*bucket, cell).await.unwrap().ats.is_empty() {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("last release retires the reader reference");
        bucket_cell::collector::collect_cell(&*bucket, cell, 78).await.unwrap();
    });
}

/// Drive both configured export slots without a guest kernel. Their backend
/// connects over the real per-export read-only VM socket (`serve_vm_socket_for_version`)
/// and opens a read-only `BlockDevice`. The first data read happens after GC.
#[test]
fn named_reader_exports_share_one_cut_and_reject_new_opens() {
    use crate::export::{self, Backend, Counters, Export, Protocol, Spec};
    use std::sync::{Arc, Mutex, Weak};
    type Reader = cladefs_core::read_only::VersionReader;
    #[derive(Default)]
    struct BackendState(Mutex<Vec<Weak<Reader>>>, Mutex<Vec<cladefs_wire::CellClient>>);
    struct Server(
        Counters,
        Arc<block_device::BlockDevice>,
        std::path::PathBuf,
        cladefs_core::CellId,
    );
    impl Backend for BackendState {
        fn available(&self, _: Protocol) -> bool {
            true
        }
        fn needs_vm_socket(&self) -> bool {
            true
        }
        fn start(
            &self,
            _daemon: &Arc<crate::Daemon>,
            spec: Spec,
        ) -> Result<Box<dyn Export>, Errno> {
            assert!(spec.read_only);
            let reader = spec.version.unwrap();
            assert_eq!(reader.cell(), spec.key.0);
            self.0.lock().unwrap().push(Arc::downgrade(&reader));
            let socket = spec.vm_socket.clone().expect("version export vm socket");
            let conn = cladefs_wire::DaemonConnection::connect(&socket).unwrap();
            let client = Arc::new(conn.open_cell(spec.key.0).unwrap());
            let device = cladefs_wire::DaemonDevice::new(client).unwrap();
            let blocks = block_device::BlockDevice::open_read_only(
                extent_device::DeviceHolder::new(device),
                block_device::Options { max_extent_blocks: 512 },
            )
            .unwrap();
            // Keep a second client open past `export::stop` to verify scoped socket teardown
            // disconnects and drains lingering connections before releasing the version reader.
            let lingering = cladefs_wire::DaemonConnection::connect(&socket)
                .unwrap()
                .open_cell(spec.key.0)
                .unwrap();
            self.1.lock().unwrap().push(lingering);
            Ok(Box::new(Server(Counters::default(), blocks, socket, spec.key.0)))
        }
    }
    impl Export for Server {
        fn address(&self) -> String {
            "localhost".into()
        }
        fn read_only(&self) -> bool {
            true
        }
        fn tls(&self) -> bool {
            false
        }
        fn counters(&self) -> &Counters {
            &self.0
        }
        fn failed(&self) -> Option<Errno> {
            None
        }
        fn stop(&mut self, _: bool) -> Result<(), Errno> {
            // A last request while tearing down still owns the disk.
            let mut buffer = vec![0; BLOCK];
            assert_eq!(self.1.read(65536, &mut buffer).unwrap(), BLOCK);
            assert_eq!(buffer, pattern(77, BLOCK));
            assert!(self.1.write(65536, &buffer).is_err());
            // Server-side VM socket also refuses writes even if a client opens RW.
            let conn = cladefs_wire::DaemonConnection::connect(&self.2).unwrap();
            let client = Arc::new(conn.open_cell(self.3).unwrap());
            let device = cladefs_wire::DaemonDevice::new(client).unwrap();
            let rw = block_device::BlockDevice::open(
                extent_device::DeviceHolder::new(device),
                block_device::Options { max_extent_blocks: 512 },
            )
            .unwrap();
            assert!(rw.write(65536, &buffer).and_then(|_| rw.flush()).is_err());
            Ok(())
        }
    }
    host();
    let daemon = crate::Daemon::process();
    let dir = tempfile::tempdir().unwrap();
    let root = host_fs::canonicalize(dir.path()).unwrap();
    let shards = [root.join("cache1"), root.join("cache2")];
    for shard in &shards {
        host_fs::create_dir_all(shard).unwrap();
    }
    daemon.configure_part_cache(&shards, crate::storage::DEFAULT_PART_CACHE_BYTES).unwrap();
    let backend = Arc::new(BackendState::default());
    daemon.exports.use_backend(backend.clone());
    let path = root.join("image");
    let (client, served) = connect(&path, 1 << 24);
    let cell = cladefs_core::CellId { tenant: 0, id: client.cell() };
    drop(client);
    served.join().unwrap();
    let arena = default_tenant().unwrap().memory_arena().clone();
    let embedded = control(crate::embedded::embed_at(daemon, &path, arena)).unwrap();
    let blocks = block_device::BlockDevice::open(
        extent_device::DeviceHolder::new(embedded.device().unwrap()),
        block_device::Options { max_extent_blocks: 512 },
    )
    .unwrap();
    blocks.resize(1 << 20).unwrap();
    blocks.write(65536, &pattern(77, BLOCK)).unwrap();
    blocks.flush().unwrap();
    drop(blocks);
    drop(embedded);
    control(async {
        let version = crate::cells::make_version(daemon, path.clone(), None).await.unwrap();
        let nfs = (cell, version, Protocol::Nfs4);
        let nine = (cell, version, Protocol::NineP);
        let (a, b) = futures::join!(
            export::serve(daemon, nfs, false, None),
            export::serve(daemon, nine, false, None)
        );
        assert!(a.unwrap().read_only && b.unwrap().read_only);
        {
            let readers = backend.0.lock().unwrap();
            assert_eq!(readers.len(), 2);
            assert!(readers[0].ptr_eq(&readers[1]));
            let _ = readers[0].upgrade().unwrap();
        }
        for shard in &shards {
            assert!(
                !host_fs::blocking_async(|| host_fs::exists(&shard.join("cladefs-versions")))
                    .await
                    .unwrap()
            );
        }
        crate::cells::drop_versions(daemon, path.clone(), [version].into()).await.unwrap();
        for key in [nfs, nine] {
            assert!(
                matches!(export::serve(daemon, key, true, None).await, Err(err) if err.errno == Errno::ENOENT)
            );
        }
        let bucket = crate::storage::daemon_bucket_on(daemon).unwrap();
        crate::cells::delete(daemon, path).await.unwrap();
        bucket_cell::collector::collect_cell(&*bucket, cell, 81).await.unwrap();
        for key in [nfs, nine] {
            export::stop(daemon, key, false).await.unwrap();
        }
        assert!(backend.0.lock().unwrap().iter().all(|r| r.upgrade().is_none()));
    });
    for client in backend.1.lock().unwrap().iter() {
        assert!(client.info().is_err());
    }
}

/// Board 17375: an export that fails by itself (its helper exits, its guest stops answering) is
/// torn down at once, with no `Serve*` or `Stop*` asked for: its slot goes, from the count as
/// from `List*Exports`, and its VM socket and version pin are released. The next `Serve*` starts
/// it afresh.
#[cfg(target_os = "linux")]
#[test]
fn a_failed_export_releases_its_slot_socket_and_version() {
    use crate::export::{self, Protocol, testing::Failing};
    use std::sync::Arc;
    use std::sync::atomic::Ordering;
    host();
    let daemon = crate::Daemon::process();
    let dir = tempfile::tempdir().unwrap();
    let root = host_fs::canonicalize(dir.path()).unwrap();
    let cache = root.join("cache");
    host_fs::create_dir_all(&cache).unwrap();
    daemon.configure_part_cache(&[cache], crate::storage::DEFAULT_PART_CACHE_BYTES).unwrap();
    let path = root.join("image");
    let (client, served) = connect(&path, 1 << 24);
    let cell = cladefs_core::CellId { tenant: 0, id: client.cell() };
    drop(client);
    served.join().unwrap();
    let backend = Arc::new(Failing::default());
    daemon.exports.use_backend(backend.clone());
    control(async {
        let version = crate::cells::make_version(daemon, path.clone(), None).await.unwrap();
        let key = (cell, version, Protocol::NineP);
        let listen = || Some("127.0.0.1:0".to_owned());
        let listed = || export::list(daemon, Protocol::NineP).iter().any(|e| e.key == key);
        let gone = |path: std::path::PathBuf| async move {
            !host_fs::blocking_async(move || host_fs::exists(&path)).await.unwrap()
        };
        // Once found by the accept loop's health check alone, then by `List*Exports` first, which
        // stops that loop before its next check: each must reap the slot itself.
        for (round, list_first) in [false, true].into_iter().enumerate() {
            backend.fail.store(false, Ordering::Release);
            export::serve(daemon, key, true, listen()).await.unwrap();
            assert!(listed() && daemon.exports.holds(key));
            backend.fail.store(true, Ordering::Release);
            if list_first {
                assert!(!listed());
            }
            tokio::time::timeout(std::time::Duration::from_secs(30), async {
                while daemon.exports.holds(key) {
                    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                }
            })
            .await
            .unwrap_or_else(|_| panic!("round {round}: the failed export's slot is not reaped"));
            assert!(!listed());
            let socket = backend.sockets.lock().unwrap()[round].clone();
            assert!(gone(socket.clone()).await, "{} left behind", socket.display());
            assert!(
                gone(socket.parent().unwrap().into()).await,
                "its runtime directory left behind"
            );
            let version = backend.versions.lock().unwrap()[round].clone();
            assert!(version.upgrade().is_none(), "round {round}: version still pinned");
        }

        backend.fail.store(false, Ordering::Release);
        export::serve(daemon, key, true, listen()).await.unwrap();
        assert!(listed());
        export::stop(daemon, key, false).await.unwrap();
        assert!(!daemon.exports.holds(key));
    });
}

#[test]
fn named_reader_rechecks_sharing_on_a_live_slot() {
    use crate::cells;
    use std::sync::Arc;
    host();
    let daemon = crate::Daemon::process();
    let dir = tempfile::tempdir().unwrap();
    let root = host_fs::canonicalize(dir.path()).unwrap();
    host_fs::create_dir_all(&root.join("owner")).unwrap();
    let path = root.join("owner").join("base");
    let (stream, server) = UnixStream::pair().unwrap();
    let tenant = crate::server::Tenant::new(1, root.join("owner")).unwrap();
    let served = std::thread::spawn(move || serve_connection(server, tenant));
    let client = CellClient::over(stream, &path, Opening::Create(1 << 24, Kind::Disk)).unwrap();
    let cell = cladefs_core::CellId { tenant: 1, id: client.cell() };
    let extent = ExtentId { cell: cell.id, sequence: 1 };
    write(&client, extent, 0, &pattern(9, BLOCK)).unwrap();
    client.commit(None).unwrap();
    drop(client);
    served.join().unwrap();
    control(async {
        let version = cells::make_version(daemon, path.clone(), None).await.unwrap();
        let key = (cell, version);
        let owner = cells::pin_version(daemon, key).await.unwrap();
        let foreign = || daemon.versions.open(daemon, key, Some(2));
        assert!(matches!(foreign().await, Err(e) if e.errno == Errno::EACCES));
        cells::share_version(daemon, path.clone(), version, true).await.unwrap();
        let admitted = foreign().await.unwrap();
        assert!(Arc::ptr_eq(&owner, &admitted));
        cells::share_version(daemon, path, version, false).await.unwrap();
        assert!(matches!(foreign().await, Err(e) if e.errno == Errno::EACCES));
        drop(owner);
        let mut got = vec![0; BLOCK];
        admitted.read_uncached(extent, 0, &mut got).await.unwrap();
        assert_eq!(got, pattern(9, BLOCK));
    });
}

/// A replacement daemon can retire its predecessor only after the last
/// holder lets go. Real ephemeral children survive daemon replacement.
#[test]
fn named_reader_restart_retires_only_dead_readers() {
    use bucket_cell::{bucket, layout, lifecycle};
    use cladefs_core::ephemeral_host::Readers;
    host();
    let daemon = crate::Daemon::process();
    let root = tempfile::tempdir().unwrap();
    daemon.block_on(async {
        let bucket = crate::storage::daemon_bucket_on(daemon).unwrap();
        let parent = cladefs_core::host_cell::new_cell(&bucket, 7).await.unwrap();
        let child = cladefs_core::host_cell::new_cell(&bucket, 7).await.unwrap();
        let primary = 73;
        let dir = Some(root.path().join("readers"));
        let start = || Readers::open(dir.clone(), &bucket, Some(primary));
        let old = start().await.unwrap();
        let inc = old.incarnation;
        assert!(start().await.is_err());
        let index = |i| layout::ephemeral_index(i, parent, 42, child);
        let reference = |i| layout::ephemeral_reference(parent, 42, i, child);
        for owner in [primary, inc] {
            bucket.create_reader_reference(&index(owner)).await.unwrap();
            bucket.create_reader_reference(&reference(owner)).await.unwrap();
        }
        drop(old);
        let current = start().await.unwrap();
        assert_ne!(current.incarnation, inc);
        for owner in [primary, inc] {
            assert_eq!(
                lifecycle::decommissioned(&*bucket, owner, parent).await.unwrap(),
                owner == inc
            );
            for key in [index(owner), reference(owner)] {
                assert_eq!(bucket::head(&*bucket, &key).await.unwrap().is_some(), owner == primary);
            }
        }
    });
}

/// An Ordered local fork can be reopened while its head is still being
/// made. Losing the publication race does not end a read on that opening.
#[test]
fn named_reader_protects_an_adopted_fork_after_publication_fails() {
    use crate::cells;
    use std::sync::{Mutex, mpsc};
    use std::time::Duration;
    host();
    let daemon = crate::Daemon::process();
    let dir = tempfile::tempdir().unwrap();
    let root = host_fs::canonicalize(dir.path()).unwrap();
    let path = root.join("base");
    let (client, served) = connect(&path, 1 << 24);
    let cell = cladefs_core::CellId { tenant: 0, id: client.cell() };
    let extent = ExtentId { cell: cell.id, sequence: 1 };
    let bytes = pattern(84, BLOCK);
    write(&client, extent, 0, &bytes).unwrap();
    client.commit(None).unwrap();
    drop(client);
    served.join().unwrap();
    let version = control(cells::make_version(daemon, path.clone(), None)).unwrap();
    control(cells::sync(daemon, path.clone())).unwrap();
    daemon.configure_disks(&[root.join("disk")]).unwrap();
    let (reached, waiting) = mpsc::channel();
    let (release, released) = mpsc::channel();
    let released = Mutex::new(released);
    fail::cfg_callback("version::record", move || {
        reached.send(()).unwrap();
        #[expect(
            clippy::disallowed_methods,
            reason = "the synchronous failpoint waits for the independent test thread"
        )]
        tokio::task::block_in_place(|| {
            released.lock().unwrap().recv_timeout(Duration::from_secs(15)).unwrap()
        });
    })
    .unwrap();
    let disk = daemon.disk_pool().unwrap().pick_disk().unwrap();
    let (_, child) =
        control(cells::fork_local(daemon, (cell, version, None), (&disk, 0), (None, 0))).unwrap();
    waiting.recv_timeout(Duration::from_secs(10)).unwrap();
    let arena = default_tenant().unwrap().memory_arena().clone();
    let adopted = control(crate::embedded::embed_at(daemon, &child, arena)).unwrap();
    control(cells::drop_versions(daemon, path.clone(), [version].into())).unwrap();
    release.send(()).unwrap();
    fail::remove("version::record");
    control(daemon.host.local().makings_settled());
    let open = adopted.open_cell();
    assert!(control(open.wait_uploaded()).is_err());
    control(cells::delete(daemon, path)).unwrap();
    let bucket = crate::storage::daemon_bucket_on(daemon).unwrap();
    control(bucket_cell::collector::collect_cell(&*bucket, cell, 87)).unwrap();
    let mut got = vec![0; BLOCK];
    control(open.read_uncached(extent, 0, &mut got)).unwrap();
    assert_eq!(got, bytes);
    // A part cached during inheritance alone would let the read pass.
    // Independently verify the bucket reference survives until teardown.
    let inc = daemon.versions.incarnation().unwrap();
    let members = control(bucket.ephemeral_buckets()).unwrap();
    let refs =
        || control(bucket_cell::lifecycle::ephemeral_references(&*bucket, &members, inc)).unwrap();
    assert_eq!(refs().len(), 1);
    drop(adopted);
    assert!(
        eventually(Duration::from_secs(10), Poll::Sleep(10), || refs().is_empty()),
        "failed fork retained its parent after teardown"
    );
}

/// A local fork deleted while its protocol waits out its parent's take mid-way (board 17464) is
/// ended in the bucket all the same: its deleter waits for its making, which must end once nothing
/// is left to make. The parent is claimed after the version's ForkCell read it and never opened
/// again, its taker's first state never written, so it stays mid-take for good.
#[test]
fn deleted_local_fork_ends_while_its_parent_stays_mid_take() {
    use crate::cells;
    use std::sync::{Mutex, mpsc};
    use std::time::Duration;
    host();
    let daemon = crate::Daemon::process();
    let dir = tempfile::tempdir().unwrap();
    let root = host_fs::canonicalize(dir.path()).unwrap();
    let path = root.join("base");
    let (client, served) = connect(&path, 1 << 24);
    let cell = cladefs_core::CellId { tenant: 0, id: client.cell() };
    let extent = ExtentId { cell: cell.id, sequence: 1 };
    write(&client, extent, 0, &pattern(85, BLOCK)).unwrap();
    client.commit(None).unwrap();
    drop(client);
    served.join().unwrap();
    let version = control(cells::make_version(daemon, path.clone(), None)).unwrap();
    control(cells::sync(daemon, path.clone())).unwrap();
    daemon.configure_disks(&[root.join("disk")]).unwrap();
    let bucket = crate::storage::daemon_bucket_on(daemon).unwrap();
    let (reached, waiting) = mpsc::channel();
    let (release, released) = mpsc::channel();
    let released = Mutex::new(released);
    fail::cfg_callback("version::record", move || {
        let _ = reached.send(());
        // Held until released, or until the test fails and drops its sender: never a deadline of
        // its own, which a slow host would turn into a panic inside the fork's making.
        #[expect(
            clippy::disallowed_methods,
            reason = "the synchronous failpoint waits for the independent test thread"
        )]
        tokio::task::block_in_place(|| {
            let _ = released.lock().unwrap().recv();
        });
    })
    .unwrap();
    let disk = daemon.disk_pool().unwrap().pick_disk().unwrap();
    let (child, child_path) =
        control(cells::fork_local(daemon, (cell, version, None), (&disk, 0), (None, 0))).unwrap();
    waiting.recv_timeout(Duration::from_secs(10)).unwrap();
    // The parent claimed by a taker that dies before its first state: mid-take for good.
    let found = control(bucket_cell::head::read(&*bucket, cell)).unwrap();
    let token = found.head().unwrap().unwrap().token;
    let taking = bucket_cell::head::Taking {
        holder: 0x1746_4dead,
        token,
        kind: None,
        keys: None,
        for_promotion: false,
        wal: None,
        force_drop_wal: false,
        require_wal: None,
        level: None,
        ordered_recovery_epochs: Vec::new(),
        require_ordered_lineage: false,
    };
    control(bucket_cell::head::take(&*bucket, cell, found, &taking)).unwrap();
    let parent = control(bucket_cell::head::get(&*bucket, cell)).unwrap().unwrap();
    assert!(parent.mid_take(), "the parent is left mid-take");
    fail::remove("version::record");
    release.send(()).unwrap();
    let head_of = || control(bucket_cell::head::get(&*bucket, child)).unwrap();
    // Its head made, being made, so that its ending below is the deletion's, not a head never
    // written yet (hotbed review 1185).
    let until = std::time::Instant::now() + Duration::from_secs(60);
    while !head_of().is_some_and(|head| !head.deleted() && head.forking().is_some()) {
        assert!(std::time::Instant::now() < until, "the fork's head was never made, being made");
        std::thread::sleep(Duration::from_millis(100));
    }
    // Deleted by its caller while its protocol waits the parent's take out.
    control(cells::delete(daemon, child_path)).unwrap();
    let ended = || head_of().is_none_or(|head| head.deleted());
    // A bound, wall-clock as this test's host is: with the protocol ending at its next pause (at
    // most 5 s apart) it ends in seconds; without it, never (Sashiko review of 41f8668d58).
    let until = std::time::Instant::now() + Duration::from_secs(90);
    while !ended() {
        assert!(
            std::time::Instant::now() < until,
            "a local fork deleted as its parent stays mid-take is never ended in the bucket"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// Board 18522: a local fork told made whose making waits out its parent's take mid-way, its
/// taker dead before its first state, holds a drain no longer than the audit's 3 s, and is not lost
/// with it: its making stops as the daemon's buckets do, left to the next boot, which resumes it
/// from the making record its cell's directory keeps. Before, the drain waited its whole bound for
/// the making, then exited failing (`pending_makings`), the fork, told made, lost.
#[test]
fn drain_leaves_a_local_forks_making_to_the_next_boot() {
    use crate::cells;
    use std::sync::{Mutex, mpsc};
    use std::time::{Duration, Instant};
    /// What the RewindVM cluster audit gives a daemon to exit on SIGTERM.
    const AUDITED: Duration = Duration::from_secs(3);
    host();
    let daemon = crate::Daemon::process();
    let dir = tempfile::tempdir().unwrap();
    let root = host_fs::canonicalize(dir.path()).unwrap();
    let path = root.join("base");
    let (client, served) = connect(&path, 1 << 24);
    let cell = cladefs_core::CellId { tenant: 0, id: client.cell() };
    write(&client, ExtentId { cell: cell.id, sequence: 1 }, 0, &pattern(87, BLOCK)).unwrap();
    client.commit(None).unwrap();
    drop(client);
    served.join().unwrap();
    let version = control(cells::make_version(daemon, path.clone(), None)).unwrap();
    control(cells::sync(daemon, path.clone())).unwrap();
    daemon.configure_disks(&[root.join("disk")]).unwrap();
    let bucket = crate::storage::daemon_bucket_on(daemon).unwrap();
    let (reached, waiting) = mpsc::channel();
    let (release, released) = mpsc::channel();
    let released = Mutex::new(released);
    fail::cfg_callback("version::record", move || {
        let _ = reached.send(());
        // Held until released, or until the test fails and drops its sender.
        tokio::task::block_in_place(|| {
            let _ = released.lock().unwrap().recv();
        });
    })
    .unwrap();
    let disk = daemon.disk_pool().unwrap().pick_disk().unwrap();
    let (child, child_path) =
        control(cells::fork_local(daemon, (cell, version, None), (&disk, 0), (None, 0))).unwrap();
    waiting.recv_timeout(Duration::from_secs(10)).unwrap();
    // Told made: its making kept in its directory, durably, before ForkCell answered.
    let making = child_path.join(local_cell::making_record::MAKING);
    let record = local_cell::making_record::MakingRecord::decode(&std::fs::read(&making).unwrap())
        .expect("the fork's making record");
    assert_eq!(record.cell, child);
    assert_eq!(record.fork.as_ref().map(|fork| fork.version), Some(version));
    // The parent claimed by a taker that dies before its first state: mid-take for good.
    let found = control(bucket_cell::head::read(&*bucket, cell)).unwrap();
    let token = found.head().unwrap().unwrap().token;
    let taking = bucket_cell::head::Taking {
        holder: 0x1852_2dead,
        token,
        kind: None,
        keys: None,
        for_promotion: false,
        wal: None,
        force_drop_wal: false,
        require_wal: None,
        level: None,
        ordered_recovery_epochs: Vec::new(),
        require_ordered_lineage: false,
    };
    control(bucket_cell::head::take(&*bucket, cell, found, &taking)).unwrap();
    assert!(control(bucket_cell::head::get(&*bucket, cell)).unwrap().unwrap().mid_take());
    fail::remove("version::record");
    release.send(()).unwrap();
    // Its head made, being made: its protocol waits the parent's take out from here.
    let head_of = || control(bucket_cell::head::get(&*bucket, child)).unwrap();
    let until = Instant::now() + Duration::from_secs(60);
    while !head_of().is_some_and(|head| !head.deleted() && head.forking().is_some()) {
        assert!(Instant::now() < until, "the fork's head was never made, being made");
        std::thread::sleep(Duration::from_millis(100));
    }
    assert_eq!(daemon.host.local().pending_makings(), 1, "the fork's making waits as it drains");
    let began = Instant::now();
    let drained = daemon.block_on(crate::drain::drain_daemon(daemon, Duration::from_secs(60)));
    let took = began.elapsed();
    assert_eq!(drained, Ok(()), "the drain left work behind");
    assert!(took < AUDITED, "the drain took {took:?}, waiting out a take mid-way");
    // Left to the next boot: its record kept, its head being made still, given up by none.
    assert!(making.exists(), "the drain removed the making it left to the next boot");
    assert!(
        head_of().is_some_and(|head| !head.deleted() && head.forking().is_some()),
        "a fork told made, its making left to the next boot, was given up: {:?}",
        head_of()
    );
}

/// Board 18522: a local fork whose making can't be kept in its directory (its making record's
/// write failing) is never told made: ForkCell fails, and no cell directory of it is left, made,
/// for a boot to find with no making to resume.
#[test]
fn a_local_fork_whose_making_is_not_kept_is_not_made() {
    use crate::cells;
    host();
    let daemon = crate::Daemon::process();
    let dir = tempfile::tempdir().unwrap();
    let root = host_fs::canonicalize(dir.path()).unwrap();
    let path = root.join("base");
    let (client, served) = connect(&path, 1 << 24);
    let cell = cladefs_core::CellId { tenant: 0, id: client.cell() };
    write(&client, ExtentId { cell: cell.id, sequence: 1 }, 0, &pattern(88, BLOCK)).unwrap();
    client.commit(None).unwrap();
    drop(client);
    served.join().unwrap();
    let version = control(cells::make_version(daemon, path.clone(), None)).unwrap();
    control(cells::sync(daemon, path)).unwrap();
    let disks = root.join("disk");
    daemon.configure_disks(std::slice::from_ref(&disks)).unwrap();
    fail::cfg("making_record::write", "return").unwrap();
    let disk = daemon.disk_pool().unwrap().pick_disk().unwrap();
    let forked = control(cells::fork_local(daemon, (cell, version, None), (&disk, 0), (None, 0)));
    fail::remove("making_record::write");
    assert!(forked.is_err(), "a fork whose making was not kept was told made: {forked:?}");
    let made: Vec<_> = walkdir(&disks)
        .into_iter()
        .filter(|found| found.file_name().is_some_and(|name| name == "store"))
        .collect();
    assert!(made.is_empty(), "a fork never told made left cells behind: {made:?}");
}

/// Every file under `dir`, at any depth.
fn walkdir(dir: &std::path::Path) -> Vec<std::path::PathBuf> {
    let mut found = Vec::new();
    // None made yet: no directory, and nothing under it.
    let Ok(entries) = std::fs::read_dir(dir) else { return found };
    for entry in entries.map(Result::unwrap) {
        let path = entry.path();
        match path.is_dir() {
            true => found.extend(walkdir(&path)),
            false => found.push(path),
        }
    }
    found
}

/// Board 18482 (nightly `nightly-rewindvm-bjq4`, recording `6fb1e0d806ca5103`): an ephemeral
/// `ForkCell` whose parent another host leaves mid-take once the fork's reference landed waits that
/// take out (`states::trusted_waiting`, ~11 s) and holds the drain, which waits for the control
/// API's calls, that long: the nightly's host-b, its peer's taker crashed, missed the cluster
/// audit's 3 s to exit on SIGTERM. Draining, the daemon's buckets hear it stops: the wait gives up
/// with the refusal its waits give once spent, the fork refused, the drain done within that bound.
#[test]
fn drain_ends_a_forks_wait_for_its_parents_take_mid_way() {
    use crate::cells;
    use crate::control::proto::ForkCellRequest;
    use std::sync::{Mutex, mpsc};
    use std::time::{Duration, Instant};
    /// What the RewindVM cluster audit gives a daemon to exit on SIGTERM
    /// (`cladefs-cluster-audit`'s `--check-drain-ms`, `DEFAULT_CLUSTER_DRAIN_MS`).
    const AUDITED: Duration = Duration::from_secs(3);
    host();
    let daemon = crate::Daemon::process();
    let dir = tempfile::tempdir().unwrap();
    let root = host_fs::canonicalize(dir.path()).unwrap();
    let path = root.join("base");
    let (client, served) = connect(&path, 1 << 24);
    let cell = cladefs_core::CellId { tenant: 0, id: client.cell() };
    write(&client, ExtentId { cell: cell.id, sequence: 1 }, 0, &pattern(86, BLOCK)).unwrap();
    client.commit(None).unwrap();
    drop(client);
    served.join().unwrap();
    let version = control(cells::make_version(daemon, path.clone(), None)).unwrap();
    control(cells::sync(daemon, path)).unwrap();
    daemon.configure_disks(&[root.join("disk")]).unwrap();
    control(cladefs_core::ephemeral_host::open_on(&daemon.host, &root.join("ephemeral"))).unwrap();
    let bucket = crate::storage::daemon_bucket_on(daemon).unwrap();
    let socket = root.join("control.sock");
    let tenants = root.join("tenants");
    std::fs::create_dir(&tenants).unwrap();
    let listener = UnixListener::bind(&socket).unwrap();
    let serving = std::sync::Arc::clone(daemon);
    std::thread::spawn(move || {
        // Ends with the drain, which shuts its listener.
        let _ = crate::control::serve_control_on(&serving, listener, tenants);
    });
    let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
    let mut caller = runtime.block_on(async {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if let Ok(caller) = crate::control::connect(&socket).await {
                return caller;
            }
            assert!(Instant::now() < deadline, "the control socket never answered");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    });
    let (reached, waiting) = mpsc::channel();
    let (release, released) = mpsc::channel();
    let released = Mutex::new(released);
    // Held, the fork's reference landed, until the parent is mid-take: as on the nightly's host-b,
    // where the peer's take began after the fork read its version, and the peer crashed in it.
    fail::cfg_callback("ephemeral::referred", move || {
        let _ = reached.send(());
        // Held until released, or until the test fails and drops its sender: never a deadline of
        // its own, which a slow host would turn into a panic inside the fork.
        tokio::task::block_in_place(|| {
            let _ = released.lock().unwrap().recv();
        });
    })
    .unwrap();
    let forking = runtime.spawn(async move {
        caller
            .fork_cell(ForkCellRequest {
                version,
                tenant: cell.tenant,
                cell: cell.id,
                persistent: Some(false),
                ..Default::default()
            })
            .await
    });
    // Reached, or the fork answered first, which the test says.
    let until = Instant::now() + Duration::from_secs(30);
    while waiting.recv_timeout(Duration::from_millis(50)).is_err() {
        if forking.is_finished() {
            panic!(
                "the fork answered before its reference landed: {:?}",
                runtime.block_on(forking)
            );
        }
        assert!(Instant::now() < until, "the fork never reached its reference's landing");
    }
    // The parent claimed by a taker that dies before its first state: mid-take for good.
    let found = control(bucket_cell::head::read(&*bucket, cell)).unwrap();
    let token = found.head().unwrap().unwrap().token;
    let taking = bucket_cell::head::Taking {
        holder: 0x1848_2dead,
        token,
        kind: None,
        keys: None,
        for_promotion: false,
        wal: None,
        force_drop_wal: false,
        require_wal: None,
        level: None,
        ordered_recovery_epochs: Vec::new(),
        require_ordered_lineage: false,
    };
    control(bucket_cell::head::take(&*bucket, cell, found, &taking)).unwrap();
    let parent = control(bucket_cell::head::get(&*bucket, cell)).unwrap().unwrap();
    assert!(parent.mid_take(), "the parent is left mid-take");
    fail::remove("ephemeral::referred");
    release.send(()).unwrap();
    assert_eq!(daemon.calls_work.count(), 1, "the fork's call is in flight as the drain begins");
    let began = Instant::now();
    let drained = daemon.block_on(crate::drain::drain_daemon(daemon, Duration::from_secs(60)));
    let took = began.elapsed();
    assert_eq!(drained, Ok(()), "the drain left work behind");
    assert!(
        took < AUDITED,
        "the drain took {took:?}, waiting out a take mid-way that no work of this host's ends"
    );
    // Refused, its parent never read trusted: answered so, or its answer lost to the control
    // server's shutdown. Never a fork made of a parent whose take it could not wait out.
    let answered = runtime.block_on(forking).expect("the fork's caller ended");
    if let Ok(made) = answered {
        panic!("a fork was made of a parent mid-take: {:?}", made.into_inner());
    }
}

/// Board 17483: what the control API asks of a cell held for a process it is served to, the
/// memory cell a VM's memory backend serves, waits for its server to let it go once that process
/// is gone, as for a connection whose VM process hung up, rather than being refused `EBUSY` for a
/// writer whose VM process the daemon has yet to see gone: the nightly's live migrations deleted
/// the source's memory cell right after killing its VM process, and were refused, on three nights.
#[test]
fn a_cell_served_to_a_process_gone_is_waited_for() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;
    struct Process(Arc<AtomicBool>);
    impl crate::embedded::ServedTo for Process {
        fn gone(&self) -> bool {
            self.0.load(Ordering::SeqCst)
        }
    }
    host();
    let daemon = crate::Daemon::process();
    let dir = tempfile::tempdir().unwrap();
    let root = host_fs::canonicalize(dir.path()).unwrap();
    let path = root.join("memory");
    let (client, served) = connect(&path, 1 << 24);
    drop(client);
    served.join().unwrap();
    let arena = default_tenant().unwrap().memory_arena().clone();
    let embedded = control(crate::embedded::embed_at(daemon, &path, arena)).unwrap();
    let gone = Arc::new(AtomicBool::new(false));
    embedded.serve_to(Arc::new(Process(gone.clone())));
    // Its process there: refused at once, as a VM process's live connection's cell is.
    assert_eq!(control(crate::cells::delete(daemon, path.clone())), Err(Errno::EBUSY));
    // Its process gone, its server yet to see so: waited for, ...
    gone.store(true, Ordering::SeqCst);
    let deleting = std::thread::spawn({
        let path = path.clone();
        move || control(crate::cells::delete(daemon, path))
    });
    let key = crate::cells::cell_dir_key(&path);
    let until = std::time::Instant::now() + Duration::from_secs(10);
    while !daemon.table.is_waited_for(&key) {
        assert!(!deleting.is_finished(), "{:?}", deleting.join());
        assert!(std::time::Instant::now() < until, "the delete never waited for the cell");
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(!deleting.is_finished(), "{:?}", deleting.join());
    // ... and deleted once its server lets it go.
    drop(embedded);
    deleting.join().unwrap().unwrap();
    assert!(!host_fs::exists(&path).unwrap());
}

/// Board 18707: once a VM process disconnects and is gone, queued read-only requests (`READ`,
/// `FAULT`, `MAP`, ...) sitting in the connection's backlog must be dropped instead of being
/// served into a closed socket while `SyncCell` and `StatCell` wait for teardown, whereas
/// already-received mutating requests (`WRITE` + `COMMIT`) are still preserved.
#[test]
fn dead_vm_drops_queued_reads_before_sync_and_stat() {
    use crate::wire::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Condvar, Mutex};
    use std::time::Duration;

    host();
    let dir = isolated_test_dir();
    let root = host_fs::canonicalize(dir.path()).unwrap();
    let socket = serve_tenant_at(&root, 1);
    let path = root.join("1").join("store");
    let mut vm = HandVm::open(&socket, &path);
    let extent = vm.write_an_extent(BLOCK as u64);
    let daemon = crate::Daemon::process();
    // Create a snapshot version so we can pipeline a `FORK_DROP` behind the blocked reads and
    // verify end-to-end that it still runs after `peer_gone` instead of leaking the version
    // (review 1511 #6408, review 1513 #6420).
    let (fork_msg, _) = vm.call_flagged(FORK, FORK_QUIESCENT, &(), &[], false);
    let version = crate::codec::Forked::decode(&fork_msg.header).unwrap().version;
    assert!(
        control(crate::cells::versions(daemon, path.clone()))
            .unwrap()
            .iter()
            .any(|v| v.id == version),
        "created version {version} should be listed before FORK_DROP"
    );

    // Block all `WORKERS` (8) worker slots inside `cladefsd::read` so the remaining 24 pipelined
    // `READ` requests queue in `Connection::requests.waiting`, plus one trailing `WRITE` + `COMMIT`
    // to verify mutating requests are still preserved on teardown.
    const INITIAL_BLOCKED: usize = 8;
    const EXTRA_QUEUED_READS: usize = 24;
    let entered = Arc::new(AtomicUsize::new(0));
    let gate = Arc::new((Mutex::new(false), Condvar::new()));
    let entered_cb = entered.clone();
    let gate_cb = gate.clone();
    fail::cfg_callback("cladefsd::read", move || {
        let prev = entered_cb.fetch_add(1, Ordering::AcqRel);
        if prev < INITIAL_BLOCKED {
            let (lock, cv) = &*gate_cb;
            let mut open = lock.lock().unwrap();
            while !*open {
                open = cv.wait(open).unwrap();
            }
        }
    })
    .unwrap();
    struct ResetFailpoint;
    impl Drop for ResetFailpoint {
        fn drop(&mut self) {
            fail::remove("cladefsd::read");
        }
    }
    let _reset = ResetFailpoint;

    for _ in 0..(INITIAL_BLOCKED + EXTRA_QUEUED_READS) {
        let header = Header::new(READ, vm.next).with_body(&ReadBody {
            cell: extent.cell,
            sequence: extent.sequence,
            offset: 0,
            len: BLOCK as u64,
            transfer_at: 0,
        });
        vm.next += 1;
        vm.sender.send(header, &[], &[]).unwrap();
    }
    // Pipelined mutating write+commit (atomic via `WRITE_COMMIT`, avoiding a worker-order race
    // between separate concurrent `WRITE` and `COMMIT` requests) and `FORK_DROP` behind the read
    // backlog: both must still run after `peer_gone`.
    let write_seq = extent.sequence + 1;
    let write_data = pattern(42, BLOCK);
    let write_hdr = Header::new(WRITE, vm.next).with_flags(WRITE_COMMIT).with_body(&WriteBody {
        cell: extent.cell,
        sequence: write_seq,
        data_len: BLOCK as u64,
        ..Default::default()
    });
    vm.next += 1;
    vm.sender.send(write_hdr, &write_data, &[]).unwrap();
    let drop_hdr =
        Header::new(FORK, vm.next).with_flags(FORK_DROP).with_body(&DropVersionBody { version });
    vm.next += 1;
    vm.sender.send(drop_hdr, &[], &[]).unwrap();

    // Wait until all 8 workers are parked inside `cladefsd::read` and all remaining pipelined
    // requests (24 reads + WRITE_COMMIT + FORK_DROP) are queued in `requests.waiting`, then
    // kill the VM.
    let key = crate::cells::cell_dir_key(&path);
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while entered.load(Ordering::Acquire) < INITIAL_BLOCKED
        || daemon
            .table
            .writer(&key)
            .and_then(|w| w.connection())
            .is_none_or(|c| c.waiting_len() < EXTRA_QUEUED_READS + 2)
    {
        assert!(std::time::Instant::now() < deadline, "workers/backlog never reached target state");
        std::thread::sleep(Duration::from_millis(5));
    }
    drop(vm);

    // Wait deterministically until `run_connection` observes `peer.gone()` and prunes the dead
    // VM's queued read backlog (leaving only mutating requests), then unblock the 8 in-flight
    // reads and immediately call `SyncCell` + `StatCell`.
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while daemon
        .table
        .writer(&key)
        .and_then(|w| w.connection())
        .is_some_and(|c| !c.is_dead_vm_pruned())
    {
        assert!(std::time::Instant::now() < deadline, "connection never pruned dead-VM backlog");
        std::thread::sleep(Duration::from_millis(5));
    }
    {
        let (lock, cv) = &*gate;
        *lock.lock().unwrap() = true;
        cv.notify_all();
    }

    control(crate::cells::sync(daemon, path.clone())).unwrap();
    let _ = control(crate::cells::stat(daemon, path.clone())).unwrap();

    let total_reads = entered.load(Ordering::Acquire);
    assert_eq!(
        total_reads,
        INITIAL_BLOCKED,
        "dead VM connection served {} queued reads after peer exited (total {total_reads})",
        total_reads.saturating_sub(INITIAL_BLOCKED)
    );

    // Confirm the pipelined FORK_DROP ran after `peer_gone` and dropped the version.
    assert!(
        control(crate::cells::versions(daemon, path.clone()))
            .unwrap()
            .iter()
            .all(|v| v.id != version),
        "pipelined FORK_DROP leaked version {version} after VM exit"
    );

    // Confirm the pipelined WRITE + COMMIT still survived teardown and a fresh VM can reopen it.
    let reopened =
        CellClient::over(UnixStream::connect(&socket).unwrap(), &path, Opening::Existing).unwrap();
    let got =
        read(&reopened, ExtentId { cell: extent.cell, sequence: write_seq }, 0, BLOCK).unwrap();
    assert_eq!(got, write_data);
    drop(reopened);
}

#[cfg(all(target_os = "linux", not(madsim)))]
mod guest_exports;
