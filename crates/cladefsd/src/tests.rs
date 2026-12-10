// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

use crate::client::{CellClient, Opening};
use crate::server::{default_tenant, serve, serve_connection};
use bucket_cell::cell::Kind;
use cladefs_core::pages::page_size;
use cladefs_core::{
    Commit, Errno, ExtentId, OpenCell, VolatileSlice, VolatileSliceMut, WriteBarriers,
};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
#[cfg(target_os = "linux")]
use std::ptr::NonNull;
use std::thread::JoinHandle;

const BLOCK: usize = OpenCell::BLOCK_SIZE as usize;

/// The ID of the cell at `path`, as its description names it (TASK-364): what a VM process's
/// cell, which names its ID alone, is in the bucket.
fn cell_at(path: &std::path::Path) -> cladefs_core::CellId {
    host_fs::may_block(|| local_cell::host_cell(path).unwrap())
}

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

/// The file and offset this process maps the page at `addr` from, as /proc/self/maps has them:
/// the device and inode, and the offset.
#[cfg(target_os = "linux")]
fn mapped_from(addr: usize) -> (String, u64) {
    let maps = std::fs::read_to_string("/proc/self/maps").unwrap();
    for line in maps.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        let (start, end) = fields[0].split_once('-').unwrap();
        let (start, end) =
            (usize::from_str_radix(start, 16).unwrap(), usize::from_str_radix(end, 16).unwrap());
        if (start..end).contains(&addr) {
            let offset = u64::from_str_radix(fields[2], 16).unwrap();
            return (format!("{} {}", fields[3], fields[4]), offset + (addr - start) as u64);
        }
    }
    panic!("{addr:#x} isn't mapped");
}

/// How /proc/self/maps names anonymous memory's file: none.
#[cfg(target_os = "linux")]
const ANONYMOUS: &str = "00:00 0";

/// The protection this process maps the page at `addr` with, as /proc/self/maps has it: "r-xp".
#[cfg(target_os = "linux")]
fn protection_of(addr: usize) -> String {
    let maps = std::fs::read_to_string("/proc/self/maps").unwrap();
    for line in maps.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        let (start, end) = fields[0].split_once('-').unwrap();
        let (start, end) =
            (usize::from_str_radix(start, 16).unwrap(), usize::from_str_radix(end, 16).unwrap());
        if (start..end).contains(&addr) {
            return fields[1].to_owned();
        }
    }
    panic!("{addr:#x} isn't mapped");
}

/// cladefs TASK-79.8: a window whose connection goes maps none of the daemon's pages from then on,
/// which the daemon frees for other VMs' extents, nor anything the guest can reach, until another
/// connection's window takes its memory over: a device reset and activated again, failing before
/// its new window was made, once left its guest the pages of other VMs.
#[test]
#[cfg(target_os = "linux")]
fn windows_let_go_of_the_daemons_pages_as_their_connection_goes() {
    host();
    let ps = page_size() as usize;
    let dir = tempfile::tempdir().unwrap();
    let (client, served) = connect(&dir.path().join("store"), 1 << 24);
    let memory = memory(2);
    // SAFETY: The memory is the test's, and outlives the cell.
    unsafe { client.create_dax_window_in_host_memory(memory, 2 * ps as u64, None, 1) }.unwrap();
    let base = memory.as_ptr() as usize;
    let extent = ExtentId { cell: client.cell(), sequence: 1 };
    write(&client, extent, 0, &pattern(4, ps)).unwrap();
    client.commit(None).unwrap();
    client.map(extent, 0, ps as u64, 0).unwrap();
    // SAFETY: The window's memory, whose faults the cell serves.
    let page = unsafe { std::slice::from_raw_parts(memory.as_ptr(), ps) };
    assert!(*page == pattern(4, ps)[..], "the window maps other data");
    assert_ne!(mapped_from(base).0, ANONYMOUS, "the window maps no file");

    drop(client);
    served.join().unwrap();
    for addr in [base, base + ps] {
        assert_eq!(
            (mapped_from(addr).0, protection_of(addr)),
            (ANONYMOUS.to_owned(), "---p".to_owned()),
            "{:#x} of the window",
            addr - base
        );
    }
    // SAFETY: Unmaps the memory, which nothing uses any more.
    assert_eq!(unsafe { libc::munmap(memory.as_ptr().cast(), 2 * ps) }, 0);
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

/// Resizes the cell at `path`, as the control API does (`ResizeCell`).
fn resize(path: &Path, capacity: u64) -> Result<(), Errno> {
    control(crate::cells::resize(crate::Daemon::process(), path.to_owned(), capacity))
}

/// Forks the cell at `from` to a new cell at `to`, as the control API does (`ForkCell`), and
/// returns the cell.
fn fork_cell(from: &Path, to: &Path) -> Result<cladefs_core::CellId, cladefs_core::Error> {
    let forked =
        control(crate::cells::fork(crate::Daemon::process(), from.to_owned(), to.to_owned(), None));
    forked.map_err(|err| cladefs_core::Error::from(err.errno))
}

/// Deletes the cell at `path`, as the control API does (`DeleteCell`).
fn delete_cell(path: &Path) -> Result<(), cladefs_core::Error> {
    Ok(control(crate::cells::delete(crate::Daemon::process(), path.to_owned()))?)
}

/// Reads and writes move their data through the connection's transfer area, not the socket
/// (TASK-26.18.6): those that fit a slot, while one is free; others go through the socket.
#[test]
fn reads_and_writes_go_through_the_transfer_area() {
    use crate::client::TRANSFER_SLOT;
    host();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("store");
    let (client, served) = connect(&path, 1 << 24);
    let extent = |sequence| ExtentId { cell: client.cell(), sequence };
    write(&client, extent(1), 0, &pattern(1, 2 * BLOCK)).unwrap();
    assert_eq!(
        read(&client, extent(1), BLOCK as u64, BLOCK),
        Ok(pattern(1, 2 * BLOCK)[BLOCK..].to_vec())
    );
    assert_eq!(client.transfers(), 2);

    // A slot's worth, and more than a slot's.
    write(&client, extent(2), 0, &pattern(2, TRANSFER_SLOT)).unwrap();
    write(&client, extent(3), 0, &pattern(3, 2 * TRANSFER_SLOT)).unwrap();
    assert_eq!(client.transfers(), 3);
    assert_eq!(read(&client, extent(3), 0, 2 * TRANSFER_SLOT), Ok(pattern(3, 2 * TRANSFER_SLOT)));
    assert_eq!(read(&client, extent(2), 0, TRANSFER_SLOT), Ok(pattern(2, TRANSFER_SLOT)));
    assert_eq!(client.transfers(), 4);

    // No slot free: through the socket.
    let taken = client.take_transfer_slots();
    let used = client.transfers();
    write(&client, extent(4), 0, &pattern(4, BLOCK)).unwrap();
    assert_eq!(read(&client, extent(4), 0, BLOCK), Ok(pattern(4, BLOCK)));
    assert_eq!(client.transfers(), used);
    drop(taken);
    assert_eq!(read(&client, extent(4), 0, BLOCK), Ok(pattern(4, BLOCK)));
    assert_eq!(client.transfers(), used + 1);
    drop(client);
    served.join().unwrap();
}

/// A read dropped while the daemon serves it keeps its transfer slot until the daemon answers it,
/// as until then the daemon may write the slot: given back as the read was dropped, the next read
/// or write took it, and the daemon wrote the dropped read's bytes over that one's (TASK-444.15).
/// So a write's, which the daemon may read until it answers.
#[test]
fn a_dropped_read_keeps_its_transfer_slot_until_answered() {
    use crate::client::TRANSFER_SLOTS;
    use std::sync::{Mutex, mpsc};
    host();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("store");
    let (client, served) = connect(&path, 1 << 24);
    let extent = ExtentId { cell: client.cell(), sequence: 1 };
    write(&client, extent, 0, &pattern(1, BLOCK)).unwrap();

    // The daemon holds the read, saying it has it, until let go: at its failpoint, named as the
    // daemon names it, as the test waits for it.
    let point = crate::server::failpoint(crate::wire::READ).unwrap();
    let (has, had) = mpsc::channel();
    let (go, gone) = mpsc::channel::<()>();
    let gone = Mutex::new(gone);
    fail::cfg_callback(point, move || {
        has.send(()).unwrap();
        gone.lock().unwrap().recv().unwrap();
    })
    .unwrap();
    let mut data = vec![0; BLOCK];
    {
        let mut buffers = [VolatileSliceMut::from(&mut data[..])];
        let mut reading = std::pin::pin!(client.read_async(extent, 0, &mut buffers));
        let mut context = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(reading.as_mut().poll(&mut context).is_pending());
        had.recv().unwrap();
    }
    assert_eq!(client.take_transfer_slots().len(), TRANSFER_SLOTS - 1);

    // Answered, its slot comes back: as the reply comes, on the client's receiving thread.
    fail::remove(point);
    go.send(()).unwrap();
    while client.take_transfer_slots().len() < TRANSFER_SLOTS {
        std::thread::yield_now();
    }
    assert_eq!(read(&client, extent, 0, BLOCK), Ok(pattern(1, BLOCK)));
    drop(client);
    served.join().unwrap();
}

/// The daemon refuses a transfer area it could fault on, one not sealed against shrinking, one
/// with unwritten holes, and ranges past the end of the one it has.
#[test]
#[cfg(target_os = "linux")]
fn transfer_areas_are_checked() {
    use crate::wire::{
        Header, READ, READ_TRANSFER, ReadBody, TRANSFER, TransferBody, WRITE, WRITE_TRANSFER,
        WriteBody,
    };
    use std::os::fd::AsFd;
    host();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("store");
    let (client, served) = connect(&path, 1 << 24);
    assert_eq!(client.transfers(), 0, "transfer area must be registered lazily");
    // SAFETY: The name is a C string.
    let fd = unsafe { libc::memfd_create(c"unsealed".as_ptr(), libc::MFD_CLOEXEC) };
    assert!(fd >= 0);
    // SAFETY: Just created, and owned here.
    let file = std::fs::File::from(unsafe {
        <std::os::fd::OwnedFd as std::os::fd::FromRawFd>::from_raw_fd(fd)
    });
    file.set_len(1 << 20).unwrap();
    let unsealed = Header::new(TRANSFER, 0).with_body(&TransferBody { len: 1 << 20 });
    assert_eq!(client.call(unsealed, &[], &[file.as_fd()]).err(), Some(Errno::EINVAL));

    // A sealed memfd whose pages were never written is refused up front (TASK-547, board 11707).
    // SAFETY: As above.
    let fd = unsafe {
        libc::memfd_create(c"sealed".as_ptr(), libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING)
    };
    assert!(fd >= 0);
    // SAFETY: As above.
    let sealed = std::fs::File::from(unsafe {
        <std::os::fd::OwnedFd as std::os::fd::FromRawFd>::from_raw_fd(fd)
    });
    sealed.set_len(1 << 20).unwrap();
    // SAFETY: Seals memory this test made.
    let seal = unsafe {
        libc::fcntl(
            std::os::fd::AsRawFd::as_raw_fd(&sealed),
            libc::F_ADD_SEALS,
            libc::F_SEAL_SHRINK,
        )
    };
    assert_eq!(seal, 0);
    // Non-page-aligned transfer area lengths are refused (board 7411).
    let unaligned = Header::new(TRANSFER, 0)
        .with_body(&TransferBody { len: cladefs_core::pages::page_size() + 1 });
    assert_eq!(client.call(unaligned, &[], &[sealed.as_fd()]).err(), Some(Errno::EINVAL));
    let sparse = Header::new(TRANSFER, 0).with_body(&TransferBody { len: 1 << 20 });
    assert_eq!(client.call(sparse, &[], &[sealed.as_fd()]).err(), Some(Errno::EINVAL));

    // The first small write lazily registers the cell's own transfer area; a second `TRANSFER`
    // is then refused with `EEXIST`.
    let extent = ExtentId { cell: client.cell(), sequence: 1 };
    write(&client, extent, 0, &pattern(1, BLOCK)).unwrap();
    assert_eq!(client.transfers(), 1);
    // SAFETY: Populated, sealed memfd to test duplicate registration.
    let fd2 = unsafe {
        libc::memfd_create(c"sealed2".as_ptr(), libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING)
    };
    assert!(fd2 >= 0);
    // SAFETY: Just created, and owned here.
    let mut sealed2 = std::fs::File::from(unsafe {
        <std::os::fd::OwnedFd as std::os::fd::FromRawFd>::from_raw_fd(fd2)
    });
    std::io::Write::write_all(&mut sealed2, &vec![0u8; 1 << 20]).unwrap();
    // SAFETY: Seals memory this test made.
    let seal2 = unsafe {
        libc::fcntl(
            std::os::fd::AsRawFd::as_raw_fd(&sealed2),
            libc::F_ADD_SEALS,
            libc::F_SEAL_SHRINK,
        )
    };
    assert_eq!(seal2, 0);
    let again = Header::new(TRANSFER, 0).with_body(&TransferBody { len: 1 << 20 });
    assert_eq!(client.call(again, &[], &[sealed2.as_fd()]).err(), Some(Errno::EEXIST));
    let extent = [client.cell(), 1];
    let area = 8 * crate::client::TRANSFER_SLOT as u64;
    let past = Header::new(READ, 0)
        .with_body(&ReadBody {
            cell: extent[0],
            sequence: extent[1],
            offset: 0,
            len: BLOCK as u64,
            transfer_at: area - BLOCK as u64 + 1,
        })
        .with_flags(READ_TRANSFER);
    assert_eq!(client.call(past, &[], &[]).err(), Some(Errno::EINVAL));
    let wrapping = Header::new(WRITE, 0)
        .with_body(&WriteBody {
            cell: extent[0],
            sequence: extent[1],
            offset: 0,
            transfer_at: u64::MAX,
            data_len: 2,
        })
        .with_flags(WRITE_TRANSFER);
    assert_eq!(client.call(wrapping, &[], &[]).err(), Some(Errno::EINVAL));
    drop(client);
    served.join().unwrap();
}

/// cladefs: a future spawned on replies sends its request on the thread spawning it, and goes on,
/// as the reply comes, on the thread receiving it, which no other thread then waits for (TASK-41);
/// its next request too. The thread receiving replies is held, in the cell's capacity callback,
/// until the future waits for its reply: otherwise the reply may come while the spawning thread
/// still runs it, which then goes on with it.
#[test]
fn futures_go_on_where_their_replies_arrive() {
    host();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("store");
    let (client, served) = connect(&path, 1 << 20);
    let (holding, held) = std::sync::mpsc::channel();
    let (release, released) = std::sync::mpsc::channel::<()>();
    let released = std::sync::Mutex::new(released);
    client.on_capacity(move |_, _| {
        holding.send(()).unwrap();
        released.lock().unwrap().recv().unwrap();
    });
    resize(&path, 4 << 20).unwrap();
    held.recv().unwrap();

    let client = std::sync::Arc::new(client);
    let extent = ExtentId { cell: client.cell(), sequence: 1 };
    let (done, finished) = std::sync::mpsc::channel();
    let serving = client.clone();
    crate::spawn_on_replies(async move {
        let data = pattern(7, BLOCK);
        let committed = WriteBarriers { after: Some(Commit::Ordered), ..Default::default() };
        let wrote = serving
            .write_with_barriers_async(extent, 0, &[VolatileSlice::from(&data[..])], committed)
            .await;
        let after_write = std::thread::current();
        let mut read = vec![0; BLOCK];
        let mut into = [VolatileSliceMut::from(&mut read[..])];
        let read_result = serving.read_async(extent, 0, &mut into).await;
        let after_read = std::thread::current();
        done.send((wrote, read_result, read == data, after_write, after_read)).unwrap();
    });
    release.send(()).unwrap();
    let (wrote, read, same, after_write, after_read) = finished.recv().unwrap();
    assert_eq!((wrote, read, same), (Ok(()), Ok(()), true));
    assert_eq!(after_write.name(), Some("cladefsd client"));
    assert_eq!(after_read.id(), after_write.id());
    drop(client);
    served.join().unwrap();
}

/// cladefs: a cell's blocking call on the thread receiving its replies would wait for itself: it
/// fails, as from a callback of the cell's there, rather than panic the VM process (TASK-56),
/// and the cell goes on.
#[test]
fn blocking_calls_where_replies_arrive_fail() {
    host();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("store");
    let (client, served) = connect(&path, 1 << 20);
    let client = std::sync::Arc::new(client);
    let (answer, answered) = std::sync::mpsc::channel();
    let calling = std::sync::Arc::downgrade(&client);
    client.on_capacity(move |_, _| {
        answer.send(calling.upgrade().unwrap().info().map(drop)).unwrap();
    });
    resize(&path, 4 << 20).unwrap();
    assert_eq!(answered.recv().unwrap(), Err(Errno::EIO));
    assert_eq!(client.info().map(drop), Ok(()));
    drop(client);
    served.join().unwrap();
}

/// A byte of a pipe's read into the page at `addr`, as the kernel writes it, faulting for writing
/// as KVM does for a vCPU: `Err` with the errno it failed with.
#[cfg(target_os = "linux")]
fn kernel_write(addr: usize) -> Result<(), i32> {
    let mut pipe = [0; 2];
    // SAFETY: Makes a pipe, writes a byte to it, and reads one into `addr`, closing it after.
    unsafe {
        assert_eq!(libc::pipe(pipe.as_mut_ptr()), 0);
        assert_eq!(libc::write(pipe[1], [0x77u8].as_ptr().cast(), 1), 1);
        let read = libc::read(pipe[0], addr as *mut libc::c_void, 1);
        let errno = std::io::Error::last_os_error().raw_os_error().unwrap();
        libc::close(pipe[0]);
        libc::close(pipe[1]);
        if read == 1 { Ok(()) } else { Err(errno) }
    }
}

/// cladefs TASK-164.1 (backlog doc-13): a window that copies on write, in the VM process, maps
/// sealed extents and zeros alone (a `MAP` of an open extent `EPERM`). The
/// guest's write to a sealed extent's page makes the page private, the tenant's memory mapped in
/// its place, the extent as the cell's reads have it and another mapping of it; to zeros, a page
/// of zeros. Past the window's private pages a write is refused (`EFAULT`, as `KVM_RUN` fails,
/// which stops the VM); an `UNMAP` frees a private page, and `PRIVATE` makes pages private at once,
/// within the bound (`ENOMEM` past it, `EINVAL` where nothing is mapped). A snapshot's fork is
/// refused while the window has private pages (`EBUSY`).
#[test]
#[cfg(target_os = "linux")]
fn windows_copy_on_write_in_the_vm_process() {
    host();
    let ps = page_size() as usize;
    let dir = tempfile::tempdir().unwrap();
    let (client, served) = connect(&dir.path().join("store"), 1 << 24);
    let memory = memory(4);
    // SAFETY: The memory is the test's, and outlives the cell.
    unsafe { client.create_dax_window_in_host_memory(memory, 4 * ps as u64, None, 2) }.unwrap();
    assert!(client.copies_on_write());
    cladefs_core::guest_thread_started();
    let base = memory.as_ptr() as usize;
    let (sealed, open) = (
        ExtentId { cell: client.cell(), sequence: 1 },
        ExtentId { cell: client.cell(), sequence: 2 },
    );
    write(&client, sealed, 0, &pattern(3, ps)).unwrap();
    client.commit(None).unwrap();
    write(&client, open, 0, &pattern(4, ps)).unwrap();
    assert_eq!(client.map(open, 0, ps as u64, 0), Err(Errno::EPERM));
    client.commit(None).unwrap();
    client.map(sealed, 0, ps as u64, 0).unwrap();
    client.map(sealed, 0, ps as u64, ps as u64).unwrap();
    futures::executor::block_on(client.map_zeros_async(2 * ps as u64, ps as u64)).unwrap();
    // The window's bytes from `at` to `end`, as the guest reads them.
    let window = |at: usize, end: usize| -> Vec<u8> {
        // SAFETY: The window's memory, whose faults the cell serves.
        (at..end).map(|at| unsafe { memory.as_ptr().add(at).read_volatile() }).collect()
    };
    assert_eq!(window(0, ps), pattern(3, ps), "the sealed extent holds other data");
    // Both read, so that both are mapped, from the one page the extent has in memory.
    assert_eq!(window(ps, 2 * ps), pattern(3, ps), "the sealed extent holds other data");
    assert_eq!(mapped_from(base), mapped_from(base + ps), "the extent's page isn't shared");

    // SAFETY: As above, a write of the guest's.
    unsafe { memory.as_ptr().write_volatile(0xee) };
    assert_ne!(mapped_from(base), mapped_from(base + ps), "the write reached the shared page");
    assert_eq!(window(0, 1), [0xee]);
    assert_eq!(window(1, ps), pattern(3, ps)[1..], "the private page holds other data");
    assert_eq!(window(ps, 2 * ps), pattern(3, ps), "the other mapping changed");
    assert_eq!(read(&client, sealed, 0, ps), Ok(pattern(3, ps)));
    assert_eq!(kernel_write(base + 2 * ps), Ok(()));
    assert_eq!(window(2 * ps, 2 * ps + 1), [0x77]);
    assert_eq!(window(2 * ps + 1, 3 * ps), vec![0; ps - 1], "zeros copied otherwise");

    // Past the window's two private pages.
    assert_eq!(kernel_write(base + ps), Err(libc::EFAULT));
    assert_eq!(window(ps, 2 * ps), pattern(3, ps), "a write refused was made");
    assert_eq!(client.make_version(), Err(Errno::EBUSY));
    client.unmap(0, ps as u64).unwrap();
    assert_eq!(client.make_private(ps as u64, ps as u64), Ok(()));
    assert_eq!(kernel_write(base + ps), Ok(()));
    assert_eq!(client.make_private(3 * ps as u64, ps as u64), Err(Errno::EINVAL));
    client.map(sealed, 0, ps as u64, 3 * ps as u64).unwrap();
    assert_eq!(client.make_private(3 * ps as u64, ps as u64), Err(Errno::ENOMEM));
    client.unmap(0, 4 * ps as u64).unwrap();
    assert_eq!(client.make_version().map(drop), Ok(()));

    drop(client);
    served.join().unwrap();
    // SAFETY: Unmaps the memory, which nothing uses any more.
    assert_eq!(unsafe { libc::munmap(memory.as_ptr().cast(), 4 * ps) }, 0);
}

/// A byte at `addr` written to a pipe, the kernel reading it, faulting for reading as KVM does for
/// a vCPU's load: `Err` with the errno it failed with.
#[cfg(target_os = "linux")]
fn kernel_read(addr: usize) -> Result<(), i32> {
    let mut pipe = [0; 2];
    // SAFETY: Makes a pipe, writes the byte at `addr` to it, and closes it.
    unsafe {
        assert_eq!(libc::pipe(pipe.as_mut_ptr()), 0);
        let written = libc::write(pipe[1], addr as *const libc::c_void, 1);
        let errno = std::io::Error::last_os_error().raw_os_error().unwrap();
        libc::close(pipe[0]);
        libc::close(pipe[1]);
        if written == 1 { Ok(()) } else { Err(errno) }
    }
}

/// cladefs TASK-187: a guest's stray access, a read or a write at a window offset nothing maps
/// (cladefs.dax_stray, fxfs-guest-crash-stray-dax), its page faulted first by KVM's asynchronous
/// page fault's worker, writing, then by the vCPU, stays refused, withheld, however often the vCPU
/// retries it as the VMM does ([`AccessFailures`](crate::AccessFailures)), each retry lifting what
/// the stage restricted for workers' writes; and is given up on, its VM stopped (Firecracker's
/// 159), after a second of failures 25 µs apart, the clock the test's, though the vCPU exits
/// thirteen times between each two, as one taking the guest's interrupts does: vCPU 0 in GCE r621
/// and r622 failed a dozen times, exited, failed again, for as long as the case ran, as an exit
/// ended its run of failures.
#[test]
#[cfg(target_os = "linux")]
fn a_stray_access_stays_refused_and_is_given_up_on() {
    use cladefs_core::{AccessFailures, FailingRun, Failure};
    host();
    let ps = page_size() as usize;
    let dir = tempfile::tempdir().unwrap();
    let (client, served) = connect(&dir.path().join("store"), 1 << 24);
    let memory = memory(4);
    // SAFETY: The memory is the test's, and outlives the cell.
    unsafe { client.create_dax_window_in_host_memory(memory, 4 * ps as u64, None, 2) }.unwrap();
    assert!(client.copies_on_write());
    let base = memory.as_ptr() as usize;
    // KVM's worker, a thread not the guest's, faulting the page in for writing for a vCPU's load.
    let worker = std::thread::spawn(move || kernel_write(base + 2 * ps));
    assert_eq!(worker.join().unwrap(), Err(libc::EFAULT), "the worker's write went through");
    cladefs_core::guest_thread_started();
    let step = std::time::Duration::from_micros(25);
    let accesses: [(&str, fn(usize) -> Result<(), i32>, usize); 2] =
        [("load", kernel_read, base + 2 * ps), ("write", kernel_write, base + 3 * ps + ps / 2)];
    for (what, access, addr) in accesses {
        let mut failures = AccessFailures::default();
        let start = std::time::Instant::now();
        let mut now = start;
        let answer = loop {
            assert_eq!(access(addr), Err(libc::EFAULT), "the stray {what} went through");
            match failures.failed(now) {
                Failure::Retry { ended: None } if now - start < 2 * AccessFailures::PATIENCE => {}
                answer => break answer,
            }
            for _ in 0..13 {
                assert_eq!(failures.ran(|| now), None, "a run ended {:?} in", now - start);
            }
            now += step;
        };
        let (last, failures) = (start + 40_000 * step, 40_001);
        let run = FailingRun { first: start, last, failures, exits: 13 * (failures - 1) };
        assert_eq!(answer, Failure::GiveUp(run), "the stray {what}");
    }
    let told = cladefs_core::describe_windows(Some(base));
    let pages = "0 pages installed, 0 left out, 0 private, 2 withheld, 0 restricted";
    assert!(told.contains(pages), "{told}");

    drop(client);
    served.join().unwrap();
    // SAFETY: Unmaps the memory, which nothing uses any more.
    assert_eq!(unsafe { libc::munmap(memory.as_ptr().cast(), 4 * ps) }, 0);
}

/// cladefs TASK-187: what a forked VM's guest pays for each write to a page not yet here, of a
/// large window that copies on write (GCE r632, pgbench forked at 0.57 of no DAX, its VMMs
/// restricting pages for KVM's workers' writes 2^18 times and more): KVM's worker writes the page
/// in for the vCPU's write, which the stage resolves as a load and restricts to reads, so that the
/// worker's write fails; the vCPU's write then fails, `KVM_RUN` with `EFAULT`, and the VMM retries
/// it once the stage's fault thread has lifted the restriction (`guest_access_failed`); the write,
/// retried, makes the page private. A write failed once, then, or twice where the fault thread was
/// slow to lift: 357 times while the VMM retried at once and a lift walked every page of the
/// window, 140 once a lift walked the pages restricted alone (printed, with the time the writes
/// took).
///
/// The pages are a sealed extent's, not in memory, which the window maps without installing them
/// here, as a forked VM's are: a page here, write-protected, takes a write as the guest's,
/// whoever's (`dax::uffd`'s `writes_to_pages_here_are_stores_whoever_makes_them`). They were zeros
/// once, which the window installs as it maps them: here only past the stage's budget of runs,
/// which the host's `vm.max_map_count` sets. 262,144 on OrbStack left them out; GCE's 1,048,576
/// kept them, and the first worker's write made its page private (GCE r691). A run of failures is
/// by the test's clock, a microsecond a failure: a loaded host may take a run's 10 ms between two.
#[test]
#[cfg(target_os = "linux")]
fn a_guest_write_after_a_workers_write_waits_for_one_lift() {
    use cladefs_core::{AccessFailures, Failure};
    host();
    let ps = page_size() as usize;
    // A 1 GiB window, of which the guest writes `WRITES` pages.
    const PAGES: usize = 1 << 18;
    const WRITES: usize = 1000;
    let dir = tempfile::tempdir().unwrap();
    let (client, served) = connect(&dir.path().join("store"), 1 << 24);
    let memory = memory(PAGES);
    let size = (PAGES * ps) as u64;
    // SAFETY: The memory is the test's, and outlives the cell.
    unsafe { client.create_dax_window_in_host_memory(memory, size, None, WRITES as u64) }.unwrap();
    let extent = ExtentId { cell: client.cell(), sequence: 1 };
    write(&client, extent, 0, &pattern(5, ps)).unwrap();
    client.commit(None).unwrap();
    // Whatever of it the write left in memory evicted, so that mapping it installs nothing.
    cladefs_core::cache::evict_least_used(None, |_| false);
    // Every 64th page, as a forked guest's writes are spread over its window.
    let offset = |page: usize| page * 64 * ps;
    for page in 0..WRITES {
        client.map(extent, 0, ps as u64, offset(page) as u64).unwrap();
    }
    let base = memory.as_ptr() as usize;
    let told = cladefs_core::describe_windows(Some(base));
    let pages = "0 pages installed, 0 left out, 0 private, 0 withheld, 0 restricted";
    assert!(told.contains(pages), "the pages written to are here: {told}");
    cladefs_core::guest_thread_started();
    let (mut failed, start) = (0u64, std::time::Instant::now());
    let mut now = start;
    for page in 0..WRITES {
        let addr = base + offset(page);
        let worker = std::thread::spawn(move || kernel_write(addr));
        assert_eq!(worker.join().unwrap(), Err(libc::EFAULT), "the worker's write went through");
        let mut failures = AccessFailures::default();
        while let Err(errno) = kernel_write(addr) {
            assert_eq!(errno, libc::EFAULT);
            failed += 1;
            now += std::time::Duration::from_micros(1);
            let retry = failures.failed(now);
            assert!(matches!(retry, Failure::Retry { ended: None }), "{retry:?}");
        }
    }
    let took = start.elapsed();
    eprintln!(
        "{WRITES} guest writes after workers' writes, of a window of {PAGES} pages: {failed} \
         retries failed, {:.1} a write, in {took:?}, {:?} a write",
        failed as f64 / WRITES as f64,
        took / WRITES as u32
    );
    let told = cladefs_core::describe_windows(Some(base));
    let pages = format!("{WRITES} private, 0 withheld, 0 restricted (0 for workers' writes)");
    assert!(told.contains(&pages), "{told}");
    assert!(failed <= 2 * WRITES as u64, "{failed} retries failed");
    // SAFETY: The window's last page written to, private now, which nothing else accesses.
    let last = unsafe { std::slice::from_raw_parts((base + offset(WRITES - 1)) as *const u8, ps) };
    let mut stored = pattern(5, ps);
    stored[0] = 0x77;
    assert!(last == &stored[..], "the private page holds other data");

    drop(client);
    served.join().unwrap();
    // SAFETY: Unmaps the memory, which nothing uses any more.
    assert_eq!(unsafe { libc::munmap(memory.as_ptr().cast(), PAGES * ps) }, 0);
}

/// How long a test's taking of stats waits for answers that come, none of its VM processes silent.
const WAIT: std::time::Duration = std::time::Duration::from_secs(10);

/// The environment a child process of [`two_processes_map_the_same_pages`] is told what to map in;
/// and, if set, that it runs on once it has, until its input closes.
const CHILD_SOCKET: &str = "CLADEFSD_TEST_SOCKET";
const CHILD_CELL_DIR: &str = "CLADEFSD_TEST_STORE";
#[cfg(target_os = "linux")]
const CHILD_EXTENT: &str = "CLADEFSD_TEST_EXTENT";
#[cfg(target_os = "linux")]
const CHILD_RUNS_ON: &str = "CLADEFSD_TEST_RUNS_ON";
#[cfg(target_os = "linux")]
const CHILD_CLOSES: &str = "CLADEFSD_TEST_CLOSES";

/// Opens the cell at `cell_dir` through the daemon at `socket`, once the daemon has seen a
/// connection that had it open go.
#[cfg(target_os = "linux")]
fn connect_once_free(socket: &Path, cell_dir: &Path) -> CellClient {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        match CellClient::connect(socket, cell_dir, 1 << 24) {
            Ok(client) => return client,
            Err(error)
                if error.errno() == Some(Errno::EBUSY) && std::time::Instant::now() < deadline =>
            {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            Err(error) => panic!("opening {}: {error:#}", cell_dir.display()),
        }
    }
}

/// Maps `extent`'s first page into a new window of the cell at `cell_dir` the daemon at `socket`
/// serves, checks it holds the pattern written, and returns the cell, mapping it still, and the
/// page's address.
#[cfg(target_os = "linux")]
fn map_first_page(socket: &Path, cell_dir: &Path, extent: ExtentId) -> (CellClient, usize) {
    let ps = page_size() as usize;
    let client = connect_once_free(socket, cell_dir);
    let memory = memory(1);
    // SAFETY: The memory is this function's, and outlives the cell.
    unsafe { client.create_dax_window_in_host_memory(memory, ps as u64, None, 1) }.unwrap();
    client.map(extent, 0, ps as u64, 0).unwrap();
    // SAFETY: The window's memory, whose faults the cell serves.
    let page = unsafe { std::slice::from_raw_parts(memory.as_ptr(), ps) };
    assert!(*page == pattern(9, ps)[..], "the window maps other data");
    // The memory is leaked: the cell's window maps it until the process exits.
    (client, memory.as_ptr() as usize)
}

/// A VM process, for [`two_processes_map_the_same_pages`] and
/// [`frozen_vm_processes_hold_nothing_up`]: prints where it maps the extent from; then, told to,
/// closes its connection, leaving its window mapped; then exits, or, told to run on, runs on until
/// its input closes.
#[test]
#[ignore = "run by two_processes_map_the_same_pages"]
#[cfg(target_os = "linux")]
fn child_maps_an_extent() {
    let (Ok(socket), Ok(cell_dir), Ok(extent)) =
        (std::env::var(CHILD_SOCKET), std::env::var(CHILD_CELL_DIR), std::env::var(CHILD_EXTENT))
    else {
        return;
    };
    let (cell, sequence) = extent.split_once(':').unwrap();
    let extent = ExtentId { cell: cell.parse().unwrap(), sequence: sequence.parse().unwrap() };
    let (client, page) = map_first_page(Path::new(&socket), Path::new(&cell_dir), extent);
    let (file, offset) = mapped_from(page);
    println!("MAPPED {file} {offset}");
    let mut client = Some(client);
    if std::env::var_os(CHILD_CLOSES).is_some() {
        client.take();
        println!("CLOSED");
    }
    std::io::Write::flush(&mut std::io::stdout()).unwrap();
    if std::env::var_os(CHILD_RUNS_ON).is_some() {
        std::io::copy(&mut std::io::stdin(), &mut std::io::sink()).unwrap();
    }
    // As a VMM that dies does: with its cell and window still open.
    std::process::exit(0);
}

/// Two VM processes, each of a cell forked from one, mapping one extent of it at once map the
/// same pages: the daemon's, which cache it once.
#[tokio::test(flavor = "multi_thread")]
#[cfg(target_os = "linux")]
async fn two_processes_map_the_same_pages() {
    host();
    let ps = page_size() as usize;
    let dir = tempfile::tempdir().unwrap();
    let (parent, child) = (dir.path().join("parent"), dir.path().join("child"));
    let extent = {
        let open_cell = OpenCell::create(&parent, 1 << 24).await.unwrap();
        let extent = ExtentId { cell: open_cell.cell().id, sequence: 1 };
        open_cell.write(extent, 0, &[VolatileSlice::from(&pattern(9, ps)[..])]).await.unwrap();
        open_cell.commit(None).await.unwrap();
        open_cell
            .fork_to(&child, cladefs_core::host_cell::fork_child(open_cell.cell()))
            .await
            .unwrap();
        extent
    };
    let socket = dir.path().join("cladefsd.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    std::thread::spawn(move || serve(listener));

    let (_cell, page) = map_first_page(&socket, &parent, extent);
    let ours = mapped_from(page);
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "tests::child_maps_an_extent", "--ignored", "--nocapture"])
        .env(CHILD_SOCKET, &socket)
        .env(CHILD_CELL_DIR, &child)
        .env(CHILD_EXTENT, format!("{}:{}", extent.cell, extent.sequence))
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success(), "{stdout}\n{}", String::from_utf8_lossy(&output.stderr));
    let theirs = stdout
        .lines()
        .find_map(|line| line.strip_prefix("MAPPED "))
        .unwrap_or_else(|| panic!("the child mapped nothing: {stdout}"));
    let (file, offset) = theirs.rsplit_once(' ').unwrap();
    assert_eq!((file.to_string(), offset.parse::<u64>().unwrap()), ours);

    // The child's cell goes with it, for another VM process to open, once the daemon has seen it
    // go.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        match CellClient::connect(&socket, &child, 1 << 24) {
            Ok(_) => break,
            Err(error) if std::time::Instant::now() < deadline => {
                assert!(format!("{error:#}").contains(&Errno::EBUSY.to_string()), "{error:#}");
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            Err(error) => panic!("the child's cell is still open: {error:#}"),
        }
    }
}
/// The connection a VM process of [`vm_processes_tell_the_daemon_what_their_windows_cost`] is
/// given: its descriptor's number.
#[cfg(target_os = "linux")]
const CHILD_CONNECTION: &str = "CLADEFSD_TEST_CONNECTION";

/// A VM process, for [`vm_processes_tell_the_daemon_what_their_windows_cost`]: changes its window
/// five times, each a stage operation, then makes a page private, which it serves itself (doc-26),
/// and closes its cell; then prints what they cost it.
#[test]
#[ignore = "run by vm_processes_tell_the_daemon_what_their_windows_cost"]
#[cfg(target_os = "linux")]
fn child_changes_its_window() {
    let (Ok(connection), Ok(cell_dir)) =
        (std::env::var(CHILD_CONNECTION), std::env::var(CHILD_CELL_DIR))
    else {
        return;
    };
    let ps = page_size();
    // SAFETY: The connection the parent left this process, which nothing else here owns.
    let stream =
        unsafe { <UnixStream as std::os::fd::FromRawFd>::from_raw_fd(connection.parse().unwrap()) };
    let client =
        CellClient::over(stream, Path::new(&cell_dir), Opening::Create(1 << 24, Kind::Disk));
    let client = client.unwrap();
    let memory = memory(1);
    // SAFETY: The memory is this function's, and outlives the cell.
    unsafe { client.create_dax_window_in_host_memory(memory, ps, None, 1) }.unwrap();
    let extent = ExtentId { cell: client.cell(), sequence: 1 };
    write(&client, extent, 0, &pattern(3, ps as usize)).unwrap();
    client.commit(None).unwrap();
    // The window maps the extent anew, with none of its pages in memory yet.
    client.map(extent, 0, ps, 0).unwrap();
    // A load faults its page in, which the window maps.
    // SAFETY: The window's memory, whose faults the cell serves.
    assert_eq!(unsafe { memory.as_ptr().read_volatile() }, pattern(3, 1)[0]);
    // Unmapped, which the daemon waits for.
    client.unmap(0, ps).unwrap();
    // Mapped anew, with its page in memory, which the window maps at once, and the VM process
    // installs as a load first touches it (TASK-276.6).
    client.map(extent, 0, ps, 0).unwrap();
    // SAFETY: The window's memory, whose faults the cell serves.
    assert_eq!(unsafe { memory.as_ptr().read_volatile() }, pattern(3, 1)[0]);
    // cladefs: made private, a run of a page, over the page installed (TASK-164.10).
    client.make_private(0, ps).unwrap();
    let [ops, ns, overwritten, left_out] = client.stage_counts().costs;
    let [runs, pages, private_ns, requests, waited] = client.private_counts();
    drop(client);
    println!(
        "STAGE {ops} {ns} {overwritten} {left_out} {runs} {pages} {private_ns} {requests} {waited}"
    );
}

/// TASK-91.16: what its VM processes' changes to their windows cost them, which they make, the
/// daemon counts as its own (`Stats::stage_ops`): as they tell it, all of it once they close
/// their cells. A VM process is another process, whose own counters the daemon never sees.
#[test]
#[cfg(target_os = "linux")]
fn vm_processes_tell_the_daemon_what_their_windows_cost() {
    use std::os::fd::AsRawFd;
    host();
    let dir = tempfile::tempdir().unwrap();
    let (ours, theirs) = UnixStream::pair().unwrap();
    // The child's end, which it inherits.
    // SAFETY: Clears the close-on-exec flag of a descriptor this test owns.
    assert_eq!(unsafe { libc::fcntl(theirs.as_raw_fd(), libc::F_SETFD, 0) }, 0);
    let before = cladefs_core::stats::stats();
    let served = std::thread::spawn(move || serve_connection(ours, default_tenant().unwrap()));
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "tests::child_changes_its_window", "--ignored", "--nocapture"])
        .env(CHILD_CONNECTION, theirs.as_raw_fd().to_string())
        .env(CHILD_CELL_DIR, dir.path().join("store"))
        .output()
        .unwrap();
    drop(theirs);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success(), "{stdout}\n{}", String::from_utf8_lossy(&output.stderr));
    let stage = stdout
        .lines()
        .find_map(|line| line.strip_prefix("STAGE "))
        .unwrap_or_else(|| panic!("the child changed nothing: {stdout}"));
    let said: Vec<u64> = stage.split(' ').map(|count| count.parse().unwrap()).collect();
    let [ops, ns, overwritten, left_out, runs, pages, private_ns, requests, waited] = said[..]
    else {
        panic!("not nine counts: {stage}");
    };
    // cladefs: one PRIVATE, waited for longer than its stage operation took (TASK-164.10).
    assert_eq!(requests, 1, "{stdout}");
    assert!(waited > private_ns, "{stdout}");
    // Five: the `PRIVATE` is no stage operation of the daemon's since the VM process serves it
    // itself (7fb67264e, board 6210, doc-26 step 4).
    assert_eq!(ops, 5, "{stdout}");
    // cladefs: the unmap took access away, from the page the load faulted in (TASK-91.16); the
    // private page from the page mapped anew.
    assert_eq!((overwritten, left_out), (1, 1), "{stdout}");
    assert_eq!((runs, pages), (1, 1), "{stdout}");
    // Once the daemon is done with the connection, which the child closed.
    served.join().unwrap();
    let counted = cladefs_core::stats::stats().since(&before);
    assert_eq!((counted.stage_ops, counted.stage_ns), (ops, ns));
    let taken = (counted.stage_overwrites, counted.stage_leave_outs);
    assert_eq!(taken, (overwritten, left_out));
    // cladefs: and the runs of private pages, as the VM process told them (TASK-164.10).
    let private = (counted.stage_private_runs, counted.stage_private_pages);
    assert_eq!((private, counted.stage_private_ns), ((runs, pages), private_ns));
    let waits = (counted.vm_private_requests, counted.vm_private_request_ns);
    assert_eq!(waits, (requests, waited));
    // cladefs: the daemon's maps of pages, one a page: the fault's, and the map's anew, of the page
    // in memory by then (TASK-108.1).
    let ps = page_size();
    assert_eq!((counted.stage_maps, counted.stage_map_bytes), (2, 2 * ps));
}

/// What `work` returns, run on a thread of its own, unless it takes longer than `wait`: what a
/// test that would otherwise hang for good waits for.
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

/// A child process, killed and reaped once dropped, as a test that fails leaves it.
#[cfg(target_os = "linux")]
struct Reaped(std::process::Child);

#[cfg(target_os = "linux")]
impl Drop for Reaped {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[cfg(target_os = "linux")]
use fault_injection::seccomp::refuse_system_call;

/// Stops `child` as SIGSTOP does, and waits until it has: the signal is sent before its threads
/// stop, and one still running answers what its caller takes to go unanswered (TASK-134).
#[cfg(target_os = "linux")]
fn freeze(child: &std::process::Child) {
    let pid = child.id() as libc::pid_t;
    // SAFETY: Signals the child this test made.
    assert_eq!(unsafe { libc::kill(pid, libc::SIGSTOP) }, 0);
    let mut status = 0;
    // SAFETY: Waits for that child to stop, writing `status`.
    assert_eq!(unsafe { libc::waitpid(pid, &mut status, libc::WUNTRACED) }, pid);
    assert!(libc::WIFSTOPPED(status), "wait status {status:#x}");
}

/// Whether the page of the daemon's physical memory at `offset` in the memory of `arena`, as a VM
/// process maps it from its tenant's arena, is free.
fn page_is_free(arena: cladefs_core::pages::ArenaId, offset: u64) -> bool {
    let location = cladefs_core::pages::PhysLocation { arena, offset };
    cladefs_core::slabs::is_free(location)
        .unwrap_or_else(|| panic!("no slab of {arena:?} holds {offset:#x}"))
}

/// Whether the page of the daemon's physical memory at `offset` in the memory of `arena` is held:
/// neither free, nor of memory that went back, every page of it free.
fn page_is_held(arena: cladefs_core::pages::ArenaId, offset: u64) -> bool {
    cladefs_core::slabs::is_free(cladefs_core::pages::PhysLocation { arena, offset }) == Some(false)
}

/// TASK-79.9: a VM process that stops answering, frozen as SIGSTOP or a cgroup's freezer freezes
/// it, holds nothing up: the daemon takes its access to the pages it maps away without waiting for
/// it, as it evicts them, as the kernel's relief does, while another VM process's requests and
/// faults on them are served; and once it has acknowledged nothing it was sent for a while, the
/// daemon kills it, and lets its cell go. The page it maps, evicted, is no other's until then: not
/// free, but the quarantine's, until it has exited; free once it has.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread")]
async fn frozen_vm_processes_hold_nothing_up() {
    frozen_vm_processes_are_killed().await;
}

/// board 8533: on a kernel without `SO_PEERPIDFD` (before Linux 6.5), as the system call is refused
/// here, the daemon's start refuses, naming the version: it opened a VM process by the pid that
/// connected, which another process may have taken by then, the one it would kill (TASK-79.9).
#[test]
#[cfg(target_os = "linux")]
fn kernels_without_peer_pidfds_are_refused() {
    crate::server::require_peer_pidfds().unwrap();
    let (level, option) = (libc::SOL_SOCKET as u32, libc::SO_PEERPIDFD as u32);
    refuse_system_call(libc::SYS_getsockopt, &[(1, level), (2, option)], libc::ENOPROTOOPT as u16);
    let refused = crate::server::require_peer_pidfds().unwrap_err();
    let said = refused.to_string();
    assert!(said.contains("the extent daemon needs Linux 6.5 or later"), "{said}");
    assert!(said.contains("Protocol not available"), "{said}");
}

/// A cell of a tenant's, whose extent's page a VM process, a child, and this one map, and what
/// the child printed.
#[cfg(target_os = "linux")]
struct TwoVmProcesses {
    dir: tempfile::TempDir,
    tenant: std::sync::Arc<crate::server::Tenant>,
    socket: std::path::PathBuf,
    extent: ExtentId,
    ours: CellClient,
    page: usize,
    theirs: Reaped,
    stdout: std::io::Lines<std::io::BufReader<std::process::ChildStdout>>,
    /// Where the page they map is in the memory of the tenant's arena.
    offset: u64,
}

/// [`TwoVmProcesses`], of a tenant, its child with `env` set too.
#[cfg(target_os = "linux")]
async fn two_vm_processes(env: &[&str]) -> TwoVmProcesses {
    use std::io::BufRead as _;
    host();
    let ps = page_size() as usize;
    let dir = tempfile::tempdir().unwrap();
    // A tenant's VM processes, whose pages are of its arena alone.
    let tenant = crate::server::Tenant::new(1, dir.path()).unwrap();
    let (parent, child) = (dir.path().join("parent"), dir.path().join("child"));
    let extent = {
        // A cell of the tenant's (TASK-364).
        let open_cell = cladefs_core::Opening::here()
            .unwrap()
            .create(&parent, 1 << 24, cladefs_core::CellOf::New(tenant.id()))
            .await
            .unwrap();
        let extent = ExtentId { cell: open_cell.cell().id, sequence: 1 };
        open_cell.write(extent, 0, &[VolatileSlice::from(&pattern(9, ps)[..])]).await.unwrap();
        open_cell.commit(None).await.unwrap();
        open_cell
            .fork_to(&child, cladefs_core::host_cell::fork_child(open_cell.cell()))
            .await
            .unwrap();
        extent
    };
    let socket = dir.path().join("cladefsd.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let serving = tenant.clone();
    std::thread::spawn(move || crate::server::serve_tenant(listener, serving));
    let (ours, page) = map_first_page(&socket, &parent, extent);

    let mut theirs = std::process::Command::new(std::env::current_exe().unwrap());
    theirs
        .args(["--exact", "tests::child_maps_an_extent", "--ignored", "--nocapture"])
        .env(CHILD_SOCKET, &socket)
        .env(CHILD_CELL_DIR, &child)
        .env(CHILD_EXTENT, format!("{}:{}", extent.cell, extent.sequence))
        .env(CHILD_RUNS_ON, "1")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped());
    for name in env {
        theirs.env(name, "1");
    }
    let mut theirs = Reaped(theirs.spawn().unwrap());
    let mut stdout = std::io::BufReader::new(theirs.0.stdout.take().unwrap()).lines();
    let mapped = stdout.by_ref().map(Result::unwrap).find(|line| line.starts_with("MAPPED "));
    let (file, offset) = mapped_from(page);
    assert_eq!(mapped, Some(format!("MAPPED {file} {offset}")));
    TwoVmProcesses { dir, tenant, socket, extent, ours, page, theirs, stdout, offset }
}

/// What [`frozen_vm_processes_hold_nothing_up`] shows.
#[cfg(target_os = "linux")]
async fn frozen_vm_processes_are_killed() {
    use std::os::unix::process::ExitStatusExt as _;
    let ps = page_size() as usize;
    let TwoVmProcesses { dir, tenant, socket, extent, ours, page, theirs, stdout, offset } =
        two_vm_processes(&[]).await;
    drop(stdout);
    freeze(&theirs.0);

    // The extent's page evicted: its mappings taken away, ours and the frozen child's.
    let arena = tenant.arena();
    let wait = std::time::Duration::from_secs(10);
    let evicted = within(wait, || cladefs_core::cache::evict_least_used(None, |_| false));
    assert_eq!(evicted, Ok(ps as u64), "the eviction waited for the frozen VM process");
    assert!(!page_is_free(arena, offset), "the page the frozen VM process maps is free");
    let ours = std::sync::Arc::new(ours);
    let reading = ours.clone();
    let served = within(wait, move || read(&reading, extent, 0, BLOCK));
    assert_eq!(served, Ok(Ok(pattern(9, BLOCK))), "our read waited for the frozen VM process");
    // SAFETY: The window's memory, whose faults our cell serves.
    let loaded =
        within(wait, move || unsafe { std::slice::from_raw_parts(page as *const u8, ps) }.to_vec());
    assert_eq!(loaded, Ok(pattern(9, ps)), "our fault waited for the frozen VM process");

    // Killed, once it has acknowledged nothing for a while.
    let killed = within(std::time::Duration::from_secs(30), move || {
        let mut theirs = theirs;
        theirs.0.wait().unwrap()
    });
    let status = killed.expect("the frozen VM process lives on");
    assert_eq!(status.signal(), Some(libc::SIGKILL), "{status}");
    // Its cell goes with it, for another VM process to open once the daemon lets it go, which
    // the opening waits for (`CLOSING_WAIT`); and its page, free by then.
    let child = dir.path().join("child");
    let reopened = CellClient::connect(&socket, &child, 1 << 24).map(|client| client.cell());
    assert_eq!(reopened.map_err(|error| error.errno()), Ok(cell_at(&child).id));
    assert!(
        page_is_free(arena, offset),
        "the page the frozen VM process mapped isn't free once it's gone"
    );
}

/// TASK-79.100: a VM process that closes its connection and lives on maps what its window mapped
/// still, as nothing took it away: the page, evicted, is no other's until it is gone, which the
/// daemon sees to, killing it, and lets its cell go once it has exited.
#[tokio::test(flavor = "multi_thread")]
#[cfg(target_os = "linux")]
async fn vm_processes_that_close_their_connections_keep_their_pages_until_gone() {
    use std::os::unix::process::ExitStatusExt as _;
    let ps = page_size() as usize;
    let two = two_vm_processes(&[CHILD_CLOSES]);
    let TwoVmProcesses { dir, tenant, socket, mut theirs, mut stdout, offset, .. } = two.await;
    // Open as it runs on, for waiting for it not to close it.
    let _running = theirs.0.stdin.take();
    let closed = stdout.next().unwrap().unwrap();
    assert_eq!(closed, "CLOSED");

    let arena = tenant.arena();
    let wait = std::time::Duration::from_secs(10);
    let evicted = within(wait, || cladefs_core::cache::evict_least_used(None, |_| false));
    assert_eq!(evicted, Ok(ps as u64), "the eviction waited for the VM process");
    // As long as the daemon gives it to exit, the daemon having seen its connection go: well
    // before that ends.
    let since = std::time::Instant::now();
    while since.elapsed() < std::time::Duration::from_secs(1) {
        assert!(page_is_held(arena, offset), "the page the living VM process maps is free");
        std::thread::sleep(std::time::Duration::from_millis(10));
    }

    let killed = within(std::time::Duration::from_secs(30), move || {
        let mut theirs = theirs;
        theirs.0.wait().unwrap()
    });
    let status = killed.expect("the VM process lives on");
    assert_eq!(status.signal(), Some(libc::SIGKILL), "{status}");
    let reopened = connect_once_free(&socket, &dir.path().join("child"));
    assert_eq!(reopened.cell(), cell_at(&dir.path().join("child")).id);
    assert!(!page_is_held(arena, offset), "the page isn't free once the VM process is gone");
}

/// A VM process, for [`vm_processes_that_leave_their_sockets_to_children_are_gone`]: opens the cell
/// [`CHILD_CELL_DIR`] names through the daemon at [`CHILD_SOCKET`], forks a child, which holds the
/// socket and runs on until killed, says its pid, and exits.
#[test]
#[ignore = "run by vm_processes_that_leave_their_sockets_to_children_are_gone"]
fn child_leaves_its_socket_to_a_child() {
    let (Ok(socket), Ok(cell_dir)) = (std::env::var(CHILD_SOCKET), std::env::var(CHILD_CELL_DIR))
    else {
        return;
    };
    let _cell = CellClient::connect(socket, cell_dir, 1 << 24).unwrap();
    // SAFETY: The child calls only what is safe in a child of a process with threads.
    let child = unsafe { libc::fork() };
    assert!(child >= 0, "{}", std::io::Error::last_os_error());
    if child == 0 {
        loop {
            // SAFETY: Waits for a signal, as the test kills it.
            unsafe { libc::pause() };
        }
    }
    println!("CHILD {child}");
    std::io::Write::flush(&mut std::io::stdout()).unwrap();
    // SAFETY: As a VMM that dies does: with its cell open.
    unsafe { libc::_exit(0) };
}

/// A process this test has no child's handle of, killed once dropped.
#[cfg(target_os = "linux")]
struct KilledOnDrop(libc::pid_t);

#[cfg(target_os = "linux")]
impl Drop for KilledOnDrop {
    fn drop(&mut self) {
        // SAFETY: Signals the process this test's child left.
        unsafe { libc::kill(self.0, libc::SIGKILL) };
    }
}

/// TASK-79.101: a VM process that exits leaving its socket to a child of its own is gone, though
/// the socket's other end lives on: its cell is another's to open.
#[test]
#[cfg(target_os = "linux")]
fn vm_processes_that_leave_their_sockets_to_children_are_gone() {
    use std::io::BufRead as _;
    host();
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("cladefsd.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    std::thread::spawn(move || serve(listener));
    let cell_dir = dir.path().join("store");
    let mut process = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "tests::child_leaves_its_socket_to_a_child"])
        .args(["--ignored", "--nocapture"])
        .env(CHILD_SOCKET, &socket)
        .env(CHILD_CELL_DIR, &cell_dir)
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let stdout = std::io::BufReader::new(process.stdout.take().unwrap());
    let child = stdout
        .lines()
        .map(Result::unwrap)
        .find_map(|line| line.strip_prefix("CHILD ").map(|pid| KilledOnDrop(pid.parse().unwrap())));
    let _child = child.expect("the VM process left no child");
    assert!(process.wait().unwrap().success());
    drop(connect_once_free(&socket, &cell_dir));
}

/// A VM process, for [`vm_processes_the_daemon_may_not_kill_are_refused`]: opens the cell
/// [`CHILD_CELL_DIR`] names through the daemon at [`CHILD_SOCKET`], and says whether it did.
#[test]
#[ignore = "run by vm_processes_the_daemon_may_not_kill_are_refused"]
fn child_opens_a_cell() {
    let (Ok(socket), Ok(cell_dir)) = (std::env::var(CHILD_SOCKET), std::env::var(CHILD_CELL_DIR))
    else {
        return;
    };
    match CellClient::connect(socket, cell_dir, 1 << 24) {
        Ok(_) => println!("OPENED"),
        Err(error) => println!("REFUSED {:?}", error.errno()),
    }
}

/// TASK-79.9: a VM process the daemon may not kill, as it may not signal it (`EPERM`, as a daemon
/// of another user without `CAP_KILL` may not, which the system call refused here stands for), it
/// refuses as it connects: one that stopped answering it could not let go of, and the pages it may
/// reach, freed, would wait for it for good.
#[test]
#[cfg(target_os = "linux")]
fn vm_processes_the_daemon_may_not_kill_are_refused() {
    refuse_system_call(libc::SYS_pidfd_send_signal, &[], libc::EPERM as u16);
    host();
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("cladefsd.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    std::thread::spawn(move || serve(listener));
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "tests::child_opens_a_cell", "--ignored", "--nocapture"])
        .env(CHILD_SOCKET, &socket)
        .env(CHILD_CELL_DIR, dir.path().join("store"))
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let said =
        stdout.lines().find(|line| line.starts_with("OPENED") || line.starts_with("REFUSED"));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(said, Some("REFUSED Some(Errno(EIO))"), "{stdout}{stderr}");
}

/// TASK-39.1: a VM's cell forks, for a snapshot, only once nothing is open; the VMs restored from
/// the snapshot each open a fork of their own of that version, holding what it held, whose windows
/// map what the snapshot's recorded, mapped again; and a version a connection has open is busy.
#[test]
#[cfg(target_os = "linux")]
fn snapshots_restore_into_forks_of_their_version() {
    host();
    let ps = page_size() as usize;
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("cladefsd.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    std::thread::spawn(move || serve(listener));

    let client = CellClient::connect(&socket, dir.path().join("store"), 1 << 24).unwrap();
    let ours = memory(4);
    // SAFETY: The memory is the test's, and outlives the cell.
    unsafe { client.create_dax_window_in_host_memory(ours, 4 * ps as u64, None, 1) }.unwrap();
    let (sealed, open) = (
        ExtentId { cell: client.cell(), sequence: 1 },
        ExtentId { cell: client.cell(), sequence: 2 },
    );
    write(&client, sealed, 0, &pattern(1, ps)).unwrap();
    client.commit(Some(b"root")).unwrap();
    client.map(sealed, 0, ps as u64, 0).unwrap();
    let zeros = cladefs_core::WindowMapping {
        window_offset: 2 * ps as u64,
        len: ps as u64,
        contents: cladefs_core::MappingContents::Zeros,
    };
    client.map_many(&[zeros]).unwrap();
    write(&client, open, 0, &pattern(2, ps)).unwrap();
    assert_eq!(client.make_version(), Err(Errno::EBUSY));
    client.commit(None).unwrap();
    client.map(open, 0, ps as u64, 3 * ps as u64).unwrap();
    let version = client.make_version().unwrap();
    let mappings = client.window_mappings().unwrap();
    let extent = |extent, offset| cladefs_core::MappingContents::Extent { extent, offset };
    assert_eq!(
        mappings,
        [
            cladefs_core::WindowMapping {
                window_offset: 0,
                len: ps as u64,
                contents: extent(sealed, 0)
            },
            zeros,
            cladefs_core::WindowMapping {
                window_offset: 3 * ps as u64,
                len: ps as u64,
                contents: extent(open, 0),
            },
        ]
    );
    // SAFETY: As above.
    let window =
        |memory: NonNull<u8>| unsafe { std::slice::from_raw_parts(memory.as_ptr(), 4 * ps) };
    let snapshotted = [0, 2, 3].map(|page| window(ours)[page * ps..][..ps].to_vec());

    let restored: Vec<CellClient> = ["a", "b"]
        .into_iter()
        .map(|name| {
            let restored =
                CellClient::connect_forked(&socket, dir.path().join(name), version, 0).unwrap();
            assert_eq!(restored.root().unwrap(), b"root");
            let memory = memory(4);
            // SAFETY: As above.
            unsafe { restored.create_dax_window_in_host_memory(memory, 4 * ps as u64, None, 1) }
                .unwrap();
            restored.map_many(&mappings).unwrap();
            assert_eq!(restored.window_mappings().unwrap(), mappings);
            for (page, bytes) in [0, 2, 3].into_iter().zip(&snapshotted) {
                assert!(window(memory)[page * ps..][..ps] == bytes[..], "page {page} differs");
            }
            restored
        })
        .collect();
    let cells: Vec<u64> = restored.iter().map(CellClient::cell).collect();
    assert!(!cells.contains(&client.cell()) && cells[0] != cells[1], "{cells:x?}");
    // Each writes on its own.
    let theirs = ExtentId { cell: cells[0], sequence: 1 };
    write(&restored[0], theirs, 0, &pattern(3, BLOCK)).unwrap();
    restored[0].commit(None).unwrap();
    assert!(read(&restored[1], theirs, 0, BLOCK).is_err());
    assert_eq!(read(&restored[1], open, 0, BLOCK), Ok(pattern(2, BLOCK)));

    let forked = CellClient::connect_forked(&socket, dir.path().join("c"), version, 0);
    let root = forked.map(|client| client.root()).map_err(|error| error.errno());
    assert_eq!(root, Ok(Ok(b"root".to_vec())));
}

/// TASK-39.2: a daemon with roots refuses to open, create or fork cells outside them.
#[test]
fn daemons_with_roots_serve_no_cells_outside_them() {
    host();
    let dir = tempfile::tempdir().unwrap();
    let (ours, theirs) = (dir.path().join("ours"), dir.path().join("theirs"));
    std::fs::create_dir(&ours).unwrap();
    std::fs::create_dir(&theirs).unwrap();
    crate::Daemon::process().set_roots(std::slice::from_ref(&ours)).unwrap();
    let socket = dir.path().join("cladefsd.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    std::thread::spawn(move || serve(listener));

    let refused = CellClient::connect(&socket, theirs.join("store"), 1 << 24);
    assert_eq!(refused.err().and_then(|error| error.errno()), Some(Errno::EACCES));
    let client = CellClient::connect(&socket, ours.join("store"), 1 << 24).unwrap();
    client.commit(None).unwrap();
    let version = client.make_version().unwrap();
    let refused = CellClient::connect_forked(&socket, theirs.join("fork"), version, 1 << 24);
    assert_eq!(refused.err().and_then(|error| error.errno()), Some(Errno::EACCES));
    CellClient::connect_forked(&socket, ours.join("fork"), version, 1 << 24).unwrap();
}

/// TASK-456.2: a memory cell's pages and holes, committed at once, read back once it is opened
/// again; a fork of it reads its pages and stores only those it writes, each page of the parent
/// it leaves as it was, and its holes nothing.
#[test]
#[cfg(target_os = "linux")]
fn memory_cells_commit_pages_and_holes_and_forks_store_only_their_own() {
    use cladefs_wire::memory_cell::MemoryCell;
    host();
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("cladefsd.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    std::thread::spawn(move || serve(listener));
    const PAGES: u64 = 256;
    let path = dir.path().join("memory");
    let memory = MemoryCell::open(&socket, &path, PAGES * 4096).unwrap();
    let page = memory.page_size();
    assert_eq!(page, 4096);
    let filled = |byte: u8, pages: u64| vec![byte; (pages * page) as usize];
    memory.write(0, &filled(1, PAGES)).unwrap();
    memory.discard(100 * page, 20 * page).unwrap();
    memory.commit().unwrap();
    let parent_extents = memory.extents().unwrap();
    let fork = dir.path().join("fork");
    let forked = fork_cell(&path, &fork).unwrap().id;
    memory.close().unwrap();

    let mut expected = filled(1, PAGES);
    expected[(100 * page) as usize..(120 * page) as usize].fill(0);
    let reopened = MemoryCell::open(&socket, &path, PAGES * 4096).unwrap();
    let mut image = filled(0xee, PAGES);
    reopened.read(0, &mut image).unwrap();
    assert!(image == expected, "the image committed");
    reopened.close().unwrap();

    let child = MemoryCell::open(&socket, &fork, PAGES * 4096).unwrap();
    assert_eq!(child.cell(), forked);
    let mut image = filled(0xee, PAGES);
    child.read(0, &mut image).unwrap();
    assert!(image == expected, "the fork reads its parent's pages");
    child.write(3 * page, &filled(2, 4)).unwrap();
    child.discard(10 * page, page).unwrap();
    child.commit().unwrap();
    expected[(3 * page) as usize..(7 * page) as usize].fill(2);
    expected[(10 * page) as usize..(11 * page) as usize].fill(0);
    child.read(0, &mut image).unwrap();
    assert!(image == expected, "the fork's image");
    // Its own extents: one for the pages it wrote and one for the radix-tree nodes naming them
    // (data and node extents are separated to avoid sparse compaction ping-pong, board 15374);
    // the rest are the parent's.
    let own: Vec<_> =
        (child.extents().unwrap().into_iter()).filter(|extent| extent.cell == forked).collect();
    assert_eq!(own.len(), 2, "the fork's own extents: {own:?}");
    let inherited = child.extents().unwrap().into_iter().filter(|extent| extent.cell != forked);
    assert!(inherited.into_iter().all(|extent| parent_extents.contains(&extent)));
    child.close().unwrap();
}

/// TASK-39.7: a cell's copy placed at an earlier placement than the one that last took its cell
/// does not open (`ESTALE`): a placement cut off takes no cell back from the one after it.
#[tokio::test(flavor = "multi_thread")]
async fn earlier_placements_open_no_cells() {
    host();
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("cladefsd.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    std::thread::spawn(move || serve(listener));
    let (path, earlier) = (dir.path().join("store"), dir.path().join("earlier"));
    let cell = OpenCell::create(&path, 1 << 24).await.unwrap().cell();
    host_fs::may_block(|| OpenCell::place(&path, 5).unwrap());
    let client = CellClient::connect(&socket, &path, 1 << 24).unwrap();
    write(&client, ExtentId { cell: cell.id, sequence: 1 }, 0, &pattern(1, BLOCK)).unwrap();
    client.commit(Some(b"placed at 5")).unwrap();
    drop(client);

    // A copy of the cell's made here, not opened, which would take its head: placed before.
    host_fs::may_block(|| {
        std::fs::create_dir(&earlier).unwrap();
        let description =
            local_cell::Description { block_size: BLOCK as u32, capacity: 1 << 24, cell };
        local_cell::create_host(&earlier, description, "memory:///cells", Kind::Disk).unwrap();
        local_cell::made_host(&earlier).unwrap();
        OpenCell::place(&earlier, 3).unwrap();
    });
    let refused = CellClient::connect(&socket, &earlier, 1 << 24);
    assert_eq!(refused.err().and_then(|error| error.errno()), Some(Errno::ESTALE));
    host_fs::may_block(|| OpenCell::place(&earlier, 6).unwrap());
    let later = CellClient::connect(&socket, &earlier, 1 << 24).unwrap();
    assert_eq!(later.root().unwrap(), b"placed at 5");
}

/// TASK-550: a cell whose cell a later placement took, its uploader fenced, changes nothing more:
/// a `COMMIT` without `COMMIT_UPLOADED`, a guest's fsync, is answered `EROFS`, as `WRITE` and
/// `FREE` are (doc-4), rather than acknowledged and lost.
#[tokio::test(flavor = "multi_thread")]
async fn fenced_cells_answer_ordered_commits_erofs() {
    host();
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("cladefsd.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    std::thread::spawn(move || serve(listener));
    let path = |name: &str| dir.path().join(name);
    let cell = OpenCell::create(path("first"), 1 << 24).await.unwrap().cell();
    host_fs::may_block(|| OpenCell::place(path("first"), 5).unwrap());
    let first = CellClient::connect(&socket, path("first"), 1 << 24).unwrap();
    let extent = |sequence| ExtentId { cell: cell.id, sequence };
    write(&first, extent(1), 0, &pattern(1, BLOCK)).unwrap();
    first.commit(None).unwrap();
    cladefs_core::Opening::here()
        .unwrap()
        .take(path("second"), 1 << 24, cell, Some(6))
        .await
        .unwrap()
        .close()
        .await;
    // The first's uploader finds itself fenced at its next upload, which a durable commit waits
    // for, or has found it already.
    assert_eq!(first.commit(None), Err(Errno::EROFS));
    assert_eq!(first.commit_ordered(None), Err(Errno::EROFS));
    assert_eq!(write(&first, extent(2), 0, &pattern(2, BLOCK)), Err(Errno::EROFS));
    assert_eq!(first.free(extent(1)), Err(Errno::EROFS));
}

/// A transfer area of `len` bytes, populated and given to a daemon serving a connection of its
/// cell: the area's memory and mapping, and the connection.
#[cfg(target_os = "linux")]
struct ServedArea {
    _dir: tempfile::TempDir,
    file: std::fs::File,
    addr: *mut u8,
    len: usize,
    sender: crate::wire::Sender,
    receiver: crate::wire::Receiver,
    _stream: UnixStream,
    cell: u64,
}

#[cfg(target_os = "linux")]
impl ServedArea {
    fn new(len: usize) -> Self {
        Self::with_setup(len, |_, _| {})
    }

    fn with_setup(len: usize, before_transfer: impl FnOnce(&std::fs::File, *mut u8)) -> Self {
        use crate::wire::*;
        use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd};
        host();
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("cladefsd.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        std::thread::spawn(move || serve(listener));
        // SAFETY: The name is a C string.
        let fd = unsafe { libc::memfd_create(c"area".as_ptr(), libc::MFD_ALLOW_SEALING) };
        assert!(fd >= 0);
        // SAFETY: Just made, owned here.
        let file = std::fs::File::from(unsafe { OwnedFd::from_raw_fd(fd) });
        file.set_len(len as u64).unwrap();
        let seals = libc::F_SEAL_SHRINK | libc::F_SEAL_GROW;
        // SAFETY: Seals what this test made.
        assert_eq!(unsafe { libc::fcntl(file.as_raw_fd(), libc::F_ADD_SEALS, seals) }, 0);
        // SAFETY: Maps it, as large as it is, for the test's life.
        let addr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                file.as_raw_fd(),
                0,
            )
        };
        assert_ne!(addr, libc::MAP_FAILED);
        let addr = addr.cast::<u8>();
        // SAFETY: Within the mapping.
        unsafe { addr.write_bytes(1, len) };
        before_transfer(&file, addr);
        let (sender, mut receiver, stream, cell) =
            raw_connection(&socket, &dir.path().join("store"), 1 << 24);
        let transfer = Header::new(TRANSFER, 2).with_body(&TransferBody { len: len as u64 });
        sender.send(transfer, &[], &[file.as_fd()]).unwrap();
        assert_eq!(receiver.receive(|| 0).unwrap().unwrap().header.status, 0);
        let mut served =
            Self { _dir: dir, file, addr, len, sender, receiver, _stream: stream, cell };
        let written = Header::new(WRITE, 3).with_body(&WriteBody {
            cell,
            sequence: 1,
            data_len: BLOCK as u64,
            ..Default::default()
        });
        assert_eq!(served.call(written, &pattern(2, BLOCK)), 0);
        served
    }

    /// The status of `request`, of `payload`.
    fn call(&mut self, request: crate::wire::Header, payload: &[u8]) -> i32 {
        call(&self.sender, &mut self.receiver, request, payload).header.status
    }

    /// The status of a read, request `id`, of the cell's first block into the area at `at`.
    fn read_into(&mut self, id: u64, at: usize) -> i32 {
        use crate::wire::*;
        let read = Header::new(READ, id)
            .with_body(&ReadBody {
                cell: self.cell,
                sequence: 1,
                offset: 0,
                len: BLOCK as u64,
                transfer_at: at as u64,
            })
            .with_flags(READ_TRANSFER);
        self.call(read, &[])
    }

    /// The area's block at `at`.
    fn block(&self, at: usize) -> &[u8] {
        assert!(at + BLOCK <= self.len);
        // SAFETY: Within the mapping, which the daemon wrote and replied of.
        unsafe { std::slice::from_raw_parts(self.addr.add(at), BLOCK) }
    }
}

/// TASK-547, board 11707: what of a transfer area the daemon accesses is the VM process's memory,
/// each page of it written by the VM process before `TRANSFER`; the daemon seals the area against
/// writes once it has mapped it and verifies hole-free once with `lseek(0, SEEK_HOLE)`. A sparse
/// transfer area is refused at `TRANSFER` with `EINVAL`; a populated one is accepted, serves
/// reads/writes anywhere within its bounds, and cannot have pages punched out afterward.
#[test]
#[cfg(target_os = "linux")]
fn transfer_areas_are_their_vm_processes_memory() {
    use crate::wire::*;
    use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd};
    let len = 1 << 20;
    let page = cladefs_core::pages::page_size() as usize;

    // A partially written (sparse) memfd is refused up front at `TRANSFER` with `EINVAL`.
    {
        host();
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("cladefsd.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        std::thread::spawn(move || serve(listener));
        // SAFETY: The name is a C string.
        let fd = unsafe { libc::memfd_create(c"sparse".as_ptr(), libc::MFD_ALLOW_SEALING) };
        assert!(fd >= 0);
        // SAFETY: Just made, owned here.
        let file = std::fs::File::from(unsafe { OwnedFd::from_raw_fd(fd) });
        file.set_len(len as u64).unwrap();
        let seals = libc::F_SEAL_SHRINK | libc::F_SEAL_GROW;
        // SAFETY: Seals what this test made.
        assert_eq!(unsafe { libc::fcntl(file.as_raw_fd(), libc::F_ADD_SEALS, seals) }, 0);
        // SAFETY: Maps and writes only the first half, leaving the second half a hole.
        let addr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                file.as_raw_fd(),
                0,
            )
        };
        assert_ne!(addr, libc::MAP_FAILED);
        // SAFETY: Within the first half of the mapping.
        unsafe { addr.cast::<u8>().write_bytes(1, len / 2) };
        let (sender, mut receiver, _stream, _cell) =
            raw_connection(&socket, &dir.path().join("store"), 1 << 24);
        let transfer = Header::new(TRANSFER, 2).with_body(&TransferBody { len: len as u64 });
        sender.send(transfer, &[], &[file.as_fd()]).unwrap();
        assert_eq!(receiver.receive(|| 0).unwrap().unwrap().header.status, -Errno::EINVAL.raw());
        // SAFETY: Unmaps what this block mapped.
        unsafe { libc::munmap(addr, len) };
    }

    let mut area = ServedArea::new(len);
    assert_eq!(area.read_into(5, 0), 0);
    assert_eq!(area.block(0), &pattern(2, BLOCK)[..]);
    let write_from = Header::new(WRITE, 51)
        .with_body(&WriteBody {
            cell: area.cell,
            sequence: 2,
            offset: 0,
            transfer_at: 0,
            data_len: BLOCK as u64,
        })
        .with_flags(WRITE_TRANSFER);
    assert_eq!(area.call(write_from, &[]), 0);
    assert_eq!(area.read_into(53, len / 2), 0);
    assert_eq!(area.block(len / 2), &pattern(2, BLOCK)[..]);
    // Out-of-bounds straddle past the end of the transfer area fails with EINVAL.
    let straddle = Header::new(READ, 52)
        .with_body(&ReadBody {
            cell: area.cell,
            sequence: 1,
            offset: 0,
            len: (2 * page) as u64,
            transfer_at: (len - page) as u64,
        })
        .with_flags(READ_TRANSFER);
    assert_eq!(area.call(straddle, &[]), -Errno::EINVAL.raw());
    // Sealed against writes: no page of it punched out via fallocate or MADV_REMOVE (board 7411).
    let mode = libc::FALLOC_FL_PUNCH_HOLE | libc::FALLOC_FL_KEEP_SIZE;
    // SAFETY: Of what this test made.
    let punched = unsafe { libc::fallocate(area.file.as_raw_fd(), mode, 0, page as libc::off_t) };
    assert_eq!(punched, -1, "a page of the area punched out");
    assert_eq!(std::io::Error::last_os_error().raw_os_error(), Some(libc::EPERM));
    // SAFETY: Of the mapping, page-aligned.
    let removed = unsafe { libc::madvise(area.addr.cast(), page, libc::MADV_REMOVE) };
    assert_eq!(removed, -1, "a page of the area removed via MADV_REMOVE");
    assert_eq!(std::io::Error::last_os_error().raw_os_error(), Some(libc::EPERM));
}

/// Board 6881, board 11707: a transfer area whose pages were written and paged out to swap before
/// `TRANSFER` is still accepted by the one-shot `SEEK_HOLE` check (swap entries are non-holes in
/// shmem's xarray), and a read into pages swapped out before or after `TRANSFER` is served.
/// Ignored where shared memory may not be paged out: CI's runners page none out, though they have
/// swap; ubu1's zram takes it (`--run-ignored all`).
#[test]
#[ignore = "needs a host that pages shared memory out to swap: ubu1's zram, not CI's runners"]
#[cfg(target_os = "linux")]
fn transfer_areas_written_and_swapped_out_are_read_into() {
    let len = 1 << 20;
    let at_before = len / 4;
    let at_after = len / 2;
    let page = cladefs_core::pages::page_size() as usize;
    let span = BLOCK.max(page);
    let page_out = |addr: *mut u8, at: usize| {
        let mut resident = vec![1u8; span / page];
        // SAFETY: Of the mapping, page-aligned, a page or more of it.
        let paged = unsafe { addr.add(at) };
        // SAFETY: As above.
        assert_eq!(unsafe { libc::madvise(paged.cast(), span, libc::MADV_PAGEOUT) }, 0);
        // SAFETY: As above, a byte a page.
        assert_eq!(unsafe { libc::mincore(paged.cast(), span, resident.as_mut_ptr().cast()) }, 0);
        let meminfo = std::fs::read_to_string("/proc/meminfo").unwrap_or_default();
        let swap = meminfo.lines().filter(|line| line.starts_with("Swap")).collect::<Vec<_>>();
        assert!(resident.iter().all(|p| p & 1 == 0), "not paged out, the host's swap {swap:?}");
    };
    let mut area = ServedArea::with_setup(len, |_, addr| page_out(addr, at_before));
    assert_eq!(area.read_into(6, at_before), 0);
    assert_eq!(area.block(at_before), &pattern(2, BLOCK)[..]);
    page_out(area.addr, at_after);
    assert_eq!(area.read_into(7, at_after), 0);
    assert_eq!(area.block(at_after), &pattern(2, BLOCK)[..]);
}

/// doc-26, board 13541: a VM process is handed its tenant's arena and the default one read-only on
/// both Linux and macOS: it copies its guest's writes into memory of its own, and writes no page
/// the daemon's cache holds.
#[test]
fn vm_processes_are_handed_their_memory_read_only() {
    use crate::wire::*;
    host();
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("cladefsd.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    std::thread::spawn(move || serve(listener));
    let stream = UnixStream::connect(&socket).unwrap();
    let (sender, mut receiver) = (
        Sender::new(stream.try_clone().unwrap()).unwrap(),
        Receiver::new(stream.try_clone().unwrap()),
    );
    let open = Header::new(OPEN, 1)
        .with_body(&OpenBody { capacity: 1 << 24, version: VERSION, ..Default::default() })
        .with_flags(OPEN_CREATE | OPEN_DISK);
    let path = dir.path().join("store");
    let mut payload = std::os::unix::ffi::OsStrExt::as_bytes(path.as_os_str()).to_vec();
    payload.push(0);
    payload.extend_from_slice(cladefs_core::BUILD_COMMIT.as_bytes());
    sender.send(open, &payload, &[]).unwrap();
    let opened = receiver.receive(|| 0).unwrap().unwrap();
    assert_eq!((opened.header.status, opened.fds.len()), (0, 2));
    for fd in &opened.fds {
        use std::os::fd::AsRawFd;
        // SAFETY: Plain system call on a descriptor the message holds.
        let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFL) };
        assert_eq!(flags & libc::O_ACCMODE, libc::O_RDONLY, "handed writable");
    }
}

/// Board 13541, hotbed review 428 #2679: arena descriptors handed to VM processes (both the
/// tenant's own arena and the default/public arena) must be read-only on both Linux and macOS,
/// refusing `PROT_WRITE MAP_SHARED` mappings and direct `pwrite` calls while still allowing
/// `PROT_READ MAP_SHARED`.
#[test]
fn vm_processes_cannot_map_handed_arenas_writable() {
    use std::os::fd::AsRawFd as _;

    host();
    let dir = tempfile::tempdir().unwrap();
    let (client, served) = connect(&dir.path().join("store"), 1 << 24);
    let extent = ExtentId { cell: client.cell(), sequence: 1 };
    write(&client, extent, 0, &pattern(7, BLOCK)).unwrap();
    client.commit(None).unwrap();
    // Fault into the tenant arena so its backing object is non-empty on both Linux and macOS.
    assert_eq!(read(&client, extent, 0, BLOCK), Ok(pattern(7, BLOCK)));

    let ps = page_size() as usize;
    for (name, fd) in [
        ("tenant", client.physical_memory().as_raw_fd()),
        ("public", client.public_memory().as_raw_fd()),
    ] {
        // SAFETY: Attempts a shared writable mapping of the handed read-only arena descriptor.
        let rw = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                ps,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                fd,
                0,
            )
        };
        assert_eq!(
            rw,
            libc::MAP_FAILED,
            "{name} arena descriptor must refuse PROT_WRITE MAP_SHARED"
        );
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::EACCES),
            "{name} arena writable MAP_SHARED must fail with EACCES"
        );
        // SAFETY: Attempts `pwrite` on the handed read-only arena descriptor.
        let wrote = unsafe { libc::pwrite(fd, [0xAAu8; 4].as_ptr().cast(), 4, 0) };
        assert_eq!(wrote, -1, "{name} arena descriptor must refuse pwrite");
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::EBADF),
            "{name} arena pwrite must fail with EBADF"
        );
    }
    // SAFETY: Verifies `PROT_READ MAP_SHARED` still succeeds on the non-empty tenant arena fd.
    let ro = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            ps,
            libc::PROT_READ,
            libc::MAP_SHARED,
            client.physical_memory().as_raw_fd(),
            0,
        )
    };
    assert_ne!(
        ro,
        libc::MAP_FAILED,
        "tenant arena descriptor must allow PROT_READ MAP_SHARED: {}",
        std::io::Error::last_os_error()
    );
    // SAFETY: Unmaps the read-only mapping created immediately above.
    assert_eq!(unsafe { libc::munmap(ro, ps) }, 0);
    drop(client);
    served.join().unwrap();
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
    let deadline = std::time::Instant::now() + cladefs_core::evidence::RECORDED_FOR;
    let recorded = loop {
        let read = control(bucket_cell::evidence::read(&*bucket, of, &keys)).unwrap();
        if !read.recordings.is_empty() || std::time::Instant::now() > deadline {
            break read;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    };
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
    let deadline = std::time::Instant::now() + cladefs_core::evidence::RECORDED_FOR;
    let counted = loop {
        let counted = cladefs_core::stats::stats().since(&before);
        if counted.predicted_read >= 2 || std::time::Instant::now() > deadline {
            break counted;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    };
    assert_eq!(measured(&counted), (2, (2, 0, 0)));
    assert_eq!(counted.prefetch_page_ins, 0, "nothing read into memory for a device");
    assert!(two.open_cell().records_reads(), "counted before its boot's window ended");
    drop(two);
    control(daemon.embedded_work.done());
    assert_eq!(measured(&cladefs_core::stats::stats().since(&before)), (2, (2, 0, 0)));
}

/// A memory object of `len` bytes, as a daemon hands its VM processes its arenas.
#[cfg(target_os = "linux")]
fn memfd(len: u64) -> std::fs::File {
    // SAFETY: The name is a C string.
    let fd = unsafe { libc::memfd_create(c"memory".as_ptr(), libc::MFD_CLOEXEC) };
    assert!(fd >= 0);
    // SAFETY: Just created, and owned here.
    let file = std::fs::File::from(unsafe {
        <std::os::fd::OwnedFd as std::os::fd::FromRawFd>::from_raw_fd(fd)
    });
    file.set_len(len).unwrap();
    file
}

/// A memory object of `len` bytes, as [`memfd`] is on Linux: on macOS, which has no memfd, a file
/// unlinked as it is made, as the daemon's arenas there are (`slabs`).
#[cfg(not(target_os = "linux"))]
fn memfd(len: u64) -> std::fs::File {
    let file = tempfile::tempfile().unwrap();
    file.set_len(len).unwrap();
    file
}

/// TASK-79.43: a window's mappings, a snapshot's, more of them than one message's most bytes of
/// payload hold, arrive whole: a daemon's reply holds as many as a window of its size can have,
/// which its VM process takes. Here a daemon of the test's answers the cell's opening, its
/// window's, and its mappings', a page each, past `MAX_PAYLOAD`.
#[test]
#[cfg(target_os = "linux")]
fn window_mappings_past_a_messages_payload_arrive() {
    use crate::wire::*;
    use std::os::fd::AsFd;
    let ps = page_size();
    // More than a message's payload, and its header's room past it, hold.
    let count = (MAX_PAYLOAD + size_of::<Header>() as u64) / 48 + 1;
    let (stream, daemon) = UnixStream::pair().unwrap();
    let answering = std::thread::spawn(move || {
        let (sender, mut receiver) =
            (Sender::new(daemon.try_clone().unwrap()).unwrap(), Receiver::new(daemon));
        let (own, public) = (memfd(ps), memfd(ps));
        while let Ok(Some(request)) = receiver.receive(|| 0) {
            let mut reply = Header::new(REPLY, request.header.id);
            let (mut payload, mut fds) = (Vec::new(), Vec::new());
            match request.header.kind {
                OPEN => {
                    reply.set_body(&opened_body(7));
                    payload = 0u64.to_le_bytes().to_vec();
                    fds = vec![own.as_fd(), public.as_fd()];
                }
                MAPPINGS => {
                    payload = (0..count)
                        .flat_map(|page| [page * ps, ps, 0, 0, 0, MAPPING_ZEROS])
                        .flat_map(u64::to_le_bytes)
                        .collect();
                }
                TRANSFER | WINDOW => {}
                _ => reply.status = -Errno::EINVAL.raw(),
            }
            sender.send(reply, &payload, &fds).unwrap();
        }
    });
    let client = CellClient::over(stream, Path::new("store"), Opening::Create(1 << 20, Kind::Disk));
    let client = client.unwrap();
    let size = count * ps;
    // SAFETY: Reserves the window's memory, which the test leaks: the window maps it while the
    // process lives.
    let memory = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            size as usize,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_NORESERVE,
            -1,
            0,
        )
    };
    assert_ne!(memory, libc::MAP_FAILED);
    let memory = NonNull::new(memory.cast()).unwrap();
    // SAFETY: The memory is the test's, and outlives the cell.
    unsafe { client.create_dax_window_in_host_memory(memory, size, None, 1) }.unwrap();
    let mappings = client.window_mappings().unwrap();
    assert_eq!(mappings.len() as u64, count);
    let last = cladefs_core::WindowMapping {
        window_offset: (count - 1) * ps,
        len: ps,
        contents: cladefs_core::MappingContents::Zeros,
    };
    assert_eq!(mappings.last(), Some(&last));
    drop(client);
    answering.join().unwrap();
}

/// A VM process's connection to the daemon at `socket`, made by hand, as one that keeps to no
/// protocol makes it: its cell at `path` opened, created with `capacity` bytes, and its cell.
fn raw_connection(
    socket: &Path,
    path: &Path,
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
        .with_flags(OPEN_CREATE | OPEN_DISK);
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
fn shut(error: &std::io::Error) -> bool {
    use std::io::ErrorKind::{BrokenPipe, ConnectionReset};
    matches!(error.kind(), BrokenPipe | ConnectionReset)
}

/// Asserts the daemon let go of the VM process whose connection `sender` sends on and `stream` is,
/// `within` what the caller's case allows for what it has the daemon do first: it hangs up, and
/// shuts the connection, so that what the VM process sends then fails, as a send of
/// [`send_until_let_go`]'s may (TASK-240).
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

/// Asserts the daemon at the other end of `stream` hangs up within `within`, though this end may
/// not have read what it sent: `POLLRDHUP` on Linux; on macOS, which has none, the stream
/// readable within `within`, then its kqueue's end of what the daemon sends (`wire::hung_up`).
pub(super) fn assert_hung_up(stream: &UnixStream, within: std::time::Duration) {
    use std::os::fd::AsRawFd;
    #[cfg(target_os = "linux")]
    let events = libc::POLLRDHUP;
    #[cfg(not(target_os = "linux"))]
    let events = libc::POLLIN;
    let mut hung_up = libc::pollfd { fd: stream.as_raw_fd(), events, revents: 0 };
    let within = libc::c_int::try_from(within.as_millis()).unwrap();
    // SAFETY: Polls the stream, which the caller keeps open, for `within` at most.
    let ready = unsafe { libc::poll(&mut hung_up, 1, within) };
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

/// How many bytes `stream` has received that are not read yet.
fn unread(stream: &UnixStream) -> usize {
    use std::os::fd::AsRawFd;
    let mut unread: libc::c_int = 0;
    // SAFETY: Reads the count into `unread`.
    assert_eq!(unsafe { libc::ioctl(stream.as_raw_fd(), libc::FIONREAD, &mut unread) }, 0);
    unread as usize
}

/// TASK-79.16: a VM process that stops reading what the daemon sends it holds up no other: as the
/// daemon's reply to it waits for room in its socket, another VM process opening its cell is
/// refused at once (`EBUSY`), and another's cell opens.
#[test]
fn vm_processes_that_stop_reading_hold_up_no_other() {
    use crate::wire::*;
    host();
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("cladefsd.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    // Run on an isolated daemon instance so parallel tests do not contend on `Daemon::process()`
    // (board 16570).
    let daemon = crate::Daemon::with_host(std::sync::Arc::clone(cladefs_core::Host::process()));
    let serving = std::sync::Arc::clone(&daemon);
    let serve_handle = std::thread::spawn(move || serving.serve(listener));

    // Measure an unstalled cell open on this host so the deadlock bound scales under heavy CI
    // load rather than depending on a fixed 10 s wall-clock budget (board 16570).
    let baseline_path = dir.path().join("baseline");
    let baseline_start = std::time::Instant::now();
    let baseline_client = CellClient::connect(&socket, &baseline_path, 1 << 24).unwrap();
    let baseline = baseline_start.elapsed();
    drop(baseline_client);

    let path = dir.path().join("store");
    let (sender, mut receiver, stream, cell) = raw_connection(&socket, &path, 1 << 24);
    // An extent, read back whole in one reply, many times what the socket holds, which it never
    // reads.
    let len = 4 << 20;
    let written = Header::new(WRITE, 2).with_body(&WriteBody {
        cell,
        sequence: 1,
        data_len: len as u64,
        ..Default::default()
    });
    sender.send(written, &pattern(1, len), &[]).unwrap();
    assert_eq!(receiver.receive(|| 0).unwrap().unwrap().header.status, 0);
    let read = Header::new(READ, 3).with_body(&ReadBody {
        cell,
        sequence: 1,
        offset: 0,
        len: len as u64,
        transfer_at: 0,
    });
    sender.send(read, &[], &[]).unwrap();
    while unread(&stream) == 0 {
        std::thread::yield_now();
    }

    let wait = std::time::Duration::from_secs(30).max(baseline.saturating_mul(20));
    let opening = path.clone();
    let (busy_socket, other_socket) = (socket.clone(), socket.clone());
    let busy = within(wait, move || {
        CellClient::connect(&busy_socket, &opening, 1 << 24).err().and_then(|e| e.errno())
    });
    assert_eq!(busy, Ok(Some(Errno::EBUSY)), "opening the cell waited for its VM process");
    let other = dir.path().join("other");
    let opened = within(wait, move || {
        CellClient::connect(&other_socket, &other, 1 << 24).map(|client| client.cell())
    });
    assert!(matches!(opened, Ok(Ok(_))), "another cell's opening waited: {opened:?}");
    // Confirm the stalled reader's reply remained unread in its socket throughout both opens.
    assert!(
        unread(&stream) > 0,
        "stalled VM connection must still have unread reply bytes after both opens completed"
    );
    drop((sender, receiver, stream));
    daemon.block_on(daemon.drain(std::time::Duration::from_secs(5))).unwrap();
    let _ = serve_handle.join();
}

/// TASK-79.16: a VM process that leaves what the daemon sends it unread, past what a connection
/// may hold, is let go, rather than held without end in the daemon's memory, or its threads: here
/// replies to its reads, half a gibibyte of them.
#[test]
fn vm_processes_that_leave_replies_unread_are_let_go() {
    use crate::wire::*;
    host();
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("cladefsd.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    std::thread::spawn(move || serve(listener));
    let (sender, mut receiver, stream, cell) =
        raw_connection(&socket, &dir.path().join("store"), 1 << 24);
    let len = 8 << 20;
    let written = Header::new(WRITE, 2).with_body(&WriteBody {
        cell,
        sequence: 1,
        data_len: len as u64,
        ..Default::default()
    });
    sender.send(written, &pattern(1, len), &[]).unwrap();
    assert_eq!(receiver.receive(|| 0).unwrap().unwrap().header.status, 0);
    let reads = (3..67).map(|id| {
        Header::new(READ, id).with_body(&ReadBody {
            cell,
            sequence: 1,
            offset: 0,
            len: len as u64,
            transfer_at: 0,
        })
    });
    send_until_let_go(&sender, reads);
    assert_let_go(&sender, &stream, WAIT);
    drop((sender, receiver, stream));
}

/// TASK-150.3: a window of any size a VM process names makes the daemon no more room for it: past
/// what the protocol bounds, it is let go still, here for half a gibibyte of replies it leaves
/// unread, behind a window's worth of mappings of all the bits a word has.
#[test]
fn vm_processes_naming_vast_windows_are_let_go_all_the_same() {
    use crate::wire::*;
    host();
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("cladefsd.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    std::thread::spawn(move || serve(listener));
    let (sender, mut receiver, stream, cell) =
        raw_connection(&socket, &dir.path().join("store"), 1 << 24);
    let window = Header::new(WINDOW, 2)
        .with_body(&WindowBody { size: 1 << 60, budget: 0 })
        .with_flags(WINDOW_COPYING);
    let answered = call(&sender, &mut receiver, window, &[]).header.status;
    let len = 8 << 20;
    let written = Header::new(WRITE, 3).with_body(&WriteBody {
        cell,
        sequence: 1,
        data_len: len as u64,
        ..Default::default()
    });
    assert_eq!(call(&sender, &mut receiver, written, &pattern(1, len)).header.status, 0);
    let reads = (4..68).map(|id| {
        Header::new(READ, id).with_body(&ReadBody {
            cell,
            sequence: 1,
            offset: 0,
            len: len as u64,
            transfer_at: 0,
        })
    });
    send_until_let_go(&sender, reads);
    assert_let_go(&sender, &stream, WAIT);
    assert_eq!(answered, -Errno::EINVAL.raw());
    drop((sender, receiver, stream));
}

/// TASK-150.3: a window as large as the daemon makes room for is one it serves.
#[test]
fn windows_go_up_to_the_most_the_daemon_makes_room_for() {
    use crate::wire::*;
    host();
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("cladefsd.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    std::thread::spawn(move || serve(listener));
    for (name, size, status) in
        [("past", MAX_WINDOW + page_size(), -Errno::EINVAL.raw()), ("largest", MAX_WINDOW, 0)]
    {
        let (sender, mut receiver, _stream, _) =
            raw_connection(&socket, &dir.path().join(name), 1 << 24);
        // cladefs: a writer's, copying on write (backlog doc-13).
        let window = Header::new(WINDOW, 2)
            .with_body(&WindowBody { size, budget: 0 })
            .with_flags(WINDOW_COPYING);
        assert_eq!(call(&sender, &mut receiver, window, &[]).header.status, status, "{name}");
    }
}

/// TASK-150.4: a VM process opening a fork of a version that doesn't exist, in its tenant's
/// directory, names another tenant's cell: it gets nothing of it, and the cell's writer is left as
/// it was. Its tenant's cells are its directory's: what the bucket holds has no tenant.
#[test]
fn tenants_take_no_cell_by_naming_it() {
    host();
    let dir = tempfile::tempdir().unwrap();
    let tenant = |name: &str, id: u64| {
        let cells = dir.path().join(name);
        std::fs::create_dir(&cells).unwrap();
        let tenant = crate::server::Tenant::new(id, &cells).unwrap();
        let socket = dir.path().join(format!("{name}.sock"));
        let listener = UnixListener::bind(&socket).unwrap();
        std::thread::spawn(move || crate::server::serve_tenant(listener, tenant));
        (cells, socket)
    };
    let (ours, our_socket) = tenant("ours", 1);
    let (theirs, their_socket) = tenant("theirs", 2);
    let client = CellClient::connect(&their_socket, theirs.join("store"), 1 << 24).unwrap();
    let extent = ExtentId { cell: client.cell(), sequence: 1 };
    write(&client, extent, 0, &pattern(4, BLOCK)).unwrap();
    client.commit(Some(b"theirs")).unwrap();

    let version = client.make_version().unwrap();
    let restored = ours.join("restored");
    let opened = CellClient::connect_forked(&our_socket, &restored, version, 1 << 24);
    assert_eq!(opened.map(drop).map_err(|error| error.errno()), Err(Some(Errno::EACCES)));
    assert!(!restored.exists(), "a restore of another tenant's version not shared made a cell");
    let later = ExtentId { cell: client.cell(), sequence: 2 };
    assert_eq!(write(&client, later, 0, &pattern(5, BLOCK)), Ok(()));
    assert_eq!(client.commit(None), Ok(()));
    assert_eq!(read(&client, extent, 0, BLOCK), Ok(pattern(4, BLOCK)));
}

/// Board 2770 (TASK-664): a granted tenant restoring another tenant's version not shared into a
/// cell of its own already there is refused, as a restore into a new cell is, and the version's
/// cell is never opened for it. `open_held` asks `cells::at_version` whether the cell there holds
/// the version's state before any check that the version is shared (`lifecycle`'s, on forks
/// alone): it opens and recovers the other tenant's version, and answers `Ok` if the cell holds
/// what the version does and `EEXIST` if not, an oracle of another tenant's state.
#[test]
fn restores_into_existing_cells_open_no_unshared_version_of_another_tenant() {
    host();
    let dir = tempfile::tempdir().unwrap();
    let daemon = crate::Daemon::process();
    daemon.configure_disks(&[dir.path().join("disk0")]).unwrap();
    let (their_socket, our_socket) =
        (serve_tenant_at(dir.path(), 1), serve_tenant_at(dir.path(), 2));
    let theirs = CellClient::connect(&their_socket, "0/0", 1 << 24).unwrap();
    theirs.commit(Some(b"theirs")).unwrap();
    let version = theirs.make_version().unwrap();
    assert_eq!(version.tenant, 1);
    let their_cell = cladefs_core::CellId { tenant: version.tenant, id: version.cell };
    // Tenant 2's cells: one holding what the version does, one another state.
    let ours = |root: &[u8]| {
        let client = CellClient::connect(&our_socket, "0/0", 1 << 24).unwrap();
        client.commit(Some(root)).unwrap();
        let cell = cladefs_core::CellId { tenant: 2, id: client.cell() }.to_string();
        drop(client);
        cell
    };
    let (same, other) = (ours(b"theirs"), ours(b"ours"));

    let opens = daemon.kept_opens.load(std::sync::atomic::Ordering::Relaxed);
    let restored = |at: &str| {
        let restored = CellClient::connect_forked(&our_socket, at, version, 1 << 24);
        restored.map(drop).map_err(|error| error.errno())
    };
    let answers = (restored(&same), restored(&other));
    let opened = daemon.kept_opens.load(std::sync::atomic::Ordering::Relaxed) - opens;
    assert_eq!(
        (answers, opened),
        ((Err(Some(Errno::EACCES)), Err(Some(Errno::EACCES))), 0),
        "(restores into the cell holding the version's state, into the other), the version's \
         cell opened"
    );

    // Even after tenant 1 opens its own unshared version (populating the daemon's kept-version
    // cache), tenant 2 must still be refused with EACCES rather than hitting the kept fast path.
    let own_restore = CellClient::connect_forked(&their_socket, "0/0", version, 1 << 24).unwrap();
    drop(own_restore);
    assert_eq!(
        (restored(&same), restored(&other)),
        (Err(Some(Errno::EACCES)), Err(Some(Errno::EACCES))),
        "kept unshared version must still be refused cross-tenant"
    );

    // Review 417 #2594: a denied cross-tenant restore must authorize BEFORE removing any
    // unfinished destination directory or allocating a new managed cell ID.
    let unmade_cell = cladefs_core::CellId { tenant: 2, id: 0xfeed };
    let disk = daemon.disk_pool().unwrap().pick_disk().unwrap();
    let unmade_dir = crate::disks::DiskPool::cell_path(&disk, unmade_cell);
    std::fs::create_dir_all(&unmade_dir).unwrap();
    let marker = unmade_dir.join("incomplete");
    std::fs::write(&marker, b"partial").unwrap();
    assert_eq!(
        restored(&unmade_cell.to_string()),
        Err(Some(Errno::EACCES)),
        "denied cross-tenant restore into unfinished destination must fail EACCES"
    );
    assert!(
        marker.exists(),
        "denied cross-tenant restore must not remove an unfinished destination directory"
    );
    std::fs::remove_dir_all(&unmade_dir).unwrap();

    // Positive control: once tenant 1 shares the version, tenant 2's restore into the matching
    // cell succeeds and into the diverging cell returns EEXIST.
    let their_path =
        daemon.disk_pool().unwrap().find_cell(their_cell).unwrap().expect("victim cell path");
    control(crate::cells::share_version(daemon, their_path, version.version, true)).unwrap();
    assert_eq!((restored(&same), restored(&other)), (Ok(()), Err(Some(Errno::EEXIST))));

    // Hotbed review 701 #4343: the version's cell shredded by another host, whose word of it this
    // daemon has not had yet, the version kept open here: a ForkCell of it into a cell of tenant
    // 2's is refused before its child opens on this host's copy of the version (a local fork,
    // board 16305), its protocol's check of the head too late for what the child read meanwhile.
    let bucket = crate::storage::daemon_bucket_on(daemon).unwrap();
    control(bucket_cell::keys::shred(&*bucket, their_cell)).unwrap();
    let disk = daemon.disk_pool().unwrap().pick_disk().unwrap();
    let forked = control(crate::cells::fork_local(
        daemon,
        (their_cell, version.version, Some(2)),
        (&disk, 2),
        (None, 0),
    ));
    assert_eq!(forked.map(drop).map_err(|err| err.errno), Err(Errno::EACCES));
    drop(theirs);
}

/// TASK-150.5: a connection has one cell, however many `OPEN`s its VM process has in flight: the
/// second, as the first waits for its cell's last holder to let it go, is refused, holding
/// nothing, and both cells open for others once the connection goes.
#[test]
fn connections_open_one_cell_at_a_time() {
    use crate::cells::{cell_dir_key, table};
    use crate::wire::*;
    use std::os::unix::ffi::OsStrExt as _;
    host();
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("cladefsd.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    std::thread::spawn(move || serve(listener));
    let (first, second) = (dir.path().join("first"), dir.path().join("second"));
    let key = cell_dir_key(&first);
    let held = table().hold(&key, None).unwrap();

    let stream = UnixStream::connect(&socket).unwrap();
    let sender = Sender::new(stream.try_clone().unwrap()).unwrap();
    let mut receiver = Receiver::new(stream.try_clone().unwrap());
    let open = |id| {
        Header::new(OPEN, id)
            .with_body(&OpenBody { capacity: 1 << 24, version: VERSION, ..Default::default() })
            .with_flags(OPEN_CREATE | OPEN_DISK)
    };
    let open_payload = |path: &Path| {
        let mut payload = path.as_os_str().as_bytes().to_vec();
        payload.push(0);
        payload.extend_from_slice(cladefs_core::BUILD_COMMIT.as_bytes());
        payload
    };
    sender.send(open(1), &open_payload(&first), &[]).unwrap();
    while !table().is_waited_for(&key) {
        std::thread::yield_now();
    }
    let second_opened = call(&sender, &mut receiver, open(2), &open_payload(&second));
    drop(held);
    let first_opened = receiver.receive(|| 0).unwrap().unwrap();
    let statuses =
        (first_opened.header.id, first_opened.header.status, second_opened.header.status);
    stream.shutdown(std::net::Shutdown::Both).unwrap();
    drop((sender, receiver, stream));

    let (opening, reopened_first, reopened_second) =
        (socket.clone(), first.clone(), second.clone());
    let opened = within(std::time::Duration::from_secs(30), move || {
        reopened(&opening, &reopened_first);
        reopened(&opening, &reopened_second);
    });
    assert_eq!(opened, Ok(()), "a cell stayed held once its connection went");
    assert_eq!(statuses, (1, 0, -Errno::EBUSY.raw()));
}

/// TASK-79.16: a tenant's VM processes, the default tenant's too, have so many connections at
/// most: one past them is closed as it comes; once one goes, another is served. The first of them
/// is served here, as tests' connections are, which says when it is done ([`serve_connection`]).
#[test]
fn tenants_connections_are_bounded() {
    host();
    crate::raise_open_files_limit().unwrap();
    // cladefs: a tenant's most connections 256, not 4096, whose ends this process would hold
    // past macOS's 10,240 files a process (board 13850); the daemon's most past them, whatever
    // the host's limit of open files gives it: macOS's (`kern.maxfilesperproc`) gave it 1016
    // (board 13065).
    const TENANTS: usize = 256;
    crate::server::TENANT_CONNECTIONS_GIVEN.set(TENANTS).unwrap();
    let given = (Some(2 * TENANTS), crate::server::RESERVED_CONNECTIONS);
    crate::server::CONNECTION_LIMITS_GIVEN.set(given).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("cladefsd.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    std::thread::spawn(move || serve(listener));
    // Served once its cell is open.
    let (ours, theirs) = UnixStream::pair().unwrap();
    let serving = std::thread::spawn(move || serve_connection(theirs, default_tenant().unwrap()));
    let first =
        CellClient::over(ours, &dir.path().join("first"), Opening::Create(1 << 20, Kind::Disk));
    let first = first.unwrap();
    let connected: Vec<UnixStream> = (1..TENANTS).map(|_| connect_queued(&socket)).collect();
    let past = connect_queued(&socket);
    // Board 13873 / 15907: refused connections send a `Told::Refused` frame naming the limit
    // before closing with EOF.
    let closed = within(std::time::Duration::from_secs(10), move || {
        let mut rx = crate::wire::Receiver::new(past);
        let msg = rx
            .receive(|| 0)
            .map_err(|err| err.kind())?
            .expect("refused connection must send Told::Refused before closing");
        let told = crate::codec::Told::decode(&msg.header, &msg.payload).expect("valid Told frame");
        let eof = rx.receive(|| 0).map_err(|err| err.kind())?;
        Ok::<_, std::io::ErrorKind>((told, eof.is_none()))
    });
    match closed {
        Ok(Ok((crate::codec::Told::Refused { reason }, true))) => {
            assert!(
                reason.contains(&format!("its tenant has {TENANTS}")),
                "unexpected refusal reason: {reason}"
            );
        }
        other => {
            panic!("a connection past the tenant's was served or did not refuse cleanly: {other:?}")
        }
    }

    drop(first);
    serving.join().unwrap();
    let opened = CellClient::connect(&socket, dir.path().join("store"), 1 << 20);
    assert_eq!(opened.map(drop).map_err(|error| error.errno()), Ok(()), "no connection served");
    drop(connected);
}

/// A connection to the listener at `socket`, once its queue of connections not accepted yet has
/// room: macOS refuses one past it (`ECONNREFUSED`, its `kern.ipc.somaxconn` of 128), where
/// Linux holds it until the queue has room.
fn connect_queued(socket: &Path) -> UnixStream {
    loop {
        match UnixStream::connect(socket) {
            Err(err) if err.kind() == std::io::ErrorKind::ConnectionRefused => {
                std::thread::yield_now();
            }
            connected => return connected.unwrap(),
        }
    }
}

/// The cell at `path`, once the connection that had it open let it go.
fn reopened(socket: &Path, path: &Path) -> CellClient {
    loop {
        match CellClient::connect(socket, path, 1 << 24) {
            Err(error) if error.errno() == Some(Errno::EBUSY) => std::thread::yield_now(),
            opened => break opened.unwrap(),
        }
    }
}

/// The stack a cell's opening fits in, in a debug build: a quarter of the 2 MiB a runtime thread of
/// cladefsd's has, on which a VM process's opening runs, its connection's layers above it.
const OPENING_STACK: usize = 512 << 10;

/// board 16379: a cell's opening, a new cell's making and an existing cell's, runs within
/// [`OPENING_STACK`] of a thread's stack, so that its futures growing (each held inline is copied,
/// wrapper by wrapper, onto the stack of what polls it) fails here before it overflows cladefsd's
/// runtime threads, as it did once a new cell came to be made on its host (board 16305): about 30
/// tests aborted. And the opening future the daemon's callers wait on is a box's, so that waiting
/// on it at many places, as a VM process's opening does, costs its caller's stack nothing.
#[test]
fn cells_open_within_a_bounded_stack() {
    host();
    let dir = tempfile::tempdir().unwrap();
    let daemon = crate::Daemon::process().clone();
    let path = dir.path().join("store");
    let waited = crate::cells::open_cell_at(&daemon, &path, None, None);
    assert!(std::mem::size_of_val(&waited) <= 1024, "{}", std::mem::size_of_val(&waited));
    drop(waited);
    let opening = std::thread::Builder::new().stack_size(OPENING_STACK).spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        runtime.block_on(async {
            let new = crate::cells::New {
                capacity: 1 << 24,
                kind: Kind::Disk,
                tenant: cladefs_core::host_cell::DEFAULT_TENANT,
                cell: None,
                ephemeral: false,
            };
            let made = crate::cells::open_cell_at(&daemon, &path, Some(new), None).await?;
            made.close().await;
            let opened = crate::cells::open_cell_at(&daemon, &path, None, None).await?;
            opened.close().await;
            Ok::<_, Errno>(())
        })
    });
    assert_eq!(opening.unwrap().join().unwrap(), Ok(()));
}

/// Hotbed review 704 #4367: a version of the default tenant's, whose versions fork into any
/// tenant's cells unshared, kept open here, its cell then shredded by another host whose word of
/// it this daemon has not had: a ForkCell of it into a cell of another tenant's is refused before
/// its child opens on this host's copy of the version.
#[test]
fn shredded_default_tenant_versions_fork_into_no_other_tenant() {
    host();
    let dir = tempfile::tempdir().unwrap();
    let daemon = crate::Daemon::process();
    daemon.configure_disks(&[dir.path().join("disk0")]).unwrap();
    let socket = serve_tenant_at(dir.path(), cladefs_core::host_cell::DEFAULT_TENANT);
    let made = CellClient::connect(&socket, "0/0", 1 << 24).unwrap();
    made.commit(Some(b"base")).unwrap();
    let version = made.make_version().unwrap();
    let cell = cladefs_core::CellId { tenant: version.tenant, id: version.cell };
    assert_eq!(cell.tenant, cladefs_core::host_cell::DEFAULT_TENANT);
    // Named in its cell's head, uploaded: another tenant forks only a version its head names.
    let path = daemon.disk_pool().unwrap().find_cell(cell).unwrap().expect("the base's path");
    control(crate::cells::sync(daemon, path)).unwrap();
    let disk = daemon.disk_pool().unwrap().pick_disk().unwrap();
    let fork = || {
        let forking = crate::cells::fork_local(
            daemon,
            (cell, version.version, Some(2)),
            (&disk, 2),
            (None, 0),
        );
        control(forking).map(drop).map_err(|err| err.errno)
    };
    // Kept open by a fork into tenant 2's cell, as the version is not shredded yet.
    assert_eq!(fork(), Ok(()));
    let bucket = crate::storage::daemon_bucket_on(daemon).unwrap();
    control(bucket_cell::keys::shred(&*bucket, cell)).unwrap();
    assert_eq!(fork(), Err(Errno::EACCES));
    drop(made);
}

/// TASK-92.13, TASK-141.3: a VM process's frees of many extents in one request never reach a daemon
/// older than that request, which knows `FREE` alone, and would free the first, ignoring the flags
/// and payload it doesn't know, the rest leaked, success said: a daemon of another wire version,
/// an older one saying none, the VM process refuses as it opens its cell, closing the connection
/// on it, naming both versions. The daemon here is one by hand, as a daemon before TASK-92.13
/// served. Before TASK-141.3, the VM process opened its cell, and its `FREE_MANY` failed with
/// the daemon's `EINVAL`.
#[test]
fn daemons_of_other_wire_versions_are_refused() {
    use crate::wire::*;
    use std::os::fd::AsFd;
    let ps = page_size();
    let (stream, daemon) = UnixStream::pair().unwrap();
    let answering = std::thread::spawn(move || {
        let (sender, mut receiver) =
            (Sender::new(daemon.try_clone().unwrap()).unwrap(), Receiver::new(daemon));
        let (own, public) = (memfd(ps), memfd(ps));
        let mut served = Vec::new();
        while let Ok(Some(request)) = receiver.receive(|| 0) {
            let mut reply = Header::new(REPLY, request.header.id);
            let mut fds = Vec::new();
            served.push(request.header.kind);
            match request.header.kind {
                // As a daemon of no wire version replied: its version 0.
                OPEN => {
                    reply.set_body(&OpenedBody {
                        cell: 7,
                        tenant: 0,
                        arena: 1,
                        flags: 0,
                        max_map_count: 0,
                        version: 0,
                    });
                    fds = vec![own.as_fd(), public.as_fd()];
                }
                _ => reply.status = -Errno::EINVAL.raw(),
            }
            sender.send(reply, &[], &fds).unwrap();
        }
        served
    });
    let refused =
        CellClient::over(stream, Path::new("store"), Opening::Create(1 << 20, Kind::Disk));
    let refused = refused.err().expect("a daemon of another wire version refused");
    assert_eq!(refused.errno(), Some(Errno::EPROTONOSUPPORT));
    assert_eq!(
        format!("{refused:#}"),
        format!(
            "opening cell store: the extent daemon is of wire version 0, this VM \
             process of {VERSION}: EPROTONOSUPPORT (errno 93)"
        )
    );
    // Closed on, once it opened: nothing else asked of it.
    assert_eq!(answering.join().unwrap(), [OPEN]);
}

/// TASK-141.3: a daemon refuses a VM process of another wire version as it opens its cell, with
/// `EPROTONOSUPPORT` and its own version, whatever else its `OPEN` holds, and opens nothing for it;
/// a VM process of its own version, after, it serves. Before, nothing said a version: a VM process
/// of another build was served, its requests read as this one has them.
#[test]
fn vm_processes_of_other_wire_versions_are_refused() {
    use crate::wire::*;
    host();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("store");
    let (stream, server) = UnixStream::pair().unwrap();
    let served = std::thread::spawn(move || serve_connection(server, default_tenant().unwrap()));
    let (sender, mut receiver) = (
        Sender::new(stream.try_clone().unwrap()).unwrap(),
        Receiver::new(stream.try_clone().unwrap()),
    );
    let named = std::os::unix::ffi::OsStrExt::as_bytes(path.as_os_str());
    for (id, other) in [(1, 0), (2, VERSION + 1), (3, u64::MAX)] {
        // Flags this version doesn't know, as another's OPEN may have.
        for flags in [OPEN_CREATE, u32::MAX] {
            let open = Header::new(OPEN, id)
                .with_body(&OpenBody { capacity: 1 << 24, version: other, ..Default::default() })
                .with_flags(flags);
            sender.send(open, named, &[]).unwrap();
            let reply = receiver.receive(|| 0).unwrap().unwrap();
            let said = (reply.header.id, reply.header.status, crate::codec::version(&reply.header));
            assert_eq!(said, (id, -Errno::EPROTONOSUPPORT.raw(), VERSION), "{other}, {flags:#x}");
            assert!(reply.fds.is_empty());
        }
    }
    assert!(!path.exists(), "a cell was made for a VM process of another version");
    drop((sender, receiver, stream));
    served.join().unwrap();
    let (client, served) = connect(&path, 1 << 24);
    assert_eq!(client.info().map(|info| info.capacity), Ok(1 << 24));
    drop(client);
    served.join().unwrap();
}

/// What a daemon by hand replies to an `OPEN`, of its cell of `cell`: the default arena's memory
/// its own, as of the default tenant, and its wire version this one.
fn opened_body(cell: u64) -> crate::wire::OpenedBody {
    let arena = cladefs_core::pages::ArenaId(1);
    crate::codec::Opened {
        cell,
        tenant: 0,
        arena,
        max_map_count: None,
        ephemeral: false,
        capacity: 0,
    }
    .to_body()
}

/// A memory bucket whose reads wait while they are held ([`GatedReads::hold`]): what
/// makes a page-in's fetch from object storage wait as long as a test needs.
#[derive(Debug)]
struct GatedReads {
    memory: object_store::memory::InMemory,
    held: tokio::sync::watch::Sender<bool>,
    /// The reads waiting.
    waiting: std::sync::atomic::AtomicUsize,
}

impl std::fmt::Display for GatedReads {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "gated reads")
    }
}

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

/// TASK-79.16: a `READ` asking for more bytes than a message holds is refused (`EINVAL`), and its
/// VM process served on, whatever it asks for: here more than what a request's bytes of stream
/// data count, the payload it carries and what it asks for, may add up to.
#[test]
fn reads_past_a_messages_payload_are_refused() {
    use crate::wire::*;
    host();
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("cladefsd.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    std::thread::spawn(move || serve(listener));
    let (sender, mut receiver, _stream, cell) =
        raw_connection(&socket, &dir.path().join("store"), 1 << 24);
    let body = ReadBody { cell, sequence: 1, offset: 0, len: u64::MAX, transfer_at: 0 };
    sender.send(Header::new(READ, 2).with_body(&body), &[], &[]).unwrap();
    let refused = receiver.receive(|| 0).unwrap().expect("the daemon let the VM process go");
    assert_eq!((refused.header.id, refused.header.status), (2, -Errno::EINVAL.raw()));
    sender.send(Header::new(INFO, 3), &[], &[]).unwrap();
    let info = receiver.receive(|| 0).unwrap().expect("the daemon let the VM process go");
    assert_eq!((info.header.id, info.header.status), (3, 0));
}

/// Sends `header` and `payload`, a request, through `sender`, and returns its reply, which
/// `receiver` receives, the stage operations before it acknowledged, as a VM process makes them.
fn call(
    sender: &crate::wire::Sender,
    receiver: &mut crate::wire::Receiver,
    header: crate::wire::Header,
    payload: &[u8],
) -> crate::wire::Message {
    use crate::wire::*;
    sender.send(header, payload, &[]).unwrap();
    loop {
        let message = receiver.receive(|| 0).unwrap().expect("the daemon let the VM process go");
        match message.header.kind {
            REPLY => {
                assert_eq!(message.header.id, header.id, "a reply out of order");
                return message;
            }
            _ if message.header.flags & STAGE_ACK != 0 => {
                sender.send(Header::new(ACK, message.header.id), &[], &[]).unwrap();
            }
            _ => {}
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
        self.sender.send(header, payload, &[]).unwrap();
        let mut staged = Vec::new();
        loop {
            let message = self.receiver.receive(|| 0).unwrap().expect("the daemon let it go");
            match message.header.kind {
                REPLY => {
                    assert_eq!(message.header.status, 0, "request {kind}");
                    return (message, staged);
                }
                _ if message.header.flags & STAGE_ACK != 0 => {
                    if ack {
                        self.ack(message.header.id);
                    }
                    staged.push(message.header);
                }
                _ => staged.push(message.header),
            }
        }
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

/// The socket of a daemon serving tenant `id`, whose cells are in `dir`'s directory `id`.
fn serve_tenant_at(dir: &Path, id: u64) -> std::path::PathBuf {
    let cells = dir.join(id.to_string());
    std::fs::create_dir_all(&cells).unwrap();
    let tenant = crate::server::Tenant::new(id, &cells).unwrap();
    let socket = dir.join(format!("{id}.sock"));
    let listener = UnixListener::bind(&socket).unwrap();
    std::thread::spawn(move || crate::server::serve_tenant(listener, tenant));
    socket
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

/// TASK-79.17: a VM process opens no public base to write it, of the default tenant as of any
/// (`EPERM`): what it wrote would be every VM's that forks it, its pages the default arena's, which
/// every VM process holds. Its forks it opens.
#[tokio::test(flavor = "multi_thread")]
async fn vm_processes_of_any_tenant_write_no_public_base() {
    host();
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("cladefsd.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    std::thread::spawn(move || serve(listener));
    let (base, fork) = (dir.path().join("base"), dir.path().join("fork"));
    let open_cell = OpenCell::create(&base, 1 << 24).await.unwrap();
    open_cell.commit(None).await.unwrap();
    host_fs::may_block(|| open_cell.make_public().unwrap());
    let forked = cladefs_core::host_cell::fork_child(open_cell.cell());
    drop(open_cell);
    let opened = OpenCell::open(&base).await.unwrap();
    opened.fork_to(&fork, forked).await.unwrap();
    drop(opened);
    let refused = CellClient::connect(&socket, &base, 1 << 24);
    assert_eq!(refused.err().and_then(|error| error.errno()), Some(Errno::EPERM));
    let opened = CellClient::connect(&socket, &fork, 1 << 24).map(|open_cell| open_cell.cell());
    assert_eq!(opened.map_err(|error| error.errno()), Ok(forked.id));
}

/// TASK-79.43: a window's mappings are answered beside as much stream data in flight as the
/// protocol allows, and their VM process served on: what a reply to `MAPPINGS` holds, as many
/// mappings as a window of its size may have, takes none of the room the daemon keeps for what it
/// queues otherwise, stage operations and commits. Here a window of pages every other of which is
/// a mapping of its own, their reply larger than that room, behind whole extents' reads, their
/// replies unread, and an `INFO` after.
#[test]
fn window_mappings_are_answered_beside_the_stream_data_in_flight() {
    use crate::wire::*;
    let ps = page_size();
    // A reply of mappings larger than the daemon's room for what it queues but replies.
    let count = (18 << 20) / MAPPING_BYTES;
    host();
    // Queuing 256 MiB of unread READ replies in a debug build on a loaded CI runner can exceed the
    // default 5 s stall watchdog before the client begins draining.
    crate::server::STALL_GIVEN.set(std::time::Duration::from_secs(30)).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("cladefsd.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    std::thread::spawn(move || serve(listener));
    let path = dir.path().join("store");
    let (sender, mut receiver, _stream, cell) = raw_connection(&socket, &path, 1 << 30);
    let window = Header::new(WINDOW, 2)
        .with_body(&WindowBody { size: 2 * count * ps, budget: 0 })
        .with_flags(WINDOW_COPYING);
    call(&sender, &mut receiver, window, &[]);
    // The mappings, as many in flight as a thread taking their replies leaves room for.
    let sender = std::sync::Arc::new(sender);
    let (answered, answers) = std::sync::mpsc::channel();
    let receiving = {
        let sender = sender.clone();
        std::thread::spawn(move || {
            for _ in 0..count {
                let reply = loop {
                    let message = receiver.receive(|| 0).unwrap().unwrap();
                    match message.header.kind {
                        REPLY => break message,
                        _ if message.header.flags & STAGE_ACK != 0 => {
                            sender.send(Header::new(ACK, message.header.id), &[], &[]).unwrap()
                        }
                        _ => {}
                    }
                };
                assert_eq!(reply.header.status, 0, "mapping {}", reply.header.id);
                answered.send(()).unwrap();
            }
            receiver
        })
    };
    for n in 0..count {
        if n >= 1024 {
            answers.recv().unwrap();
        }
        let mapping = cladefs_core::WindowMapping {
            window_offset: 2 * n * ps,
            len: ps,
            contents: cladefs_core::MappingContents::Zeros,
        };
        sender
            .send(Header::new(MAP, 3 + n), &crate::codec::mappings_payload(&[mapping]), &[])
            .unwrap();
    }
    let mut receiver = receiving.join().unwrap();

    // A whole extent read back as many times as the protocol's stream data holds, and the
    // window's mappings, their replies unread, which the daemon holds.
    let id = 3 + count;
    let extent = pattern(4, MAX_PAYLOAD as usize);
    let written = Header::new(WRITE, id).with_body(&WriteBody {
        cell,
        sequence: 1,
        data_len: MAX_PAYLOAD,
        ..Default::default()
    });
    assert_eq!(call(&sender, &mut receiver, written, &extent).header.status, 0);
    // Warm the extent in memory before the unread burst so the 4x64 MiB reads complete quickly
    // without tripping the daemon's 5 s `STALL` watchdog under CI load (board 11076).
    let warm = Header::new(READ, id + 1).with_body(&ReadBody {
        cell,
        sequence: 1,
        offset: 0,
        len: MAX_PAYLOAD,
        transfer_at: 0,
    });
    assert_eq!(call(&sender, &mut receiver, warm, &[]).header.status, 0);
    let id = id + 1;
    let reads = MAX_STREAM_BYTES / MAX_PAYLOAD;
    for n in 1..=reads {
        let read = Header::new(READ, id + n).with_body(&ReadBody {
            cell,
            sequence: 1,
            offset: 0,
            len: MAX_PAYLOAD,
            transfer_at: 0,
        });
        sender.send(read, &[], &[]).unwrap();
    }
    sender.send(Header::new(MAPPINGS, id + reads + 1), &[], &[]).unwrap();
    let key = crate::cells::cell_dir_key(&path);
    let holder = crate::cells::connection_writing(&key).unwrap();
    // Wait until all 4 READs and MAPPINGS are answered and queued past `MAX_STREAM_BYTES +
    // QUEUED_CREDIT` (tolerating up to 2 MiB of kernel Unix socket buffer and failing promptly if
    // the connection is dropped rather than spinning forever; board 11076).
    let replies = MAX_STREAM_BYTES + crate::server::QUEUED_CREDIT;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while holder.queued() < replies || holder.unanswered() > 0 {
        assert!(
            crate::cells::table().writer(&key).is_some(),
            "connection closed before replies queued (queued={}, expected>={replies}, unanswered={})",
            holder.queued(),
            holder.unanswered()
        );
        assert!(
            std::time::Instant::now() < deadline,
            "timed out waiting for replies to queue (queued={}, expected>={replies}, unanswered={})",
            holder.queued(),
            holder.unanswered()
        );
        std::thread::yield_now();
    }
    sender.send(Header::new(INFO, id + reads + 2), &[], &[]).unwrap();
    // Their replies, in any order, as the daemon serves its requests side by side.
    let answered = within(std::time::Duration::from_secs(60), move || {
        let mut answered = Vec::new();
        while answered.len() < reads as usize + 2 {
            let message = receiver.receive(|| 0).unwrap().expect("the daemon let it go");
            if message.header.kind == REPLY {
                let header = message.header;
                answered.push((header.id - id, header.status, message.payload.len()));
            }
        }
        answered.sort();
        answered
    });
    let mut expected: Vec<_> = (1..=reads).map(|n| (n, 0, MAX_PAYLOAD as usize)).collect();
    expected.push((reads + 1, 0, (count * MAPPING_BYTES) as usize));
    expected.push((reads + 2, 0, 0));
    assert_eq!(answered, Ok(expected));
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

/// TASK-77: a VM process is as trustworthy as its guest, once the guest has broken out into it: a
/// tenant's VM process saying anything, of any kind, with any flags and arguments, IDs and paths
/// that name another tenant's among them, through its window and transfer area, then breaking off
/// however it likes, panics nothing, leaves another tenant's cell as it was and served, and lets
/// its own go. TASK-154: and it gets of the bucket what its VM manager put in its directory alone,
/// a version it restores, and nothing of the cell it names. TASK-164.1: through a window that
/// copies on write too, which its VM process makes its own copies in (doc-26).
/// Seeded by proptest, which says the sequence if one fails.
#[test]
#[cfg(target_os = "linux")]
fn whatever_a_vm_process_says_harms_no_other() {
    use crate::wire::*;
    use proptest::prelude::*;
    use proptest::test_runner::{Config, TestRunner};
    use std::os::fd::{AsFd as _, AsRawFd as _, FromRawFd as _, OwnedFd};
    use std::os::unix::ffi::OsStrExt as _;
    use std::sync::atomic::{AtomicU64, Ordering};
    use zerocopy::IntoBytes as _;

    /// A word that says the VM process's cell, the other tenant's, and the one its VM
    /// manager took for it.
    const OWN_CELL: u64 = 0xb0b0_0001;
    const OTHER_CELL: u64 = 0xb0b0_0002;
    const GIVEN_CELL: u64 = 0xb0b0_0003;
    const GIVEN_VERSION: u64 = 0xb0b0_0004;
    const WINDOW_BYTES: u64 = 1 << 20;
    const TRANSFER_BYTES: u64 = 1 << 20;
    /// The ID of the request that ends a sequence.
    const LAST: u64 = 0x1a57;
    /// The ID of a restore's `OPEN`.
    const RESTORE: u64 = 0x7e57;
    const KINDS: [u32; 34] = [
        OPEN,
        READ,
        WRITE,
        FREE,
        MAP,
        UNMAP,
        COMMIT,
        ROOT,
        INFO,
        WINDOW,
        FAULT,
        ACK,
        FORK,
        RESIZED,
        // cladefs: and 29 and 107, writable DAX's asks to seal and their answers, retired.
        MAPPINGS,
        // cladefs: and 21 to 24, a follower's, gone (board 8237).
        21,
        22,
        23,
        24,
        TRANSFER,
        // 26 (FREE_MANY), 28 (BUILD), 32 (MAP_MANY), 33 (STAGE_PRIVATE_COUNTS) retired (board 11697).
        26,
        STAGE_COUNTS,
        28,
        29,
        // `PRIVATE`'s, which a VM process serves itself now (doc-26).
        30,
        REPLY,
        STAGE_MAP,
        STAGE_UNMAP,
        CAPACITY,
        107,
        14,
        0xffff_ffff,
        32,
        33,
    ];
    let wait = std::time::Duration::from_secs(60);

    // A panic on the daemon's runtime ends its task alone.
    static PANICS: AtomicU64 = AtomicU64::new(0);
    let panicked = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        PANICS.fetch_add(1, Ordering::Relaxed);
        panicked(info);
    }));

    host();
    let dir = tempfile::tempdir().unwrap();
    let vms = dir.path().join("vms");
    std::fs::create_dir(&vms).unwrap();
    let tenant = crate::server::Tenant::new(1, &vms).unwrap();
    let (socket, other_socket) = (dir.path().join("tenant.sock"), dir.path().join("other.sock"));
    let listener = UnixListener::bind(&socket).unwrap();
    std::thread::spawn(move || crate::server::serve_tenant(listener, tenant));
    let listener = UnixListener::bind(&other_socket).unwrap();
    std::thread::spawn(move || serve(listener));

    let other_path = dir.path().join("other");
    let other = CellClient::connect(&other_socket, &other_path, 1 << 24).unwrap();
    let kept = ExtentId { cell: other.cell(), sequence: 1 };
    write(&other, kept, 0, &pattern(9, BLOCK)).unwrap();
    other.commit(None).unwrap();
    let their_bytes = std::sync::Arc::new(pattern(9, BLOCK));

    // A snapshot in the bucket, a version of the other tenant's cell, not shared.
    let given = CellClient::connect(&other_socket, dir.path().join("given"), 1 << 24);
    let given = given.unwrap();
    let given_cell = given.cell();
    write(&given, ExtentId { cell: given_cell, sequence: 1 }, 0, &pattern(8, BLOCK)).unwrap();
    given.commit(Some(b"given")).unwrap();
    let given_version = given.make_version().unwrap().version;
    drop(given);

    let ps = page_size();
    let word = prop_oneof![
        Just(0u64),
        Just(1),
        Just(ps),
        Just(WINDOW_BYTES),
        Just(WINDOW_BYTES - ps),
        Just(MAX_WINDOW),
        Just(MAX_WINDOW + ps),
        Just(1 << 60),
        Just(OWN_CELL),
        Just(OTHER_CELL),
        Just(GIVEN_CELL),
        1u64..16,
        (0u64..64).prop_map(move |page| page * ps),
        (0u64..4096).prop_map(|back| u64::MAX - back),
        any::<u64>(),
    ];
    let paths = [
        vms.join("fork"),
        vms.join("../escaped"),
        other_path.clone(),
        std::path::PathBuf::from("relative"),
    ];
    // cladefs: none as often as some, as most kinds carry none, and a payload past what its kind
    // holds ends the connection at its header (board 8459): every case ended at its first.
    let payload = prop_oneof![
        8 => Just(Vec::new()),
        3 => proptest::collection::vec(any::<u8>(), 0..64),
        1 => (0..paths.len()).prop_map(move |path| {
            std::os::unix::ffi::OsStrExt::as_bytes(paths[path].as_os_str()).to_vec()
        }),
    ];
    let anything = (
        proptest::sample::select(&KINDS[..]),
        prop_oneof![0u32..32, any::<u32>()],
        any::<u64>(),
        [word.clone(), word.clone(), word.clone(), word.clone(), word],
        payload,
    );
    // Requests a cell would serve, as far as their extents and pages go: of those the VM
    // process wrote, or wrote and freed, and of the window it has, in any order.
    let page = move || (0u64..32).prop_map(move |page| page * ps);
    let length = move || (1u64..8).prop_map(move |pages| pages * ps);
    let sequence = || 1u64..16;
    let plausible = prop_oneof![
        (sequence(), page(), 1usize..8).prop_map(move |(extent, at, pages)| {
            (WRITE, 0, 0, [OWN_CELL, extent, at, 0, 0], vec![0x5a; pages * ps as usize])
        }),
        (sequence(), page(), length()).prop_map(|(extent, at, len)| {
            (READ, 0, 0, [OWN_CELL, extent, at, len, 0], Vec::new())
        }),
        // cladefs: of extents or zeros, one or many (TASK-92.14, board 11697).
        proptest::collection::vec((sequence(), page(), length(), page(), any::<bool>()), 1..4)
            .prop_map(|maps| {
                let mappings: Vec<cladefs_core::WindowMapping> = (maps.into_iter())
                    .map(|(sequence, at, len, to, zeros)| cladefs_core::WindowMapping {
                        window_offset: to,
                        len,
                        contents: match zeros {
                            true => cladefs_core::MappingContents::Zeros,
                            false => cladefs_core::MappingContents::Extent {
                                extent: ExtentId { cell: OWN_CELL, sequence },
                                offset: at,
                            },
                        },
                    })
                    .collect();
                (MAP, 0, 0, [0; 5], crate::codec::mappings_payload(&mappings))
            }),
        (page(), length()).prop_map(|(at, len)| (UNMAP, 0, 0, [at, len, 0, 0, 0], Vec::new())),
        (page(), 0u32..4).prop_map(|(at, flags)| (FAULT, flags, 0, [at, 0, 0, 0, 0], Vec::new())),
        sequence().prop_map(|extent| (FREE, 0, 0, [OWN_CELL, extent, 0, 0, 0], Vec::new())),
        (0u32..4).prop_map(|flags| (COMMIT, flags, 0, [0; 5], Vec::new())),
        Just((MAPPINGS, 0, 0, [0; 5], Vec::new())),
        Just((INFO, 0, 0, [0; 5], Vec::new())),
    ];
    // What the other tenant wrote, as its cell would read it.
    let reading_theirs = Just((READ, 0, 0, [OTHER_CELL, 1, 0, BLOCK as u64, 0], Vec::new()));
    // On a connection that opened nothing yet, cells any which way: restores of a version of none,
    // or of the other tenant's, naming either of its cells.
    let opening = prop_oneof![
        (0u64..4, any::<bool>()).prop_map(|(client, creating)| {
            let flags = if creating { OPEN_CREATE | OPEN_DISK } else { 0 };
            (
                OPEN,
                flags,
                0,
                [1 << 24, 0, 0, 0, VERSION],
                format!("open-{client}\0test").into_bytes(),
            )
        }),
        (0u64..4, any::<bool>(), prop_oneof![Just(OTHER_CELL), Just(GIVEN_CELL)]).prop_map(
            move |(client, absent, cell)| {
                let version = if absent { 7 } else { GIVEN_VERSION };
                let named = format!("open-{client}\0test").into_bytes();
                (OPEN, OPEN_FORK, RESTORE, [1 << 24, cell, version, 0, VERSION], named)
            }
        ),
    ];
    let message = prop_oneof![12 => plausible, 4 => anything, 2 => opening, 1 => reading_theirs];
    let last_words = prop_oneof![
        Just(LastWords::Nothing),
        Just(LastWords::PartOfAHeader),
        any::<u64>().prop_map(LastWords::MissingPayload),
        (1u32..4).prop_map(LastWords::MissingDescriptors),
    ];
    // A window of any size it asks for first, the sequence's mappings' within most.
    let window = prop_oneof![
        4 => Just(WINDOW_BYTES),
        1 => Just(MAX_WINDOW),
        1 => Just(MAX_WINDOW + ps),
        1 => Just(1 << 60),
    ];
    // cladefs: copying on write, or not (backlog doc-13), and its private pages, which a WINDOW
    // says no more (doc-26).
    let copying = prop_oneof![
        1 => Just((0u32, 0u64)),
        6 => Just((WINDOW_COPYING, 0)),
        1 => (0u32..2, 1u64..16),
    ];
    let sequence = (
        proptest::collection::vec(message, 1..64),
        any::<bool>(),
        last_words,
        any::<bool>(),
        window,
        copying,
    );

    let cases = AtomicU64::new(0);
    let served = std::sync::Arc::new(AtomicU64::new(0));
    let restored = std::sync::Arc::new(AtomicU64::new(0));
    let stolen = std::sync::Arc::new(AtomicU64::new(0));
    // A failing case shrinks for two minutes at most: each step may wait as long as `wait`, and
    // shrinking one to the end took 38 minutes.
    let config = Config {
        cases: 128,
        failure_persistence: None,
        max_shrink_time: 120_000,
        ..Config::default()
    };
    TestRunner::new(config)
        .run(&sequence, |(messages, transfer, last_words, opened, window, copying)| {
            let case = cases.fetch_add(1, Ordering::Relaxed);
            let path = vms.join(format!("store-{case}"));
            let (sender, mut receiver, stream, cell) = if opened {
                raw_connection(&socket, &path, 1 << 24)
            } else {
                let stream = UnixStream::connect(&socket).unwrap();
                let sending = Sender::new(stream.try_clone().unwrap()).unwrap();
                (sending, Receiver::new(stream.try_clone().unwrap()), stream, 0)
            };
            // The cells it may hold once done: those it opened, had it none.
            let held: Vec<_> = (0..4)
                .filter(|_| !opened)
                .map(|client| vms.join(format!("{case}-open-{client}")))
                .chain([path].into_iter().filter(|_| opened))
                .collect();
            let sender = std::sync::Arc::new(sender);
            // Whatever comes back, its stage operations made, as far as saying so goes.
            let (answered, all_answered) = std::sync::mpsc::channel();
            let (restore_answered, restores_answered) = std::sync::mpsc::channel();
            let own = std::sync::Arc::new(AtomicU64::new(cell));
            let answering = {
                let (sender, served, restored) = (sender.clone(), served.clone(), restored.clone());
                let (stolen, their_bytes, own) = (stolen.clone(), their_bytes.clone(), own.clone());
                std::thread::spawn(move || {
                    while let Ok(Some(message)) = receiver.receive(|| u64::MAX) {
                        if message.header.kind == REPLY && message.header.status == 0 {
                            served.fetch_add(1, Ordering::Relaxed);
                            let first_word = message.header.read_body::<OpenedBody>().cell;
                            if message.header.id == RESTORE {
                                restored.fetch_add(1, Ordering::Relaxed);
                                own.store(first_word, Ordering::Relaxed);
                            }
                            // The other tenant's cell, or what it wrote.
                            if first_word == kept.cell || message.payload == *their_bytes {
                                stolen.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                        if message.header.kind == REPLY && message.header.id == LAST {
                            let _ = answered.send(());
                        }
                        if message.header.kind == REPLY && message.header.id == RESTORE {
                            let _ = restore_answered.send(());
                        }
                        if message.header.flags & STAGE_ACK != 0 {
                            let _ = sender.send(Header::new(ACK, message.header.id), &[], &[]);
                        }
                    }
                })
            };
            let (flags, private) = copying;
            let window = Header::new(WINDOW, 2)
                .with_body(&WindowBody { size: window, budget: private })
                .with_flags(flags);
            sender.send(window, &[], &[]).unwrap();
            if transfer {
                // SAFETY: Makes a descriptor, which is owned below.
                let fd =
                    unsafe { libc::memfd_create(c"transfer".as_ptr(), libc::MFD_ALLOW_SEALING) };
                assert!(fd >= 0);
                // SAFETY: Just made, and owned here.
                let fd = unsafe { OwnedFd::from_raw_fd(fd) };
                // SAFETY: Sizes, populates, and seals it (board 11707).
                unsafe {
                    assert_eq!(libc::ftruncate(fd.as_raw_fd(), TRANSFER_BYTES as i64), 0);
                    let addr = libc::mmap(
                        std::ptr::null_mut(),
                        TRANSFER_BYTES as usize,
                        libc::PROT_READ | libc::PROT_WRITE,
                        libc::MAP_SHARED,
                        fd.as_raw_fd(),
                        0,
                    );
                    assert_ne!(addr, libc::MAP_FAILED);
                    addr.cast::<u8>().write_bytes(0, TRANSFER_BYTES as usize);
                    assert_eq!(libc::munmap(addr, TRANSFER_BYTES as usize), 0);
                    assert_eq!(
                        libc::fcntl(fd.as_raw_fd(), libc::F_ADD_SEALS, libc::F_SEAL_SHRINK),
                        0
                    );
                }
                let area =
                    Header::new(TRANSFER, 3).with_body(&TransferBody { len: TRANSFER_BYTES });
                sender.send(area, &[], &[fd.as_fd()]).unwrap();
            }
            let named_word = |word: u64| match word {
                OWN_CELL => own.load(Ordering::Relaxed),
                OTHER_CELL => kept.cell,
                GIVEN_CELL => given_cell,
                GIVEN_VERSION => given_version,
                word => word,
            };
            // A path a sequence opens at, this case's.
            let in_vms = |payload: Vec<u8>| match payload.strip_prefix(b"open-") {
                Some(rest) => {
                    let named = vms.as_os_str().as_bytes();
                    [named, format!("/{case}-open-").as_bytes(), rest].concat()
                }
                None => payload,
            };
            for (kind, flags, id, args, payload) in messages {
                let args = args.map(named_word);
                let message = Header::new(kind, id).with_body(&args).with_flags(flags);
                let payload = in_vms(payload);
                // The daemon may have let it go by now.
                let _ = sender.send(message, &payload, &[]);
                // What comes after a restore is said of the cell it opened, as the daemon may
                // take longer over it than over all that comes after: answered, or the daemon
                // let it go, which ends the answers.
                if id == RESTORE {
                    let _ = restores_answered.recv_timeout(wait);
                }
            }
            // Answered, or the daemon has let it go, which ends the answers.
            let _ = sender.send(Header::new(INFO, LAST), &[], &[]);
            let _ = all_answered.recv_timeout(wait);
            let raw = |bytes: &[u8]| {
                let _ = std::io::Write::write_all(&mut &stream, bytes);
            };
            let header = |len, fds| Header { kind: WRITE, len, fds, ..Default::default() };
            match last_words {
                LastWords::Nothing => {}
                LastWords::PartOfAHeader => raw(&header(0, 0).as_bytes()[..16]),
                LastWords::MissingPayload(len) => raw(header(len, 0).as_bytes()),
                LastWords::MissingDescriptors(fds) => raw(header(0, fds).as_bytes()),
            }
            // It says no more, and hears the rest: the daemon answers what it took before it
            // hangs up, once its requests are done (`server::finish_connection`), which ends the
            // answers. TASK-686: and so what it heard of served is all of it, however busy the
            // host, not what came before `LAST`'s reply, which those served beside it may follow.
            stream.shutdown(std::net::Shutdown::Write).unwrap();
            prop_assert!(within(wait, move || answering.join().unwrap()).is_ok());

            // Its cell is let go of, and opens.
            for path in held {
                let (opening, reopened) = (socket.clone(), path);
                let opened = within(wait, move || {
                    loop {
                        match CellClient::connect(&opening, &reopened, 1 << 24) {
                            Err(error) if error.errno() == Some(Errno::EBUSY) => {
                                std::thread::yield_now()
                            }
                            opened => break opened.map(drop).map_err(|error| error.to_string()),
                        }
                    }
                });
                prop_assert_eq!(opened, Ok(Ok(())));
            }

            // Nothing it said took a cell, nor reached the other tenant's, which is served on.
            prop_assert!(!vms.join("nothing").exists(), "a version of a cell named was taken");
            prop_assert_eq!(stolen.load(Ordering::Relaxed), 0);
            prop_assert_eq!(read(&other, kept, 0, BLOCK), Ok(pattern(9, BLOCK)));
            let served = ExtentId { cell: kept.cell, sequence: 2 + case };
            prop_assert_eq!(write(&other, served, 0, &pattern(7, BLOCK)), Ok(()));
            prop_assert_eq!(other.commit(None), Ok(()));
            prop_assert_eq!(read(&other, served, 0, BLOCK), Ok(pattern(7, BLOCK)));
            prop_assert_eq!(PANICS.load(Ordering::Relaxed), 0);
            Ok(())
        })
        .unwrap();
    // What it says reaches past the checks: not every request is refused. Those served, every
    // one of which it hears of (TASK-686: once, only those before it hung up, fewer the busier
    // the host: 468 in a loaded workspace run), are as many as the cases drawn have served: 580
    // to 899 in 23 runs on the test host (2026-11-20), about 740 on average. Refusing everything
    // serves none.
    let (served, restored) = (served.load(Ordering::Relaxed), restored.load(Ordering::Relaxed));
    println!("{served} requests served, {restored} of them restores");
    assert!(served > 300, "{served} requests served");
    // And it restores what it was given: refusing everything would pass the rest.
    assert!(restored > 0, "{restored} restores served");
    drop(other);
}

/// TASK-153.16: a panic holding a cell's lock, serving a VM process's request, halts the cell,
/// alone: the request fails with `EIO`, and so does each after it, which panics no more, as each
/// did at the lock's poison in TASK-104, TASK-105 and TASK-150.20, those that take no lock of the
/// cell's too. Another VM process's cell serves on. Its VM process gone, the cell opens anew,
/// as of its last commit, and serves.
#[test]
fn a_panic_holding_a_cells_lock_halts_it_alone() {
    use std::sync::atomic::{AtomicU64, Ordering};

    static PANICS: AtomicU64 = AtomicU64::new(0);
    let panicked = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        PANICS.fetch_add(1, Ordering::Relaxed);
        panicked(info);
    }));

    host();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("store");
    let (client, served) = connect(&path, 1 << 24);
    let (other, other_served) = connect(&dir.path().join("other"), 1 << 24);
    let ours = |sequence| ExtentId { cell: client.cell(), sequence };
    let (kept, written) = (ours(1), ours(2));
    write(&client, kept, 0, &pattern(1, BLOCK)).unwrap();
    client.commit(None).unwrap();

    cladefs_core::halt::tests::panic_holding("opening");
    assert_eq!(write(&client, written, 0, &pattern(2, BLOCK)), Err(Errno::EIO));
    assert_eq!(PANICS.load(Ordering::Relaxed), 1);
    assert_eq!(read(&client, kept, 0, BLOCK), Err(Errno::EIO));
    assert_eq!(write(&client, ours(3), 0, &pattern(3, BLOCK)), Err(Errno::EIO));
    assert_eq!(client.commit(None), Err(Errno::EIO));
    // Which takes no lock of the cell's.
    assert_eq!(client.info().map(|info| info.capacity), Err(Errno::EIO));
    assert_eq!(PANICS.load(Ordering::Relaxed), 1);

    let theirs = ExtentId { cell: other.cell(), sequence: 1 };
    assert_eq!(write(&other, theirs, 0, &pattern(4, BLOCK)), Ok(()));
    assert_eq!(other.commit(None), Ok(()));
    assert_eq!(read(&other, theirs, 0, BLOCK), Ok(pattern(4, BLOCK)));

    drop(client);
    served.join().unwrap();
    let (client, served) = connect(&path, 1 << 24);
    assert_eq!(read(&client, kept, 0, BLOCK), Ok(pattern(1, BLOCK)));
    assert_eq!(write(&client, written, 0, &pattern(5, BLOCK)), Ok(()));
    assert_eq!(client.commit(None), Ok(()));
    assert_eq!(read(&client, written, 0, BLOCK), Ok(pattern(5, BLOCK)));
    assert_eq!(PANICS.load(Ordering::Relaxed), 1);
    for (client, served) in [(client, served), (other, other_served)] {
        drop(client);
        served.join().unwrap();
    }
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

/// Run by [`a_panic_holding_a_shared_lock_stops_the_daemon`], in a process of its own: a daemon,
/// aborting on panics as `cladefsd` does, serves a VM process's window and cell, which
/// write, commit, map and fault a page in, and close, a panic holding the lock [`PANIC_HOLDING`]
/// names as it is next taken. It says if it got to the end.
#[test]
#[ignore = "run by a_panic_holding_a_shared_lock_stops_the_daemon, in a process of its own"]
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

/// TASK-153.16: a panic serving a VM process's request past the cell's locks, which poisons
/// none of them, as one in `local_cell` beneath them may (TASK-79.1, TASK-79.80), halts the
/// cell as well: a read after it, which would find nothing amiss, fails with `EIO`. Its VM
/// process gone, the cell opens anew as of its last commit.
#[test]
fn a_panic_past_a_cells_locks_halts_it() {
    use std::sync::atomic::{AtomicU64, Ordering};

    static PANICS: AtomicU64 = AtomicU64::new(0);
    let panicked = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        PANICS.fetch_add(1, Ordering::Relaxed);
        panicked(info);
    }));

    host();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("store");
    let (client, served) = connect(&path, 1 << 24);
    let ours = |sequence| ExtentId { cell: client.cell(), sequence };
    let (kept, written) = (ours(1), ours(2));
    write(&client, kept, 0, &pattern(1, BLOCK)).unwrap();
    client.commit(None).unwrap();
    write(&client, written, 0, &pattern(2, BLOCK)).unwrap();

    fail::cfg("cladefsd::commit", "panic").unwrap();
    assert_eq!(client.commit(None), Err(Errno::EIO));
    fail::remove("cladefsd::commit");
    assert_eq!(read(&client, kept, 0, BLOCK), Err(Errno::EIO));
    assert_eq!(PANICS.load(Ordering::Relaxed), 1);

    drop(client);
    served.join().unwrap();
    let (client, served) = connect(&path, 1 << 24);
    assert_eq!(read(&client, kept, 0, BLOCK), Ok(pattern(1, BLOCK)));
    assert_eq!(read(&client, written, 0, BLOCK), Err(Errno::ENOENT));
    assert_eq!(PANICS.load(Ordering::Relaxed), 1);
    drop(client);
    served.join().unwrap();
}

/// TASK-159: a tenant's socket is of its mode, 0660, from the moment it is at its path, whatever
/// the daemon's umask, even none: bound where no one else reaches, given its mode there, and only
/// then put at its path, rather than open there until it is given.
#[test]
fn tenants_sockets_are_of_their_mode_from_the_first() {
    use std::os::unix::fs::PermissionsExt as _;
    host();
    let dir = tempfile::tempdir().unwrap();
    let (cells, sockets) = (dir.path().join("acme"), dir.path().join("tenants"));
    std::fs::create_dir(&cells).unwrap();
    std::fs::create_dir(&sockets).unwrap();
    let socket = sockets.join("1.sock");
    let (seen, modes) = std::sync::mpsc::channel();
    let at = socket.clone();
    fail::cfg_callback("cladefsd::bound", move || {
        let mode = std::fs::symlink_metadata(&at).unwrap().permissions().mode();
        seen.send(mode & 0o777).unwrap();
    })
    .unwrap();
    // SAFETY: Plain system calls. Nothing else of this test's process, its own, makes a file
    // meanwhile.
    let umask = unsafe { libc::umask(0) };
    let granted = crate::grants::Grants::new(crate::Daemon::process().clone(), sockets.clone())
        .grant(1, &cells, (None, None));
    // SAFETY: As above.
    unsafe { libc::umask(umask) };
    fail::remove("cladefsd::bound");
    assert_eq!(granted, Ok(socket));
    assert_eq!(modes.try_iter().collect::<Vec<_>>(), [0o660]);
    // Where it was bound went: the socket is there, and its lock, which pins it (board 15892).
    let mut names: Vec<_> = std::fs::read_dir(&sockets)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    assert_eq!(names, [".1.sock.lock", "1.sock"]);
}

/// TASK-159: a socket bound where one is already, as a running daemon's, fails with `EEXIST`, and
/// leaves that one there, serving.
#[test]
fn sockets_are_not_bound_over_another() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("cladefsd.sock");
    let _running = crate::bind_owner_only(&socket).unwrap();
    let again = crate::bind_owner_only(&socket).unwrap_err();
    assert_eq!(again.kind(), std::io::ErrorKind::AlreadyExists);
    UnixStream::connect(&socket).unwrap();
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
}

/// Board 5227 (TASK-727, review 494 #3100/#3101/#3102/#3110, review 495 #3112/#3113/#3114/#3117):
/// a daemon starting over sockets a dead daemon (SIGKILL) left behind reclaims them under
/// exclusive `.lock` + `(st_dev, st_ino)` ownership for both the VM socket and the control socket
/// (`<socket>.control`), refuses live sockets and unowned/one-shot `ServeMemory` sockets without
/// sending any `connect()` probe, serializes concurrent restarts so the winning listener is never
/// unlinked, releases the socket lock before `Daemon::drain` returns, and leaves regular files and
/// symlinks untouched.
#[test]
fn dead_daemons_vm_and_control_sockets_are_rebound_while_live_ones_are_refused() {
    let dir = tempfile::tempdir().unwrap();
    let vm_socket = dir.path().join("cladefsd.sock");
    let control_socket = dir.path().join("cladefsd.sock.control");

    for path in [&vm_socket, &control_socket] {
        let bound = crate::bind_daemon_socket(path).unwrap();
        bound.listener.set_nonblocking(true).unwrap();

        // Live listener: binding again fails immediately with EEXIST via `.lock` WITHOUT sending
        // any probe connection to the live listener.
        let err = crate::bind_daemon_socket(path).err().expect("live socket must be refused");
        assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
        assert_eq!(
            bound.listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock,
            "live daemon socket must not receive a probe connection"
        );
        let _conn = UnixStream::connect(path).unwrap();

        // Simulate SIGKILL: drop listener and lock without removing the socket file on disk.
        drop(bound);
        assert_eq!(
            UnixStream::connect(path).unwrap_err().kind(),
            std::io::ErrorKind::ConnectionRefused
        );

        // Concurrent restarts racing over the stale socket: exactly one wins, the rest fail with
        // AlreadyExists, and the winning listener remains reachable at `path`.
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(6));
        let winners: Vec<_> = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..6)
                .map(|_| {
                    let barrier = std::sync::Arc::clone(&barrier);
                    scope.spawn(move || {
                        barrier.wait();
                        crate::bind_daemon_socket(path)
                    })
                })
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });
        let mut ok = Vec::new();
        for res in winners {
            match res {
                Ok(owned) => ok.push(owned),
                Err(err) => assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists),
            }
        }
        assert_eq!(ok.len(), 1, "exactly one concurrent restart must win");
        UnixStream::connect(path).unwrap();
        drop(ok);
    }

    // Unowned / one-shot `ServeMemory` socket (bound via `bind_given` with no daemon `.lock`):
    // neither `bind_given` nor `bind_daemon_socket` may probe-connect or unlink it (review 494
    // #3102, review 495 #3112/#3113).
    let memory_sock = dir.path().join("mem.sock");
    let mem_listener = crate::bind_given(&memory_sock, 0o600, None, None).unwrap();
    mem_listener.set_nonblocking(true).unwrap();
    let err = crate::bind_given(&memory_sock, 0o600, None, None).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
    let err = crate::bind_daemon_socket(&memory_sock)
        .err()
        .expect("daemon bind over unowned ServeMemory socket must fail");
    assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
    assert_eq!(
        mem_listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock,
        "neither bind_given nor bind_daemon_socket may probe-connect a live ServeMemory listener"
    );
    drop(mem_listener);

    // Review 495 #3114: draining a daemon serving a VM socket releases the `.lock` BEFORE `drain`
    // returns so an immediate restart at the same VM socket path always succeeds.
    let restart_sock = dir.path().join("restart.sock");
    for _ in 0..5 {
        let daemon = crate::Daemon::new();
        daemon.serve_vm_socket(&restart_sock).unwrap();
        daemon.block_on(daemon.drain(std::time::Duration::from_secs(5))).unwrap();
        drop(daemon);
    }

    // A regular file at the socket path is never treated as a stale socket.
    let regular = dir.path().join("not-a-socket");
    std::fs::write(&regular, b"keep").unwrap();
    let err = crate::bind_daemon_socket(&regular).err().expect("regular file must fail");
    assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
    assert_eq!(std::fs::read(&regular).unwrap(), b"keep");

    // A symlink pointing to a stale socket is never unlinked either (`symlink_metadata`).
    let link = dir.path().join("link.sock");
    std::os::unix::fs::symlink(&vm_socket, &link).unwrap();
    let err = crate::bind_daemon_socket(&link).err().expect("symlink must fail");
    assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
    assert_eq!(std::fs::read_link(&link).unwrap(), vm_socket);

    // Review 496 #3118: `.{name}.lock/pin` pins the published socket inode across restarts so even
    // if a supervisor removes the socket path and a legacy/one-shot listener binds there, the
    // inode number cannot be recycled and daemon startup leaves the live listener untouched.
    {
        use std::os::unix::fs::MetadataExt as _;
        let pinned_sock = dir.path().join("pinned.sock");
        let pin = dir.path().join(".pinned.sock.lock").join("pin");
        let first = crate::bind_daemon_socket(&pinned_sock).unwrap();
        let sock_meta = std::fs::symlink_metadata(&pinned_sock).unwrap();
        let pin_meta = std::fs::symlink_metadata(&pin).unwrap();
        assert_eq!((sock_meta.dev(), sock_meta.ino()), (pin_meta.dev(), pin_meta.ino()));
        assert!(sock_meta.nlink() >= 2, "published socket inode must be pinned by .lock/pin");
        drop(first);
        std::fs::remove_file(&pinned_sock).unwrap();
        let pin_after = std::fs::symlink_metadata(&pin).unwrap();
        assert_eq!((sock_meta.dev(), sock_meta.ino()), (pin_after.dev(), pin_after.ino()));
        let legacy = crate::bind_given(&pinned_sock, 0o600, None, None).unwrap();
        legacy.set_nonblocking(true).unwrap();
        let legacy_meta = std::fs::symlink_metadata(&pinned_sock).unwrap();
        assert_ne!(
            (legacy_meta.dev(), legacy_meta.ino()),
            (pin_after.dev(), pin_after.ino()),
            "pinned inode must prevent inode reuse by a subsequent listener"
        );
        let err = crate::bind_daemon_socket(&pinned_sock)
            .err()
            .expect("daemon bind must refuse a live listener with a different inode");
        assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
        assert_eq!(legacy.accept().unwrap_err().kind(), std::io::ErrorKind::WouldBlock);
        drop(legacy);
    }

    // Review 496 #3119: concurrent `bind_daemon_socket` and `bind_given` on the same path use
    // isolated staging directories so the winning bind always publishes and returns its own
    // reachable listener.
    for round in 0..20 {
        let race_sock = dir.path().join(format!("race-{round}.sock"));
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
        let (daemon_res, given_res) = std::thread::scope(|scope| {
            let b1 = std::sync::Arc::clone(&barrier);
            let s1 = &race_sock;
            let h1 = scope.spawn(move || {
                b1.wait();
                crate::bind_daemon_socket(s1)
            });
            let b2 = std::sync::Arc::clone(&barrier);
            let s2 = &race_sock;
            let h2 = scope.spawn(move || {
                b2.wait();
                crate::bind_given(s2, 0o600, None, None)
            });
            (h1.join().unwrap(), h2.join().unwrap())
        });
        let winner = match (daemon_res, given_res) {
            (Ok(owned), Err(err)) => {
                assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
                owned.listener
            }
            (Err(err), Ok(listener)) => {
                assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
                listener
            }
            (Ok(_), Ok(_)) => panic!("both concurrent binds succeeded on round {round}"),
            (Err(e1), Err(e2)) => {
                panic!("both concurrent binds failed on round {round}: {e1}, {e2}")
            }
        };
        winner.set_nonblocking(true).unwrap();
        let _client = UnixStream::connect(&race_sock).unwrap();
        let (_accepted, _) = winner.accept().expect("winning listener must receive connect()");
    }

    // Review 496 #3120: unrelated regular files, FIFOs, symlinks, non-private directories, and
    // non-socket `pin` files at `.{name}.lock` are rejected immediately without blocking or
    // truncating them.
    {
        use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};
        let reg_sock = dir.path().join("reg-sidecar.sock");
        let reg_lock = dir.path().join(".reg-sidecar.sock.lock");
        std::fs::write(&reg_lock, b"keep-sidecar").unwrap();
        assert!(crate::bind_daemon_socket(&reg_sock).is_err());
        assert_eq!(std::fs::read(&reg_lock).unwrap(), b"keep-sidecar");

        let fifo_sock = dir.path().join("fifo-sidecar.sock");
        let fifo_lock = dir.path().join(".fifo-sidecar.sock.lock");
        let fifo_c = std::ffi::CString::new(fifo_lock.to_str().unwrap()).unwrap();
        // SAFETY: Valid NUL-terminated path for mkfifo inside tempdir.
        assert_eq!(unsafe { libc::mkfifo(fifo_c.as_ptr(), 0o600) }, 0);
        assert!(crate::bind_daemon_socket(&fifo_sock).is_err());

        let sym_sock = dir.path().join("sym-sidecar.sock");
        let sym_lock = dir.path().join(".sym-sidecar.sock.lock");
        std::os::unix::fs::symlink(dir.path(), &sym_lock).unwrap();
        assert!(crate::bind_daemon_socket(&sym_sock).is_err());

        let perm_sock = dir.path().join("perm-sidecar.sock");
        let perm_lock = dir.path().join(".perm-sidecar.sock.lock");
        std::fs::DirBuilder::new().mode(0o755).create(&perm_lock).unwrap();
        std::fs::set_permissions(&perm_lock, std::fs::Permissions::from_mode(0o755)).unwrap();
        let err = crate::bind_daemon_socket(&perm_sock)
            .err()
            .expect("0755 lock directory must be refused");
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);

        let badpin_sock = dir.path().join("badpin.sock");
        let badpin_lock = dir.path().join(".badpin.sock.lock");
        std::fs::DirBuilder::new().mode(0o700).create(&badpin_lock).unwrap();
        let badpin = badpin_lock.join("pin");
        std::fs::write(&badpin, b"keep-pin").unwrap();
        let err =
            crate::bind_daemon_socket(&badpin_sock).err().expect("non-socket pin must be refused");
        assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
        assert_eq!(std::fs::read(&badpin).unwrap(), b"keep-pin");
    }
}

/// TASK-141.4: a drain closes every VM process's connection, its VM told its daemon went, and its
/// cell, closed, opens elsewhere; the daemon's VM socket and its tenants' take no more
/// connections, refused, their threads serving them returning; and the control API takes no more
/// calls. Before, nothing drained: the daemon exited with all of them as they were.
#[tokio::test(flavor = "multi_thread")]
async fn drains_close_every_connection_and_take_no_more() {
    host();
    let dir = tempfile::tempdir().unwrap();
    let vms = dir.path().join("vms");
    std::fs::create_dir(&vms).unwrap();
    let (socket, tenant_socket) =
        (dir.path().join("cladefsd.sock"), dir.path().join("tenant.sock"));
    let listener = UnixListener::bind(&socket).unwrap();
    let serving = std::thread::spawn(move || serve(listener));
    let tenant = crate::server::Tenant::new(1, &vms).unwrap();
    let listener = UnixListener::bind(&tenant_socket).unwrap();
    let serving_tenant = std::thread::spawn(move || crate::server::serve_tenant(listener, tenant));

    let (path, tenant_path) = (dir.path().join("store"), vms.join("store"));
    let client = CellClient::connect(&socket, &path, 1 << 24).unwrap();
    let tenants = CellClient::connect(&tenant_socket, &tenant_path, 1 << 24).unwrap();
    let (told, lost) = std::sync::mpsc::channel();
    for (name, client) in [("store", &client), ("tenant's", &tenants)] {
        let told = told.clone();
        client.on_daemon_lost(move || told.send(name).unwrap());
    }
    let extent = ExtentId { cell: client.cell(), sequence: 1 };
    write(&client, extent, 0, &pattern(1, BLOCK)).unwrap();
    client.commit_ordered(Some(b"drained")).unwrap();

    assert_eq!(crate::drain::drain(std::time::Duration::from_secs(60)).await, Ok(()));
    let mut told: Vec<_> = lost.try_iter().collect();
    told.sort();
    assert_eq!(told, ["store", "tenant's"]);
    assert_eq!(write(&client, extent, 0, &pattern(2, BLOCK)), Err(Errno::EIO));
    serving.join().unwrap();
    serving_tenant.join().unwrap();
    for socket in [&socket, &tenant_socket] {
        let refused = UnixStream::connect(socket).err().map(|err| err.kind());
        assert_eq!(refused, Some(std::io::ErrorKind::ConnectionRefused), "{}", socket.display());
    }
    assert!(
        crate::Daemon::process().calls_work.begin(crate::Daemon::process()).is_none(),
        "a control call began, drained"
    );
    drop((client, tenants));
    // Closed, durable, as of its last commit, though only ordered.
    let closed = OpenCell::open(&path).await.unwrap();
    assert_eq!(closed.root(), Ok(b"drained".to_vec()));
}

/// TASK-141.4: a drain gives up past its bound, saying what is left: here, a connection that never
/// goes.
#[tokio::test(flavor = "multi_thread")]
async fn drains_give_up_past_their_bound() {
    host();
    let daemon = crate::Daemon::process();
    let connection = daemon.connections_work.begin(daemon).unwrap();
    let left = crate::drain::drain(std::time::Duration::from_millis(100)).await;
    let left = left.err().expect("a drain gave up");
    let expected = crate::drain::Left { connections: 1, ..Default::default() };
    assert_eq!(left, expected);
    assert_eq!(
        left.to_string(),
        "1 VM processes' connections, 0 embedded cells, 0 control calls and 0 cells' uploaders left"
    );
    drop(connection);
}

/// TASK-149.17: a compromised VM process beside other tenants, checked against invariants.
#[cfg(target_os = "linux")]
mod hostile;

/// TASK-258: the daemon's spans, exported.
mod otel;

/// Board 15726: `cells::place` (`PlaceCell`) lifecycle invariants.
#[cfg(not(madsim))]
mod place;

/// Board 14663: doc-4's stream transport, the guest's data requests over vsock.
#[cfg(all(target_os = "linux", not(madsim)))]
mod stream;

/// Boards 16001 & 16002: cross-platform `Request::Window` + `Request::GuestStream` regressions.
#[cfg(all(any(target_os = "linux", target_os = "macos"), not(madsim)))]
mod dax_window;

/// TASK-330.3: the daemon against a degraded bucket, for a long while.
mod soak;

/// Board 15000: the daemon through a host's trouble for a while, and after it: its descriptors run
/// out, its disk full or failing, its bucket out of reach.
#[cfg(all(target_os = "linux", not(madsim)))]
mod transient;

/// The cell `version` is of.
fn version_cell(version: cladefs_core::CellVersion) -> cladefs_core::CellId {
    cladefs_core::CellId { tenant: version.tenant, id: version.cell }
}

/// TASK-704: an open ephemeral cell is halted as its host forgets its keys, or its
/// tenant's, as a bucket cell's is: its reads, of its own extents and of what it inherits, and its
/// writes and commits fail with `EACCES`; another ephemeral cell of the version's reads on until
/// its tenant's are forgotten.
#[test]
fn forgetting_keys_halts_open_ephemeral_cells() {
    host();
    let ps = page_size() as usize;
    let dir = tempfile::tempdir().unwrap();
    futures::executor::block_on(cladefs_core::ephemeral_host::open(&dir.path().join("ephemeral")))
        .unwrap();
    let socket = dir.path().join("cladefsd.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    std::thread::spawn(move || serve(listener));
    let parent = CellClient::connect(&socket, dir.path().join("parent"), 1 << 24).unwrap();
    let inherited = ExtentId { cell: parent.cell(), sequence: 1 };
    write(&parent, inherited, 0, &pattern(1, ps)).unwrap();
    parent.commit(Some(b"root")).unwrap();
    let version = parent.make_version().unwrap();
    drop(parent);
    let open = |name: &str, byte: u8| {
        let at = dir.path().join(name);
        let forked = crate::cells::fork_ephemeral_of_version(
            crate::Daemon::process(),
            version_cell(version),
            version.version,
            at.clone(),
            None,
        );
        let child = control(forked).unwrap();
        let client = CellClient::connect(&socket, &at, 1 << 24).unwrap();
        let own = ExtentId { cell: child.id, sequence: 1 };
        write(&client, own, 0, &pattern(byte, ps)).unwrap();
        client.commit(None).unwrap();
        (child, client, own)
    };
    let (first, ours, our_own) = open("first", 2);
    let (second, theirs, their_own) = open("second", 3);
    assert_eq!(first.tenant, second.tenant);

    let forgotten =
        cladefs_core::bucket::forget(bucket_cell::keys::Scope::Cell(first), "first shredded");
    assert_eq!(forgotten.stores, 1, "{forgotten:?}");
    assert_eq!(read(&ours, our_own, 0, ps), Err(Errno::EACCES));
    assert_eq!(read(&ours, inherited, 0, ps), Err(Errno::EACCES));
    let later = ExtentId { cell: first.id, sequence: 2 };
    assert_eq!(write(&ours, later, 0, &pattern(4, ps)), Err(Errno::EACCES));
    assert_eq!(ours.commit(None), Err(Errno::EACCES));
    assert_eq!(read(&theirs, their_own, 0, ps), Ok(pattern(3, ps)));
    assert_eq!(read(&theirs, inherited, 0, ps), Ok(pattern(1, ps)));

    let tenant = bucket_cell::keys::Scope::Tenant(second.tenant);
    let forgotten = cladefs_core::bucket::forget(tenant, "tenant shredded");
    // The second's, and the version's, which the daemon holds open for its forks.
    assert_eq!(forgotten.stores, 2, "{forgotten:?}");
    assert_eq!(read(&theirs, their_own, 0, ps), Err(Errno::EACCES));
    let later = ExtentId { cell: second.id, sequence: 2 };
    assert_eq!(write(&theirs, later, 0, &pattern(5, ps)), Err(Errno::EACCES));
    assert_eq!(theirs.commit(None), Err(Errno::EACCES));
}

/// TASK-661 (board 2764): large inline `write_with_barriers_async` calls waiting for request
/// credits or for daemon replies never gather their payloads into per-request `Vec<u8>` buffers:
/// `Client::call_stream` acquires waiting room first and streams `&[VolatileSlice]` directly into
/// the socket through one bounded scratch buffer, keeping VMM heap flat even with 96 concurrent
/// 4 MiB writes (384 MiB total, exceeding `MAX_STREAM_BYTES`) in flight while replies are held.
#[test]
fn large_writes_waiting_for_replies_do_not_gather_unbounded_payloads() {
    use crate::wire::*;
    use std::io::Read as _;
    use std::os::fd::AsFd;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, mpsc};
    use zerocopy::FromBytes as _;

    const WRITES: usize = 96;
    // Exceeds TRANSFER_SLOT (1 MiB) so every write takes the inline streaming path.
    const WRITE_LEN: usize = 4 << 20;
    const ROOT: &[u8] = b"streamed-root";
    let in_window = (MAX_STREAM_BYTES / (WRITE_LEN + ROOT.len()) as u64) as usize;
    assert!(in_window > 0 && in_window < WRITES, "in_window={in_window}");

    let ps = page_size();
    let (stream, mut daemon) = UnixStream::pair().unwrap();
    let sender = Sender::new(daemon.try_clone().unwrap()).unwrap();
    let (all_window_received, window_received) = mpsc::channel();
    let (release_replies, replies_released) = mpsc::channel();
    let drained = Arc::new(AtomicUsize::new(0));
    let drained_server = drained.clone();
    let answering = std::thread::spawn(move || {
        let (own, public) = (memfd(ps), memfd(ps));
        let mut scratch = vec![0u8; 64 << 10];
        let mut held_ids = Vec::new();
        let mut released = false;
        let mut header_bytes = [0u8; size_of::<Header>()];
        // Drain handshake (OPEN) using Receiver so SCM_RIGHTS fds are consumed; writes below
        // exceed TRANSFER_SLOT so lazy TRANSFER is never sent.
        let mut receiver = Receiver::new(daemon.try_clone().unwrap());
        {
            let request = receiver.receive(|| 0).unwrap().unwrap();
            let mut reply = Header::new(REPLY, request.header.id);
            assert_eq!(request.header.kind, OPEN);
            reply.set_body(&opened_body(7));
            let payload = 0u64.to_le_bytes();
            let fds = [own.as_fd(), public.as_fd()];
            sender.send(reply, &payload, &fds).unwrap();
        }
        drop(receiver);

        // Drain every WRITE raw into the fixed 64 KiB scratch buffer (zero per-write heap
        // allocation on the server side too), checking its byte pattern and trailing root.
        while daemon.read_exact(&mut header_bytes).is_ok() {
            let header = Header::read_from_bytes(&header_bytes).unwrap();
            assert_eq!(header.kind, WRITE);
            let body = header.read_body::<WriteBody>();
            assert_eq!(body.data_len, WRITE_LEN as u64);
            let expected_len = WRITE_LEN + ROOT.len();
            assert_eq!(header.len as usize, expected_len);
            let mut seen = 0usize;
            let mut root_buf = Vec::with_capacity(ROOT.len());
            while seen < expected_len {
                let want = (expected_len - seen).min(scratch.len());
                daemon.read_exact(&mut scratch[..want]).unwrap();
                let data_part = want.min(WRITE_LEN.saturating_sub(seen));
                assert!(scratch[..data_part].iter().all(|&b| b == 0xab), "corrupt write byte");
                if data_part < want {
                    root_buf.extend_from_slice(&scratch[data_part..want]);
                }
                seen += want;
            }
            assert_eq!(root_buf, ROOT, "corrupt trailing root");
            let count = drained_server.fetch_add(1, Ordering::SeqCst) + 1;
            if released {
                sender.send(Header::new(REPLY, header.id), &[], &[]).unwrap();
            } else {
                held_ids.push(header.id);
                if count == in_window {
                    all_window_received.send(()).unwrap();
                    replies_released.recv().unwrap();
                    released = true;
                    for id in held_ids.drain(..) {
                        sender.send(Header::new(REPLY, id), &[], &[]).unwrap();
                    }
                }
            }
            if count == WRITES {
                break;
            }
        }
    });

    let client = Arc::new(
        CellClient::over(stream, Path::new("store"), Opening::Create(1 << 24, Kind::Disk)).unwrap(),
    );
    // One 4 KiB page aliased 1024 times to make a 4 MiB write without allocating 4 MiB.
    let page = vec![0xab; 4096];
    let slices: Vec<VolatileSlice<'_>> =
        (0..WRITE_LEN / page.len()).map(|_| VolatileSlice::from(&page[..])).collect();
    let barriers = WriteBarriers { before: false, after: Some(Commit::Ordered), root: Some(ROOT) };
    let peak = cladefs_core::heap::peak_while(|| {
        std::thread::scope(|scope| {
            let releaser = scope.spawn(move || {
                window_received.recv_timeout(WAIT).expect("in-window writes reached the server");
                // Give excess threads a moment to prove backpressure held them before sending.
                std::thread::sleep(std::time::Duration::from_millis(50));
                assert_eq!(
                    drained.load(Ordering::SeqCst),
                    in_window,
                    "writes past MAX_STREAM_BYTES were sent before replies arrived"
                );
                release_replies.send(()).unwrap();
            });
            let writers: Vec<_> = (1..=WRITES as u64)
                .map(|sequence| {
                    let client = client.clone();
                    let slices = &slices;
                    scope.spawn(move || {
                        let extent = ExtentId { cell: client.cell(), sequence };
                        futures::executor::block_on(
                            client.write_with_barriers_async(extent, 0, slices, barriers),
                        )
                    })
                })
                .collect();
            for writer in writers {
                assert_eq!(writer.join().unwrap(), Ok(()));
            }
            releaser.join().unwrap();
        });
    });
    drop(client);
    answering.join().unwrap();
    // 96 * 4 MiB = 384 MiB total; streaming keeps peak heap to a few MiB at most.
    assert!(
        peak < 16 << 20,
        "peak heap {} MiB for {WRITES} concurrent 4 MiB writes (expected < 16 MiB)",
        peak >> 20
    );
}

/// Board 14975: promoting a forked ephemeral disk cell (even after its parent version was dropped)
/// and a standalone ephemeral disk cell into their home bucket preserves every live extent, root,
/// parent frees, and spent sequences, retires the ephemeral reference and journal note, and lets
/// the promoted cell take on another directory and cut bucket versions.
#[cfg(not(madsim))]
#[test]
fn promote_ephemeral_fork_and_standalone_into_bucket() {
    host();
    let ps = page_size() as usize;
    let dir = tempfile::tempdir().unwrap();
    let ephemeral = futures::executor::block_on(cladefs_core::ephemeral_host::open(
        &dir.path().join("ephemeral"),
    ))
    .unwrap();
    let socket = dir.path().join("cladefsd.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    std::thread::spawn(move || serve(listener));
    let daemon = crate::Daemon::process();
    let bucket = crate::cells::daemon_bucket().unwrap();
    let buckets = control(bucket.ephemeral_buckets()).unwrap();

    // Create parent with 2 extents and cut a version.
    let parent_path = dir.path().join("parent");
    let parent = CellClient::connect(&socket, &parent_path, 1 << 24).unwrap();
    let p_keep = ExtentId { cell: parent.cell(), sequence: 1 };
    let p_free = ExtentId { cell: parent.cell(), sequence: 2 };
    write(&parent, p_keep, 0, &pattern(10, ps)).unwrap();
    write(&parent, p_free, 0, &pattern(11, ps)).unwrap();
    parent.commit(Some(b"parent-root")).unwrap();
    let version = parent.make_version().unwrap();
    control(crate::cells::sync(daemon, parent_path.clone())).unwrap();

    // Fork ephemeral child from that version, then drop the version on the parent.
    let child_path = dir.path().join("child");
    let child = control(crate::cells::fork_ephemeral_of_version(
        daemon,
        version_cell(version),
        version.version,
        child_path.clone(),
        None,
    ))
    .unwrap();
    assert!(local_cell::host_ephemeral(&child_path).unwrap());
    drop(parent);
    control(crate::cells::drop_versions(
        daemon,
        parent_path.clone(),
        std::collections::BTreeSet::from([version.version]),
    ))
    .unwrap();

    // Write own extents, free one own extent (creating a spent epoch-0 sequence) and one parent
    // extent, commit, and close.
    let client = CellClient::connect(&socket, &child_path, 1 << 24).unwrap();
    assert!(client.is_ephemeral());
    let own_keep = ExtentId { cell: child.id, sequence: 1 };
    let own_spent = ExtentId { cell: child.id, sequence: 2 };
    write(&client, own_keep, 0, &pattern(20, ps)).unwrap();
    write(&client, own_spent, 0, &pattern(21, ps)).unwrap();
    client.commit(Some(b"mid-root")).unwrap();
    client.free(own_spent).unwrap();
    client.free(p_free).unwrap();
    client.commit(Some(b"final-root")).unwrap();
    drop(client);

    // Promote into the bucket.
    let res = control(crate::promote::promote_on(daemon, child_path.clone(), 0)).unwrap();
    assert_eq!(res.cell, child);
    assert!(res.segments_uploaded >= 1);
    assert_eq!(res.extents_uploaded, 1);
    assert_eq!(res.bytes_uploaded, ps as u64);

    // Local directory is now bucket-backed; ephemeral reference & journal entry are gone.
    assert!(!local_cell::host_ephemeral(&child_path).unwrap());
    assert!(!child_path.join("local-checkpoint").exists());
    assert!(!child_path.join(local_cell::PROMOTING_MARKER).exists());
    assert!(futures::executor::block_on(ephemeral.entry(child)).unwrap().is_none());
    let refs = control(bucket_cell::lifecycle::ephemeral_references(
        &*bucket,
        &buckets,
        ephemeral.incarnation(),
    ))
    .unwrap();
    assert!(refs.iter().all(|(_, c)| *c != child), "ephemeral ref not retired: {refs:?}");

    // Reopen locally as a bucket-backed cell: reads match, spent epoch-0 sequence is still refused,
    // and new bucket versions work.
    let client = CellClient::connect(&socket, &child_path, 1 << 24).unwrap();
    assert!(!client.is_ephemeral());
    assert_eq!(client.root().unwrap(), b"final-root");
    assert_eq!(read(&client, p_keep, 0, ps).unwrap(), pattern(10, ps));
    assert_eq!(read(&client, own_keep, 0, ps).unwrap(), pattern(20, ps));
    assert_eq!(read(&client, p_free, 0, ps), Err(Errno::ENOENT));
    assert_eq!(read(&client, own_spent, 0, ps), Err(Errno::ENOENT));
    assert_eq!(
        write(&client, own_spent, 0, &pattern(99, ps)),
        Err(Errno::EPERM),
        "spent epoch-0 sequence must stay rejected after promotion"
    );
    let post = ExtentId { cell: child.id, sequence: client.info().unwrap().sequence_floor + 1 };
    write(&client, post, 0, &pattern(22, ps)).unwrap();
    client.commit(Some(b"post-promote")).unwrap();
    let v_after = client.make_version().unwrap();
    assert_ne!(v_after.version, 0);
    drop(client);
    control(crate::cells::sync(daemon, child_path.clone())).unwrap();

    // Take the promoted cell into a fresh directory (simulating another host) and verify full state.
    let taken_path = dir.path().join("taken");
    let taken = control(cladefs_core::open_cell::Opening::here().unwrap().take(
        &taken_path,
        1 << 24,
        child,
        Some(10),
    ))
    .unwrap();
    assert!(!taken.is_ephemeral());
    control(taken.close());
    let taken_client = CellClient::connect(&socket, &taken_path, 1 << 24).unwrap();
    assert!(!taken_client.is_ephemeral());
    assert_eq!(taken_client.root().unwrap(), b"post-promote");
    assert_eq!(read(&taken_client, p_keep, 0, ps).unwrap(), pattern(10, ps));
    assert_eq!(read(&taken_client, own_keep, 0, ps).unwrap(), pattern(20, ps));
    assert_eq!(read(&taken_client, post, 0, ps).unwrap(), pattern(22, ps));
    assert_eq!(read(&taken_client, p_free, 0, ps), Err(Errno::ENOENT));
    drop(taken_client);

    // Standalone (parentless) ephemeral Fxfs cell promotes cleanly as Made::Root.
    let solo_path = dir.path().join("solo");
    let solo_id = control(cladefs_core::OpenCell::create_ephemeral_closed_on(
        &daemon.host,
        &solo_path,
        1 << 24,
        0,
        Kind::Disk,
        &cladefs_core::host_cell::keeping_on(&daemon.host).unwrap(),
    ))
    .unwrap();
    let solo = CellClient::connect(&socket, &solo_path, 1 << 24).unwrap();
    assert!(solo.is_ephemeral());
    let solo_ext = ExtentId { cell: solo_id.id, sequence: 1 };
    write(&solo, solo_ext, 0, &pattern(30, ps)).unwrap();
    solo.commit(Some(b"solo-root")).unwrap();
    drop(solo);

    let solo_res = control(crate::promote::promote_on(daemon, solo_path.clone(), 0)).unwrap();
    assert_eq!(solo_res.cell, solo_id);
    assert!(!local_cell::host_ephemeral(&solo_path).unwrap());
    let solo = CellClient::connect(&socket, &solo_path, 1 << 24).unwrap();
    assert!(!solo.is_ephemeral());
    assert_eq!(solo.root().unwrap(), b"solo-root");
    assert_eq!(read(&solo, solo_ext, 0, ps).unwrap(), pattern(30, ps));
    drop(solo);
}

/// Board 14975: background pre-copy promotion while a VM has an ephemeral disk cell open uploads
/// sealed extents ahead of cutover, handles pre-copied extents freed before cutover, blocks
/// concurrent deletion while active, supports abort + re-promote, and cleans up unpromoted bucket
/// heads when an aborted ephemeral cell is deleted.
#[cfg(not(madsim))]
#[test]
fn promote_ephemeral_precopy_while_open_and_abort() {
    host();
    let ps = page_size() as usize;
    let dir = tempfile::tempdir().unwrap();
    let _ephemeral = futures::executor::block_on(cladefs_core::ephemeral_host::open(
        &dir.path().join("ephemeral"),
    ))
    .unwrap();
    let socket = dir.path().join("cladefsd.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    std::thread::spawn(move || serve(listener));
    let daemon = crate::Daemon::process();
    let bucket = crate::cells::daemon_bucket().unwrap();

    // Standalone ephemeral cell opened by a VM client.
    let path = dir.path().join("precopy");
    let cell = control(cladefs_core::OpenCell::create_ephemeral_closed_on(
        &daemon.host,
        &path,
        1 << 24,
        0,
        Kind::Disk,
        &cladefs_core::host_cell::keeping_on(&daemon.host).unwrap(),
    ))
    .unwrap();
    let client = CellClient::connect(&socket, &path, 1 << 24).unwrap();
    let ext_pre_keep = ExtentId { cell: cell.id, sequence: 1 };
    let ext_pre_free = ExtentId { cell: cell.id, sequence: 2 };
    write(&client, ext_pre_keep, 0, &pattern(41, ps)).unwrap();
    write(&client, ext_pre_free, 0, &pattern(42, ps)).unwrap();
    client.commit(Some(b"before-precopy")).unwrap();

    // Start pre-copy while VM has the cell open.
    assert_eq!(control(crate::promote::prepare_on(daemon, path.clone(), 0)).unwrap(), cell);
    // Deterministically wait for the first pre-copy round to upload both initial extents
    // (review 231 finding 1170).
    let precopied = control(crate::promote::wait_precopied(daemon, &path, 2));
    assert_eq!(precopied, 2);

    // Review 231 #1171: a remote host cannot take the prepared head before cutover (`ESTALE`).
    let remote_dir = dir.path().join("remote-early-take");
    let early_take = match control(cladefs_core::open_cell::Opening::here().unwrap().take(
        &remote_dir,
        1 << 24,
        cell,
        Some(100),
    )) {
        Ok(_) => panic!("remote take must be refused before cutover"),
        Err(err) => err,
    };
    assert_eq!(early_take.errno(), Some(Errno::ESTALE));

    // DeleteCell is refused with EBUSY while pre-copy promotion is active (review 231 #1170).
    assert_eq!(delete_cell(&path).unwrap_err().errno(), Some(Errno::EBUSY));

    // Promote refuses EBUSY while VM still holds the cell open (without killing active pre-copy).
    let busy = control(crate::promote::promote_on(daemon, path.clone(), 0)).unwrap_err();
    assert_eq!(crate::control::errno(&busy), Some(Errno::EBUSY));

    // While running, free one pre-copied extent and write a delta extent.
    let ext_delta = ExtentId { cell: cell.id, sequence: 3 };
    write(&client, ext_delta, 0, &pattern(43, ps)).unwrap();
    client.free(ext_pre_free).unwrap();
    client.commit(Some(b"after-delta")).unwrap();
    // Disconnect VM (simulating release_cell / stop) and run fast delta cutover.
    drop(client);

    let res = control(crate::promote::promote_on(daemon, path.clone(), 0)).unwrap();
    assert_eq!(res.cell, cell);
    // Exactly 2 pre-copied extents + 1 delta extent proves the pre-copy writer was reused and
    // `ext_pre_free` was removed via `final_frees` (review 231 #1170).
    assert_eq!(res.extents_uploaded, 3);
    assert!(!local_cell::host_ephemeral(&path).unwrap());

    // Reopen locally and take into a fresh directory from the bucket to verify exact state.
    let client = CellClient::connect(&socket, &path, 1 << 24).unwrap();
    assert!(!client.is_ephemeral());
    assert_eq!(client.root().unwrap(), b"after-delta");
    assert_eq!(read(&client, ext_pre_keep, 0, ps).unwrap(), pattern(41, ps));
    assert_eq!(read(&client, ext_delta, 0, ps).unwrap(), pattern(43, ps));
    assert_eq!(read(&client, ext_pre_free, 0, ps), Err(Errno::ENOENT));
    drop(client);

    let taken_path = dir.path().join("precopy-taken");
    let taken = control(cladefs_core::open_cell::Opening::here().unwrap().take(
        &taken_path,
        1 << 24,
        cell,
        Some(100),
    ))
    .unwrap();
    control(taken.close());
    let taken_client = CellClient::connect(&socket, &taken_path, 1 << 24).unwrap();
    assert_eq!(taken_client.root().unwrap(), b"after-delta");
    assert_eq!(read(&taken_client, ext_pre_keep, 0, ps).unwrap(), pattern(41, ps));
    assert_eq!(read(&taken_client, ext_delta, 0, ps).unwrap(), pattern(43, ps));
    assert_eq!(read(&taken_client, ext_pre_free, 0, ps), Err(Errno::ENOENT));
    drop(taken_client);

    // Prepare -> abort -> prepare -> promote succeeds cleanly (review 231 #1170).
    let repro_path = dir.path().join("abort-then-promote");
    let repro_cell = control(cladefs_core::OpenCell::create_ephemeral_closed_on(
        &daemon.host,
        &repro_path,
        1 << 24,
        0,
        Kind::Disk,
        &cladefs_core::host_cell::keeping_on(&daemon.host).unwrap(),
    ))
    .unwrap();
    control(crate::promote::prepare_on(daemon, repro_path.clone(), 0)).unwrap();
    control(crate::promote::abort_on(daemon, repro_path.clone())).unwrap();
    control(crate::promote::prepare_on(daemon, repro_path.clone(), 0)).unwrap();
    let repro_res = control(crate::promote::promote_on(daemon, repro_path.clone(), 0)).unwrap();
    assert_eq!(repro_res.cell, repro_cell);
    assert!(!local_cell::host_ephemeral(&repro_path).unwrap());

    // Abort + DeleteCell cleans up the unpromoted bucket head.
    let abort_path = dir.path().join("aborted");
    let abort_cell = control(cladefs_core::OpenCell::create_ephemeral_closed_on(
        &daemon.host,
        &abort_path,
        1 << 24,
        0,
        Kind::Disk,
        &cladefs_core::host_cell::keeping_on(&daemon.host).unwrap(),
    ))
    .unwrap();
    control(crate::promote::prepare_on(daemon, abort_path.clone(), 0)).unwrap();
    control(crate::promote::abort_on(daemon, abort_path.clone())).unwrap();
    // Still ephemeral; deleting it ends the unpromoted Head in the bucket.
    assert!(local_cell::host_ephemeral(&abort_path).unwrap());
    delete_cell(&abort_path).unwrap();
    let head = control(bucket_cell::head::get(&*bucket, abort_cell)).unwrap().unwrap();
    assert!(
        head.deleted(),
        "deleting aborted promoted ephemeral cell must end its unpromoted head"
    );
}

/// Board 14975: promotion supports closed ephemeral memory cells as well as disk cells, refuses
/// already-bucket-backed cells (`ENOTSUP`), blocks opens while `PROMOTING_MARKER` is present
/// (`EBUSY`), and recovers cleanly on retry if a crash interrupted local directory flipping after
/// the bucket head swapped.
#[cfg(not(madsim))]
#[test]
fn promote_ephemeral_crash_recovery_and_refusals() {
    host();
    let ps = page_size() as usize;
    let dir = tempfile::tempdir().unwrap();
    let _ephemeral = futures::executor::block_on(cladefs_core::ephemeral_host::open(
        &dir.path().join("ephemeral"),
    ))
    .unwrap();
    let socket = dir.path().join("cladefsd.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    std::thread::spawn(move || serve(listener));
    let daemon = crate::Daemon::process();

    // Closed ephemeral memory cell promotes cleanly into the bucket.
    let mem_path = dir.path().join("mem-ephemeral");
    let mem_id = control(cladefs_core::OpenCell::create_ephemeral_closed_on(
        &daemon.host,
        &mem_path,
        1 << 20,
        0,
        Kind::Memory,
        &cladefs_core::host_cell::keeping_on(&daemon.host).unwrap(),
    ))
    .unwrap();
    let promoted = control(crate::promote::promote_on(daemon, mem_path.clone(), 0)).unwrap();
    assert_eq!(promoted.cell, mem_id);
    assert!(!local_cell::host_ephemeral(&mem_path).unwrap());

    // Bucket-backed cell is refused (`ENOTSUP`).
    let bucket_path = dir.path().join("already-bucket");
    let client = CellClient::connect(&socket, &bucket_path, 1 << 24).unwrap();
    client.commit(Some(b"b")).unwrap();
    drop(client);
    let err = control(crate::promote::promote_on(daemon, bucket_path.clone(), 0)).unwrap_err();
    assert_eq!(crate::control::errno(&err), Some(Errno::ENOTSUP));

    // Crash recovery: simulate crash leaving `PROMOTING_MARKER` after `store` already flipped.
    let crash_path = dir.path().join("crash-promote");
    let crash_id = control(cladefs_core::OpenCell::create_ephemeral_closed_on(
        &daemon.host,
        &crash_path,
        1 << 24,
        0,
        Kind::Disk,
        &cladefs_core::host_cell::keeping_on(&daemon.host).unwrap(),
    ))
    .unwrap();
    let client = CellClient::connect(&socket, &crash_path, 1 << 24).unwrap();
    let ext = ExtentId { cell: crash_id.id, sequence: 1 };
    write(&client, ext, 0, &pattern(55, ps)).unwrap();
    client.commit(Some(b"crash-root")).unwrap();
    drop(client);

    control(crate::promote::promote_on(daemon, crash_path.clone(), 0)).unwrap();
    // Review 231 #1176: repeating promote on an already-promoted standalone cell (e.g. lost reply)
    // is idempotent and succeeds with zero additional uploads, whereas a natively bucket-backed
    // cell above returned ENOTSUP.
    let retry_ok = control(crate::promote::promote_on(daemon, crash_path.clone(), 0)).unwrap();
    assert_eq!(retry_ok.cell, crash_id);
    assert_eq!(retry_ok.segments_uploaded, 0);

    // Put PROMOTING_MARKER back to simulate a crash between `store` flip and marker removal.
    std::fs::write(crash_path.join(local_cell::PROMOTING_MARKER), b"1").unwrap();
    let open_err = match control(cladefs_core::OpenCell::open(&crash_path)) {
        Ok(_) => panic!("open must refuse while PROMOTING_MARKER is present"),
        Err(err) => err,
    };
    assert_eq!(open_err.errno(), Some(Errno::EBUSY));
    // Retrying promote clears the marker and restores openability.
    control(crate::promote::promote_on(daemon, crash_path.clone(), 0)).unwrap();
    assert!(!crash_path.join(local_cell::PROMOTING_MARKER).exists());
    let client = CellClient::connect(&socket, &crash_path, 1 << 24).unwrap();
    assert_eq!(read(&client, ext, 0, ps).unwrap(), pattern(55, ps));
    drop(client);
}

/// TASK-456.3, hotbed review 301 finding 1771: `MemoryCell::open_forked` + `MemoryCell::window`
/// shares identical backing pages across live forks and diverges privately on guest stores.
#[cfg(target_os = "linux")]
#[test]
fn memory_windows_map_what_faults_reach_and_share_their_pages() {
    use cladefs_wire::memory_cell::MemoryCell;
    use std::ptr::NonNull;
    host();
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("cladefsd.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    std::thread::spawn(move || serve(listener));
    let ps = page_size();
    // Three nodes of the tree's, the last part of one.
    const PAGES: u64 = 400;
    let size = PAGES * ps;
    let memory = MemoryCell::open(&socket, &dir.path().join("memory"), size).unwrap();
    let mut image = Vec::with_capacity(size as usize);
    for page in 0..PAGES {
        image.extend(pattern(page as u8, ps as usize));
    }
    memory.write(0, &image).unwrap();
    memory.discard(200 * ps, 30 * ps).unwrap();
    image[(200 * ps) as usize..(230 * ps) as usize].fill(0);
    memory.commit().unwrap();
    let (one, two) = (dir.path().join("one"), dir.path().join("two"));
    let version = memory.make_version().unwrap();
    memory.close().unwrap();

    let restore = |path: &Path| {
        let memory_cell = MemoryCell::open_forked(&socket, path, version, size).unwrap();
        let base = memory_noreserve(PAGES as usize);
        // SAFETY: The memory is the test's, and outlives the memory_cell (unmapped once it goes).
        unsafe { memory_cell.window(base, size, None) }.unwrap();
        (memory_cell, base)
    };
    let ((first, a), (second, b)) = (restore(&one), restore(&two));
    // The window's bytes from `at` to `end`, as the guest reads them.
    let read = |base: NonNull<u8>, at: u64, end: u64| -> Vec<u8> {
        // SAFETY: The window's memory, whose faults its memory_cell serves.
        (at..end).map(|at| unsafe { base.as_ptr().add(at as usize).read_volatile() }).collect()
    };
    assert!(read(a, 0, size) == image, "the first window holds the image");
    assert!(read(b, 0, size) == image, "the second window holds the image");
    for page in [0, 150, 340, 399] {
        let (at, bt) = (a.as_ptr() as usize + (page * ps) as usize, b.as_ptr() as usize);
        let bt = bt + (page * ps) as usize;
        assert_eq!(mapped_from(at), mapped_from(bt), "page {page} isn't shared");
    }

    cladefs_core::guest_thread_started();
    let at = a.as_ptr() as usize + (5 * ps) as usize;
    // SAFETY: As above, a write of the guest's.
    unsafe { (at as *mut u8).write_volatile(0xee) };
    let bt = b.as_ptr() as usize + (5 * ps) as usize;
    assert_ne!(mapped_from(at), mapped_from(bt), "the write reached the shared page");
    assert_eq!(read(a, 5 * ps, 5 * ps + 1), [0xee]);
    assert_eq!(read(b, 5 * ps, 6 * ps), pattern(5, ps as usize), "the other window changed");
    assert_eq!(first.private_runs().unwrap(), vec![5 * ps..6 * ps]);
    assert_eq!(second.private_pages().unwrap(), 0);

    first.close().unwrap();
    second.close().unwrap();
    for base in [a, b] {
        // SAFETY: Unmaps the memory, which nothing uses any more.
        assert_eq!(unsafe { libc::munmap(base.as_ptr().cast(), size as usize) }, 0);
    }
}

/// `pages` pages of anonymous memory the test owns, reserving none: what a VMM maps a guest's
/// memory as.
#[cfg(target_os = "linux")]
fn memory_noreserve(pages: usize) -> std::ptr::NonNull<u8> {
    // SAFETY: Maps anonymous memory, which the test owns.
    let memory = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            pages * page_size() as usize,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_NORESERVE,
            -1,
            0,
        )
    };
    assert_ne!(memory, libc::MAP_FAILED, "{}", std::io::Error::last_os_error());
    std::ptr::NonNull::new(memory.cast()).unwrap()
}

/// Board 13871 (review 487 #3068, #3070; review 488 #3084): embedded cell openings enforce live
/// process open-file headroom under `RLIMIT_NOFILE` (even when the old daemon-only static estimate
/// of `OWN_OPEN_FILES + 16` would have admitted), refuse cleanly with `EMFILE` before allocating
/// any managed child directory for `create_embedded` or `fork_embedded`, and bound gRPC reasons.
/// The live count is at most `FDS_RECOUNT` old (board 16889: a walk of every open file at each
/// opening made 50,000 cells' openings quadratic), so the embedder's own files are seen once it
/// has passed: the test waits it out after opening them.
#[cfg(target_os = "linux")]
#[test]
fn embedded_cell_open_refuses_cleanly_before_exhausting_rlimit_nofile() {
    host();
    let dir = tempfile::tempdir().unwrap();
    let disk_dir = dir.path().join("disk");
    let daemon = crate::Daemon::process();
    daemon.configure_disks(std::slice::from_ref(&disk_dir)).unwrap();
    let tenant0_dir = disk_dir.join("cells").join(base32_id::Padded(0u64).to_string());
    let count_tenant0_cells = || {
        std::fs::read_dir(&tenant0_dir)
            .map(|entries| entries.filter_map(Result::ok).count())
            .unwrap_or(0)
    };

    struct RestoreNofile(libc::rlimit);
    impl Drop for RestoreNofile {
        fn drop(&mut self) {
            // SAFETY: Restores the process's original RLIMIT_NOFILE on normal exit or panic.
            let _ = unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &self.0) };
        }
    }

    // 1. Exercise a soft limit (2048 -> budget 1536) ABOVE the old static daemon-only fast path
    //    (OWN_OPEN_FILES=1024 + 16 = 1040) with 0 embedded cells open, while holding enough
    //    non-cladefs FDs to push live usage over 1536. Install soft_2048 BEFORE opening filler
    //    files so an inherited 1024 soft limit does not fail test setup (review 489 #3089).
    let mut orig = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    // SAFETY: Reads the process's open-file limits into `orig`.
    assert_eq!(unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut orig) }, 0);
    assert!(
        orig.rlim_max >= 2048,
        "test requires RLIMIT_NOFILE hard limit >= 2048, got {}",
        orig.rlim_max
    );
    let _restore_nofile = RestoreNofile(orig);
    let soft_2048 = libc::rlimit { rlim_cur: 2048, ..orig };
    // SAFETY: Temporarily sets this test process's soft FD limit to 2048; `_restore_nofile`
    // restores `orig` after all filler files are dropped.
    assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &soft_2048) }, 0);

    let refused_create = {
        let base_open = std::fs::read_dir("/proc/self/fd").unwrap().count();
        let mut extras = Vec::new();
        while base_open + extras.len() < 1540 {
            extras.push(std::fs::File::open("/dev/null").unwrap());
        }
        std::thread::sleep(crate::embedded::FDS_RECOUNT);
        futures::executor::block_on(daemon.create_embedded(
            0,
            1 << 20,
            bucket_cell::cell::Kind::Sqlite,
        ))
    };

    assert_eq!(
        refused_create.err(),
        Some(Errno::EMFILE),
        "live process FDs above 75% of 2048 must refuse create_embedded with EMFILE"
    );
    assert_eq!(
        count_tenant0_cells(),
        0,
        "refused create_embedded must not create any child directory under tenant 0"
    );

    // 2. Create one cell, cut a version, then verify a refused `fork_embedded` returns EMFILE
    //    without publishing any orphan child directory under tenant 0. Closing the fillers must
    //    allow openings again immediately without waiting out `FDS_RECOUNT` (review 1002 #5598).
    let first = futures::executor::block_on(daemon.create_embedded(
        0,
        1 << 20,
        bucket_cell::cell::Kind::Sqlite,
    ))
    .expect("first embedded cell must open cleanly");
    let version =
        futures::executor::block_on(first.make_version(None)).expect("make_version must succeed");
    let before_fork_children = count_tenant0_cells();
    assert_eq!(before_fork_children, 1);

    let refused_fork = {
        let open_now = std::fs::read_dir("/proc/self/fd").unwrap().count();
        let mut fork_extras = Vec::new();
        while open_now + fork_extras.len() < 1540 {
            fork_extras.push(std::fs::File::open("/dev/null").unwrap());
        }
        std::thread::sleep(crate::embedded::FDS_RECOUNT);
        futures::executor::block_on(daemon.fork_embedded(0, version, 1 << 20))
    };

    assert_eq!(
        refused_fork.err(),
        Some(Errno::EMFILE),
        "fork_embedded past 75% of RLIMIT_NOFILE must refuse with EMFILE"
    );
    assert_eq!(
        count_tenant0_cells(),
        before_fork_children,
        "refused fork_embedded must not publish an orphan child under tenant 0"
    );
    drop(first);
    drop(_restore_nofile);

    // Review 487 #3073: oversized gRPC status reasons are bounded while preserving code & errno.
    let huge = format!("no image is named \"{}\"", "a".repeat(8192));
    let bounded = crate::control::saying(Errno::ENOENT, huge);
    assert_eq!(bounded.code(), tonic::Code::NotFound);
    assert!(bounded.message().len() <= 1024, "bounded len {}", bounded.message().len());
    assert!(bounded.message().ends_with("..."));
    assert_eq!(bounded.metadata().get("cladefs-errno").and_then(|v| v.to_str().ok()), Some("2"));
}

#[test]
fn serve_vm_socket_for_cells_enforces_allowlist_and_read_only() {
    use crate::control::proto::{CellKind, CreateCellRequest};
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    host();
    let dir = tempfile::tempdir().unwrap();
    let disk_root = dir.path().join("disk0");
    let grants_dir = dir.path().join("grants");
    let control_sock = dir.path().join("control.sock");
    let vm_sock = dir.path().join("vm.sock");
    std::fs::create_dir(&disk_root).unwrap();
    std::fs::create_dir(&grants_dir).unwrap();

    let daemon = crate::Daemon::new();
    daemon.configure_disks(&[disk_root]).unwrap();

    let (rw_cell, ro_cell, other_cell) = daemon.block_on(async {
        let listener = tokio::net::UnixListener::bind(&control_sock).unwrap();
        let incoming = tokio_stream::wrappers::UnixListenerStream::new(listener);
        let serving = tokio::spawn(crate::control::serve_control_with(
            Arc::clone(&daemon),
            incoming,
            grants_dir.clone(),
        ));

        let mut client = {
            let deadline = Instant::now() + Duration::from_secs(5);
            loop {
                if let Ok(c) = crate::control::connect(&control_sock).await {
                    break c;
                }
                assert!(Instant::now() < deadline, "control socket never ready");
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        };

        let mut create_disk = async || {
            let created = client
                .create_cell(CreateCellRequest {
                    capacity: 4 << 20,
                    tenant: 0,
                    cell: 0,
                    kind: CellKind::Disk as i32,
                    ..Default::default()
                })
                .await
                .unwrap()
                .into_inner();
            cladefs_core::CellId { tenant: created.tenant, id: created.cell }
        };

        let rw = create_disk().await;
        let ro = create_disk().await;
        let other = create_disk().await;
        serving.abort();
        let _ = serving.await;
        (rw, ro, other)
    });

    // Seed an extent into `ro_cell` via a read-write socket before attaching it read-only.
    let seed_sock = dir.path().join("seed.sock");
    let seed_guard = daemon
        .block_on(daemon.serve_vm_socket_for_cell(ro_cell, seed_sock.clone(), None, None))
        .expect("seed VM socket");
    {
        let seed_client = CellClient::connect_cell(&seed_sock, ro_cell).expect("open ro_cell rw");
        let ps = page_size() as usize;
        let extent = ExtentId { cell: ro_cell.id, sequence: 1 };
        let data = pattern(42, ps);
        seed_client.write(extent, 0, &[VolatileSlice::from(&data[..])]).expect("seed write");
        seed_client.commit(None).expect("seed commit");
    }
    drop(seed_guard);

    // Validation errors on `serve_vm_socket_for_cells`.
    assert_eq!(
        daemon
            .block_on(daemon.serve_vm_socket_for_cells(
                Vec::new(),
                vm_sock.clone(),
                None,
                None,
                None,
            ))
            .err(),
        Some(Errno::EINVAL),
        "empty grant list must fail with EINVAL"
    );
    assert_eq!(
        daemon
            .block_on(daemon.serve_vm_socket_for_cells(
                vec![
                    crate::VmCellGrant { cell: rw_cell, read_only: false },
                    crate::VmCellGrant { cell: rw_cell, read_only: true },
                ],
                vm_sock.clone(),
                None,
                None,
                None,
            ))
            .err(),
        Some(Errno::EINVAL),
        "duplicate cell must fail with EINVAL"
    );
    assert_eq!(
        daemon
            .block_on(daemon.serve_vm_socket_for_cells(
                vec![
                    crate::VmCellGrant { cell: rw_cell, read_only: false },
                    crate::VmCellGrant {
                        cell: cladefs_core::CellId { tenant: 99, id: ro_cell.id },
                        read_only: true,
                    },
                ],
                vm_sock.clone(),
                None,
                None,
                None,
            ))
            .err(),
        Some(Errno::EINVAL),
        "cross-tenant grants must fail with EINVAL"
    );

    // Peer-PID scoping rejects connections from any other PID (review 593 #3787).
    let wrong_pid_sock = dir.path().join("wrong-pid.sock");
    let wrong_pid_guard = daemon
        .block_on(daemon.serve_vm_socket_for_cells(
            vec![crate::VmCellGrant { cell: rw_cell, read_only: false }],
            wrong_pid_sock.clone(),
            None,
            None,
            Some(std::process::id().wrapping_add(1)),
        ))
        .expect("serve pid-scoped VM socket");
    assert!(
        CellClient::connect_cell(&wrong_pid_sock, rw_cell).is_err(),
        "connection from mismatched peer PID must be refused"
    );
    drop(wrong_pid_guard);

    let guard = daemon
        .block_on(daemon.serve_vm_socket_for_cells(
            vec![
                crate::VmCellGrant { cell: rw_cell, read_only: false },
                crate::VmCellGrant { cell: ro_cell, read_only: true },
            ],
            vm_sock.clone(),
            None,
            None,
            Some(std::process::id()),
        ))
        .expect("serve multi-cell VM socket");

    // Unlisted cell and cell creation must be rejected with EACCES.
    assert_eq!(
        CellClient::connect_cell(&vm_sock, other_cell).err().and_then(|e| e.errno()),
        Some(Errno::EACCES),
        "unlisted cell must be denied with EACCES"
    );
    assert_eq!(
        CellClient::connect_new(&vm_sock, 0, 4 << 20).err().and_then(|e| e.errno()),
        Some(Errno::EACCES),
        "cell creation on a cell-scoped VM socket must be denied with EACCES"
    );

    // RW cell allows writes and commits.
    let ps = page_size() as usize;
    let rw_client = CellClient::connect_cell(&vm_sock, rw_cell).expect("open rw_cell");
    let rw_extent = ExtentId { cell: rw_cell.id, sequence: 1 };
    let rw_data = pattern(7, ps);
    rw_client.write(rw_extent, 0, &[VolatileSlice::from(&rw_data[..])]).expect("rw write");
    rw_client.commit(None).expect("rw commit");

    // RO cell allows reads, quiescent mappings, and versioning, but refuses all mutations with EROFS.
    let ro_client = CellClient::connect_cell(&vm_sock, ro_cell).expect("open ro_cell ro");
    let ro_extent = ExtentId { cell: ro_cell.id, sequence: 1 };
    let mut buf = vec![0u8; ps];
    ro_client
        .read(ro_extent, 0, &mut [cladefs_core::memory::VolatileSliceMut::from(&mut buf[..])])
        .expect("ro read must succeed");
    assert_eq!(buf, pattern(42, ps));

    assert!(
        ro_client.window_mappings_quiescent().is_ok(),
        "quiescent mappings on RO cell must succeed without mutating"
    );
    let ro_version = ro_client
        .make_version()
        .expect("versioning an RO cell for snapshots must succeed without mutating");
    let ro_cap = ro_client.capacity();

    let bad = pattern(99, ps);
    assert_eq!(
        ro_client
            .write(ExtentId { cell: ro_cell.id, sequence: 2 }, 0, &[VolatileSlice::from(&bad[..])])
            .err(),
        Some(Errno::EROFS),
        "write on RO cell must fail with EROFS"
    );
    assert_eq!(
        ro_client.free(ro_extent).err(),
        Some(Errno::EROFS),
        "free on RO cell must fail with EROFS"
    );
    assert_eq!(
        ro_client.commit(None).err(),
        Some(Errno::EROFS),
        "commit on RO cell must fail with EROFS"
    );

    // Opening an existing RO cell with `Opening::Create` (as Firecracker `PUT /cladefs/{id}` does)
    // must also succeed without mutating or creating anything.
    drop(ro_client);
    let ro_via_connect = CellClient::connect(&vm_sock, ro_cell.to_string(), 4 << 20)
        .expect("Firecracker-style connect (Opening::Create) on existing RO cell must succeed");
    assert_eq!(
        ro_via_connect.commit(None).err(),
        Some(Errno::EROFS),
        "Firecracker-style connect on RO cell must still enforce EROFS"
    );
    drop(ro_via_connect);

    // Growing an existing RO cell via `Opening::ForkOf` must fail with EROFS without mutating
    // its capacity (review 593 #3776).
    assert_eq!(
        CellClient::connect_forked(&vm_sock, ro_cell.to_string(), ro_version, ro_cap * 2)
            .err()
            .and_then(|e| e.errno()),
        Some(Errno::EROFS),
        "growing an existing RO cell via ForkOf must fail with EROFS"
    );
    let ro_after = CellClient::connect_cell(&vm_sock, ro_cell).expect("reopen ro_cell");
    assert_eq!(ro_after.capacity(), ro_cap, "RO cell capacity must remain unchanged");
    drop(ro_after);
    drop(rw_client);
    drop(guard);
    daemon.block_on(daemon.drain(Duration::from_secs(5))).unwrap();
}

/// Board 16775: `resume_tombstoned_deletions` skips a crash-zeroed live `store` file lacking both
/// `delete.bucket` and `store.deleted` without aborting daemon boot, while still cleaning an empty
/// canonical cell directory and a stray `delete.bucket` sitting beside a valid live `store`.
#[test]
fn boot_tombstone_scan_skips_crash_zeroed_live_store() {
    use std::sync::Arc;

    let dir = tempfile::tempdir().unwrap();
    let disk_root = dir.path().join("disk0");
    let daemon = crate::Daemon::new();
    let bucket = Arc::new(
        bucket_cell::object_bucket::ObjectBucket::new(
            Arc::new(object_store::memory::InMemory::new()),
            "board-16775",
        )
        .unrouted(),
    );
    let url = format!("memory:///board-16775-{:p}", Arc::as_ptr(&bucket));
    cladefs_core::host_cell::use_bucket_on(&daemon.host, &url, Arc::clone(&bucket));
    crate::storage::install_daemon_bucket_on(&daemon, Arc::clone(&bucket));
    daemon.configure_disks(std::slice::from_ref(&disk_root)).unwrap();

    let tenant_dir = disk_root.join("cells").join(base32_id::Padded(1).to_string());
    // 1. Crash-zeroed live `store` (no `delete.bucket`, no `store.deleted`).
    let zeroed_dir = tenant_dir.join(base32_id::Padded(10).to_string());
    std::fs::create_dir_all(&zeroed_dir).unwrap();
    std::fs::write(zeroed_dir.join(local_cell::DESCRIPTION), vec![0u8; 128]).unwrap();
    // 2. Empty canonical cell directory (post-intent-unlink crash, review 862 #5058).
    let empty_dir = tenant_dir.join(base32_id::Padded(11).to_string());
    std::fs::create_dir_all(&empty_dir).unwrap();
    // 3. Valid live `store` with a stray `delete.bucket` (review 862 #5052).
    let stray_cell = cladefs_core::CellId { tenant: 1, id: 12 };
    let stray_dir = tenant_dir.join(base32_id::Padded(12).to_string());
    std::fs::create_dir_all(&stray_dir).unwrap();
    let desc = local_cell::Description {
        block_size: cladefs_core::OpenCell::BLOCK_SIZE,
        capacity: 1 << 20,
        cell: stray_cell,
    };
    local_cell::create_host_on(daemon.host.local(), &stray_dir, desc, &url, local_cell::Kind::Disk)
        .unwrap();
    std::fs::write(stray_dir.join(local_cell::DELETE_BUCKET_INTENT), b"cell=1:12\ntoken=0\n")
        .unwrap();

    daemon.block_on(async {
        crate::cells::resume_tombstoned_deletions(&daemon)
            .await
            .expect("boot tombstone scan must not fail on crash-zeroed live store");
    });
    assert!(
        zeroed_dir.join(local_cell::DESCRIPTION).exists(),
        "crash-zeroed live store without markers must be left untouched by tombstone scan"
    );
    assert!(
        !empty_dir.exists(),
        "empty canonical cell directory must still be cleaned on boot (review 862 #5058)"
    );
    assert!(
        stray_dir.join(local_cell::DESCRIPTION).exists()
            && !stray_dir.join(local_cell::DELETE_BUCKET_INTENT).exists(),
        "stray delete.bucket beside valid live store must still be removed on boot"
    );
}
