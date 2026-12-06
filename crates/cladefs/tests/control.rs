// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! TASK-43.3: the extent daemon's control API, gRPC over a Unix socket, as the host's VM manager
//! calls it, from a client in Rust: every call, and the errors a cell a VM has open gives.
//!
//! The daemon serves on threads of this process: its control socket, and a VM socket, whose
//! connections, VM processes here, have cells open.

// cladefs: the daemon's, on Linux and macOS (board 13065).
#![cfg(not(madsim))]

mod common;

use cladefs::cladefsd::control;
use cladefs::cladefsd::control::proto::*;
use cladefs::{CellClient, CellId, Errno};
use common::daemon::{CAPACITY, Daemon, NEW, failure, name, write};
use common::pattern;
use std::time::Duration;
use tonic::Code;

/// The most a control call making or changing a cell may take (board 16305): a VM's boot makes
/// several in a row.
const BUDGET: Duration = Duration::from_millis(100);

/// What `call` returns, failing if it took longer than [`BUDGET`], saying `what` it was.
fn within_budget<T>(what: &str, call: impl FnOnce() -> T) -> T {
    let started = std::time::Instant::now();
    let answer = call();
    let took = started.elapsed();
    eprintln!("{what} took {took:?}");
    assert!(took < BUDGET, "{what} took {took:?}, over its budget of {BUDGET:?}");
    answer
}

/// Board 16305: on a bucket that takes a key's writes a second apart, as GCS takes a head's, cells
/// are made, placed, opened and looked at well within a VM boot's budget, none waiting out a
/// head's last write: a cell is made on its host, its head created behind in its final form,
/// taken, and its next opening here goes on from that taking. Before, making a cell wrote its head
/// twice, and its opening a third time, each a second after the last.
#[test]
fn cells_are_made_within_their_budget_on_a_spaced_bucket() {
    let dir = tempfile::tempdir().unwrap();
    let faults = dir.path().join("faults");
    std::fs::write(&faults, "rewrite-every-ms=1000").unwrap();
    let bucket = dir.path().join("bucket");
    std::fs::create_dir(&bucket).unwrap();
    // SAFETY: nextest runs each test in a process of its own, whose other threads don't read the
    // environment yet.
    unsafe {
        std::env::set_var("CLADEFSD_BUCKET", format!("file://{}", bucket.display()));
        std::env::set_var("CLADEFS_BUCKET_FAULTS", &faults);
        std::env::set_var("CLADEFSD_TOKEN", "1");
    }
    let mut daemon = Daemon::new(&dir.path().join("daemon"));
    // The bucket's first use, its probe and its allocator's block, off the budget.
    let warm = daemon.create(NEW, None).unwrap();
    for _ in 0..3 {
        let cell = within_budget("CreateCell", || daemon.create(NEW, Some(7)).unwrap());
        within_budget("PlaceCell", || daemon.place(cell, 7).unwrap());
        // Closed, stated read-only, or opened if its head's making is not done (review 736).
        let stat = within_budget("StatCell", || daemon.stat(cell).unwrap());
        assert_eq!(stat.placement_token, 7, "{stat:?}");
        let vm = within_budget("a VM's opening", || daemon.open(cell));
        write(&vm, &pattern(2), b"made");
        // Its VM went on from its making's taking, epoch 1, taking nothing again.
        let stat = daemon.stat(cell).unwrap();
        assert_eq!((stat.taken_token, stat.taken_epoch), (7, 1), "{stat:?}");
        drop(vm);
        daemon.wait_closed(cell);
    }
    // The bucket does space a head's writes: a commit uploaded right after its cell was made
    // waits out the second since its head was created.
    let cell = daemon.create(NEW, None).unwrap();
    let started = std::time::Instant::now();
    let vm = daemon.open(cell);
    write(&vm, &pattern(3), b"spaced");
    drop(vm);
    daemon.wait_closed(cell);
    daemon.sync(cell).unwrap();
    assert!(
        started.elapsed() >= Duration::from_millis(900),
        "a head written twice within {:?}: the bucket spaces no writes",
        started.elapsed()
    );
    // A fork of a version, sized and placed as asked in the same call: made on the host, opened on
    // the version's state as the host holds it, its fork's protocol behind (doc-33's local fork).
    // Sized again, placed again, stated, opened by its VM: none waits for the fork to be made,
    // whose making's last write waits out the second since its head's create.
    let version = daemon.version(cell).unwrap();
    let forking = |token, capacity| ForkCellRequest {
        version: version.version,
        tenant: version.tenant,
        cell: version.cell,
        token,
        capacity,
        ..Default::default()
    };
    // The version kept open here, as a base's is by its boots: its first fork reads its head.
    let base = daemon.runtime.block_on(daemon.client.fork_cell(forking(None, None))).unwrap();
    let base = base.into_inner();
    daemon.delete(CellId { tenant: base.tenant, id: base.cell }).unwrap();
    let forked = within_budget("ForkCell", || {
        let request = forking(Some(9), Some(2 * CAPACITY));
        daemon.runtime.block_on(daemon.client.fork_cell(request)).unwrap().into_inner()
    });
    let forked = CellId { tenant: forked.tenant, id: forked.cell };
    let stat = within_budget("StatCell", || daemon.stat(forked).unwrap());
    assert_eq!((stat.placement_token, stat.capacity), (9, 2 * CAPACITY), "{stat:?}");
    within_budget("ResizeCell", || daemon.resize(forked, 4 * CAPACITY).unwrap());
    within_budget("PlaceCell", || daemon.place(forked, 10).unwrap());
    let stat = within_budget("StatCell", || daemon.stat(forked).unwrap());
    assert_eq!((stat.placement_token, stat.capacity), (10, 4 * CAPACITY), "{stat:?}");
    let vm = within_budget("a VM's opening", || daemon.open(forked));
    write(&vm, &pattern(4), b"forked");
    // Its writer's taking carries its last placement's token.
    let stat = daemon.stat(forked).unwrap();
    assert_eq!((stat.taken_token, stat.capacity), (10, 4 * CAPACITY), "{stat:?}");
    drop(vm);
    // Its commits uploaded once its fork is made.
    daemon.wait_closed(forked);
    daemon.sync(forked).unwrap();
    let stat = daemon.stat(forked).unwrap();
    assert_eq!((stat.placement_token, stat.capacity), (10, 4 * CAPACITY), "{stat:?}");
    assert!(stat.uploaded >= 1, "{stat:?}");
    // A fork deleted before it is made: here at once, its head ended behind.
    let doomed = within_budget("ForkCell", || {
        daemon.runtime.block_on(daemon.client.fork_cell(forking(None, None))).unwrap().into_inner()
    });
    let doomed = CellId { tenant: doomed.tenant, id: doomed.cell };
    within_budget("DeleteCell", || daemon.delete(doomed).unwrap());
    let gone = daemon.stat(doomed).unwrap_err();
    assert_eq!(gone.code(), Code::NotFound, "{gone:?}");
    daemon.delete(forked).unwrap();
    daemon.delete(warm).unwrap();
}

/// A cell made, written by a VM, grown, forked, made a public base, synced to object storage,
/// dropped locally and taken back from object storage, placed, and deleted, through the API.
#[test]
fn cells_through_the_control_api() {
    // SAFETY: nextest runs each test in a process of its own, whose other threads don't read the
    // environment yet.
    unsafe {
        std::env::set_var("CLADEFSD_BUCKET", "memory:///cells");
        std::env::set_var("CLADEFSD_TOKEN", "1");
    }
    let dir = tempfile::tempdir().unwrap();
    let mut daemon = Daemon::new(dir.path());

    let cell = daemon.create(NEW, None).unwrap();
    assert_ne!(cell.id, 0);
    let vm = daemon.open(cell);
    assert_eq!(vm.cell(), cell.id);
    write(&vm, &pattern(1), b"base");
    drop(vm);
    let stat = daemon.wait_closed(cell);
    assert_eq!(
        stat,
        StatCellResponse {
            tenant: cell.tenant,
            cell: cell.id,
            capacity: CAPACITY,
            used: 64 << 10,
            available: CAPACITY - (64 << 10),
            public: false,
            open: false,
            own: 64 << 10,
            inherited: 0,
            own_extents: 1,
            inherited_extents: 0,
            committed: 1,
            // Closed, the stat inspects it read-only without taking its bucket head or starting an
            // uploader (board 16190, review 719 #4430): what it committed is already uploaded.
            uploading: false,
            taken_token: 0,
            taken_epoch: 0,
            taken_unix_ms: 0,
            uploaded: 1,
            pending_upload_bytes: 0,
            oldest_pending_ms: 0,
            fsync: FsyncLevel::Ordered.into(),
            // Not using Fast WAL (doc-29).
            fast_wal: false,
            fast_wal_bucket: String::new(),
            fast_wal_degraded: false,
            ephemeral: false,
            // Never placed: the daemon's placement's, CLADEFSD_TOKEN (board 13879).
            placement_token: 1,
            disk_bytes: stat.disk_bytes,
            disk_charged_bytes: stat.disk_charged_bytes,
            disk_granted_bytes: 0,
        }
    );
    // Closed, framed and uploaded: what it takes, and of no data to frame or seal, a reserve of
    // the one open cell's alone, as the stat opened it (board 14868).
    assert!(stat.disk_bytes > 64 << 10, "{stat:?}");
    assert_eq!(
        stat.disk_charged_bytes,
        stat.disk_bytes + bucket_cell::host_disk::RESERVE_PER_STORE,
        "{stat:?}"
    );

    // Growing a closed uninitialized `Kind::Disk` cell updates its capacity; shrinking without a
    // guest to agree returns `EBUSY`.
    let resizable = daemon.create(NEW, None).unwrap();
    daemon.resize(resizable, 2 * CAPACITY).unwrap();
    assert_eq!(daemon.stat(resizable).unwrap().capacity, 2 * CAPACITY);
    // Its guest, which would have to agree, isn't there.
    assert_eq!(
        failure(daemon.resize(resizable, CAPACITY)),
        (Code::FailedPrecondition, Errno::EBUSY)
    );
    daemon.delete(resizable).unwrap();

    let forked = daemon.fork(cell, None).unwrap();
    assert_ne!(forked, cell);
    let stat = daemon.stat(forked).unwrap();
    assert_eq!((stat.cell, stat.used, stat.public), (forked.id, 64 << 10, false));
    // TASK-49: all it holds, it inherited; TASK-454: the extent too.
    assert_eq!((stat.own, stat.inherited), (0, 64 << 10));
    assert_eq!((stat.own_extents, stat.inherited_extents), (0, 1));
    daemon.make_public(cell).unwrap();
    assert!(daemon.stat(cell).unwrap().public);
    assert!(!daemon.stat(forked).unwrap().public, "a fork of a public base is its own");

    // The fork's commits in object storage, dropped locally and taken again from object storage,
    // placed after this one's: what it holds there.
    daemon.sync(forked).unwrap();
    daemon.drop_cell(forked).unwrap();
    assert_eq!(daemon.create(forked, Some(2)).unwrap(), forked);
    let vm = daemon.open(forked);
    assert_eq!(vm.root().unwrap(), b"base");
    drop(vm);
    // Board 13879: closed, the placement CreateCell made it at.
    assert_eq!(daemon.wait_closed(forked).placement_token, 2);

    daemon.place(cell, 3).unwrap();
    let placed = daemon.stat(cell).unwrap();
    assert_eq!((placed.open, placed.placement_token), (false, 3));
    daemon.delete(forked).unwrap();
    assert_eq!(failure(daemon.stat(forked)), (Code::NotFound, Errno::ENOENT));

    let counters = daemon.counters();
    let object_storage = counters.object_storage.expect("the daemon has a bucket");
    assert!(object_storage.requests["create"] > 0, "{object_storage:?}");
    assert!(object_storage.uploaded_bytes.values().sum::<u64>() >= 64 << 10, "{object_storage:?}");
}

/// TASK-50.5: the cells VM processes have open are listed, with their writers' takings of their
/// cells' heads, as this host's placement took them, and their uploads: synced, nothing waits.
#[test]
fn open_cells_are_listed_with_their_takings_and_uploads() {
    let dir = tempfile::tempdir().unwrap();
    let mut daemon = Daemon::new(dir.path());
    let before = std::time::SystemTime::now();
    let (first, one) = daemon.open_new(0, CAPACITY);
    write(&one, &pattern(1), b"one");
    let (second, two) = daemon.open_new(0, CAPACITY);
    daemon.sync(first).unwrap();
    daemon.sync(second).unwrap();
    let after = std::time::SystemTime::now();

    let listed = daemon.list();
    let mut expected = [(first, 1u64), (second, 0u64)];
    expected.sort_by_key(|(id, _)| (id.tenant, id.id));
    let ids: Vec<_> = listed.iter().map(|(id, _)| *id).collect();
    assert_eq!(ids, [expected[0].0, expected[1].0]);
    let millis = |time: std::time::SystemTime| {
        time.duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as u64
    };
    for ((_, stat), (cell, extents)) in listed.iter().zip(expected) {
        assert_eq!((stat.cell, stat.open, stat.uploading), (cell.id, true, true));
        // TASK-454: the extent the first wrote; none, the second.
        assert_eq!((stat.own_extents, stat.inherited_extents), (extents, 0));
        assert_eq!((stat.taken_token, stat.taken_epoch, stat.placement_token), (1, 1, 1));
        assert!((millis(before)..=millis(after)).contains(&stat.taken_unix_ms), "{stat:?}");
        assert_eq!(stat.uploaded, stat.committed, "{stat:?}");
        assert_eq!((stat.pending_upload_bytes, stat.oldest_pending_ms), (0, 0));
    }
    assert_eq!(daemon.stat(expected[0].0).unwrap(), listed[0].1);
    drop((one, two));
}

/// TASK-454: StatCell and ListCells say how many extents a cell holds, its own and those it
/// inherited, as its VM writes and frees them, open and closed, and of its fork.
#[test]
fn extents_are_counted_through_the_control_api() {
    let dir = tempfile::tempdir().unwrap();
    let mut daemon = Daemon::new(dir.path());
    let write = |vm: &CellClient, sequence: u64| {
        let extent = cladefs::ExtentId { cell: vm.cell(), sequence };
        vm.write(extent, 0, &[cladefs::VolatileSlice::from(&pattern(sequence)[..4096])]).unwrap();
        extent
    };
    let counts = |stat: &StatCellResponse| (stat.own_extents, stat.inherited_extents);

    let (base, vm) = daemon.open_new(0, CAPACITY);
    assert_eq!(counts(&daemon.stat(base).unwrap()), (0, 0));
    let written: Vec<_> = (1..=3).map(|sequence| write(&vm, sequence)).collect();
    vm.commit(None).unwrap();
    assert_eq!(counts(&daemon.stat(base).unwrap()), (3, 0));
    drop(vm);
    assert_eq!(counts(&daemon.stat(base).unwrap()), (3, 0));

    let fork = daemon.fork(base, None).unwrap();
    assert_eq!(counts(&daemon.stat(fork).unwrap()), (0, 3));
    let vm = daemon.open(fork);
    let own = [write(&vm, 1), write(&vm, 2)];
    vm.free(written[0]).unwrap();
    vm.free(own[1]).unwrap();
    // Open, as its VM has it, committed or not.
    assert_eq!(counts(&daemon.stat(fork).unwrap()), (1, 2));
    vm.commit(None).unwrap();
    let listed = daemon.list().into_iter().find(|(id, _)| *id == fork);
    assert_eq!(listed.map(|(_, stat)| counts(&stat)), Some((1, 2)));
    drop(vm);
    assert_eq!(counts(&daemon.stat(fork).unwrap()), (1, 2));
    assert_eq!(counts(&daemon.stat(base).unwrap()), (3, 0));
}

/// A cell a VM process has open is its: the API refuses what would change it under its guest,
/// grows it, forks it live, and syncs it; and calls fail with the errnos the .proto says.
#[test]
fn open_cells_are_their_vms() {
    let dir = tempfile::tempdir().unwrap();
    let mut daemon = Daemon::new(dir.path());
    let (cell, vm) = daemon.open_new(0, CAPACITY);
    write(&vm, &pattern(2), b"open");

    assert!(daemon.stat(cell).unwrap().open);
    let busy = (Code::FailedPrecondition, Errno::EBUSY);
    assert_eq!(failure(daemon.delete(cell)), busy);
    assert_eq!(failure(daemon.make_public(cell)), busy);
    assert_eq!(failure(daemon.place(cell, 1)), busy);
    assert_eq!(failure(daemon.create(cell, None)), (Code::AlreadyExists, Errno::EEXIST));
    // Grown at once, as its VM process sees.
    daemon.resize(cell, 2 * CAPACITY).unwrap();
    assert_eq!(vm.info().unwrap().capacity, 2 * CAPACITY);
    // Forked live: nothing is open on it.
    let forked = daemon.fork(cell, None).unwrap();
    assert_eq!(daemon.stat(forked).unwrap().cell, forked.id);

    assert_eq!(failure(daemon.create(forked, None)), (Code::AlreadyExists, Errno::EEXIST));
    let none = CellId { tenant: 0, id: 0xdead_beef };
    assert_eq!(failure(daemon.stat(none)), (Code::NotFound, Errno::ENOENT));
    assert_eq!(failure(daemon.stat(NEW)), (Code::InvalidArgument, Errno::EINVAL));
    // Synced as its VM process goes on.
    daemon.sync(cell).unwrap();

    // Gone with its VM process, once the daemon finds it gone, it is the API's.
    drop(vm);
    daemon.wait_closed(cell);
    daemon.delete(cell).unwrap();
}

/// Dumps the ext4 `BlockDevice` in `cell_dir` to a sparse file and reads `file_path` out of it via
/// `debugfs` so import tests verify the actual imported file bytes, not just ext4 superblock magic
/// (hotbed review 292 finding 1701).
#[cfg(target_os = "linux")]
fn read_imported_ext4_file(
    runtime: &tokio::runtime::Runtime,
    cell_dir: &std::path::Path,
    file_path: &str,
) -> Vec<u8> {
    use std::os::unix::fs::FileExt as _;
    let open = runtime.block_on(cladefs::OpenCell::open(cell_dir)).unwrap();
    let dev = cladefs::OpenCellDevice::new(std::sync::Arc::new(open), None).unwrap();
    let blocks =
        block_device::BlockDevice::open(storage_device::DeviceHolder::new(dev), Default::default())
            .unwrap();
    let size = blocks.size().unwrap();
    let scratch = tempfile::NamedTempFile::new().unwrap();
    scratch.as_file().set_len(size).unwrap();
    let mut buf = vec![0u8; 1 << 20];
    let mut off = 0u64;
    while off < size {
        let len = ((size - off) as usize).min(buf.len());
        blocks.read(off, &mut buf[..len]).unwrap();
        if buf[..len].iter().any(|&b| b != 0) {
            scratch.as_file().write_all_at(&buf[..len], off).unwrap();
        }
        off += len as u64;
    }
    let out = std::process::Command::new(common::debugfs())
        .args(["-R", &format!("cat {file_path}")])
        .arg(scratch.path())
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "debugfs cat {file_path} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    out.stdout
}

/// A container image imported is a `Kind::Disk` cell holding its filesystem.
#[cfg(target_os = "linux")]
#[test]
fn imports_images() {
    use cladefs::import::testing::{Entry, Kind, layer};
    let dir = tempfile::tempdir().unwrap();
    let mut daemon = Daemon::new(dir.path());
    let image = dir.path().join("layer.tar");
    let hello = b"hello from the image\n";
    std::fs::write(&image, layer(&[Entry::new("hello", Kind::File(hello))]).unwrap()).unwrap();

    let cell = daemon.import(0, &image).unwrap();
    assert_eq!(daemon.stat(cell).unwrap().cell, cell.id);
    let cell_dir = daemon.cell_path(cell);

    assert_eq!(read_imported_ext4_file(&daemon.runtime, &cell_dir, "/hello"), hello);
}

/// An image that cannot be made into a cell leaves none behind: one whose entry's time is out of
/// range failed the import, which must leave no cell half made.
#[cfg(target_os = "linux")]
#[test]
fn imports_that_fail_leave_no_cell() {
    use cladefs::import::testing::{Entry, Kind, layer};
    let dir = tempfile::tempdir().unwrap();
    let mut daemon = Daemon::new(dir.path());
    let image = |name: &str, entry: Entry<'_>| {
        let path = dir.path().join(name);
        std::fs::write(&path, layer(&[entry]).unwrap()).unwrap();
        path
    };
    let out_of_range = image("out-of-range.tar", Entry::new("f", Kind::File(b"f")).mtime(u64::MAX));
    let whole = image("whole.tar", Entry::new("f", Kind::File(b"f")));

    assert_eq!(failure(daemon.import(0, &out_of_range)), (Code::InvalidArgument, Errno::EINVAL));
    let tenant0 = dir.path().join("disk0/cells").join(base32_id::Padded(0).to_string());
    if tenant0.exists() {
        assert_eq!(std::fs::read_dir(&tenant0).unwrap().count(), 0, "left half-made cell");
    }
    let cell = daemon.import(0, &whole).unwrap();
    assert_eq!(daemon.stat(cell).unwrap().cell, cell.id);
}

/// An import its caller gave up on runs to its end cleanly (board 5599, board 5384).
#[cfg(target_os = "linux")]
#[test]
fn imports_given_up_on_hold_their_paths_to_their_end() {
    use cladefs::import::testing::{Entry, Kind, layer};
    use std::sync::{Mutex, mpsc};
    let dir = tempfile::tempdir().unwrap();
    let daemon = Daemon::new(dir.path());
    let image = dir.path().join("layer.tar");
    let hello = b"hello from the image\n";
    std::fs::write(&image, layer(&[Entry::new("hello", Kind::File(hello))]).unwrap()).unwrap();

    // The import held under way until let go.
    let (under_way, seen) = mpsc::channel();
    let (go, gone) = mpsc::channel::<()>();
    let gone = Mutex::new(gone);
    fail::cfg_callback("cladefsd::import", move || {
        under_way.send(()).unwrap();
        gone.lock().unwrap().recv().unwrap();
    })
    .unwrap();
    // Its caller gives up once it is under way: the call dropped, its stream reset.
    let request = ImportImageRequest {
        capacity: CAPACITY,
        image: name(&image),
        reference: String::new(),
        tenant: 0,
        filesystem: ImportFilesystem::Ext4.into(),
        ..Default::default()
    };
    let mut client = daemon.client.clone();
    daemon.runtime.block_on(async {
        let call = tokio::spawn(async move { client.import_image(request).await });
        tokio::task::spawn_blocking(move || seen.recv().unwrap()).await.unwrap();
        call.abort();
        assert!(call.await.unwrap_err().is_cancelled());
    });

    // Let go, the import ends and publishes the completed cell into disk0/cells/<tenant0>/<cell>.
    fail::remove("cladefsd::import");
    go.send(()).unwrap();
    let tenant0 = dir.path().join("disk0/cells").join(base32_id::Padded(0).to_string());
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let cell_dir = loop {
        let found = std::fs::read_dir(&tenant0).ok().and_then(|entries| {
            entries.flatten().map(|e| e.path()).find(|p| {
                p.is_dir()
                    && !p.file_name().unwrap().to_string_lossy().starts_with('.')
                    && p.join("store").exists()
            })
        });
        if let Some(found) = found {
            break found;
        }
        assert!(std::time::Instant::now() < deadline, "aborted import never finished");
        std::thread::sleep(std::time::Duration::from_millis(20));
    };
    assert_eq!(read_imported_ext4_file(&daemon.runtime, &cell_dir, "/hello"), hello);
}

/// A fork of a cell this host never had: the cell taken from object storage
/// (CreateCell of its cell, placed after the host that wrote it), then forked (ForkCell), whose
/// VM reads what the cell held, its data fetched as read.
#[test]
fn forks_of_cells_never_had_here() {
    // SAFETY: as in cells_through_the_control_api.
    unsafe {
        std::env::set_var("CLADEFSD_BUCKET", "memory:///elsewhere");
        std::env::set_var("CLADEFSD_TOKEN", "1");
    }
    let dir = tempfile::tempdir().unwrap();
    let mut daemon = Daemon::new(dir.path());
    // Another host's: written, synced, and gone from here.
    let (cell, vm) = daemon.open_new(0, CAPACITY);
    write(&vm, &pattern(7), b"elsewhere");
    drop(vm);
    daemon.wait_closed(cell);
    daemon.sync(cell).unwrap();
    daemon.drop_cell(cell).unwrap();

    assert_eq!(daemon.create(cell, Some(2)).unwrap(), cell);
    let forked = daemon.fork(cell, None).unwrap();
    let vm = daemon.open(forked);
    assert_eq!(vm.cell(), forked.id);
    assert_eq!(vm.root().unwrap(), b"elsewhere");
    let extent = cladefs::ExtentId { cell: cell.id, sequence: 1 };
    let mut read = vec![0; 64 << 10];
    vm.read(extent, 0, &mut [cladefs::VolatileSliceMut::from(&mut read[..])]).unwrap();
    assert!(read == pattern(7), "the fork reads other bytes");
}

/// TASK-43.6: calls waiting hold no thread: shrinks waiting for guests that don't answer, more of
/// them than the threads the calls' I/O runs on, leave another call to complete at once, and end
/// as the guests' time to answer does.
#[test]
fn shrinks_waiting_for_their_guests_hold_no_threads() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    // Raise RLIMIT_NOFILE (e.g. on macOS, whose default 10,240 admits fewer than
    // BLOCKING_THREADS + 16 connections under `cell_open_files()`).
    cladefs::cladefsd::raise_open_files_limit().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let mut daemon = Daemon::new(dir.path());
    let idle = daemon.create(NEW, None).unwrap();
    let count = cladefs::cladefsd::control::BLOCKING_THREADS + 16;
    let asked = Arc::new(AtomicUsize::new(0));
    let (vms, cells): (Vec<_>, Vec<_>) = (0..count)
        .map(|_| {
            let (cell, client) = daemon.open_new(0, CAPACITY);
            // A guest that never answers.
            let asked = asked.clone();
            client.on_capacity(move |_, ask| {
                if ask {
                    asked.fetch_add(1, Ordering::Relaxed);
                }
            });
            (client, cell)
        })
        .collect();

    let shrinks: Vec<_> = (cells.iter())
        .map(|&cell| {
            let mut client = daemon.client.clone();
            let request =
                ResizeCellRequest { tenant: cell.tenant, cell: cell.id, capacity: CAPACITY / 2 };
            daemon.runtime.spawn(async move { client.resize_cell(request).await })
        })
        .collect();
    daemon.runtime.block_on(async {
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        while asked.load(Ordering::Relaxed) < count {
            assert!(tokio::time::Instant::now() < deadline, "the guests weren't all asked");
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    });
    let start = std::time::Instant::now();
    assert_eq!(daemon.stat(idle).unwrap().capacity, CAPACITY);
    assert!(start.elapsed() < std::time::Duration::from_secs(2), "{:?}", start.elapsed());

    for shrink in shrinks {
        let shrunk = daemon.runtime.block_on(shrink).unwrap();
        assert_eq!(failure(shrunk), (Code::DeadlineExceeded, Errno::ETIMEDOUT));
    }
    drop(vms);
}

/// TASK-48: the control socket serves the standard gRPC health service: NOT_SERVING until the
/// daemon accepts VM processes, SERVING while it does, NOT_SERVING once it stops; Watch streams
/// each change, for the whole server and the control API alike.
#[test]
fn health_follows_whether_the_daemon_serves() {
    use tonic_health::pb::HealthCheckRequest;
    use tonic_health::pb::health_check_response::ServingStatus;
    use tonic_health::pb::health_client::HealthClient;
    // SAFETY: As above.
    unsafe {
        std::env::set_var("CLADEFSD_BUCKET", "memory:///cells");
        std::env::set_var("CLADEFSD_TOKEN", "1");
    }
    let dir = tempfile::tempdir().unwrap();
    let control = dir.path().join("control.sock");
    let listener = std::os::unix::net::UnixListener::bind(&control).unwrap();
    let tenants = dir.path().join("tenants");
    std::thread::spawn(move || cladefs::cladefsd::serve_control(listener, tenants));
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    runtime.block_on(async {
        let channel = cladefs::cladefsd::control::channel(&control).await.unwrap();
        let health = HealthClient::new(channel);
        let mut watcher = health.clone();
        let status = |service: &str| {
            let mut health = health.clone();
            let request = HealthCheckRequest { service: service.to_owned() };
            async move { health.check(request).await.unwrap().into_inner().status() }
        };
        let api = "cladefs.cladefsd.v1.Cladefsd";
        assert_eq!(status("").await, ServingStatus::NotServing);
        assert_eq!(status(api).await, ServingStatus::NotServing);
        let request = HealthCheckRequest { service: String::new() };
        let mut watch = watcher.watch(request).await.unwrap().into_inner();
        let mut next = async || watch.message().await.unwrap().unwrap().status();
        assert_eq!(next().await, ServingStatus::NotServing);

        let vms = std::os::unix::net::UnixListener::bind(dir.path().join("vms.sock")).unwrap();
        std::thread::spawn(move || cladefs::cladefsd::serve(vms));
        assert_eq!(next().await, ServingStatus::Serving);
        assert_eq!(status(api).await, ServingStatus::Serving);

        cladefs::cladefsd::stop_serving().await;
        assert_eq!(next().await, ServingStatus::NotServing);
        assert_eq!(status(api).await, ServingStatus::NotServing);
    });
}

/// TASK-411.7, and TASK-411's AC #3 (cladefsd serving a VM's encrypted cell through its
/// socket): two cells of a tenant whose KEK the daemon's KMS (`CLADEFS_KMS`) keeps, each
/// written by its VM, read back, no file of their directories holding what they wrote in the
/// clear. `ShredCell` takes the first cell's wrapped KEK out of its object and halts it,
/// its VM's reads failing with EACCES, the other's reading on; called again, it finds the cell
/// shredded and halts nothing more. `ForgetTenantKeys`, once the tenant's KEK is destroyed in the
/// KMS, halts the other. Closed, neither cell opens again (PERMISSION_DENIED, EACCES).
#[test]
fn encrypted_cells_served_and_shredded_through_the_control_api() {
    let keys = tempfile::tempdir().unwrap();
    let kms_dir = keys.path().join("kms");
    let kms = extent_keys::kms::LocalKms::open(&kms_dir).unwrap();
    kms.create(1).unwrap();
    // SAFETY: nextest runs each test in a process of its own, whose other threads don't read the
    // environment yet.
    unsafe { std::env::set_var("CLADEFS_KMS", format!("local://{}", kms_dir.display())) };
    let dir = tempfile::tempdir().unwrap();
    let mut daemon = Daemon::new(dir.path());
    let of_tenant = CellId { tenant: 1, id: 0 };
    let cell = daemon.create(of_tenant, None).unwrap();
    let other = daemon.create(of_tenant, None).unwrap();
    assert_ne!(cell, other);
    let vms = [daemon.open(cell), daemon.open(other)];
    for (seed, vm) in (1..).zip(&vms) {
        write(vm, &pattern(seed), b"encrypted");
    }
    let read = |vm: &CellClient, seed: u64| {
        let mut data = vec![0; 64 << 10];
        let extent = cladefs::ExtentId { cell: vm.cell(), sequence: 1 };
        let done = vm.read(extent, 0, &mut [cladefs::VolatileSliceMut::from(&mut data[..])]);
        done.map(|()| data == pattern(seed))
    };
    assert_eq!((read(&vms[0], 1), read(&vms[1], 2)), (Ok(true), Ok(true)));
    daemon.sync(cell).unwrap();
    daemon.sync(other).unwrap();
    // Beside the daemon's cells, which work on behind its API (TASK-463).
    for (seed, id) in (1..).zip([cell, other]) {
        let path = daemon.cell_path(id);
        let held = cladefs::testing::files_holding_beside(&path, &[&pattern(seed)[..64]]);
        assert_eq!(held, Vec::<String>::new(), "files holding what their VM wrote");
    }

    let shred = |daemon: &mut Daemon| {
        let request = ShredCellRequest { tenant: 1, cell: cell.id };
        let shredded = daemon.runtime.block_on(daemon.client.shred_cell(request)).unwrap();
        let ShredCellResponse { keks_removed, forgotten } = shredded.into_inner();
        (keks_removed, forgotten.unwrap().stores)
    };
    assert_eq!(shred(&mut daemon), (1, 1));
    assert_eq!((read(&vms[0], 1), read(&vms[1], 2)), (Err(Errno::EACCES), Ok(true)));
    assert_eq!(shred(&mut daemon), (0, 0));

    kms.destroy(1).unwrap();
    let request = ForgetTenantKeysRequest { tenant: 1, why: "tenant 1: destroyed".into() };
    let forgotten = daemon.runtime.block_on(daemon.client.forget_tenant_keys(request)).unwrap();
    assert_eq!(forgotten.into_inner().forgotten.unwrap().stores, 1);
    assert_eq!((read(&vms[0], 1), read(&vms[1], 2)), (Err(Errno::EACCES), Err(Errno::EACCES)));

    // Once the daemon lets them go, which it does after their VM processes' connections went.
    drop(vms);
    let denied = (Code::PermissionDenied, Errno::EACCES);
    assert_eq!(failure(daemon.stat_once_closed(cell)), denied);
    assert_eq!(failure(daemon.stat_once_closed(other)), denied);
}

/// TASK-411.27: a daemon given a master key (`CLADEFS_MASTER_KEY`) and no `CLADEFS_KMS` encrypts
/// its tenants' cells under the bucket KMS, each tenant's KEK made in its bucket on first use; what
/// VMs wrote is in no file of the cells' directories in the clear. `ShredTenant` replaces the first
/// tenant's KEK object by a tombstone and halts its cell, its VM's reads failing with EACCES, the
/// other tenant's reading on; called again, it finds the tenant shredded and halts nothing more.
/// Closed, the cell opens no more (PERMISSION_DENIED, EACCES).
#[test]
fn tenants_encrypted_under_the_bucket_kms_and_shredded_through_the_control_api() {
    let master: String = (0..32).map(|byte| format!("{byte:02x}")).collect();
    // SAFETY: nextest runs each test in a process of its own, whose other threads don't read the
    // environment yet.
    unsafe {
        std::env::remove_var("CLADEFS_KMS");
        std::env::set_var("CLADEFS_MASTER_KEY", &master);
    }
    let dir = tempfile::tempdir().unwrap();
    let mut daemon = Daemon::new(dir.path());
    let of = |tenant| CellId { tenant, id: 0 };
    let ours = daemon.create(of(1), None).unwrap();
    let theirs = daemon.create(of(2), None).unwrap();
    let vms = [daemon.open(ours), daemon.open(theirs)];
    for (seed, vm) in (1..).zip(&vms) {
        write(vm, &pattern(seed), b"encrypted");
    }
    let read = |vm: &CellClient, seed: u64| {
        let mut data = vec![0; 64 << 10];
        let extent = cladefs::ExtentId { cell: vm.cell(), sequence: 1 };
        let done = vm.read(extent, 0, &mut [cladefs::VolatileSliceMut::from(&mut data[..])]);
        done.map(|()| data == pattern(seed))
    };
    assert_eq!((read(&vms[0], 1), read(&vms[1], 2)), (Ok(true), Ok(true)));
    daemon.sync(ours).unwrap();
    daemon.sync(theirs).unwrap();
    for (seed, id) in (1..).zip([ours, theirs]) {
        let mut paths = vec![daemon.cell_path(id)];
        while let Some(at) = paths.pop() {
            if at.is_dir() {
                paths.extend(std::fs::read_dir(&at).unwrap().map(|entry| entry.unwrap().path()));
                continue;
            }
            let bytes = std::fs::read(&at).unwrap();
            let held = bytes.windows(64).any(|window| window == &pattern(seed)[..64]);
            assert!(!held, "{} holds what its VM wrote", at.display());
        }
    }

    let shred = |daemon: &mut Daemon| {
        let request = ShredTenantRequest { tenant: 1 };
        let shredded = daemon.runtime.block_on(daemon.client.shred_tenant(request)).unwrap();
        let ShredTenantResponse { shredded_now, forgotten } = shredded.into_inner();
        (shredded_now, forgotten.unwrap().stores)
    };
    assert_eq!(shred(&mut daemon), (true, 1));
    assert_eq!((read(&vms[0], 1), read(&vms[1], 2)), (Err(Errno::EACCES), Ok(true)));
    assert_eq!(shred(&mut daemon), (false, 0));

    // Once the daemon lets it go, which it does after its VM process's connection went (board 8282).
    drop(vms);
    assert_eq!(failure(daemon.stat_once_closed(ours)), (Code::PermissionDenied, Errno::EACCES));

    // Default tenant 0 is refused with INVALID_ARGUMENT / EINVAL.
    let zero =
        daemon.runtime.block_on(daemon.client.shred_tenant(ShredTenantRequest { tenant: 0 }));
    assert_eq!(failure(zero.map(drop)), (Code::InvalidArgument, Errno::EINVAL));
}

/// Standalone keyless `shred_tenant_bucket` (without calling `ShredTenant` or `ForgetTenantKeys`
/// on the daemon) tombstones the bucket KMS and publishes `TenantShredded` to the root bucket's
/// `events` object; the running daemon's background poller detects it and halts open cells of
/// that tenant (`EACCES`) while leaving other tenants' open cells healthy.
#[test]
fn standalone_shred_halts_open_cells_on_uncalled_daemon_via_events() {
    let master: String = (0..32).map(|byte| format!("{byte:02x}")).collect();
    // SAFETY: nextest runs each test in a process of its own before daemon threads start.
    unsafe {
        std::env::remove_var("CLADEFS_KMS");
        std::env::set_var("CLADEFS_MASTER_KEY", &master);
    }
    let dir = tempfile::tempdir().unwrap();
    let mut daemon = Daemon::new(dir.path());
    cladefs::cladefsd::events::start_with(Some(std::time::Duration::from_millis(50))).unwrap();
    let bucket_url = std::env::var("CLADEFSD_BUCKET").unwrap();
    let of = |tenant| CellId { tenant, id: 0 };
    let victim = daemon.create(of(11), None).unwrap();
    let survivor = daemon.create(of(12), None).unwrap();
    let vms = [daemon.open(victim), daemon.open(survivor)];
    for (seed, vm) in (1..).zip(&vms) {
        write(vm, &pattern(seed), b"events");
    }
    let read = |vm: &CellClient, seed: u64| {
        let mut data = vec![0; 64 << 10];
        let extent = cladefs::ExtentId { cell: vm.cell(), sequence: 1 };
        let done = vm.read(extent, 0, &mut [cladefs::VolatileSliceMut::from(&mut data[..])]);
        done.map(|()| data == pattern(seed))
    };
    assert_eq!((read(&vms[0], 1), read(&vms[1], 2)), (Ok(true), Ok(true)));

    // Shred tenant 11 directly at the bucket without calling the daemon and without needing
    // CLADEFS_MASTER_KEY (unset it before calling the standalone API).
    // SAFETY: single test process, daemon already read its env on boot.
    unsafe {
        std::env::remove_var("CLADEFS_MASTER_KEY");
    }
    let destroyed = cladefs::bucket::shred_tenant_bucket(&bucket_url, 11).unwrap();
    assert_eq!(destroyed, bucket_cell::bucket_kms::Destroyed::Now);

    // Wait up to 5 s for the daemon's events poller to detect TenantShredded(11) and halt victim.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        if read(&vms[0], 1) == Err(Errno::EACCES) {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "daemon events poller did not halt shredded tenant 11 within 5s"
        );
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert_eq!(read(&vms[1], 2), Ok(true));
}

/// board 11665: when `CellShredded` events are trimmed from the bounded `events` tail before a
/// daemon polls (`update.skipped == true`), the daemon reconciles its open cells against their
/// bucket heads (`head.shredded`) and halts shredded cells with `EACCES` while healthy cells stay
/// open.
#[test]
fn trimmed_cell_shred_event_reconciles_open_cell_via_head_get() {
    let dir = tempfile::tempdir().unwrap();
    let bucket_dir = dir.path().join("bucket");
    std::fs::create_dir(&bucket_dir).unwrap();
    let bucket_url = format!("file://{}", bucket_dir.display());
    let master: String = (0..32).map(|byte| format!("{byte:02x}")).collect();
    // SAFETY: nextest runs each test in a process of its own before daemon threads start.
    unsafe {
        std::env::remove_var("CLADEFS_KMS");
        std::env::set_var("CLADEFS_MASTER_KEY", &master);
        std::env::set_var("CLADEFSD_BUCKET", &bucket_url);
        std::env::set_var("CLADEFSD_TOKEN", "1");
    }
    let mut daemon = Daemon::new(dir.path());
    cladefs::cladefsd::events::start_with(Some(std::time::Duration::from_millis(50))).unwrap();
    let of = |tenant| CellId { tenant, id: 0 };
    let victim_cell = daemon.create(of(13), None).unwrap();
    let survivor_cell = daemon.create(of(13), None).unwrap();
    let vms = [daemon.open(victim_cell), daemon.open(survivor_cell)];
    for (seed, vm) in (1..).zip(&vms) {
        write(vm, &pattern(seed), b"events");
    }
    daemon.sync(victim_cell).unwrap();
    daemon.sync(survivor_cell).unwrap();
    let read = |vm: &cladefs::CellClient, seed: u64| {
        let mut data = vec![0; 64 << 10];
        let extent = cladefs::ExtentId { cell: vm.cell(), sequence: 1 };
        let done = vm.read(extent, 0, &mut [cladefs::VolatileSliceMut::from(&mut data[..])]);
        done.map(|()| data == pattern(seed))
    };
    assert_eq!((read(&vms[0], 1), read(&vms[1], 2)), (Ok(true), Ok(true)));

    // First publish an unrelated event so the daemon's poller advances `last_seq = 1`.
    let bucket = bucket_cell::object_bucket::ObjectBucket::from_url(&bucket_url).unwrap();
    daemon.runtime.block_on(async {
        bucket_cell::events::publish(
            &bucket,
            bucket_cell::events::Publish::CellShredded(cladefs::CellId { tenant: 99, id: 1 }),
        )
        .await
        .unwrap();
    });
    std::thread::sleep(std::time::Duration::from_millis(150));

    // Shred `victim_cell`'s head directly and advance `events` past `MAX_EVENTS` so `victim_cell`'s
    // `CellShredded` event is trimmed out of the tail (`oldest_seq = 2000 > last_seq + 1`).
    daemon.runtime.block_on(async {
        use bucket_cell::bucket::{Bucket as _, PutMode};
        let removed = bucket_cell::keys::shred(&bucket, victim_cell).await.unwrap();
        assert_eq!(removed, 1);
        let trimmed = bucket_cell::events::EventLog {
            latest_seq: 2000,
            oldest_seq: 2000,
            events: vec![bucket_cell::events::Event {
                seq: 2000,
                unix_ms: 1,
                kind: Some(bucket_cell::events::EventKind::CellShredded(
                    bucket_cell::events::CellShredded { tenant: 99, cell: 2 },
                )),
            }],
            ..Default::default()
        };
        let bytes = bucket_cell::events::encode(&trimmed);
        bucket.put(bucket_cell::layout::EVENTS, bytes.into(), PutMode::Overwrite).await.unwrap();
    });

    // The poller sees `update.skipped == true`, reconciles open cells via `head::get`, and halts
    // `victim` while leaving `survivor` unaffected.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        if read(&vms[0], 1) == Err(Errno::EACCES) {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "daemon events poller did not reconcile trimmed CellShredded within 5s"
        );
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert_eq!(read(&vms[1], 2), Ok(true));
}

/// board 8487: a tenant added to the KMS's key overrides file (`keys=FILE`) while the daemon runs
/// wraps under its own key (BYOK) from the next call on, `ReloadKms` reading the file again, no
/// restart: before it, tenant 7's cells are refused, as the template names a key OpenBao lacks.
/// A file with a line that is no override is refused (INVALID_ARGUMENT, EINVAL), naming the line,
/// the overrides in use kept; so is renaming the key of a tenant with cells, or dropping its
/// override (FAILED_PRECONDITION, EBUSY), as its cells would open no more (board 2062).
#[test]
fn key_overrides_reload_without_a_restart_openbao() {
    use extent_keys::testing::openbao::DevServer;
    let Some(bao) = DevServer::start() else { return };
    bao.transit("transit");
    for key in ["cladefs-tenant-1", "byok-7"] {
        bao.bao(&["write", "-f", &format!("transit/keys/{key}")]);
    }
    bao.policy("cladefs", &DevServer::cladefs_policy("transit", "*"));
    let dir = tempfile::tempdir().unwrap();
    let keys = dir.path().join("keys");
    std::fs::write(&keys, "# tenants with keys of their own\n").unwrap();
    let url = bao.url("transit", &format!("key=cladefs-tenant-{{tenant}}&keys={}", keys.display()));
    let bucket = dir.path().join("bucket");
    std::fs::create_dir(&bucket).unwrap();
    // SAFETY: as in tenants_encrypted_under_the_bucket_kms_and_shredded_through_the_control_api.
    unsafe {
        std::env::remove_var("CLADEFS_MASTER_KEY");
        std::env::set_var("CLADEFS_KMS", &url);
        std::env::set_var(extent_keys::kms::openbao::TOKEN_ENV, bao.token("cladefs"));
        std::env::set_var("CLADEFSD_BUCKET", format!("file://{}", bucket.display()));
    }
    let mut daemon = Daemon::new(dir.path());
    let of = |tenant| CellId { tenant, id: 0 };
    let reload = |daemon: &mut Daemon| {
        let reloaded = daemon.runtime.block_on(daemon.client.reload_kms(ReloadKmsRequest {}));
        reloaded.map(tonic::Response::into_inner)
    };
    let seven = base32_id::Short(7).to_string();
    daemon.create(of(1), None).unwrap();
    let early = daemon.create(of(7), None);
    assert_eq!(failure(early).0, Code::PermissionDenied);

    std::fs::write(&keys, format!("# tenants with keys of their own\n{seven} byok-7\n")).unwrap();
    let reloaded = reload(&mut daemon).unwrap();
    assert_eq!(reloaded, ReloadKmsResponse { renamed: vec![7], master_keys: vec![] });
    let byok = daemon.create(of(7), None).unwrap();
    let vm = daemon.open(byok);
    write(&vm, &pattern(7), b"byok");
    drop(vm);
    daemon.sync(byok).unwrap();
    assert_eq!(reload(&mut daemon).unwrap(), ReloadKmsResponse::default());

    let refusal = |daemon: &mut Daemon| {
        let refused = reload(daemon).unwrap_err();
        let errno = cladefs::cladefsd::control::errno(&refused).unwrap();
        (refused.code(), errno, refused.message().to_owned())
    };
    std::fs::write(&keys, format!("{seven} byok-7\nnot-base-32! byok-8\n")).unwrap();
    let malformed =
        format!("reloading the KMS: {url}: the key overrides' line 2: no tenant in base 32");
    assert_eq!(refusal(&mut daemon), (Code::InvalidArgument, Errno::EINVAL, malformed));
    for overrides in [format!("{seven} byok-7b\n"), String::new()] {
        std::fs::write(&keys, overrides).unwrap();
        let (code, errno, message) = refusal(&mut daemon);
        assert_eq!((code, errno), (Code::FailedPrecondition, Errno::EBUSY));
        let renamed = format!(
            "reloading the KMS: {url}: tenant 7's KEK would be renamed, and it has cells in the \
             host's bucket ({seven}/"
        );
        assert!(message.starts_with(&renamed), "{message}");
    }
    // Every refusal kept the overrides in use: tenant 7's next cell is under byok-7 still, which
    // OpenBao has, byok-7b not.
    daemon.create(of(7), None).unwrap();
}

/// board 8487: master keys added to `CLADEFS_MASTER_KEY_FILE` while the daemon runs are its from
/// the next KEK object on, `ReloadKms` reading the file again; removing one is refused while a
/// tenant's KEK object is under it, or the registry of buckets records it as the bucket's (board
/// 8483), FAILED_PRECONDITION (EBUSY), and done once a rotation moved both to another; a file
/// holding no key is refused (INVALID_ARGUMENT, EINVAL), the keys in use kept.
#[test]
fn master_keys_reload_without_a_restart_keeping_those_in_use() {
    use bucket_cell::identity::{self, Details};
    use extent_keys::kms::master::MasterKeys;
    let hex = |byte: u8| format!("{byte:02x}").repeat(32);
    let (a, b, c) = (hex(0xa1), hex(0xb2), hex(0xc3));
    let id = |key: &str| MasterKeys::parse(key, "a test's").unwrap().newest().id().to_string();
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("master-keys");
    std::fs::write(&file, &a).unwrap();
    std::fs::create_dir(dir.path().join("bucket")).unwrap();
    let url = format!("file://{}", dir.path().join("bucket").display());
    let bucket = bucket_cell::object_bucket::ObjectBucket::from_url(&url).unwrap();
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    let details = Details { master_key_id: Some(id(&a)), ..Details::default() };
    runtime.block_on(identity::format(&bucket, &details)).unwrap();
    // SAFETY: as in tenants_encrypted_under_the_bucket_kms_and_shredded_through_the_control_api.
    unsafe {
        std::env::remove_var("CLADEFS_KMS");
        std::env::remove_var("CLADEFS_MASTER_KEY");
        std::env::set_var("CLADEFS_MASTER_KEY_FILE", &file);
        std::env::set_var("CLADEFSD_BUCKET", &url);
    }
    let mut daemon = Daemon::new(dir.path());
    let of = |tenant| CellId { tenant, id: 0 };
    let reload = |daemon: &mut Daemon| {
        let reloaded = daemon.runtime.block_on(daemon.client.reload_kms(ReloadKmsRequest {}));
        reloaded.map(tonic::Response::into_inner)
    };
    let refusal = |daemon: &mut Daemon| {
        let refused = reload(daemon).unwrap_err();
        let errno = cladefs::cladefsd::control::errno(&refused).unwrap();
        (refused.code(), errno, refused.message().to_owned())
    };
    let changed = |added: &[&str], removed: &[&str]| ReloadKmsResponse {
        renamed: vec![],
        master_keys: vec![MasterKeysReloaded {
            bucket: 1,
            added: added.iter().map(|key| id(key)).collect(),
            removed: removed.iter().map(|key| id(key)).collect(),
        }],
    };
    daemon.create(of(1), None).unwrap();

    std::fs::write(&file, format!("{b}\n{a}\n")).unwrap();
    assert_eq!(reload(&mut daemon).unwrap(), changed(&[&b], &[]));
    daemon.create(of(2), None).unwrap();

    let busy = |why: String| (Code::FailedPrecondition, Errno::EBUSY, why);
    std::fs::write(&file, &a).unwrap();
    let sealed = format!(
        "reloading the KMS: bucket 1: tenant 2's KEK object is under master key {}: rotate them \
         under another first (cladefs-gc --rotate-master-key), then remove it",
        id(&b)
    );
    assert_eq!(refusal(&mut daemon), busy(sealed));
    std::fs::write(&file, &b).unwrap();
    let recorded = format!(
        "reloading the KMS: bucket 1: the registry of buckets records master key {} as its \
         tenants' KEKs': rotate them under another first (cladefs-gc --rotate-master-key), then \
         remove it",
        id(&a)
    );
    assert_eq!(refusal(&mut daemon), busy(recorded));

    let both = MasterKeys::parse(&format!("{b},{a}"), "a test's").unwrap();
    let rotated = runtime.block_on(bucket_cell::bucket_kms::rotate(&bucket, &both)).unwrap();
    assert_eq!((rotated.rewrapped, rotated.newest, rotated.refused.len()), (1, 1, 0));
    let recorded = runtime.block_on(identity::record_master_key(&bucket, 1, &id(&b)));
    assert!(recorded.unwrap().is_some());
    assert_eq!(reload(&mut daemon).unwrap(), changed(&[], &[&a]));
    daemon.create(of(3), None).unwrap();

    std::fs::write(&file, &c).unwrap();
    let recorded = format!(
        "reloading the KMS: bucket 1: the registry of buckets records master key {} as its \
         tenants' KEKs': rotate them under another first (cladefs-gc --rotate-master-key), then \
         remove it",
        id(&b)
    );
    assert_eq!(refusal(&mut daemon), busy(recorded));
    std::fs::write(&file, "not a key").unwrap();
    let malformed = format!(
        "reloading the KMS: bucket 1's bucket KMS: CLADEFS_MASTER_KEY_FILE {}: key 1 of 3: not 64 \
         hexadecimal digits",
        file.display()
    );
    assert_eq!(refusal(&mut daemon), (Code::InvalidArgument, Errno::EINVAL, malformed));
    daemon.create(of(4), None).unwrap();
}

/// What a guest of today says of its stats, as its Fxfs and its driver write them: its device's
/// and its window's requests timed (a count, nanoseconds, a histogram of 24 buckets each), and the
/// rest of its counters, some 50 lines and 12 histograms in all.
#[cfg(target_os = "linux")]
fn todays_guest() -> String {
    let mut text = String::new();
    for (n, timed) in ["device_reads", "device_writes", "device_commits", "seal_waits", "seals"]
        .into_iter()
        .chain(["writes_held_by_seals", "window_map_requests", "window_faults", "window_unmaps"])
        .chain(["window_shrinks", "window_prefaults", "window_private_requests"])
        .enumerate()
    {
        let count = 1_000 * (n as u64 + 1);
        text += &format!("{timed} {count}\n{timed}_ns {}\n{timed}_hist ", count * 45_000);
        let buckets: Vec<String> =
            (0..24).map(|bucket| ((count >> bucket) % 900).to_string()).collect();
        text += &(buckets.join(",") + "\n");
    }
    for n in 0..26 {
        text += &format!("vfs_counter_{n} {}\n", 12_345 * n);
    }
    text + "commit 0123456789abcdef0123456789abcdef01234567\n"
}

/// What a guest says of its stats near the most it may (`MAX_STATS`, 64 KiB): 2,000 counters, and
/// 100 histograms of 24 buckets.
#[cfg(target_os = "linux")]
fn full_guest() -> String {
    let mut text = String::new();
    for n in 0..2_000 {
        text += &format!("c{n:04} {}\n", 1_234_567_890_123u64 + n);
    }
    for n in 0..100 {
        let buckets: Vec<String> = (0..24).map(|bucket| (1_234_567 + bucket).to_string()).collect();
        text += &format!("h{n:03}_hist {}\n", buckets.join(","));
    }
    assert!(text.len() < 64 << 10, "{}", text.len());
    text
}

/// board 8581: GetStats of VM processes past gRPC's default limit of a message, 4 MiB, which the
/// clients failed with OUT_OF_RANGE as a host was busiest, is taken through the tonic client, each
/// VM process's size measured: one of today's guest's some 2 KiB (1,960 bytes), one near the most
/// a guest says some 40 KiB (40,568), as the .proto says. Past the most the daemon sends, here lowered to 2 MiB, it is
/// refused, RESOURCE_EXHAUSTED (EMSGSIZE), saying what to leave out, until enough is.
#[test]
#[cfg(target_os = "linux")]
fn stats_of_many_vms_are_taken_and_bounded() {
    use std::sync::Arc;
    const VMS: usize = 120;
    // Each VM process's cell and connection hold files open, past the usual 1,024 (board 8595).
    cladefs::cladefsd::raise_open_files_limit().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let mut daemon = Daemon::new(dir.path());
    let (today, full) = (todays_guest(), full_guest());
    let vms: Vec<Arc<CellClient>> = (0..=VMS)
        .map(|n| {
            let (_, vm) = daemon.open_new(0, CAPACITY);
            let vm = Arc::new(vm);
            let guest = if n == 0 { today.clone() } else { full.clone() };
            // Its guest answers each ask, off the thread the ask comes on.
            let answering = Arc::downgrade(&vm);
            vm.on_stats_asked(move |ask| {
                let (vm, guest) = (answering.clone(), guest.clone());
                std::thread::spawn(move || {
                    if let Some(vm) = vm.upgrade() {
                        vm.answer_stats(ask, Some(&guest)).unwrap();
                    }
                });
                true
            });
            vm
        })
        .collect();
    let client = cladefs::testing::Control::connect(dir.path().join("control.sock")).unwrap();
    let asking = GetStatsRequest { wait_ms: 30_000, ..GetStatsRequest::default() };

    let stats = client.call(async |client| client.get_stats(asking.clone()).await).unwrap();
    assert_eq!(stats.vms.len(), VMS + 1);
    assert!(stats.vms.iter().all(|vm| vm.answered), "a VM process not answering");
    let bytes = prost::Message::encoded_len(&stats);
    assert!(bytes > 4 << 20 && bytes < cladefs::cladefsd::control::MAX_MESSAGE_BYTES, "{bytes}");
    let (todays, fullest) =
        (prost::Message::encoded_len(&stats.vms[0]), prost::Message::encoded_len(&stats.vms[1]));
    eprintln!(
        "GetStats: {bytes} bytes; a VM process of today's guest {todays}, of a full one {fullest}"
    );
    assert!((1 << 10..3 << 10).contains(&todays), "today's guest's VM process: {todays} bytes");
    assert!((32 << 10..48 << 10).contains(&fullest), "a full guest's VM process: {fullest} bytes");
    let listed = client.call(async |client| client.list_cells(ListCellsRequest {}).await).unwrap();
    assert_eq!(listed.stores.len(), VMS + 1);

    fail::cfg("cladefsd::most_answer", "return(2097152)").unwrap();
    let mut asked = |leave_out: [bool; 3]| {
        let [leave_out_histograms, leave_out_guests, leave_out_vms] = leave_out;
        let request = GetStatsRequest {
            leave_out_histograms,
            leave_out_guests,
            leave_out_vms,
            ..asking.clone()
        };
        let answered = daemon.runtime.block_on(daemon.client.get_stats(request));
        answered.map(tonic::Response::into_inner)
    };
    for (leave_out, said) in [
        ([false; 3], "leave out the guests' histograms (leave_out_histograms)"),
        ([true, false, false], "leave out the guests' stats (leave_out_guests)"),
    ] {
        let refused = asked(leave_out).unwrap_err();
        assert_eq!(failure::<()>(Err(refused.clone())), (Code::ResourceExhausted, Errno::EMSGSIZE));
        assert!(refused.message().starts_with("GetStats's answer would be "), "{refused:?}");
        assert!(
            refused
                .message()
                .ends_with(&format!(" past the most the control API sends, 2097152: {said}")),
            "{refused:?}"
        );
    }
    let without = asked([false, true, false]).unwrap();
    assert_eq!(without.vms.len(), VMS + 1);
    assert!(without.vms.iter().all(|vm| vm.guest.is_none() && vm.answered));
    let without = asked([false, false, true]).unwrap();
    assert_eq!((without.vms.len(), without.build.as_str()), (0, cladefs::BUILD_COMMIT));
    fail::remove("cladefsd::most_answer");
    drop(vms);
}

/// board 11222: memory cells imported, versioned, synced and forked through the control API alone,
/// without touching `MemoryCell::import` in Rust: zero pages stored as holes, contents read back
/// intact through a fork, and bad files / missing files refused.
#[test]
#[cfg(target_os = "linux")]
fn memory_cells_through_the_control_api() {
    // SAFETY: nextest runs each test in a process of its own, whose other threads don't read the
    // environment yet.
    unsafe {
        std::env::set_var("CLADEFSD_BUCKET", "memory:///cells");
        std::env::set_var("CLADEFSD_TOKEN", "1");
    }
    let dir = tempfile::tempdir().unwrap();
    let mut daemon = Daemon::new(dir.path());
    let ps = cladefs::pages::page_size() as usize;
    let pages = 64usize;
    let size = (pages * ps) as u64;

    // Sparse memory image: mostly zero pages, with 4 non-zero pages scattered across it.
    let mut expected = vec![0u8; size as usize];
    for &(page, seed) in &[(0usize, 0x11u8), (3, 0x22), (31, 0x33), (63, 0x44)] {
        for (i, byte) in expected[page * ps..(page + 1) * ps].iter_mut().enumerate() {
            *byte = seed ^ (i % 251) as u8;
        }
    }
    let mem_file = dir.path().join("snapshot.mem");
    std::fs::write(&mem_file, &expected).unwrap();

    // Import with `make_version: true` in one call.
    let imported = daemon
        .runtime
        .block_on(daemon.client.import_memory(ImportMemoryRequest {
            file: name(&mem_file),
            tenant: 0,
            make_version: true,
            ephemeral: false,
        }))
        .unwrap()
        .into_inner();
    assert_eq!(imported.tenant, 0);
    assert_ne!(imported.cell, 0);
    assert_ne!(imported.version, 0);
    let mem_cell = CellId { tenant: imported.tenant, id: imported.cell };

    // Zero pages are discarded as holes: used bytes are far smaller than the memory file size.
    let stat = daemon.stat(mem_cell).unwrap();
    assert_eq!(stat.cell, imported.cell);
    assert!(stat.used < size / 2, "expected zero pages discarded as holes, got used={}", stat.used);

    // Sync to the bucket and fork the version through the control API, then read back every byte.
    daemon.sync(mem_cell).unwrap();
    let forked = daemon
        .runtime
        .block_on(daemon.client.fork_cell(ForkCellRequest {
            tenant: imported.tenant,
            cell: imported.cell,
            version: imported.version,
            ..Default::default()
        }))
        .unwrap()
        .into_inner();
    assert_ne!(forked.cell, imported.cell);
    let forked_cell = CellId { tenant: forked.tenant, id: forked.cell };
    let opened =
        cladefs::memory_cell::MemoryCell::open_cell(&daemon.vms, forked_cell, size).unwrap();
    let mut got = vec![0u8; size as usize];
    opened.read(0, &mut got).unwrap();
    assert!(got == expected, "forked memory cell contents differ from imported file");
    opened.close().unwrap();

    // Import without `make_version`, then call `MakeVersion` via the control API.
    let imported2 = daemon
        .runtime
        .block_on(daemon.client.import_memory(ImportMemoryRequest {
            file: name(&mem_file),
            tenant: 0,
            make_version: false,
            ephemeral: false,
        }))
        .unwrap()
        .into_inner();
    assert_eq!(imported2.version, 0);
    let ver = daemon
        .runtime
        .block_on(daemon.client.make_version(MakeVersionRequest {
            tenant: imported2.tenant,
            cell: imported2.cell,
            keep_last: 0,
        }))
        .unwrap()
        .into_inner()
        .version;
    assert_ne!(ver, 0);

    // Error cases: missing file (ENOENT), unaligned/empty file (EINVAL).
    let missing = daemon.runtime.block_on(daemon.client.import_memory(ImportMemoryRequest {
        file: name(&dir.path().join("no-such-file.mem")),
        tenant: 0,
        make_version: false,
        ephemeral: false,
    }));
    assert_eq!(failure(missing), (Code::NotFound, Errno::ENOENT));

    let bad_file = dir.path().join("unaligned.mem");
    std::fs::write(&bad_file, vec![1u8; 123]).unwrap();
    let bad = daemon.runtime.block_on(daemon.client.import_memory(ImportMemoryRequest {
        file: name(&bad_file),
        tenant: 0,
        make_version: false,
        ephemeral: false,
    }));
    assert_eq!(failure(bad), (Code::InvalidArgument, Errno::EINVAL));

    // Importing directly for tenant 7 assigns tenant 7 on a daemon-chosen disk.
    daemon.grant(7, None).unwrap();
    let right_tenant = daemon
        .runtime
        .block_on(daemon.client.import_memory(ImportMemoryRequest {
            file: name(&mem_file),
            tenant: 7,
            make_version: true,
            ephemeral: false,
        }))
        .unwrap()
        .into_inner();
    assert_eq!(right_tenant.tenant, 7);
    assert_ne!(right_tenant.version, 0);

    // Ephemeral memory import: rejects make_version=true, otherwise stays local with ephemeral=true.
    let bad_ephemeral = daemon.runtime.block_on(daemon.client.import_memory(ImportMemoryRequest {
        file: name(&mem_file),
        tenant: 0,
        make_version: true,
        ephemeral: true,
    }));
    assert_eq!(failure(bad_ephemeral), (Code::InvalidArgument, Errno::EINVAL));
    let imported_eph = daemon
        .runtime
        .block_on(daemon.client.import_memory(ImportMemoryRequest {
            file: name(&mem_file),
            tenant: 0,
            make_version: false,
            ephemeral: true,
        }))
        .unwrap()
        .into_inner();
    assert_eq!(imported_eph.version, 0);
    let eph_id = CellId { tenant: imported_eph.tenant, id: imported_eph.cell };
    let eph_stat = daemon.stat(eph_id).unwrap();
    assert!(eph_stat.ephemeral);
    assert!(!eph_stat.uploading);
    // No placement holds an ephemeral cell (board 13879).
    assert_eq!(eph_stat.placement_token, 0);
    let eph_open = cladefs::memory_cell::MemoryCell::open_ephemeral_existing(
        &daemon.vms,
        std::path::Path::new(&eph_id.to_string()),
        Some(eph_id),
        size,
    )
    .unwrap();
    let mut got_eph = vec![0u8; size as usize];
    eph_open.read(0, &mut got_eph).unwrap();
    assert!(got_eph == expected);
    eph_open.close().unwrap();
    daemon.delete(eph_id).unwrap();

    // Standalone ephemeral CreateCell via control API.
    let created_eph = daemon
        .runtime
        .block_on(daemon.client.create_cell(CreateCellRequest {
            capacity: CAPACITY,
            kind: CellKind::Memory.into(),
            ephemeral: true,
            ..Default::default()
        }))
        .unwrap()
        .into_inner();
    assert_ne!(created_eph.cell, 0);
    let created_eph_id = CellId { tenant: created_eph.tenant, id: created_eph.cell };
    let stat_eph = daemon.stat(created_eph_id).unwrap();
    assert!(stat_eph.ephemeral);
    assert!(!stat_eph.uploading);
    daemon.delete(created_eph_id).unwrap();
    let bad_create_eph = daemon.runtime.block_on(daemon.client.create_cell(CreateCellRequest {
        capacity: CAPACITY,
        kind: CellKind::Disk.into(),
        token: Some(1),
        ephemeral: true,
        ..Default::default()
    }));
    assert_eq!(failure(bad_create_eph), (Code::InvalidArgument, Errno::EINVAL));
}

/// doc-29: Fast WAL cells are refused with ENOTSUP without CLADEFSD_FAST_WAL_BUCKET and with
/// EINVAL on invalid durability mode combinations.
#[test]
fn fast_wal_refused_without_bucket_and_on_invalid_combinations() {
    // SAFETY: nextest runs each test in a process of its own.
    unsafe {
        std::env::set_var("CLADEFSD_BUCKET", "memory:///fast-wal-ctl-refused");
        std::env::set_var("CLADEFSD_TOKEN", "1");
        std::env::remove_var("CLADEFSD_FAST_WAL_BUCKET");
    }
    let dir = tempfile::tempdir().unwrap();
    let mut daemon = Daemon::new(dir.path());
    let create = |daemon: &mut Daemon, request: CreateCellRequest| {
        daemon.runtime.block_on(daemon.client.create_cell(request)).map(|made| made.into_inner())
    };

    // Without CLADEFSD_FAST_WAL_BUCKET, fast_wal = true is refused with ENOTSUP before making anything.
    let refused = create(
        &mut daemon,
        CreateCellRequest {
            capacity: CAPACITY,
            kind: CellKind::Disk.into(),
            fast_wal: Some(true),
            fsync: FsyncLevel::FastWal.into(),
            ..CreateCellRequest::default()
        },
    );
    assert_eq!(failure(refused), (Code::FailedPrecondition, Errno::ENOTSUP));
    assert!(daemon.list().is_empty());

    // Invalid combinations are refused with EINVAL and create no cell.
    let invalid = [(None, FsyncLevel::FastWal), (Some(false), FsyncLevel::FastWal)];
    for (fast_wal, fsync) in invalid {
        let res = create(
            &mut daemon,
            CreateCellRequest {
                capacity: CAPACITY,
                kind: CellKind::Disk.into(),
                fast_wal,
                fsync: fsync.into(),
                ..CreateCellRequest::default()
            },
        );
        assert_eq!(failure(res), (Code::InvalidArgument, Errno::EINVAL), "{fast_wal:?} {fsync:?}");
        assert!(daemon.list().is_empty());
    }
}

/// doc-29: Fast WAL cells created, written, stated, and taken through the control API, in a
/// bucket at storage 5 (layout 38), whose host-shared stream is fast WAL v2 (`CFWAL002`).
#[test]
fn cells_are_made_fast_wal_through_the_control_api() {
    fast_wal_cells_through_the_control_api(bucket_cell::layout::STORAGE_SHARED_FAST_WAL);
}

/// [`cells_are_made_fast_wal_through_the_control_api`] in a bucket at storage 6 (layout 39), whose
/// host-shared stream is fast WAL v3 (`CFWAL003`, doc-33, Fast WAL v3: Gating).
#[test]
fn cells_are_made_fast_wal_through_the_control_api_at_layout_39() {
    fast_wal_cells_through_the_control_api(bucket_cell::layout::STORAGE_EPOCH_STATES);
}

/// Fast WAL cells created, written, stated, and taken through the control API, in a bucket
/// formatted at `storage`.
fn fast_wal_cells_through_the_control_api(storage: u32) {
    let dir = tempfile::tempdir().unwrap();
    let cold_dir = dir.path().join("cold-store");
    let fast_wal_dir = dir.path().join("fast-wal-store");
    std::fs::create_dir_all(&cold_dir).unwrap();
    std::fs::create_dir_all(&fast_wal_dir).unwrap();
    let cold_url = format!("file://{}", cold_dir.display());
    let fast_wal_url = format!("file://{}", fast_wal_dir.display());
    // The bucket's gates, written before any host formats it: its storage `storage`.
    let gates = bucket_cell::gates::Gates {
        storage,
        removed_fxfs: bucket_cell::gates::Gates::current().removed_fxfs,
    };
    let cold = bucket_cell::object_bucket::ObjectBucket::from_url(&cold_url).unwrap();
    let formats = bucket_cell::Bucket::put(
        &cold,
        bucket_cell::layout::FORMATS,
        gates.encode().into(),
        bucket_cell::bucket::PutMode::Create,
    );
    tokio::runtime::Runtime::new().unwrap().block_on(formats).unwrap();
    let (stream_magic, stream_header) = match storage >= bucket_cell::layout::STORAGE_EPOCH_STATES {
        true => (
            local_cell::fast_wal_shared::SHARED_V3_HEADER_MAGIC,
            local_cell::fast_wal_shared::SHARED_V3_HEADER_LEN,
        ),
        false => (
            local_cell::fast_wal_shared::SHARED_HEADER_MAGIC,
            local_cell::fast_wal_shared::SHARED_HEADER_LEN,
        ),
    };
    // SAFETY: nextest runs each test in a process of its own.
    unsafe {
        std::env::set_var("CLADEFSD_BUCKET", &cold_url);
        std::env::set_var("CLADEFSD_TOKEN", "1");
    }
    let dir2 = tempfile::tempdir().unwrap();
    let mut daemon2 = Daemon::new(dir2.path());
    daemon2
        .runtime
        .block_on(daemon2.inner.open_fast_wal(&cladefs::config::FastWalSectionConfig {
            bucket: Some(fast_wal_url.clone()),
            large_extent_bytes: None,
            allowed_buckets: Vec::new(),
        }))
        .unwrap();
    let create = |daemon: &mut Daemon, request: CreateCellRequest| {
        daemon.runtime.block_on(daemon.client.create_cell(request)).map(|made| made.into_inner())
    };
    let made = create(
        &mut daemon2,
        CreateCellRequest {
            capacity: CAPACITY,
            kind: CellKind::Disk.into(),
            fast_wal: Some(true),
            fsync: FsyncLevel::FastWal.into(),
            ..CreateCellRequest::default()
        },
    )
    .unwrap();
    assert_ne!(made.cell, 0);
    let first = CellId { tenant: made.tenant, id: made.cell };

    let vm = daemon2.open(first);
    write(&vm, &pattern(1), b"fast-wal-data");
    let stat = daemon2.stat(first).unwrap();
    assert!(stat.fast_wal);
    assert_eq!(stat.fast_wal_bucket, fast_wal_url);
    assert!(!stat.fast_wal_degraded);
    assert_eq!(stat.fsync(), FsyncLevel::FastWal);
    drop(vm);
    let closed = daemon2.wait_closed(first);
    assert!(closed.fast_wal);
    assert_eq!(closed.fsync(), FsyncLevel::FastWal);

    // Drop the local copy and re-take the same cell at a higher token (inherits Fast WAL from head).
    daemon2.drop_cell(first).unwrap();
    create(
        &mut daemon2,
        CreateCellRequest {
            capacity: CAPACITY,
            tenant: made.tenant,
            cell: made.cell,
            token: Some(2),
            ..CreateCellRequest::default()
        },
    )
    .unwrap();
    let vm2 = daemon2.open(first);
    let stat2 = daemon2.stat(first).unwrap();
    assert!(stat2.fast_wal);
    assert_eq!(stat2.fsync(), FsyncLevel::FastWal);
    assert_eq!(stat2.fast_wal_bucket, fast_wal_url);
    drop(vm2);

    // Explicit fast_wal=true and FSYNC_LEVEL_FAST_WAL keeps FastWal fsync.
    let made3 = create(
        &mut daemon2,
        CreateCellRequest {
            capacity: CAPACITY,
            kind: CellKind::Disk.into(),
            fast_wal: Some(true),
            fsync: FsyncLevel::FastWal.into(),
            ..CreateCellRequest::default()
        },
    )
    .unwrap();
    let zero_rep = CellId { tenant: made3.tenant, id: made3.cell };
    let cell3 = bucket_cell::layout::CellId { tenant: made3.tenant, id: made3.cell };
    let vm3 = daemon2.open(zero_rep);
    // Hold back cold uploads AND gate the shared fast WAL append while `vm3.commit_ordered` runs
    // so `FSYNC_LEVEL_FAST_WAL` cannot finish via cold acknowledgement and we prove the commit
    // reply stays pending until the shared fast WAL append completes (board 16281, review 693
    // #4326, review 694 #4329).
    let append_gate =
        std::sync::Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new()));
    struct FastWalTestGuards {
        append_gate: std::sync::Arc<(std::sync::Mutex<bool>, std::sync::Condvar)>,
    }
    impl Drop for FastWalTestGuards {
        fn drop(&mut self) {
            let (lock, cvar) = &*self.append_gate;
            *lock.lock().unwrap() = true;
            cvar.notify_all();
            fail::remove("fast_wal::shared_append");
            fail::remove("upload::turn");
        }
    }
    fail::cfg("upload::turn", "pause").unwrap();
    let (append_hit_tx, append_hit_rx) = std::sync::mpsc::channel();
    let append_hit_once = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    {
        let gate = std::sync::Arc::clone(&append_gate);
        let hit_once = std::sync::Arc::clone(&append_hit_once);
        fail::cfg_callback("fast_wal::shared_append", move || {
            if !hit_once.swap(true, std::sync::atomic::Ordering::AcqRel) {
                let _ = append_hit_tx.send(());
                let (lock, cvar) = &*gate;
                let mut released = lock.lock().unwrap();
                while !*released {
                    released = cvar.wait(released).unwrap();
                }
            }
        })
        .unwrap();
    }
    let test_guards = FastWalTestGuards { append_gate: std::sync::Arc::clone(&append_gate) };

    let extent = cladefs::ExtentId { cell: vm3.cell(), sequence: 1 };
    let data = pattern(2);
    vm3.write(extent, 0, &[cladefs::VolatileSlice::from(&data[..])]).unwrap();
    let (commit_tx, commit_rx) = std::sync::mpsc::channel();
    let commit_thread = std::thread::spawn(move || {
        let res = vm3.commit_ordered(Some(b"zero-rep-fw"));
        let _ = commit_tx.send(());
        (vm3, res)
    });
    append_hit_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("commit_ordered must trigger a shared fast WAL append");
    assert!(
        commit_rx.recv_timeout(Duration::from_millis(150)).is_err(),
        "FSYNC_LEVEL_FAST_WAL commit_ordered must stay pending until shared fast WAL append lands"
    );
    {
        let (lock, cvar) = &*append_gate;
        *lock.lock().unwrap() = true;
        cvar.notify_all();
    }
    commit_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("commit_ordered must complete promptly once shared fast WAL append is released");
    let (vm3, commit_res) = commit_thread.join().unwrap();
    commit_res.unwrap();

    // Snapshot the shared fast WAL bucket FIRST and the cold bucket SECOND (still missing
    // `zero-rep-fw` because cold upload is paused) BEFORE releasing cold uploads or closing `vm3`.
    // Skip local lock files (`.cladefs-lock.*`) and transient object-store staging files that may
    // be unlinked/renamed concurrently while copying (board 16366).
    fn copy_tree(src: &std::path::Path, dst: &std::path::Path) {
        std::fs::create_dir_all(dst).unwrap();
        for entry in std::fs::read_dir(src).unwrap() {
            let entry = entry.unwrap();
            let name = entry.file_name();
            if name
                .to_str()
                .is_some_and(|s| s.starts_with(bucket_cell::local::LOCK) || s.contains('#'))
            {
                continue;
            }
            let from = entry.path();
            let to = dst.join(&name);
            let meta = match std::fs::symlink_metadata(&from) {
                Ok(meta) => meta,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                Err(err) => panic!("stat {from:?}: {err}"),
            };
            if meta.is_dir() {
                copy_tree(&from, &to);
            } else {
                match std::fs::copy(&from, &to) {
                    Ok(_) => {}
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                    Err(err) => panic!("copy {from:?} -> {to:?}: {err}"),
                }
            }
        }
    }
    let wal_snap = dir.path().join("wal-snap");
    let cold_snap = dir.path().join("cold-snap");
    copy_tree(&fast_wal_dir, &wal_snap);
    copy_tree(&cold_dir, &cold_snap);

    // Prove cold storage had NOT acknowledged `zero-rep-fw` when `commit_ordered` returned.
    let cold_snap_url = format!("file://{}", cold_snap.display());
    let cold_snap_bucket =
        bucket_cell::object_bucket::ObjectBucket::from_url(&cold_snap_url).unwrap();
    let cold_head = daemon2
        .runtime
        .block_on(bucket_cell::head::get(&cold_snap_bucket, cell3))
        .unwrap()
        .expect("cold head must exist for created cell");
    assert_eq!(
        cold_head.end, 0,
        "cold upload was paused, so cold head must still have 0 uploaded segments"
    );

    // Verify a host-shared fast WAL segment of the bucket's storage (`CFWAL002` at 5, `CFWAL003`
    // at 6) was written before return.
    let shared_wal_segments = |root: &std::path::Path| -> Vec<(std::path::PathBuf, u64)> {
        let mut out = Vec::new();
        let mut stack = vec![root.join(bucket_cell::layout::SHARED_WAL_HOSTS_PREFIX)];
        while let Some(dir) = stack.pop() {
            let Ok(entries) = std::fs::read_dir(&dir) else {
                continue;
            };
            for entry in entries {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    stack.push(path);
                } else if let Ok(rel) = path.strip_prefix(root)
                    && matches!(
                        bucket_cell::layout::kind(rel.to_str().unwrap()),
                        bucket_cell::layout::Kind::SharedWal { .. }
                    )
                {
                    let len = std::fs::metadata(&path).unwrap().len();
                    out.push((path, len));
                }
            }
        }
        out
    };
    let snap_segments = shared_wal_segments(&wal_snap);
    assert!(
        snap_segments.iter().any(|(path, len)| {
            *len > stream_header as u64 && std::fs::read(path).unwrap().starts_with(&stream_magic)
        }),
        "shared fast WAL snapshot {snap_segments:?} must hold a {} header + committed record",
        String::from_utf8_lossy(&stream_magic)
    );

    drop(test_guards);
    let stat3 = daemon2.stat(zero_rep).unwrap();
    assert!(stat3.fast_wal);
    assert_eq!(stat3.fsync(), FsyncLevel::FastWal);
    drop(vm3);
    daemon2.wait_closed(zero_rep);

    // Hotbed review 118 #426: corrupt local WAL files of an active Fast WAL cell and verify
    // closed-cell `StatCell` (#4455) and reopening both recover cleanly from the remote cold +
    // fast WAL buckets without parsing the damaged local WAL.
    let zero_rep_dir = daemon2.cell_path(zero_rep);
    std::fs::write(zero_rep_dir.join("wal"), b"corrupt-local-wal-start-file").unwrap();
    let stat3_damaged = daemon2.stat(zero_rep).unwrap();
    assert!(stat3_damaged.fast_wal);
    assert_eq!(stat3_damaged.fsync(), FsyncLevel::FastWal);
    assert!(!stat3_damaged.uploading);
    let vm3_reopened = daemon2.open(zero_rep);
    assert_eq!(vm3_reopened.root().unwrap(), b"zero-rep-fw");
    drop(vm3_reopened);
    daemon2.wait_closed(zero_rep);

    // Review 693 #4326: recover `cell3` from the pre-close `(cold_snap, wal_snap)` snapshot on a
    // brand-new cold daemon (token 2) to prove `cell3`'s own `zero-rep-fw` root and data were
    // durably recorded in the shared fast WAL at fsync return (before cold acknowledgement).
    // Explicitly stop and await `daemon2`'s shared Fast WAL driver BEFORE renaming `fast_wal_dir`
    // so no background driver write can race the directory swap (board 16366, review 719 #4441).
    daemon2.runtime.block_on(daemon2.inner.stop_fast_wal());
    drop(daemon2);
    let fast_wal_after = dir.path().join("fast-wal-after");
    std::fs::rename(&fast_wal_dir, &fast_wal_after).unwrap();
    std::fs::rename(&wal_snap, &fast_wal_dir).unwrap();
    let cold_daemon_dir = tempfile::tempdir().unwrap();
    let mut daemon_cold = Daemon::cold(cold_daemon_dir.path());
    let mut cold_cfg = cladefs::config::Config::default();
    cold_cfg.bucket.url = Some(cold_snap_url);
    cold_cfg.daemon.token = Some(2);
    cold_cfg.fast_wal.bucket = Some(fast_wal_url.clone());
    daemon_cold.inner.host().configure(&cold_cfg).unwrap();
    daemon_cold.runtime.block_on(daemon_cold.inner.open_fast_wal(&cold_cfg.fast_wal)).unwrap();
    create(
        &mut daemon_cold,
        CreateCellRequest {
            capacity: CAPACITY,
            tenant: made3.tenant,
            cell: made3.cell,
            token: Some(2),
            ..CreateCellRequest::default()
        },
    )
    .unwrap();
    let vm3_wal_recovered = daemon_cold.open(zero_rep);
    assert_eq!(
        vm3_wal_recovered.root().unwrap(),
        b"zero-rep-fw",
        "cell3's own root must be recoverable from the shared fast WAL snapshot alone"
    );
    let mut got = vec![0u8; data.len()];
    vm3_wal_recovered
        .read(
            cladefs::ExtentId { cell: vm3_wal_recovered.cell(), sequence: 1 },
            0,
            &mut [cladefs::VolatileSliceMut::from(&mut got[..])],
        )
        .unwrap();
    assert_eq!(got, data, "cell3's committed extent bytes must recover from shared fast WAL");
    drop(vm3_wal_recovered);
}

/// hotbed question 547: multi-disk JBOD governance via `ListDisks` and `SetDiskGovernance`:
/// draining a disk routes new cells strictly to the remaining `READ_WRITE` disk while keeping
/// existing cells writable; marking all disks non-writable refuses new placements (`ENOSPC`);
/// per-disk caps/cache caps/dirty budgets update live; raw host paths on VM `OPEN` are refused
/// (`EINVAL`).
#[test]
fn disk_pool_governs_multiple_disks_placement_and_caps() {
    let dir = tempfile::tempdir().unwrap();
    let disk0 = dir.path().join("disk0");
    let disk1 = dir.path().join("disk1");
    let mut daemon = Daemon::with_disks(dir.path(), &[disk0.clone(), disk1.clone()]);

    let disks = daemon.list_disks().unwrap();
    assert_eq!(disks.len(), 2);
    assert_eq!(disks[0].id, "disk-0");
    assert_eq!(disks[1].id, "disk-1");
    assert_eq!(disks[0].placement(), DiskPlacementMode::DiskPlacementReadWrite);
    assert_eq!(disks[0].state(), DiskHealthMode::DiskHealthOnline);

    // Raw host paths on VM socket OPEN are refused with EINVAL when DiskPool is active.
    let raw = CellClient::connect(&daemon.vms, dir.path().join("sneaky-host-path"), CAPACITY);
    assert_eq!(raw.err().and_then(|e| e.errno()), Some(Errno::EINVAL));

    // Drain disk-0: all new cells must land on disk-1.
    daemon
        .set_disk_governance(SetDiskGovernanceRequest {
            id: "disk-0".into(),
            placement: Some(DiskPlacementMode::DiskPlacementDrain.into()),
            cap_bytes: Some(512 << 20),
            cache_cap_bytes: Some(128 << 20),
            dirty_budget_bytes: Some(64 << 20),
            ..Default::default()
        })
        .unwrap();
    let updated = daemon.list_disks().unwrap().into_iter().find(|d| d.id == "disk-0").unwrap();
    assert_eq!(updated.placement(), DiskPlacementMode::DiskPlacementDrain);
    assert_eq!(updated.cap_bytes, 512 << 20);
    assert_eq!(updated.cache_cap_bytes, 128 << 20);
    assert_eq!(updated.dirty_budget_bytes, 64 << 20);

    let c1 = daemon.create(NEW, None).unwrap();
    let p1 = daemon.cell_path(c1);
    assert!(p1.starts_with(disk1.canonicalize().unwrap()), "expected disk1, got {}", p1.display());

    // Mark disk-1 READ_ONLY as well: no disk accepts new cells -> ENOSPC.
    daemon
        .set_disk_governance(SetDiskGovernanceRequest {
            id: "disk-1".into(),
            placement: Some(DiskPlacementMode::DiskPlacementReadOnly.into()),
            ..Default::default()
        })
        .unwrap();
    let full = daemon.create(NEW, None);
    assert_eq!(failure(full), (Code::ResourceExhausted, Errno::ENOSPC));

    // Unknown disk ID -> ENOENT.
    let missing = daemon.set_disk_governance(SetDiskGovernanceRequest {
        id: "nvme99".into(),
        placement: Some(DiskPlacementMode::DiskPlacementDrain.into()),
        ..Default::default()
    });
    assert_eq!(failure(missing), (Code::NotFound, Errno::ENOENT));

    // Restore disk-0 to READ_WRITE and clear cap_bytes -> new cells land on disk-0.
    daemon
        .set_disk_governance(SetDiskGovernanceRequest {
            id: "disk-0".into(),
            placement: Some(DiskPlacementMode::DiskPlacementReadWrite.into()),
            clear_cap: true,
            ..Default::default()
        })
        .unwrap();
    let restored = daemon.list_disks().unwrap().into_iter().find(|d| d.id == "disk-0").unwrap();
    assert_eq!(restored.placement(), DiskPlacementMode::DiskPlacementReadWrite);
    assert_eq!(restored.cap_bytes, 0);
    let c2 = daemon.create(NEW, None).unwrap();
    let p2 = daemon.cell_path(c2);
    assert!(p2.starts_with(disk0.canonicalize().unwrap()), "expected disk0, got {}", p2.display());
}

/// hotbed question 547: `cladefsd --config cladefs.toml` boots from a TOML config file with
/// multiple `[[disks]]`, enforces per-disk caps and placement modes on startup, and exposes them
/// through `ListDisks`.
#[test]
#[cfg(target_os = "linux")]
fn cladefsd_boots_from_toml_config_with_per_disk_governance() {
    use std::process::Command;
    use std::time::{Duration, Instant};

    let dir = tempfile::tempdir().unwrap();
    let vm_sock = dir.path().join("cladefsd.sock");
    let ctl_sock = dir.path().join("control.sock");
    let nvme0 = dir.path().join("nvme0");
    let nvme1 = dir.path().join("nvme1");
    let config_path = dir.path().join("cladefs.toml");
    let toml = format!(
        r#"
[daemon]
vm_socket = "{vm}"
control_socket = "{ctl}"
token = 1

[bucket]
url = "memory:///toml-boot"

[disk]
headroom = "64 MiB"
part_cache = false

[[disks]]
id = "nvme0"
path = "{d0}"
cap = "1 GiB"
cache_cap = "256 MiB"
dirty_budget = "64 MiB"
placement = "read_write"

[[disks]]
id = "nvme1"
path = "{d1}"
cap = "2 GiB"
placement = "drain"
"#,
        vm = vm_sock.display(),
        ctl = ctl_sock.display(),
        d0 = nvme0.display(),
        d1 = nvme1.display(),
    );
    std::fs::write(&config_path, toml).unwrap();

    let mut child = Command::new(env!("CARGO_BIN_EXE_cladefsd"))
        .args(["--config", config_path.to_str().unwrap()])
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(30);
    while std::os::unix::net::UnixStream::connect(&ctl_sock).is_err() {
        assert!(child.try_wait().unwrap().is_none(), "cladefsd exited early");
        assert!(Instant::now() < deadline, "cladefsd never served");
        std::thread::sleep(Duration::from_millis(20));
    }

    let control = cladefs::testing::Control::connect(&ctl_sock).unwrap();
    let disks =
        control.call(async |client| client.list_disks(ListDisksRequest {}).await).unwrap().disks;
    assert_eq!(disks.len(), 2);
    assert_eq!(disks[0].id, "nvme0");
    assert_eq!(disks[0].cap_bytes, 1 << 30);
    assert_eq!(disks[0].cache_cap_bytes, 256 << 20);
    assert_eq!(disks[0].dirty_budget_bytes, 64 << 20);
    assert_eq!(disks[0].placement(), DiskPlacementMode::DiskPlacementReadWrite);
    assert_eq!(disks[1].id, "nvme1");
    assert_eq!(disks[1].cap_bytes, 2 << 30);
    assert_eq!(disks[1].placement(), DiskPlacementMode::DiskPlacementDrain);

    // Creating a cell must land on nvme0 (nvme1 is draining).
    let made = control
        .call(async |client| {
            client
                .create_cell(CreateCellRequest {
                    capacity: CAPACITY,
                    kind: CellKind::Disk.into(),
                    ..CreateCellRequest::default()
                })
                .await
        })
        .unwrap();
    assert_ne!(made.cell, 0);
    let expected_dir = nvme0
        .join("cells")
        .join(base32_id::Padded(made.tenant).to_string())
        .join(base32_id::Padded(made.cell).to_string());
    assert!(expected_dir.is_dir(), "expected cell under nvme0 at {}", expected_dir.display());

    // Cleanup daemon process.
    let _ = child.kill();
    let _ = child.wait();
}

/// hotbed review 135: concurrent `CreateCell(cell != 0)` calls for the same `(tenant, cell)` on a
/// multi-disk daemon serialize through `DiskPool::reserve_cell`: one succeeds, the retry returns
/// `EEXIST`, and only one copy of `cells/<TENANT>/<CELL>` exists across all disks.
#[test]
fn concurrent_named_create_cell_returns_eexist_and_leaves_one_copy() {
    let dir = tempfile::tempdir().unwrap();
    let disk0 = dir.path().join("disk0");
    let disk1 = dir.path().join("disk1");
    let mut daemon = Daemon::with_disks(dir.path(), &[disk0.clone(), disk1.clone()]);

    // Create and sync a cell, then drop it locally so it exists in the bucket ready to be taken.
    let cell = daemon.create(NEW, Some(1)).unwrap();
    daemon.sync(cell).unwrap();
    daemon.drop_cell(cell).unwrap();

    let mut c1 = daemon.client.clone();
    let mut c2 = daemon.client.clone();
    let req = CreateCellRequest {
        capacity: CAPACITY,
        token: Some(2),
        tenant: cell.tenant,
        cell: cell.id,
        ..CreateCellRequest::default()
    };
    let (r1, r2) =
        daemon.runtime.block_on(async { tokio::join!(c1.create_cell(req), c2.create_cell(req)) });
    let results = [r1, r2];
    let ok_count = results.iter().filter(|r| r.is_ok()).count();
    let eexist_count = results
        .iter()
        .filter(|r| r.as_ref().err().is_some_and(|s| s.code() == Code::AlreadyExists))
        .count();
    assert_eq!(ok_count, 1, "expected exactly 1 success: {results:?}");
    assert_eq!(eexist_count, 1, "expected exactly 1 AlreadyExists: {results:?}");

    let rel = std::path::Path::new("cells")
        .join(base32_id::Padded(cell.tenant).to_string())
        .join(base32_id::Padded(cell.id).to_string());
    let copies = [disk0.join(&rel), disk1.join(&rel)].into_iter().filter(|p| p.exists()).count();
    assert_eq!(copies, 1, "expected exactly one on-disk copy across disks");
}

/// `ForkCellRequest.persistent` (defaults to true; false = ephemeral) replaces the deprecated
/// `ephemeral` field while continuing to accept `ephemeral: true` and rejecting contradictory
/// `(ephemeral: true, persistent: Some(true))` with `EINVAL`.
#[test]
fn fork_cell_persistent_and_deprecated_ephemeral() {
    let dir = tempfile::tempdir().unwrap();
    let bucket = dir.path().join("bucket");
    let disk = dir.path().join("disk0");
    let ephemeral = dir.path().join("ephemeral");
    let vms = dir.path().join("cladefsd.sock");
    let control = dir.path().join("control.sock");
    std::fs::create_dir(&bucket).unwrap();
    std::fs::create_dir(&disk).unwrap();
    struct KillOnDrop(std::process::Child);
    impl Drop for KillOnDrop {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let mut cfg =
        common::test_daemon_config(&vms, &disk, &format!("file://{}/", bucket.display()), 1);
    cfg.daemon.control_socket = Some(control.clone());
    cfg.disk.part_cache = true;
    cfg.disk.ephemeral_journal = Some(ephemeral);
    let config_path = common::write_config(&dir.path().join("cladefs.toml"), &cfg);
    let _process = KillOnDrop(
        std::process::Command::new(env!("CARGO_BIN_EXE_cladefsd"))
            .args(["--config", config_path.to_str().unwrap()])
            .spawn()
            .unwrap(),
    );
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    while std::os::unix::net::UnixStream::connect(&vms).is_err() {
        assert!(std::time::Instant::now() < deadline, "daemon never served");
        std::thread::sleep(Duration::from_millis(20));
    }
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    let mut client = runtime.block_on(control::connect(&control)).unwrap();

    // Create a base cell, make a version, and sync it to the bucket.
    let created = runtime
        .block_on(client.create_cell(CreateCellRequest {
            capacity: 4 << 20,
            kind: CellKind::Disk.into(),
            ..Default::default()
        }))
        .unwrap()
        .into_inner();
    let version = runtime
        .block_on(client.make_version(MakeVersionRequest {
            tenant: created.tenant,
            cell: created.cell,
            keep_last: 0,
        }))
        .unwrap()
        .into_inner()
        .version;
    runtime
        .block_on(client.sync_cell(SyncCellRequest { tenant: created.tenant, cell: created.cell }))
        .unwrap();

    let is_ephemeral_cell = |client: &mut control::proto::cladefsd_client::CladefsdClient<
        tonic::transport::Channel,
    >,
                             tenant: u64,
                             cell: u64| {
        runtime
            .block_on(client.stat_cell(StatCellRequest { tenant, cell }))
            .unwrap()
            .into_inner()
            .ephemeral
    };

    // 1. Default (persistent: None, ephemeral: false) -> persistent bucket-backed cell.
    let dst_default = runtime
        .block_on(client.fork_cell(ForkCellRequest {
            tenant: created.tenant,
            cell: created.cell,
            version,
            ..Default::default()
        }))
        .unwrap()
        .into_inner();
    assert!(
        !is_ephemeral_cell(&mut client, dst_default.tenant, dst_default.cell),
        "default fork must be persistent"
    );

    // 2. Explicit persistent: Some(true) -> persistent bucket-backed cell.
    let dst_persistent = runtime
        .block_on(client.fork_cell(ForkCellRequest {
            tenant: created.tenant,
            cell: created.cell,
            version,
            persistent: Some(true),
            ..Default::default()
        }))
        .unwrap()
        .into_inner();
    assert!(
        !is_ephemeral_cell(&mut client, dst_persistent.tenant, dst_persistent.cell),
        "persistent: true must be persistent"
    );

    // 3. Explicit persistent: Some(false) -> ephemeral cell.
    let dst_non_persistent = runtime
        .block_on(client.fork_cell(ForkCellRequest {
            tenant: created.tenant,
            cell: created.cell,
            version,
            persistent: Some(false),
            ..Default::default()
        }))
        .unwrap()
        .into_inner();
    assert!(
        is_ephemeral_cell(&mut client, dst_non_persistent.tenant, dst_non_persistent.cell),
        "persistent: false must be ephemeral"
    );

    // 4. Deprecated ephemeral: true (with persistent: None) still creates an ephemeral cell.
    #[allow(deprecated)]
    let dst_deprecated = runtime
        .block_on(client.fork_cell(ForkCellRequest {
            tenant: created.tenant,
            cell: created.cell,
            version,
            ephemeral: true,
            ..Default::default()
        }))
        .unwrap()
        .into_inner();
    assert!(
        is_ephemeral_cell(&mut client, dst_deprecated.tenant, dst_deprecated.cell),
        "deprecated ephemeral: true must still work"
    );

    // 5. Contradictory (ephemeral: true, persistent: Some(true)) -> EINVAL.
    #[allow(deprecated)]
    let conflict = runtime.block_on(client.fork_cell(ForkCellRequest {
        tenant: created.tenant,
        cell: created.cell,
        version,
        ephemeral: true,
        persistent: Some(true),
        ..Default::default()
    }));
    assert_eq!(failure(conflict), (Code::InvalidArgument, Errno::EINVAL));

    // 6. persistent: Some(false) without a version (forking live cell directly) -> EINVAL.
    let no_ver = runtime.block_on(client.fork_cell(ForkCellRequest {
        tenant: created.tenant,
        cell: created.cell,
        persistent: Some(false),
        ..Default::default()
    }));
    assert_eq!(failure(no_ver), (Code::InvalidArgument, Errno::EINVAL));

    // 7. PromoteEphemeralCell / PrepareEphemeralPromotion / AbortEphemeralPromotion over gRPC
    // (board 14975): refuses persistent cells with ENOTSUP; prepares, aborts, re-prepares, and
    // promotes an ephemeral disk cell so StatCell.ephemeral flips false and MakeVersion succeeds.
    let bad_promote =
        runtime.block_on(client.promote_ephemeral_cell(PromoteEphemeralCellRequest {
            tenant: dst_persistent.tenant,
            cell: dst_persistent.cell,
            token: 0,
        }));
    assert_eq!(failure(bad_promote), (Code::FailedPrecondition, Errno::ENOTSUP));

    runtime
        .block_on(client.prepare_ephemeral_promotion(PrepareEphemeralPromotionRequest {
            tenant: dst_non_persistent.tenant,
            cell: dst_non_persistent.cell,
            token: 0,
        }))
        .unwrap();
    runtime
        .block_on(client.abort_ephemeral_promotion(AbortEphemeralPromotionRequest {
            tenant: dst_non_persistent.tenant,
            cell: dst_non_persistent.cell,
        }))
        .unwrap();
    assert!(
        is_ephemeral_cell(&mut client, dst_non_persistent.tenant, dst_non_persistent.cell),
        "aborted promotion leaves cell ephemeral"
    );

    let promoted = runtime
        .block_on(client.promote_ephemeral_cell(PromoteEphemeralCellRequest {
            tenant: dst_non_persistent.tenant,
            cell: dst_non_persistent.cell,
            token: 0,
        }))
        .unwrap()
        .into_inner();
    assert_eq!(
        (promoted.tenant, promoted.cell),
        (dst_non_persistent.tenant, dst_non_persistent.cell)
    );
    assert!(promoted.segments_uploaded >= 1);
    assert!(
        !is_ephemeral_cell(&mut client, dst_non_persistent.tenant, dst_non_persistent.cell),
        "promoted cell must report ephemeral=false"
    );
    let ver_after = runtime
        .block_on(client.make_version(MakeVersionRequest {
            tenant: dst_non_persistent.tenant,
            cell: dst_non_persistent.cell,
            keep_last: 0,
        }))
        .unwrap()
        .into_inner()
        .version;
    assert_ne!(ver_after, 0, "promoted cell must support MakeVersion");
}

/// Board 14867 (hotbed reviews 261 & 264): on a cold daemon sharing a `file://` bucket, looping
/// `DropCell` + `CreateCell(cell != 0, capacity = 0)` against a stale, deleted, or missing cell
/// answers every time (`ESTALE`/`EROFS`/`ENOENT`) after the single head GET without downloading
/// checkpoints/segments or leaving directories on disk, while a dangling symlink at the
/// destination returns `ALREADY_EXISTS`/`EEXIST` with zero bucket requests, and a cold successful
/// `TakeCell` demonstrably triggers multi-GET recovery + head update.
#[test]
fn stale_and_deleted_take_cell_loops_fail_fast_without_recovery() {
    let dir = tempfile::tempdir().unwrap();
    let bucket_dir = dir.path().join("bucket");
    let seed_dir = dir.path().join("seed");
    let cold_dir = dir.path().join("cold");
    std::fs::create_dir(&bucket_dir).unwrap();
    std::fs::create_dir(&seed_dir).unwrap();
    std::fs::create_dir(&cold_dir).unwrap();
    let bucket_url = format!("file://{}/", bucket_dir.display());
    let master_key: String = (0..32u8).map(|b| format!("{b:02x}")).collect();
    // SAFETY: nextest runs each test in its own process.
    unsafe {
        std::env::remove_var("CLADEFS_KMS");
        std::env::set_var("CLADEFS_MASTER_KEY", &master_key);
        std::env::set_var("CLADEFSD_BUCKET", &bucket_url);
        std::env::set_var("CLADEFSD_TOKEN", "1");
    }

    // Seed the cell with committed, uploaded data and advance its placement token to 5 on a
    // separate `seed` daemon so `cold` starts with an empty decoded-checkpoint and KMS cache.
    let cell = {
        let mut seed = Daemon::cold(&seed_dir);
        let cell = seed.create(NEW, None).unwrap();
        let vm = seed.open(cell);
        write(&vm, &pattern(1), b"stale-loop-data");
        drop(vm);
        seed.wait_closed(cell);
        seed.sync(cell).unwrap();
        seed.drop_cell(cell).unwrap();
        // Advance the cell's placement token to 5 and append one more commit (below
        // `CHECKPOINT_MIN_ON_CLOSE` once the initial checkpoint exists) so the bucket holds an
        // uncheckpointed segment whose recovery requires a recovery-specific `get-range`.
        assert_eq!(seed.create(cell, Some(5)).unwrap(), cell);
        let vm2 = seed.open(cell);
        let data2 = pattern(2);
        vm2.write(
            cladefs::ExtentId { cell: vm2.cell(), sequence: 2 },
            0,
            &[cladefs::VolatileSlice::from(data2.as_slice())],
        )
        .unwrap();
        vm2.commit(Some(b"uncheckpointed-segment")).unwrap();
        drop(vm2);
        seed.wait_closed(cell);
        seed.sync(cell).unwrap();
        seed.drop_cell(cell).unwrap();
        cell
    };

    let mut daemon = Daemon::cold(&cold_dir);
    let tenant0_dir = cold_dir.join("disk0/cells").join(base32_id::Padded(0).to_string());
    let cell_dir = tenant0_dir.join(base32_id::Padded(cell.id).to_string());
    assert!(!cell_dir.exists());

    let object_counts = |client: &mut control::proto::cladefsd_client::CladefsdClient<
        tonic::transport::Channel,
    >,
                         rt: &tokio::runtime::Runtime| {
        let counters =
            rt.block_on(client.get_counters(GetCountersRequest {})).unwrap().into_inner();
        let storage = counters.object_storage.expect("object_storage counters must be present");
        let count = |name: &str| {
            *storage.requests.get(name).unwrap_or_else(|| panic!("missing {name} counter"))
        };
        (count("get"), count("get-range"), count("create"), count("update"), count("list"))
    };
    let delta = |after: (u64, u64, u64, u64, u64), before: (u64, u64, u64, u64, u64)| {
        (
            after.0 - before.0,
            after.1 - before.1,
            after.2 - before.2,
            after.3 - before.3,
            after.4 - before.4,
        )
    };

    // Warm one-time bucket-level routing/identity metadata with an unrelated missing cell in the
    // same bucket number as `cell` so the target cell stays 100% cold in `ObjectBucket::decoded`
    // and `CachingKms`, while exact GET counts below reflect only per-call work.
    let missing = CellId { tenant: cell.tenant, id: (cell.id & !0xffff_ffffu64) | 0xdead_beef };
    let warmup = daemon.runtime.block_on(daemon.client.create_cell(CreateCellRequest {
        capacity: 0,
        token: None,
        tenant: missing.tenant,
        cell: missing.id,
        kind: CellKind::Disk as i32,
        ..Default::default()
    }));
    assert_eq!(failure(warmup), (Code::NotFound, Errno::ENOENT));

    // On a 100% cold daemon, 20 stale TakeCell calls must issue exactly 20 head GETs and zero
    // checkpoint, KMS, segment, write, or list requests.
    let before_stale = object_counts(&mut daemon.client, &daemon.runtime);
    for _ in 0..20 {
        assert_eq!(failure(daemon.drop_cell(cell)), (Code::NotFound, Errno::ENOENT));
        let taken = daemon.runtime.block_on(daemon.client.create_cell(CreateCellRequest {
            capacity: 0,
            token: None,
            tenant: cell.tenant,
            cell: cell.id,
            kind: CellKind::Disk as i32,
            ..Default::default()
        }));
        assert_eq!(failure(taken), (Code::FailedPrecondition, Errno::ESTALE));
        assert!(!cell_dir.exists(), "stale TakeCell must not create a local directory");
    }
    let stale_delta = delta(object_counts(&mut daemon.client, &daemon.runtime), before_stale);
    assert_eq!(
        stale_delta,
        (20, 0, 0, 0, 0),
        "20 stale TakeCell calls must issue exactly 20 head GETs and zero checkpoint/segment/write/list requests"
    );

    // Dangling symlink at the destination path must fail ALREADY_EXISTS / EEXIST through gRPC
    // without touching the bucket (hotbed review 264 #1448).
    std::fs::create_dir_all(&tenant0_dir).unwrap();
    std::os::unix::fs::symlink(cold_dir.join("nowhere"), &cell_dir).unwrap();
    let before_dangling = object_counts(&mut daemon.client, &daemon.runtime);
    let dangling = daemon.runtime.block_on(daemon.client.create_cell(CreateCellRequest {
        capacity: 0,
        token: None,
        tenant: cell.tenant,
        cell: cell.id,
        kind: CellKind::Disk as i32,
        ..Default::default()
    }));
    assert_eq!(failure(dangling), (Code::AlreadyExists, Errno::EEXIST));
    assert_eq!(
        delta(object_counts(&mut daemon.client, &daemon.runtime), before_dangling),
        (0, 0, 0, 0, 0),
        "dangling destination symlink must fail EEXIST without issuing bucket requests"
    );
    std::fs::remove_file(&cell_dir).unwrap();

    // Positive control on the cold daemon: the seeded cell has 1 uncheckpointed segment (below
    // `CHECKPOINT_MIN_ON_CLOSE`), so a cold successful TakeCell(token = 5) must issue at least 1
    // recovery-specific `get-range` (segment footer read, never issued by head GET or mirror
    // discovery) and at least 1 head `update` (hotbed review 264 #1449, review 266 #1455).
    let before_ok = object_counts(&mut daemon.client, &daemon.runtime);
    assert_eq!(daemon.create(cell, Some(5)).unwrap(), cell);
    let ok_delta = delta(object_counts(&mut daemon.client, &daemon.runtime), before_ok);
    assert!(
        ok_delta.1 >= 1 && ok_delta.3 >= 1,
        "cold successful TakeCell must perform segment recovery (get-range >= 1) and head update (>= 1): {ok_delta:?}"
    );

    // Delete the cell at the higher placement token (5), then loop DropCell + TakeCell(capacity 0).
    daemon.delete(cell).unwrap();
    let before_deleted = object_counts(&mut daemon.client, &daemon.runtime);
    for _ in 0..10 {
        assert_eq!(failure(daemon.drop_cell(cell)), (Code::NotFound, Errno::ENOENT));
        let taken = daemon.runtime.block_on(daemon.client.create_cell(CreateCellRequest {
            capacity: 0,
            token: None,
            tenant: cell.tenant,
            cell: cell.id,
            kind: CellKind::Disk as i32,
            ..Default::default()
        }));
        assert_eq!(failure(taken), (Code::FailedPrecondition, Errno::EROFS));
        assert!(!cell_dir.exists(), "deleted TakeCell must not create a local directory");
    }
    let deleted_delta = delta(object_counts(&mut daemon.client, &daemon.runtime), before_deleted);
    assert_eq!(
        deleted_delta,
        (10, 0, 0, 0, 0),
        "10 deleted TakeCell calls must issue exactly 10 head GETs and zero recovery/write requests"
    );

    // Nonexistent cell ID -> ENOENT with exactly 1 head GET and zero other requests.
    let missing = CellId { tenant: 0, id: 0xdead_beef };
    let before_missing = object_counts(&mut daemon.client, &daemon.runtime);
    let taken = daemon.runtime.block_on(daemon.client.create_cell(CreateCellRequest {
        capacity: 0,
        token: None,
        tenant: missing.tenant,
        cell: missing.id,
        kind: CellKind::Disk as i32,
        ..Default::default()
    }));
    assert_eq!(failure(taken), (Code::NotFound, Errno::ENOENT));
    assert_eq!(
        delta(object_counts(&mut daemon.client, &daemon.runtime), before_missing),
        (1, 0, 0, 0, 0)
    );
}

/// board 15656: `WarmVersion` RPC and `ForkCellRequest.warm` kick off Stage 2 whole-segment
/// hydration of a base version into a cold daemon's `PartCache` even before any guest opens a
/// fork, and refuse `version == 0` with `EINVAL`.
#[test]
fn warm_version_and_fork_warm_hydrate_cold_part_cache() {
    let dir = tempfile::tempdir().unwrap();
    let bucket_dir = dir.path().join("bucket");
    let seed_dir = dir.path().join("seed");
    let cold_dir = dir.path().join("cold");
    let part_cache_dir = dir.path().join("part-cache");
    std::fs::create_dir(&bucket_dir).unwrap();
    std::fs::create_dir(&seed_dir).unwrap();
    std::fs::create_dir(&cold_dir).unwrap();
    std::fs::create_dir(&part_cache_dir).unwrap();
    let bucket_url = format!("file://{}/", bucket_dir.display());
    let master_key: String = (0..32u8).map(|b| format!("{b:02x}")).collect();
    // SAFETY: nextest runs each test in its own process.
    unsafe {
        std::env::remove_var("CLADEFS_KMS");
        std::env::set_var("CLADEFS_MASTER_KEY", &master_key);
        std::env::set_var("CLADEFSD_BUCKET", &bucket_url);
        std::env::set_var("CLADEFSD_TOKEN", "1");
    }

    // Seed a cell with several MiB of data and make a version.
    let (base, version) = {
        let mut seed = Daemon::cold(&seed_dir);
        let base = seed.create(NEW, None).unwrap();
        let vm = seed.open(base);
        let payload: Vec<u8> = (0..(4 << 20)).map(|i| ((i * 31) ^ (i >> 8)) as u8).collect();
        vm.write(
            cladefs::ExtentId { cell: vm.cell(), sequence: 1 },
            0,
            &[cladefs::VolatileSlice::from(payload.as_slice())],
        )
        .unwrap();
        vm.commit(Some(b"warm-base")).unwrap();
        drop(vm);
        seed.wait_closed(base);
        seed.sync(base).unwrap();
        let version = seed.version(base).unwrap().version;
        (base, version)
    };

    // Start a fresh cold daemon with an empty PartCache sharing the bucket (board 15645 / 15915:
    // configure the part cache explicitly rather than via removed legacy env vars).
    let mut cold = Daemon::cold_with_part_cache(&cold_dir, &part_cache_dir, 512u64 << 20);

    // version == 0 -> EINVAL.
    let bad = cold.runtime.block_on(cold.client.warm_version(WarmVersionRequest {
        tenant: base.tenant,
        cell: base.id,
        version: 0,
        target_tenant: None,
    }));
    assert_eq!(failure(bad), (Code::InvalidArgument, Errno::EINVAL));

    // Call WarmVersion with zero guest forks open -> schedules Stage 2 hydration immediately.
    let resp = cold
        .runtime
        .block_on(cold.client.warm_version(WarmVersionRequest {
            tenant: base.tenant,
            cell: base.id,
            version,
            target_tenant: None,
        }))
        .unwrap()
        .into_inner();
    assert!(resp.scheduled, "WarmVersion must schedule Stage 2 hydration when PartCache is active");

    // Wait for Stage 2 hydration to complete into the cold PartCache.
    use cladefs_core::hydrate::{HydrationMode, StopReason};
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
    let mut hydrated_parts = 0u64;
    while std::time::Instant::now() < deadline {
        let stats = cold.inner.host().hydrator().stats();
        hydrated_parts = stats.parts(HydrationMode::Whole) + stats.parts(HydrationMode::Coalesced);
        if hydrated_parts > 0
            && stats.promotions_stage2 >= 1
            && stats.stopped(StopReason::Complete) >= 1
        {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
    let stats = cold.inner.host().hydrator().stats();
    assert!(
        stats.promotions_stage2 >= 1
            && stats.stopped(StopReason::Complete) >= 1
            && hydrated_parts > 0,
        "expected WarmVersion to complete Stage 2 hydration with zero forks open, got {stats:?}"
    );

    // ForkCell with `warm: Some(true)` also succeeds cleanly.
    let forked = cold
        .runtime
        .block_on(cold.client.fork_cell(ForkCellRequest {
            tenant: base.tenant,
            cell: base.id,
            version,
            warm: Some(true),
            ..Default::default()
        }))
        .unwrap()
        .into_inner();
    assert_ne!(forked.cell, base.id);
}
