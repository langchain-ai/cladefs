// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! FUSE disk files' rules, through `crate::fuse`'s calls as the kernel makes them, with no mount,
//! so that they run on any host and as any user: which writers a file's opening refuses and which
//! refuse it, what a tenant's user alone reaches, what a tenant's directory lists, and what a drain
//! keeps. The kernel's side, a real mount, loop-mounted XFS on it, is
//! `crates/cladefs/tests/fuse.rs`'s, root's.

use super::*;
use crate::drain::drain_daemon;
use std::time::Duration;

const MIB: u64 = 1 << 20;

/// A caller as root, who reaches every tenant's.
const ROOT_CALLER: Caller = Caller { uid: Some(0) };

/// Sets the bucket every daemon of the test shares: a directory of `dir`'s.
fn shared_bucket(dir: &Path) {
    crate::tests::host();
    let bucket = dir.join("bucket");
    std::fs::create_dir(&bucket).unwrap();
    let master_key: String = (0..32u8).map(|b| format!("{b:02x}")).collect();
    // SAFETY: nextest runs each test in a process of its own, whose other threads don't read the
    // environment yet.
    unsafe {
        std::env::remove_var("CLADEFS_KMS");
        std::env::set_var("CLADEFS_MASTER_KEY", &master_key);
        std::env::set_var("CLADEFSD_BUCKET", format!("file://{}/", bucket.display()));
    }
}

/// A daemon of its own whose disks are `dir`'s `disks`.
fn daemon(dir: &Path) -> Arc<Daemon> {
    let disks = dir.join("disks");
    std::fs::create_dir_all(&disks).unwrap();
    let daemon = Daemon::new();
    daemon.configure_disks(&[disks]).unwrap();
    daemon
}

/// A new cell of `kind` of `tenant`'s on `daemon`, closed again.
fn new_cell(daemon: &Arc<Daemon>, tenant: u64, kind: crate::embedded::Kind) -> CellId {
    let embedded =
        futures::executor::block_on(daemon.create_embedded(tenant, 16 * MIB, kind)).unwrap();
    embedded.id()
}

/// The inode of `name` in the directory `parent`, as `caller` looks it up.
fn look(daemon: &Arc<Daemon>, caller: Caller, parent: u64, name: &str) -> Result<u64, Errno> {
    lookup(daemon, caller, parent, OsStr::new(name)).map(|attr| attr.ino)
}

/// The inode of `cell`'s file `name`, as root looks it up.
fn file(daemon: &Arc<Daemon>, cell: CellId, name: &str) -> u64 {
    let tenant = look(daemon, ROOT_CALLER, ROOT, &base32_id::Short(cell.tenant).to_string());
    let dir = look(daemon, ROOT_CALLER, tenant.unwrap(), &base32_id::Short(cell.id).to_string());
    look(daemon, ROOT_CALLER, dir.unwrap(), name).unwrap()
}

/// The names `caller` lists in the directory `ino`.
fn names(daemon: &Arc<Daemon>, caller: Caller, ino: u64) -> Result<Vec<String>, Errno> {
    let fh = opendir(daemon, caller, ino)?;
    let entries = readdir(daemon, fh, 0);
    release(daemon, fh);
    Ok(entries?.into_iter().map(|entry| entry.name).collect())
}

/// `len` bytes of `seed` and their offsets.
fn pattern(seed: u8, len: usize) -> Vec<u8> {
    (0..len).map(|at| seed ^ (at % 251) as u8).collect()
}

/// Opens `cell` on `daemon` in its own process: a writer other than the mount.
fn embed(daemon: &Arc<Daemon>, cell: CellId) -> Result<Arc<EmbeddedCell>, Errno> {
    futures::executor::block_on(daemon.open_embedded(cell))
}

/// One file writes a cell at a time, and only while nothing else does: a writable opening is
/// refused while another file writes the cell, or a writer of the daemon's has it, and the mount's
/// having it refuses that writer, and the control API's resizes, which would leave the image's
/// size behind. Files open to read share it with the one writing. Once the last file is let go
/// of, the cell is another writer's to take.
#[test]
fn one_writer_at_a_time_and_none_fenced() {
    let dir = tempfile::tempdir().unwrap();
    shared_bucket(dir.path());
    let daemon = daemon(dir.path());
    let cell = new_cell(&daemon, 7, crate::embedded::Kind::Disk);
    let volume = file(&daemon, cell, VOLUME);

    let other = embed(&daemon, cell).unwrap();
    assert_eq!(open(&daemon, ROOT_CALLER, volume, Access::Write), Err(Errno::EBUSY));
    assert_eq!(open(&daemon, ROOT_CALLER, volume, Access::Read), Err(Errno::EBUSY));
    drop(other);

    let writing = open(&daemon, ROOT_CALLER, volume, Access::Write).unwrap();
    assert_eq!(open(&daemon, ROOT_CALLER, volume, Access::Write), Err(Errno::EBUSY));
    let reading = open(&daemon, ROOT_CALLER, volume, Access::Read).unwrap();
    assert_eq!(embed(&daemon, cell).map(drop), Err(Errno::EBUSY));
    let disk = disk(&daemon, writing, Access::Write).unwrap();
    let resized = futures::executor::block_on(cells::CellWriter::resize(&*disk.embedded, 32 * MIB));
    assert_eq!(resized, Err(Errno::EBUSY));
    assert_eq!(write(&daemon, reading, 0, b"refused", false), Err(Errno::EBADF));
    drop(disk);

    release(&daemon, writing);
    // Read alone, it refuses a file to write no longer, but a writer of the daemon's still.
    let writing = open(&daemon, ROOT_CALLER, volume, Access::Write).unwrap();
    assert_eq!(embed(&daemon, cell).map(drop), Err(Errno::EBUSY));
    release(&daemon, writing);
    release(&daemon, reading);
    // Its cell closes on the runtime once its last file is let go of: the next writer waits for
    // that, as for a VM process's going.
    embed(&daemon, cell).expect("the cell is another writer's once its files are let go of");
}

/// A tenant's directory and what is in it are its grant's user's, mode 0700, and only theirs (and
/// root's, and the daemon's user's) to look into or open, whatever the mode bits the kernel holds
/// them to; a tenant not granted, the daemon's user's. A tenant's directory lists its disk cells
/// alone, by the names their IDs are written with, no other spelling of which is looked up.
#[test]
fn a_tenants_files_are_its_grants_user_alone() {
    let dir = tempfile::tempdir().unwrap();
    shared_bucket(dir.path());
    let daemon = daemon(dir.path());
    let disk_cell = new_cell(&daemon, 7, crate::embedded::Kind::Disk);
    let sqlite_cell = new_cell(&daemon, 7, crate::embedded::Kind::Sqlite);
    let ungranted = new_cell(&daemon, 9, crate::embedded::Kind::Disk);
    let (euid, egid) = daemon_owner();
    // Neither root nor the daemon's user, whom every tenant's admits.
    let uid = euid.max(1) + 4242;
    let gid = egid + 4343;
    daemon.grant_owners.lock().unwrap().insert(7, (uid, gid));
    let tenant = Caller { uid: Some(uid) };
    let stranger = Caller { uid: Some(uid + 1) };
    let unknown = Caller { uid: None };

    assert_eq!(names(&daemon, stranger, ROOT).unwrap(), [".", "..", "7", "9"]);
    let seven = look(&daemon, stranger, ROOT, "7").unwrap();
    let attr = getattr(&daemon, seven).unwrap();
    assert_eq!((attr.dir, attr.perm, attr.uid, attr.gid), (true, 0o700, uid, gid));
    let nine = look(&daemon, stranger, ROOT, "9").unwrap();
    let nine_attr = getattr(&daemon, nine).unwrap();
    assert_eq!((nine_attr.uid, nine_attr.gid), (euid, egid));

    let disk_name = base32_id::Short(disk_cell.id).to_string();
    assert_eq!(names(&daemon, tenant, seven).unwrap(), [".", "..", disk_name.as_str()]);
    let padded = base32_id::Padded(disk_cell.id).to_string();
    assert_eq!(look(&daemon, tenant, seven, &padded), Err(Errno::ENOENT));
    let sqlite_name = base32_id::Short(sqlite_cell.id).to_string();
    assert_eq!(look(&daemon, tenant, seven, &sqlite_name), Err(Errno::ENOENT));
    for caller in [stranger, unknown] {
        assert_eq!(names(&daemon, caller, seven), Err(Errno::EACCES));
        assert_eq!(look(&daemon, caller, seven, &disk_name), Err(Errno::EACCES));
    }

    let cell_dir = look(&daemon, tenant, seven, &disk_name).unwrap();
    assert_eq!(names(&daemon, tenant, cell_dir).unwrap(), [".", "..", VOLUME, META]);
    let volume = look(&daemon, tenant, cell_dir, VOLUME).unwrap();
    let attr = getattr(&daemon, volume).unwrap();
    assert_eq!((attr.dir, attr.size, attr.perm, attr.uid), (false, 16 * MIB, 0o600, uid));
    assert_eq!(open(&daemon, stranger, volume, Access::Read), Err(Errno::EACCES));
    let meta_ino = look(&daemon, tenant, cell_dir, META).unwrap();
    assert_eq!(open(&daemon, tenant, meta_ino, Access::Write), Err(Errno::EACCES));
    let reading = open(&daemon, tenant, volume, Access::Read).unwrap();
    release(&daemon, reading);

    let ungranted_name = base32_id::Short(ungranted.id).to_string();
    assert_eq!(look(&daemon, tenant, nine, &ungranted_name), Err(Errno::EACCES));

    // A cell's directory misplaced under another tenant's is shown to no one there, as its
    // description names the tenant it is (review 634 #3999).
    let misplaced = new_cell(&daemon, 9, crate::embedded::Kind::Disk);
    let from = super::cell_dir(&daemon, misplaced).unwrap();
    let cells_root = from.parent().unwrap().parent().unwrap();
    let to = cells_root.join(base32_id::Padded(7).to_string()).join(from.file_name().unwrap());
    std::fs::rename(&from, &to).unwrap();
    let misplaced_name = base32_id::Short(misplaced.id).to_string();
    assert_eq!(names(&daemon, tenant, seven).unwrap(), [".", "..", disk_name.as_str()]);
    assert_eq!(look(&daemon, tenant, seven, &misplaced_name), Err(Errno::ENOENT));
}

/// The image of the cell directory at `path`, read by a host of its own, nothing of the daemon's
/// that wrote it: `len` bytes at `at`.
fn image(path: &Path, at: u64, len: usize) -> Vec<u8> {
    let reader = Daemon::new();
    let keeping = cladefs_core::host_cell::keeping_on(&reader.host).unwrap();
    let opening = cladefs_core::Opening::keeping_on(reader.host.clone(), keeping);
    reader.block_on(async {
        let open = Arc::new(OpenCell::open_with(path, opening).await.unwrap());
        let reading = Arc::clone(&open);
        let read = tokio::task::spawn_blocking(move || {
            let device = cladefs_fs::OpenCellDevice::new(reading, None).unwrap();
            let options =
                block_device::Options { max_extent_blocks: crate::disk_image::MAX_EXTENT_BLOCKS };
            let blocks =
                BlockDevice::open_read_only(storage_device::DeviceHolder::new(device), options)
                    .unwrap();
            let mut buf = vec![0; len];
            assert_eq!(blocks.read(at, &mut buf).unwrap(), len);
            buf
        })
        .await
        .unwrap();
        cladefs_core::open_cell::release(open).await;
        read
    })
}

/// What a file writes is its cell's image: where it never wrote, zeros, whatever was there before
/// discarded; past its end, nothing (`ENOSPC`); and `cell.json` says the mount writes it. The
/// drain commits what a file wrote and never synced, and lets the cell go, failing the file from
/// then on: a host of its own reads it back from the cell's directory.
#[test]
fn a_drain_keeps_what_files_wrote() {
    let dir = tempfile::tempdir().unwrap();
    shared_bucket(dir.path());
    let daemon = daemon(dir.path());
    let cell = new_cell(&daemon, 7, crate::embedded::Kind::Disk);
    let volume = file(&daemon, cell, VOLUME);
    let fh = open(&daemon, ROOT_CALLER, volume, Access::Write).unwrap();
    let (at, data) = (4 * MIB + 3, pattern(5, 300_001));
    assert_eq!(read(&daemon, fh, at, 4096).unwrap(), vec![0; 4096]);
    assert_eq!(write(&daemon, fh, at, &data, false).unwrap(), data.len() as u32);
    assert_eq!(write(&daemon, fh, 16 * MIB - 1, b"ab", false), Err(Errno::ENOSPC));
    assert_eq!(write(&daemon, fh, 16 * MIB, b"a", false), Err(Errno::ENOSPC));
    assert_eq!(read(&daemon, fh, 16 * MIB - 2, 4096).unwrap().len(), 2);
    // A hole punched in the middle: its whole blocks discarded, its ends zeroed.
    let (hole, hole_len) = (at + 10_000, 100_000);
    fallocate(&daemon, fh, hole, hole_len, PUNCH_HOLE | KEEP_SIZE).unwrap();
    assert_eq!(fallocate(&daemon, fh, 0, 4096, PUNCH_HOLE), Err(Errno::ENOTSUP));
    let mut expected = data.clone();
    expected[10_000..110_000].fill(0);
    assert_eq!(read(&daemon, fh, at, data.len() as u32).unwrap(), expected);

    let meta_fh = open(&daemon, ROOT_CALLER, file(&daemon, cell, META), Access::Read).unwrap();
    let meta: serde_json::Value =
        serde_json::from_slice(&read(&daemon, meta_fh, 0, 1 << 16).unwrap()).unwrap();
    release(&daemon, meta_fh);
    assert_eq!(meta["tenant"], "7");
    assert_eq!(meta["cell"], base32_id::Short(cell.id).to_string());
    assert_eq!(meta["kind"], "disk");
    assert_eq!(meta["capacity"], 16 * MIB);
    assert_eq!(meta["writer"], "this-mount");
    assert_eq!(meta["writable"], true);
    assert_eq!(meta["ephemeral"], false);
    assert_eq!(meta["placement_token"], 1);

    let path = cell_dir(&daemon, cell).unwrap();
    daemon.block_on(drain_daemon(&daemon, Duration::from_secs(30))).unwrap();
    assert_eq!(read(&daemon, fh, at, 4096), Err(Errno::EIO));
    assert_eq!(open(&daemon, ROOT_CALLER, volume, Access::Read), Err(Errno::EIO));
    release(&daemon, fh);
    assert!(image(&path, at, data.len()) == expected, "the drain kept what the file wrote");
}

/// What a file wrote is never dropped because a commit failed: `close(2)` says so (`EIO`), and
/// the last file's letting go keeps the image open, what it holds unwritten with it, for the next
/// file to read and commit. And nothing an image holds is read once its cell is halted: each
/// request is refused with its cell's errno, though the bytes are in memory still.
#[test]
fn failed_commits_keep_writes_and_halted_cells_serve_nothing() {
    let dir = tempfile::tempdir().unwrap();
    shared_bucket(dir.path());
    let daemon = daemon(dir.path());
    let cell = new_cell(&daemon, 7, crate::embedded::Kind::Disk);
    let volume = file(&daemon, cell, VOLUME);
    let data = pattern(9, 70_000);

    let fh = open(&daemon, ROOT_CALLER, volume, Access::Write).unwrap();
    assert_eq!(write(&daemon, fh, 8192, &data, false).unwrap(), data.len() as u32);
    fail::cfg("cladefsd::fuse_commit", "return").unwrap();
    assert_eq!(flush(&daemon, fh), Err(Errno::EIO));
    assert_eq!(fsync(&daemon, fh), Err(Errno::EIO));
    release(&daemon, fh);
    let kept = daemon.fuse.slot(cell).lock().unwrap().disk.clone();
    assert!(kept.is_some(), "the image is kept open, its commit having failed");
    fail::remove("cladefsd::fuse_commit");

    let fh = open(&daemon, ROOT_CALLER, volume, Access::Write).unwrap();
    assert_eq!(read(&daemon, fh, 8192, data.len() as u32).unwrap(), data);
    assert_eq!(flush(&daemon, fh), Ok(()));
    release(&daemon, fh);
    assert!(daemon.fuse.slot(cell).lock().unwrap().disk.is_none(), "committed, then let go of");
    let path = cell_dir(&daemon, cell).unwrap();
    assert!(image(&path, 8192, data.len()) == data, "what the file wrote was committed");

    let other = new_cell(&daemon, 7, crate::embedded::Kind::Disk);
    let fh = open(&daemon, ROOT_CALLER, file(&daemon, other, VOLUME), Access::Write).unwrap();
    assert_eq!(write(&daemon, fh, 0, b"in memory alone", false).unwrap(), 15);
    let halted = disk(&daemon, fh, Access::Write).unwrap();
    halted.embedded.open_cell().halt(|| "a test halts it".to_owned());
    assert_eq!(read(&daemon, fh, 0, 15), Err(Errno::EIO));
    assert_eq!(write(&daemon, fh, 0, b"x", false), Err(Errno::EIO));
    assert_eq!(fsync(&daemon, fh), Err(Errno::EIO));
    drop(halted);
    release(&daemon, fh);
    assert!(daemon.fuse.slot(other).lock().unwrap().disk.is_none(), "a halted cell is let go of");
}

/// A discard of whole blocks alone, which holds nothing in memory, is still a change `close(2)`
/// commits, whoever keeps the image open after (review 628 #3977); and a commit retires what it
/// took alone, so that a change made after one began is left for the next.
#[test]
fn a_discard_of_whole_blocks_is_committed_at_close() {
    let dir = tempfile::tempdir().unwrap();
    shared_bucket(dir.path());
    let daemon = daemon(dir.path());
    let cell = new_cell(&daemon, 7, crate::embedded::Kind::Disk);
    let volume = file(&daemon, cell, VOLUME);
    let writing = open(&daemon, ROOT_CALLER, volume, Access::Write).unwrap();
    let reading = open(&daemon, ROOT_CALLER, volume, Access::Read).unwrap();
    assert_eq!(write(&daemon, writing, 0, &pattern(3, 65_536), false).unwrap(), 65_536);
    fsync(&daemon, writing).unwrap();
    let disk = disk(&daemon, writing, Access::Write).unwrap();
    assert!(!disk.changes.dirty());

    fallocate(&daemon, writing, 0, 65_536, PUNCH_HOLE | KEEP_SIZE).unwrap();
    assert!(disk.changes.dirty(), "a discard of whole blocks is a change");
    assert_eq!(disk.changes.unflushed(), 0, "which holds nothing in memory");
    let taken = disk.changes.taken();
    assert_eq!(write(&daemon, writing, 1 << 20, b"after", false).unwrap(), 5);
    disk.changes.committed(taken);
    assert!(disk.changes.dirty(), "the write after the commit began is left for the next");
    flush(&daemon, writing).unwrap();
    assert!(!disk.changes.dirty(), "close committed the discard and the write");
    assert_eq!(read(&daemon, reading, 0, 4096).unwrap(), vec![0; 4096]);
    drop(disk);
    release(&daemon, writing);
    release(&daemon, reading);
}
