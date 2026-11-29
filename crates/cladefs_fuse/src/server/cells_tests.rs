// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Tests of a server of many cells (TASK-302): cells attached by name in its root, their nodes'
//! IDs apart, nothing made or moved in the root or between cells, and cells detached once the
//! kernel forgets their nodes, or at once by force; driven by requests as the kernel sends them.

use super::*;
use cladefs_fs::Storage;
use futures::executor::block_on;
use std::sync::mpsc;

const STORAGE_SIZE: u64 = 16 << 20;
const OWNER: Owner = Owner { uid: 1000, gid: 100 };

/// A server of many cells, none attached, and the names it tells the kernel to drop
/// (`INVAL_ENTRY`), as detaches do: not the nodes changes tell it of (`INVAL_INODE`, TASK-495),
/// which `tests/fuse.rs` checks.
fn cells() -> (Server, mpsc::Receiver<Vec<u8>>) {
    let (sent, notified) = mpsc::channel();
    let sent = Mutex::new(sent);
    let notify = move |message: &[u8]| {
        let (header, _) = OutHeader::read_from_prefix(message).unwrap();
        if header.error == notify::INVAL_ENTRY {
            sent.lock().unwrap().send(message.to_vec()).unwrap();
        }
        Ok(())
    };
    (Server::cells(OWNER, Box::new(notify)), notified)
}

/// A new filesystem, empty, in memory, and its root's object ID.
async fn filesystem() -> Result<Filesystem, Error> {
    Filesystem::format(Storage::memory(STORAGE_SIZE)).await
}

/// The object ID of a new filesystem's root, as every one has.
fn root_object() -> u64 {
    let fs = block_on(filesystem()).unwrap();
    let root = fs.root().inode().0;
    block_on(fs.close()).unwrap();
    root
}

/// A request of `opcode` of the node `nodeid`, whose body is `body`.
fn request(opcode: u32, nodeid: u64, body: &[u8]) -> Vec<u8> {
    let len = (size_of::<InHeader>() + body.len()) as u32;
    let header = InHeader {
        len,
        opcode,
        unique: 7,
        nodeid,
        uid: OWNER.uid,
        gid: OWNER.gid,
        pid: 1,
        padding: 0,
    };
    [header.as_bytes(), body].concat()
}

/// The reply `server` gives the request, failing with its errno if it failed.
fn send(server: &Server, request: &[u8]) -> std::result::Result<Vec<u8>, Errno> {
    let reply = block_on(server.handle(request)).unwrap().expect("a reply");
    let (header, payload) = OutHeader::read_from_prefix(&reply).unwrap();
    assert_eq!(header.len as usize, reply.len());
    match header.error {
        0 => Ok(payload.to_vec()),
        error => Err(Errno::from_raw(-error)),
    }
}

/// A name, NUL-terminated, as requests carry names.
fn named(name: &str) -> Vec<u8> {
    [name.as_bytes(), b"\0"].concat()
}

fn lookup(server: &Server, dir: u64, name: &str) -> std::result::Result<EntryOut, Errno> {
    let reply = send(server, &request(opcode::LOOKUP, dir, &named(name)))?;
    Ok(EntryOut::read_from_bytes(&reply).unwrap())
}

fn mkdir(server: &Server, dir: u64, name: &str) -> std::result::Result<EntryOut, Errno> {
    let body = [MkdirIn { mode: 0o755, umask: 0 }.as_bytes(), &named(name)].concat();
    let reply = send(server, &request(opcode::MKDIR, dir, &body))?;
    Ok(EntryOut::read_from_bytes(&reply).unwrap())
}

fn rename(server: &Server, (dir, name): (u64, &str), (to, new): (u64, &str)) -> Result<()> {
    let body = [RenameIn { newdir: to }.as_bytes(), &named(name), &named(new)].concat();
    send(server, &request(opcode::RENAME, dir, &body)).map(drop)
}

fn getattr(server: &Server, nodeid: u64) -> std::result::Result<AttrOut, Errno> {
    let reply = send(server, &request(opcode::GETATTR, nodeid, &[]))?;
    Ok(AttrOut::read_from_bytes(&reply).unwrap())
}

fn forget(server: &Server, nodeid: u64, nlookup: u64) {
    let forgot =
        block_on(server.handle(&request(opcode::FORGET, nodeid, ForgetIn { nlookup }.as_bytes())));
    assert_eq!(forgot.unwrap(), None);
}

/// The names the directory `dir` lists, `.` and `..` first, and their inode numbers.
fn readdir(server: &Server, dir: u64) -> Vec<(String, u64)> {
    let opened = send(server, &request(opcode::OPENDIR, dir, &[])).unwrap();
    let OpenOut { fh, .. } = OpenOut::read_from_bytes(&opened).unwrap();
    let read = ReadIn { fh, offset: 0, size: 4096, ..Default::default() };
    let reply = send(server, &request(opcode::READDIR, dir, read.as_bytes())).unwrap();
    let release = ReleaseIn { fh, ..Default::default() };
    send(server, &request(opcode::RELEASEDIR, dir, release.as_bytes())).unwrap();
    let mut listed = Vec::new();
    let mut rest = &reply[..];
    while !rest.is_empty() {
        let (dirent, after) = Dirent::read_from_prefix(rest).unwrap();
        let name = String::from_utf8(after[..dirent.namelen as usize].to_vec()).unwrap();
        listed.push((name, dirent.ino));
        rest = &rest[(size_of::<Dirent>() + dirent.namelen as usize).next_multiple_of(8)..];
    }
    listed
}

/// The node ID of the object `object` of the cell in `slot`.
fn id(slot: u64, object: u64) -> u64 {
    slot << SLOT_SHIFT | object
}

/// Cells attached are their names in the root, which lists them; their nodes' IDs, and inode
/// numbers, are their slots' and their object IDs, apart though the cells number objects alike;
/// a name attached at nowhere is absent for no time; and the root is the server's, `OWNER`'s,
/// 0755, nothing made in it nor moved in or out of it, or between cells.
#[test]
fn cells_attached_are_in_the_root_and_their_nodes_are_apart() {
    let (server, notified) = cells();
    let root = root_object();
    block_on(server.attach("a", filesystem())).unwrap();
    block_on(server.attach("b", filesystem())).unwrap();
    assert_eq!(
        server.attached(),
        [
            Attached { name: "a".into(), detaching: false },
            Attached { name: "b".into(), detaching: false }
        ]
    );

    let a = lookup(&server, ROOT_ID, "a").unwrap();
    let b = lookup(&server, ROOT_ID, "b").unwrap();
    assert_eq!(
        (a.nodeid, a.attr.ino, b.nodeid, b.attr.ino),
        (id(1, root), id(1, root), id(2, root), id(2, root))
    );
    let (x_in_a, x_in_b) =
        (mkdir(&server, a.nodeid, "x").unwrap(), mkdir(&server, b.nodeid, "x").unwrap());
    let object = x_in_a.nodeid & ((1 << SLOT_SHIFT) - 1);
    assert_eq!((x_in_a.nodeid, x_in_b.nodeid), (id(1, object), id(2, object)));
    assert_eq!(x_in_b.attr.ino, x_in_b.nodeid);

    let absent = lookup(&server, ROOT_ID, "c").unwrap();
    assert_eq!((absent.nodeid, absent.entry_valid), (0, 0));
    let in_a = lookup(&server, a.nodeid, "absent").unwrap();
    assert_eq!((in_a.nodeid, in_a.entry_valid), (0, TIMEOUT_SECS));

    assert_eq!(
        readdir(&server, ROOT_ID),
        [
            (".".into(), ROOT_ID),
            ("..".into(), ROOT_ID),
            ("a".into(), id(1, root)),
            ("b".into(), id(2, root))
        ]
    );
    assert_eq!(
        readdir(&server, a.nodeid),
        [(".".into(), id(1, root)), ("..".into(), ROOT_ID), ("x".into(), x_in_a.nodeid)]
    );
    let attr = getattr(&server, ROOT_ID).unwrap().attr;
    assert_eq!(
        (attr.ino, attr.mode, attr.uid, attr.gid),
        (ROOT_ID, FileType::Directory.mode_bits() | 0o755, OWNER.uid, OWNER.gid)
    );

    assert_eq!(mkdir(&server, ROOT_ID, "c").unwrap_err(), Errno::EPERM);
    assert_eq!(rename(&server, (a.nodeid, "x"), (b.nodeid, "y")), Err(Errno::EXDEV));
    assert_eq!(rename(&server, (a.nodeid, "x"), (ROOT_ID, "y")), Err(Errno::EXDEV));
    assert_eq!(rename(&server, (ROOT_ID, "a"), (ROOT_ID, "c")), Err(Errno::EPERM));
    let unlinked = send(&server, &request(opcode::RMDIR, ROOT_ID, &named("a")));
    assert_eq!(unlinked, Err(Errno::EPERM));

    // Each cell's usage is its own; the root holds nothing.
    let statfs = |nodeid| {
        let reply = send(&server, &request(opcode::STATFS, nodeid, &[])).unwrap();
        Kstatfs::read_from_bytes(&reply).unwrap()
    };
    assert_eq!(statfs(a.nodeid).blocks * statfs(a.nodeid).bsize as u64, STORAGE_SIZE);
    assert_eq!((statfs(ROOT_ID).blocks, statfs(ROOT_ID).namelen), (0, 255));

    block_on(server.unmount()).unwrap();
    assert!(notified.try_recv().is_err(), "nothing was detached");
}

/// A cell detached goes from the root at once, the kernel told to drop every name it was given a
/// node of the cell under, as they are after renames and removals, so that it forgets them, those
/// in use once let go of; names it is given meanwhile are given for no time. The cell is unmounted
/// once the kernel forgets the last of its nodes, and the detach returns then; its slot, and its
/// name, are free again after. The other cell is untouched.
#[test]
fn a_cell_detached_is_unmounted_once_the_kernel_forgets_its_nodes() {
    let (server, notified) = cells();
    block_on(server.attach("a", filesystem())).unwrap();
    block_on(server.attach("b", filesystem())).unwrap();
    let a = lookup(&server, ROOT_ID, "a").unwrap();
    let x = mkdir(&server, a.nodeid, "x").unwrap();
    let y = mkdir(&server, x.nodeid, "y").unwrap();
    rename(&server, (x.nodeid, "y"), (a.nodeid, "moved")).unwrap();
    let gone = mkdir(&server, a.nodeid, "gone").unwrap();
    send(&server, &request(opcode::RMDIR, a.nodeid, &named("gone"))).unwrap();
    let b = lookup(&server, ROOT_ID, "b").unwrap();
    let in_b = mkdir(&server, b.nodeid, "x").unwrap();

    std::thread::scope(|scope| {
        let detached = scope.spawn(|| block_on(server.detach("a", false)));
        // The kernel is told before the detach waits for it: each name once, as it is now.
        let mut told: Vec<Vec<u8>> = (0..3).map(|_| notified.recv().unwrap()).collect();
        told.sort();
        let mut names = vec![
            inval_entry(ROOT_ID, b"a"),
            inval_entry(a.nodeid, b"x"),
            inval_entry(a.nodeid, b"moved"),
        ];
        names.sort();
        assert_eq!(told, names);
        assert_eq!(
            server.attached(),
            [
                Attached { name: "a".into(), detaching: true },
                Attached { name: "b".into(), detaching: false }
            ]
        );
        assert_eq!(lookup(&server, ROOT_ID, "a").unwrap().nodeid, 0);
        assert_eq!(
            block_on(server.attach("a", filesystem())).unwrap_err().errno(),
            Some(Errno::EBUSY)
        );
        // The nodes the kernel holds are served until it forgets them, and what it finds through
        // them is given for no time; the other cell's, as long as it likes.
        assert_eq!(getattr(&server, x.nodeid).unwrap().attr.ino, x.nodeid);
        let found = lookup(&server, a.nodeid, "moved").unwrap();
        assert_eq!((found.nodeid, found.entry_valid), (y.nodeid, 0));
        assert_eq!(lookup(&server, b.nodeid, "x").unwrap().entry_valid, TIMEOUT_SECS);
        for (nodeid, lookups) in [(gone.nodeid, 1), (y.nodeid, 2), (x.nodeid, 1)] {
            forget(&server, nodeid, lookups);
        }
        assert!(!detached.is_finished());
        forget(&server, a.nodeid, 1);
        detached.join().unwrap().unwrap();
    });
    assert!(notified.try_recv().is_err(), "told more");

    assert_eq!(server.attached(), [Attached { name: "b".into(), detaching: false }]);
    assert_eq!(getattr(&server, in_b.nodeid).unwrap().attr.ino, in_b.nodeid);
    // Slot 1 and the name are free again, its names given for as long as the kernel likes.
    block_on(server.attach("a", filesystem())).unwrap();
    let again = lookup(&server, ROOT_ID, "a").unwrap();
    assert_eq!(again.nodeid >> SLOT_SHIFT, 1);
    assert_eq!(mkdir(&server, again.nodeid, "x").unwrap().entry_valid, TIMEOUT_SECS);
    block_on(server.unmount()).unwrap();
}

/// A cell detached by force is unmounted at once: the nodes the kernel holds of it fail with
/// `ENOTCONN`, and its slot is used again only once the kernel has forgotten them.
#[test]
fn a_cell_detached_by_force_is_unmounted_at_once() {
    let (server, notified) = cells();
    block_on(server.attach("a", filesystem())).unwrap();
    let a = lookup(&server, ROOT_ID, "a").unwrap();
    let x = mkdir(&server, a.nodeid, "x").unwrap();

    block_on(server.detach("a", true)).unwrap();
    let mut told: Vec<Vec<u8>> = notified.try_iter().collect();
    told.sort();
    let mut names = vec![inval_entry(ROOT_ID, b"a"), inval_entry(a.nodeid, b"x")];
    names.sort();
    assert_eq!(told, names);
    assert_eq!(server.attached(), []);
    assert_eq!(getattr(&server, x.nodeid).unwrap_err(), Errno::ENOTCONN);
    let statfs = send(&server, &request(opcode::STATFS, x.nodeid, &[]));
    assert_eq!(statfs, Err(Errno::ENOTCONN));

    // Slot 1 is still the kernel's.
    block_on(server.attach("b", filesystem())).unwrap();
    assert_eq!(lookup(&server, ROOT_ID, "b").unwrap().nodeid >> SLOT_SHIFT, 2);
    forget(&server, x.nodeid, 1);
    forget(&server, a.nodeid, 1);
    block_on(server.attach("c", filesystem())).unwrap();
    assert_eq!(lookup(&server, ROOT_ID, "c").unwrap().nodeid >> SLOT_SHIFT, 1);
    block_on(server.unmount()).unwrap();
}

/// What attaching and detaching refuse: a name taken, a path of a name no directory holds, a
/// name not attached; a cell that fails to open leaves its name free; a server of one
/// filesystem attaches none; and once the kernel destroys the mount, none is attached.
#[test]
fn attaching_and_detaching_refuse_what_they_cant_do() {
    let (server, _notified) = cells();
    let errno = |attached: Result<(), Error>| attached.unwrap_err().errno();
    block_on(server.attach("a", filesystem())).unwrap();
    assert_eq!(errno(block_on(server.attach("a", filesystem()))), Some(Errno::EEXIST));
    for name in ["", ".", "..", "b/", "/b", "b/../c"] {
        assert_eq!(
            errno(block_on(server.attach(name, filesystem()))),
            Some(Errno::EINVAL),
            "{name:?}"
        );
    }
    let failing = async { Err(Error::from(Errno::ESTALE)) };
    assert_eq!(errno(block_on(server.attach("b", failing))), Some(Errno::ESTALE));
    assert_eq!(server.attached(), [Attached { name: "a".into(), detaching: false }]);
    block_on(server.attach("b", filesystem())).unwrap();
    assert_eq!(errno(block_on(server.detach("c", false))), Some(Errno::ENOENT));

    let destroy = block_on(server.handle(&request(opcode::DESTROY, 0, &[])));
    assert_eq!(destroy.unwrap(), None);
    assert_eq!(errno(block_on(server.attach("c", filesystem()))), Some(Errno::ENOTCONN));
    // The cells are unmounted.
    assert_eq!(lookup(&server, ROOT_ID, "a").unwrap_err(), Errno::ENOTCONN);

    let one = Server::new(block_on(filesystem()).unwrap(), Box::new(|_| Ok(())));
    assert_eq!(errno(block_on(one.attach("a", filesystem()))), Some(Errno::ENOTSUP));
    assert_eq!(errno(block_on(one.detach("a", false))), Some(Errno::ENOTSUP));
    block_on(one.into_filesystem().close()).unwrap();
}

/// Attaching and detaching are futures a runtime may move between threads, as the control API's
/// tasks are, on Linux alone (`fuse::control`): so checked on every host.
#[test]
fn attaching_and_detaching_are_send() {
    fn send<T: Send>(_: T) {}
    let (server, _notified) = cells();
    send(server.attach("a", filesystem()));
    send(server.detach("a", false));
}

/// cladefs: cells attached at paths are under directories of the server's own, one a name a path
/// goes through, made as the first cell under it is attached and gone with the last: as a host's
/// mount shows cells at `TENANT/CELL` (TASK-364). Those directories are the
/// server's, `OWNER`'s, 0755, given for no time, nothing made in them nor moved in or out of them;
/// each cell's root's parent is the directory it is in. A path through a cell's root, or ending
/// at a directory of the server's, or another cell's, is refused; one with an empty name too.
#[test]
fn cells_attached_at_paths_are_under_directories_of_the_servers() {
    let (server, _notified) = cells();
    let root = root_object();
    block_on(server.attach("t/c/root", filesystem())).unwrap();
    block_on(server.attach("t/c/data", filesystem())).unwrap();
    block_on(server.attach("u/d/root", filesystem())).unwrap();
    let names = |attached: Vec<Attached>| -> Vec<String> {
        attached.into_iter().map(|attached| attached.name).collect()
    };
    assert_eq!(names(server.attached()), ["t/c/root", "t/c/data", "u/d/root"]);

    let t = lookup(&server, ROOT_ID, "t").unwrap();
    assert_eq!((t.nodeid >> SLOT_SHIFT, t.entry_valid, t.attr.ino), (0, 0, t.nodeid));
    let c = lookup(&server, t.nodeid, "c").unwrap();
    let u = lookup(&server, ROOT_ID, "u").unwrap();
    assert!([t.nodeid, c.nodeid, u.nodeid].iter().all(|&id| id != ROOT_ID) && t.nodeid != c.nodeid);
    let attr = getattr(&server, c.nodeid).unwrap().attr;
    assert_eq!(
        (attr.ino, attr.mode, attr.uid, attr.gid),
        (c.nodeid, FileType::Directory.mode_bits() | 0o755, OWNER.uid, OWNER.gid)
    );
    let (data, cell_root) =
        (lookup(&server, c.nodeid, "data").unwrap(), lookup(&server, c.nodeid, "root").unwrap());
    assert_eq!((cell_root.nodeid, data.nodeid), (id(1, root), id(2, root)));
    assert_eq!(
        readdir(&server, ROOT_ID),
        [
            (".".into(), ROOT_ID),
            ("..".into(), ROOT_ID),
            ("t".into(), t.nodeid),
            ("u".into(), u.nodeid)
        ]
    );
    assert_eq!(
        readdir(&server, c.nodeid),
        [
            (".".into(), c.nodeid),
            ("..".into(), t.nodeid),
            ("data".into(), id(2, root)),
            ("root".into(), id(1, root))
        ]
    );
    // A cell's root is in its cell's directory.
    let listed = readdir(&server, cell_root.nodeid);
    assert_eq!(listed[..2], [(".".into(), id(1, root)), ("..".into(), c.nodeid)]);

    for (dir, name) in [(ROOT_ID, "x"), (t.nodeid, "x"), (c.nodeid, "x")] {
        assert_eq!(mkdir(&server, dir, name).unwrap_err(), Errno::EPERM);
    }
    assert_eq!(rename(&server, (c.nodeid, "root"), (c.nodeid, "other")), Err(Errno::EPERM));
    assert_eq!(rename(&server, (t.nodeid, "c"), (u.nodeid, "c")), Err(Errno::EPERM));
    let x = mkdir(&server, cell_root.nodeid, "x").unwrap();
    assert_eq!(rename(&server, (cell_root.nodeid, "x"), (data.nodeid, "x")), Err(Errno::EXDEV));
    assert_eq!(rename(&server, (cell_root.nodeid, "x"), (c.nodeid, "x")), Err(Errno::EXDEV));

    for (taken, refused) in [
        ("t/c/root/deeper", Errno::EEXIST),
        ("t/c", Errno::EEXIST),
        ("t/c/root", Errno::EEXIST),
        ("t//root", Errno::EINVAL),
        ("t/c/", Errno::EINVAL),
    ] {
        let attached = block_on(server.attach(taken, filesystem()));
        assert_eq!(attached.map_err(|err| err.errno()), Err(Some(refused)), "{taken}");
    }
    assert_eq!(names(server.attached()), ["t/c/root", "t/c/data", "u/d/root"]);

    // The last cell under a directory gone, it goes, and its parents with it; the others stay.
    forget(&server, x.nodeid, 1);
    forget(&server, cell_root.nodeid, 1);
    block_on(server.detach("t/c/root", false)).unwrap();
    assert_eq!(listed_names(&readdir(&server, c.nodeid)), [".", "..", "data"]);
    forget(&server, data.nodeid, 1);
    block_on(server.detach("t/c/data", false)).unwrap();
    assert_eq!(listed_names(&readdir(&server, ROOT_ID)), [".", "..", "u"]);
    assert_eq!(getattr(&server, c.nodeid).unwrap_err(), Errno::ESTALE);
    assert_eq!(getattr(&server, t.nodeid).unwrap_err(), Errno::ESTALE);
    assert_eq!(lookup(&server, ROOT_ID, "t").unwrap().nodeid, 0);
    // Attached again under it, a directory of a node ID of its own, never one before.
    block_on(server.attach("t/c/root", filesystem())).unwrap();
    let again = lookup(&server, ROOT_ID, "t").unwrap();
    assert!(again.nodeid != t.nodeid && again.nodeid != c.nodeid && again.nodeid != u.nodeid);
    block_on(server.unmount()).unwrap();

    fn listed_names(listed: &[(String, u64)]) -> Vec<&str> {
        listed.iter().map(|(name, _)| name.as_str()).collect()
    }
}

/// TASK-562 (board 2520): `forget_cells` halts matching FUSE slots immediately, emits
/// `INVAL_INODE` (`off=0, len=0` to drop kernel page cache) for every looked-up node in the slot
/// plus `INVAL_ENTRY` for the slot root, and refuses subsequent FUSE operations with `EACCES`.
#[test]
fn forget_cells_halts_fuse_slot_and_invalidates_kernel_page_cache() {
    let dir = tempfile::tempdir().unwrap();
    let image = dir.path().join("cell");
    let storage = block_on(Storage::create(&image, STORAGE_SIZE)).unwrap();
    let cell = storage.cell().expect("image storage exposes its CellId");
    let fs = block_on(Filesystem::format(storage)).unwrap();
    let (file, _) = block_on(fs.root().create(b"secret", 0o644, OWNER)).unwrap();
    block_on(file.write(0, b"classified")).unwrap();
    block_on(file.fsync()).unwrap();

    let (sent, notified) = mpsc::channel();
    let sent = Mutex::new(sent);
    let server = Server::cells(
        OWNER,
        Box::new(move |message: &[u8]| {
            sent.lock().unwrap().send(message.to_vec()).unwrap();
            Ok(())
        }),
    );
    block_on(server.attach("t/cell", std::future::ready(Ok(fs)))).unwrap();
    let t = lookup(&server, ROOT_ID, "t").unwrap();
    let root = lookup(&server, t.nodeid, "cell").unwrap();
    let secret = lookup(&server, root.nodeid, "secret").unwrap();
    assert!(getattr(&server, secret.nodeid).is_ok());

    // Drain any notifications sent during setup.
    while notified.try_recv().is_ok() {}

    // Forget the cell: the slot must halt and send page-cache + dentry invalidations.
    super::forget_cells(&|c| c == cell);

    let mut page_invals = Vec::new();
    let mut entry_invals = 0usize;
    while let Ok(message) = notified.try_recv() {
        let (header, rest) = OutHeader::read_from_prefix(&message).unwrap();
        match header.error {
            notify::INVAL_INODE => {
                let (inval, _) = NotifyInvalInodeOut::read_from_prefix(rest).unwrap();
                if inval.off == 0 && inval.len == 0 {
                    page_invals.push(inval.ino);
                }
            }
            notify::INVAL_ENTRY => entry_invals += 1,
            _ => {}
        }
    }
    assert!(
        page_invals.contains(&secret.nodeid) && page_invals.contains(&root.nodeid),
        "expected INVAL_INODE(off=0,len=0) for root {} and secret {}, got {page_invals:?}",
        root.nodeid,
        secret.nodeid
    );
    assert!(entry_invals >= 1, "expected INVAL_ENTRY for halted cell root");

    // Subsequent FUSE ops on the halted slot return EACCES.
    assert_eq!(getattr(&server, secret.nodeid).unwrap_err(), Errno::EACCES);
    assert_eq!(lookup(&server, root.nodeid, "secret").unwrap_err(), Errno::EACCES);
    assert_eq!(lookup(&server, t.nodeid, "cell").unwrap_err(), Errno::EACCES);

    block_on(server.unmount()).unwrap();
}

/// A cell shredded (`forget_cells`: its slot halted, EACCES on every request) while a host process
/// holds one of its directories open lists that directory still: `Server::readdir` takes the
/// handle from `dirs` and serves it, checking no halt, and `READDIRPLUS`'s `lookup_in` and `entry`
/// neither, putting the cell's children back in `looked` and the kernel's dcache for a day.
#[test]
fn directories_open_as_their_cell_is_forgotten_list_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let storage = block_on(Storage::create(&dir.path().join("cell"), STORAGE_SIZE)).unwrap();
    let cell = storage.cell().expect("image storage exposes its CellId");
    let fs = block_on(Filesystem::format(storage)).unwrap();
    block_on(fs.root().create(b"secret", 0o644, OWNER)).unwrap();
    let server = Server::cells(OWNER, Box::new(|_| Ok(())));
    block_on(server.attach("t/cell", std::future::ready(Ok(fs)))).unwrap();
    let t = lookup(&server, ROOT_ID, "t").unwrap();
    let root = lookup(&server, t.nodeid, "cell").unwrap();
    let opened = send(&server, &request(opcode::OPENDIR, root.nodeid, &[])).unwrap();
    let OpenOut { fh, .. } = OpenOut::read_from_bytes(&opened).unwrap();
    super::forget_cells(&|c| c == cell);
    let read = ReadIn { fh, offset: 0, size: 4096, ..Default::default() };
    let listed = send(&server, &request(opcode::READDIR, root.nodeid, read.as_bytes()));
    let listed_plus = send(&server, &request(opcode::READDIRPLUS, root.nodeid, read.as_bytes()));
    let named = |listing: std::result::Result<Vec<u8>, Errno>| {
        listing.map(|bytes| bytes.windows(6).any(|name| name == b"secret"))
    };
    assert_eq!(
        (named(listed), named(listed_plus)),
        (Err(Errno::EACCES), Err(Errno::EACCES)),
        "a shredded cell's directory listed (Ok(true): its child's name in the listing)"
    );
    block_on(server.unmount()).unwrap();
}

/// An OPENDIR whose reply never reached the kernel (its process killed first: `/dev/fuse`'s write
/// fails ENOENT, and `answer_async` calls `undelivered`) leaves no handle open: the kernel, never
/// told the handle, sends no RELEASEDIR for it. `undelivered` has no OPENDIR arm, so the handle,
/// its `Node` hold and its cursor's buffered entries stay in `dirs` for the mount's life, the
/// directory pinned (an rmdir'd one never freed) through every detach.
#[test]
fn opendirs_undelivered_leave_no_handle_open() {
    let server = Server::cells(OWNER, Box::new(|_| Ok(())));
    block_on(server.attach("t/cell", filesystem())).unwrap();
    let t = lookup(&server, ROOT_ID, "t").unwrap();
    let root = lookup(&server, t.nodeid, "cell").unwrap();
    let open_req = request(opcode::OPENDIR, root.nodeid, &[]);
    let open_reply = block_on(server.handle(&open_req)).unwrap().unwrap();
    server.undelivered(&open_req, &open_reply);
    let open = server.dirs.lock().unwrap().open.len();
    assert_eq!(open, 0, "an OPENDIR undelivered left its handle open");
    block_on(server.unmount()).unwrap();
}

/// An interrupted FUSE reply (where `/dev/fuse` returns `ENOENT` on `write`) never reaches the
/// kernel, so the kernel never sends `FORGET` for the lookups the reply recorded. `undelivered`
/// must release both single-entry (`LOOKUP`, `CREATE`, ...) and multi-entry (`READDIRPLUS`)
/// lookups so a clean `detach(..., false)` completes instead of hanging forever.
#[test]
fn undelivered_replies_release_lookups_so_detach_completes() {
    let server = Server::cells(OWNER, Box::new(|_| Ok(())));
    let fs = block_on(filesystem()).unwrap();
    block_on(fs.root().create(b"a", 0o644, OWNER)).unwrap();
    block_on(fs.root().create(b"b", 0o644, OWNER)).unwrap();
    block_on(server.attach("t/cell", std::future::ready(Ok(fs)))).unwrap();

    let t = lookup(&server, ROOT_ID, "t").unwrap();
    let root = lookup(&server, t.nodeid, "cell").unwrap();

    // Simulate an interrupted LOOKUP reply for "a".
    let lookup_req = request(opcode::LOOKUP, root.nodeid, b"a\0");
    let lookup_reply = block_on(server.handle(&lookup_req)).unwrap().unwrap();
    server.undelivered(&lookup_req, &lookup_reply);

    // Simulate an interrupted READDIRPLUS reply on the cell root (returns ".", "..", "a", "b").
    let open_req = request(opcode::OPENDIR, root.nodeid, &[]);
    let open_reply = block_on(server.handle(&open_req)).unwrap().unwrap();
    let (_, open_body) = OutHeader::read_from_prefix(&open_reply).unwrap();
    let (open_out, _) = OpenOut::read_from_prefix(open_body).unwrap();
    let read_in = ReadIn { fh: open_out.fh, offset: 0, size: 4096, ..Default::default() };
    let rdp_req = request(opcode::READDIRPLUS, root.nodeid, read_in.as_bytes());
    let rdp_reply = block_on(server.handle(&rdp_req)).unwrap().unwrap();
    server.undelivered(&rdp_req, &rdp_reply);

    let rel_in = ReleaseIn { fh: open_out.fh, ..Default::default() };
    let _ = block_on(server.handle(&request(opcode::RELEASEDIR, root.nodeid, rel_in.as_bytes())))
        .unwrap();

    // Only the delivered root lookup remains; once forgotten, non-forced detach must finish cleanly.
    forget(&server, root.nodeid, 1);
    block_on(server.detach("t/cell", false)).unwrap();
    block_on(server.unmount()).unwrap();
}

/// Board 14738: a RELEASEDIR is admitted under no tenant's bound, as it waits on no cell: one
/// refused `EAGAIN` by a congested tenant's full admission would leak its handle for good, as the
/// kernel never sends it again.
#[test]
fn releasedirs_wait_in_no_tenants_admission() {
    let server = Server::cells(OWNER, Box::new(|_| Ok(())));
    block_on(server.attach("t/cell", filesystem())).unwrap();
    let t = lookup(&server, ROOT_ID, "t").unwrap();
    let root = lookup(&server, t.nodeid, "cell").unwrap();
    let opened = send(&server, &request(opcode::OPENDIR, root.nodeid, &[])).unwrap();
    let OpenOut { fh, .. } = OpenOut::read_from_bytes(&opened).unwrap();
    let release = ReleaseIn { fh, ..Default::default() };
    let releasing = request(opcode::RELEASEDIR, root.nodeid, release.as_bytes());
    let listing =
        request(opcode::READDIR, root.nodeid, ReadIn { fh, ..Default::default() }.as_bytes());
    assert_eq!(
        (server.tenant_of(&releasing), server.tenant_of(&listing)),
        (None, Some(std::sync::Arc::from("t")))
    );
    send(&server, &releasing).unwrap();
    assert_eq!(server.dirs.lock().unwrap().open.len(), 0);
    forget(&server, root.nodeid, 1);
    block_on(server.unmount()).unwrap();
}

/// board 14794: a cell forgotten (`forget_cells`, as `ShredCell` and `ForgetTenantKeys` call
/// it) while it is being attached, after its slot is reserved and before its opening returns, is
/// halted as one attached: its slot's cell is unknown (`Slot::cell` is set only by
/// `Reserved::attach`), so `forget_cells` passes it by, and the attach then serves it.
#[test]
fn a_cell_forgotten_while_it_is_attached_is_halted() {
    let dir = tempfile::tempdir().unwrap();
    let storage = block_on(Storage::create(&dir.path().join("cell"), STORAGE_SIZE)).unwrap();
    let cell = storage.cell().expect("image storage exposes its CellId");
    let fs = block_on(Filesystem::format(storage)).unwrap();
    block_on(fs.root().create(b"secret", 0o644, OWNER)).unwrap();
    let server = Server::cells(OWNER, Box::new(|_| Ok(())));
    let opening = async {
        super::forget_cells(&|c| c == cell);
        Ok(fs)
    };
    block_on(server.attach("t/cell", opening)).unwrap();
    let t = lookup(&server, ROOT_ID, "t").unwrap();
    assert_eq!(lookup(&server, t.nodeid, "cell").unwrap_err(), Errno::EACCES);
    assert!(!super::live_cells().contains(&cell), "a forgotten cell is live");
    block_on(server.unmount()).unwrap();
}

/// Board 14794, as `cladefs_core::bucket`'s forgets tell it, their scopes owned (`forget_scope`): a
/// cell attached as it is forgotten is halted, and one attached as another cell is forgotten is
/// served (the verifying review, hotbed review 212).
#[test]
fn cells_attached_as_cells_are_forgotten_are_halted_if_forgotten_alone() {
    let dir = tempfile::tempdir().unwrap();
    let server = Server::cells(OWNER, Box::new(|_| Ok(())));
    for (name, forgotten) in [("mine", true), ("other", false)] {
        let storage = block_on(Storage::create(&dir.path().join(name), STORAGE_SIZE)).unwrap();
        let cell = storage.cell().expect("image storage exposes its CellId");
        let fs = block_on(Filesystem::format(storage)).unwrap();
        let scope = match forgotten {
            true => cell,
            false => cladefs_core::CellId { tenant: cell.tenant, id: cell.id + 1 },
        };
        let opening = async {
            super::forget_scope(std::sync::Arc::new(move |c| c == scope));
            Ok(fs)
        };
        block_on(server.attach(&format!("t/{name}"), opening)).unwrap();
        let t = lookup(&server, ROOT_ID, "t").unwrap();
        let looked = lookup(&server, t.nodeid, name).map(drop);
        let expected = if forgotten { Err(Errno::EACCES) } else { Ok(()) };
        assert_eq!((name, looked), (name, expected));
    }
    block_on(server.unmount()).unwrap();
}

/// Reproducer: `Server::detach(name, force = true)` removes `slot` from `nodes.halted` and
/// `self.cells`, while leaving open directory handles (`self.dirs.open`) with populated
/// `DirCursor.buffered` entries alive. After shredding a cell (`forget_cells`) and force-detaching
/// it, subsequent `READDIR` on the open directory handle bypasses the halt check and leaks the
/// shredded cell's buffered filenames and inodes; furthermore, once `nodes.looked` for that slot
/// are forgotten, `Server::reserve` reuses the same slot for a different tenant while the old
/// `OpenDir` handle still points at that slot.
#[test]
#[ignore = "board 15090: force-detaching a shredded cell un-halts open directory handles and leaks buffered entries"]
fn force_detach_after_shred_does_not_leak_buffered_entries_or_reuse_slot() {
    let dir = tempfile::tempdir().unwrap();
    let storage = block_on(Storage::create(&dir.path().join("cell"), STORAGE_SIZE)).unwrap();
    let cell = storage.cell().expect("image storage exposes its CellId");
    let fs = block_on(Filesystem::format(storage)).unwrap();
    for name in ["alpha", "secret_one", "secret_two", "secret_three"] {
        block_on(fs.root().create(name.as_bytes(), 0o644, OWNER)).unwrap();
    }
    let server = Server::cells(OWNER, Box::new(|_| Ok(())));
    block_on(server.attach("tenant-a/cell", std::future::ready(Ok(fs)))).unwrap();
    let tenant_a = lookup(&server, ROOT_ID, "tenant-a").unwrap();
    let root = lookup(&server, tenant_a.nodeid, "cell").unwrap();

    // Open the directory and perform a small READDIR so `.`, `..`, and `alpha` are returned while
    // `secret_one`, `secret_two`, `secret_three` remain buffered inside `DirCursor.buffered`.
    let opened = send(&server, &request(opcode::OPENDIR, root.nodeid, &[])).unwrap();
    let OpenOut { fh, .. } = OpenOut::read_from_bytes(&opened).unwrap();
    // Size for `.` (32) + `..` (32) + `alpha` (32) = 96 bytes; leaves `secret_*` in `buffered`.
    let first = send(
        &server,
        &request(
            opcode::READDIR,
            root.nodeid,
            ReadIn { fh, offset: 0, size: 96, ..Default::default() }.as_bytes(),
        ),
    )
    .unwrap();
    assert!(first.windows(5).any(|w| w == b"alpha"), "expected first entry in initial page");
    assert!(
        !first.windows(10).any(|w| w == b"secret_one"),
        "expected secret_one to remain buffered for the next READDIR"
    );

    // Shred the cell: READDIR on the open handle is refused with EACCES.
    super::forget_cells(&|c| c == cell);
    let after_shred = send(
        &server,
        &request(
            opcode::READDIR,
            root.nodeid,
            ReadIn { fh, offset: 3, size: 4096, ..Default::default() }.as_bytes(),
        ),
    );
    assert_eq!(after_shred.unwrap_err(), Errno::EACCES);

    // Force-detach the shredded cell. `detach(force = true)` clears `nodes.halted.remove(&slot)`
    // without closing or invalidating `self.dirs.open`, so the next READDIR serves the shredded
    // cell's buffered filenames!
    block_on(server.detach("tenant-a/cell", true)).unwrap();
    let after_detach = send(
        &server,
        &request(
            opcode::READDIR,
            root.nodeid,
            ReadIn { fh, offset: 3, size: 4096, ..Default::default() }.as_bytes(),
        ),
    );
    let leaked_secret =
        after_detach.as_ref().is_ok_and(|bytes| bytes.windows(10).any(|w| w == b"secret_one"));
    assert!(
        after_detach.is_err(),
        "force-detaching shredded cell un-halted open dir handle and leaked buffered entries \
         (leaked_secret={leaked_secret}, len={})",
        after_detach.as_ref().map_or(0, Vec::len)
    );
    block_on(server.unmount()).unwrap();
}

/// Board 15165: an in-flight entry-producing handler (here `MKDIR`, and likewise `LOOKUP`,
/// `CREATE`, `MKNOD`, `SYMLINK`, `LINK`, `READDIRPLUS`) that already finished its Fxfs operation
/// before `Server::detach(..., false)` and `Server::attach` reused the slot still calls
/// `Server::entry(slot, ...)` without checking slot incarnation/attachment identity, inserting the
/// detached tenant's unmounted `Node` into `nodes.looked` under the reused slot and bricking the
/// new tenant's freshly created node with `ENOTCONN`.
#[test]
#[ignore = "board 15165: in-flight handler after detach+reattach poisons reused slot and bricks new tenant node"]
fn in_flight_create_after_detach_and_reattach_does_not_poison_reused_slot() {
    use std::sync::atomic::{AtomicBool, Ordering};

    let pause = Arc::new(AtomicBool::new(false));
    let (entered_tx, entered_rx) = mpsc::channel();
    let (resume_tx, resume_rx) = mpsc::channel();
    let entered_tx = Mutex::new(entered_tx);
    let resume_rx = Mutex::new(resume_rx);
    let pause_notify = Arc::clone(&pause);

    let server = Arc::new(Server::cells(
        OWNER,
        Box::new(move |message: &[u8]| {
            let (header, _) = OutHeader::read_from_prefix(message).unwrap();
            if header.error == notify::INVAL_INODE && pause_notify.swap(false, Ordering::AcqRel) {
                entered_tx.lock().unwrap().send(()).unwrap();
                resume_rx.lock().unwrap().recv().unwrap();
            }
            Ok(())
        }),
    ));

    block_on(server.attach("tenant-a/cell", filesystem())).unwrap();
    let tenant_a = lookup(&server, ROOT_ID, "tenant-a").unwrap();
    let root_a = lookup(&server, tenant_a.nodeid, "cell").unwrap();
    assert_eq!(root_a.nodeid >> SLOT_SHIFT, 1);

    // Pause an in-flight MKDIR on tenant-a/cell right after `dir.mkdir().await` succeeds
    // (inside `self.changed`), before `self.entry(slot = 1, ...)` runs.
    pause.store(true, Ordering::Release);
    let srv_thread = Arc::clone(&server);
    let root_a_id = root_a.nodeid;
    let in_flight = std::thread::spawn(move || mkdir(&srv_thread, root_a_id, "from-a"));
    entered_rx.recv().unwrap();

    // Forget tenant-a's root lookup, perform a normal (non-forced) detach, and attach
    // tenant-b/cell — `Server::reserve` reuses slot 1.
    forget(&server, root_a.nodeid, 1);
    block_on(server.detach("tenant-a/cell", false)).unwrap();
    block_on(server.attach("tenant-b/cell", filesystem())).unwrap();
    let tenant_b = lookup(&server, ROOT_ID, "tenant-b").unwrap();
    let root_b = lookup(&server, tenant_b.nodeid, "cell").unwrap();
    assert_eq!(root_b.nodeid >> SLOT_SHIFT, 1, "expected slot 1 to be reused for tenant-b");

    // Resume the stale in-flight MKDIR from tenant-a: its `self.entry(1, ...)` must not insert
    // tenant-a's unmounted node into slot 1's `nodes.looked`.
    resume_tx.send(()).unwrap();
    let in_flight_res = in_flight.join().unwrap();

    // Tenant-b creates its own first child directory (same Fxfs object ID in slot 1) and stats it.
    let dir_b = mkdir(&server, root_b.nodeid, "from-b").unwrap();
    let attr_b = getattr(&server, dir_b.nodeid);
    block_on(server.unmount()).unwrap();
    assert!(
        attr_b.is_ok(),
        "stale in-flight MKDIR from detached tenant-a poisoned reused slot 1 and bricked \
         tenant-b's freshly created dir (in_flight_res={in_flight_res:?}, dir_b={:?}, \
         getattr={attr_b:?})",
        dir_b.nodeid
    );
}

/// Board 15166: `Server::unmount()` (invoked on `FUSE_DESTROY` and mount teardown) sets
/// `cells.closed = true` without clearing `nodes.looked` or notifying `self.forgotten`, and
/// `Server::forgotten_all` never checks `cells.closed`, permanently deadlocking any in-flight
/// non-forced `Server::detach(name, false)`.
#[test]
#[ignore = "board 15166: Server::unmount / FUSE_DESTROY never wakes forgotten_all, deadlocking detach(false)"]
fn detach_does_not_deadlock_when_server_receives_destroy() {
    let (server, notified) = cells();
    let server = Arc::new(server);
    block_on(server.attach("t/cell", filesystem())).unwrap();
    let t = lookup(&server, ROOT_ID, "t").unwrap();
    let root = lookup(&server, t.nodeid, "cell").unwrap();

    let (done_tx, done_rx) = mpsc::channel();
    let srv_thread = Arc::clone(&server);
    let detaching = std::thread::spawn(move || {
        let res = block_on(srv_thread.detach("t/cell", false));
        let _ = done_tx.send(res);
    });

    // Wait until `detach` has transitioned the slot to Detaching and emitted `INVAL_ENTRY`,
    // meaning it is entering/awaiting `forgotten_all(slot)`.
    let _ = notified.recv().unwrap();

    // Kernel destroys/unmounts the FUSE connection (`FUSE_DESTROY` -> `Server::unmount()`).
    // No further `FORGET` can ever arrive after `DESTROY`.
    let destroy = block_on(server.handle(&request(opcode::DESTROY, 0, &[])));
    assert_eq!(destroy.unwrap(), None);

    match done_rx.recv_timeout(Duration::from_millis(500)) {
        Ok(res) => {
            detaching.join().unwrap();
            assert!(res.is_ok(), "detach failed unexpectedly after DESTROY: {res:?}");
        }
        Err(_) => {
            // Unblock the wedged thread cleanly before failing so the test exits promptly.
            forget(&server, root.nodeid, 1);
            detaching.join().unwrap();
            panic!(
                "Server::detach(force = false) deadlocked forever in forgotten_all after \
                 FUSE_DESTROY / Server::unmount closed the server"
            );
        }
    }
}

/// Board 15167: shredding one cell (`forget_cells`) halts its slot while leaving it in
/// `cells.slots`; `open_cells` still emits it and `readdir_cells` returns `EACCES` on
/// `READDIRPLUS`, hiding all subsequent healthy sibling cells in the parent tenant directory.
#[test]
#[ignore = "board 15167: shredding one cell breaks READDIRPLUS on parent tenant dir with EACCES"]
fn readdirplus_on_tenant_dir_with_shredded_cell_still_lists_healthy_cells() {
    let dir = tempfile::tempdir().unwrap();
    let storage_a = block_on(Storage::create(&dir.path().join("cell_a"), STORAGE_SIZE)).unwrap();
    let cell_a = storage_a.cell().expect("image storage exposes its CellId");
    let fs_a = block_on(Filesystem::format(storage_a)).unwrap();
    let storage_b = block_on(Storage::create(&dir.path().join("cell_b"), STORAGE_SIZE)).unwrap();
    let fs_b = block_on(Filesystem::format(storage_b)).unwrap();

    let server = Server::cells(OWNER, Box::new(|_| Ok(())));
    block_on(server.attach("t/a_shredded", std::future::ready(Ok(fs_a)))).unwrap();
    block_on(server.attach("t/b_healthy", std::future::ready(Ok(fs_b)))).unwrap();

    // Shred only `a_shredded`; `b_healthy` remains healthy and attached under `t/`.
    super::forget_cells(&|c| c == cell_a);

    let t = lookup(&server, ROOT_ID, "t").unwrap();
    let opened = send(&server, &request(opcode::OPENDIR, t.nodeid, &[])).unwrap();
    let OpenOut { fh, .. } = OpenOut::read_from_bytes(&opened).unwrap();

    let mut offset = 0u64;
    let mut seen = Vec::new();
    let mut err_seen = None;
    loop {
        let read = ReadIn { fh, offset, size: 4096, ..Default::default() };
        match send(&server, &request(opcode::READDIRPLUS, t.nodeid, read.as_bytes())) {
            Ok(payload) if payload.is_empty() => break,
            Ok(payload) => {
                let mut rest = payload.as_slice();
                while !rest.is_empty() {
                    let (_eo, after_eo) = EntryOut::read_from_prefix(rest).unwrap();
                    let (d, after_d) = Dirent::read_from_prefix(after_eo).unwrap();
                    let name = String::from_utf8(after_d[..d.namelen as usize].to_vec()).unwrap();
                    let padded = (size_of::<Dirent>() + d.namelen as usize).next_multiple_of(8)
                        - size_of::<Dirent>();
                    rest = &after_d[padded..];
                    offset = d.off;
                    seen.push(name);
                }
            }
            Err(errno) => {
                err_seen = Some(errno);
                break;
            }
        }
    }
    let _ = send(
        &server,
        &request(opcode::RELEASEDIR, t.nodeid, ReleaseIn { fh, ..Default::default() }.as_bytes()),
    );
    block_on(server.unmount()).unwrap();
    assert!(
        err_seen.is_none() && seen.iter().any(|n| n == "b_healthy"),
        "shredding sibling cell t/a_shredded broke READDIRPLUS on tenant directory t/ \
         (err={err_seen:?}, seen={seen:?})"
    );
}
