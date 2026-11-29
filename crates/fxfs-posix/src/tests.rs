// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs: the queued unlinks of doc-6 (TASK-79.21), on a fake device: what the kernel's calls find
//! of them. Unlinks are queued as the guest's VFS queues them, which nothing on the host does. And
//! what else a VFS's calls find: extended attributes made at once (TASK-199), a volume's read-only.

use super::*;
use fxfs::filesystem::FxFilesystemBuilder;
use fxfs::lock_keys;
use fxfs::object_store::volume::root_volume;
use fxfs::object_store::{NewChildStoreOptions, SpecialFile};
use storage_device::DeviceHolder;
use storage_device::fake_device::FakeDevice;

const FILE: u32 = S_IFREG | 0o644;
const DIR: u32 = S_IFDIR | 0o755;
/// How long what is queued may take, a test's scheduling included, to go by itself.
const GOES_WITHIN: Duration = Duration::from_secs(30);

/// As the host does.
pub(super) struct Tested;

impl Platform for Tested {
    const KEEPS_DIRECTORY_TIMES: bool = false;

    type Durable = ();

    fn durable(&self) {}

    fn spawn_urgent(&self, future: impl Future<Output = ()> + Send + 'static) {
        fasync::Task::spawn(future).detach();
    }
}

/// A new filesystem's volume, with its root directory.
async fn volume() -> (Fxfs<Tested>, u64) {
    volume_on(FakeDevice::new(16384, 4096)).await
}

/// A new filesystem's volume on `device`, with its root directory.
async fn volume_on(device: FakeDevice) -> (Fxfs<Tested>, u64) {
    let device = DeviceHolder::new(device);
    let filesystem = FxFilesystem::new_empty(device).await.expect("formatting");
    let root_volume = root_volume((*filesystem).clone()).await.expect("the root volume");
    let volume = root_volume.new_volume("test", NewChildStoreOptions::default()).await.unwrap();
    let root = volume.root_directory_object_id();
    (Fxfs::new((*filesystem).clone(), volume, false, Tested), root)
}

impl Fxfs<Tested> {
    fn queued(&self) -> usize {
        self.delayed.queue.lock().unwrap().ops.len()
    }

    /// Whether an unlink changing `ino` is queued.
    fn queued_for(&self, ino: u64) -> bool {
        self.delayed.queue.lock().unwrap().pending.contains_key(&ino)
    }

    /// Waits for the queue to empty by itself.
    async fn goes_by_itself(&self) {
        let start = Instant::now();
        while self.queued() != 0 {
            assert!(start.elapsed() < GOES_WITHIN, "what is queued stays: {}", self.queued());
            fasync::Timer::new(Instant::now() + Duration::from_millis(1)).await;
        }
    }

    /// A new file in `dir`.
    async fn new_file(&self, dir: u64, name: &[u8]) -> u64 {
        self.create(dir, name, FILE, 0, 0, 0, &[]).await.expect("creating")[0].ino
    }

    /// A new directory in `dir`.
    async fn new_dir(&self, dir: u64, name: &[u8]) -> u64 {
        self.create(dir, name, DIR, 0, 0, 0, &[]).await.expect("creating")[0].ino
    }

    /// Queues the unlink of `name`, which links `ino`, from `dir`, as `unlink_later` does, but
    /// waking no worker: it stays queued until something waits for it.
    fn queue_unlink(&self, dir: u64, name: &str, ino: u64) {
        let op = DelayedOp::Unlink { dir, name: name.to_owned(), ino };
        self.delayed.queue.lock().unwrap().push(op);
    }
}

/// cladefs: a node's mode, owner and group are changed one at a time as together: the others keep
/// what they were. A new volume's root directory has no POSIX attributes of its own, whose
/// defaults its attributes give, and which Fxfs makes of the fields a change gives, the rest 0: a
/// chown of it alone left it mode 000, which a FUSE mount of a new store refused its owner
/// (TASK-222). So for the root, and for a file that has them.
#[fuchsia_async::run_singlethreaded(test)]
async fn mode_owner_and_group_change_one_at_a_time() {
    let changes = [
        (SetAttr { valid: SET_MODE, mode: S_IFDIR | 0o700, ..SetAttr::default() }, (0o700, 0, 0)),
        (SetAttr { valid: SET_UID, uid: 7, ..SetAttr::default() }, (0o755, 7, 0)),
        (SetAttr { valid: SET_GID, gid: 8, ..SetAttr::default() }, (0o755, 0, 8)),
    ];
    for (change, (perm, uid, gid)) in changes {
        let (fs, root) = volume().await;
        let before = fs.attr(root).await.unwrap();
        assert_eq!((before.mode, before.uid, before.gid), (S_IFDIR | 0o755, 0, 0));
        fs.setattr(root, &change).await.unwrap();
        let after = fs.attr(root).await.unwrap();
        assert_eq!((after.mode, after.uid, after.gid), (S_IFDIR | perm, uid, gid), "{change:?}");

        let file = fs.create(root, b"f", S_IFREG | 0o755, 0, 0, 0, &[]).await.unwrap()[0].ino;
        let change = SetAttr { mode: S_IFREG | perm, ..change };
        fs.setattr(file, &change).await.unwrap();
        let after = fs.attr(file).await.unwrap();
        assert_eq!((after.mode, after.uid, after.gid), (S_IFREG | perm, uid, gid), "{change:?}");
        fs.stop_delayed().await.unwrap();
    }
}

/// A readdir lists FIFOs, sockets and devices as what they are: a FIFO was listed as a regular
/// file (TASK-149.36). Their entries say so, made, linked or moved, and readdir takes their word,
/// looking up no record (TASK-236); fsck checks that their objects agree.
#[fuchsia_async::run_singlethreaded(test)]
async fn readdir_lists_special_files_as_what_they_are() {
    let (fs, root) = volume().await;
    let kinds = [S_IFREG, S_IFIFO, S_IFSOCK, S_IFCHR, S_IFBLK, S_IFDIR];
    let mut inos = Vec::new();
    for (name, kind) in (b'a'..).zip(kinds) {
        let attr = fs.create(root, &[name], kind | 0o600, 7, 0, 0, &[]).await.expect("creating");
        assert_eq!(attr[0].mode & S_IFMT, kind);
        inos.push(attr[0].ino);
    }
    // A FIFO linked, and a socket moved, into another directory, whose entries say what they are.
    let dir = fs.new_dir(root, b"z").await;
    fs.link(inos[1], dir, b"fifo", false).await.expect("linking");
    fs.rename(root, b"c", inos[2], dir, b"socket", None).await.expect("renaming");

    let listing = async |dir| {
        let mut listed = Vec::new();
        let read = fs.readdir(dir, ReaddirStart::Index(0), |name, _, kind| {
            listed.push((name.to_owned(), kind));
            true
        });
        read.await.expect("readdir failed");
        listed
    };
    let names = ["a", "b", "d", "e", "f", "z"].map(String::from);
    let expected = names.into_iter().zip([S_IFREG, S_IFIFO, S_IFCHR, S_IFBLK, S_IFDIR, S_IFDIR]);
    assert_eq!(listing(root).await, expected.collect::<Vec<_>>());
    let expected = [("fifo".to_owned(), S_IFIFO), ("socket".to_owned(), S_IFSOCK)];
    assert_eq!(listing(dir).await, expected);

    let entry = async |dir, name| fs.directory(dir).await.unwrap().lookup(name).await.unwrap();
    let special = |special| Some((inos[1], ObjectDescriptor::Special(special)));
    assert_eq!(entry(root, "b").await, special(SpecialFile::Fifo));
    assert_eq!(entry(dir, "fifo").await, special(SpecialFile::Fifo));
    let socket = Some((inos[2], ObjectDescriptor::Special(SpecialFile::Socket)));
    assert_eq!(entry(dir, "socket").await, socket);
    assert_eq!(entry(root, "a").await, Some((inos[0], ObjectDescriptor::File)));

    fs.stop_delayed().await.unwrap();
    let options = fxfs::fsck::FsckOptions { fail_on_warning: true, ..Default::default() };
    fxfs::fsck::fsck_with_options(fs.filesystem().clone(), &options).await.expect("fsck");
}

/// An unlink no others join goes by itself: it holds its room, and its place in the journal, for
/// no sync.
#[fuchsia_async::run_singlethreaded(test)]
async fn a_lone_unlink_goes_by_itself() {
    let (fs, root) = volume().await;
    let ino = fs.new_file(root, b"a").await;
    fs.unlink_later(root, b"a", ino).await.unwrap();
    assert_eq!(fs.queued(), 1);
    fs.goes_by_itself().await;
    fs.stop_delayed().await.unwrap();
}

/// So does an eviction queued after its unlink: it frees the object.
#[fuchsia_async::run_singlethreaded(test)]
async fn an_eviction_goes_by_itself() {
    let (fs, root) = volume().await;
    let ino = fs.new_file(root, b"a").await;
    // As if its unlink were applying, out of the queue, and a batch of its own the eviction.
    fs.delayed.queue.lock().unwrap().pending.insert(ino, 0);
    fs.evict(ino, true);
    assert_eq!(fs.queued(), 1);
    fs.goes_by_itself().await;
    fs.stop_delayed().await.unwrap();
}

/// statfs counts what was unlinked as gone.
#[fuchsia_async::run_singlethreaded(test)]
async fn statfs_applies_what_is_queued() {
    let (fs, root) = volume().await;
    let ino = fs.new_file(root, b"a").await;
    fs.unlink_later(root, b"a", ino).await.unwrap();
    fs.statfs().await.unwrap();
    assert_eq!(fs.queued(), 0);
    fs.stop_delayed().await.unwrap();
}

/// A change of a name, wherever it is, comes after the unlinks before it, in the journal too.
#[fuchsia_async::run_singlethreaded(test)]
async fn names_change_after_the_unlinks_queued() {
    let (fs, root) = volume().await;
    let (a, b) = (fs.new_dir(root, b"a").await, fs.new_dir(root, b"b").await);
    let ino = fs.new_file(a, b"lock").await;
    fs.unlink_later(a, b"lock", ino).await.unwrap();
    fs.new_file(b, b"done").await;
    assert_eq!(fs.queued(), 0, "a create in another directory went ahead of an unlink");
    fs.stop_delayed().await.unwrap();
}

/// A lookup, the kernel taking a file's link count from it, finds another of its names gone.
#[fuchsia_async::run_singlethreaded(test)]
async fn lookups_count_links_queued_to_go() {
    let (fs, root) = volume().await;
    let (a, b) = (fs.new_dir(root, b"a").await, fs.new_dir(root, b"b").await);
    let ino = fs.new_file(a, b"one").await;
    fs.link(ino, b, b"two", false).await.unwrap();
    assert_eq!(fs.lookup(b, b"two").await.unwrap().nlink, 2);
    fs.unlink_later(a, b"one", ino).await.unwrap();
    assert_eq!(fs.lookup(b, b"two").await.unwrap().nlink, 1);
    fs.stop_delayed().await.unwrap();
}

/// A lookup applies no unlink queued of the directory's other names: with the kernel's dentries
/// cold, each unlinkat's lookup applied the unlink before it, alone (TASK-92.26). It finds no name
/// queued to go, though the name's record is there until the unlink is made.
#[fuchsia_async::run_singlethreaded(test)]
async fn a_lookup_leaves_the_unlinks_of_other_names_queued() {
    let (fs, root) = volume().await;
    let (a, b) = (fs.new_file(root, b"a").await, fs.new_file(root, b"b").await);
    fs.queue_unlink(root, "a", a);
    assert_eq!(fs.lookup(root, b"b").await.unwrap().ino, b);
    assert_eq!(fs.queued(), 1, "a lookup of another name applied the unlink queued");
    let found = fs.lookup(root, b"a").await.expect_err("a name queued to go, found");
    assert_eq!(errno(&found), Errno::ENOENT);
    assert_eq!(fs.queued(), 0);
    fs.stop_delayed().await.unwrap();
}

/// A drain of what is queued, an fsync's or a sync's, applies what was queued before it began,
/// not what is queued while it goes on: another's bulk delete held an fsync for as long as it went
/// on (TASK-92.27).
#[fuchsia_async::run_singlethreaded(test)]
async fn a_drain_leaves_what_is_queued_after_it_began() {
    let (fs, root) = volume().await;
    let (a, b) = (fs.new_file(root, b"a").await, fs.new_file(root, b"b").await);
    fs.queue_unlink(root, "a", a);
    // The batch unlinking `a` waits for the object's truncate guard (`apply_unlinks`).
    let guard = fs.filesystem.truncate_guard(fs.volume.store_object_id(), a).await;
    let mut drain = pin!(fs.drain_all());
    assert!(futures::poll!(drain.as_mut()).is_pending(), "the batch didn't wait");
    fs.queue_unlink(root, "b", b);
    drop(guard);
    drain.await.unwrap();
    assert_eq!(fs.queued(), 1, "the drain applied what was queued after it began");
    fs.stop_delayed().await.unwrap();
    assert_eq!(fs.queued(), 0);
}

/// As does an exchange of names, its attributes being what the kernel keeps.
#[fuchsia_async::run_singlethreaded(test)]
async fn exchanges_count_links_queued_to_go() {
    let (fs, root) = volume().await;
    let (a, b) = (fs.new_dir(root, b"a").await, fs.new_dir(root, b"b").await);
    let ino = fs.new_file(a, b"one").await;
    fs.link(ino, b, b"two", false).await.unwrap();
    let other = fs.new_file(root, b"other").await;
    fs.unlink_later(a, b"one", ino).await.unwrap();
    let [first, second, ..] = fs.exchange(b, b"two", root, b"other").await.unwrap();
    assert_eq!((first.ino, second.ino), (ino, other));
    assert_eq!(first.nlink, 1);
    fs.stop_delayed().await.unwrap();
}

/// A batch that fails leaves the object it may have left a name to: an eviction frees nothing, and
/// changes fail.
#[fuchsia_async::run_singlethreaded(test)]
async fn a_failed_batch_keeps_what_the_kernel_evicts() {
    let (fs, root) = volume().await;
    let ino = fs.new_file(root, b"a").await;
    let other = fs.new_file(root, b"b").await;
    // As a failed commit leaves it: the name stays, and the kernel has dropped it.
    fs.delayed.queue.lock().unwrap().failed = true;

    fs.evict(ino, true);
    fs.filesystem.graveyard().flush().await;
    assert_eq!(fs.lookup(root, b"a").await.unwrap().ino, ino);
    let created = fs.create(root, b"c", FILE, 0, 0, 0, &[]).await;
    assert_eq!(errno(&created.expect_err("a change after a failed batch")), Errno::EIO);
    let unlinked = fs.unlink(root, b"b", other).await;
    assert_eq!(errno(&unlinked.expect_err("an unlink after a failed batch")), Errno::EIO);
    fs.stop_delayed().await.unwrap();
}

/// An object freed in the batch that unlinks it takes what a truncate short of room left in the
/// graveyard with it (TASK-82): fsck found the entry of an object gone. Too narrow for sequences to
/// reach, 6000 of them missing it with the bug back, so this makes the state.
#[fuchsia_async::run_singlethreaded(test)]
async fn an_object_freed_in_a_batch_takes_a_trim_left_in_the_graveyard() {
    let (fs, root) = volume().await;
    let ino = fs.new_file(root, b"a").await;
    let entry = ObjectKey::graveyard_entry(fs.volume.graveyard_directory_object_id(), ino);
    let keys = lock_keys![LockKey::object(fs.volume.store_object_id(), ino)];
    let mut transaction = fs.volume.new_transaction(keys, Options::default()).await.unwrap();
    transaction.add(
        fs.volume.store_object_id(),
        Mutation::replace_or_insert_object(entry, ObjectValue::Trim),
    );
    transaction.commit().await.unwrap();
    assert!(!fs.in_graveyard(ino).await.unwrap(), "a file left to trim is live (board 14733)");

    fs.unlink_later(root, b"a", ino).await.unwrap();
    fs.evict(ino, true);
    fs.sync().await.unwrap();
    assert!(!fs.in_graveyard(ino).await.unwrap(), "the object went, and its entry stayed");
    fs.stop_delayed().await.unwrap();
}

/// A directory's record read from an image another tenant may have made (a shared version) is
/// untrusted, and `ObjectValue::is_valid_for` checks nothing of an object's record: `attr_of`'s
/// `2 + sub_dirs` overflows for a `sub_dirs` near `u64::MAX`, a panic in every build cladefs
/// makes (`overflow-checks`), the guest kernel's Fxfs included, though it clamps `nlink` to a u32
/// right after. Answered (clamped) or refused, but no panic.
#[fuchsia_async::run_singlethreaded(test)]
#[ignore = "board 14735: a directory record's sub_dirs near u64::MAX overflows attr_of, a panic"]
async fn directories_of_the_most_subdirectories_are_stated() {
    use futures::FutureExt as _;
    let (fs, root) = volume().await;
    let key = ObjectKey::object(root);
    let item = fs.volume.tree().find(&key).await.unwrap().expect("the root's record");
    let ObjectValue::Object { attributes, .. } = item.value else { panic!("{:?}", item.value) };
    let crafted =
        ObjectValue::Object { kind: ObjectKind::Directory { sub_dirs: u64::MAX }, attributes };
    let keys = lock_keys![LockKey::object(fs.volume.store_object_id(), root)];
    let mut transaction = fs.volume.new_transaction(keys, Options::default()).await.unwrap();
    transaction.add(fs.volume.store_object_id(), Mutation::replace_or_insert_object(key, crafted));
    transaction.commit().await.unwrap();
    let stated = std::panic::AssertUnwindSafe(fs.attr(root)).catch_unwind().await;
    let stated = stated.map(|attr| attr.map(|attr| attr.nlink).map_err(|e| e.to_string()));
    assert!(stated.is_ok(), "stating it panicked");
    fs.stop_delayed().await.unwrap();
}

fn set_size(size: u64, valid: u32) -> SetAttr {
    SetAttr { valid: SET_SIZE | valid, size, ..SetAttr::default() }
}

/// What a truncate cut from the last block stays gone when a write past the end makes that block
/// part of the file again (xfstests generic/130).
#[fuchsia_async::run_singlethreaded(test)]
async fn a_write_past_the_end_finds_a_truncates_tail_zeroed() {
    let (fs, root) = volume().await;
    let ino = fs.new_file(root, b"a").await;
    fs.write(ino, 0, &[b'c'; 8192]).await.unwrap();
    fs.setattr(ino, &set_size(1, 0)).await.unwrap();
    fs.write(ino, 65536, b"a").await.unwrap();

    let mut read = vec![0xff; 65537];
    assert_eq!(fs.read(ino, 0, &mut read).await.unwrap(), 65537);
    let mut expected = vec![0; 65537];
    (expected[0], expected[65536]) = (b'c', b'a');
    assert_eq!(read, expected);
    fs.stop_delayed().await.unwrap();
}

/// A truncate that says to keep the tail leaves the block where a DAX window maps it.
#[fuchsia_async::run_singlethreaded(test)]
async fn a_truncate_keeping_its_tail_leaves_the_last_block_in_place() {
    let (fs, root) = volume().await;
    let ino = fs.new_file(root, b"a").await;
    fs.write(ino, 0, &[b'c'; 8192]).await.unwrap();
    let block = fs.dax_extents(ino, 0..4096).await.unwrap();
    fs.setattr(ino, &set_size(1, SET_KEEP_TAIL)).await.unwrap();
    let kept = fs.dax_extents(ino, 0..4096).await.unwrap();
    assert_eq!(format!("{kept:?}"), format!("{block:?}"));
    fs.stop_delayed().await.unwrap();
}

/// Whatever grows a file past its end, what its last block held past the end reads back as zeros,
/// though the truncate that left it there didn't zero it, as one with no room can't: the growth
/// zeroes it, every way a file grows (TASK-150.19, TASK-153.4).
#[fuchsia_async::run_singlethreaded(test)]
async fn every_growth_finds_what_a_cut_left_past_the_end_zeroed() {
    let (fs, root) = volume().await;
    let source = fs.new_file(root, b"source").await;
    fs.write(source, 0, &[b's'; 8192]).await.unwrap();
    let growths: [(&str, u64); 6] = [
        ("a write in the block", 2000),
        ("a write past it", 65537),
        ("a truncate", 65537),
        ("an allocation in the block", 2000),
        ("an allocation past it", 65537),
        ("a clone past it", 65536 + 8192),
    ];
    for (i, (growth, size)) in growths.into_iter().enumerate() {
        let ino = fs.new_file(root, format!("grown{i}").as_bytes()).await;
        fs.write(ino, 0, &[b'c'; 8192]).await.unwrap();
        // A cut that leaves the last block as it was: what one with no room to zero it does.
        fs.setattr(ino, &set_size(1000, SET_KEEP_TAIL)).await.unwrap();
        match growth {
            "a write in the block" => fs.write(ino, 1999, b"w").await.unwrap(),
            "a write past it" => fs.write(ino, 65536, b"w").await.unwrap(),
            "a truncate" => fs.setattr(ino, &set_size(size, 0)).await.unwrap(),
            "an allocation in the block" => fs.allocate(ino, 1000..2000).await.unwrap(),
            "an allocation past it" => fs.allocate(ino, 65536..65537).await.unwrap(),
            "a clone past it" => {
                fs.clone_range(source, 0..8192, ino, 65536, size).await.unwrap();
            }
            _ => unreachable!(),
        }
        let mut read = vec![0xff; size as usize];
        assert_eq!(fs.read(ino, 0, &mut read).await.unwrap(), size as usize, "{growth}");
        let past_cut =
            read[1000..(size as usize).min(4096)].iter().filter(|&&b| b != 0 && b != b'w').count();
        assert_eq!(past_cut, 0, "{growth}: bytes the cut left past the end, read back");
    }
    fs.stop_delayed().await.unwrap();
}

/// cladefs: a writeback paid with the room the page cache reserved for the pages it dirtied, growing
/// the file past an end within a block that a cut left as it was (SET_KEEP_TAIL, a DAX file's),
/// rewrites that block too, zeroed past the end (`txn_grow_size`), which no page of it paid for: it
/// failed NoSpace, on a filesystem all but empty (TASK-149.29, found by crates/fxfs-sim-diff).
#[fuchsia_async::run_singlethreaded(test)]
async fn a_writeback_paid_with_dirty_room_has_room_for_the_tail_its_growth_zeroes() {
    let (fs, root) = volume().await;
    let ino = fs.new_file(root, b"grown").await;
    fs.write(ino, 0, &[b'c'; 8192]).await.unwrap();
    fs.setattr(ino, &set_size(1000, SET_KEEP_TAIL)).await.unwrap();
    fs.reserve_dirty(ino, 4096).unwrap();
    fs.write_dirty(ino, &mut [(8192, &[b'w'; 4096][..])], 4096).await.unwrap();
    let mut read = vec![0xff; 12288];
    assert_eq!(fs.read(ino, 0, &mut read).await.unwrap(), 12288);
    assert_eq!(
        (&read[..1000], &read[1000..8192], &read[8192..]),
        (&[b'c'; 1000][..], &[0; 7192][..], &[b'w'; 4096][..])
    );
    fs.stop_delayed().await.unwrap();
}

/// The last bytes a file can hold are read back as written (xfstests generic/303, generic/525).
#[fuchsia_async::run_singlethreaded(test)]
async fn a_files_last_bytes_read_back() {
    let (fs, root) = volume().await;
    let ino = fs.new_file(root, b"a").await;
    const LAST: u64 = i64::MAX as u64 - 1;
    fs.write(ino, LAST, b"a").await.unwrap();
    let mut read = [0; 1];
    assert_eq!(fs.read(ino, LAST, &mut read).await.unwrap(), 1);
    assert_eq!(&read, b"a");
    let mut parts = [0; 4096];
    let start = LAST & !4095;
    let got = fs.read_into(ino, start, &mut [&mut parts[..]]).await.unwrap();
    assert_eq!((got, parts[4094]), (4095, b'a'));
    // And from the layers a compaction leaves, where a mount finds it.
    fs.filesystem().journal().force_compact().await.unwrap();
    let got = fs.read_into(ino, start, &mut [&mut parts[..]]).await.unwrap();
    assert_eq!((got, parts[4094]), (4095, b'a'));
    // And as readahead asks, and past the end, for far more than is there.
    let mut window = vec![0xff; 4 << 20];
    let before = i64::MAX as u64 - (2 << 20) + 1;
    let got = fs.read_into(ino, before, &mut [&mut window[..]]).await.unwrap();
    assert_eq!(got as u64, i64::MAX as u64 - before);
    assert_eq!((window[got - 1], window[0]), (b'a', 0));
    let got = fs.read(ino, before, &mut window).await.unwrap();
    assert_eq!(window[got - 1], b'a');
    fs.stop_delayed().await.unwrap();
}

/// A new node's ctime is no earlier than its mtime, whatever it is (xfstests generic/423).
#[fuchsia_async::run_singlethreaded(test)]
async fn a_new_nodes_ctime_is_no_earlier_than_its_mtime() {
    let (fs, root) = volume().await;
    let fifo = 0o010000 | 0o644;
    for (name, mode) in [(&b"fifo"[..], fifo), (b"file", FILE), (b"dir", DIR)] {
        let [attr, _] = fs.create(root, name, mode, 0, 0, 0, &[]).await.unwrap();
        assert!(attr.ctime_ns >= attr.mtime_ns, "{name:?}: {attr:?}");
    }
    let [attr, _] = fs.symlink(root, b"link", b"file", 0, 0).await.unwrap();
    assert!(attr.ctime_ns >= attr.mtime_ns, "the symlink: {attr:?}");
    fs.stop_delayed().await.unwrap();
}

/// As `a_files_last_bytes_read_back`, across an unmount, which xfstests' test does between them.
#[fuchsia_async::run_singlethreaded(test)]
async fn a_files_last_bytes_read_back_after_a_remount() {
    const LAST: u64 = i64::MAX as u64 - 1;
    let device = DeviceHolder::new(FakeDevice::new(16384, 4096));
    let filesystem = FxFilesystem::new_empty(device).await.expect("formatting");
    let root = root_volume((*filesystem).clone()).await.expect("the root volume");
    let volume = root.new_volume("test", NewChildStoreOptions::default()).await.unwrap();
    let dir = volume.root_directory_object_id();
    let fs = Fxfs::new((*filesystem).clone(), volume, false, Tested);
    let ino = fs.new_file(dir, b"a").await;
    fs.write(ino, LAST, b"a").await.unwrap();
    fs.stop_delayed().await.unwrap();
    drop((fs, root));
    filesystem.close().await.expect("closing");
    let device = filesystem.take_device().await;
    device.reopen(false);

    let filesystem = FxFilesystem::open(device).await.expect("opening");
    let root = root_volume((*filesystem).clone()).await.expect("the root volume");
    let volume = root.volume("test").await.unwrap();
    let fs = Fxfs::new((*filesystem).clone(), volume, false, Tested);
    let mut read = vec![0xff; 4096];
    let start = LAST & !4095;
    assert_eq!(fs.read(ino, start, &mut read).await.unwrap(), 4095);
    assert_eq!(read[4094], b'a');
    let mut window = vec![0xff; 4 << 20];
    let got = fs.read_into(ino, i64::MAX as u64 - (2 << 20) + 1, &mut [&mut window[..]]).await;
    assert_eq!(window[got.unwrap() - 1], b'a');
    fs.stop_delayed().await.unwrap();
}

/// cladefs: an extended attribute set or removed is in Fxfs at once, in a transaction of its own,
/// as ext4's setxattr journals it: no writeback of the inode (`write_inode`) is waited for, which
/// lost a change it failed to write behind fsync's 0 (TASK-199). A new object's, inline or not, are
/// made in its creation's transaction.
#[fuchsia_async::run_singlethreaded(test)]
async fn xattrs_are_made_at_once() {
    use SetExtendedAttributeMode::{Create, Replace, Set};
    let device = DeviceHolder::new(FakeDevice::new(16384, 4096));
    let filesystem = FxFilesystem::new_empty(device).await.expect("formatting");
    let volumes = root_volume((*filesystem).clone()).await.expect("the root volume");
    let volume = volumes.new_volume("test", NewChildStoreOptions::default()).await.unwrap();
    let root = volume.root_directory_object_id();
    let fs = Fxfs::new((*filesystem).clone(), volume, false, Tested);
    let large = vec![7; 8192];
    let inherited: &[(&[u8], &[u8])] = &[(b"user.inherited", &large), (b"user.inline", b"i")];
    let ino = fs.create(root, b"f", FILE, 0, 0, 0, inherited).await.unwrap()[0].ino;
    fs.set_xattr(ino, b"user.small", b"s", Set).await.unwrap();
    fs.set_xattr(ino, b"user.large", &large, Set).await.unwrap();
    fs.set_xattr(ino, b"user.small", b"t", Replace).await.unwrap();
    fs.set_xattr(ino, b"user.gone", b"g", Create).await.unwrap();
    fs.remove_xattr(ino, b"user.gone").await.unwrap();
    let exists = fs.set_xattr(ino, b"user.small", b"u", Create).await.unwrap_err();
    assert!(FxfsError::AlreadyExists.matches(&exists), "{exists:#}");
    let missing = fs.set_xattr(ino, b"user.none", b"n", Replace).await.unwrap_err();
    assert!(FxfsError::NotFound.matches(&missing), "{missing:#}");
    let removed = fs.remove_xattr(ino, b"user.gone").await.unwrap_err();
    assert!(FxfsError::NotFound.matches(&removed), "{removed:#}");
    fs.sync().await.unwrap();
    // Closed with no inode written back, as an unmount evicts none: each change is made already.
    fs.stop_delayed().await.unwrap();
    fs.close().await;
    drop(volumes);
    filesystem.close().await.expect("closing");
    let device = filesystem.take_device().await;
    device.reopen(false);

    let filesystem = FxFilesystemBuilder::new().open(device).await.expect("opening");
    let volumes = root_volume((*filesystem).clone()).await.expect("the root volume");
    let volume = volumes.volume("test").await.unwrap();
    let fs = Fxfs::new((*filesystem).clone(), volume, false, Tested);
    let mut names = fs.list_xattrs(ino).await.unwrap();
    names.sort();
    let expected: [&[u8]; 4] = [b"user.inherited", b"user.inline", b"user.large", b"user.small"];
    assert_eq!(names, expected.map(<[u8]>::to_vec));
    assert_eq!(fs.get_xattr(ino, b"user.inherited").await.unwrap(), large);
    assert_eq!(fs.get_xattr(ino, b"user.inline").await.unwrap(), b"i");
    assert_eq!(fs.get_xattr(ino, b"user.large").await.unwrap(), large);
    assert_eq!(fs.get_xattr(ino, b"user.small").await.unwrap(), b"t");
    fs.stop_delayed().await.unwrap();
    fs.close().await;
    drop(volumes);
    filesystem.close().await.expect("closing");
}

/// cladefs: a full filesystem refuses an extended attribute it has no room for (NoSpace), as ext4
/// does, where one kept in memory was lost as its writeback failed; what it refused it hasn't; and
/// it removes one, which frees what it held, as an unlink does (TASK-199).
#[fuchsia_async::run_singlethreaded(test)]
async fn a_full_filesystem_refuses_xattrs_and_removes_them() {
    let (fs, root) = volume().await;
    let ino = fs.new_file(root, b"attributed").await;
    let large = vec![7; 32768];
    fs.set_xattr(ino, b"user.large", &large, SetExtendedAttributeMode::Set).await.unwrap();
    let filler = fs.new_file(root, b"filler").await;
    let mut at = 0;
    for len in [1 << 20, 4096] {
        loop {
            match fs.write(filler, at, &vec![1; len]).await {
                Ok(()) => at += len as u64,
                Err(error) if FxfsError::NoSpace.matches(&error) => break,
                Err(error) => panic!("filling: {error:#}"),
            }
        }
    }
    // Small ones, which take only the journal's room, until there is none.
    let mode = SetExtendedAttributeMode::Set;
    let name = |n: usize| format!("user.small{n}").into_bytes();
    let mut refused = None;
    for n in 0..100_000 {
        if let Err(error) = fs.set_xattr(ino, &name(n), b"s", mode).await {
            refused = Some((n, error));
            break;
        }
    }
    let (refused, error) = refused.expect("a full filesystem took 100,000 extended attributes");
    assert!(FxfsError::NoSpace.matches(&error), "{error:#}");
    let missing = fs.get_xattr(ino, &name(refused)).await.unwrap_err();
    assert!(FxfsError::NotFound.matches(&missing), "{missing:#}");
    fs.remove_xattr(ino, b"user.large").await.unwrap();
    let names = fs.list_xattrs(ino).await.unwrap();
    assert_eq!(names.len(), refused, "{refused} set, then user.large removed");
    fs.stop_delayed().await.unwrap();
}

/// A volume is read-only if mounted so, or if its filesystem is, whatever its mount says: the
/// filesystem owns read-only, and its volumes derive theirs from it (TASK-160.26). The guest's
/// `flush_volume` of a volume mounted -o ro on a writable filesystem checked the filesystem's.
#[fuchsia_async::run_singlethreaded(test)]
async fn a_volume_is_read_only_as_it_or_its_filesystem_is() {
    let device = DeviceHolder::new(FakeDevice::new(16384, 4096));
    let filesystem = FxFilesystem::new_empty(device).await.expect("formatting");
    let root = root_volume((*filesystem).clone()).await.expect("the root volume");
    let volume = root.new_volume("test", NewChildStoreOptions::default()).await.unwrap();
    let mounted = |read_only| Fxfs::new((*filesystem).clone(), volume.clone(), read_only, Tested);
    assert_eq!([mounted(false).read_only(), mounted(true).read_only()], [false, true]);
    drop((volume, root));
    filesystem.close().await.expect("closing");
    let device = filesystem.take_device().await;
    device.reopen(true);

    let filesystem =
        FxFilesystemBuilder::new().read_only(true).open(device).await.expect("opening");
    let root = root_volume((*filesystem).clone()).await.expect("the root volume");
    let volume = root.volume("test").await.unwrap();
    let mounted = |read_only| Fxfs::new((*filesystem).clone(), volume.clone(), read_only, Tested);
    assert_eq!([mounted(false).read_only(), mounted(true).read_only()], [true, true]);
    drop((volume, root));
    filesystem.close().await.expect("closing");
}

/// Every operation of the table (`Op::rules`), as `call` asks it.
const EVERY_OP: [Op; 24] = [
    Op::Lookup,
    Op::Readdir,
    Op::AttrByHandle,
    Op::Create,
    Op::Symlink,
    Op::Tmpfile,
    Op::Link,
    Op::Unlink,
    Op::UnlinkLater,
    Op::Rename,
    Op::Exchange,
    Op::Clone,
    Op::Punch,
    Op::Allocate,
    Op::Write,
    Op::WriteDirty,
    Op::Cut,
    Op::Grow,
    Op::SetAttr,
    Op::SetXattr,
    Op::RemoveXattr,
    Op::Sync,
    Op::Fsync,
    Op::Statfs,
];

/// What every operation of the table's tests finds: in the root, `q` and `q2` link the file `q`;
/// `f` and `g` are files of a page each, `g` with the extended attribute `user.b`; `d` a
/// directory, and `e` one with the file `h` in it. Nothing is queued.
struct Objects {
    fs: Fxfs<Tested>,
    root: u64,
    q: u64,
    f: u64,
    g: u64,
    d: u64,
    e: u64,
    h: u64,
}

async fn objects() -> Objects {
    let (fs, root) = volume().await;
    let q = fs.new_file(root, b"q").await;
    fs.link(q, root, b"q2", false).await.unwrap();
    let (f, g) = (fs.new_file(root, b"f").await, fs.new_file(root, b"g").await);
    for ino in [f, g] {
        fs.write(ino, 0, &[b'a'; 4096]).await.unwrap();
    }
    fs.set_xattr(g, b"user.b", b"b", SetExtendedAttributeMode::Set).await.unwrap();
    let (d, e) = (fs.new_dir(root, b"d").await, fs.new_dir(root, b"e").await);
    let h = fs.new_file(e, b"h").await;
    Objects { fs, root, q, f, g, d, e, h }
}

/// Asks `op` of `objects` as a VFS would, naming `q`, or the root, where it names an inode.
async fn call(objects: &Objects, op: Op) -> Result<(), Error> {
    let Objects { ref fs, root, q, f, g, d, .. } = *objects;
    match op {
        Op::Lookup => fs.lookup(root, b"q2").await.map(drop),
        Op::Readdir => fs.readdir(root, ReaddirStart::Index(0), |_, _, _| true).await,
        Op::AttrByHandle => fs.attr_by_handle(q).await.map(drop),
        Op::Create => fs.create(d, b"new", FILE, 0, 0, 0, &[]).await.map(drop),
        Op::Symlink => fs.symlink(d, b"link", b"f", 0, 0).await.map(drop),
        Op::Tmpfile => fs.tmpfile(d, FILE, 0, 0).await.map(drop),
        Op::Link => fs.link(f, d, b"f", false).await.map(drop),
        Op::Unlink => fs.unlink(root, b"q2", q).await.map(drop),
        Op::UnlinkLater => fs.unlink_later(root, b"f", f).await,
        Op::Rename => fs.rename(root, b"f", f, root, b"q2", Some(q)).await.map(drop),
        Op::Exchange => fs.exchange(root, b"f", root, b"g").await.map(drop),
        Op::Clone => fs.clone_range(f, 0..4096, g, 4096, 8192).await.map(drop),
        Op::Punch => fs.punch(f, 0..4096).await,
        Op::Allocate => fs.allocate(g, 4096..8192).await,
        Op::Write => fs.write(f, 0, b"w").await,
        Op::WriteDirty => {
            fs.reserve_dirty(f, 4096)?;
            fs.write_dirty(f, &mut [(0, &[b'w'; 4096][..])], 4096).await
        }
        Op::Cut => fs.setattr(f, &set_size(1, 0)).await,
        Op::Grow => fs.setattr(f, &set_size(8192, 0)).await,
        Op::SetAttr => {
            fs.setattr(f, &SetAttr { valid: SET_MODE, mode: FILE, ..SetAttr::default() }).await
        }
        Op::SetXattr => fs.set_xattr(f, b"user.a", b"a", SetExtendedAttributeMode::Set).await,
        Op::RemoveXattr => fs.remove_xattr(g, b"user.b").await,
        Op::Sync => fs.sync().await,
        Op::Fsync => fs.fsync().await,
        Op::Statfs => fs.statfs().await.map(drop),
    }
}

/// Whether `op` applied the unlink of a name in a directory, linking an inode, that `unlink` says
/// of `objects`, queued before it.
async fn applies(op: Op, unlink: fn(&Objects) -> (u64, &'static str, u64)) -> bool {
    let objects = objects().await;
    let (dir, name, ino) = unlink(&objects);
    objects.fs.queue_unlink(dir, name, ino);
    call(&objects, op).await.unwrap_or_else(|e| panic!("{op:?}: {e:#}"));
    let applied = !objects.fs.queued_for(ino);
    objects.fs.stop_delayed().await.unwrap();
    applied
}

/// Each operation comes after the queued unlinks its row says (`After`), the TASK-79.21 cases among
/// them: those of what it names, which it reads (a lookup's link count, a directory's names), and
/// every one queued before it, if it changes names, makes them durable or counts what they free.
/// Not those it needn't: each applied alone, under its directory's lock (TASK-92.26).
#[fuchsia_async::run_singlethreaded(test)]
async fn each_operation_comes_after_the_unlinks_its_row_says() {
    let mut wrong = Vec::new();
    for op in EVERY_OP {
        // An unlink of a name of the inode it names, and of one no operation names.
        let of_named = applies(op, |objects| (objects.root, "q", objects.q)).await;
        let of_another = applies(op, |objects| (objects.e, "h", objects.h)).await;
        let after = op.rules().after;
        if (of_named, of_another) != (after != After::Nothing, after == After::All) {
            wrong.push(format!("{op:?}, {after:?}: applied {of_named} named, {of_another} other"));
        }
    }
    assert_eq!(wrong, Vec::<String>::new());
}

/// Once a batch of queued unlinks failed, Fxfs may hold names the kernel doesn't: every change a VFS
/// asks fails, until the filesystem remounts; what reads, or makes durable what's there, works.
/// The page cache's writeback refused leaves the room it reserved as one that fails does.
#[fuchsia_async::run_singlethreaded(test)]
async fn every_change_fails_once_a_batch_failed() {
    let mut refused = Vec::new();
    for op in EVERY_OP {
        let objects = objects().await;
        objects.fs.delayed.queue.lock().unwrap().failed = true;
        match call(&objects, op).await {
            Ok(()) => {}
            Err(error) => {
                assert_eq!(errno(&error), Errno::EIO, "{op:?}: {error:#}");
                refused.push(op);
            }
        }
        assert_eq!(objects.fs.dirty.dirty_bytes(objects.f), 0, "{op:?}: dirty room left");
        objects.fs.stop_delayed().await.unwrap();
    }
    let reads = [Op::Lookup, Op::Readdir, Op::AttrByHandle, Op::Sync, Op::Fsync, Op::Statfs];
    let changes: Vec<Op> = EVERY_OP.into_iter().filter(|op| !reads.contains(op)).collect();
    assert_eq!(refused, changes);
}

/// cladefs: a platform whose syncs' durability is counted, as the guest's device has it: commits
/// made while a sync wants durability (`Platform::durable`) are durable, the others ordered alone.
struct Durably(Arc<std::sync::atomic::AtomicUsize>);

/// While it lives, a sync wants the device's commits durable.
struct WantsDurable(Arc<std::sync::atomic::AtomicUsize>);

impl Drop for WantsDurable {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

impl Platform for Durably {
    const KEEPS_DIRECTORY_TIMES: bool = false;

    type Durable = WantsDurable;

    fn durable(&self) -> WantsDurable {
        self.0.fetch_add(1, Ordering::SeqCst);
        WantsDurable(self.0.clone())
    }

    fn spawn_urgent(&self, future: impl Future<Output = ()> + Send + 'static) {
        fasync::Task::spawn(future).detach();
    }
}

/// cladefs: a sync ends with a durable commit of the device, whatever the journal had flushed: an
/// fsync's flush of it is ordered alone, and a sync after it, finding the journal flushed as far,
/// asked the device nothing, and returned with the fsync's commit not yet durable, which a lost
/// host lost (fxfs-guest-soak, TASK-67: syncfs returned for files a lost host's successor didn't
/// have).
#[fuchsia_async::run_singlethreaded(test)]
async fn syncs_make_what_fsyncs_ordered_durable() {
    let wanted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let durable_barriers = Arc::new(AtomicU64::new(0));
    let mut device = FakeDevice::new(16384, 4096);
    let (counted, counting) = (wanted.clone(), durable_barriers.clone());
    device.set_op_callback(move |op| {
        let barrier = matches!(op, storage_device::fake_device::Op::Flush)
            || matches!(op, storage_device::fake_device::Op::PostBarrier);
        if barrier && counted.load(Ordering::SeqCst) > 0 {
            counting.fetch_add(1, Ordering::SeqCst);
        }
        Ok(())
    });
    let filesystem = FxFilesystem::new_empty(DeviceHolder::new(device)).await.expect("formatting");
    let root_volume = root_volume((*filesystem).clone()).await.expect("the root volume");
    let volume = root_volume.new_volume("test", NewChildStoreOptions::default()).await.unwrap();
    let root = volume.root_directory_object_id();
    let fs = Fxfs::new((*filesystem).clone(), volume, false, Durably(wanted));
    for round in 0..3u8 {
        let name = format!("file-{round}");
        let ino = fs.create(root, name.as_bytes(), FILE, 0, 0, 0, &[]).await.unwrap()[0].ino;
        fs.write(ino, 0, &[round; 8192]).await.unwrap();
        fs.fsync().await.unwrap();
        let before = durable_barriers.load(Ordering::SeqCst);
        fs.sync().await.unwrap();
        assert!(
            durable_barriers.load(Ordering::SeqCst) > before,
            "round {round}: the sync after an fsync made nothing durable"
        );
    }
}

/// cladefs: a sync makes one commit of the device durable, its last, after the journal's flushes,
/// ordered alone: each durable commit waits for object storage, a round trip, where the guest's
/// sync(2) made three, a write overwriting a block (the frees its flush records) then a sync, as
/// a loop of them does (TASK-371: 3 a second at 25 ms of latency).
#[fuchsia_async::run_singlethreaded(test)]
async fn syncs_make_one_commit_durable() {
    let wanted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let durable_barriers = Arc::new(AtomicU64::new(0));
    let mut device = FakeDevice::new(16384, 4096);
    let (counted, counting) = (wanted.clone(), durable_barriers.clone());
    device.set_op_callback(move |op| {
        let barrier = matches!(op, storage_device::fake_device::Op::Flush)
            || matches!(op, storage_device::fake_device::Op::PostBarrier);
        if barrier && counted.load(Ordering::SeqCst) > 0 {
            counting.fetch_add(1, Ordering::SeqCst);
        }
        Ok(())
    });
    let filesystem = FxFilesystem::new_empty(DeviceHolder::new(device)).await.expect("formatting");
    let root_volume = root_volume((*filesystem).clone()).await.expect("the root volume");
    let volume = root_volume.new_volume("test", NewChildStoreOptions::default()).await.unwrap();
    let root = volume.root_directory_object_id();
    let fs = Fxfs::new((*filesystem).clone(), volume, false, Durably(wanted));
    let ino = fs.create(root, b"synced", FILE, 0, 0, 0, &[]).await.unwrap()[0].ino;
    let mut durable = Vec::new();
    for round in 0..4u64 {
        fs.write(ino, round * 4096, &[round as u8; 4096]).await.unwrap();
        fs.write(ino, 0, &[round as u8; 4096]).await.unwrap();
        let before = durable_barriers.load(Ordering::SeqCst);
        fs.sync().await.unwrap();
        durable.push(durable_barriers.load(Ordering::SeqCst) - before);
    }
    assert_eq!(durable, [1, 1, 1, 1]);
}

/// cladefs: a file that filled the filesystem, removed, gives back all the data it took, but for the
/// staging extent's reach; and statfs's free space changes by nothing else but Fxfs's metadata,
/// held and reserved: with the journal near its reclaim size, as the guest's checks before
/// leave it, a flush during the fill writes the volume's layer file as the metadata reservation
/// shrinks, and the journal grows, which a model of the reservation alone missed by 5 MB on 256
/// MiB; in the guest, whose flush compacted layers, freeing old ones, by 3 MB (TASK-257).
#[fuchsia_async::run_singlethreaded(test)]
async fn a_removed_fill_gives_back_all_its_data() {
    use fxfs::object_store::allocator::STAGING_SIZE;
    use fxfs::object_store::journal::{JournalOptions, LazyFlush};
    // As the guest has it on 256 MiB (cladefs-linux's fs.rs, JOURNAL_SHARE and LAZY_FLUSH).
    let journal = JournalOptions {
        reclaim_size: 8 << 20,
        lazy_flush: Some(LazyFlush { bytes: 1 << 20, delay: Duration::from_secs(5) }),
        ..Default::default()
    };
    let filesystem = FxFilesystemBuilder::new()
        .format(true)
        .journal_options(journal)
        .open(DeviceHolder::new(FakeDevice::new(65536, 4096)))
        .await
        .expect("formatting");
    let volumes = root_volume((*filesystem).clone()).await.expect("the root volume");
    let volume = volumes.new_volume("test", NewChildStoreOptions::default()).await.unwrap();
    let root = volume.root_directory_object_id();
    let fs = Fxfs::new((*filesystem).clone(), volume, false, Tested);
    let objects = filesystem.object_manager();
    // Data held, metadata held, and the metadata reservation.
    let usage = || {
        let usage = filesystem.allocator().usage();
        let metadata = [objects.root_parent_store_object_id(), objects.root_store_object_id()];
        let (metadata, data): (Vec<_>, Vec<_>) =
            usage.held.iter().partition(|(owner, _)| metadata.contains(owner));
        let held = |owners: Vec<(&u64, &u64)>| owners.into_iter().map(|(_, b)| *b as i64).sum();
        let reserved = objects.metadata_reservation().amount() as i64;
        [held(data) + usage.pending as i64, held(metadata), reserved]
    };
    // Metadata, until the reservation for the journal is 15 MiB: ~3.5 MiB of the journal's 8 plus
    // RESERVED_SPACE, so the fill crosses reclaim_size / 2 (4 MiB) even without journal-extent
    // allocation records or per-block ExtentMode::Cow checksums (board 10535).
    let mut n = 0;
    while objects.metadata_reservation().amount() < 15 << 20 {
        let ino = fs.new_file(root, format!("before-{n}").as_bytes()).await;
        fs.set_xattr(ino, b"user.x", &[1; 200], SetExtendedAttributeMode::Set).await.unwrap();
        n += 1;
    }
    fs.sync().await.unwrap();
    let free = || (fs.usage().free_blocks * 4096) as i64;
    let (before, usage_before) = (free(), usage());
    let layers_before = fs.volume.store_info().layers.len();
    let filler = fs.new_file(root, b"filler").await;
    let mut at = 0;
    for len in [1 << 20, 4096] {
        loop {
            match fs.write(filler, at, &vec![0x5a; len]).await {
                Ok(()) => at += len as u64,
                Err(error) if FxfsError::NoSpace.matches(&error) => break,
                Err(error) => panic!("filling: {error:#}"),
            }
        }
    }
    fs.fsync().await.unwrap();
    fs.unlink(root, b"filler", filler).await.unwrap();
    fs.evict(filler, true);
    fs.sync().await.unwrap();
    let (after, usage_after) = (free(), usage());
    let layers_after = fs.volume.store_info().layers.len();
    let short = before - after;
    let [data, metadata, reserved] = [0, 1, 2].map(|i| usage_after[i] - usage_before[i]);
    let said = format!(
        "{at} filled, {before} free before, {after} after, {short} short; data, metadata held and \
         reserved {usage_before:?}, then {usage_after:?}; layers {layers_before} -> {layers_after}"
    );
    // Without per-block `ExtentMode::Cow` checksums (board 10535), the flushed volume layer is
    // ~500 KiB smaller so freeing old journal spans can net slightly negative `metadata` while a
    // compaction flush still shrinks `reserved` by > 1 MiB and writes a persistent volume layer.
    assert!(
        reserved < -(1 << 20) && layers_after > layers_before,
        "no flush during the fill: {said}"
    );
    assert!(data <= STAGING_SIZE as i64, "{said}");
    // To the block statfs rounds the used bytes up to.
    assert!((short - data - metadata - reserved).abs() < 4096, "{said}");
    fs.stop_delayed().await.unwrap();
}

/// TASK-596 (board 2588): `Fxfs::cached` and `Fxfs::free_cached` count and purge persistent layer
/// read chunks across store layers and the allocator's layers, leaving zero cached chunks
/// (`Present` or `Expired`) after the shrinker runs.
#[fuchsia_async::run_singlethreaded(test)]
async fn shrinker_purges_persistent_store_and_allocator_layer_chunks() {
    use fxfs::filesystem::{FxFilesystem, SyncOptions};
    use fxfs::lsm_tree::types::LayerIterator as _;
    use fxfs::object_store::directory::Directory;
    use fxfs::object_store::transaction::{LockKey, Options};

    // 1. Build a volume with enough files that its persistent layer has cached chunks when
    // scanned, and flush it.
    let device = DeviceHolder::new(FakeDevice::new(32768, 512).with_cell(10));
    let child_fs = FxFilesystem::new_empty(device).await.unwrap();
    let child_root = root_volume((*child_fs).clone()).await.unwrap();
    let over = child_root.new_volume("over", NewChildStoreOptions::default()).await.unwrap();
    let root_ino = over.root_directory_object_id();
    let dir = Directory::open(&over, root_ino).await.unwrap();
    for i in 0..300u32 {
        let mut txn = over
            .new_transaction(
                lock_keys![LockKey::object(over.store_object_id(), dir.object_id())],
                Options::default(),
            )
            .await
            .unwrap();
        dir.create_child_file(&mut txn, &format!("base-file-{i:04}")).await.unwrap();
        txn.commit().await.unwrap();
    }
    over.flush().await.unwrap();
    child_fs.sync(SyncOptions { flush_device: true, ..Default::default() }).await.unwrap();

    // 2. Add more files, and flush both the volume store and the allocator so that the store's
    // layers and the allocator's layers are all persistent.
    let posix = Fxfs::new((*child_fs).clone(), over.clone(), false, Tested);
    for i in 0..200u32 {
        let ino = posix.new_file(root_ino, format!("own-file-{i:04}").as_bytes()).await;
        posix.write(ino, 0, &[i as u8; 4096]).await.unwrap();
    }
    posix.sync().await.unwrap();
    over.flush().await.unwrap();
    child_fs.allocator().flush().await.unwrap();
    child_fs.root_store().flush().await.unwrap();

    // Evict everything first, then perform a full tree scan + allocator layer scan so persistent
    // layer chunks are loaded on demand across store, base, and allocator layers.
    let _ = posix.free_cached(u64::MAX);
    assert_eq!(child_fs.object_manager().cached_layer_bytes(), 0);

    let mut names = Vec::new();
    posix
        .readdir(root_ino, ReaddirStart::Index(0), |name, _, _| {
            names.push(name.to_owned());
            true
        })
        .await
        .unwrap();
    assert_eq!(names.len(), 500);
    for name in &names {
        let attr = posix.lookup(root_ino, name.as_bytes()).await.unwrap();
        let _ = posix.attr(attr.ino).await.unwrap();
    }
    // Also read through the allocator's persistent layer.
    {
        let layer_set = child_fs.allocator().tree().layer_set();
        let mut merger = layer_set.merger();
        let mut iter = merger.query(fxfs::lsm_tree::Query::FullScan).await.unwrap();
        while iter.get().is_some() {
            iter.advance().await.unwrap();
        }
    }

    assert!(
        over.tree().cached_layer_bytes() > 0,
        "the store's persistent layers should have cached chunks after scan"
    );
    assert!(
        child_fs.allocator().tree().cached_layer_bytes() > 0,
        "allocator persistent layer should have cached chunks after scan"
    );
    assert!(posix.cached() > 0);

    // 3. Drive the shrinker in 128-item batches (matching Linux's drop_caches loop).
    let mut iterations = 0;
    while posix.cached() > 0 {
        let freed = posix.free_cached(128);
        assert!(freed > 0, "shrinker made no progress while cached() == {}", posix.cached());
        iterations += 1;
        assert!(iterations < 10_000, "shrinker loop did not converge");
    }
    assert_eq!(over.tree().cached_layer_bytes(), 0);
    assert_eq!(child_fs.allocator().tree().cached_layer_bytes(), 0);
    assert_eq!(child_fs.object_manager().cached_layer_bytes(), 0);
    assert_eq!(child_fs.object_manager().cached_layer_chunks(), 0);
    assert_eq!(posix.cached(), 0);

    // 4. Subsequent reads still work transparently after eviction.
    let attr = posix.lookup(root_ino, b"base-file-0000").await.unwrap();
    let _ = posix.attr(attr.ino).await.unwrap();

    posix.stop_delayed().await.unwrap();
    drop((posix, dir, over, child_root));
    child_fs.close().await.unwrap();
}

#[fuchsia_async::run_singlethreaded(test)]
#[ignore = "board 15129: fxfs-posix::link(..., unnamed = true) removes graveyard entry after incomplete multi-txn truncate, orphaning extents past EOF"]
async fn link_unnamed_after_incomplete_multi_txn_truncate_must_not_orphan_extents() {
    let device = DeviceHolder::new(FakeDevice::new(65536, 4096));
    let filesystem = FxFilesystem::new_empty(device).await.expect("formatting");
    let root = root_volume((*filesystem).clone()).await.expect("the root volume");
    let volume = root.new_volume("test", NewChildStoreOptions::default()).await.unwrap();
    let dir = volume.root_directory_object_id();
    let fs = Fxfs::new((*filesystem).clone(), volume.clone(), false, Tested);

    // Create an O_TMPFILE (inserted into graveyard as ObjectValue::Some) with enough disjoint
    // 4 KiB extents that truncating to 0 spans multiple transactions (`NeedsTrim(true)`).
    let tmp = fs.tmpfile(dir, FILE, 0, 0).await.unwrap();
    let ino = tmp.ino;
    let payload = [0xAAu8; 4096];
    let extent_count = 1500u64;
    for batch_start in (0..extent_count).step_by(64) {
        let batch_end = (batch_start + 64).min(extent_count);
        let mut writes: Vec<(u64, &[u8])> =
            (batch_start..batch_end).map(|i| (i * 8192, &payload[..])).collect();
        fs.write_many(ino, &mut writes).await.unwrap();
    }
    let last_offset = (extent_count - 1) * 8192;

    // Commit only the first transaction of `DataObjectHandle::truncate_with_options` (`shrink`
    // returning `NeedsTrim(true)`): leaves size = 0 with untrimmed extents past EOF and leaves the
    // O_TMPFILE's `ObjectValue::Some` entry in the graveyard (identical to a trim commit failure,
    // which `truncate_with_options` swallows and returns `Ok(())`, or a crash/concurrent link).
    {
        let handle = fs.file(ino).await.unwrap();
        let mut txn = handle.new_transaction().await.unwrap();
        let needs_trim = handle.shrink(&mut txn, 0).await.unwrap().0;
        assert!(needs_trim, "expected multi-txn shrink (NeedsTrim(true))");
        txn.commit().await.unwrap();
    }

    // Confirm untrimmed extents still exist past EOF before linking.
    let before_link = fs.attr(ino).await.unwrap();
    assert_eq!(before_link.size, 0);
    assert!(
        before_link.blocks > 0,
        "expected untrimmed extents past EOF after txn 1 of multi-txn truncate"
    );

    // Link the O_TMPFILE into the directory (`unnamed = true`). Bug: unconditionally removes `ino`
    // from graveyard without checking/preserving `ObjectValue::Trim` for untrimmed extents.
    fs.link(ino, dir, b"linked", true).await.unwrap();

    // Unmount, remount, and flush graveyard.
    fs.stop_delayed().await.unwrap();
    drop((fs, volume, root));
    filesystem.close().await.expect("closing");
    let device = filesystem.take_device().await;
    device.reopen(false);

    let filesystem = FxFilesystem::open(device).await.expect("reopening");
    let root = root_volume((*filesystem).clone()).await.expect("the root volume");
    let volume = root.volume("test").await.unwrap();
    let fs = Fxfs::new((*filesystem).clone(), volume, false, Tested);
    fs.filesystem.graveyard().flush().await;

    let after = fs.attr(ino).await.unwrap();
    // Extending the file past the last orphaned extent must read zeros, never truncated 0xAA bytes.
    fs.write(ino, last_offset + 4096, b"x").await.unwrap();
    let mut read_back = vec![0u8; 4096];
    fs.read(ino, last_offset, &mut read_back).await.unwrap();

    fs.stop_delayed().await.unwrap();
    drop((fs, root));
    filesystem.close().await.expect("closing after check");

    assert_eq!(
        after.blocks, 0,
        "linked O_TMPFILE kept {} orphaned blocks past EOF after remount + graveyard flush",
        after.blocks
    );
    assert_eq!(
        read_back,
        vec![0u8; 4096],
        "extending linked O_TMPFILE past EOF resurrected truncated 0xAA bytes from orphaned extent"
    );
}

#[fuchsia_async::run_singlethreaded(test)]
#[ignore = "board 15130: Fxfs::close(self) drops Fxfs without stopping delayed-unlink workers holding raw *const Self"]
async fn close_must_stop_delayed_unlink_workers_before_dropping_fxfs() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    struct TrackingPlatform {
        live: Arc<AtomicUsize>,
        tasks: Arc<Mutex<Vec<fasync::Task<()>>>>,
    }

    impl Platform for TrackingPlatform {
        const KEEPS_DIRECTORY_TIMES: bool = false;
        type Durable = ();
        fn durable(&self) {}

        fn spawn_urgent(&self, future: impl Future<Output = ()> + Send + 'static) {
            let live = self.live.clone();
            live.fetch_add(1, Ordering::SeqCst);
            let task = fasync::Task::spawn(async move {
                struct Guard(Arc<AtomicUsize>);
                impl Drop for Guard {
                    fn drop(&mut self) {
                        self.0.fetch_sub(1, Ordering::SeqCst);
                    }
                }
                let _guard = Guard(live);
                future.await;
            });
            self.tasks.lock().unwrap().push(task);
        }
    }

    let device = DeviceHolder::new(FakeDevice::new(16384, 4096));
    let filesystem = FxFilesystem::new_empty(device).await.expect("formatting");
    let root_vol = root_volume((*filesystem).clone()).await.expect("the root volume");
    let volume = root_vol.new_volume("test", NewChildStoreOptions::default()).await.unwrap();
    let root = volume.root_directory_object_id();

    let live = Arc::new(AtomicUsize::new(0));
    let tasks = Arc::new(Mutex::new(Vec::new()));
    let platform = TrackingPlatform { live: live.clone(), tasks: tasks.clone() };
    let fs = Box::new(Fxfs::new((*filesystem).clone(), volume, false, platform));

    // Trigger delayed-unlink worker spawning via the safe public API.
    let file = fs.create(root, b"victim", FILE, 0, 0, 0, &[]).await.unwrap()[0].ino;
    fs.unlink_later(root, b"victim", file).await.unwrap();
    let start = Instant::now();
    while fs.delayed.queue.lock().unwrap().ops.len() != 0 {
        assert!(start.elapsed() < GOES_WITHIN, "delayed unlink did not drain");
        fasync::Timer::new(Instant::now() + Duration::from_millis(1)).await;
    }
    assert!(live.load(Ordering::SeqCst) > 0, "expected delayed-unlink workers to be spawned");

    // Safe public API: close(self) moves and drops Fxfs. Because the queue is empty, drain_all()
    // returns without waking the parked workers, so we can immediately cancel their Task handles
    // before any poll touches the dangling *const Fxfs pointer.
    let returned = (*fs).close().await;
    let still_live = returned.live.load(Ordering::SeqCst);
    // Cancel tasks immediately before yielding so the test fails cleanly without UB/SIGSEGV.
    returned.tasks.lock().unwrap().clear();
    drop((returned, root_vol));
    filesystem.close().await.expect("closing");

    assert_eq!(
        still_live, 0,
        "Fxfs::close(self) dropped Fxfs while {still_live} delayed-unlink worker tasks were \
         still alive holding dangling *const Fxfs pointers (missing stop_delayed())"
    );
}
/// cladefs board 14982: a filesystem whose device's host has less room than its capacity, as a
/// host disk filling up does, is refused room by its host, never a write: a write past the room is
/// refused NoSpace, cleanly, at its reservation; the filesystem goes on, its journal's syncs too;
/// and once the host has room again, it writes again. Its fake device refuses any write past what
/// its host granted, as a full host refuses one, which would end the journal for good, every write
/// after EIO: none comes.
#[fuchsia_async::run_singlethreaded(test)]
async fn a_host_short_of_room_refuses_grants_and_no_write() {
    use std::sync::atomic::Ordering;
    use storage_device::fake_device::Grants;
    const MIB: u64 = 1 << 20;
    // Formatted where nothing grants: the host makes a cell's filesystem.
    let grants = Arc::new(Grants::default());
    grants.room.store(u64::MAX, Ordering::Release);
    grants.granted.store(u64::MAX, Ordering::Release);
    let device = DeviceHolder::new(FakeDevice::new(32768, 4096).with_grants(grants.clone()));
    let filesystem = FxFilesystem::new_empty(device).await.expect("formatting");
    let root = root_volume((*filesystem).clone()).await.expect("the root volume");
    root.new_volume("test", NewChildStoreOptions::default()).await.unwrap();
    drop(root);
    filesystem.close().await.expect("closing");
    let device = filesystem.take_device().await;
    device.reopen(false);

    // Opened again, its host holds no grant, and has room for 40 of its 128 MiB.
    grants.granted.store(0, Ordering::Release);
    grants.room.store(40 * MIB, Ordering::Release);
    let filesystem = FxFilesystem::open(device).await.expect("opening");
    let root = root_volume((*filesystem).clone()).await.expect("the root volume");
    let volume = root.volume("test").await.unwrap();
    let dir = volume.root_directory_object_id();
    let fs = Fxfs::new((*filesystem).clone(), volume, false, Tested);
    let ino = fs.new_file(dir, b"filler").await;
    let mut at = 0;
    let refused = loop {
        match fs.write(ino, at, &vec![0x5a; MIB as usize]).await {
            Ok(()) => at += MIB,
            Err(error) => break error,
        }
    };
    assert!(FxfsError::NoSpace.matches(&refused), "{at} written, then {refused:#}");
    assert!(at > 0 && at < 40 * MIB, "{at} bytes written");
    assert!(grants.granted.load(Ordering::Acquire) <= 40 * MIB);
    // Page-cache dirty reservation is refused NoSpace too, cleanly.
    fs.make_room_dirty(MIB).await.expect("make_room_dirty while full");
    let dirty_refused = fs.reserve_dirty(ino, MIB).expect_err("dirty reserve past grant");
    assert!(FxfsError::NoSpace.matches(&dirty_refused), "{dirty_refused:#}");
    // Its journal goes on.
    fs.fsync().await.expect("syncing, the host full");
    // Unlinking while the host is still full frees room once synced, letting new writes land.
    fs.unlink(dir, b"filler", ino).await.expect("unlinking while full");
    fs.evict(ino, true);
    fs.sync().await.expect("syncing after unlink while full");
    let ino = fs.new_file(dir, b"filler2").await;
    fs.write(ino, 0, &vec![0x3c; 4 * MIB as usize])
        .await
        .expect("rewriting into freed room while full");
    fs.fsync().await.expect("syncing after unlink+rewrite while full");
    // And the host with room again, it writes past the old 40 MiB ceiling.
    grants.room.store(u64::MAX, Ordering::Release);
    let more = vec![0x5a; (4 * MIB) as usize];
    for i in 0..10u64 {
        fs.write(ino, (4 + i * 4) * MIB, &more).await.expect("writing past old limit, room again");
    }
    assert!(grants.granted.load(Ordering::Acquire) > 40 * MIB);
    fs.fsync().await.expect("syncing, room again");
    fs.stop_delayed().await.unwrap();
}

/// cladefs board 14982: after a guest deletes a large working set and flushes, `Allocator::give_back`
/// lowers its host grant back toward held + chunk once spare exceeds two chunks, returning the
/// standing disk pledge to the host.
#[fuchsia_async::run_singlethreaded(test)]
async fn a_grant_gives_room_back_after_freeing() {
    use std::sync::atomic::Ordering;
    use storage_device::fake_device::Grants;
    const MIB: u64 = 1 << 20;
    let grants = Arc::new(Grants::default());
    grants.room.store(u64::MAX, Ordering::Release);
    grants.granted.store(u64::MAX, Ordering::Release);
    let device = DeviceHolder::new(FakeDevice::new(65536, 4096).with_grants(grants.clone()));
    let filesystem = FxFilesystem::new_empty(device).await.expect("formatting");
    let root = root_volume((*filesystem).clone()).await.expect("the root volume");
    root.new_volume("test", NewChildStoreOptions::default()).await.unwrap();
    drop(root);
    filesystem.close().await.expect("closing");
    let device = filesystem.take_device().await;
    device.reopen(false);

    grants.granted.store(0, Ordering::Release);
    let filesystem = FxFilesystem::open(device).await.expect("opening");
    let root = root_volume((*filesystem).clone()).await.expect("the root volume");
    let volume = root.volume("test").await.unwrap();
    let dir = volume.root_directory_object_id();
    let fs = Fxfs::new((*filesystem).clone(), volume, false, Tested);
    let ino = fs.new_file(dir, b"big").await;
    let chunk = vec![0x77; (8 * MIB) as usize];
    for i in 0..20u64 {
        fs.write(ino, i * 8 * MIB, &chunk).await.expect("writing");
    }
    fs.fsync().await.expect("fsyncing big file");
    let peak = grants.granted.load(Ordering::Acquire);
    assert!(peak >= 160 * MIB, "peak grant {peak}");

    fs.unlink(dir, b"big", ino).await.expect("unlinking big");
    fs.evict(ino, true);
    fs.sync().await.expect("syncing after unlink");
    filesystem.allocator().freed().await.expect("waiting for background frees and give-back");
    let after = grants.granted.load(Ordering::Acquire);
    assert!(after < 128 * MIB && after < peak, "grant did not shrink: peak={peak}, after={after}");
    fs.stop_delayed().await.unwrap();
}

/// Reproducer: `Allocator::give_back` lowers `self.granted = target` BEFORE calling
/// `device.grant(target).await` and discards any error. If `device.grant` fails transiently
/// (e.g. stream reconnect), the host retains the old high standing grant while the guest believes
/// `self.granted == target`, so subsequent flushes never retry and leak host disk quota until
/// unmount.
#[fuchsia_async::run_singlethreaded(test)]
#[ignore = "board 15201: failed Allocator::give_back updates self.granted before RPC and permanently leaks host grant"]
async fn failed_give_back_retries_and_does_not_leak_host_grant() {
    use anyhow::anyhow;
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::atomic::{AtomicBool, Ordering};
    use storage_device::buffer::{BufferFuture, BufferRef, MutableBufferRef};
    use storage_device::fake_device::Grants;
    use storage_device::{Device, ExtentId, WriteOptions};

    struct FailGrantDevice {
        inner: FakeDevice,
        fail_next_grant: Arc<AtomicBool>,
    }

    impl Device for FailGrantDevice {
        fn allocate_buffer(&self, size: usize) -> BufferFuture<'_> {
            self.inner.allocate_buffer(size)
        }
        fn block_size(&self) -> u32 {
            self.inner.block_size()
        }
        fn block_count(&self) -> u64 {
            self.inner.block_count()
        }
        fn read<'life0, 'life1, 'async_trait>(
            &'life0 self,
            extent: ExtentId,
            offset: u64,
            buffer: MutableBufferRef<'life1>,
        ) -> Pin<Box<dyn Future<Output = Result<(), anyhow::Error>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            self.inner.read(extent, offset, buffer)
        }
        fn write_with_opts<'life0, 'life1, 'life2, 'async_trait>(
            &'life0 self,
            extent: ExtentId,
            offset: u64,
            buffer: BufferRef<'life1>,
            write_opts: WriteOptions<'life2>,
        ) -> Pin<Box<dyn Future<Output = Result<(), anyhow::Error>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            'life2: 'async_trait,
            Self: 'async_trait,
        {
            self.inner.write_with_opts(extent, offset, buffer, write_opts)
        }
        fn cell(&self) -> u64 {
            self.inner.cell()
        }
        fn next_sequence<'life0, 'async_trait>(
            &'life0 self,
        ) -> Pin<Box<dyn Future<Output = Result<u64, anyhow::Error>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            self.inner.next_sequence()
        }
        fn free<'life0, 'async_trait>(
            &'life0 self,
            extent: ExtentId,
        ) -> Pin<Box<dyn Future<Output = Result<(), anyhow::Error>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            self.inner.free(extent)
        }
        fn is_open(&self, extent: ExtentId) -> bool {
            self.inner.is_open(extent)
        }
        fn opened(&self, extent: ExtentId) {
            self.inner.opened(extent)
        }
        fn root<'life0, 'async_trait>(
            &'life0 self,
        ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, anyhow::Error>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            self.inner.root()
        }
        fn commit_root<'life0, 'life1, 'async_trait>(
            &'life0 self,
            root: &'life1 [u8],
        ) -> Pin<Box<dyn Future<Output = Result<(), anyhow::Error>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            self.inner.commit_root(root)
        }
        fn close<'life0, 'async_trait>(
            &'life0 self,
        ) -> Pin<Box<dyn Future<Output = Result<(), anyhow::Error>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            self.inner.close()
        }
        fn flush<'life0, 'async_trait>(
            &'life0 self,
        ) -> Pin<Box<dyn Future<Output = Result<(), anyhow::Error>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            self.inner.flush()
        }
        fn reopen(&self, read_only: bool) {
            self.inner.reopen(read_only)
        }
        fn is_read_only(&self) -> bool {
            self.inner.is_read_only()
        }
        fn grants(&self) -> bool {
            self.inner.grants()
        }
        fn grant<'life0, 'async_trait>(
            &'life0 self,
            ceiling: u64,
        ) -> Pin<Box<dyn Future<Output = Result<(), anyhow::Error>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            if self.fail_next_grant.swap(false, Ordering::AcqRel) {
                return Box::pin(async { Err(anyhow!("transient grant RPC failure")) });
            }
            self.inner.grant(ceiling)
        }
    }

    const MIB: u64 = 1 << 20;
    let grants = Arc::new(Grants::default());
    grants.room.store(u64::MAX, Ordering::Release);
    grants.granted.store(u64::MAX, Ordering::Release);
    let fail_next_grant = Arc::new(AtomicBool::new(false));
    let device = DeviceHolder::new(FailGrantDevice {
        inner: FakeDevice::new(65536, 4096).with_grants(grants.clone()),
        fail_next_grant: fail_next_grant.clone(),
    });
    let filesystem = FxFilesystem::new_empty(device).await.expect("formatting");
    let root = root_volume((*filesystem).clone()).await.expect("the root volume");
    root.new_volume("test", NewChildStoreOptions::default()).await.unwrap();
    drop(root);
    filesystem.close().await.expect("closing");
    let device = filesystem.take_device().await;
    device.reopen(false);

    grants.granted.store(0, Ordering::Release);
    let filesystem = FxFilesystem::open(device).await.expect("opening");
    let root = root_volume((*filesystem).clone()).await.expect("the root volume");
    let volume = root.volume("test").await.unwrap();
    let dir = volume.root_directory_object_id();
    let fs = Fxfs::new((*filesystem).clone(), volume, false, Tested);
    let ino = fs.new_file(dir, b"big").await;
    let chunk = vec![0x77; (8 * MIB) as usize];
    for i in 0..20u64 {
        fs.write(ino, i * 8 * MIB, &chunk).await.expect("writing");
    }
    fs.fsync().await.expect("fsyncing big file");
    let peak = grants.granted.load(Ordering::Acquire);
    assert!(peak >= 160 * MIB, "peak grant {peak}");

    // Free the large file, but fail the first `give_back` RPC transiently.
    fs.unlink(dir, b"big", ino).await.expect("unlinking big");
    fs.evict(ino, true);
    fail_next_grant.store(true, Ordering::Release);
    fs.sync().await.expect("syncing after unlink");
    filesystem.allocator().freed().await.expect("first give_back fails transiently");
    assert!(
        !fail_next_grant.load(Ordering::Acquire),
        "expected transient failure to be injected on give_back"
    );

    // Subsequent normal activity & flushes (with RPC healthy again) must retry and shrink the host
    // grant rather than leaking `peak` indefinitely.
    let small = fs.new_file(dir, b"small").await;
    fs.write(small, 0, &[0x11; 4096]).await.expect("writing small");
    fs.fsync().await.expect("fsyncing small");
    fs.unlink(dir, b"small", small).await.expect("unlinking small");
    fs.evict(small, true);
    fs.sync().await.expect("syncing after small unlink");
    filesystem.allocator().freed().await.expect("retry give_back after transient failure");

    let after = grants.granted.load(Ordering::Acquire);
    assert!(
        after < 128 * MIB && after < peak,
        "host grant leaked permanently after one transient give_back error: peak={peak}, after={after}"
    );
    fs.stop_delayed().await.unwrap();
}

/// cladefs hotbed review 253 (findings 1367, 1369, 1371, 1372):
/// - Concurrent writers crossing a 64 MiB grant boundary on an ample host never get spurious
///   `NoSpace` (TOCTOU between `make_room` and reservation).
/// - `set_device_size` shrink clamps `allocator.granted()`.
/// - `rotate_journal_span` fails `NoSpace` if the host refuses a grant for existing usage.
/// - Mounting onto a host that refuses even already-held usage fails `NoSpace` instead of
///   mounting with `granted == 0`.
#[fuchsia_async::run_singlethreaded(test)]
async fn grant_concurrent_writers_shrink_and_refusals() {
    use std::sync::atomic::Ordering;
    use storage_device::fake_device::Grants;
    const MIB: u64 = 1 << 20;

    let grants = Arc::new(Grants::default());
    grants.room.store(u64::MAX, Ordering::Release);
    grants.granted.store(u64::MAX, Ordering::Release);
    let device = DeviceHolder::new(FakeDevice::new(65536, 4096).with_grants(grants.clone()));
    let filesystem = FxFilesystem::new_empty(device).await.expect("formatting");
    let root = root_volume((*filesystem).clone()).await.expect("the root volume");
    root.new_volume("test", NewChildStoreOptions::default()).await.unwrap();
    drop(root);
    filesystem.close().await.expect("closing");
    let device = filesystem.take_device().await;
    device.reopen(false);

    // Finding 1369: remounting with zero host room must fail NoSpace rather than mounting with
    // granted == 0 via borrowing.
    grants.granted.store(0, Ordering::Release);
    grants.room.store(0, Ordering::Release);
    let err = match FxFilesystem::open(device).await {
        Ok(_) => panic!("mount with zero host room must fail"),
        Err(err) => err,
    };
    assert!(FxfsError::NoSpace.matches(&err), "expected NoSpace on zero-room mount, got {err:#}");

    // Re-create a fresh device for concurrent writers, shrink clamping, and rotate_journal_span.
    let grants = Arc::new(Grants::default());
    grants.room.store(u64::MAX, Ordering::Release);
    grants.granted.store(0, Ordering::Release);
    let device = DeviceHolder::new(FakeDevice::new(65536, 4096).with_grants(grants.clone()));
    let filesystem = FxFilesystem::new_empty(device).await.expect("formatting");
    let root = root_volume((*filesystem).clone()).await.expect("the root volume");
    let volume = root.new_volume("test", NewChildStoreOptions::default()).await.unwrap();
    let dir = volume.root_directory_object_id();
    let fs = Arc::new(Fxfs::new((*filesystem).clone(), volume, false, Tested));

    // Finding 1367: concurrent writers crossing the 64 MiB grant boundary must all succeed.
    let mut writers = Vec::new();
    for w in 0..4u64 {
        let fs = fs.clone();
        writers.push(async move {
            let name = format!("w{w}");
            let ino = fs.new_file(dir, name.as_bytes()).await;
            let chunk = vec![(w as u8) ^ 0xaa; (4 * MIB) as usize];
            for i in 0..5u64 {
                fs.write(ino, i * 4 * MIB, &chunk)
                    .await
                    .unwrap_or_else(|e| panic!("writer {w} chunk {i} failed: {e:#}"));
            }
            // Exercise dirty-reservation grant path concurrently too.
            fs.reserve_dirty_with_grant(ino, MIB)
                .await
                .unwrap_or_else(|e| panic!("writer {w} reserve_dirty failed: {e:#}"));
            fs.release_dirty(ino, MIB);
        });
    }
    futures::future::join_all(writers).await;
    assert!(filesystem.allocator().granted() >= 80 * MIB);

    // Finding 1372: shrinking device size clamps `allocator.granted()`.
    let shrunk = 128 * MIB;
    filesystem.allocator().set_device_size(shrunk).expect("shrink device size");
    assert!(
        filesystem.allocator().granted() <= shrunk,
        "granted {} > shrunk {shrunk}",
        filesystem.allocator().granted()
    );

    // Finding 1369: `rotate_journal_span` after `set_cell` must fail NoSpace if host refuses grant.
    grants.granted.store(0, Ordering::Release);
    grants.room.store(0, Ordering::Release);
    filesystem.allocator().set_cell(2);
    assert_eq!(filesystem.allocator().granted(), 0);
    let err = filesystem.rotate_journal_span().await.expect_err("rotate with full host must fail");
    assert!(FxfsError::NoSpace.matches(&err), "expected NoSpace from rotate_journal_span: {err:#}");

    grants.room.store(u64::MAX, Ordering::Release);
    fs.stop_delayed().await.unwrap();
}

/// cladefs hotbed review 253 (finding 1371): with guest-sized `reclaim_size` (8 MiB > 1 MiB
/// `RESERVED_SPACE`), repeated borrowing transactions (`setattr`) + `fsync` on a full grant must
/// trigger compaction cleanly and never push journal bytes past the host grant ceiling.
#[fuchsia_async::run_singlethreaded(test)]
async fn borrowing_transactions_with_large_reclaim_size_stay_within_grant() {
    use fxfs::filesystem::FxFilesystemBuilder;
    use fxfs::object_store::journal::JournalOptions;
    use std::sync::atomic::Ordering;
    use storage_device::fake_device::Grants;
    const MIB: u64 = 1 << 20;

    let grants = Arc::new(Grants::default());
    grants.room.store(u64::MAX, Ordering::Release);
    grants.granted.store(u64::MAX, Ordering::Release);
    let device = DeviceHolder::new(FakeDevice::new(32768, 4096).with_grants(grants.clone()));
    let filesystem = FxFilesystem::new_empty(device).await.expect("formatting");
    let root = root_volume((*filesystem).clone()).await.expect("the root volume");
    root.new_volume("test", NewChildStoreOptions::default()).await.unwrap();
    drop(root);
    filesystem.close().await.expect("closing");
    let device = filesystem.take_device().await;
    device.reopen(false);

    // Mount with guest-like 8 MiB `reclaim_size` and a tight 16 MiB host room.
    grants.granted.store(0, Ordering::Release);
    grants.room.store(16 * MIB, Ordering::Release);
    let filesystem = FxFilesystemBuilder::new()
        .journal_options(JournalOptions { reclaim_size: 8 * MIB, ..Default::default() })
        .open(device)
        .await
        .expect("opening");
    let root = root_volume((*filesystem).clone()).await.expect("the root volume");
    let volume = root.volume("test").await.unwrap();
    let dir = volume.root_directory_object_id();
    let fs = Fxfs::new((*filesystem).clone(), volume, false, Tested);

    // Fill the filesystem until the host grant refuses further data writes.
    let ino = fs.new_file(dir, b"filler").await;
    let mut at = 0;
    loop {
        match fs.write(ino, at, &vec![0x42; MIB as usize]).await {
            Ok(()) => at += MIB,
            Err(err) if FxfsError::NoSpace.matches(&err) => break,
            Err(err) => panic!("unexpected error while filling: {err:#}"),
        }
    }
    fs.fsync().await.expect("initial fsync when full");

    // Now run 400 borrowing `setattr` + `fsync` cycles (> 1.6 MiB of padded 4 KiB journal blocks,
    // exceeding 1 MiB `RESERVED_SPACE`). Compaction must keep journal bytes inside the grant.
    for i in 0..400u32 {
        let set =
            SetAttr { valid: SET_MODE, mode: S_IFREG | 0o600 | (i & 0o77), ..SetAttr::default() };
        fs.setattr(ino, &set)
            .await
            .unwrap_or_else(|e| panic!("borrowing setattr {i} failed on full grant: {e:#}"));
        fs.fsync().await.unwrap_or_else(|e| panic!("fsync {i} failed on full grant: {e:#}"));
    }
    assert!(grants.granted.load(Ordering::Acquire) <= 16 * MIB);
    fs.stop_delayed().await.unwrap();
}
