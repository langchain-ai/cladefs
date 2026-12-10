// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

use super::*;
use crate::cache;
use crate::dax::{Access, SecondStage};
use crate::pages::{PhysLocation, page_size};
use futures::executor::block_on;

const BLOCK: usize = OpenCell::BLOCK_SIZE as usize;

/// A new open cell of `capacity` bytes, in a directory of its own, kept in a memory bucket of
/// the directory's, which the open cells made in it share.
async fn cell(capacity: u64) -> (OpenCell, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    (made(&dir.path().join("store"), capacity).await, dir)
}

/// A new cell directory at `path`, of `capacity` bytes, kept in the memory bucket of the
/// directory `path` is in ([`cell`]).
async fn made(path: &Path, capacity: u64) -> OpenCell {
    let named = path.parent().unwrap().file_name().unwrap().to_string_lossy().into_owned();
    Opening::here()
        .unwrap()
        .create_kept(path, capacity, CellOf::New(0), &format!("memory:///{named}"))
        .await
        .unwrap()
}

/// A new open cell, as [`cell`] makes, whose uploader uploads nothing until a commit waits for
/// it or the hour is up: what commits made local alone ([`committed_here`]) seal
/// stays in its files, rather than leave for the bucket (TASK-165.9).
async fn held(capacity: u64) -> (OpenCell, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let named = dir.path().file_name().unwrap().to_string_lossy().into_owned();
    let keeping = local_cell::upload::Options {
        interval: std::time::Duration::from_secs(3600),
        ..Default::default()
    };
    let url = format!("memory:///{named}");
    let cell = host_cell::new_alone();
    let held = Opening::here()
        .unwrap()
        .with_keeping(keeping)
        .create_kept(dir.path().join("store"), capacity, CellOf::Named(cell), &url)
        .await;
    (held.unwrap(), dir)
}

/// Commits what `cell` wrote, local alone: its uploader not waited for.
async fn committed_here(cell: &OpenCell) {
    cell.commit_ordered(None).await.unwrap();
    cell.flush().await.unwrap();
}

fn id(cell: &OpenCell, sequence: u64) -> ExtentId {
    ExtentId { cell: cell.cell().id, sequence }
}

/// `len` bytes of `byte` plus their offset modulo 251.
fn pattern(byte: u8, len: usize) -> Vec<u8> {
    (0..len).map(|i| byte ^ (i % 251) as u8).collect()
}

async fn write(cell: &OpenCell, extent: ExtentId, offset: u64, data: &[u8]) -> Result<()> {
    // In two buffers, as a request's descriptors may hold it.
    let (first, second) = data.split_at(data.len() / 2);
    cell.write(extent, offset, &[VolatileSlice::from(first), VolatileSlice::from(second)]).await
}

async fn read(cell: &OpenCell, extent: ExtentId, offset: u64, len: usize) -> Result<Vec<u8>> {
    let mut data = vec![0; len];
    let (first, second) = data.split_at_mut(BLOCK.min(len));
    cell.read(extent, offset, &mut [VolatileSliceMut::from(first), VolatileSliceMut::from(second)])
        .await?;
    Ok(data)
}

/// TASK-411.3: an open cell of a tenant whose KEK the host's KMS holds (`CLADEFS_KMS`, set here
/// as the test's process's): its cell made encrypted, its cell given a DEK, and no byte of what
/// it wrote in its bucket; read back, and opened again. TASK-411.4: its fork
/// into a new cell keeps the DEK it inherits rewrapped under its own cell's KEK, and reads what
/// it inherits. TASK-411.28: a tenant with no KEK there gets no open cell, refused as destroyed
/// (`EACCES`), and the open cell, the common tenant's, forks into no cell of its (`EACCES`),
/// nothing made.
#[tokio::test(flavor = "multi_thread")]
async fn encrypted_cells_serve_reopen_and_fork_into_encrypted_cells_alone() {
    let keys = tempfile::tempdir().unwrap();
    let kms = extent_keys::kms::LocalKms::open(keys.path().join("kms")).unwrap();
    kms.create(5).unwrap();
    kms.create(host_cell::DEFAULT_TENANT).unwrap();
    crate::bucket::set_kms(Arc::new(kms)).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("store");
    let cell = Opening::here().unwrap().create(&path, 1 << 20, CellOf::New(5)).await.unwrap();
    assert!(!cell.local.keys().is_empty());
    let cell = Arc::new(cell);
    let a = id(&cell, 1);
    let data = crate::test_data::noise(1, 2 * BLOCK);
    write(&cell, a, 0, &data).await.unwrap();
    cell.commit(Some(b"root")).await.unwrap();
    assert_eq!(read(&cell, a, 0, 2 * BLOCK).await, Ok(data.clone()));
    // Nothing of it in the bucket: every file under the open cell's own, as on the disk, what
    // the open cell's page cache holds written there first (TASK-433).
    let objects = host_fs::may_block(|| {
        local_cell::pages::shared().write_back_all().unwrap();
        let bucket = dir.path().join("store.bucket");
        let mut files = vec![bucket.clone()];
        let mut objects = 0;
        while let Some(at) = files.pop() {
            match host_fs::is_dir(&at).unwrap() {
                true => files.extend(host_fs::read_dir(&at).unwrap().map(|e| e.unwrap().path())),
                false => {
                    let bytes = host_fs::read(&at).unwrap();
                    let held = bytes.windows(64).any(|window| window == &data[..64]);
                    assert!(!held, "{} holds the cell's data", at.display());
                    objects += 1;
                }
            }
        }
        objects
    });
    assert!(objects > 3, "{objects} objects");
    let child = host_cell::fork_child(cell.cell());
    cell.fork_to(dir.path().join("fork"), child).await.unwrap();
    let fork = OpenCell::open(dir.path().join("fork")).await.unwrap();
    assert_eq!(read(&fork, a, 0, 2 * BLOCK).await, Ok(data.clone()));
    let record = bucket_cell::head::get(&**fork.bucket(), child).await;
    let record = record.unwrap().unwrap();
    let inherited: Vec<_> = record.inherited.iter().map(|had| had.cell).collect();
    assert_eq!((record.deks.len(), inherited), (1, vec![cell.cell()]));
    drop(fork);
    let cell_id = cell.cell();
    drop(Arc::into_inner(cell).unwrap());
    let cell = OpenCell::open(&path).await.unwrap();
    assert_eq!((cell.cell(), cell.root()), (cell_id, Ok(b"root".to_vec())));
    assert_eq!(read(&cell, a, 0, 2 * BLOCK).await, Ok(data));

    // An open cell of a tenant with no KEK there: none, its cell refused, as destroyed.
    let none =
        Opening::here().unwrap().create(dir.path().join("none"), 1 << 20, CellOf::New(6)).await;
    let refused = none.err().expect("a cell of a tenant with no KEK");
    assert_eq!(refused.errno(), Some(Errno::EACCES), "{refused:#}");
    assert!(format!("{refused:#}").contains("tenant 6: no KEK in the KMS"), "{refused:#}");

    // The default tenant's, encrypted, into a cell of a tenant with no KEK.
    let common = dir.path().join("common");
    let common = Opening::here()
        .unwrap()
        .create(&common, 1 << 20, CellOf::New(host_cell::DEFAULT_TENANT))
        .await;
    let common = common.unwrap();
    assert!(!common.local.keys().is_empty());
    write(&common, id(&common, 1), 0, &pattern(2, BLOCK)).await.unwrap();
    common.commit(None).await.unwrap();
    let into = crate::host_cell::named(6);
    let refused = common.fork_to(dir.path().join("into-none"), into).await.unwrap_err();
    assert_eq!(refused.errno(), Some(Errno::EACCES), "{refused:#}");
    assert!(!host_fs::may_block(|| host_fs::exists(&dir.path().join("into-none")).unwrap()));
    let found = bucket_cell::head::get(&**common.bucket(), into).await;
    assert_eq!(found.unwrap(), None);
}

/// TASK-411.18: an open cell of a tenant whose KEK is a key in Google Cloud KMS, `CLADEFS_KMS`
/// naming it as a host is configured (`gcp-kms://...`): its cell made encrypted, its KEK
/// wrapped by the tenant's key, which unwraps it to the KEK its cell's DEK is wrapped under;
/// written, read back, opened again and forked into an encrypted cell. Skipped, saying why,
/// without an access token (`extent_keys::testing::gcp`).
#[tokio::test(flavor = "multi_thread")]
async fn encrypted_cells_open_through_google_cloud_kms() {
    let test = "encrypted_cells_open_through_google_cloud_kms";
    let Some(admin) = extent_keys::testing::gcp::Admin::from_env(test) else { return };
    let url = admin.url("fxdax-test-{tenant}", None);
    admin.key("fxdax-test-5").await;
    // SAFETY: nextest runs each test in a process of its own, this one's other threads not
    // reading the environment yet.
    unsafe { std::env::set_var("CLADEFS_KMS", &url) };
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("store");
    let cell = Opening::here().unwrap().create(&path, 1 << 20, CellOf::New(5)).await.unwrap();
    let dek = *cell.local.keys().encrypting().0.expose();
    let a = id(&cell, 1);
    let data = crate::test_data::noise(1, 2 * BLOCK);
    write(&cell, a, 0, &data).await.unwrap();
    cell.commit(Some(b"root")).await.unwrap();
    assert_eq!(read(&cell, a, 0, 2 * BLOCK).await, Ok(data.clone()));

    let cell_id = cell.cell();
    let bucket = cell.bucket().clone();
    let object = bucket_cell::head::get(&*bucket, cell_id).await;
    let object = object.unwrap().unwrap();
    let [kek] = &object.keks[..] else { panic!("{:?}", object.keks) };
    assert!(kek.wrapped.0.starts_with(b"fxkr\x01\x07gcp-kms"), "{:?}", kek.wrapped);
    let kms = extent_keys::kms::from_url(&url).unwrap();
    let unwrapped = kms.unwrap_dyn(5, &kek.wrapped).await;
    let unwrapped = unwrapped.unwrap();
    let record = bucket_cell::head::get(&*bucket, cell_id).await;
    let record = record.unwrap().unwrap();
    let wrapped_dek = bucket_cell::keys::unwrap_dek(&unwrapped, cell_id, &record.deks[0]);
    assert_eq!(wrapped_dek.unwrap().expose(), &dek);
    let other = kms.unwrap_dyn(6, &kek.wrapped).await;
    assert_eq!(
        other.map(drop).unwrap_err().to_string(),
        "tenant 6: not authentic: a wrapped key, wrapped under another key"
    );

    drop(cell);
    let cell = OpenCell::open(&path).await.unwrap();
    assert_eq!((cell.cell(), cell.root()), (cell_id, Ok(b"root".to_vec())));
    assert_eq!(read(&cell, a, 0, 2 * BLOCK).await, Ok(data.clone()));
    let child = host_cell::fork_child(cell.cell());
    cell.fork_to(dir.path().join("fork"), child).await.unwrap();
    let fork = OpenCell::open(dir.path().join("fork")).await.unwrap();
    assert!(!fork.local.keys().is_empty());
    assert_eq!(read(&fork, a, 0, 2 * BLOCK).await, Ok(data));
}

/// TASK-153.16: a panic holding a lock of the open cell's, as a lazily made resource's `expect`
/// was in TASK-104, TASK-105 and TASK-150.20, halts the open cell: what it was serving, and
/// each request after it, fails with `EIO`, rather than panicking at the lock's poison; those
/// that take none of the locks the panic held too, so that nothing reads what it left half
/// done. Closed, the open cell opens anew as of its last commit, and serves.
#[tokio::test(flavor = "multi_thread")]
async fn a_panic_holding_a_lock_halts_the_open_cell() {
    let (cell, dir) = cell(1 << 26).await;
    let ps = page_size();
    let window = cell.create_dax_window(2 * ps, None).unwrap();
    let (sealed, open, next) = (id(&cell, 1), id(&cell, 2), id(&cell, 3));
    write(&cell, sealed, 0, &pattern(1, BLOCK)).await.unwrap();
    cell.commit(None).await.unwrap();
    write(&cell, open, 0, &pattern(2, BLOCK)).await.unwrap();

    crate::halt::tests::panic_holding("opening");
    let data = pattern(3, BLOCK);
    let writing = std::panic::AssertUnwindSafe(write(&cell, open, 0, &data));
    let panicked = futures::FutureExt::catch_unwind(writing).await;
    assert!(panicked.is_err(), "the write didn't panic");
    assert!(cell.is_halted());
    assert_eq!(read(&cell, open, 0, BLOCK).await, Err(Errno::EIO));
    assert_eq!(read(&cell, sealed, 0, BLOCK).await, Err(Errno::EIO));
    assert_eq!(write(&cell, next, 0, &pattern(4, BLOCK)).await, Err(Errno::EIO));
    assert_eq!(cell.free(sealed), Err(Errno::EIO));
    assert_eq!(cell.commit(None).await, Err(Errno::EIO));
    // The window's, which the panic didn't hold.
    assert_eq!(cell.map(sealed, 0, ps, ps).await, Err(Errno::EIO));
    assert_eq!(cell.unmap(0, ps), Err(Errno::EIO));
    assert_eq!(cell.window_mappings(), Err(Errno::EIO));
    // Not quiescent, as far as anyone knows.
    assert_eq!(cell.is_quiescent(), Err(Errno::EIO));
    // Nor what the control API changes of it: its capacity, its versions (TASK-611).
    let committed = cell.local.last_commit().unwrap();
    assert_eq!(cell.set_capacity(1 << 27).await, Err(Errno::EIO));
    let dropped = cell.drop_versions(&[1].into()).await.map_err(|err| err.errno());
    assert_eq!(dropped, Err(Some(Errno::EIO)));
    let shared = cell.share_version(1, true).await.map_err(|err| err.errno());
    assert_eq!(shared, Err(Some(Errno::EIO)));
    assert_eq!(cell.local.last_commit().unwrap(), committed, "the halted open cell committed");
    drop((window, cell));

    let cell = OpenCell::open(dir.path().join("store")).await.unwrap();
    assert!(!cell.is_halted());
    assert_eq!(read(&cell, sealed, 0, BLOCK).await, Ok(pattern(1, BLOCK)));
    assert_eq!(read(&cell, open, 0, BLOCK).await, Err(Errno::ENOENT));
    write(&cell, next, 0, &pattern(5, BLOCK)).await.unwrap();
    cell.commit(None).await.unwrap();
    assert_eq!(read(&cell, next, 0, BLOCK).await, Ok(pattern(5, BLOCK)));
}

/// TASK-50.3: makes a cell directory at `path` of `extents` sealed extents of a MiB each, and
/// opens it in `arena`, with a window mapping them all, read-only.
async fn mapped_extents(path: &Path, extents: u64, arena: &Arc<Arena>) -> (OpenCell, DaxWindow) {
    const EXTENT: u64 = 1 << 20;
    let cell = OpenCell::create(path, 1 << 30).await.unwrap();
    for sequence in 1..=extents {
        write(&cell, id(&cell, sequence), 0, &pattern(sequence as u8, EXTENT as usize))
            .await
            .unwrap();
    }
    cell.commit(None).await.unwrap();
    drop(cell);
    let cell = Opening::here().unwrap().arena(Some(arena.clone())).open(path).await.unwrap();
    let window = cell.create_dax_window(extents * EXTENT, None).unwrap();
    for sequence in 1..=extents {
        cell.map(id(&cell, sequence), 0, EXTENT, (sequence - 1) * EXTENT).await.unwrap();
    }
    (cell, window)
}

/// TASK-602 (board 2600): an extent the guest MAPs over its own range, again and again, as a
/// guest rebinding a file's blocks does, is on its window set once (spec rule registerOnce):
/// its window list had an entry a MAP, every one of them visited by each of its evictions. A
/// window that maps it anew after it unmapped it all is on it once again; one unmapped, off it.
#[tokio::test(flavor = "multi_thread")]
async fn maps_over_an_extents_own_range_put_its_window_on_it_once() {
    const EXTENT: u64 = 1 << 20;
    let dir = tempfile::tempdir().unwrap();
    let held = Arena::new().unwrap();
    let (cell, window) = mapped_extents(&dir.path().join("store"), 2, &held).await;
    for _ in 0..1000 {
        cell.map(id(&cell, 1), 0, EXTENT, 0).await.unwrap();
    }
    block_on(window.fault(0, Access::Read)).unwrap();
    let cached = cache::find(held.id(), id(&cell, 1)).expect("extent 1 cached");
    assert_eq!(cached.windows_held(), 1, "MAPs over its own range");
    // Over the other extent's range, and back.
    cell.map(id(&cell, 1), 0, EXTENT, EXTENT).await.unwrap();
    cell.unmap(0, EXTENT).unwrap();
    cell.map(id(&cell, 1), 0, EXTENT, 0).await.unwrap();
    assert_eq!(cached.windows_held(), 1, "mapped twice, then once");
    cell.unmap(0, 2 * EXTENT).unwrap();
    assert_eq!(cached.windows_held(), 0, "unmapped");
}

/// cladefs: a byte the host's disk damaged in a sealed extent's file, in a part stored
/// compressed or raw, fails the page-ins of the part, and so the faults on it and the guest's
/// reads of it, rather than mapping or giving another byte; the extent's other parts read as
/// written (TASK-153.11).
#[tokio::test(flavor = "multi_thread")]
async fn flipped_bytes_fail_page_ins_and_reads() {
    let (cell, dir) = held(64 << 20).await;
    let ps = page_size();
    let part = extent_frame::PART;
    // Large enough to be stored on their own, in four parts: compressed, and raw.
    let len = 4 * part as usize;
    let contents = [
        (id(&cell, 1), pattern(5, len), extent_frame::Encoding::Zstd),
        (id(&cell, 2), crate::test_data::noise(2, len), extent_frame::Encoding::Raw),
    ];
    for (extent, data, _) in &contents {
        write(&cell, *extent, 0, data).await.unwrap();
    }
    let window = cell.create_dax_window(2 * len as u64, None).unwrap();
    committed_here(&cell).await;
    for (at, (extent, data, encoding)) in contents.iter().enumerate() {
        // A byte of its third part, as stored: itself if raw, else the middle of the part's.
        let path = dir.path().join(format!(
            "store/extents/{}/{}",
            base32_id::Padded(extent.cell),
            base32_id::Padded(extent.sequence)
        ));
        let mut bytes = host_fs::may_block(|| host_fs::read(&path)).unwrap();
        let parts = extent_frame::Parts::of(&bytes, &extent_frame::NoKeys).unwrap();
        let opened = parts.part(2).unwrap();
        let (place, stored) = (opened.place, opened.stored);
        assert_eq!(stored.encoding, *encoding);
        let offset = place.start + 5 * ps + 7;
        let byte = match stored.encoding {
            extent_frame::Encoding::Raw => stored.offset + (offset - place.start),
            extent_frame::Encoding::Zstd => stored.offset + stored.len / 2,
        };
        bytes[byte as usize] ^= 0x10;
        host_fs::may_block(|| host_fs::write(&path, bytes)).unwrap();
        // Damaged behind the open cell's back: what the open cell's page cache holds of it,
        // clean, goes, so that its reads read the disk (TASK-433).
        local_cell::pages::shared().evict_to(0);

        let start = at as u64 * len as u64;
        cell.map(*extent, 0, len as u64, start).await.unwrap();
        let page = offset / ps * ps;
        assert_eq!(block_on(window.fault(start + page, Access::Read)), Err(Errno::EIO));
        assert_eq!(read(&cell, *extent, page, BLOCK).await, Err(Errno::EIO));
        assert_eq!(read(&cell, *extent, 0, len).await, Err(Errno::EIO));
        // Its first part is whole.
        block_on(window.fault(start, Access::Read)).unwrap();
        // SAFETY: The test faulted the page in, and nothing else accesses it.
        let first = unsafe {
            std::slice::from_raw_parts(window.host_base().add(start as usize), ps as usize)
        };
        assert!(*first == data[..ps as usize], "{extent:?}'s first page maps other data");
        assert_eq!(read(&cell, *extent, 0, BLOCK).await, Ok(data[..BLOCK].to_vec()));
    }
}

/// TASK-77: what a guest asks of its open cell is untrusted: any sequence of its requests, at
/// offsets past the window's end and the extents' or at the ends of a u64, fails or doesn't,
/// and panics nothing, and an extent it can't name reads as it was written. Seeded by
/// proptest, which says the sequence if one fails.
#[test]
fn serves_whatever_a_guest_asks() {
    use proptest::prelude::*;
    use proptest::test_runner::{Config, TestRunner};

    const WINDOW: u64 = 1 << 20;
    /// The first sequence no request names.
    const KEPT: u64 = 1 << 20;
    #[derive(Debug, Clone)]
    enum Request {
        Write(u64, u64, usize),
        Read(u64, u64, usize),
        Map(u64, u64, u64, u64),
        Unmap(u64, u64),
        Commit,
        Free(u64),
        Fork,
    }
    let at = || {
        prop_oneof![
            (0u64..64).prop_map(|page| page * BLOCK as u64),
            0u64..WINDOW,
            (0u64..4096).prop_map(|back| u64::MAX - back),
            any::<u64>(),
        ]
    };
    let sequence = || 0u64..16;
    let bytes = || 0usize..4 * BLOCK;
    // Those an open cell serves: of a few extents, whole blocks and pages, as a guest's are,
    // each of the others' extents, so that what one writes the next finds open, or sealed.
    let ps = page_size();
    let few = || 0u64..4;
    let page = move || (0u64..16).prop_map(move |page| page * ps);
    let request = prop_oneof![
        8 => (few(), page(), 1usize..4).prop_map(|(e, at, n)| Request::Write(e, at, n * BLOCK)),
        8 => (few(), page(), 1u64..4, page())
            .prop_map(move |(e, at, pages, to)| Request::Map(e, at, pages * ps, to)),
        8 => (sequence(), at(), bytes()).prop_map(|(e, at, len)| Request::Write(e, at, len)),
        8 => (sequence(), at(), bytes()).prop_map(|(e, at, len)| Request::Read(e, at, len)),
        8 => (sequence(), at(), at(), at())
            .prop_map(|(e, at, len, to)| Request::Map(e, at, len, to)),
        8 => (at(), at()).prop_map(|(to, len)| Request::Unmap(to, len)),
        8 => Just(Request::Commit),
        8 => sequence().prop_map(Request::Free),
        1 => Just(Request::Fork),
    ];
    let config = Config { cases: 200, failure_persistence: None, ..Config::default() };
    // Each case's requests awaited on the test's runtime, its outermost entry.
    let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
    TestRunner::new(config)
        .run(&proptest::collection::vec(request, 1..64), |requests| {
            runtime.block_on(async {
                // Room for every extent it may open, so that nothing it did may fail a commit.
                let (cell, dir) = cell(1 << 27).await;
                let stage = Arc::new(RunRecordingSecondStage::default());
                let _window = cell.create_dax_window(WINDOW, Some(stage)).unwrap();
                let kept = id(&cell, KEPT);
                write(&cell, kept, 0, &pattern(9, BLOCK)).await.unwrap();
                cell.commit(None).await.unwrap();
                let mut forks = (1u64..).map(|fork| (dir.path().join(fork.to_string()), fork));
                for request in requests {
                    let extent = |sequence| id(&cell, sequence);
                    // Failing or not as it may: what it may not do is panic.
                    let _ = match request {
                        Request::Write(e, at, len) => {
                            write(&cell, extent(e), at, &vec![1; len]).await
                        }
                        Request::Read(e, at, len) => {
                            read(&cell, extent(e), at, len).await.map(drop)
                        }
                        Request::Map(e, at, len, to) => cell.map(extent(e), at, len, to).await,
                        Request::Unmap(to, len) => cell.unmap(to, len),
                        Request::Commit => cell.commit(None).await,
                        Request::Free(e) => cell.free(extent(e)),
                        Request::Fork => {
                            let (path, fork) = forks.next().unwrap();
                            cell.fork_to(
                                path,
                                crate::CellId { id: cell.cell().id + fork, ..cell.cell() },
                            )
                            .await
                            .map_err(|_| Errno::EIO)
                        }
                    };
                }
                // Nor leave a commit it can't make: a wedged open cell's guest gets nothing
                // more done.
                prop_assert_eq!(cell.commit(None).await, Ok(()));
                prop_assert_eq!(read(&cell, kept, 0, BLOCK).await, Ok(pattern(9, BLOCK)));
                Ok(())
            })
        })
        .unwrap();
}

/// A second stage recording the runs it maps: their offsets and lengths.
#[derive(Default)]
struct RunRecordingSecondStage(std::sync::Mutex<Vec<(u64, u64)>>);

impl SecondStage for RunRecordingSecondStage {
    fn map(&self, offset: u64, _: PhysLocation, len: u64) {
        self.0.lock().unwrap().push((offset, len));
    }

    fn unmap(&self, _: u64, _: u64, _: crate::dax::Private) {}
}

/// TASK-234: an extent of a public base its publisher's open cell, open in its tenant's arena, has
/// cached is read into the default arena, which a public base's pages are of, from those pages,
/// not paged in again, and they go: one copy, the default arena's, which the publisher's open cell
/// reads from then on.
#[tokio::test(flavor = "multi_thread")]
async fn a_public_bases_extent_its_publisher_has_cached_moves_to_the_default_arena() {
    let dir = tempfile::tempdir().unwrap();
    let ps = page_size();
    let len = 4 * extent_frame::PART as usize;
    let data = pattern(7, len);
    let (publisher_path, base) = (dir.path().join("publisher"), dir.path().join("base"));
    let publisher = made(&publisher_path, 1 << 24).await;
    let extent = id(&publisher, 1);
    write(&publisher, extent, 0, &data).await.unwrap();
    publisher.commit(None).await.unwrap();
    publisher.fork_to(&base, crate::host_cell::fork_child(publisher.cell())).await.unwrap();
    drop(publisher);
    let opened = OpenCell::open(&base).await.unwrap();
    host_fs::may_block(|| opened.make_public().unwrap());
    drop(opened);
    let tenant = Arena::new().unwrap();
    let publisher =
        Opening::here().unwrap().arena(Some(tenant.clone())).open(&publisher_path).await.unwrap();
    // The publisher's VM maps its first page, from the tenant's copy.
    let window = publisher.create_dax_window(len as u64, None).unwrap();
    publisher.map(extent, 0, len as u64, 0).await.unwrap();
    block_on(window.fault(0, Access::Read)).unwrap();
    assert_eq!(read(&publisher, extent, 0, len).await, Ok(data.clone()));
    let pages = len as u64 / ps;
    let held = |arena| cache::find(arena, extent).map(|cached| cached.held());
    assert_eq!(held(tenant.id()), Some(pages));

    let public = OpenCell::open(&base).await.unwrap();
    let public_window = public.create_dax_window(len as u64, None).unwrap();
    let page_ins = stats::stats().page_ins;
    // Moved as the base maps it, so that its MAP maps every page, none faulted on: moved as
    // asked for, the first sandbox on the Linux tree took 4,422 faults (GCE r991).
    public.map(extent, 0, len as u64, 0).await.unwrap();
    assert_eq!((held(ArenaId::DEFAULT), held(tenant.id())), (Some(pages), None));
    assert_eq!(read(&public, extent, 0, len).await, Ok(data.clone()));
    assert_eq!(stats::stats().page_ins - page_ins, 0, "paged in again");
    drop(public_window);

    assert_eq!(read(&publisher, extent, 0, len).await, Ok(data.clone()));
    // Its window, the tenant's page evicted from it, faults onto the default arena's.
    block_on(window.fault(0, Access::Read)).unwrap();
    // SAFETY: The test faulted the page in, and nothing writes it.
    let mapped = unsafe { std::slice::from_raw_parts(window.host_base(), ps as usize) };
    assert!(mapped == &data[..ps as usize], "the publisher's window maps other data");
    assert_eq!(stats::stats().page_ins - page_ins, 0, "the publisher paged in again");
    let copies = cache::keys().into_iter().filter(|(_, cached)| *cached == extent).count();
    assert_eq!(copies, 1);
}

fn incompressible(seed: u64, len: usize) -> Vec<u8> {
    let mut state = seed.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut out = Vec::with_capacity(len);
    while out.len() < len {
        state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^= z >> 31;
        let bytes = z.to_le_bytes();
        let take = bytes.len().min(len - out.len());
        out.extend_from_slice(&bytes[..take]);
    }
    out
}

/// TASK-702.3: a fork of a version opened for a guest fetches what its tenant's evidence of the
/// version predicts into the host's cache, ahead of its guest: the parts of the extents its
/// open cell holds alone, not those of one the version holds and the fork freed. Its guest's
/// boot is measured against the prediction.
#[tokio::test(flavor = "multi_thread")]
async fn forks_of_a_version_fetch_their_prediction_ahead() {
    use bucket_cell::evidence::UNIT;
    let (base, dir) = cell(64 << 20).await;
    let extent = id(&base, 1);
    // Incompressible so the 4-part extent stays larger than the 64 KiB tail GET and exercises
    // selective per-part prefetching of only the two predicted units (board 16871).
    write(&base, extent, 0, &incompressible(5, 4 * UNIT as usize)).await.unwrap();
    // An extent the version holds, which the second fork frees.
    let freed = id(&base, 2);
    write(&base, freed, 0, &pattern(6, UNIT as usize)).await.unwrap();
    base.commit(None).await.unwrap();
    let at = dir.path().join("version");
    base.uploaded_version_at(&at).await.unwrap();
    drop(base);
    let version = Opening::here().unwrap().for_host().open(&at).await.unwrap();
    let fork = async |name: &str| {
        let path = dir.path().join(name);
        version.fork_to(&path, host_cell::named(5)).await.unwrap();
        path
    };
    let (first, second) = (fork("first").await, fork("second").await);

    // The first boot reads two of the extent's units, and the other extent's.
    let one = OpenCell::open(&first).await.unwrap();
    let now = std::time::Instant::now();
    let at = |ms| now + std::time::Duration::from_millis(ms);
    one.guest_read(extent, 3 * UNIT, 1, at(1));
    one.guest_read(extent, UNIT, 1, at(2));
    one.guest_read(freed, 0, 1, at(3));
    one.close().await;
    let worked_on = Opening::here().unwrap().for_host().open(&second).await.unwrap();
    worked_on.free(freed).unwrap();
    worked_on.commit(None).await.unwrap();
    worked_on.close().await;

    // The next, opened where the host keeps the parts it fetches, fetches the two ahead.
    crate::evidence::forget();
    let cache =
        host_fs::may_block(|| bucket_cell::cache::Cache::open(&dir.path().join("cache"), 1 << 30))
            .unwrap();
    let cache = Arc::new(cache);
    let here = Opening::here().unwrap();
    let keeping = local_cell::upload::Options { cache: Some(cache.clone()), ..here.keeping };
    let opening = Opening { keeping, ..here };
    let before = stats::stats();
    let two = OpenCell::open_with(&second, opening).await.unwrap();
    two.evidence().unwrap().prefetched().await;
    assert_eq!(stats::stats().since(&before).prefetches, 2);
    assert_ne!(cache.bytes(), 0);

    // Its boot reads one of them, and a unit not predicted.
    two.guest_read(extent, 3 * UNIT, 1, at(1));
    two.guest_read(extent, 2 * UNIT, 1, at(2));
    two.close().await;
    let counted = stats::stats().since(&before);
    let measured = (
        counted.predicted_units,
        counted.predicted_read,
        counted.predicted_unread,
        counted.read_unpredicted,
    );
    // Its prediction's units are those it read, and those it did not (board 16968).
    assert_eq!(measured, (3, 1, 2, 1));
    version.close().await;
}

/// TASK-636 (board 2702), TASK-550 (board 2496), TASK-582 (board 2560): every mutating request on
/// an `OpenCell` passes through `admit(Changing::*)`, so halted (`EIO`), shredded (`EACCES`),
/// read-only/version (`EROFS`), and fenced (`EROFS`) stores refuse every mutation with the right
/// errno.
#[tokio::test(flavor = "multi_thread")]
async fn standing_gate_refuses_every_mutation_when_halted_shredded_fenced_or_readonly() {
    use crate::dax::SecondStage;
    struct DummyStage;
    impl SecondStage for DummyStage {
        fn map(&self, _: u64, _: crate::slabs::PhysLocation, _: u64) {}
        fn unmap(&self, _: u64, _: u64, _: crate::dax::Private) {}
    }

    async fn check_mutations(
        cell: &OpenCell,
        dir: &Path,
        label: &str,
        expected_contents: Errno,
        expected_capacity: Option<Errno>,
        expected_cell: Option<Errno>,
    ) {
        let ext = id(cell, 99);
        let fork_dir = dir.join(format!("fork-{label}"));
        let child = crate::host_cell::fork_child(cell.cell());
        let barriers =
            crate::WriteBarriers { before: false, after: Some(crate::Commit::Ordered), root: None };
        let stage: Arc<dyn SecondStage> = Arc::new(DummyStage);
        let mut cases: Vec<(&str, Option<Errno>, Errno)> = vec![
            ("write", write(cell, ext, 0, &[1; BLOCK]).await.err(), expected_contents),
            (
                "write_with_barriers",
                cell.write_with_barriers(
                    ext,
                    0,
                    &[VolatileSlice::from(&[1u8; BLOCK][..])],
                    barriers,
                )
                .await
                .err(),
                expected_contents,
            ),
            ("free", local_cell::upload::blocking(|| cell.free(ext)).err(), expected_contents),
            ("commit", cell.commit(None).await.err(), expected_contents),
            ("commit_ordered", cell.commit_ordered(None).await.err(), expected_contents),
            (
                "create_copying_dax_window",
                cell.create_copying_dax_window(page_size(), stage).err().and_then(|e| e.errno()),
                expected_contents,
            ),
        ];
        if let Some(expected) = expected_capacity {
            cases.push(("set_capacity", cell.set_capacity(2 << 20).await.err(), expected));
        }
        if let Some(expected) = expected_cell {
            cases.extend([
                (
                    "make_version",
                    cell.make_version(None).await.err().and_then(|e| e.errno()),
                    expected,
                ),
                (
                    "drop_versions",
                    cell.drop_versions(&[1].into()).await.err().and_then(|e| e.errno()),
                    expected,
                ),
                (
                    "share_version",
                    cell.share_version(1, true).await.err().and_then(|e| e.errno()),
                    expected,
                ),
                (
                    "fork_to",
                    cell.fork_to(&fork_dir, child).await.err().and_then(|e| e.errno()),
                    expected,
                ),
                (
                    "make_public",
                    local_cell::upload::blocking(|| cell.make_public()).err(),
                    expected,
                ),
            ]);
        }
        for (op, actual, expected) in cases {
            assert_eq!(actual, Some(expected), "{label}: {op}");
        }
    }

    // 1. Halted cell -> EIO on every mutation.
    let (halted, dir) = cell(1 << 20).await;
    halted.halt.halt(|| "halted by test".to_owned());
    check_mutations(&halted, dir.path(), "halted", Errno::EIO, Some(Errno::EIO), Some(Errno::EIO))
        .await;
    halted.close().await;

    // 2. Shredded cell -> EACCES on every mutation.
    let (shredded, dir) = cell(1 << 20).await;
    crate::bucket::forget(bucket_cell::keys::Scope::Cell(shredded.cell()), "shredded by test");
    check_mutations(
        &shredded,
        dir.path(),
        "shredded",
        Errno::EACCES,
        Some(Errno::EACCES),
        Some(Errno::EACCES),
    )
    .await;
    shredded.close().await;

    // 3. Public base (read-only contents) -> EPERM on every Contents mutation.
    let (public, dir) = cell(1 << 20).await;
    let public_path = dir.path().join("store");
    local_cell::upload::blocking(|| public.make_public()).unwrap();
    public.close().await;
    let ro = OpenCell::open(&public_path).await.unwrap();
    check_mutations(&ro, dir.path(), "public", Errno::EPERM, None, None).await;
    ro.close().await;

    // 4. Version (read-only contents and capacity) -> EROFS on Contents and Capacity mutations.
    let (base, dir) = cell(1 << 20).await;
    base.commit(None).await.unwrap();
    let version_path = dir.path().join("version");
    base.uploaded_version_at(&version_path).await.unwrap();
    let version = Opening::here().unwrap().for_host().open(&version_path).await.unwrap();
    check_mutations(&version, dir.path(), "version", Errno::EROFS, Some(Errno::EROFS), None).await;
    version.close().await;
    base.close().await;

    // 4. Fenced cell (another host took its bucket head) -> EROFS on mutating requests.
    let bucket_dir = tempfile::tempdir().unwrap();
    let bucket_path = bucket_dir.path().join("bucket");
    std::fs::create_dir(&bucket_path).unwrap();
    let url = format!("file://{}", bucket_path.display());
    let first_path = bucket_dir.path().join("first");
    let second_path = bucket_dir.path().join("second");
    let first =
        take_in_bucket(&first_path, crate::host_cell::CellOf::New(0), 1 << 20, &url, 1).await;
    let cell_id = first.cell();
    // Second host takes the same cell at token 2 and writes a commit, fencing `first`.
    let second_cell =
        take_in_bucket(&second_path, crate::host_cell::CellOf::Taken(cell_id), 1 << 20, &url, 2)
            .await;
    write(&second_cell, id(&second_cell, 1), 0, &[2; BLOCK]).await.unwrap();
    second_cell.commit(None).await.unwrap();
    second_cell.wait_uploaded().await.unwrap();
    second_cell.close().await;
    // Trigger `first`'s uploader to observe the fence.
    let _ = first.commit(None).await;
    check_mutations(
        &first,
        bucket_dir.path(),
        "fenced",
        Errno::EROFS,
        Some(Errno::EROFS),
        Some(Errno::EROFS),
    )
    .await;
    first.close().await;
}

/// Creates and opens a cell directory at `path` kept in `bucket` at `token`.
async fn take_in_bucket(
    path: &std::path::Path,
    of: crate::host_cell::CellOf,
    capacity: u64,
    bucket: &str,
    token: u64,
) -> OpenCell {
    let host = crate::Host::process();
    let mut keeping = Opening::here().unwrap().keeping;
    keeping.token = token;
    let opened = crate::host_cell::create_unmade_on(
        host,
        path,
        capacity,
        of,
        bucket_cell::cell::Kind::RemovedFxfs,
        Some(bucket),
        keeping.clone(),
    )
    .await
    .unwrap();
    local_cell::upload::blocking(|| opened.made()).unwrap();
    opened.close().await;
    local_cell::upload::blocking(|| local_cell::place_host_on(host.local(), path, token, false))
        .unwrap();
    Opening::keeping(keeping).for_host().open(path).await.unwrap()
}

#[test]
fn open_cell_assemble_after_concurrent_forget_must_not_return_unhalted_cell() {
    use bucket_cell::keys::Scope;
    use bucket_cell::object_bucket::ObjectBucket;

    let host = crate::Host::new();
    tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap().block_on(async {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cell");
        let bucket = Arc::new(
            ObjectBucket::new(Arc::new(object_store::memory::InMemory::new()), "assemble-toctou")
                .unrouted(),
        );
        let url = format!("memory:///assemble-toctou-{:p}", Arc::as_ptr(&bucket));
        crate::host_cell::use_bucket_on(&host, &url, bucket.clone());

        let tenant = 7u64;
        let cell_id = CellId { tenant, id: bucket_cell::objectid::named() };
        let created = Opening::here_on(host.clone())
            .unwrap()
            .create_kept(&path, 1 << 20, CellOf::Named(cell_id), &url)
            .await
            .unwrap();
        let ext = ExtentId::new(cell_id.id, 1);
        let data = vec![0x5Au8; BLOCK];
        created.write(ext, 0, &[VolatileSlice::from(data.as_slice())]).await.unwrap();
        created.commit(Some(b"secret-superblock")).await.unwrap();
        created.close().await;

        // Step 1 of `Opening::open`: open local cell and unwrap keys before `OpenCell::assemble`.
        let keeping = host_cell::keeping_on(&host).unwrap();
        let opened = host_cell::open_on(&host, &path, keeping.clone()).await.unwrap();

        // Concurrent `ForgetTenantKeys` / `ShredTenant` / `events.rs` revocation runs before
        // `OpenCell::assemble` registers `Halt::new_on(&host, path, cell)`.
        crate::bucket::forget_on(&host, Scope::Tenant(tenant), "tenant 7 shredded during open");

        // Step 2 of `Opening::open`: `OpenCell::new` -> `OpenCell::assemble`.
        let res = OpenCell::new(&path, opened, Opening::keeping_on(host.clone(), keeping)).await;
        match res {
            Ok(open_cell) => {
                let halted = open_cell.is_halted();
                let root = open_cell.root();
                let freed = open_cell.free(ext);
                let committed = open_cell.commit_ordered(Some(b"mutated-after-shred")).await;
                open_cell.close().await;
                assert!(
                    halted
                        && root == Err(Errno::EACCES)
                        && freed == Err(Errno::EACCES)
                        && committed == Err(Errno::EACCES),
                    "OpenCell::assemble returned an unhalted cell after concurrent forget_on: \
                     is_halted={halted}, root={root:?}, free={freed:?}, \
                     commit_ordered={committed:?}"
                );
            }
            Err(err) => {
                assert_eq!(
                    err.errno(),
                    Some(Errno::EACCES),
                    "expected EACCES refusing open after concurrent forget_on, got {err:#}"
                );
            }
        }
    });
}

#[test]
fn halted_and_shredded_open_cell_refuses_root_info_grant_and_extent_for_list() {
    use bucket_cell::keys::Scope;
    use bucket_cell::object_bucket::ObjectBucket;

    let host = crate::Host::new();
    tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap().block_on(async {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cell");
        let bucket = Arc::new(
            ObjectBucket::new(Arc::new(object_store::memory::InMemory::new()), "halted-bypass")
                .unrouted(),
        );
        let url = format!("memory:///halted-bypass-{:p}", Arc::as_ptr(&bucket));
        crate::host_cell::use_bucket_on(&host, &url, bucket.clone());

        let tenant = 9u64;
        let cell_id = CellId { tenant, id: bucket_cell::objectid::named() };
        let open_cell = Opening::here_on(host.clone())
            .unwrap()
            .create_kept(&path, 1 << 20, CellOf::Named(cell_id), &url)
            .await
            .unwrap();
        let ext = ExtentId::new(cell_id.id, 1);
        let data = vec![0x77u8; BLOCK];
        open_cell.write(ext, 0, &[VolatileSlice::from(data.as_slice())]).await.unwrap();
        open_cell.commit(Some(b"confidential-root-payload")).await.unwrap();

        // Shred / forget tenant 9: `open_cell` is halted with `Errno::EACCES`.
        let forgotten = crate::bucket::forget_on(&host, Scope::Tenant(tenant), "tenant 9 shredded");
        assert_eq!(forgotten.stores, 1);
        assert_eq!(open_cell.halted(), Some(Errno::EACCES));

        let root = open_cell.root();
        let info = open_cell.info();
        let grant = open_cell.grant(BLOCK as u64);
        let list_ext = open_cell.extent_for_list(ext, 0, BLOCK as u64).await;
        open_cell.close().await;

        assert!(
            root == Err(Errno::EACCES)
                && info == Err(Errno::EACCES)
                && grant == Err(Errno::EACCES)
                && list_ext.as_ref().err() == Some(&Errno::EACCES),
            "halted/shredded OpenCell bypassed halt checks: root={root:?}, info={info:?}, \
             grant={grant:?}, extent_for_list={:?}",
            list_ext.as_ref().map(|(_, n)| *n)
        );
    });
}

#[tokio::test(flavor = "multi_thread")]
async fn forget_revokes_promoted_source_extent_still_in_tenant_arena() {
    use crate::slabs;
    struct ResetCap;
    impl Drop for ResetCap {
        fn drop(&mut self) {
            slabs::set_arena_cap(ArenaId::DEFAULT, None);
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let len = 2 * extent_frame::PART as usize;
    let data = pattern(42, len);
    let path = dir.path().join("publisher");
    let publisher = made(&path, 1 << 24).await;
    let extent = id(&publisher, 1);
    let cell_id = publisher.cell();
    write(&publisher, extent, 0, &data).await.unwrap();
    publisher.commit(None).await.unwrap();
    publisher.close().await;

    let tenant = Arena::new().unwrap();
    let tenant_id = tenant.id();
    let publisher = Opening::here().unwrap().arena(Some(tenant.clone())).open(&path).await.unwrap();
    assert_eq!(read(&publisher, extent, 0, len).await, Ok(data));
    assert_eq!(slabs::arena_bytes_in_use(tenant_id), 2 * slabs::SLAB);

    // Cap the default arena to 0 so promoting the extent cannot migrate its parts into the default
    // arena, leaving them resident in `Promoted.from` (the tenant arena's `CachedExtent`).
    let _reset = ResetCap;
    slabs::set_arena_cap(ArenaId::DEFAULT, Some(0));
    let promoted = cache::cached(
        &publisher.local,
        CachedIn::Public(PublicReach(extent)),
        None,
        extent,
        len as u64,
    )
    .await
    .unwrap();
    assert!(
        slabs::arena_bytes_in_use(tenant_id) > 0,
        "precondition: unmigrated part of promoted extent remains in tenant arena"
    );

    // Shred the cell while `promoted` is still held (e.g. by an open DAX window).
    let (_evicted, forgotten) = crate::Host::process().cache().forget(|c| c == cell_id);
    assert_eq!(forgotten, 1);
    assert!(promoted.is_revoked());
    assert_eq!(
        slabs::arena_bytes_in_use(tenant_id),
        0,
        "shredding cell left promoted source extent plaintext resident in tenant arena"
    );
    drop(promoted);
    publisher.close().await;
}

/// `bucket_cell::evidence::decode` accepts unbounded `Unit::mib`, and `evidence::ahead` computes
/// `let offset = unit.mib * UNIT;` unchecked. A recording containing `mib == u64::MAX` panics the
/// prefetch task on integer overflow before valid predicted units are prefetched (or wraps to a
/// bogus offset in release builds).
#[tokio::test(flavor = "multi_thread")]
async fn overflowing_read_evidence_unit_does_not_crash_prefetch() {
    use bucket_cell::evidence::{Of, UNIT, Unit};

    let (base, dir) = cell(64 << 20).await;
    let extent = id(&base, 1);
    write(&base, extent, 0, &pattern(5, 2 * UNIT as usize)).await.unwrap();
    base.commit(None).await.unwrap();
    let at = dir.path().join("version");
    base.uploaded_version_at(&at).await.unwrap();
    drop(base);

    let version = Opening::here().unwrap().for_host().open(&at).await.unwrap();
    let first = dir.path().join("first");
    let second = dir.path().join("second");
    version.fork_to(&first, host_cell::named(5)).await.unwrap();
    version.fork_to(&second, host_cell::named(5)).await.unwrap();

    // Write both a crafted recording containing an overflowing `mib` (rejected at decode) and a
    // valid recording so prefetch must survive the crafted recording and still prefetch valid data.
    let one = OpenCell::open(&first).await.unwrap();
    let forked = one.forked_from().unwrap();
    let of = Of { origin: forked.origin, tenant: one.cell().tenant };
    let encrypting = forked.ring.encrypting_as(forked.origin.parent.id).unwrap();
    let bad_units = [Unit { extent, mib: u64::MAX, first: 0 }, Unit { extent, mib: 0, first: 1 }];
    let good_units = [Unit { extent, mib: 1, first: 1 }];
    bucket_cell::evidence::write(&*one.bucket, of, &bad_units, encrypting.clone()).await.unwrap();
    bucket_cell::evidence::write(&*one.bucket, of, &good_units, encrypting).await.unwrap();
    one.close().await;

    crate::evidence::forget();
    let cache =
        host_fs::may_block(|| bucket_cell::cache::Cache::open(&dir.path().join("cache"), 1 << 30))
            .unwrap();
    let cache = Arc::new(cache);
    let here = Opening::here().unwrap();
    let keeping = local_cell::upload::Options { cache: Some(cache.clone()), ..here.keeping };
    let opening = Opening { keeping, ..here };
    let two = OpenCell::open_with(&second, opening).await.unwrap();
    two.evidence().unwrap().prefetched().await;
    assert!(
        cache.bytes() > 0,
        "overflowing Unit::mib must not panic the prefetch task and abort valid prefetches"
    );
    two.close().await;
    version.close().await;
}
