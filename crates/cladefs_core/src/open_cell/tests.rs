// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

use super::*;
use crate::cache;
use crate::dax::{Access, SecondStage};
use crate::pages::{PhysLocation, page_size};
use futures::executor::block_on;
use std::sync::Mutex;
use std::sync::atomic::Ordering;

/// An error of a read of `extent`, whose data is in the bucket.
fn bucket_data(extent: ExtentId) -> local_cell::BucketData {
    let location = extent_frame::segment::Location { key: "k".into(), offset: 0, len: 1 };
    local_cell::BucketData { extent, location }
}

/// Each of the open cell's errors has its errno, as doc-4 has them, in context or not; any other
/// is EIO (TASK-160.12).
#[test]
fn each_open_cell_error_has_its_errno() {
    let extent = ExtentId { cell: 1, sequence: 2 };
    let cases: [(anyhow::Error, Errno); 13] = [
        // cladefs: one said already, a halt's, as it was (the review of 8cf431e95).
        (anyhow::Error::new(Errno::EACCES), Errno::EACCES),
        (NoExtent(extent).into(), Errno::ENOENT),
        (SealedExtent(extent).into(), Errno::EPERM),
        (SpentExtent(extent).into(), Errno::EPERM),
        (OtherCell(extent).into(), Errno::EPERM),
        (NoSpace.into(), Errno::ENOSPC),
        (TooSmall { capacity: 1, held: 2 }.into(), Errno::ENOSPC),
        (Unaligned { offset: 1, len: 2 }.into(), Errno::EINVAL),
        (Unsectored { offset: 1, len: 2 }.into(), Errno::EINVAL),
        (TooLong { offset: 1, len: 2 }.into(), Errno::EINVAL),
        (local_cell::LastSequence(ExtentId { cell: 1, sequence: u64::MAX }).into(), Errno::EINVAL),
        (bucket_data(extent).into(), Errno::EIO),
        (anyhow::anyhow!("the disk"), Errno::EIO),
    ];
    for (error, expected) in cases {
        let said = format!("{error:#}");
        assert_eq!(errno(error.context("in context")), expected, "{said}");
    }
}

/// Each of the uploader's failures has its errno, as doc-4 and doc-7 have them: a cell this
/// writer lost is EROFS, not EIO (TASK-160.12).
#[test]
fn each_uploader_failure_has_its_errno() {
    use bucket_cell::Error;
    use local_cell::upload::Failure;
    let cases = [
        (Failure::Bucket(Error::Fenced), Errno::EROFS),
        (Failure::Bucket(Error::Deleted), Errno::EROFS),
        (Failure::Bucket(Error::Stale), Errno::ESTALE),
        (Failure::Bucket(Error::Diverged), Errno::ESTALE),
        (Failure::Bucket(Error::NoCell), Errno::ENOENT),
        (Failure::VersionDropped, Errno::ENOENT),
        (Failure::Cancelled, Errno::ECONNABORTED),
        (Failure::Bucket(Error::IdTaken(bucket_cell::layout::test_cell(3))), Errno::EEXIST),
        (
            Failure::Bucket(Error::Format { cell: bucket_cell::layout::test_cell(3), format: 99 }),
            Errno::ENOTSUP,
        ),
        (Failure::Bucket(Error::Lost("a segment".into())), Errno::EIO),
        (Failure::Bucket(Error::Corrupt("a footer".into())), Errno::EIO),
        (Failure::Bucket(Error::Read("a file".into())), Errno::EIO),
        (Failure::msg("the uploader stopped"), Errno::EIO),
    ];
    for (failure, expected) in cases {
        let said = failure.to_string();
        assert_eq!(upload_errno(failure), expected, "{said}");
    }
}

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

/// Deterministic incompressible payload so multi-part extents stay larger than the 64 KiB suffix
/// tail GET after Zstd compression and exercise per-part fetching/caching.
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

/// What [`holding_follows_the_extents`] does to an open cell: writes `blocks` blocks at block
/// `block` of its cell's extent `sequence`, frees the extent `Free` picks of those it holds,
/// its own or inherited, commits, opens it again, or forks it and goes on with the fork.
#[derive(Clone, Debug)]
enum CellChange {
    Write { sequence: u64, block: u64, blocks: usize },
    Free(proptest::sample::Index),
    Commit,
    Reopen,
    Fork,
}

fn cell_change() -> impl proptest::strategy::Strategy<Value = CellChange> {
    use proptest::prelude::*;
    prop_oneof![
        4 => (1..12u64, 0..3u64, 1..3usize)
            .prop_map(|(sequence, block, blocks)| CellChange::Write { sequence, block, blocks }),
        3 => any::<proptest::sample::Index>().prop_map(CellChange::Free),
        2 => Just(CellChange::Commit),
        1 => Just(CellChange::Reopen),
        1 => Just(CellChange::Fork),
    ]
}

/// Panics unless what `cell` says it holds ([`OpenCell::holding`]), the counts kept as its
/// extents come and go, is what its extents, all walked, hold: how many, own and inherited, and
/// their bytes (TASK-454).
fn holding_is_recounted(cell: &OpenCell, after: &[CellChange]) {
    let cell_id = cell.cell().id;
    let held = cell.local.extents().unwrap();
    let own: Vec<_> = held.iter().filter(|(extent, _)| extent.cell == cell_id).collect();
    let bytes = |held: &mut dyn Iterator<Item = &(ExtentId, u64)>| -> u64 {
        held.map(|(_, len)| len).sum()
    };
    let (own_bytes, all_bytes) = (bytes(&mut own.iter().copied()), bytes(&mut held.iter()));
    let recounted = CellHolding {
        bytes: Whose { own: own_bytes, inherited: all_bytes - own_bytes },
        extents: Whose { own: own.len() as u64, inherited: (held.len() - own.len()) as u64 },
    };
    assert_eq!(cell.holding().unwrap(), recounted, "after {after:?}");
}

proptest::proptest! {
    #![proptest_config(proptest::prelude::ProptestConfig::with_cases(32))]

    /// TASK-454: an open cell's counts of its extents, own and inherited, and of their bytes,
    /// which it keeps on as they are written, freed, committed, opened again and forked, are
    /// what its extents hold, recounted after each change.
    #[test]
    fn holding_follows_the_extents(changes in proptest::collection::vec(cell_change(), 1..24)) {
        // Each case on a runtime of its own: proptest runs them on the test's thread.
        let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
        runtime.block_on(async {
            let dir = tempfile::tempdir().unwrap();
            let mut path = dir.path().join("store");
            let mut cell = made(&path, 1 << 30).await;
            for (done, change) in changes.iter().enumerate() {
                match change {
                    CellChange::Write { sequence, block, blocks } => {
                        let data = pattern(*sequence as u8, blocks * BLOCK);
                        let at = block * BLOCK as u64;
                        // Refused if sealed or spent: the counts stand.
                        match write(&cell, id(&cell, *sequence), at, &data).await {
                            Ok(()) | Err(Errno::EPERM) => {}
                            Err(err) => panic!("writing: {err:?}"),
                        }
                    }
                    CellChange::Free(pick) => {
                        let held = cell.local.extents().unwrap();
                        if !held.is_empty() {
                            let (extent, _) = held[pick.index(held.len())];
                            cell.free(extent).unwrap();
                        }
                    }
                    CellChange::Commit => cell.commit(None).await.unwrap(),
                    CellChange::Reopen => {
                        drop(cell);
                        cell = OpenCell::open(&path).await.unwrap();
                    }
                    CellChange::Fork => {
                        cell.commit(None).await.unwrap();
                        let fork = dir.path().join(format!("fork-{done}"));
                        let child = crate::host_cell::fork_child(cell.cell());
                        cell.fork_to(&fork, child).await.unwrap();
                        drop(cell);
                        (path, cell) = (fork.clone(), OpenCell::open(&fork).await.unwrap());
                    }
                }
                holding_is_recounted(&cell, &changes[..=done]);
            }
        });
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn serves_extents() {
    let (cell, dir) = cell(1 << 20).await;
    let (a, b) = (id(&cell, 1), id(&cell, 2));
    write(&cell, a, 0, &pattern(1, 2 * BLOCK)).await.unwrap();
    write(&cell, b, BLOCK as u64, &pattern(2, BLOCK)).await.unwrap();
    assert_eq!(read(&cell, a, 0, 2 * BLOCK).await, Ok(pattern(1, 2 * BLOCK)));
    assert_eq!(
        read(&cell, b, 0, 2 * BLOCK).await,
        Ok([vec![0; BLOCK], pattern(2, BLOCK)].concat())
    );
    cell.commit(Some(b"root")).await.unwrap();
    write(&cell, id(&cell, 3), 0, &pattern(3, BLOCK)).await.unwrap();
    cell.free(b).unwrap();

    // As doc-4 has them: an extent not held, a sealed one, another cell's, unaligned I/O, and
    // too much.
    assert_eq!(read(&cell, b, 0, BLOCK).await, Err(Errno::ENOENT));
    assert_eq!(write(&cell, a, 2 * BLOCK as u64, &[0; BLOCK]).await, Err(Errno::EPERM));
    let other = ExtentId { cell: cell.cell().id + 1, sequence: 1 };
    assert_eq!(write(&cell, other, 0, &[0; BLOCK]).await, Err(Errno::EPERM));
    assert_eq!(write(&cell, id(&cell, 4), 1, &[0; BLOCK]).await, Err(Errno::EINVAL));
    assert_eq!(write(&cell, id(&cell, 4), 0, &vec![0; 1 << 20]).await, Err(Errno::ENOSPC));
    let info = cell.info().unwrap();
    assert_eq!((info.used, info.next_sequence), (3 * BLOCK as u64, 4));

    // What wasn't committed is gone once the open cell is opened again.
    let cell_id = cell.cell();
    drop(cell);
    let cell = OpenCell::open(dir.path().join("store")).await.unwrap();
    assert_eq!(cell.cell(), cell_id);
    assert_eq!(cell.root(), Ok(b"root".to_vec()));
    assert_eq!(read(&cell, b, BLOCK as u64, BLOCK).await, Ok(pattern(2, BLOCK)));
    assert_eq!(read(&cell, id(&cell, 3), 0, BLOCK).await, Err(Errno::ENOENT));
}

/// doc-24, step 9: an open cell its holders let go of ([`release`]) closes as its last
/// reference goes, and not before: let go of by one while another holds it, it writes and
/// commits still; let go of by the last, it closes, what it committed kept, and opens again
/// holding it.
#[tokio::test(flavor = "multi_thread")]
async fn cells_close_once_their_last_reference_is_released() {
    let (cell, dir) = cell(1 << 20).await;
    let (a, b) = (id(&cell, 1), id(&cell, 2));
    write(&cell, a, 0, &pattern(1, BLOCK)).await.unwrap();
    cell.commit(None).await.unwrap();
    let held = Arc::new(cell);
    release(held.clone()).await;
    write(&held, b, 0, &pattern(2, BLOCK)).await.unwrap();
    held.commit_ordered(None).await.unwrap();
    let cell_id = held.cell();
    release(held).await;
    let cell = OpenCell::open(dir.path().join("store")).await.unwrap();
    assert_eq!(cell.cell(), cell_id);
    assert_eq!(read(&cell, a, 0, BLOCK).await, Ok(pattern(1, BLOCK)));
    assert_eq!(read(&cell, b, 0, BLOCK).await, Ok(pattern(2, BLOCK)));
    cell.close().await;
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

/// cladefs: doc-27 (board 6214): a page-in's fetch that read where its extent is before the
/// cell's writer relocated it, the relocation acknowledged since and the object it read from
/// deleted, as the collector deletes what no state it keeps reads, reads where the extent is
/// again, and fetches it there. One whose object is gone where the cell holds it still is lost.
#[tokio::test(flavor = "multi_thread")]
async fn fetches_of_extents_relocated_meanwhile_read_where_they_went() {
    use bucket_cell::bucket::Bucket as _;
    let (cell, _dir) = cell(1 << 20).await;
    let extent = id(&cell, 1);
    write(&cell, extent, 0, &pattern(6, BLOCK)).await.unwrap();
    // A commit returns at the bucket's acknowledgement, its segment leaving the cell, which then
    // reads the extent there, once the cell recorded it after (board 16616).
    let committed = async || {
        cell.commit(None).await.unwrap();
        let (last, uploader) = (cell.local.last_commit().unwrap(), cell.uploader().unwrap());
        while uploader.last_uploaded() < last {
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        }
    };
    committed().await;
    let in_bucket = || match cell.local.place(extent).unwrap() {
        Some(local_cell::Place::Bucket(at)) => at,
        place => panic!("{extent:?} at {place:?}"),
    };
    let from = in_bucket();
    let relocating =
        local_cell::Relocating { extent, from: from.clone(), data: pattern(6, BLOCK).into() };
    assert_eq!(cell.local.relocate(vec![relocating]).await.unwrap().bytes, BLOCK as u64);
    committed().await;
    let to = in_bucket();
    assert_ne!(to.key, from.key);
    cell.bucket().delete(&from.key).await.unwrap();

    let fetch = async |at: &extent_frame::segment::Location| {
        let local = Arc::downgrade(&cell.local);
        cache::fetched(local, cell.fetcher(), extent, at.clone(), 0, BLOCK as u64).await
    };
    assert_eq!(fetch(&from).await.unwrap(), pattern(6, BLOCK));
    cell.bucket().delete(&to.key).await.unwrap();
    let lost = fetch(&to).await.unwrap_err();
    let lost = lost.downcast_ref::<local_cell::upload::Failure>();
    assert!(
        matches!(lost, Some(local_cell::upload::Failure::Bucket(bucket_cell::Error::Lost(_)))),
        "{lost:?}"
    );
}

/// Races `steps` on one extent, `rounds` times, a fresh extent each: `prepare` alone first,
/// then each step on a thread of its own, all released at once, then a commit, after which the
/// extent reads `expected` (TASK-119.19). The steps are ones whose outcome is the same
/// whichever comes first: what one does between another's steps is what such a race loses.
#[allow(clippy::disallowed_methods, reason = "two threads of the test's, racing")]
async fn race(
    cell: &OpenCell,
    rounds: u64,
    first: impl AsyncFn(ExtentId) + Sync,
    second: impl AsyncFn(ExtentId) + Sync,
    expected: &[u8],
) {
    // Each step on a thread of its own, at once, as two of a guest's requests are: its
    // outermost entry, its awaits on the test's runtime.
    let runtime = tokio::runtime::Handle::current();
    for sequence in 1..=rounds {
        let extent = id(cell, sequence);
        let all = std::sync::Barrier::new(2);
        tokio::task::block_in_place(|| {
            std::thread::scope(|scope| {
                let (all, runtime) = (&all, &runtime);
                scope.spawn(|| {
                    all.wait();
                    runtime.block_on(first(extent));
                });
                scope.spawn(|| {
                    all.wait();
                    runtime.block_on(second(extent));
                });
            });
        });
        cell.commit_ordered(None).await.unwrap();
        let read = read(cell, extent, 0, expected.len()).await;
        assert_eq!(read, Ok(expected.to_vec()), "extent {sequence}");
    }
}

/// How many times each race is run: the race TASK-121 lost lost within a few.
const ROUNDS: u64 = 2000;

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

/// A write to an extent not open racing a commit: committed by it, or by the next, which
/// seals it.
#[tokio::test(flavor = "multi_thread")]
async fn writes_racing_a_commit_are_committed() {
    let (cell, _dir) = cell(1 << 26).await;
    let data = pattern(3, BLOCK);
    let write = async |extent| write(&cell, extent, 0, &data).await.unwrap();
    let commit = async |_: ExtentId| cell.commit_ordered(None).await.unwrap();
    race(&cell, ROUNDS, write, commit, &data).await;
}

/// Commits ordered wait for a flush, which makes them local.
#[tokio::test(flavor = "multi_thread")]
async fn ordered_commits_wait_for_a_flush() {
    let (cell, _dir) = cell(1 << 20).await;
    write(&cell, id(&cell, 1), 0, &pattern(1, BLOCK)).await.unwrap();
    cell.commit_ordered(None).await.unwrap();
    assert!(cell.flush_pending());
    cell.flush().await.unwrap();
    assert!(!cell.flush_pending());
}

/// A read-only mapping of a sealed extent maps zeros past its last page, and only zeros if it
/// is all past it.
#[tokio::test(flavor = "multi_thread")]
async fn mappings_past_a_sealed_extents_end_map_zeros() {
    let (cell, _dir) = cell(1 << 20).await;
    let ps = page_size();
    let sealed = id(&cell, 1);
    write(&cell, sealed, 0, &pattern(3, 2 * ps as usize)).await.unwrap();
    cell.commit(None).await.unwrap();
    let _window = cell.create_dax_window(8 * ps, None).unwrap();
    cell.map(sealed, ps, 3 * ps, 0).await.unwrap();
    cell.map(sealed, 2 * ps, ps, 5 * ps).await.unwrap();
    let contents = MappingContents::Extent { extent: sealed, offset: ps };
    assert_eq!(
        cell.window_mappings().unwrap(),
        [
            WindowMapping { window_offset: 0, len: ps, contents },
            WindowMapping { window_offset: ps, len: 2 * ps, contents: MappingContents::Zeros },
            WindowMapping { window_offset: 5 * ps, len: ps, contents: MappingContents::Zeros },
        ]
    );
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

/// TASK-50.3: reads `extents` extents of `mapped_extents`' through `window`, a page at a time,
/// twice over, checking their bytes, and calls `read` after each.
async fn read_twice(window: &DaxWindow, extents: u64, read: impl Fn(u64, u64)) {
    const EXTENT: usize = 1 << 20;
    let ps = page_size();
    for round in 0..2 {
        for sequence in 1..=extents {
            let expected = pattern(sequence as u8, EXTENT);
            for offset in (0..EXTENT as u64).step_by(ps as usize) {
                let at = (sequence - 1) * EXTENT as u64 + offset;
                let at_page = format!("round {round}, extent {sequence}, offset {offset:#x}");
                window.fault(at, Access::Read).await.expect(&at_page);
                // SAFETY: The page is mapped, and nothing else accesses it.
                let byte = unsafe { *window.host_base().add(at as usize) };
                assert_eq!(byte, expected[offset as usize], "{at_page}");
            }
            read(round, sequence);
        }
    }
}

/// TASK-50.3: an open cell whose arena is capped reads through its window more than the cap
/// holds: the extents asked for longest ago give their pages back, paged in again as they are
/// touched, and the arena stays within its cap.
#[tokio::test(flavor = "multi_thread")]
async fn capped_arenas_evict_their_least_used_extents() {
    let chunk = 2u64 << 20;
    let dir = tempfile::tempdir().unwrap();
    let held = Arena::new().unwrap();
    let arena = held.id();
    crate::slabs::set_arena_cap(arena, Some(4 * chunk));
    let (cell, window) = mapped_extents(&dir.path().join("store"), 16, &held).await;
    let first = id(&cell, 1);
    // What the cache holds of extent 1.
    let cached = || cache::find(arena, first).expect("extent 1 cached").held();
    read_twice(&window, 16, |round, sequence| {
        let held = crate::slabs::arena_bytes(arena);
        assert!(held <= 4 * chunk, "round {round}, extent {sequence}: {held}");
        // Once all were read, the one asked for longest ago gave its pages back, as its
        // first page's read in again.
        if (round, sequence) == (0, 16) {
            assert_eq!(cached(), 0, "extent 1 was not evicted");
        }
    })
    .await;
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

/// TASK-92.32: relief takes first what no window maps, though what one maps was used longer
/// ago, as a guest using its mappings gives no sign of it. TASK-92.33: extents it evicted,
/// which stay cached, are left out of the next pass.
#[tokio::test(flavor = "multi_thread")]
async fn relief_evicts_what_no_window_maps_first() {
    const EXTENT: u64 = 1 << 20;
    let dir = tempfile::tempdir().unwrap();
    let held = Arena::new().unwrap();
    let (cell, window) = mapped_extents(&dir.path().join("store"), 2, &held).await;
    let cached = |sequence| cache::find(held.id(), id(&cell, sequence)).expect("cached");
    for sequence in 1..=2 {
        block_on(window.fault((sequence - 1) * EXTENT, Access::Read)).unwrap();
    }
    let (mapped, unmapped) = (cached(1).held(), cached(2).held());
    cell.unmap(EXTENT, EXTENT).unwrap();

    let evicted = cache::evict_least_used(Some(held.id()), |evicted| evicted > 0);
    assert_eq!(evicted, unmapped * page_size());
    assert_eq!((cached(1).held(), cached(2).held()), (mapped, 0));
    assert_eq!(cached(2).eviction_order(), None);

    let evicted = cache::evict_least_used(Some(held.id()), |_| false);
    assert_eq!(evicted, mapped * page_size());
    assert_eq!(cached(1).eviction_order(), None);
}

/// TASK-92.32: of what windows map, relief takes what was faulted on longest ago, whichever
/// its one MAP came first.
#[tokio::test(flavor = "multi_thread")]
async fn relief_evicts_what_was_faulted_on_longest_ago_first() {
    const EXTENT: u64 = 1 << 20;
    let dir = tempfile::tempdir().unwrap();
    let held = Arena::new().unwrap();
    let (cell, window) = mapped_extents(&dir.path().join("store"), 2, &held).await;
    let cached = |sequence| cache::find(held.id(), id(&cell, sequence)).expect("cached");
    for sequence in [2, 1] {
        block_on(window.fault((sequence - 1) * EXTENT, Access::Read)).unwrap();
    }
    let (recent, oldest) = (cached(1).held(), cached(2).held());

    let evicted = cache::evict_least_used(Some(held.id()), |evicted| evicted > 0);
    assert_eq!(evicted, oldest * page_size());
    assert_eq!((cached(1).held(), cached(2).held()), (recent, 0));
}

/// TASK-50.3: physical memory run out, its arenas uncapped, evicts the extents asked for
/// longest ago, any arena's, rather than wait for memory for ever, and abort.
#[tokio::test(flavor = "multi_thread")]
async fn memory_run_out_evicts_the_least_used_extents() {
    let memory = 48u64 << 20;
    crate::pages::configure(crate::pages::Config::with_memory(memory)).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let (_cell, window) =
        mapped_extents(&dir.path().join("store"), 64, &Arena::new().unwrap()).await;
    read_twice(&window, 64, |_, _| ()).await;
    let peak = crate::slabs::arenas_peak_bytes();
    assert!(peak + crate::slabs::SLAB > memory, "memory never ran out: {peak} bytes at most");
}

/// An open cell holds a block at least; one asked for less is not made, nor its directory.
#[tokio::test(flavor = "multi_thread")]
async fn cells_hold_a_block_at_least() {
    let dir = tempfile::tempdir().unwrap();
    let block = OpenCell::BLOCK_SIZE as u64;
    let small = dir.path().join("small");
    let error = OpenCell::create(&small, block - 1).await.err().unwrap();
    assert_eq!(error.to_string(), "the cell is smaller than a block");
    assert!(!host_fs::may_block(|| host_fs::exists(&small).unwrap()));
    let cell = OpenCell::create(dir.path().join("one"), block).await.unwrap();
    assert_eq!(cell.info().unwrap().capacity, block);
}

/// A fork that fails but for something at its path, here as its child's open cell, made, fails
/// to finish, says so, with no errno of `EEXIST`'s, and leaves nothing at its path.
#[tokio::test(flavor = "multi_thread")]
async fn forks_failing_but_at_their_path_say_so() {
    let (cell, dir) = cell(1 << 20).await;
    let fork = dir.path().join("fork");
    let made = fail::FailGuard::new("fork::made", "return").unwrap();
    let failed = cell
        .fork_to(&fork, crate::host_cell::fork_child(cell.cell()))
        .await
        .expect_err("the fork was made");
    drop(made);
    assert_eq!(failed.errno(), None, "{failed:#}");
    assert!(
        !host_fs::may_block(|| host_fs::exists(&fork).unwrap()),
        "the failed fork's cell directory stays"
    );
}

/// TASK-39.1: the window's mappings, as a snapshot of the VM records them once nothing is
/// open, mapped again in a window of a fork of the open cell, map the same bytes at the same
/// offsets: mappings split by later ones keep their place in their extents.
#[tokio::test(flavor = "multi_thread")]
async fn window_mappings_map_the_same_again_in_a_fork() {
    let (cell, dir) = cell(1 << 20).await;
    let ps = page_size();
    let (sealed, open) = (id(&cell, 1), id(&cell, 2));
    write(&cell, sealed, 0, &pattern(1, 2 * ps as usize)).await.unwrap();
    cell.commit(None).await.unwrap();
    let window = cell.create_dax_window(8 * ps, None).unwrap();
    cell.map(sealed, 0, 2 * ps, 0).await.unwrap();
    cell.map(sealed, ps, ps, 4 * ps).await.unwrap();
    cell.map_zeros_at(2 * ps, ps).unwrap();
    // Zeros over the first page of the first mapping: what is left of it maps the extent's
    // second page.
    cell.map_zeros_at(0, ps).unwrap();
    write(&cell, open, 0, &pattern(2, ps as usize)).await.unwrap();
    assert_eq!(cell.is_quiescent(), Ok(false));
    assert_eq!(cell.map(open, 0, ps, 6 * ps).await, Err(Errno::EPERM), "an open extent mapped");
    cell.commit(None).await.unwrap();
    assert_eq!(cell.is_quiescent(), Ok(true));
    cell.map(open, 0, ps, 6 * ps).await.unwrap();
    let extent = |extent, offset| MappingContents::Extent { extent, offset };
    let mappings = cell.window_mappings().unwrap();
    assert_eq!(
        mappings,
        [
            WindowMapping { window_offset: 0, len: ps, contents: MappingContents::Zeros },
            WindowMapping { window_offset: ps, len: ps, contents: extent(sealed, ps) },
            WindowMapping { window_offset: 2 * ps, len: ps, contents: MappingContents::Zeros },
            WindowMapping { window_offset: 4 * ps, len: ps, contents: extent(sealed, ps) },
            WindowMapping { window_offset: 6 * ps, len: ps, contents: extent(open, 0) },
        ]
    );

    let path = dir.path().join("fork");
    cell.fork_to(&path, crate::host_cell::fork_child(cell.cell())).await.unwrap();
    let fork = OpenCell::open(&path).await.unwrap();
    let fork_window = fork.create_dax_window(8 * ps, None).unwrap();
    for mapping in &mappings {
        match mapping.contents {
            MappingContents::Extent { extent, offset } => {
                fork.map(extent, offset, mapping.len, mapping.window_offset).await
            }
            MappingContents::Zeros => fork.map_zeros_at(mapping.window_offset, mapping.len),
        }
        .unwrap();
    }
    assert_eq!(fork.window_mappings().unwrap(), mappings);
    for mapping in &mappings {
        let bytes = |window: &DaxWindow| {
            block_on(window.fault(mapping.window_offset, Access::Read)).unwrap();
            // SAFETY: The test faulted the page in, and nothing else accesses it.
            unsafe {
                std::slice::from_raw_parts(
                    window.host_base().add(mapping.window_offset as usize),
                    ps as usize,
                )
            }
            .to_vec()
        };
        assert!(bytes(&window) == bytes(&fork_window), "{mapping:?} maps other bytes");
    }
}

/// cladefs: a sealed extent stored compressed pages in a part (`extent_frame::PART`) at a time,
/// decompressing each once, however many faults read it.
#[tokio::test(flavor = "multi_thread")]
async fn page_ins_read_whole_parts() {
    let (cell, _dir) = held(64 << 20).await;
    let ps = page_size();
    let extent = id(&cell, 1);
    // Large enough to be stored on its own, compressed, in four parts.
    let len = 4 * extent_frame::PART as usize;
    write(&cell, extent, 0, &pattern(5, len)).await.unwrap();
    let window = cell.create_dax_window(len as u64, None).unwrap();
    committed_here(&cell).await;
    cell.map(extent, 0, len as u64, 0).await.unwrap();
    let before = stats::stats();
    // From its end, so that nothing is read ahead.
    block_on(async {
        let pages: Vec<u64> = (0..len as u64).step_by(ps as usize).collect();
        for page in pages.into_iter().rev() {
            window.fault(page, Access::Read).await.unwrap();
        }
    });
    let counted = stats::stats().since(&before);
    assert_eq!((counted.page_ins, counted.page_in_bytes, counted.unpacks), (4, len as u64, 4));
    // SAFETY: The test faulted the pages in, and nothing else accesses them.
    let bytes = unsafe { std::slice::from_raw_parts(window.host_base(), len) };
    assert!(*bytes == pattern(5, len)[..], "the window maps other data");
}

/// cladefs: page-ins of an extent sealed in a segment, at an offset that is not a part's, are
/// of the segment's parts, each read once: four for an extent of 3 MiB in four parts.
#[tokio::test(flavor = "multi_thread")]
async fn page_ins_read_the_parts_extents_are_in() {
    let (cell, _dir) = held(64 << 20).await;
    let ps = page_size();
    let (before, extent) = (id(&cell, 1), id(&cell, 2));
    write(&cell, before, 0, &pattern(4, 300 << 10)).await.unwrap();
    let len = 3 * extent_frame::PART as usize;
    write(&cell, extent, 0, &pattern(5, len)).await.unwrap();
    let window = cell.create_dax_window(len as u64, None).unwrap();
    committed_here(&cell).await;
    // Its segment closed, compressed in parts, the extent 300 KiB into the first: framed, which
    // no commit waits for (TASK-165.9).
    cell.local.close_segment().unwrap();
    committed_here(&cell).await;
    cell.local.wait_framed().await.unwrap();
    cell.map(extent, 0, len as u64, 0).await.unwrap();
    let counted = stats::stats();
    // From its end, so that nothing is read ahead.
    block_on(async {
        let pages: Vec<u64> = (0..len as u64).step_by(ps as usize).collect();
        for page in pages.into_iter().rev() {
            window.fault(page, Access::Read).await.unwrap();
        }
    });
    let counted = stats::stats().since(&counted);
    assert_eq!((counted.page_ins, counted.page_in_bytes, counted.unpacks), (4, len as u64, 4));
    // SAFETY: The test faulted the pages in, and nothing else accesses them.
    let bytes = unsafe { std::slice::from_raw_parts(window.host_base(), len) };
    assert!(*bytes == pattern(5, len)[..], "the window maps other data");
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

/// TASK-702.2: forks of a version opened for guests read their tenant's evidence of it, once an
/// interval for all the forks a host opens, once it holds a recording (board 5337), and the
/// first of them in the interval records what its guest reads of the version's extents,
/// written as its open cell closes; another tenant's forks read and write theirs alone.
#[tokio::test(flavor = "multi_thread")]
async fn forks_of_a_version_read_and_record_their_tenants_evidence() {
    use bucket_cell::evidence::{Prediction, UNIT, Unit};
    let (base, dir) = cell(64 << 20).await;
    let extent = id(&base, 1);
    write(&base, extent, 0, &pattern(5, 3 * UNIT as usize)).await.unwrap();
    base.commit(None).await.unwrap();
    let at = dir.path().join("version");
    base.uploaded_version_at(&at).await.unwrap();
    let version = Opening::here().unwrap().for_host().open(&at).await.unwrap();
    let fork = async |name: &str, tenant| {
        let path = dir.path().join(name);
        version.fork_to(&path, host_cell::named(tenant)).await.unwrap();
        path
    };
    let (first, second, theirs) =
        (fork("first", 5).await, fork("second", 5).await, fork("theirs", 6).await);
    let open = async |path: &Path| OpenCell::open(path).await.unwrap();
    let close = async |cell: OpenCell| cell.close().await;
    let predicted = async |cell: &OpenCell| cell.predicted().unwrap().await.unwrap();

    // The first of tenant 5's forks reads none, and records its reads; the second, opened
    // within the interval, records nothing, and, the first's read having found no recording,
    // reads it again (board 5337).
    let one = open(&first).await;
    assert_eq!(*predicted(&one).await, Prediction::default());
    let two = open(&second).await;
    // Reads after the openings, in order: the first 5 ms on, the next 9.
    let now = std::time::Instant::now();
    let at = |ms| now + std::time::Duration::from_millis(ms);
    assert!(one.records_reads() && two.records_reads());
    let recorded = |cell: &OpenCell| cell.evidence().unwrap().recorded();
    assert!(recorded(&one) && !recorded(&two));
    assert!(!one.predicted().unwrap().ptr_eq(&two.predicted().unwrap()));
    one.guest_read(extent, 2 * UNIT, 1, at(5));
    one.guest_read(extent, 0, 4096, at(9));
    one.guest_read(id(&one, 1), 0, 4096, at(1));
    two.guest_read(extent, UNIT, 1, at(1));
    let other = open(&theirs).await;
    assert!(recorded(&other));
    other.guest_read(extent, UNIT, 1, at(1));
    let (version_cell, origin) = (base.cell(), one.forked_from());
    drop(base);
    for cell in [one, two, other] {
        close(cell).await;
    }

    // Each tenant reads its own evidence alone, once the host reads it again.
    crate::evidence::forget();
    let units = async |cell: &OpenCell| -> Vec<(ExtentId, u64)> {
        let predicted = predicted(cell).await;
        assert_eq!(predicted.recordings, 1);
        predicted.units.iter().map(|&Unit { extent, mib, .. }| (extent, mib)).collect()
    };
    let (two, other) = (open(&second).await, open(&theirs).await);
    assert_eq!(units(&two).await, [(extent, 2), (extent, 0)]);
    assert_eq!(units(&other).await, [(extent, 1)]);
    // One read of a recording is kept for the interval: the next fork shares it.
    let again = open(&first).await;
    assert!(again.predicted().unwrap().ptr_eq(&two.predicted().unwrap()));
    close(again).await;
    let origin = origin.unwrap().origin;
    assert_eq!(origin.parent, version_cell);
    let bucket = two.bucket.clone();
    for cell in [two, other] {
        close(cell).await;
    }
    close(version).await;
    let evidence = bucket_cell::layout::evidence_of_cell(version_cell);
    let listed = bucket_cell::bucket::Bucket::list(&*bucket, &evidence).await.unwrap();
    let tenants: Vec<u64> = (listed.iter())
        .map(|meta| match bucket_cell::layout::kind(&meta.key) {
            bucket_cell::layout::Kind::Evidence { tenant, at, .. } if at == origin.at => tenant,
            kind => panic!("{}: {kind:?}", meta.key),
        })
        .collect();
    assert_eq!(tenants, [5, 6]);
}

/// cladefs: a part paged in is pages in a run of physical memory, which a window maps with one
/// host mapping, as the parts of an extent paged in at once are: a window of a fork maps a
/// base's extents, paged in, as cheaply as the base's window mapped them.
#[tokio::test(flavor = "multi_thread")]
async fn windows_map_a_part_paged_in_with_one_mapping() {
    let (base, dir) = cell(64 << 20).await;
    let extent = id(&base, 1);
    let part = extent_frame::PART;
    let parts = 8;
    let len = parts * part;
    write(&base, extent, 0, &pattern(5, len as usize)).await.unwrap();
    let window = base.create_dax_window(len, None).unwrap();
    base.commit(None).await.unwrap();
    let forked = dir.path().join("fork");
    base.fork_to(&forked, crate::host_cell::fork_child(base.cell())).await.unwrap();
    base.map(extent, 0, len, 0).await.unwrap();
    // Each part paged in by a fault of its own, at once, as a guest's threads fault.
    std::thread::scope(|scope| {
        for start in (0..len).step_by(part as usize) {
            let window = &window;
            scope.spawn(move || block_on(window.fault(start, Access::Read)).unwrap());
        }
    });
    let fork = OpenCell::open(&forked).await.unwrap();
    let stage = Arc::new(RunRecordingSecondStage::default());
    let _window = fork.create_dax_window(len, Some(stage.clone())).unwrap();
    fork.map(extent, 0, len, 0).await.unwrap();
    let runs = stage.0.lock().unwrap().clone();
    let in_one_run: Vec<bool> = (0..parts)
        .map(|at| {
            let (start, end) = (at * part, (at + 1) * part);
            runs.iter().any(|(offset, len)| *offset <= start && end <= offset + len)
        })
        .collect();
    assert_eq!(in_one_run, vec![true; parts as usize], "runs mapped: {runs:?}");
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

/// cladefs: an open cell of a cell kept in object storage, opened where its data is not, maps
/// the cell's extents: their pages are fetched as the window's faults page them in.
#[tokio::test(flavor = "multi_thread")]
async fn maps_extents_whose_data_is_in_object_storage() {
    let dir = tempfile::tempdir().unwrap();
    let ps = page_size();
    let len = ps as usize + BLOCK;
    let url = format!("memory:///maps-bucket-{:016x}", rand::random::<u64>());
    let first = Opening::here()
        .unwrap()
        .create_kept(dir.path().join("first"), 1 << 20, CellOf::New(0), &url)
        .await
        .unwrap();
    let extent = id(&first, 1);
    write(&first, extent, 0, &pattern(7, len)).await.unwrap();
    first.commit(None).await.unwrap();
    let cell_id = first.cell();
    drop(first);

    let cell = Opening::here()
        .unwrap()
        .create_kept(dir.path().join("second"), 1 << 20, CellOf::Named(cell_id), &url)
        .await;
    let cell = cell.unwrap();
    assert_eq!(read(&cell, extent, 0, len).await, Ok(pattern(7, len)));
    let window = cell.create_dax_window(4 * ps, None).unwrap();
    cell.map(extent, 0, 2 * ps, ps).await.unwrap();
    block_on(async {
        window.fault(ps, Access::Read).await.unwrap();
        window.fault(2 * ps, Access::Read).await.unwrap();
    });
    // SAFETY: The test faulted the pages in, and nothing else accesses them.
    let bytes =
        unsafe { std::slice::from_raw_parts(window.host_base().add(ps as usize), 2 * ps as usize) };
    assert!(bytes[..len] == pattern(7, len)[..], "the window maps other data");
    assert!(bytes[len..].iter().all(|byte| *byte == 0), "the padding isn't zeros");
}

/// A second stage recording the changes made to it, page by page: each, and the page.
#[derive(Default)]
struct RecordingSecondStage(std::sync::Mutex<Vec<(&'static str, u64)>>);

impl SecondStage for RecordingSecondStage {
    fn map(&self, offset: u64, _: PhysLocation, len: u64) {
        let mut ops = self.0.lock().unwrap();
        for page in (0..len).step_by(page_size() as usize) {
            ops.push(("map", offset + page));
        }
    }

    fn unmap(&self, offset: u64, len: u64, _: crate::dax::Private) {
        let mut ops = self.0.lock().unwrap();
        for page in (0..len).step_by(page_size() as usize) {
            ops.push(("unmap", offset + page));
        }
    }
}

/// The hypervisor's second stage follows the window: a sealed extent's pages are mapped as
/// the guest faults on them, or as they are mapped, if in memory; unmapping unmaps them; a
/// commit changes nothing there.
#[tokio::test(flavor = "multi_thread")]
async fn second_stage_follows_the_window() {
    let (cell, _dir) = cell(1 << 20).await;
    let ps = page_size();
    let stage = Arc::new(RecordingSecondStage::default());
    let window = cell.create_dax_window(4 * ps, Some(stage.clone())).unwrap();
    let take = || std::mem::take(&mut *stage.0.lock().unwrap());
    let extent = id(&cell, 1);
    write(&cell, extent, 0, &pattern(3, 2 * ps as usize)).await.unwrap();
    cell.commit(None).await.unwrap();
    cell.map(extent, 0, 2 * ps, 0).await.unwrap();
    assert_eq!(take(), [], "pages not in memory mapped");
    block_on(window.fault(ps, Access::Read)).unwrap();
    assert_eq!(take(), [("map", ps)]);
    // The extent's first page, paged in with the second, is mapped as the range is.
    cell.map(extent, 0, ps, 3 * ps).await.unwrap();
    assert_eq!(take(), [("map", 3 * ps)]);
    write(&cell, id(&cell, 2), 0, &pattern(4, BLOCK)).await.unwrap();
    cell.commit(None).await.unwrap();
    assert_eq!(take(), [], "a commit changed the window");
    cell.unmap(0, 2 * ps).unwrap();
    assert_eq!(take(), [("unmap", ps)]);
}

/// TASK-79.6: an extent freed once sealed is mapped, and written, no more: a fork
/// that shares its pages through the cache, by its ID, would read what its writer stored in
/// them as its own.
#[tokio::test(flavor = "multi_thread")]
async fn freed_extents_are_written_no_more() {
    let (cell, dir) = cell(1 << 20).await;
    let ps = page_size();
    let extent = id(&cell, 1);
    write(&cell, extent, 0, &pattern(6, ps as usize)).await.unwrap();
    cell.commit(None).await.unwrap();
    let fork_path = dir.path().join("fork");
    cell.fork_to(&fork_path, crate::host_cell::fork_child(cell.cell())).await.unwrap();
    let fork = OpenCell::open(&fork_path).await.unwrap();
    assert_eq!(read(&fork, extent, 0, BLOCK).await, Ok(pattern(6, BLOCK)));

    cell.free(extent).unwrap();
    cell.commit(None).await.unwrap();
    let window = cell.create_dax_window(ps, None).unwrap();
    assert_eq!(cell.map(extent, 0, ps, 0).await, Err(Errno::ENOENT));
    assert_eq!(write(&cell, extent, 0, &pattern(7, BLOCK)).await, Err(Errno::EPERM));
    drop(window);
    assert_eq!(read(&fork, extent, 0, BLOCK).await, Ok(pattern(6, BLOCK)));
}

/// TASK-79.7: an extent forks share in the cache pages in through any of them that holds it:
/// one that frees it, the one it was cached through, leaves the others' mappings of it paging
/// in through theirs.
#[tokio::test(flavor = "multi_thread")]
async fn forks_page_in_what_a_sibling_freed() {
    let (base, dir) = cell(1 << 20).await;
    let ps = page_size();
    let extent = id(&base, 1);
    write(&base, extent, 0, &pattern(6, ps as usize)).await.unwrap();
    base.commit(None).await.unwrap();
    let mut forks: Vec<OpenCell> = Vec::new();
    for fork in 1..=2 {
        let path = dir.path().join(format!("fork-{fork}"));
        base.fork_to(&path, crate::host_cell::fork_child(base.cell())).await.unwrap();
        forks.push(OpenCell::open(&path).await.unwrap());
    }
    drop(base);
    let windows: Vec<DaxWindow> =
        forks.iter().map(|fork| fork.create_dax_window(ps, None).unwrap()).collect();
    for fork in &forks {
        fork.map(extent, 0, ps, 0).await.unwrap();
    }
    forks[0].free(extent).unwrap();
    forks[0].commit(None).await.unwrap();
    block_on(windows[1].fault(0, Access::Read)).unwrap();
    // SAFETY: The test faulted the page in, and nothing writes it.
    let mapped = unsafe { std::slice::from_raw_parts(windows[1].host_base(), ps as usize) };
    assert!(mapped == pattern(6, ps as usize), "the window maps other data");
}

/// TASK-79.7: the cache keeps no open cell it read an extent through once it closes, nor its
/// files and disk space: with hundreds of forks, the daemon's file descriptors ran out.
#[tokio::test(flavor = "multi_thread")]
async fn the_cache_keeps_no_cell_closed() {
    let (cell, _dir) = cell(1 << 20).await;
    let ps = page_size();
    let extent = id(&cell, 1);
    write(&cell, extent, 0, &pattern(6, ps as usize)).await.unwrap();
    cell.commit(None).await.unwrap();
    assert_eq!(read(&cell, extent, 0, BLOCK).await, Ok(pattern(6, BLOCK)));
    assert!(cached(extent).is_some());
    let closed = Arc::downgrade(&cell.local);
    drop(cell);
    assert!(closed.upgrade().is_none(), "the cache keeps the cell");
}

/// TASK-104: the cache keeps no more extents than its bound, letting go of those asked for
/// longest ago that nothing else holds, and keeps those a window maps: under pgbench, extents
/// by the hundred thousand, those never asked for again would be most of what it holds.
#[tokio::test(flavor = "multi_thread")]
async fn the_cache_keeps_its_bound() {
    crate::Host::process().cache().most_cached().store(8, Ordering::Relaxed);
    let (cell, _dir) = cell(1 << 20).await;
    let ps = page_size();
    for sequence in 1..=20 {
        write(&cell, id(&cell, sequence), 0, &pattern(sequence as u8, ps as usize)).await.unwrap();
    }
    cell.commit(None).await.unwrap();
    let window = cell.create_dax_window(ps, None).unwrap();
    cell.map(id(&cell, 1), 0, ps, 0).await.unwrap();
    for sequence in 2..=20 {
        let extent = id(&cell, sequence);
        let cached_in = CachedIn::Arena(ArenaId::DEFAULT);
        let cached = cache::cached(&cell.local, cached_in, None, extent, ps);
        drop(cached.await.unwrap());
    }
    let mut kept: Vec<u64> = cache::keys().iter().map(|(_, extent)| extent.sequence).collect();
    kept.sort_unstable();
    assert_eq!(kept, [1, 14, 15, 16, 17, 18, 19, 20]);
    drop(window);
}

/// TASK-109.2: past its bound, with more extents than the bound held by a window's mappings,
/// which it can't let go of, the cache looks through its extents again only once it grows by
/// an eighth of its bound: it did at every lookup, each a sort of every extent cached.
#[tokio::test(flavor = "multi_thread")]
async fn the_cache_trims_what_windows_hold_once_per_eighth_of_its_bound() {
    const MOST: usize = 64;
    crate::Host::process().cache().most_cached().store(MOST, Ordering::Relaxed);
    let (cell, _dir) = cell(8 << 20).await;
    let ps = page_size();
    let (mapped, looked_up) = (2 * MOST as u64, 4 * MOST as u64);
    for sequence in 1..=mapped + looked_up {
        write(&cell, id(&cell, sequence), 0, &pattern(sequence as u8, ps as usize)).await.unwrap();
    }
    cell.commit(None).await.unwrap();
    let window = cell.create_dax_window(mapped * ps, None).unwrap();
    for sequence in 1..=mapped {
        cell.map(id(&cell, sequence), 0, ps, (sequence - 1) * ps).await.unwrap();
    }
    let before = stats::stats();
    for sequence in mapped + 1..=mapped + looked_up {
        let extent = id(&cell, sequence);
        let cached_in = CachedIn::Arena(ArenaId::DEFAULT);
        let cached = cache::cached(&cell.local, cached_in, None, extent, ps);
        drop(cached.await.unwrap());
    }
    let trims = stats::stats().since(&before).cache_trims;
    assert!(trims <= looked_up / (MOST as u64 / 8) + 1, "{trims} trims of the cache");
    let cached = cache::keys().len() as u64;
    assert!(cached <= mapped + MOST as u64 / 8, "{cached} extents cached");
    drop(window);
}

/// The process's cached sealed `extent`, if it is cached.
fn cached(extent: ExtentId) -> Option<Arc<CachedExtent>> {
    cache::find(ArenaId::DEFAULT, extent)
}

/// What one page-in reads: a part.
const READ_AHEAD: u64 = extent_frame::PART;

/// A source whose reads all wait until `readers` of them are waiting at once, then fill the
/// buffer with the `pattern` of their chunk.
struct Held {
    readers: usize,
    /// The reads waiting, and their wakers.
    waiting: Mutex<(usize, Vec<std::task::Waker>)>,
    /// Notified when all are.
    all: std::sync::Condvar,
}

struct HeldSource(Arc<Held>);

impl cache::Contents for HeldSource {
    fn read<'a>(
        &'a self,
        offset: u64,
        buf: &'a mut [u8],
    ) -> futures::future::BoxFuture<'a, std::result::Result<(), anyhow::Error>> {
        let held = &self.0;
        let mut counted = false;
        Box::pin(async move {
            std::future::poll_fn(|context| {
                let mut waiting = held.waiting.lock().unwrap();
                if !counted {
                    counted = true;
                    waiting.0 += 1;
                    if waiting.0 == held.readers {
                        waiting.1.drain(..).for_each(std::task::Waker::wake);
                        held.all.notify_all();
                    }
                }
                if waiting.0 >= held.readers {
                    return std::task::Poll::Ready(());
                }
                waiting.1.push(context.waker().clone());
                std::task::Poll::Pending
            })
            .await;
            buf.copy_from_slice(&pattern((offset / READ_AHEAD) as u8, buf.len()));
            Ok(())
        })
    }
}

/// cladefs (TASK-28.8): page-ins waiting for their extents' reads hold no thread: more reads
/// wait at once than the pager has threads, and all go on.
#[tokio::test(flavor = "multi_thread")]
async fn page_ins_wait_holding_no_thread() {
    let readers = 4 * cache::pager_threads();
    let held = Arc::new(Held {
        readers,
        waiting: Mutex::new((0, Vec::new())),
        all: std::sync::Condvar::new(),
    });
    let extent = Arc::new(CachedExtent::new(
        ArenaId::DEFAULT,
        ExtentId { cell: u64::MAX, sequence: u64::MAX },
        Box::new(HeldSource(held.clone())),
        readers as u64 * READ_AHEAD,
    ));
    let faults: Vec<_> = (0..readers as u64)
        .map(|chunk| {
            let extent = extent.clone();
            tokio::spawn(async move {
                let mut data = vec![0; BLOCK];
                extent.read(chunk * READ_AHEAD, &mut data).await.unwrap();
                data
            })
        })
        .collect();
    // Were page-ins to hold their threads while they waited, no more than the pager's would.
    let waiting = held.waiting.lock().unwrap();
    let (waiting, timeout) = held
        .all
        .wait_timeout_while(waiting, std::time::Duration::from_secs(30), |waiting| {
            waiting.0 < readers
        })
        .unwrap();
    assert!(!timeout.timed_out(), "only {} of {readers} reads waited at once", waiting.0);
    drop(waiting);
    for (chunk, fault) in faults.into_iter().enumerate() {
        assert_eq!(fault.await.unwrap(), pattern(chunk as u8, BLOCK));
    }
}

/// A source whose reads fail with `cause`.
struct FailingSource(&'static str);

impl cache::Contents for FailingSource {
    fn read<'a>(
        &'a self,
        _offset: u64,
        _buf: &'a mut [u8],
    ) -> futures::future::BoxFuture<'a, std::result::Result<(), anyhow::Error>> {
        let cause = self.0;
        Box::pin(async move { Err(anyhow::anyhow!(cause).context("fetching a part")) })
    }
}

/// What this process logs, kept: for tests of what a failure says.
struct KeptLog(Mutex<Vec<String>>);

impl log::Log for KeptLog {
    fn enabled(&self, _: &log::Metadata) -> bool {
        true
    }

    fn log(&self, record: &log::Record) {
        self.0.lock().unwrap().push(record.args().to_string());
    }

    fn flush(&self) {}
}

/// cladefs: a page-in that fails says why, where the daemon logs it: what its read failed with,
/// not EIO alone, which was all a soak's checking daemon said of an extent of an open cell its
/// index placed in the bucket and that could not be read (TASK-217, GCE r757 round 40).
#[tokio::test(flavor = "multi_thread")]
async fn failed_page_ins_say_why() {
    static KEPT: KeptLog = KeptLog(Mutex::new(Vec::new()));
    log::set_logger(&KEPT).unwrap();
    log::set_max_level(log::LevelFilter::Error);
    let extent = Arc::new(CachedExtent::new(
        ArenaId::DEFAULT,
        ExtentId { cell: 7, sequence: 9 },
        Box::new(FailingSource("no such object at segments/7/1")),
        READ_AHEAD,
    ));
    let mut data = vec![0; BLOCK];
    assert_eq!(extent.read(0, &mut data).await, Err(Errno::EIO));
    let logged = KEPT.0.lock().unwrap().clone();
    assert!(
        logged.iter().any(|line| line.contains("fetching a part: no such object at segments/7/1")),
        "{logged:?}"
    );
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

/// TASK-234: a tenant's copy of an extent moves to the default arena only for a read of a public
/// base: a fork not public, read without an arena, takes nothing of the tenant's, which keeps its
/// copy, and pages in its own, as every VM process maps the default arena.
#[tokio::test(flavor = "multi_thread")]
async fn an_extent_of_no_public_base_stays_its_tenants() {
    let dir = tempfile::tempdir().unwrap();
    let ps = page_size();
    let len = 4 * extent_frame::PART as usize;
    let data = pattern(8, len);
    let (publisher_path, base) = (dir.path().join("publisher"), dir.path().join("base"));
    let publisher = made(&publisher_path, 1 << 24).await;
    let extent = id(&publisher, 1);
    write(&publisher, extent, 0, &data).await.unwrap();
    publisher.commit(None).await.unwrap();
    publisher.fork_to(&base, crate::host_cell::fork_child(publisher.cell())).await.unwrap();
    drop(publisher);
    let tenant = Arena::new().unwrap();
    let publisher =
        Opening::here().unwrap().arena(Some(tenant.clone())).open(&publisher_path).await.unwrap();
    assert_eq!(read(&publisher, extent, 0, len).await, Ok(data.clone()));
    let pages = len as u64 / ps;
    let held = |arena| cache::find(arena, extent).map(|cached| cached.held());

    let private = OpenCell::open(&base).await.unwrap();
    let page_ins = stats::stats().page_ins;
    assert_eq!(read(&private, extent, 0, len).await, Ok(data));
    assert_eq!(stats::stats().page_ins - page_ins, 4, "one page-in a part");
    assert_eq!((held(tenant.id()), held(ArenaId::DEFAULT)), (Some(pages), Some(pages)));
}

/// TASK-234: what says an extent is reachable from a published generation says it of that
/// extent alone: the cache moves no other's pages with it.
#[tokio::test(flavor = "multi_thread")]
#[should_panic(expected = "a tenant's copy moved for another extent")]
async fn a_public_reach_moves_its_own_extent_alone() {
    let (cell, _dir) = cell(1 << 20).await;
    let (reached, other) = (id(&cell, 1), id(&cell, 2));
    write(&cell, other, 0, &[1; BLOCK]).await.unwrap();
    cell.commit(None).await.unwrap();
    let cached_in = CachedIn::Public(PublicReach(reached));
    let cached = cache::cached(&cell.local, cached_in, None, other, BLOCK as u64);
    drop(cached.await);
}

/// TASK-160.10: an open cell whose directory can't be listed for its public markers, as with as
/// many files open as the process may (`EMFILE`), fails to open, whichever way, with `EIO`:
/// read as none, a public base opened private, its writer's, which a VM process opened to
/// write.
#[tokio::test(flavor = "multi_thread")]
async fn cells_whose_public_markers_go_unread_fail_to_open() {
    let (base, dir) = cell(1 << 20).await;
    host_fs::may_block(|| base.make_public().unwrap());
    drop(base);
    let path = dir.path().join("store");
    fail::cfg("extents::public_cells", "return").unwrap();
    let opened = [
        OpenCell::open(&path).await.map(|cell| cell.is_public()),
        Opening::here().unwrap().for_host().open(&path).await.map(|cell| cell.is_public()),
    ];
    fail::remove("extents::public_cells");
    for opened in opened {
        assert_eq!(opened.map_err(|err| err.errno()), Err(Some(Errno::EIO)));
    }
    assert!(OpenCell::open(&path).await.unwrap().is_public());
}

/// cladefs TASK-164.1 (backlog doc-13): a window whose stage copies on write maps sealed
/// extents and zeros alone, read-only: an extent written since the last commit it refuses to
/// map (`EPERM`), the open extent's bytes left in the open cell. A cell has one window. Its
/// writes, private pages, are its VM process's
/// (doc-26: `dax::uffd`'s tests).
#[tokio::test(flavor = "multi_thread")]
async fn copying_windows_map_sealed_extents_alone() {
    let (cell, _dir) = cell(1 << 24).await;
    let ps = page_size();
    let stage = || Arc::new(crate::dax::tests::Recorded::default());
    let _window = cell.create_copying_dax_window(4 * ps, stage()).unwrap();
    let (sealed, open, never) = (id(&cell, 1), id(&cell, 2), id(&cell, 3));
    write(&cell, sealed, 0, &pattern(1, BLOCK)).await.unwrap();
    cell.commit(None).await.unwrap();
    write(&cell, open, 0, &pattern(2, BLOCK)).await.unwrap();
    assert_eq!(cell.map(open, 0, ps, 0).await, Err(Errno::EPERM));
    assert_eq!(open_maps_refused(), 1, "an open extent's MAP uncounted");
    assert_eq!(cell.map(never, 0, ps, 0).await, Err(Errno::ENOENT));
    assert_eq!(cell.local.extent(open).map_err(errno), Ok(Some((BLOCK as u64, true))));
    assert_eq!(read(&cell, open, 0, BLOCK).await, Ok(pattern(2, BLOCK)));
    cell.map(sealed, 0, ps, 0).await.unwrap();

    let again = cell.create_copying_dax_window(ps, stage());
    assert_eq!(again.err().and_then(|error| error.errno()), Some(Errno::EEXIST));
}

/// TASK-539.12: the host's disk full, as making an open cell's file finds it, is `ENOSPC` to
/// the guest; an open cell failed for it says so, and is `EIO`.
#[test]
fn a_full_disk_is_enospc_and_a_failed_extent_store_eio() {
    let full = std::io::Error::from_raw_os_error(libc::ENOSPC);
    assert_eq!(errno(anyhow::Error::new(full).context("creating a raw file")), Errno::ENOSPC);
    let failed = anyhow::anyhow!("the extent store failed: framing a segment: no space");
    assert_eq!(errno(failed), Errno::EIO);
}

/// Reads of sealed extents come from the extent cache (TASK-32): a fork reading what its base
/// read before reads nothing from the open cell. Past an extent's end, zeros, as the open cell
/// reads.
#[tokio::test(flavor = "multi_thread")]
async fn reads_of_sealed_extents_come_from_the_cache() {
    let (cell, dir) = cell(1 << 20).await;
    let extent = id(&cell, 1);
    write(&cell, extent, 0, &pattern(1, 2 * BLOCK)).await.unwrap();
    // Open: from the open cell.
    let before = stats::stats();
    assert_eq!(read(&cell, extent, 0, 2 * BLOCK).await, Ok(pattern(1, 2 * BLOCK)));
    assert_eq!(stats::stats().since(&before).read_stored_bytes, 2 * BLOCK as u64);
    cell.commit(None).await.unwrap();

    let before = stats::stats();
    let tail = [pattern(1, 2 * BLOCK)[BLOCK..].to_vec(), vec![0; BLOCK]].concat();
    assert_eq!(read(&cell, extent, BLOCK as u64, 2 * BLOCK).await, Ok(tail));
    let first = stats::stats().since(&before);
    assert_eq!((first.read_stored_bytes, first.page_ins), (0, 1));

    let path = dir.path().join("fork");
    cell.fork_to(&path, crate::host_cell::fork_child(cell.cell())).await.unwrap();
    let fork = OpenCell::open(&path).await.unwrap();
    let before = stats::stats();
    assert_eq!(read(&fork, extent, 0, 2 * BLOCK).await, Ok(pattern(1, 2 * BLOCK)));
    let again = stats::stats().since(&before);
    assert_eq!((again.read_stored_bytes, again.page_ins, again.page_in_bytes), (0, 0, 0));
}

/// cladefs: a reader reading sequentially across an extent has the parts after the one it reads
/// read ahead of it, before it faults on them, without amplifying a single first-touch part-0 read
/// (board 15703).
#[tokio::test(flavor = "multi_thread")]
async fn page_ins_read_ahead_of_a_reader_reading_on() {
    let (cell, _dir) = held(64 << 20).await;
    let extent = id(&cell, 1);
    let len = 4 * extent_frame::PART as usize;
    write(&cell, extent, 0, &pattern(5, len)).await.unwrap();
    let window = cell.create_dax_window(len as u64, None).unwrap();
    committed_here(&cell).await;
    cell.map(extent, 0, len as u64, 0).await.unwrap();
    let before = stats::stats();
    block_on(window.fault(0, Access::Read)).unwrap();
    let after_first = stats::stats().since(&before);
    assert_eq!(
        (after_first.page_ins, after_first.page_in_bytes),
        (1, extent_frame::PART),
        "first touch on part 0 must not prematurely trigger PARTS_AHEAD"
    );
    // Continuing sequentially into part 1 triggers `PARTS_AHEAD = 2` (parts 2 and 3 read ahead).
    block_on(window.fault(extent_frame::PART, Access::Read)).unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let read = || stats::stats().since(&before).page_in_bytes;
    while read() < 4 * extent_frame::PART && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    let counted = stats::stats().since(&before);
    assert_eq!((counted.page_ins, counted.page_in_bytes), (4, 4 * extent_frame::PART));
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

/// cladefs: freeing an extent maps zeros where the window mapped it, read-only, rather than
/// what kept its pages; others stay.
#[tokio::test(flavor = "multi_thread")]
async fn freeing_an_extent_maps_zeros_in_its_place() {
    let (cell, _dir) = cell(1 << 20).await;
    let ps = page_size();
    let window = cell.create_dax_window(8 * ps, None).unwrap();
    let (sealed, kept) = (id(&cell, 1), id(&cell, 2));
    write(&cell, sealed, 0, &pattern(1, 2 * ps as usize)).await.unwrap();
    write(&cell, kept, 0, &pattern(2, ps as usize)).await.unwrap();
    cell.commit(None).await.unwrap();
    cell.map(sealed, 0, 2 * ps, 0).await.unwrap();
    cell.map(kept, 0, ps, 4 * ps).await.unwrap();
    assert!(window.is_mapped(0) && window.is_mapped(ps));

    let sealed_pages = cached(sealed).unwrap();
    let weak = Arc::downgrade(&sealed_pages);
    drop(sealed_pages);
    cell.free(sealed).unwrap();
    // Mapped, but no longer keeping the extent's pages: the sealed extent is gone.
    assert!(window.is_mapped(0) && window.is_mapped(ps));
    assert!(weak.upgrade().is_none(), "the window still keeps the freed extent's pages");
    assert!(cached(sealed).is_none());
    // Zeros, read-only: an open cell faults rather than writing them.
    assert_eq!(block_on(window.fault(0, Access::Write)), Err(Errno::EACCES));
    block_on(window.fault(0, Access::Read)).unwrap();
    // SAFETY: The test faulted the pages in, and nothing else accesses them.
    let bytes = unsafe { std::slice::from_raw_parts(window.host_base(), ps as usize) };
    assert!(bytes.iter().all(|byte| *byte == 0), "a freed extent's range doesn't read zeros");
    assert!(window.is_mapped(4 * ps), "an extent not freed was unmapped");
}

/// A public base's extent moves to the default arena as the base maps it (TASK-234,
/// `ExtentCache::cache_now`), taking the tenant copy's holders and rebinding its windows; but
/// `find_map` takes one tenant arena's copy alone: with two tenants' copies cached, the other stays,
/// its pages held twice, its windows mapping it, and its cell's FREE, which `held_key` points at the
/// default arena's copy, maps zeros over nothing of the window that maps the orphan.
#[tokio::test(flavor = "multi_thread")]
async fn public_bases_extents_move_every_tenants_copy() {
    let dir = tempfile::tempdir().unwrap();
    let ps = page_size();
    let len = ps as usize;
    let data = pattern(7, len);
    let (p1, p2, base) = (dir.path().join("p1"), dir.path().join("p2"), dir.path().join("base"));
    let source = made(&p1, 1 << 24).await;
    let extent = id(&source, 1);
    write(&source, extent, 0, &data).await.unwrap();
    source.commit(None).await.unwrap();
    source.fork_to(&p2, crate::host_cell::fork_child(source.cell())).await.unwrap();
    source.fork_to(&base, crate::host_cell::fork_child(source.cell())).await.unwrap();
    drop(source);
    let opened = OpenCell::open(&base).await.unwrap();
    host_fs::may_block(|| opened.make_public().unwrap());
    drop(opened);
    let (a1, a2) = (Arena::new().unwrap(), Arena::new().unwrap());
    let c1 = Opening::here().unwrap().arena(Some(a1.clone())).open(&p1).await.unwrap();
    let c2 = Opening::here().unwrap().arena(Some(a2.clone())).open(&p2).await.unwrap();
    let w1 = c1.create_dax_window(ps, None).unwrap();
    let w2 = c2.create_dax_window(ps, None).unwrap();
    c1.map(extent, 0, ps, 0).await.unwrap();
    c2.map(extent, 0, ps, 0).await.unwrap();
    block_on(w1.fault(0, Access::Read)).unwrap();
    block_on(w2.fault(0, Access::Read)).unwrap();
    let public = OpenCell::open(&base).await.unwrap();
    let _public_window = public.create_dax_window(ps, None).unwrap();
    public.map(extent, 0, ps, 0).await.unwrap();
    let cached = |arena| cache::find(arena, extent).is_some();
    assert_eq!(
        (cached(ArenaId::DEFAULT), cached(a1.id()), cached(a2.id())),
        (true, false, false),
        "a tenant's copy left beside the default arena's"
    );
    // Board 14750 AC #2: both promoted tenants' windows were rebound to the default arena's copy,
    // so freeing the extent in either tenant maps zeros in its window.
    c1.free(extent).unwrap();
    c2.free(extent).unwrap();
    let zeros = [WindowMapping { window_offset: 0, len: ps, contents: MappingContents::Zeros }];
    assert_eq!(c1.window_mappings().unwrap(), zeros, "tenant 1 FREE must map zeros in window");
    assert_eq!(c2.window_mappings().unwrap(), zeros, "tenant 2 FREE must map zeros in window");
}

/// Hotbed review 408 #2495, #2497, #2498:
/// - Public promotion still promotes and rebinds tenant copies when an arena-less private fork
///   already populated `(ArenaId::DEFAULT, extent)` beforehand (#2495).
/// - Promotion preserves closed-holder history and resolves `hold_for_swap` on pre-promotion
///   handles (#2497).
/// - Unfaulted tenant copies are not retained strongly by the promoted default entry (#2498).
#[tokio::test(flavor = "multi_thread")]
async fn public_promotion_handles_preexisting_default_closed_holders_swap_holds_and_unfaulted() {
    let dir = tempfile::tempdir().unwrap();
    let ps = page_size();
    let len = ps as usize;
    let data = pattern(9, len);
    let (p1, p_default, p_unfaulted, base) = (
        dir.path().join("p1"),
        dir.path().join("p_default"),
        dir.path().join("p_unfaulted"),
        dir.path().join("base"),
    );
    let source = made(&p1, 1 << 24).await;
    let extent = id(&source, 1);
    write(&source, extent, 0, &data).await.unwrap();
    source.commit(None).await.unwrap();
    source.fork_to(&p_default, crate::host_cell::fork_child(source.cell())).await.unwrap();
    source.fork_to(&p_unfaulted, crate::host_cell::fork_child(source.cell())).await.unwrap();
    source.fork_to(&base, crate::host_cell::fork_child(source.cell())).await.unwrap();
    let c1_id = source.cell();
    drop(source);

    let opened = OpenCell::open(&base).await.unwrap();
    host_fs::may_block(|| opened.make_public().unwrap());
    let base_id = opened.cell();
    drop(opened);

    // 1. Tenant `a1` maps & faults `extent`; unfaulted tenant `a_empty` maps without faulting;
    //    arena-less private fork `c_default` maps & faults into `ArenaId::DEFAULT` beforehand.
    let (a1, a_empty) = (Arena::new().unwrap(), Arena::new().unwrap());
    let c1 = Opening::here().unwrap().arena(Some(a1.clone())).open(&p1).await.unwrap();
    let w1 = c1.create_dax_window(ps, None).unwrap();
    c1.map(extent, 0, ps, 0).await.unwrap();
    block_on(w1.fault(0, Access::Read)).unwrap();
    let pre_promo_a1 = cache::find(a1.id(), extent).expect("a1 copy cached");

    let c_empty =
        Opening::here().unwrap().arena(Some(a_empty.clone())).open(&p_unfaulted).await.unwrap();
    let _w_empty = c_empty.create_dax_window(ps, None).unwrap();
    c_empty.map(extent, 0, ps, 0).await.unwrap();
    let empty_weak =
        Arc::downgrade(&cache::find(a_empty.id(), extent).expect("unfaulted copy cached"));

    let c_default = OpenCell::open(&p_default).await.unwrap();
    let w_default = c_default.create_dax_window(ps, None).unwrap();
    c_default.map(extent, 0, ps, 0).await.unwrap();
    block_on(w_default.fault(0, Access::Read)).unwrap();
    assert!(cache::find(ArenaId::DEFAULT, extent).is_some());
    assert!(cache::find(a1.id(), extent).is_some());

    // 2. Public base maps `extent`: MUST still promote both `a1` and `a_empty` even though
    //    `(ArenaId::DEFAULT, extent)` already existed (#2495).
    let public = OpenCell::open(&base).await.unwrap();
    let _w_pub = public.create_dax_window(ps, None).unwrap();
    public.map(extent, 0, ps, 0).await.unwrap();
    assert!(cache::find(a1.id(), extent).is_none(), "a1 copy must be promoted");
    assert!(cache::find(a_empty.id(), extent).is_none(), "unfaulted copy must be promoted");

    // Unfaulted tenant copy must be released as soon as its own window closes (#2498).
    drop(_w_empty);
    drop(c_empty);
    assert_eq!(
        empty_weak.strong_count(),
        0,
        "unfaulted tenant copy must not stay strongly held by promoted default entry"
    );

    // Tenant 1 FREE must map zeros in `w1` (#2495/#2496).
    c1.free(extent).unwrap();
    assert_eq!(
        c1.window_mappings().unwrap(),
        [WindowMapping { window_offset: 0, len: ps, contents: MappingContents::Zeros }]
    );

    // 3. `hold_for_swap` with a pre-promotion `Arc` resolves to the live default entry, so
    //    forgetting the public cell does NOT revoke it while the swap hold is active (#2497).
    drop(w1);
    drop(c1);
    drop(w_default);
    drop(c_default);
    let swap_cell = crate::CellId { tenant: 99, id: 777 };
    let swap_hold = crate::Host::process().cache().hold_for_swap(swap_cell, &[pre_promo_a1]);
    drop(_w_pub);
    drop(public);
    let (_, forgot_while_held) = crate::Host::process().cache().forget(|id| id == base_id);
    assert_eq!(forgot_while_held, 0, "active swap hold must prevent premature revocation");
    assert!(cache::find(ArenaId::DEFAULT, extent).is_some());
    drop(swap_hold);

    // 4. Closed holder `c1_id` adopted across promotion still triggers revocation on `forget`
    //    once no open holder or swap hold remains (#2497).
    let (_, forgot_closed) = crate::Host::process().cache().forget(|id| id == c1_id);
    assert_eq!(forgot_closed, 1, "adopted closed holder must still revoke promoted extent");
    assert!(cache::find(ArenaId::DEFAULT, extent).is_none());
}

/// Hotbed review 409 #2501, #2502, #2503:
/// - A `SwapHold` registered BEFORE promotion while the cell's `LocalCell` is still open (the
///   exact `handle_swap` sequence) survives `Holders::adopt` across promotion and still blocks
///   unrelated `forget()` after `LocalCell` drops (#2502).
/// - A pinned tenant page surviving promotion forms NO `Arc` cycle (`promoted_to` is `Weak`),
///   reclaims the tenant copy immediately once unpinned and evicted, and leaves the default entry
///   trim-idle (#2503).
/// - `map_many`, `map_many_warm`, and `map_many_keeping_private` resolve promotions cleanly (#2501).
#[tokio::test(flavor = "multi_thread")]
async fn public_promotion_pre_promotion_swap_hold_pinned_acyclic_and_map_many() {
    let dir = tempfile::tempdir().unwrap();
    let ps = page_size();
    let len = ps as usize;
    let data = pattern(11, len);
    let (p1, p2, base) = (dir.path().join("p1"), dir.path().join("p2"), dir.path().join("base"));
    let source = made(&p1, 1 << 24).await;
    let extent = id(&source, 1);
    write(&source, extent, 0, &data).await.unwrap();
    source.commit(None).await.unwrap();
    source.fork_to(&p2, crate::host_cell::fork_child(source.cell())).await.unwrap();
    source.fork_to(&base, crate::host_cell::fork_child(source.cell())).await.unwrap();
    let c1_id = source.cell();
    drop(source);

    let opened = OpenCell::open(&base).await.unwrap();
    host_fs::may_block(|| opened.make_public().unwrap());
    let base_id = opened.cell();
    drop(opened);

    // 1. Tenant `a1` (`c1`) maps, pins page 0 (`place_pinned`), and registers a `SwapHold` for
    //    `c1_id` BEFORE promotion while `c1`'s `LocalCell` is still open (#2502, #2503).
    let (a1, a2) = (Arena::new().unwrap(), Arena::new().unwrap());
    let c1 = Opening::here().unwrap().arena(Some(a1.clone())).open(&p1).await.unwrap();
    let w1 = c1.create_dax_window(ps, None).unwrap();
    c1.map(extent, 0, ps, 0).await.unwrap();
    block_on(w1.fault(0, Access::Read)).unwrap();
    let pre_promo_a1 = cache::find(a1.id(), extent).expect("a1 copy cached");
    let _placements = pre_promo_a1.place_pinned(0..1).await.unwrap();
    let swap_hold = c1.hold_for_swap(std::slice::from_ref(&pre_promo_a1));

    // Tenant `a2` (`c2`) will exercise batched `map_many*` after promotion (#2501).
    let c2 = Opening::here().unwrap().arena(Some(a2.clone())).open(&p2).await.unwrap();
    let _w2 = c2.create_dax_window(ps, None).unwrap();

    // 2. Public base maps `extent`, promoting `a1` into `ArenaId::DEFAULT`. Because `pre_promo_a1`
    //    has a pinned page, migration cannot evict it, so `default` keeps a strong ref in
    //    `promoted_from`.
    let public = OpenCell::open(&base).await.unwrap();
    let w_pub = public.create_dax_window(ps, None).unwrap();
    public.map(extent, 0, ps, 0).await.unwrap();
    assert!(cache::find(a1.id(), extent).is_none());
    let default = cache::find(ArenaId::DEFAULT, extent).expect("default copy cached");
    assert!(
        pre_promo_a1.promoted_to().is_some_and(|p| Arc::ptr_eq(&p, &default)),
        "promoted_to must resolve to default entry"
    );

    // 3. `map_many`, `map_many_warm`, and `map_many_keeping_private` on `c2` all install the
    //    promoted default copy (never re-creating a tenant copy) and `FREE` maps zeros (#2501).
    let mapping = [WindowMapping {
        window_offset: 0,
        len: ps,
        contents: MappingContents::Extent { extent, offset: 0 },
    }];
    c2.map_many(&mapping).await.unwrap();
    c2.map_many_warm(&mapping).await.unwrap();
    c2.map_many_keeping_private(&mapping).await.unwrap();
    assert!(cache::find(a2.id(), extent).is_none(), "map_many* must use promoted default copy");
    c2.free(extent).unwrap();
    assert_eq!(
        c2.window_mappings().unwrap(),
        [WindowMapping { window_offset: 0, len: ps, contents: MappingContents::Zeros }]
    );
    drop(_w2);
    drop(c2);

    // 4. Close `c1` and `public` while `swap_hold` is STILL active (matching `handle_swap`
    //    dropping `self.memory` after taking `SwapHold`): forgetting `base_id` MUST NOT revoke
    //    `default` (#2502).
    drop(w1);
    drop(c1);
    drop(w_pub);
    drop(public);
    let (_, forgot_while_held) = crate::Host::process().cache().forget(|id| id == base_id);
    assert_eq!(
        forgot_while_held, 0,
        "pre-promotion swap hold registered while LocalCell was open must survive adoption"
    );
    assert!(cache::find(ArenaId::DEFAULT, extent).is_some());

    // 5. Verify `promoted_to` is acyclic (`Weak`): dropping our local `default` handle leaves only
    //    the cache's own entry holding `default` (`strong_count == 1`), even while `default` holds
    //    `pre_promo_a1` strongly for its pinned page (#2503).
    let default_weak = Arc::downgrade(&default);
    let tenant_weak = Arc::downgrade(&pre_promo_a1);
    drop(default);
    assert_eq!(
        default_weak.strong_count(),
        1,
        "promoted_to must not keep an extra strong ref on default (Arc cycle)"
    );

    // Unpin `pre_promo_a1`, drop our handle, and evict `a1`: `evict_pages_with_cause` must
    // release `resident` in O(1) and `CachedExtent::drop` must remove `tracked` in O(1), leaving
    // zero resident or dead weak records on `default` (#2503, #2519, #2520).
    pre_promo_a1.unplace_pinned(0..1);
    drop(pre_promo_a1);
    let evicted = crate::Host::process().cache().evict_least_used(Some(a1.id()), |_| false);
    assert_eq!(evicted, ps, "unpinned promoted tenant page must be evictable");
    assert_eq!(
        tenant_weak.strong_count(),
        0,
        "evicting the last page of a promoted tenant copy must release its strong ref immediately"
    );
    assert_eq!(
        default_weak.upgrade().unwrap().promoted_counts(),
        (0, 0),
        "default entry must retain zero resident or dead weak promotion records (#2520)"
    );

    // Drop `swap_hold` and forget `c1_id` -> default is revoked and dropped completely.
    drop(swap_hold);
    let (_, forgot_closed) = crate::Host::process().cache().forget(|id| id == c1_id);
    assert_eq!(forgot_closed, 1);
    assert_eq!(default_weak.strong_count(), 0, "default entry must be fully dropped with no cycle");
}

/// Hotbed review 410 #2517: `map_many_warm` racing with a tenant-to-public promotion must still
/// leave the installed public extent warmed (resident) before returning, never installing a cold
/// default-arena source after warming only the superseded tenant copy.
#[tokio::test(flavor = "multi_thread")]
async fn map_many_warm_warms_promoted_default_source_on_concurrent_promotion() {
    let dir = tempfile::tempdir().unwrap();
    let ps = page_size();
    let len = ps as usize;
    let (p_tenant, p_base) = (dir.path().join("tenant"), dir.path().join("base"));
    let source = made(&p_tenant, 1 << 24).await;
    let mut extents = Vec::new();
    for seq in 1..=8u64 {
        let ext = id(&source, seq);
        write(&source, ext, 0, &pattern(seq as u8, len)).await.unwrap();
        extents.push(ext);
    }
    source.commit(None).await.unwrap();
    source.fork_to(&p_base, crate::host_cell::fork_child(source.cell())).await.unwrap();
    drop(source);

    let opened = OpenCell::open(&p_base).await.unwrap();
    host_fs::may_block(|| opened.make_public().unwrap());
    drop(opened);

    let arena = Arena::new().unwrap();
    let tenant = Arc::new(
        Opening::here().unwrap().arena(Some(arena.clone())).open(&p_tenant).await.unwrap(),
    );
    let _w_tenant = tenant.create_dax_window(extents.len() as u64 * ps, None).unwrap();
    let public = Arc::new(OpenCell::open(&p_base).await.unwrap());
    let _w_pub = public.create_dax_window(extents.len() as u64 * ps, None).unwrap();

    // Seed all extents in the tenant arena cold (unfaulted), then race `map_many_warm` on the
    // tenant against public promotion of every extent.
    let mappings: Vec<WindowMapping> = extents
        .iter()
        .enumerate()
        .map(|(i, &extent)| WindowMapping {
            window_offset: i as u64 * ps,
            len: ps,
            contents: MappingContents::Extent { extent, offset: 0 },
        })
        .collect();
    tenant.map_many(&mappings).await.unwrap();
    for &ext in &extents {
        let cached = cache::find(arena.id(), ext).expect("cold tenant copy cached");
        assert_eq!(cached.held(), 0);
    }

    let public_task = {
        let public = Arc::clone(&public);
        let extents = extents.clone();
        tokio::spawn(async move {
            for (i, &ext) in extents.iter().enumerate() {
                public.map(ext, 0, ps, i as u64 * ps).await.unwrap();
            }
        })
    };
    tenant.map_many_warm(&mappings).await.unwrap();
    public_task.await.unwrap();

    // Every extent must now live in `ArenaId::DEFAULT` with its page warmed (resident), and the
    // tenant arena must hold none.
    for &ext in &extents {
        assert!(cache::find(arena.id(), ext).is_none());
        let default = cache::find(ArenaId::DEFAULT, ext).expect("promoted default copy");
        assert!(default.held() >= 1, "MAP_MANY_WARM must warm promoted default source for {ext:?}");
    }
}

/// A version is made of a cell at rest (`make_version`, `at_rest`'s `is_quiescent`), as of its last
/// commit; but `is_quiescent` asks only `LocalCell::has_open` (no extent open), not whether changes
/// are uncommitted: a guest's `FREE` not yet committed passes, and `commit_version` commits it, with
/// no root (`commit_locked(.., None)`): the version and the live cell both hold the old root, which
/// names the freed extent, gone. Refused (EBUSY), as with an extent open.
#[tokio::test(flavor = "multi_thread")]
async fn versions_are_refused_with_frees_uncommitted() {
    let (cell, _dir) = cell(1 << 20).await;
    let extent = id(&cell, 1);
    write(&cell, extent, 0, &pattern(1, BLOCK)).await.unwrap();
    cell.commit(Some(b"root naming the extent")).await.unwrap();
    cell.free(extent).unwrap();
    let made = cell.make_version(None).await.map_err(|err| err.errno());
    assert_eq!(made, Err(Some(Errno::EBUSY)), "a version made with a FREE uncommitted");
}

/// A fork of an open cell is of its last commit ("forks the open cell, as of its last commit";
/// `commit_version`: "A fork's need not [be quiescent]: it holds what the guest committed"), but
/// `commit_version(.., false)` commits through `commit_locked`, which seals every open extent
/// (`seal_open`): an extent the guest is still writing is sealed, in the fork and in the cell,
/// whose next write to it fails EPERM (sealed).
#[tokio::test(flavor = "multi_thread")]
async fn forks_leave_the_extents_their_guest_writes_open() {
    let (cell, dir) = cell(1 << 20).await;
    write(&cell, id(&cell, 1), 0, &pattern(1, BLOCK)).await.unwrap();
    cell.commit(Some(b"committed")).await.unwrap();
    let open = id(&cell, 2);
    write(&cell, open, 0, &pattern(2, BLOCK)).await.unwrap();
    let fork = dir.path().join("fork");
    cell.fork_to(&fork, host_cell::fork_child(cell.cell())).await.unwrap();
    let written = write(&cell, open, BLOCK as u64, &pattern(3, BLOCK)).await;
    assert_eq!(written, Ok(()), "the open extent, sealed by the fork, refuses its guest's write");
}

/// A guest's `FREE` of an extent between its `MAP`'s lookup of the extent and its install: the
/// connection runs a guest's requests several at once, and `map_counted` looks the extent up
/// (`mapped_of`, an await) before it takes the window's lock to install it, holding nothing of the
/// extent's in between. The free goes through whole there: the cell drops the extent, the cache
/// lets go of its copy (`ExtentCache::freed`), and `map_zeros_over` finds no mapping of it yet. The
/// map then installs the copy the cache let go of: the window maps a freed extent (snapshots name it,
/// and their restores fail ENOENT), and its pages, a copy no cache holds, are out of reach of a
/// shred's `ExtentCache::forget`, which revokes what the cache holds alone.
#[tokio::test(flavor = "multi_thread")]
async fn frees_between_a_maps_lookup_and_its_install_leave_no_mapping() {
    let (cell, _dir) = cell(1 << 20).await;
    let ps = page_size();
    let _window = cell.create_dax_window(4 * ps, None).unwrap();
    let extent = id(&cell, 1);
    write(&cell, extent, 0, &pattern(0xab, ps as usize)).await.unwrap();
    cell.commit(None).await.unwrap();
    // The MAP's lookup, as `map_counted` makes it before it takes the window's lock.
    let (looked_up, within) = cell.mapped_of(extent, 0, ps, 0).await.unwrap();
    cell.free(extent).unwrap();
    // The MAP's install, as `map_counted` makes it after.
    {
        let source: Arc<dyn Source> = looked_up;
        let mut dax = cell.dax.lock(&cell.halt).unwrap();
        dax.as_mut().unwrap().map(0, &source, 0, within);
    }
    let mapped: Vec<_> = (cell.window_mappings().unwrap().into_iter())
        .filter(|mapping| {
            matches!(mapping.contents, MappingContents::Extent { extent: named, .. } if named == extent)
        })
        .collect();
    assert_eq!(mapped, Vec::new(), "the window maps a freed extent");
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

/// Board 14722: a cell whose `migrating` marker can't be stat'd (a failing disk's `EIO`; a link to
/// itself here, `ELOOP`) is refused, never opened as a cell given up to no migration: given up, it
/// would open on its source again beside its target's.
#[tokio::test(flavor = "multi_thread")]
async fn openings_are_refused_when_the_migrating_markers_stat_fails() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("cell");
    let made = Opening::here().unwrap();
    let made = made.create(&path, 1 << 20, CellOf::New(host_cell::DEFAULT_TENANT)).await.unwrap();
    made.close().await;
    std::os::unix::fs::symlink("migrating", path.join("migrating")).unwrap();
    let refused = Opening::here().unwrap().open(&path).await.err().expect("an opening refused");
    assert!(format!("{refused:#}").contains("Too many levels of symbolic links"), "{refused:#}");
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

/// Board 15816:
/// 1. Closing an ephemeral fork evicts and punches its own written extents from `ExtentCache`
///    (`slabs::arenas_bytes` drops immediately) while keeping inherited shared base extents warm.
/// 2. `OpenCell::read_no_fill` reads an uncached extent without allocating any `ExtentCache` slab.
/// 3. Deleting a non-ephemeral cell also evicts and punches its sole-owned extents from
///    `ExtentCache`.
#[test]
fn ephemeral_close_and_delete_evict_owned_extents_keeping_base_warm() {
    use bucket_cell::object_bucket::ObjectBucket;

    let host = crate::Host::new();
    host.set_token(1);
    host.slabs().set_total_cap(None);
    tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap().block_on(async {
        let dir = tempfile::tempdir().unwrap();
        let eph_host_dir = dir.path().join("eph-host");
        host_fs::may_block(|| host_fs::create_dir(&eph_host_dir)).unwrap();
        let _eph_host = crate::ephemeral_host::open_on(&host, &eph_host_dir).await.unwrap();

        let bucket = Arc::new(
            ObjectBucket::new(Arc::new(object_store::memory::InMemory::new()), "ephemeral-evict")
                .unrouted(),
        );
        let bucket_url = format!("memory:///ephemeral-evict-{:p}", Arc::as_ptr(&bucket));
        crate::host_cell::use_bucket_on(&host, &bucket_url, Arc::clone(&bucket));

        let base_path = dir.path().join("base");
        let base = Opening::here_on(Arc::clone(&host))
            .unwrap()
            .create_kept(&base_path, 64 << 20, CellOf::New(host_cell::DEFAULT_TENANT), &bucket_url)
            .await
            .unwrap();
        let base_ext = id(&base, 1);
        let part = extent_frame::PART as usize;
        write(&base, base_ext, 0, &pattern(0x11, part)).await.unwrap();
        base.commit(None).await.unwrap();
        let ver_path = dir.path().join("version");
        base.uploaded_version_at(&ver_path).await.unwrap();
        base.close().await;

        let version =
            Opening::here_on(Arc::clone(&host)).unwrap().for_host().open(&ver_path).await.unwrap();

        // Fork an ephemeral child cell from the base version.
        let eph_path = dir.path().join("ephemeral-fork");
        version.fork_ephemeral(&eph_path, host_cell::DEFAULT_TENANT).await.unwrap();
        let child = Opening::here_on(Arc::clone(&host)).unwrap().open(&eph_path).await.unwrap();

        // Populate the base extent in ExtentCache by reading it through the fork.
        assert_eq!(read(&child, base_ext, 0, part).await, Ok(pattern(0x11, part)));
        let after_base = host.slabs().arenas_bytes();
        assert!(after_base >= part as u64, "base extent should populate ExtentCache: {after_base}");

        // Write and commit two 1 MiB extents in the ephemeral fork: read extent 1 via
        // `read_no_fill` (must allocate zero new ExtentCache slabs) and extent 2 via `read`
        // (populates 1 MiB slab).
        let own_no_fill = id(&child, 1);
        let own_cached = id(&child, 2);
        write(&child, own_no_fill, 0, &pattern(0x22, part)).await.unwrap();
        write(&child, own_cached, 0, &pattern(0x33, part)).await.unwrap();
        child.commit_ordered(None).await.unwrap();

        let mut buf = vec![0u8; part];
        child.read_no_fill(own_no_fill, 0, &mut buf).await.unwrap();
        assert_eq!(buf, pattern(0x22, part));
        assert_eq!(
            host.slabs().arenas_bytes(),
            after_base,
            "read_no_fill must not allocate ExtentCache slabs on a miss"
        );

        assert_eq!(read(&child, own_cached, 0, part).await, Ok(pattern(0x33, part)));
        let after_own = host.slabs().arenas_bytes();
        assert!(
            after_own >= after_base + part as u64,
            "cached read of own extent should populate ExtentCache ({after_own} vs {after_base})"
        );

        // Closing the ephemeral fork must evict and punch `own_cached`, dropping `arenas_bytes`
        // back to `after_base`, while keeping `base_ext` warm in `ExtentCache`.
        child.close().await;
        assert_eq!(
            host.slabs().arenas_bytes(),
            after_base,
            "closing ephemeral fork left its own extent slabs in ExtentCache"
        );
        let mut base_check = vec![0u8; 4096];
        assert_eq!(
            host.cache().try_read_present(
                crate::pages::ArenaId::DEFAULT,
                base_ext,
                0,
                &mut base_check
            ),
            Ok(true),
            "closing ephemeral fork must keep shared base extent warm in ExtentCache"
        );
        assert_eq!(base_check, pattern(0x11, part)[..4096]);

        // Also verify a non-ephemeral cell's sole-owned extents are evicted & punched on delete.
        let solo_path = dir.path().join("solo-bucket");
        let solo = Opening::here_on(Arc::clone(&host))
            .unwrap()
            .create_kept(&solo_path, 64 << 20, CellOf::New(host_cell::DEFAULT_TENANT), &bucket_url)
            .await
            .unwrap();
        let solo_ext = id(&solo, 1);
        write(&solo, solo_ext, 0, &pattern(0x44, part)).await.unwrap();
        solo.commit(None).await.unwrap();
        assert_eq!(read(&solo, solo_ext, 0, part).await, Ok(pattern(0x44, part)));
        let after_solo = host.slabs().arenas_bytes();
        assert!(after_solo >= after_base + part as u64);
        solo.close().await;
        // Closing a non-ephemeral cell keeps its cache warm until deleted.
        assert_eq!(host.slabs().arenas_bytes(), after_solo);
        OpenCell::delete_on_outcome(&host, &solo_path, Some(bucket.as_ref())).await.unwrap();
        assert_eq!(
            host.slabs().arenas_bytes(),
            after_base,
            "deleting a cell must evict and punch its sole-owned extents from ExtentCache"
        );

        version.close().await;
    });
}

/// Board 15816: when an extent's parts are already held readable in the local `PartCache`,
/// `CachedExtent::bring_in_local_ahead(0)` reads ahead `PARTS_AHEAD` parts from the local cache
/// with zero extra remote bucket GETs.
#[test]
fn bring_in_local_ahead_reads_ahead_from_warm_part_cache() {
    use bucket_cell::object_bucket::ObjectBucket;

    let host = crate::Host::new();
    tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap().block_on(async {
        let dir = tempfile::tempdir().unwrap();
        let bucket = Arc::new(
            ObjectBucket::new(Arc::new(object_store::memory::InMemory::new()), "local-ahead")
                .unrouted(),
        );
        let bucket_url = format!("memory:///local-ahead-{:p}", Arc::as_ptr(&bucket));
        crate::host_cell::use_bucket_on(&host, &bucket_url, Arc::clone(&bucket));

        let base_path = dir.path().join("base");
        let base = Opening::here_on(Arc::clone(&host))
            .unwrap()
            .create_kept(&base_path, 64 << 20, CellOf::New(host_cell::DEFAULT_TENANT), &bucket_url)
            .await
            .unwrap();
        let ext = id(&base, 1);
        let ext_partial = id(&base, 2);
        let len = 4 * extent_frame::PART;
        // Incompressible so each 1 MiB part stays larger than the 64 KiB tail GET and parts 2..4
        // of `ext_partial` genuinely remain cold in the bucket after reading part 0 (board 16871).
        let ext_bytes = incompressible(0x77, len as usize);
        let ext_partial_bytes = incompressible(0x88, len as usize);
        write(&base, ext, 0, &ext_bytes).await.unwrap();
        write(&base, ext_partial, 0, &ext_partial_bytes).await.unwrap();
        base.commit(None).await.unwrap();
        let ver_path = dir.path().join("version");
        base.uploaded_version_at(&ver_path).await.unwrap();
        base.close().await;

        let part_cache = Arc::new(
            host_fs::may_block(|| bucket_cell::cache::Cache::open(&dir.path().join("pc"), 1 << 30))
                .unwrap(),
        );
        let base_keeping = host_cell::keeping_on(&host).unwrap();
        let keeping =
            local_cell::upload::Options { cache: Some(Arc::clone(&part_cache)), ..base_keeping };
        let version = Opening::keeping_on(Arc::clone(&host), keeping.clone())
            .for_host()
            .open(&ver_path)
            .await
            .unwrap();
        let fork_path = dir.path().join("fork");
        version.fork_to(&fork_path, host_cell::named(11)).await.unwrap();

        // First open: warm all 4 parts of `ext` and ONLY part 0 (plus 1-part fetcher read-ahead
        // into part 1) of `ext_partial` into the local PartCache, leaving parts 2..4 of
        // `ext_partial` cold, then evict ExtentCache RAM completely.
        let warm =
            Opening::keeping_on(Arc::clone(&host), keeping.clone()).open(&fork_path).await.unwrap();
        assert_eq!(read(&warm, ext, 0, len as usize).await, Ok(ext_bytes));
        let partial_len = 4096usize;
        assert_eq!(
            read(&warm, ext_partial, 0, partial_len).await,
            Ok(ext_partial_bytes[..partial_len].to_vec())
        );
        warm.close().await;
        // Let the 1-part background fetcher read-ahead from the warming read of `ext_partial`
        // populate part 1 (leaving parts 2..4 cold in the bucket), then evict RAM.
        tokio::time::sleep(std::time::Duration::from_millis(150)).await;
        host.cache().evict_least_used(None, |_| false);
        assert!(part_cache.bytes() > 0, "expected local PartCache to hold cached parts");

        // Second open (cold ExtentCache RAM, warm local PartCache): `bring_in_local_ahead(0)` must
        // pull parts 0, 1, and 2 in parallel on first touch with ZERO bucket GETs!
        let cold_ram =
            Opening::keeping_on(Arc::clone(&host), keeping).open(&fork_path).await.unwrap();
        let (cached, _) = cold_ram.extent_for_list(ext, 0, len).await.unwrap();
        let part_pages = extent_frame::PART / crate::pages::page_size();
        let bucket_parts_before = crate::bucket::memory_on(&host)
            .fetches()
            .parts(bucket_cell::trace::Source::Bucket)
            .count;
        assert_eq!(cached.clone().bring_in_local_ahead(0).await, Ok(true));
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while cached.held() < 3 * part_pages && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert_eq!(
            cached.held(),
            3 * part_pages,
            "expected first-touch bring_in_local_ahead(0) on warm PartCache to bring in parts 0..3"
        );
        // Speculative local-only read-ahead must issue zero remote bucket GETs (review 461 #2938),
        // even when a partially cached extent has cold parts immediately following the warm prefix.
        let (cached_partial, _) = cold_ram.extent_for_list(ext_partial, 0, len).await.unwrap();
        let bucket_parts_before_partial = crate::bucket::memory_on(&host)
            .fetches()
            .parts(bucket_cell::trace::Source::Bucket)
            .count;
        assert_eq!(cached_partial.clone().bring_in_local_ahead(0).await, Ok(true));
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while cached_partial.held() < 2 * part_pages && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert_eq!(
            cached_partial.held(),
            2 * part_pages,
            "expected partially warm PartCache bring_in_local_ahead(0) to bring in warm parts 0..2 \
             and stop before cold parts 2..4 (review 462 #2950)"
        );
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        let bucket_parts_after = crate::bucket::memory_on(&host)
            .fetches()
            .parts(bucket_cell::trace::Source::Bucket)
            .count;
        assert_eq!(
            cached_partial.held(),
            2 * part_pages,
            "partially warm PartCache bring_in_local_ahead must not pull cold part 2"
        );
        assert_eq!(
            bucket_parts_before_partial, bucket_parts_before,
            "fully warm PartCache bring_in_local_ahead must issue zero bucket GETs"
        );
        assert_eq!(
            bucket_parts_after, bucket_parts_before_partial,
            "partially warm PartCache bring_in_local_ahead must not trigger remote bucket GETs \
             via Fetcher::read_ahead (review 461 #2938)"
        );
        cold_ram.close().await;
        version.close().await;
    });
}

/// Board 5554:
/// 1. `make_version`, `drop_versions`, and `share_version` on a kept version store (`CellRole::Version`)
///    must return `EROFS` without changing its commit, the cell's version list, or `VERSIONS_MADE`.
/// 2. Two concurrent unwindowed `make_version` calls at `MAX_VERSIONS - 1` must serialize under
///    `opening` so exactly one succeeds and the other fails with `EMLINK`.
#[tokio::test(flavor = "multi_thread")]
async fn kept_version_store_refuses_version_mutations_and_concurrent_make_version_respects_max() {
    let (writer, dir) = cell(64 << 20).await;
    let extent = id(&writer, 1);
    write(&writer, extent, 0, &pattern(9, BLOCK)).await.unwrap();
    writer.commit(None).await.unwrap();

    // Create a version locally (recorded in `VERSIONS_MADE`) and open a kept version store at it.
    let version_dir = dir.path().join("kept-version");
    let v1 = writer.uploaded_version_at(&version_dir).await.unwrap();
    assert!(
        host_cell::version_made_of_on(&writer.host, writer.cell(), v1).is_some(),
        "made version must be recorded in VERSIONS_MADE"
    );
    let version = Opening::here().unwrap().for_host().open(&version_dir).await.unwrap();
    let commit_before = version.local.last_commit().unwrap();

    assert_eq!(
        version.make_version(None).await.err().and_then(|e| e.errno()),
        Some(Errno::EROFS),
        "MakeVersion on kept version store must return EROFS"
    );
    assert_eq!(
        version.drop_versions(&[v1].into()).await.err().and_then(|e| e.errno()),
        Some(Errno::EROFS),
        "DropVersions on kept version store must return EROFS"
    );
    assert_eq!(
        version.share_version(v1, true).await.err().and_then(|e| e.errno()),
        Some(Errno::EROFS),
        "ShareVersion on kept version store must return EROFS"
    );
    assert_eq!(
        version.local.last_commit().unwrap(),
        commit_before,
        "refused version mutations must not advance the version store's commit"
    );
    assert!(
        host_cell::version_made_of_on(&writer.host, writer.cell(), v1).is_some(),
        "refused DropVersions on kept version store must not forget v1 from VERSIONS_MADE"
    );
    assert!(
        writer.versions().await.iter().any(|v| v.id == v1),
        "refused DropVersions on kept version store must preserve the cell's version list"
    );
    version.close().await;

    // Bring writer to `MAX_VERSIONS - 1` versions, then race two concurrent unwindowed
    // `make_version(None)` calls: exactly one must succeed and the other must return `EMLINK`.
    let target = bucket_cell::layout::MAX_VERSIONS - 1;
    for _ in 1..target {
        writer.make_version(None).await.unwrap();
    }
    assert_eq!(writer.versions().await.len(), target);

    let (a, b) = tokio::join!(writer.make_version(None), writer.make_version(None));
    let mut ok = 0usize;
    let mut emlink = 0usize;
    for res in [a, b] {
        match res {
            Ok(_) => ok += 1,
            Err(err) if err.errno() == Some(Errno::EMLINK) => emlink += 1,
            Err(err) => panic!("expected Ok or EMLINK from concurrent make_version, got: {err:#}"),
        }
    }
    assert_eq!((ok, emlink), (1, 1), "exactly one concurrent make_version must succeed");
    assert_eq!(
        writer.versions().await.len(),
        bucket_cell::layout::MAX_VERSIONS,
        "concurrent make_version must never exceed MAX_VERSIONS"
    );
    writer.close().await;
}

/// Boards 15829 & 15830 (review 460 #2931, #2932):
/// 1. Concurrent `make_version` calls must preserve every made version in `VERSIONS_MADE` instead
///    of an earlier snapshot pruning a newer concurrent maker's source-path record.
/// 2. Both quiescent and non-quiescent writer forks must check `MAX_VERSIONS` before creating a
///    scratch version and return `EMLINK` when the cell is already at `MAX_VERSIONS`.
#[tokio::test(flavor = "multi_thread")]
async fn concurrent_make_version_preserves_versions_made_and_writer_fork_respects_max_versions() {
    let (writer, _dir) = cell(64 << 20).await;
    let extent = id(&writer, 1);
    write(&writer, extent, 0, &pattern(11, BLOCK)).await.unwrap();
    writer.commit(None).await.unwrap();

    // Create MAX_VERSIONS - 2 versions, then race two concurrent `make_version(None)` tasks with
    // Task 1 paused right between sampling `self.versions()` and calling `made_version_on`
    // (board 15829, review 469 #2971): because `made_version_on` runs inside `at_rest` under
    // `opening.write`, Task 2 must stay blocked until Task 1 registers `id1` (if registration
    // ran outside `opening.write`, Task 2 would complete first and Task 1's stale snapshot would
    // prune `id2` from `VERSIONS_MADE`).
    for _ in 0..(bucket_cell::layout::MAX_VERSIONS - 2) {
        writer.make_version(None).await.unwrap();
    }
    let writer = Arc::new(writer);
    let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
    let (proceed_tx, proceed_rx) = tokio::sync::oneshot::channel();
    *writer.before_made_version.lock().unwrap() = Some((entered_tx, proceed_rx));

    let w1 = Arc::clone(&writer);
    let t1 = tokio::spawn(async move { w1.make_version(None).await });
    entered_rx.await.unwrap();

    // Review 470 #2977: deterministically verify `opening.write` is still held while Task 1 is
    // paused between `self.versions()` and `host_cell::made_version_on` (polling once with
    // `now_or_never` must yield `None`; moving registration outside `opening.write` fails this
    // immediately without relying on a sleep/timeout).
    {
        use futures::FutureExt as _;
        let write_probe = writer.opening.write(&writer.halt);
        let mut write_probe = std::pin::pin!(write_probe);
        assert!(
            write_probe.as_mut().now_or_never().is_none(),
            "make_version must still hold opening.write across host_cell::made_version_on"
        );
    }

    let w2 = Arc::clone(&writer);
    let t2 = tokio::spawn(async move { w2.make_version(None).await });
    let _ = proceed_tx.send(());

    let id1 = t1.await.unwrap().unwrap();
    let id2 = t2.await.unwrap().unwrap();
    assert_eq!(
        writer.versions().await.len(),
        bucket_cell::layout::MAX_VERSIONS,
        "expected cell to be at MAX_VERSIONS"
    );
    assert!(
        host_cell::version_made_of_on(&writer.host, writer.cell(), id1).is_some(),
        "concurrent make_version must keep id1 in VERSIONS_MADE"
    );
    assert!(
        host_cell::version_made_of_on(&writer.host, writer.cell(), id2).is_some(),
        "concurrent make_version must keep id2 in VERSIONS_MADE"
    );

    // At MAX_VERSIONS, both quiescent and non-quiescent writer forks must refuse with EMLINK
    // rather than bypassing the version limit with a scratch version (board 15830).
    let fork_q_dir = tempfile::tempdir().unwrap();
    let err_q = writer
        .fork_quiescent(fork_q_dir.path().join("fork-q"), writer.cell().tenant)
        .await
        .expect_err("quiescent writer fork at MAX_VERSIONS must fail with EMLINK");
    assert_eq!(err_q.errno(), Some(Errno::EMLINK), "unexpected error: {err_q:#}");

    let fork_nq_dir = tempfile::tempdir().unwrap();
    let err_nq = writer
        .fork(fork_nq_dir.path().join("fork-nq"), writer.cell().tenant)
        .await
        .expect_err("non-quiescent writer fork at MAX_VERSIONS must fail with EMLINK");
    assert_eq!(err_nq.errno(), Some(Errno::EMLINK), "unexpected error: {err_nq:#}");

    assert_eq!(
        writer.versions().await.len(),
        bucket_cell::layout::MAX_VERSIONS,
        "refused writer forks must not leave scratch versions behind"
    );
    Arc::try_unwrap(writer).ok().expect("only test holds writer").close().await;
}

/// Board 15845 (review 469 #2972): a concurrent `drop_versions` must serialize with `make_version`
/// so a version observed via `versions()` while its maker is in flight cannot be dropped before
/// `made_version_on` runs and resurrected in `versions_made`, and `made_version_on` must never
/// insert a version absent from `named`.
#[tokio::test(flavor = "multi_thread")]
async fn concurrent_drop_versions_cannot_resurrect_versions_made() {
    let (writer, _dir) = cell(64 << 20).await;
    let extent = id(&writer, 1);
    write(&writer, extent, 0, &pattern(17, BLOCK)).await.unwrap();
    writer.commit(None).await.unwrap();

    // Direct guard on `made_version_on`: a version absent from `named` must never be inserted.
    host_cell::made_version_on(
        &writer.host,
        writer.cell(),
        42,
        &writer.path,
        &std::collections::BTreeSet::new(),
    );
    assert!(
        host_cell::version_made_of_on(&writer.host, writer.cell(), 42).is_none(),
        "made_version_on must not insert a version absent from named"
    );

    let writer = Arc::new(writer);
    let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
    let (proceed_tx, proceed_rx) = tokio::sync::oneshot::channel();
    *writer.before_made_version.lock().unwrap() = Some((entered_tx, proceed_rx));

    let w_make = Arc::clone(&writer);
    let make_task = tokio::spawn(async move { w_make.make_version(None).await });
    entered_rx.await.unwrap();

    // A concurrent list caller sees the newly committed version while `make_version` is paused
    // right before `host_cell::made_version_on`.
    let listed = writer.versions().await;
    assert_eq!(listed.len(), 1);
    let seen_id = listed[0].id;
    let drop_ids = std::collections::BTreeSet::from([seen_id]);

    // Pin `drop_versions` in this task and poll it directly while `make_version` is paused before
    // `made_version_on`: it must yield `Pending` on `versions_ops` without reaching
    // `drop_reached_uploader` (board 15845, review 515 #3296, review 518 #3309).
    use futures::FutureExt as _;
    let made_id = {
        let mut drop_fut = std::pin::pin!(writer.drop_versions(&drop_ids));
        assert!(
            drop_fut.as_mut().now_or_never().is_none(),
            "drop_versions must yield Pending while make_version holds versions_ops"
        );
        assert!(
            !writer.drop_reached_uploader.load(std::sync::atomic::Ordering::Acquire),
            "drop_versions must not enter uploader.drop_versions while make_version holds versions_ops"
        );
        assert_eq!(writer.versions().await.len(), 1, "version must remain listed while blocked");

        let _ = proceed_tx.send(());

        let made_id = make_task.await.unwrap().unwrap();
        assert_eq!(made_id, seen_id);
        drop_fut.await.unwrap();
        made_id
    };
    assert!(
        writer.drop_reached_uploader.load(std::sync::atomic::Ordering::Acquire),
        "drop_versions must proceed to uploader once make_version releases versions_ops"
    );

    assert!(
        writer.versions().await.is_empty(),
        "dropped version must no longer appear in versions()"
    );
    assert!(
        host_cell::version_made_of_on(&writer.host, writer.cell(), made_id).is_none(),
        "dropped version must not be resurrected in versions_made"
    );

    // Review 515 #3299 / review 518 #3310: pause `drop_versions` at a controlled await point after
    // arming its cleanup guard, verify it is still Pending and `versions_made` is still present,
    // then cancel (drop) the future and verify `versions_made` is forgotten.
    let id2 = writer.make_version(None).await.unwrap();
    assert!(host_cell::version_made_of_on(&writer.host, writer.cell(), id2).is_some());
    writer.drop_reached_uploader.store(false, std::sync::atomic::Ordering::Release);
    let (drop_entered_tx, mut drop_entered_rx) = tokio::sync::oneshot::channel();
    let (_drop_proceed_tx, drop_proceed_rx) = tokio::sync::oneshot::channel();
    *writer.before_drop_uploader.lock().unwrap() = Some((drop_entered_tx, drop_proceed_rx));
    let drop_id2 = std::collections::BTreeSet::from([id2]);
    {
        let mut cancel_fut = std::pin::pin!(writer.drop_versions(&drop_id2));
        assert!(
            cancel_fut.as_mut().now_or_never().is_none(),
            "drop_versions must remain Pending at the controlled pre-uploader pause point"
        );
        assert!(
            drop_entered_rx.try_recv().is_ok(),
            "drop_versions must have armed its cleanup guard and entered the pause point"
        );
        assert!(
            writer.drop_reached_uploader.load(std::sync::atomic::Ordering::Acquire),
            "uncontested drop_versions must acquire versions_ops before pausing"
        );
        assert!(
            host_cell::version_made_of_on(&writer.host, writer.cell(), id2).is_some(),
            "versions_made must still exist while drop_versions is suspended"
        );
        // Drop `cancel_fut` without driving it to completion (simulates caller cancellation).
    }
    assert!(
        host_cell::version_made_of_on(&writer.host, writer.cell(), id2).is_none(),
        "cancelled drop_versions must still forget versions_made"
    );
    Arc::try_unwrap(writer).ok().expect("only test holds writer").close().await;
}

/// Board 16129: `map_many_keeping_private` must install all-or-nothing so a failed extent lookup
/// in a chunk batch never leaves a partial `Zeros` prefix installed in the DAX window (which on
/// sub-host-page discards would map `DirectZeros` over a live sibling unit).
#[tokio::test(flavor = "multi_thread")]
async fn map_many_keeping_private_failure_does_not_install_partial_zeros() {
    use crate::dax::{Private, SecondStage};

    #[derive(Default)]
    struct RecordingStage {
        maps: Mutex<Vec<(u64, u64)>>,
    }

    impl SecondStage for RecordingStage {
        fn map(&self, offset: u64, _phys: crate::slabs::PhysLocation, len: u64) {
            self.maps.lock().unwrap().push((offset, len));
        }
        fn unmap(&self, _offset: u64, _len: u64, _private: Private) {}
    }

    let (open_cell, _dir) = cell(4 << 20).await;
    let unit = crate::dax::map_unit();
    let window_size = (4 * crate::pages::page_size()).max(4 * unit);
    let stage = Arc::new(RecordingStage::default());
    let window = open_cell.create_copying_dax_window(window_size, stage.clone()).unwrap();

    // Write and commit a live extent for sibling unit `[unit, 2 * unit)`.
    let live_ext = id(&open_cell, 1);
    let missing_ext = id(&open_cell, 99);
    write(&open_cell, live_ext, 0, &pattern(0x5A, unit as usize)).await.unwrap();
    open_cell.commit(None).await.unwrap();

    // Batch 1: `[0, unit)` is `Zeros` followed by missing extent at `[unit, 2 * unit)`.
    // Must return ENOENT and leave ZERO pieces installed in the DAX window (so faulting offset 0
    // or `unit` still sees ENOENT rather than a partial `DirectZeros` mapping).
    let failed = open_cell
        .map_many_keeping_private(&[
            WindowMapping { window_offset: 0, len: unit, contents: MappingContents::Zeros },
            WindowMapping {
                window_offset: unit,
                len: unit,
                contents: MappingContents::Extent { extent: missing_ext, offset: 0 },
            },
        ])
        .await;
    assert_eq!(failed, Err(Errno::ENOENT));
    assert!(
        stage.maps.lock().unwrap().is_empty(),
        "failed map_many_keeping_private must not map any prefix into the stage"
    );
    assert_eq!(
        window.fault(0, crate::dax::Access::Read).await,
        Err(Errno::ENOENT),
        "failed map_many_keeping_private must not install partial Zeros at offset 0"
    );
    assert_eq!(
        window.fault(unit, crate::dax::Access::Read).await,
        Err(Errno::ENOENT),
        "sibling unit must remain unmapped until full chunk mapping succeeds"
    );

    // Batch 2: retry with `[0, unit)` Zeros and `[unit, 2 * unit)` live_ext succeeds atomically
    // and faults in the sibling cleanly.
    open_cell
        .map_many_keeping_private(&[
            WindowMapping { window_offset: 0, len: unit, contents: MappingContents::Zeros },
            WindowMapping {
                window_offset: unit,
                len: unit,
                contents: MappingContents::Extent { extent: live_ext, offset: 0 },
            },
        ])
        .await
        .unwrap();
    window.fault(0, crate::dax::Access::Read).await.unwrap();
    window.fault(unit, crate::dax::Access::Read).await.unwrap();
    assert!(
        !stage.maps.lock().unwrap().is_empty(),
        "retry with valid sibling extent must map the host page"
    );
    drop(window);
    open_cell.close().await;
}

/// Board 16475 + review 850 #4979/#4980/#4985:
/// 1. Closed `OpenCell::inspect` on an unborn root whose head PUT has not landed yet succeeds
///    strictly read-only with 0 bucket PUTs and leaves `Unborn` intact.
/// 2. Closed `OpenCell::inspect` on an unborn local fork child (`Made::Forking`) succeeds strictly
///    read-only instead of failing with `NoCell` (#4979).
/// 3. Delayed head-create reply hiding a remote takeover at a higher placement token is caught by
///    read-only bucket validation (`ESTALE`) instead of serving stale local unborn metadata (#4980).
/// 4. Equal-token handoff race: gating `inspect` while `settle` completes and another writer takes
///    the cell at the EXACT SAME placement token returns `Ok(inspected)`, issues 0 bucket PUTs,
///    and leaves the live writer unfenced (#4985).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn inspecting_closed_unborn_cell_is_read_only_and_never_fences_live_writer() {
    use bucket_cell::object_bucket::ObjectBucket;

    #[derive(Debug)]
    struct GatedStore {
        inner: object_store::memory::InMemory,
        /// If `Some((key_suffix, delay_after_put, sem, entered))`, pauses the matching `put_opts`
        /// either BEFORE writing to `inner` (`delay_after_put == false`) or AFTER writing to
        /// `inner` (`delay_after_put == true`, simulating a delayed HTTP reply; #4980).
        put_gate: std::sync::Mutex<
            Option<(String, bool, Arc<tokio::sync::Semaphore>, Arc<tokio::sync::Notify>)>,
        >,
        /// Optional one-shot gate on `get_opts` matching `key_suffix`: `(suffix, delay_after, sem,
        /// notify)`. When `delay_after` is true, `inner.get_opts` runs BEFORE blocking (simulating
        /// a delayed 404 racing settlement; review 853 #4996).
        get_gate: std::sync::Mutex<
            Option<(String, bool, Arc<tokio::sync::Semaphore>, Arc<tokio::sync::Notify>)>,
        >,
        puts: std::sync::Mutex<Vec<String>>,
    }
    impl std::fmt::Display for GatedStore {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("GatedStore")
        }
    }
    impl object_store::ObjectStore for GatedStore {
        fn put_opts<'life0, 'life1, 'async_trait>(
            &'life0 self,
            location: &'life1 object_store::path::Path,
            payload: object_store::PutPayload,
            opts: object_store::PutOptions,
        ) -> futures::future::BoxFuture<'async_trait, object_store::Result<object_store::PutResult>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            let key = location.to_string();
            let gate = {
                let mut g = self.put_gate.lock().unwrap();
                if g.as_ref().is_some_and(|(suffix, ..)| key.ends_with(suffix)) {
                    g.take()
                } else {
                    None
                }
            };
            let loc = location.clone();
            Box::pin(async move {
                if let Some((_, false, sem, notify)) = &gate {
                    notify.notify_one();
                    let _permit = sem.acquire().await.unwrap();
                }
                self.puts.lock().unwrap().push(key);
                let res = self.inner.put_opts(&loc, payload, opts).await;
                if let Some((_, true, sem, notify)) = &gate {
                    notify.notify_one();
                    let _permit = sem.acquire().await.unwrap();
                }
                res
            })
        }
        fn put_multipart_opts<'life0, 'life1, 'async_trait>(
            &'life0 self,
            location: &'life1 object_store::path::Path,
            opts: object_store::PutMultipartOptions,
        ) -> futures::future::BoxFuture<
            'async_trait,
            object_store::Result<Box<dyn object_store::MultipartUpload>>,
        >
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            self.inner.put_multipart_opts(location, opts)
        }
        fn get_opts<'life0, 'life1, 'async_trait>(
            &'life0 self,
            location: &'life1 object_store::path::Path,
            options: object_store::GetOptions,
        ) -> futures::future::BoxFuture<'async_trait, object_store::Result<object_store::GetResult>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            let key = location.to_string();
            let gate = {
                let mut g = self.get_gate.lock().unwrap();
                if g.as_ref().is_some_and(|(suffix, ..)| key.ends_with(suffix)) {
                    g.take()
                } else {
                    None
                }
            };
            let loc = location.clone();
            Box::pin(async move {
                if let Some((_, false, sem, notify)) = &gate {
                    notify.notify_one();
                    let _permit = sem.acquire().await.unwrap();
                }
                let res = self.inner.get_opts(&loc, options).await;
                if let Some((_, true, sem, notify)) = &gate {
                    notify.notify_one();
                    let _permit = sem.acquire().await.unwrap();
                }
                res
            })
        }
        fn delete_stream(
            &self,
            locations: futures::stream::BoxStream<
                'static,
                object_store::Result<object_store::path::Path>,
            >,
        ) -> futures::stream::BoxStream<'static, object_store::Result<object_store::path::Path>>
        {
            self.inner.delete_stream(locations)
        }
        fn list(
            &self,
            prefix: Option<&object_store::path::Path>,
        ) -> futures::stream::BoxStream<'static, object_store::Result<object_store::ObjectMeta>>
        {
            self.inner.list(prefix)
        }
        fn list_with_delimiter<'life0, 'life1, 'async_trait>(
            &'life0 self,
            prefix: Option<&'life1 object_store::path::Path>,
        ) -> futures::future::BoxFuture<'async_trait, object_store::Result<object_store::ListResult>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            self.inner.list_with_delimiter(prefix)
        }
        fn copy_opts<'life0, 'life1, 'life2, 'async_trait>(
            &'life0 self,
            from: &'life1 object_store::path::Path,
            to: &'life2 object_store::path::Path,
            options: object_store::CopyOptions,
        ) -> futures::future::BoxFuture<'async_trait, object_store::Result<()>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            'life2: 'async_trait,
            Self: 'async_trait,
        {
            self.inner.copy_opts(from, to, options)
        }
    }

    let host = crate::Host::new();
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(GatedStore {
        inner: object_store::memory::InMemory::new(),
        put_gate: std::sync::Mutex::new(None),
        get_gate: std::sync::Mutex::new(None),
        puts: std::sync::Mutex::new(Vec::new()),
    });
    let bucket = Arc::new(ObjectBucket::new(store.clone(), "board-16475").unrouted());
    let bucket_url = format!("memory:///board-16475-{:p}", Arc::as_ptr(&bucket));
    crate::host_cell::use_bucket_on(&host, &bucket_url, Arc::clone(&bucket));
    let placement_token = host_cell::keeping_on(&host).unwrap().token;

    // 1. Unborn root whose head PUT has not landed yet: inspect read-only with 0 PUTs, leaving
    //    `Unborn` intact.
    let sem1 = Arc::new(tokio::sync::Semaphore::new(0));
    let entered1 = Arc::new(tokio::sync::Notify::new());
    *store.put_gate.lock().unwrap() =
        Some(("/head".to_owned(), false, Arc::clone(&sem1), Arc::clone(&entered1)));
    let cell_path = dir.path().join("cell-root");
    let cell = Opening::here_on(Arc::clone(&host))
        .unwrap()
        .create_kept(&cell_path, 64 << 20, CellOf::New(host_cell::DEFAULT_TENANT), &bucket_url)
        .await
        .unwrap();
    let cell_id = cell.cell();
    tokio::time::timeout(std::time::Duration::from_secs(5), entered1.notified()).await.unwrap();
    write(&cell, id(&cell, 1), 0, &pattern(0x33, BLOCK)).await.unwrap();
    cell.commit_ordered(None).await.unwrap();
    cell.close().await;
    assert!(host.local().holds_unborn(cell_id, Some(&bucket_url)));

    store.puts.lock().unwrap().clear();
    let inspected = Opening::here_on(Arc::clone(&host)).unwrap().inspect(&cell_path).await.unwrap();
    assert_eq!(inspected.cell, cell_id);
    assert_eq!(inspected.info.used, BLOCK as u64);
    assert!(
        store.puts.lock().unwrap().is_empty(),
        "board 16475: inspecting unborn root must issue 0 bucket writes"
    );
    assert!(host.local().holds_unborn(cell_id, Some(&bucket_url)));

    // 2. Delayed 404 + equal-token handoff race (review 850 #4985, review 853 #4996): let
    //    `inspect`'s first head GET observe `NotFound` (`delay_after = true`), pause its reply
    //    while `making` finishes & settles AND another writer takes the cell at the EXACT SAME
    //    placement token (`Writer::open(bucket, cell_id, holder=99, token=placement_token)`).
    //    Resume the delayed 404 and verify `inspect` retries instead of returning `NoCell`,
    //    returns `Ok(inspected)` with 0 PUTs, and NEVER fences `live_writer`.
    let get_sem = Arc::new(tokio::sync::Semaphore::new(0));
    let get_entered = Arc::new(tokio::sync::Notify::new());
    *store.get_gate.lock().unwrap() =
        Some(("/head".to_owned(), true, Arc::clone(&get_sem), Arc::clone(&get_entered)));
    let host_for_inspect = Arc::clone(&host);
    let path_for_inspect = cell_path.clone();
    let inspect_task = tokio::spawn(async move {
        Opening::here_on(host_for_inspect).unwrap().inspect(&path_for_inspect).await
    });
    tokio::time::timeout(std::time::Duration::from_secs(5), get_entered.notified()).await.unwrap();
    // Release the root's head creation so it settles, then take with an equal placement token.
    sem1.add_permits(1);
    tokio::time::timeout(std::time::Duration::from_secs(5), host.local().makings_settled())
        .await
        .unwrap();
    let live_writer =
        bucket_cell::Writer::open(bucket.clone(), cell_id, 99, placement_token).await.unwrap();
    store.puts.lock().unwrap().clear();
    get_sem.add_permits(1);
    let post_settle = tokio::time::timeout(std::time::Duration::from_secs(5), inspect_task)
        .await
        .unwrap()
        .unwrap()
        .expect("board 16475 / #4985: equal-token inspect must succeed read-only");
    assert_eq!(post_settle.cell, cell_id);
    assert_eq!(post_settle.info.used, BLOCK as u64);
    assert!(
        store.puts.lock().unwrap().is_empty(),
        "board 16475: closed inspect across equal-token handoff must issue 0 bucket writes: {:?}",
        *store.puts.lock().unwrap()
    );
    let seg = live_writer
        .add_segment(
            bucket_cell::batch::SegmentBuilder::from(bucket_cell::batch::Commit {
                tag: 1,
                ..Default::default()
            })
            .close(&mut live_writer.chain())
            .frame_as(live_writer.keys().encrypting(), live_writer.framing()),
        )
        .unwrap();
    live_writer.upload(seg).await.unwrap();
    assert!(
        live_writer.acknowledge().await.is_ok(),
        "board 16475: closed inspect must never fence an equal-token live writer"
    );

    // 3. Delayed head-create reply hiding a remote takeover (#4980): let `head` PUT land in
    //    `inner` while delaying its reply back to `making`, let another host take at `token + 1`,
    //    and verify `inspect` returns `ESTALE` rather than stale unborn metadata.
    let sem2 = Arc::new(tokio::sync::Semaphore::new(0));
    let entered2 = Arc::new(tokio::sync::Notify::new());
    *store.put_gate.lock().unwrap() =
        Some(("/head".to_owned(), true, Arc::clone(&sem2), Arc::clone(&entered2)));
    let cell2_path = dir.path().join("cell-delayed-reply");
    let cell2 = Opening::here_on(Arc::clone(&host))
        .unwrap()
        .create_kept(&cell2_path, 64 << 20, CellOf::New(host_cell::DEFAULT_TENANT), &bucket_url)
        .await
        .unwrap();
    let cell2_id = cell2.cell();
    tokio::time::timeout(std::time::Duration::from_secs(5), entered2.notified()).await.unwrap();
    cell2.close().await;
    assert!(
        host.local().holds_unborn(cell2_id, Some(&bucket_url)),
        "cell2 must still appear unborn while head create reply is delayed"
    );
    let _remote_taker =
        bucket_cell::Writer::open(bucket.clone(), cell2_id, 100, placement_token + 1)
            .await
            .unwrap();
    let err = Opening::here_on(Arc::clone(&host)).unwrap().inspect(&cell2_path).await.unwrap_err();
    assert_eq!(
        err.errno(),
        Some(Errno::ESTALE),
        "review 850 #4980: delayed head create reply must not hide higher-token remote takeover: \
         {err:#}"
    );
    sem2.add_permits(1);
    host.local().makings_settled().await;

    // 4. Published unborn local fork child (`Made::Forking`, review 850 #4979, review 853 #4995):
    //    let the child's `Made::Forking` head PUT actually land (`let_land = true`) while pausing
    //    before parent ref / completion, close the child while still unborn, verify `head::read`
    //    observes `Made::Forking`, and verify `inspect` succeeds read-only with the inherited
    //    extent's used bytes instead of failing with `NoCell`.
    let base_path = dir.path().join("base-for-local-fork");
    let base = Opening::here_on(Arc::clone(&host))
        .unwrap()
        .create_kept(&base_path, 64 << 20, CellOf::New(host_cell::DEFAULT_TENANT), &bucket_url)
        .await
        .unwrap();
    write(&base, id(&base, 1), 0, &pattern(0x44, BLOCK)).await.unwrap();
    base.commit(None).await.unwrap();
    let ver_path = dir.path().join("kept-version");
    base.uploaded_version_at(&ver_path).await.unwrap();
    let ver =
        Opening::here_on(Arc::clone(&host)).unwrap().for_host().open(&ver_path).await.unwrap();

    let fork_child_id =
        bucket_cell::layout::CellId { tenant: base.cell().tenant, id: base.cell().id + 77 };
    let fork_child_head_suffix = bucket_cell::layout::head(fork_child_id);
    let sem3 = Arc::new(tokio::sync::Semaphore::new(0));
    let entered3 = Arc::new(tokio::sync::Notify::new());
    *store.put_gate.lock().unwrap() =
        Some((fork_child_head_suffix, true, Arc::clone(&sem3), Arc::clone(&entered3)));
    let fork_path = dir.path().join("unborn-fork-child");
    let fork_child = ver
        .fork_local(&fork_path, (fork_child_id, None), Opening::here_on(Arc::clone(&host)).unwrap())
        .await
        .unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(5), entered3.notified()).await.unwrap();
    fork_child.close().await;
    assert!(host.local().holds_unborn(fork_child_id, Some(&bucket_url)));
    let observed_fork_head =
        bucket_cell::head::read(&*bucket, fork_child_id).await.unwrap().head().unwrap().expect(
            "review 853 #4995: child Made::Forking head must already be published in bucket",
        );
    assert!(
        observed_fork_head.forking().is_some(),
        "review 853 #4995: published child head must still be Made::Forking"
    );
    store.puts.lock().unwrap().clear();
    let inspected_fork =
        Opening::here_on(Arc::clone(&host)).unwrap().inspect(&fork_path).await.unwrap();
    assert_eq!(inspected_fork.cell, fork_child_id);
    assert_eq!(
        inspected_fork.info.used, BLOCK as u64,
        "review 850 #4979 / #4995: inspecting published unborn local fork child must report \
         inherited used bytes"
    );
    assert!(
        store.puts.lock().unwrap().is_empty(),
        "review 850 #4979 / #4995: inspecting published unborn local fork child must issue 0 \
         bucket writes"
    );
    sem3.add_permits(1);
    host.local().makings_settled().await;
    ver.close().await;
    base.close().await;
}

/// Board 16542 + review 850 #4981/#4982/#4983/#4986:
/// 1. Live `fork_to` drops its scratch version asynchronously on the uploader loop without
///    blocking on the drop's bucket state write.
/// 2. Live-host `make_version(Some(keep_last))` flushes pending scratch drops before cutting so
///    user versions are never trimmed behind an in-flight scratch version (#4981).
/// 3. At `MAX_VERSIONS - 1`, gating the first fork's background drop proves the second fork waits
///    in `within_versions` until the pending drop lands and then succeeds (#4986).
/// 4. Queueing a drop after `Uploader::stop()` never strands `flush_pending_drops()` (#4983), and
///    a bucket failure that stops the writer during a background drop publishes `uploader.failed()`
///    (#4982).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn live_fork_drops_scratch_version_asynchronously_and_flushes_at_max_versions() {
    use bucket_cell::object_bucket::ObjectBucket;

    #[derive(Debug)]
    struct FailDropStateStore {
        inner: object_store::memory::InMemory,
        fail_state_put: std::sync::atomic::AtomicBool,
    }
    impl std::fmt::Display for FailDropStateStore {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("FailDropStateStore")
        }
    }
    impl object_store::ObjectStore for FailDropStateStore {
        fn put_opts<'life0, 'life1, 'async_trait>(
            &'life0 self,
            location: &'life1 object_store::path::Path,
            payload: object_store::PutPayload,
            opts: object_store::PutOptions,
        ) -> futures::future::BoxFuture<'async_trait, object_store::Result<object_store::PutResult>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            let key = location.to_string();
            let fail = key.contains("/state/") && self.fail_state_put.load(Ordering::Acquire);
            let loc = location.clone();
            Box::pin(async move {
                if fail {
                    // Non-retryable `Refusal::Denied` so `states::create` fails immediately and
                    // stops the `Writer` without backoff or idempotency re-reads.
                    return Err(object_store::Error::PermissionDenied {
                        path: key,
                        source: Box::new(std::io::Error::new(
                            std::io::ErrorKind::PermissionDenied,
                            "injected state put denial",
                        )),
                    });
                }
                self.inner.put_opts(&loc, payload, opts).await
            })
        }
        fn put_multipart_opts<'life0, 'life1, 'async_trait>(
            &'life0 self,
            location: &'life1 object_store::path::Path,
            opts: object_store::PutMultipartOptions,
        ) -> futures::future::BoxFuture<
            'async_trait,
            object_store::Result<Box<dyn object_store::MultipartUpload>>,
        >
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            self.inner.put_multipart_opts(location, opts)
        }
        fn get_opts<'life0, 'life1, 'async_trait>(
            &'life0 self,
            location: &'life1 object_store::path::Path,
            options: object_store::GetOptions,
        ) -> futures::future::BoxFuture<'async_trait, object_store::Result<object_store::GetResult>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            self.inner.get_opts(location, options)
        }
        fn delete_stream(
            &self,
            locations: futures::stream::BoxStream<
                'static,
                object_store::Result<object_store::path::Path>,
            >,
        ) -> futures::stream::BoxStream<'static, object_store::Result<object_store::path::Path>>
        {
            self.inner.delete_stream(locations)
        }
        fn list(
            &self,
            prefix: Option<&object_store::path::Path>,
        ) -> futures::stream::BoxStream<'static, object_store::Result<object_store::ObjectMeta>>
        {
            self.inner.list(prefix)
        }
        fn list_with_delimiter<'life0, 'life1, 'async_trait>(
            &'life0 self,
            prefix: Option<&'life1 object_store::path::Path>,
        ) -> futures::future::BoxFuture<'async_trait, object_store::Result<object_store::ListResult>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            self.inner.list_with_delimiter(prefix)
        }
        fn copy_opts<'life0, 'life1, 'life2, 'async_trait>(
            &'life0 self,
            from: &'life1 object_store::path::Path,
            to: &'life2 object_store::path::Path,
            options: object_store::CopyOptions,
        ) -> futures::future::BoxFuture<'async_trait, object_store::Result<()>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            'life2: 'async_trait,
            Self: 'async_trait,
        {
            self.inner.copy_opts(from, to, options)
        }
    }

    let host = crate::Host::new();
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(FailDropStateStore {
        inner: object_store::memory::InMemory::new(),
        fail_state_put: std::sync::atomic::AtomicBool::new(false),
    });
    let ratchet = bucket_cell::testing::ratchet_at(bucket_cell::layout::STORAGE_EPOCH_STATES);
    let bucket =
        Arc::new(ObjectBucket::new(store.clone(), "board-16542").with_ratchet(ratchet).unrouted());
    let bucket_url = format!("memory:///board-16542-{:p}", Arc::as_ptr(&bucket));
    crate::host_cell::use_bucket_on(&host, &bucket_url, Arc::clone(&bucket));

    let parent_path = dir.path().join("parent");
    let parent = Arc::new(
        Opening::here_on(Arc::clone(&host))
            .unwrap()
            .create_kept(
                &parent_path,
                64 << 20,
                CellOf::New(host_cell::DEFAULT_TENANT),
                &bucket_url,
            )
            .await
            .unwrap(),
    );
    write(&parent, id(&parent, 1), 0, &pattern(0x55, BLOCK)).await.unwrap();
    parent.commit(None).await.unwrap();
    parent.wait_uploaded().await.unwrap();
    let user_a = parent.make_version(None).await.unwrap();

    // 1. Live `fork_to` must return immediately while its scratch-version drop is gated BEFORE
    //    `writer.held` (`upload::drop_versions`, review 853 #4998); and a windowed
    //    `make_version(Some(2))` must block inside `within_versions` BEFORE advancing the local
    //    commit watermark so `user_a` is NEVER trimmed behind the in-flight scratch version
    //    (review 850 #4981, review 853 #4998).
    let gate1 = Arc::new((std::sync::Mutex::new((false, false)), std::sync::Condvar::new()));
    let gate1_for_cb = Arc::clone(&gate1);
    let guard1 = fail::FailGuard::with_callback("upload::drop_versions", move || {
        let (lock, cvar) = &*gate1_for_cb;
        let mut guard = lock.lock().unwrap();
        guard.0 = true;
        cvar.notify_all();
        let _ = cvar.wait_timeout_while(guard, std::time::Duration::from_secs(5), |state| !state.1);
    })
    .unwrap();
    let child1 =
        bucket_cell::layout::CellId { tenant: parent.cell().tenant, id: parent.cell().id + 1001 };
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        parent.fork_to(dir.path().join("child1"), child1),
    )
    .await
    .expect("board 16542: live fork_to must not block on scratch version drop")
    .unwrap();
    {
        let (lock, cvar) = &*gate1;
        let guard = lock.lock().unwrap();
        let (guard, _) = cvar
            .wait_timeout_while(guard, std::time::Duration::from_secs(5), |state| !state.0)
            .unwrap();
        assert!(guard.0, "child1 background drop must enter upload::drop_versions gate");
    }
    // `writer.held` is uncontested while parked at `upload::drop_versions`, so `parent.versions()`
    // returns immediately and `parent.committed()` lets us verify `make_b` has NOT committed yet.
    assert_eq!(parent.versions().await.len(), 2);
    let commit_before_make_b = parent.committed().unwrap();
    let parent_for_v = Arc::clone(&parent);
    let mut make_b = tokio::spawn(async move { parent_for_v.make_version(Some(2)).await });
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    assert!(
        !make_b.is_finished(),
        "review 850 #4981 / #4998: windowed make_version(Some(2)) must wait for pending scratch \
         drop"
    );
    assert_eq!(
        parent.committed().unwrap(),
        commit_before_make_b,
        "review 853 #4998: make_version(Some(2)) must block in within_versions BEFORE committing \
         the local version cut"
    );
    {
        let (lock, cvar) = &*gate1;
        let mut guard = lock.lock().unwrap();
        guard.1 = true;
        cvar.notify_all();
    }
    drop(guard1);
    let user_b = tokio::time::timeout(std::time::Duration::from_secs(5), &mut make_b)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let kept_ids: Vec<u64> = parent.versions().await.into_iter().map(|v| v.id).collect();
    assert_eq!(
        kept_ids,
        vec![user_a, user_b],
        "review 850 #4981: user_a must be preserved when make_version(Some(2)) follows live fork"
    );

    // 2. Fill parent to `MAX_VERSIONS - 1` versions, gate `child2`'s background drop at
    //    `upload::drop_versions` (strictly BEFORE `writer.drop_versions` acquires `writer.held`,
    //    so `parent.versions()` immediately observes `MAX_VERSIONS` without blocking on the head
    //    lock; review 850 #4986). Verify `child3` waits in `within_versions` until released, then
    //    succeeds with all `MAX_VERSIONS - 1` named versions preserved.
    let mut expected_ids = kept_ids;
    while expected_ids.len() < bucket_cell::layout::MAX_VERSIONS - 1 {
        expected_ids.push(parent.make_version(None).await.unwrap());
    }
    let gate_state = Arc::new((std::sync::Mutex::new((false, false)), std::sync::Condvar::new()));
    let gate_for_cb = Arc::clone(&gate_state);
    let guard2 = fail::FailGuard::with_callback("upload::drop_versions", move || {
        let (lock, cvar) = &*gate_for_cb;
        let mut guard = lock.lock().unwrap();
        guard.0 = true;
        cvar.notify_all();
        let _ = cvar.wait_timeout_while(guard, std::time::Duration::from_secs(5), |state| !state.1);
    })
    .unwrap();
    let child2 =
        bucket_cell::layout::CellId { tenant: parent.cell().tenant, id: parent.cell().id + 1002 };
    parent.fork_to(dir.path().join("child2"), child2).await.unwrap();
    // Wait until `child2`'s background drop is parked BEFORE `writer.held`.
    {
        let (lock, cvar) = &*gate_state;
        let guard = lock.lock().unwrap();
        let (guard, _) = cvar
            .wait_timeout_while(guard, std::time::Duration::from_secs(5), |state| !state.0)
            .unwrap();
        assert!(guard.0, "child2 background drop must enter upload::drop_versions gate");
    }
    // `writer.held` is uncontested, so `parent.versions()` immediately reports `MAX_VERSIONS`.
    assert_eq!(
        parent.versions().await.len(),
        bucket_cell::layout::MAX_VERSIONS,
        "review 850 #4986: cell must be at MAX_VERSIONS with writer.held uncontested"
    );
    let child3 =
        bucket_cell::layout::CellId { tenant: parent.cell().tenant, id: parent.cell().id + 1003 };
    let parent_for_c3 = Arc::clone(&parent);
    let c3_path = dir.path().join("child3");
    let mut c3_task = tokio::spawn(async move { parent_for_c3.fork_to(c3_path, child3).await });
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    assert!(
        !c3_task.is_finished(),
        "review 850 #4986: child3 at MAX_VERSIONS-1 must wait in within_versions for child2's \
         pending scratch drop instead of returning EMLINK"
    );
    {
        let (lock, cvar) = &*gate_state;
        let mut guard = lock.lock().unwrap();
        guard.1 = true;
        cvar.notify_all();
    }
    drop(guard2);
    tokio::time::timeout(std::time::Duration::from_secs(5), &mut c3_task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    parent.uploader().unwrap().flush_pending_drops().await;
    let final_ids: Vec<u64> = parent.versions().await.into_iter().map(|v| v.id).collect();
    assert_eq!(final_ids, expected_ids);

    // 3. Review 850 #4983: queueing a background drop AFTER `uploader.stop()` completes must not
    //    strand `flush_pending_drops()`.
    let uploader = parent.uploader().unwrap();
    uploader.stop().await;
    uploader.drop_versions_background(std::collections::BTreeSet::from([0xdead_beef]));
    tokio::time::timeout(std::time::Duration::from_secs(5), uploader.flush_pending_drops())
        .await
        .expect("review 850 #4983: flush_pending_drops must not hang after clean stop");
    Arc::try_unwrap(parent).ok().expect("test holds sole Arc<OpenCell>").close().await;

    // 4. Review 850 #4982 & review 853 #4997: a bucket failure during a background drop that stops
    //    the `Writer` must publish `uploader.failed()` BEFORE waking `flush_pending_drops()`, and
    //    a windowed `make_version(Some(2))` that entered `within_versions` while the drop was in
    //    flight must propagate that terminal failure instead of cutting on the stopped writer.
    let fail_path = dir.path().join("parent-drop-fail");
    let fail_parent = Arc::new(
        Opening::here_on(Arc::clone(&host))
            .unwrap()
            .create_kept(&fail_path, 64 << 20, CellOf::New(host_cell::DEFAULT_TENANT), &bucket_url)
            .await
            .unwrap(),
    );
    write(&fail_parent, id(&fail_parent, 1), 0, &pattern(0x66, BLOCK)).await.unwrap();
    fail_parent.commit(None).await.unwrap();
    fail_parent.wait_uploaded().await.unwrap();
    let v_fail = fail_parent.make_version(None).await.unwrap();
    fail_parent.wait_uploaded().await.unwrap();
    let gate4 = Arc::new((std::sync::Mutex::new((false, false)), std::sync::Condvar::new()));
    let gate4_for_cb = Arc::clone(&gate4);
    let guard4 = fail::FailGuard::with_callback("upload::drop_versions", move || {
        let (lock, cvar) = &*gate4_for_cb;
        let mut guard = lock.lock().unwrap();
        guard.0 = true;
        cvar.notify_all();
        let _ = cvar.wait_timeout_while(guard, std::time::Duration::from_secs(5), |state| !state.1);
    })
    .unwrap();
    store.fail_state_put.store(true, Ordering::Release);
    let fail_uploader = fail_parent.uploader().unwrap();
    fail_uploader.drop_versions_background(std::collections::BTreeSet::from([v_fail]));
    {
        let (lock, cvar) = &*gate4;
        let guard = lock.lock().unwrap();
        let (guard, _) = cvar
            .wait_timeout_while(guard, std::time::Duration::from_secs(5), |state| !state.0)
            .unwrap();
        assert!(guard.0, "failing background drop must enter upload::drop_versions gate");
    }
    let fail_parent_for_v = Arc::clone(&fail_parent);
    let make_while_failing =
        tokio::spawn(async move { fail_parent_for_v.make_version(Some(2)).await });
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    assert!(!make_while_failing.is_finished());
    {
        let (lock, cvar) = &*gate4;
        let mut guard = lock.lock().unwrap();
        guard.1 = true;
        cvar.notify_all();
    }
    drop(guard4);
    let make_res = tokio::time::timeout(std::time::Duration::from_secs(5), make_while_failing)
        .await
        .expect("make_version waiting on failing background drop must complete")
        .unwrap();
    assert!(
        make_res.is_err(),
        "review 853 #4997: windowed make_version must fail when pending drop stops writer: \
         {make_res:?}"
    );
    assert!(
        fail_uploader.failed().is_some(),
        "review 850 #4982 / #4997: background drop stopping writer must publish uploader.failed() \
         before waking flush_pending_drops"
    );
    store.fail_state_put.store(false, Ordering::Release);
    Arc::try_unwrap(fail_parent).ok().expect("test holds sole Arc<OpenCell>").close().await;
}

/// Boards 16432 & 16433:
/// 1. When `PlaceCell` (or an adopting opening that closes before making finishes) raises an
///    unborn cell's placement token past the maker's initial token with no pending WAL, settlement
///    reconciles the bucket head to the higher token instead of caching a stale taking (#16432).
/// 2. When `PlaceCell` arrives after settlement already cached `Left::Taken`, or chains again
///    while a background raise is in flight, `Takings::place` + `finish_raise` reconcile the
///    bucket head to the highest accepted token so no lower-token host can take the cell (#16433).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unborn_settlement_and_post_settle_place_reconcile_higher_placement_token() {
    use bucket_cell::object_bucket::ObjectBucket;

    #[derive(Debug)]
    struct GateHeadPutStore {
        inner: object_store::memory::InMemory,
        put_gate: std::sync::Mutex<
            Option<(String, Arc<tokio::sync::Semaphore>, Arc<tokio::sync::Notify>)>,
        >,
    }
    impl std::fmt::Display for GateHeadPutStore {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("GateHeadPutStore")
        }
    }
    impl object_store::ObjectStore for GateHeadPutStore {
        fn put_opts<'life0, 'life1, 'async_trait>(
            &'life0 self,
            location: &'life1 object_store::path::Path,
            payload: object_store::PutPayload,
            opts: object_store::PutOptions,
        ) -> futures::future::BoxFuture<'async_trait, object_store::Result<object_store::PutResult>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            let key = location.to_string();
            let gate = {
                let mut g = self.put_gate.lock().unwrap();
                if g.as_ref().is_some_and(|(suffix, ..)| key.ends_with(suffix)) {
                    g.take()
                } else {
                    None
                }
            };
            let loc = location.clone();
            Box::pin(async move {
                if let Some((_, sem, notify)) = gate {
                    notify.notify_one();
                    sem.acquire().await.unwrap().forget();
                }
                self.inner.put_opts(&loc, payload, opts).await
            })
        }
        fn put_multipart_opts<'life0, 'life1, 'async_trait>(
            &'life0 self,
            location: &'life1 object_store::path::Path,
            opts: object_store::PutMultipartOptions,
        ) -> futures::future::BoxFuture<
            'async_trait,
            object_store::Result<Box<dyn object_store::MultipartUpload>>,
        >
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            self.inner.put_multipart_opts(location, opts)
        }
        fn get_opts<'life0, 'life1, 'async_trait>(
            &'life0 self,
            location: &'life1 object_store::path::Path,
            options: object_store::GetOptions,
        ) -> futures::future::BoxFuture<'async_trait, object_store::Result<object_store::GetResult>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            self.inner.get_opts(location, options)
        }
        fn delete_stream(
            &self,
            locations: futures::stream::BoxStream<
                'static,
                object_store::Result<object_store::path::Path>,
            >,
        ) -> futures::stream::BoxStream<'static, object_store::Result<object_store::path::Path>>
        {
            self.inner.delete_stream(locations)
        }
        fn list(
            &self,
            prefix: Option<&object_store::path::Path>,
        ) -> futures::stream::BoxStream<'static, object_store::Result<object_store::ObjectMeta>>
        {
            self.inner.list(prefix)
        }
        fn list_with_delimiter<'life0, 'life1, 'async_trait>(
            &'life0 self,
            prefix: Option<&'life1 object_store::path::Path>,
        ) -> futures::future::BoxFuture<'async_trait, object_store::Result<object_store::ListResult>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            self.inner.list_with_delimiter(prefix)
        }
        fn copy_opts<'life0, 'life1, 'life2, 'async_trait>(
            &'life0 self,
            from: &'life1 object_store::path::Path,
            to: &'life2 object_store::path::Path,
            options: object_store::CopyOptions,
        ) -> futures::future::BoxFuture<'async_trait, object_store::Result<()>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            'life2: 'async_trait,
            Self: 'async_trait,
        {
            self.inner.copy_opts(from, to, options)
        }
    }

    let host = crate::Host::new();
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(GateHeadPutStore {
        inner: object_store::memory::InMemory::new(),
        put_gate: std::sync::Mutex::new(None),
    });
    let bucket = Arc::new(ObjectBucket::new(store.clone(), "board-16432").unrouted());
    let bucket_url = format!("memory:///board-16432-{:p}", Arc::as_ptr(&bucket));
    crate::host_cell::use_bucket_on(&host, &bucket_url, Arc::clone(&bucket));

    let keeping_at =
        |token: u64| local_cell::upload::Options { token, ..host_cell::keeping_on(&host).unwrap() };

    // 1. Board 16432: maker captures token 9, PlaceCell records 10, an opening adopts at 10 and
    //    closes with no pending WAL before making finishes -> settlement must raise head to 10.
    let sem1 = Arc::new(tokio::sync::Semaphore::new(0));
    let entered1 = Arc::new(tokio::sync::Notify::new());
    *store.put_gate.lock().unwrap() =
        Some(("/head".to_owned(), Arc::clone(&sem1), Arc::clone(&entered1)));
    let p1 = dir.path().join("cell-16432");
    let c1 = Opening::keeping_on(Arc::clone(&host), keeping_at(9))
        .create_kept(&p1, 64 << 20, CellOf::New(host_cell::DEFAULT_TENANT), &bucket_url)
        .await
        .unwrap();
    let id1 = c1.cell();
    tokio::time::timeout(std::time::Duration::from_secs(5), entered1.notified()).await.unwrap();
    c1.close().await;
    let p1_place = p1.clone();
    let host_place = Arc::clone(&host);
    local_cell::upload::blocking(move || OpenCell::place_on(&host_place, &p1_place, 10)).unwrap();
    let adopted = Opening::keeping_on(Arc::clone(&host), keeping_at(10)).open(&p1).await.unwrap();
    adopted.close().await;
    sem1.add_permits(1);
    tokio::time::timeout(std::time::Duration::from_secs(5), host.local().makings_settled())
        .await
        .unwrap();
    let h1 = bucket_cell::head::live(&*bucket, id1).await.unwrap().unwrap();
    assert_eq!(h1.token, 10, "board 16432: settlement must reconcile head token to 10");
    assert!(
        matches!(
            bucket_cell::Writer::open(bucket.clone(), id1, 99, 9).await,
            Err(bucket_cell::Error::Stale)
        ),
        "board 16432: another host must not take cell at stale token 9 after placement 10"
    );

    // 2. Board 16433: PlaceCell arrives AFTER settlement already cached `Left::Taken(9)`, AND a
    //    second PlaceCell (11) chains while the raise 9 -> 10 PUT is in flight -> head reaches 11.
    let p2 = dir.path().join("cell-16433");
    let c2 = Opening::keeping_on(Arc::clone(&host), keeping_at(9))
        .create_kept(&p2, 64 << 20, CellOf::New(host_cell::DEFAULT_TENANT), &bucket_url)
        .await
        .unwrap();
    let id2 = c2.cell();
    c2.close().await;
    tokio::time::timeout(std::time::Duration::from_secs(5), host.local().makings_settled())
        .await
        .unwrap();
    assert_eq!(bucket_cell::head::live(&*bucket, id2).await.unwrap().unwrap().token, 9);

    let sem2 = Arc::new(tokio::sync::Semaphore::new(0));
    let entered2 = Arc::new(tokio::sync::Notify::new());
    *store.put_gate.lock().unwrap() =
        Some(("/head".to_owned(), Arc::clone(&sem2), Arc::clone(&entered2)));
    let p2_a = p2.clone();
    let host_a = Arc::clone(&host);
    local_cell::upload::blocking(move || OpenCell::place_on(&host_a, &p2_a, 10)).unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(5), entered2.notified()).await.unwrap();
    let p2_b = p2.clone();
    let host_b = Arc::clone(&host);
    local_cell::upload::blocking(move || OpenCell::place_on(&host_b, &p2_b, 11)).unwrap();
    sem2.add_permits(1);
    tokio::time::timeout(std::time::Duration::from_secs(5), host.local().makings_settled())
        .await
        .unwrap();
    let h2 = bucket_cell::head::live(&*bucket, id2).await.unwrap().unwrap();
    assert_eq!(
        h2.token, 11,
        "board 16433: post-settlement and chained PlaceCell must raise bucket head to 11"
    );
    assert!(
        matches!(
            bucket_cell::Writer::open(bucket.clone(), id2, 100, 10).await,
            Err(bucket_cell::Error::Stale)
        ),
        "board 16433: stale token 10 must be refused after placement 11"
    );

    // 3. Review 859 finding 5028 & review 862 finding 5062: synchronous `OpenCell::place_bucket_on`
    //    fences even when a second host raced and took the cell at token 11 (changing holder/epoch),
    //    the fence holds IMMEDIATELY on return without waiting for `makings_settled()`, AND the
    //    active lower-token writer's layout-39 GET-only `acknowledge()` is fenced (`Error::Fenced`).
    let racer = bucket_cell::Writer::open(bucket.clone(), id2, 777, 11).await.unwrap();
    OpenCell::place_bucket_on(&host, &p2, 12, &bucket).await.unwrap();
    assert_eq!(
        bucket_cell::head::live(&*bucket, id2).await.unwrap().unwrap().token,
        12,
        "finding 5028: place_bucket_on must synchronously fence lower-token holder to 12"
    );
    assert!(
        matches!(
            bucket_cell::Writer::open(bucket.clone(), id2, 778, 11).await,
            Err(bucket_cell::Error::Stale)
        ),
        "finding 5028: token 11 must be refused immediately after place_bucket_on(12) returns"
    );
    let racer_seg = racer
        .add_segment(
            bucket_cell::SegmentBuilder::from(bucket_cell::Commit {
                tag: 1,
                ..bucket_cell::Commit::default()
            })
            .close(&mut racer.chain())
            .frame_as(racer.keys().encrypting(), racer.framing()),
        )
        .unwrap();
    racer.upload(racer_seg).await.unwrap();
    assert_eq!(
        racer.acknowledge().await,
        Err(bucket_cell::Error::Fenced),
        "finding 5062: place_bucket_on must rotate holder so an active lower-token writer's \
         GET-only acknowledge fails with Fenced"
    );
    // Review 866 finding 5090: on layout 39, fencing a foreign holder must also advance epoch
    // without opening it (`mid_take() == true`, `trusted() == false`) so late states written by
    // the fenced writer are never trusted by readers.
    let after_fence = bucket_cell::states::trusted(&*bucket, id2).await.unwrap().unwrap();
    if after_fence.of_states() {
        assert!(
            !after_fence.trusted(),
            "finding 5090: fencing a foreign holder via place_bucket_on must leave record \
             mid-take (untrusted) until the next claim opens its epoch"
        );
    }

    // 4. Review 859 finding 5027: on a fresh Host with an empty `Takings` cache (simulating
    //    restart or cache eviction), `place_bucket_on` must still raise the bucket head to 13
    //    synchronously before returning.
    let fresh_host = crate::Host::new();
    host_cell::use_bucket_on(&fresh_host, &bucket_url, Arc::clone(&bucket));
    OpenCell::place_bucket_on(&fresh_host, &p2, 13, &bucket).await.unwrap();
    assert_eq!(
        bucket_cell::head::live(&*bucket, id2).await.unwrap().unwrap().token,
        13,
        "finding 5027: place_bucket_on on a fresh Host must raise bucket head to 13"
    );
    assert!(
        matches!(
            bucket_cell::Writer::open(bucket.clone(), id2, 779, 12).await,
            Err(bucket_cell::Error::Stale)
        ),
        "finding 5027: token 12 must be refused immediately after fresh-host placement 13"
    );

    // 4a. Review 866 finding 5092: on a fresh Host with an empty `Takings` cache, `place_bucket_on`
    //     MUST NOT acknowledge `Ok(())` when the bucket head is missing (`NoCell`), because an
    //     earlier crashed host may still have an in-flight create at a lower token.
    let sem_no_head = Arc::new(tokio::sync::Semaphore::new(0));
    let entered_no_head = Arc::new(tokio::sync::Notify::new());
    *store.put_gate.lock().unwrap() =
        Some(("/head".to_owned(), Arc::clone(&sem_no_head), Arc::clone(&entered_no_head)));
    let p_no_head = dir.path().join("cell-5092-no-head");
    let c_no_head = Opening::keeping_on(Arc::clone(&host), keeping_at(9))
        .create_kept(&p_no_head, 64 << 20, CellOf::New(host_cell::DEFAULT_TENANT), &bucket_url)
        .await
        .unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(5), entered_no_head.notified())
        .await
        .unwrap();
    c_no_head.close().await;
    assert!(
        OpenCell::place_bucket_on(&fresh_host, &p_no_head, 10, &bucket).await.is_err(),
        "finding 5092: fresh host place_bucket_on must refuse NoCell instead of acknowledging"
    );
    sem_no_head.add_permits(1);
    tokio::time::timeout(std::time::Duration::from_secs(5), host.local().makings_settled())
        .await
        .unwrap();

    // 4b. Review 862 finding 5059: a cancelled `PlaceCell(10)` retry while an unborn cell's
    //     bucket head PUT is still in flight at token 9 MUST NOT falsely return `Done` before the
    //     bucket head is actually confirmed at token 10.
    let sem3 = Arc::new(tokio::sync::Semaphore::new(0));
    let entered3 = Arc::new(tokio::sync::Notify::new());
    *store.put_gate.lock().unwrap() =
        Some(("/head".to_owned(), Arc::clone(&sem3), Arc::clone(&entered3)));
    let p3 = dir.path().join("cell-5059");
    let c3 = Opening::keeping_on(Arc::clone(&host), keeping_at(9))
        .create_kept(&p3, 64 << 20, CellOf::New(host_cell::DEFAULT_TENANT), &bucket_url)
        .await
        .unwrap();
    let id3 = c3.cell();
    tokio::time::timeout(std::time::Duration::from_secs(5), entered3.notified()).await.unwrap();
    c3.close().await;
    assert!(
        tokio::time::timeout(
            std::time::Duration::from_millis(50),
            OpenCell::place_bucket_on(&host, &p3, 10, &bucket),
        )
        .await
        .is_err(),
        "finding 5059: first PlaceCell(10) must block while in-flight head PUT is at token 9"
    );
    assert!(
        tokio::time::timeout(
            std::time::Duration::from_millis(50),
            OpenCell::place_bucket_on(&host, &p3, 10, &bucket),
        )
        .await
        .is_err(),
        "finding 5059: retried PlaceCell(10) after cancellation must STILL block until bucket \
         head reaches 10"
    );
    sem3.add_permits(1);
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        OpenCell::place_bucket_on(&host, &p3, 10, &bucket),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(
        bucket_cell::head::live(&*bucket, id3).await.unwrap().unwrap().token,
        10,
        "finding 5059: bucket head must carry token 10 once retried PlaceCell(10) returns Ok"
    );
    tokio::time::timeout(std::time::Duration::from_secs(5), host.local().makings_settled())
        .await
        .unwrap();

    // 5. Review 859 finding 5029: settled `Left::Taken` entries carrying a `Raiser` must NOT keep
    //    their owning `local_cell::Host` alive through a reference cycle.
    let weak_local = Arc::downgrade(host.local());
    drop(host);
    assert!(
        weak_local.upgrade().is_none(),
        "finding 5029: dropping Host with settled cached takings must release local_cell::Host"
    );
}

/// Board 16541: `OpenCell::fork_live_local` returns immediately on the writer's in-memory state
/// without waiting for the child's head/reference bucket protocol, pins the parent's scratch
/// version against premature drop or windowed `make_version` pruning while the background fork
/// protocol runs, and automatically drops the scratch version once the protocol completes.
#[tokio::test(flavor = "multi_thread")]
async fn live_fork_local_runs_fork_protocol_in_background_and_pins_scratch_version_until_done() {
    use bucket_cell::object_bucket::ObjectBucket;

    #[derive(Debug)]
    struct GateChildPutStore {
        inner: object_store::memory::InMemory,
        put_gate: std::sync::Mutex<
            Option<(String, Arc<tokio::sync::Semaphore>, Arc<tokio::sync::Notify>)>,
        >,
    }
    impl std::fmt::Display for GateChildPutStore {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("GateChildPutStore")
        }
    }
    impl object_store::ObjectStore for GateChildPutStore {
        fn put_opts<'life0, 'life1, 'async_trait>(
            &'life0 self,
            location: &'life1 object_store::path::Path,
            payload: object_store::PutPayload,
            opts: object_store::PutOptions,
        ) -> futures::future::BoxFuture<'async_trait, object_store::Result<object_store::PutResult>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            let key = location.to_string();
            let gate = {
                let mut g = self.put_gate.lock().unwrap();
                if g.as_ref().is_some_and(|(needle, ..)| key.contains(needle)) {
                    g.take()
                } else {
                    None
                }
            };
            let loc = location.clone();
            Box::pin(async move {
                if let Some((_, sem, notify)) = gate {
                    notify.notify_one();
                    sem.acquire().await.unwrap().forget();
                }
                self.inner.put_opts(&loc, payload, opts).await
            })
        }
        fn put_multipart_opts<'life0, 'life1, 'async_trait>(
            &'life0 self,
            location: &'life1 object_store::path::Path,
            opts: object_store::PutMultipartOptions,
        ) -> futures::future::BoxFuture<
            'async_trait,
            object_store::Result<Box<dyn object_store::MultipartUpload>>,
        >
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            self.inner.put_multipart_opts(location, opts)
        }
        fn get_opts<'life0, 'life1, 'async_trait>(
            &'life0 self,
            location: &'life1 object_store::path::Path,
            options: object_store::GetOptions,
        ) -> futures::future::BoxFuture<'async_trait, object_store::Result<object_store::GetResult>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            self.inner.get_opts(location, options)
        }
        fn delete_stream(
            &self,
            locations: futures::stream::BoxStream<
                'static,
                object_store::Result<object_store::path::Path>,
            >,
        ) -> futures::stream::BoxStream<'static, object_store::Result<object_store::path::Path>>
        {
            self.inner.delete_stream(locations)
        }
        fn list(
            &self,
            prefix: Option<&object_store::path::Path>,
        ) -> futures::stream::BoxStream<'static, object_store::Result<object_store::ObjectMeta>>
        {
            self.inner.list(prefix)
        }
        fn list_with_delimiter<'life0, 'life1, 'async_trait>(
            &'life0 self,
            prefix: Option<&'life1 object_store::path::Path>,
        ) -> futures::future::BoxFuture<'async_trait, object_store::Result<object_store::ListResult>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            self.inner.list_with_delimiter(prefix)
        }
        fn copy_opts<'life0, 'life1, 'life2, 'async_trait>(
            &'life0 self,
            from: &'life1 object_store::path::Path,
            to: &'life2 object_store::path::Path,
            options: object_store::CopyOptions,
        ) -> futures::future::BoxFuture<'async_trait, object_store::Result<()>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            'life2: 'async_trait,
            Self: 'async_trait,
        {
            self.inner.copy_opts(from, to, options)
        }
    }

    let host = crate::Host::new();
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(GateChildPutStore {
        inner: object_store::memory::InMemory::new(),
        put_gate: std::sync::Mutex::new(None),
    });
    let bucket = Arc::new(ObjectBucket::new(store.clone(), "board-16541").unrouted());
    let bucket_url = format!("memory:///board-16541-{:p}", Arc::as_ptr(&bucket));
    crate::host_cell::use_bucket_on(&host, &bucket_url, Arc::clone(&bucket));

    let parent_path = dir.path().join("parent");
    let parent = Arc::new(
        Opening::here_on(Arc::clone(&host))
            .unwrap()
            .create_kept(
                &parent_path,
                64 << 20,
                CellOf::New(host_cell::DEFAULT_TENANT),
                &bucket_url,
            )
            .await
            .unwrap(),
    );
    let ext = ExtentId { cell: parent.cell().id, sequence: 1 };
    let payload = vec![0x5a; 4096];
    parent.write(ext, 0, &[VolatileSlice::from(&payload[..])]).await.unwrap();
    parent.commit(Some(b"live-v1")).await.unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(10), parent.make_uploaded())
        .await
        .expect("parent.make_uploaded timed out")
        .unwrap();
    let user_v =
        tokio::time::timeout(std::time::Duration::from_secs(10), parent.make_version(None))
            .await
            .expect("parent.make_version(None) timed out")
            .unwrap();

    // Block the child's head PUT so any synchronous child head write would deadlock `fork_live_local`.
    let child_id =
        bucket_cell::layout::CellId { tenant: parent.cell().tenant, id: parent.cell().id + 77 };
    let child_head_key = bucket_cell::layout::head(child_id);
    let sem = Arc::new(tokio::sync::Semaphore::new(0));
    let entered = Arc::new(tokio::sync::Notify::new());
    *store.put_gate.lock().unwrap() =
        Some((child_head_key, Arc::clone(&sem), Arc::clone(&entered)));

    let child_path = dir.path().join("child");
    let child_opening = Opening::here_on(Arc::clone(&host)).unwrap();
    let forked = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        parent.fork_live_local(&child_path, (child_id, Some(7)), false, child_opening),
    )
    .await
    .expect("board 16541: fork_live_local must not block on child head/reference PUTs")
    .unwrap();
    let LiveForked::Local(child) = forked else {
        panic!("expected LiveForked::Local when writer retains scratch version state");
    };

    // Child serves inherited reads and accepts ordered local writes immediately while its head PUT
    // is gated (uploaded commits wait for the head per `recordBeforeUpload`).
    let mut read_back = vec![0u8; 4096];
    tokio::time::timeout(
        std::time::Duration::from_secs(10),
        child.read(ext, 0, &mut [VolatileSliceMut::from(&mut read_back[..])]),
    )
    .await
    .expect("child.read timed out")
    .unwrap();
    assert_eq!(read_back, payload);
    let child_ext = ExtentId { cell: child_id.id, sequence: 1 };
    let child_payload = [0xa5; 4096];
    child.write(child_ext, 0, &[VolatileSlice::from(&child_payload[..])]).await.unwrap();
    child.commit_ordered(Some(b"child-local")).await.unwrap();

    // Confirm background `start_fork` has entered the gated child head PUT.
    tokio::time::timeout(std::time::Duration::from_secs(10), entered.notified())
        .await
        .expect("entered.notified timed out");
    assert_eq!(
        parent.versions().await.len(),
        2,
        "scratch version must stay pinned while background fork protocol is in flight"
    );

    // Windowed `make_version(Some(2))` must wait for the in-flight live fork's scratch hold
    // and drop rather than pruning `user_v` or dropping the scratch version early.
    let parent_for_v = Arc::clone(&parent);
    let mut make_v2 = tokio::spawn(async move { parent_for_v.make_version(Some(2)).await });
    tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    assert!(
        !make_v2.is_finished(),
        "make_version(Some(2)) must wait while live fork's scratch version is held"
    );

    // Release the child's head PUT: `start_fork` completes, releases `ScratchVersionHold`, the
    // parent drops the scratch version, and `make_version(Some(2))` finishes preserving `user_v`.
    sem.add_permits(1);
    let user_v2 = tokio::time::timeout(std::time::Duration::from_secs(10), &mut make_v2)
        .await
        .expect("make_v2 timed out")
        .unwrap()
        .unwrap();
    let kept_ids: Vec<u64> = parent.versions().await.into_iter().map(|v| v.id).collect();
    assert_eq!(kept_ids, vec![user_v, user_v2]);

    tokio::time::timeout(std::time::Duration::from_secs(10), host.local().makings_settled())
        .await
        .expect("makings_settled timed out");
    let head = bucket_cell::head::live(&*bucket, child_id).await.unwrap().expect("child head live");
    assert_eq!(head.token, 7, "child head must carry placement token from fork_live_local");
    assert!(head.forking().is_none(), "child head must have settled past Forking");

    // Review 897 #5260: explicit `drop_versions` targeting a held scratch version must wait until
    // the in-flight background fork protocol finishes and releases its `ScratchVersionHold`.
    let child2_id =
        bucket_cell::layout::CellId { tenant: parent.cell().tenant, id: parent.cell().id + 78 };
    let sem2 = Arc::new(tokio::sync::Semaphore::new(0));
    let entered2 = Arc::new(tokio::sync::Notify::new());
    *store.put_gate.lock().unwrap() =
        Some((bucket_cell::layout::head(child2_id), Arc::clone(&sem2), Arc::clone(&entered2)));
    let child2_path = dir.path().join("child2");
    let LiveForked::Local(child2) = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        parent.fork_live_local(
            &child2_path,
            (child2_id, Some(8)),
            false,
            Opening::here_on(Arc::clone(&host)).unwrap(),
        ),
    )
    .await
    .expect("child2 fork_live_local timed out")
    .unwrap() else {
        panic!("expected LiveForked::Local for child2");
    };
    tokio::time::timeout(std::time::Duration::from_secs(10), entered2.notified())
        .await
        .expect("entered2.notified timed out");
    let scratch2_id = parent
        .versions()
        .await
        .into_iter()
        .find(|v| v.id != user_v && v.id != user_v2)
        .expect("child2 scratch version present")
        .id;
    let parent_for_drop = Arc::clone(&parent);
    let mut explicit_drop = tokio::spawn(async move {
        parent_for_drop.drop_versions(&std::collections::BTreeSet::from([scratch2_id])).await
    });
    tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    assert!(
        !explicit_drop.is_finished(),
        "review 897 #5260: explicit drop_versions must wait while scratch version is held"
    );
    sem2.add_permits(1);
    tokio::time::timeout(std::time::Duration::from_secs(10), &mut explicit_drop)
        .await
        .expect("explicit_drop timed out")
        .unwrap()
        .unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(10), host.local().makings_settled())
        .await
        .expect("makings_settled (child2) timed out");
    let head2 =
        bucket_cell::head::live(&*bucket, child2_id).await.unwrap().expect("child2 head live");
    assert!(head2.forking().is_none(), "child2 head must settle even under explicit drop_versions");

    // Review 897 #5261: `fork_live_local` must refuse at-version open cells with EINVAL so callers
    // cannot bypass `kept_version`'s trusted-head cross-tenant authorization.
    let version_dir = dir.path().join("at-version");
    parent.make_uploaded().await.unwrap();
    host_fs::may_block(|| parent.open_version_at(&version_dir, user_v)).unwrap();
    let at_version = Opening::here_on(Arc::clone(&host)).unwrap().open(&version_dir).await.unwrap();
    let at_version_child_id =
        bucket_cell::layout::CellId { tenant: parent.cell().tenant, id: parent.cell().id + 79 };
    let err = match at_version
        .fork_live_local(
            dir.path().join("child-at-version"),
            (at_version_child_id, None),
            false,
            Opening::here_on(Arc::clone(&host)).unwrap(),
        )
        .await
    {
        Ok(_) => panic!("fork_live_local on an at-version cell must fail with EINVAL"),
        Err(err) => err,
    };
    assert_eq!(err.errno(), Some(Errno::EINVAL), "unexpected error: {err:#}");
    at_version.close().await;

    tokio::time::timeout(std::time::Duration::from_secs(10), child.make_uploaded())
        .await
        .expect("child.make_uploaded timed out")
        .unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(10), child.close())
        .await
        .expect("child.close timed out");
    tokio::time::timeout(std::time::Duration::from_secs(10), child2.close())
        .await
        .expect("child2.close timed out");
    tokio::time::timeout(
        std::time::Duration::from_secs(10),
        Arc::into_inner(parent).unwrap().close(),
    )
    .await
    .expect("parent.close timed out");
}

/// Review 897 #5259 and #5262:
/// 1. `fork_live_local` pins its scratch version under the admission lock before `make_uploaded()`
///    so a concurrent windowed `make_version(Some(2))` during upload waits instead of pruning an
///    older user version.
/// 2. `local_fork_version` enforces `root_required_storage` synchronously against the child's
///    bucket ratchet, failing with `ENOTSUP` before creating any child directory and dropping its
///    scratch version cleanly.
#[tokio::test(flavor = "multi_thread")]
async fn live_fork_local_pins_scratch_during_upload_and_checks_format_gate() {
    use bucket_cell::object_bucket::ObjectBucket;
    use object_store::ObjectStore;

    #[derive(Debug)]
    struct GateSuffixPutStore {
        inner: object_store::memory::InMemory,
        gate: std::sync::Mutex<
            Option<(String, Arc<tokio::sync::Semaphore>, Arc<tokio::sync::Notify>)>,
        >,
    }

    impl std::fmt::Display for GateSuffixPutStore {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "GateSuffixPutStore")
        }
    }

    impl ObjectStore for GateSuffixPutStore {
        fn put_opts<'life0, 'life1, 'async_trait>(
            &'life0 self,
            location: &'life1 object_store::path::Path,
            payload: object_store::PutPayload,
            opts: object_store::PutOptions,
        ) -> futures::future::BoxFuture<'async_trait, object_store::Result<object_store::PutResult>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            let gate = {
                let mut g = self.gate.lock().unwrap();
                if g.as_ref().is_some_and(|(needle, _, _)| location.as_ref().contains(needle)) {
                    g.take()
                } else {
                    None
                }
            };
            Box::pin(async move {
                if let Some((_, sem, entered)) = gate {
                    entered.notify_one();
                    let _permit = sem.acquire().await.unwrap();
                }
                self.inner.put_opts(location, payload, opts).await
            })
        }
        fn put_multipart_opts<'life0, 'life1, 'async_trait>(
            &'life0 self,
            location: &'life1 object_store::path::Path,
            opts: object_store::PutMultipartOptions,
        ) -> futures::future::BoxFuture<
            'async_trait,
            object_store::Result<Box<dyn object_store::MultipartUpload>>,
        >
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            self.inner.put_multipart_opts(location, opts)
        }
        fn get_opts<'life0, 'life1, 'async_trait>(
            &'life0 self,
            location: &'life1 object_store::path::Path,
            options: object_store::GetOptions,
        ) -> futures::future::BoxFuture<'async_trait, object_store::Result<object_store::GetResult>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            self.inner.get_opts(location, options)
        }
        fn delete_stream(
            &self,
            locations: futures::stream::BoxStream<
                'static,
                object_store::Result<object_store::path::Path>,
            >,
        ) -> futures::stream::BoxStream<'static, object_store::Result<object_store::path::Path>>
        {
            self.inner.delete_stream(locations)
        }
        fn list(
            &self,
            prefix: Option<&object_store::path::Path>,
        ) -> futures::stream::BoxStream<'static, object_store::Result<object_store::ObjectMeta>>
        {
            self.inner.list(prefix)
        }
        fn list_with_delimiter<'life0, 'life1, 'async_trait>(
            &'life0 self,
            prefix: Option<&'life1 object_store::path::Path>,
        ) -> futures::future::BoxFuture<'async_trait, object_store::Result<object_store::ListResult>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            self.inner.list_with_delimiter(prefix)
        }
        fn copy_opts<'life0, 'life1, 'life2, 'async_trait>(
            &'life0 self,
            from: &'life1 object_store::path::Path,
            to: &'life2 object_store::path::Path,
            options: object_store::CopyOptions,
        ) -> futures::future::BoxFuture<'async_trait, object_store::Result<()>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            'life2: 'async_trait,
            Self: 'async_trait,
        {
            self.inner.copy_opts(from, to, options)
        }
    }

    // Part 1 (#5259): gate the parent's scratch-version segment PUT so `fork_live_local` pauses
    // inside `make_uploaded()` after releasing the admission lock; verify concurrent
    // `make_version(Some(2))` blocks on the scratch hold rather than pruning `user_v`.
    let host = crate::Host::new();
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(GateSuffixPutStore {
        inner: object_store::memory::InMemory::new(),
        gate: std::sync::Mutex::new(None),
    });
    let bucket = Arc::new(ObjectBucket::new(store.clone(), "board-16541-5259").unrouted());
    let bucket_url = format!("memory:///board-16541-5259-{:p}", Arc::as_ptr(&bucket));
    crate::host_cell::use_bucket_on(&host, &bucket_url, Arc::clone(&bucket));

    let parent = Arc::new(
        Opening::here_on(Arc::clone(&host))
            .unwrap()
            .create_kept(
                dir.path().join("parent"),
                64 << 20,
                CellOf::New(host_cell::DEFAULT_TENANT),
                &bucket_url,
            )
            .await
            .unwrap(),
    );
    let ext = ExtentId { cell: parent.cell().id, sequence: 1 };
    let payload = vec![0x33; 4096];
    parent.write(ext, 0, &[VolatileSlice::from(&payload[..])]).await.unwrap();
    parent.commit(Some(b"v1")).await.unwrap();
    parent.make_uploaded().await.unwrap();
    let user_v = parent.make_version(None).await.unwrap();
    parent.make_uploaded().await.unwrap();

    let sem = Arc::new(tokio::sync::Semaphore::new(0));
    let entered = Arc::new(tokio::sync::Notify::new());
    *store.gate.lock().unwrap() =
        Some(("/seg/".to_owned(), Arc::clone(&sem), Arc::clone(&entered)));

    let child_id =
        bucket_cell::layout::CellId { tenant: parent.cell().tenant, id: parent.cell().id + 81 };
    let child_path = dir.path().join("child");
    let parent_for_fork = Arc::clone(&parent);
    let host_for_fork = Arc::clone(&host);
    let fork_task = tokio::spawn(async move {
        parent_for_fork
            .fork_live_local(
                child_path,
                (child_id, None),
                false,
                Opening::here_on(host_for_fork).unwrap(),
            )
            .await
    });
    tokio::time::timeout(std::time::Duration::from_secs(10), entered.notified())
        .await
        .expect("segment PUT gate not hit during fork_live_local::make_uploaded");

    let parent_for_v2 = Arc::clone(&parent);
    let mut make_v2 = tokio::spawn(async move { parent_for_v2.make_version(Some(2)).await });
    tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    assert!(
        !make_v2.is_finished(),
        "review 897 #5259: make_version(Some(2)) must block on scratch hold during make_uploaded()"
    );

    sem.add_permits(1);
    let LiveForked::Local(child) =
        tokio::time::timeout(std::time::Duration::from_secs(10), fork_task)
            .await
            .expect("fork_task timed out")
            .unwrap()
            .unwrap()
    else {
        panic!("expected LiveForked::Local");
    };
    let user_v2 = tokio::time::timeout(std::time::Duration::from_secs(10), &mut make_v2)
        .await
        .expect("make_v2 timed out")
        .unwrap()
        .unwrap();
    let kept_ids: Vec<u64> = parent.versions().await.into_iter().map(|v| v.id).collect();
    assert_eq!(kept_ids, vec![user_v, user_v2], "user_v must not be pruned by scratch version");
    child.close().await;
    Arc::into_inner(parent).unwrap().close().await;

    // Part 2 (#5262): block-device v3 root (`STORAGE_BLOCK_DEVICE_JOURNAL`) forked against a
    // bucket gated below `STORAGE_BLOCK_DEVICE_JOURNAL` must fail synchronously with ENOTSUP,
    // leave no child directory, and drop its scratch version.
    let gated_host = crate::Host::new();
    let gated_ratchet =
        bucket_cell::testing::ratchet_at(bucket_cell::layout::STORAGE_BLOCK_DEVICE_JOURNAL - 1);
    let gated_bucket = Arc::new(
        ObjectBucket::new(Arc::new(object_store::memory::InMemory::new()), "board-16541-5262")
            .with_ratchet(gated_ratchet)
            .unrouted(),
    );
    let gated_url = format!("memory:///board-16541-5262-{:p}", Arc::as_ptr(&gated_bucket));
    crate::host_cell::use_bucket_on(&gated_host, &gated_url, Arc::clone(&gated_bucket));

    let gated_parent = Opening::here_on(Arc::clone(&gated_host))
        .unwrap()
        .create_kept(
            dir.path().join("gated-parent"),
            64 << 20,
            CellOf::New(host_cell::DEFAULT_TENANT),
            &gated_url,
        )
        .await
        .unwrap();
    let mut blk_v3_root = Vec::from(&b"CLADEBLK"[..]);
    blk_v3_root.extend_from_slice(&3u32.to_le_bytes());
    gated_parent.commit(Some(&blk_v3_root)).await.unwrap();
    gated_parent.make_uploaded().await.unwrap();

    let gated_child_id = bucket_cell::layout::CellId {
        tenant: gated_parent.cell().tenant,
        id: gated_parent.cell().id + 82,
    };
    let gated_child_path = dir.path().join("gated-child");
    let gated_err = match gated_parent
        .fork_live_local(
            &gated_child_path,
            (gated_child_id, None),
            false,
            Opening::here_on(Arc::clone(&gated_host)).unwrap(),
        )
        .await
    {
        Ok(_) => panic!("fork_live_local into lower storage ratchet must fail with ENOTSUP"),
        Err(err) => err,
    };
    assert_eq!(gated_err.errno(), Some(Errno::ENOTSUP), "unexpected error: {gated_err:#}");
    assert!(!gated_child_path.exists(), "FormatGated fork_live_local must leave no child dir");
    assert!(
        gated_parent.versions().await.is_empty(),
        "FormatGated fork_live_local must drop its scratch version synchronously"
    );
    gated_parent.close().await;
}

/// Board 16672: the periodic layout-39 `STATE_EVERY` (256th segment) state write runs
/// asynchronously off the commit acknowledgement reply path, so neither the 256th nor 257th
/// durable sync waits on a `/state/` PUT while the background state write still lands and settles
/// cleanly.
#[tokio::test(flavor = "multi_thread")]
async fn periodic_state_write_at_256th_segment_runs_off_sync_reply_path() {
    use bucket_cell::object_bucket::ObjectBucket;
    use object_store::ObjectStore;

    #[derive(Debug)]
    struct GateStatePutStore {
        inner: object_store::memory::InMemory,
        gate: std::sync::Mutex<Option<(Arc<tokio::sync::Semaphore>, Arc<tokio::sync::Notify>)>>,
    }

    impl std::fmt::Display for GateStatePutStore {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "GateStatePutStore")
        }
    }

    impl ObjectStore for GateStatePutStore {
        fn put_opts<'life0, 'life1, 'async_trait>(
            &'life0 self,
            location: &'life1 object_store::path::Path,
            payload: object_store::PutPayload,
            opts: object_store::PutOptions,
        ) -> futures::future::BoxFuture<'async_trait, object_store::Result<object_store::PutResult>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            let gate = if location.as_ref().contains("/state/") {
                self.gate.lock().unwrap().take()
            } else {
                None
            };
            Box::pin(async move {
                if let Some((sem, entered)) = gate {
                    entered.notify_one();
                    let _permit = sem.acquire().await.unwrap();
                }
                self.inner.put_opts(location, payload, opts).await
            })
        }
        fn put_multipart_opts<'life0, 'life1, 'async_trait>(
            &'life0 self,
            location: &'life1 object_store::path::Path,
            opts: object_store::PutMultipartOptions,
        ) -> futures::future::BoxFuture<
            'async_trait,
            object_store::Result<Box<dyn object_store::MultipartUpload>>,
        >
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            self.inner.put_multipart_opts(location, opts)
        }
        fn get_opts<'life0, 'life1, 'async_trait>(
            &'life0 self,
            location: &'life1 object_store::path::Path,
            options: object_store::GetOptions,
        ) -> futures::future::BoxFuture<'async_trait, object_store::Result<object_store::GetResult>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            self.inner.get_opts(location, options)
        }
        fn delete_stream(
            &self,
            locations: futures::stream::BoxStream<
                'static,
                object_store::Result<object_store::path::Path>,
            >,
        ) -> futures::stream::BoxStream<'static, object_store::Result<object_store::path::Path>>
        {
            self.inner.delete_stream(locations)
        }
        fn list(
            &self,
            prefix: Option<&object_store::path::Path>,
        ) -> futures::stream::BoxStream<'static, object_store::Result<object_store::ObjectMeta>>
        {
            self.inner.list(prefix)
        }
        fn list_with_delimiter<'life0, 'life1, 'async_trait>(
            &'life0 self,
            prefix: Option<&'life1 object_store::path::Path>,
        ) -> futures::future::BoxFuture<'async_trait, object_store::Result<object_store::ListResult>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            self.inner.list_with_delimiter(prefix)
        }
        fn copy_opts<'life0, 'life1, 'life2, 'async_trait>(
            &'life0 self,
            from: &'life1 object_store::path::Path,
            to: &'life2 object_store::path::Path,
            options: object_store::CopyOptions,
        ) -> futures::future::BoxFuture<'async_trait, object_store::Result<()>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            'life2: 'async_trait,
            Self: 'async_trait,
        {
            self.inner.copy_opts(from, to, options)
        }
    }

    let host = crate::Host::new();
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(GateStatePutStore {
        inner: object_store::memory::InMemory::new(),
        gate: std::sync::Mutex::new(None),
    });
    let bucket = Arc::new(ObjectBucket::new(store.clone(), "board-16672").unrouted());
    let bucket_url = format!("memory:///board-16672-{:p}", Arc::as_ptr(&bucket));
    crate::host_cell::use_bucket_on(&host, &bucket_url, Arc::clone(&bucket));

    // Set `checkpoint_every` above 256 so only the periodic `STATE_EVERY = 256` state fires here.
    let mut keeping = Opening::here_on(Arc::clone(&host)).unwrap().keeping;
    keeping.checkpoint_every = 10_000;
    let open = Opening::keeping_on(Arc::clone(&host), keeping)
        .create_kept(
            dir.path().join("cell"),
            64 << 20,
            CellOf::New(host_cell::DEFAULT_TENANT),
            &bucket_url,
        )
        .await
        .unwrap();
    let cell_id = open.cell();

    // Commit 255 individual durable segments so the 256th crosses `STATE_EVERY = 256`.
    for i in 1..=255u32 {
        let root = format!("seg-{i}");
        open.commit(Some(root.as_bytes())).await.unwrap();
    }

    // Arm the `/state/` PUT gate before the 256th segment: if `STATE_EVERY` still ran inline on
    // `Writer::acknowledge`, commit 256 (or 257) would deadlock on this semaphore. Release the
    // gate via an RAII guard declared AFTER `open` so a timeout panic releases any blocked PUT
    // before `OpenCell::drop` drains the uploader (review 914 #5342).
    struct ReleaseGate(Arc<tokio::sync::Semaphore>);
    impl Drop for ReleaseGate {
        fn drop(&mut self) {
            self.0.add_permits(16);
        }
    }
    let sem = Arc::new(tokio::sync::Semaphore::new(0));
    let _release_gate = ReleaseGate(Arc::clone(&sem));
    let entered = Arc::new(tokio::sync::Notify::new());
    *store.gate.lock().unwrap() = Some((Arc::clone(&sem), Arc::clone(&entered)));

    tokio::time::timeout(std::time::Duration::from_secs(10), open.commit(Some(b"seg-256")))
        .await
        .expect("board 16672: 256th segment commit must not block on periodic /state/ PUT")
        .unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(10), entered.notified())
        .await
        .expect("board 16672: background periodic /state/ PUT must be triggered at 256th segment");

    // A 257th sync commit while the periodic `/state/` PUT is still blocked must also complete
    // immediately without stalling on `Writer::held` or the in-flight `uncounted_pub`.
    tokio::time::timeout(std::time::Duration::from_secs(10), open.commit(Some(b"seg-257")))
        .await
        .expect("board 16672: 257th commit must not block on in-flight periodic /state/ PUT")
        .unwrap();

    // Release the periodic state PUT and close cleanly: clean shutdown drains `state_work`.
    sem.add_permits(1);
    tokio::time::timeout(std::time::Duration::from_secs(10), open.close())
        .await
        .expect("open.close timed out");

    let states: Vec<_> = bucket_cell::bucket::list(&*bucket, &cell_id.prefix())
        .await
        .unwrap()
        .into_iter()
        .filter(|meta| {
            matches!(bucket_cell::layout::kind(&meta.key), bucket_cell::layout::Kind::State { .. })
        })
        .collect();
    assert!(
        states.len() >= 2,
        "expected initial state plus periodic state in bucket, found {}",
        states.len()
    );
    let recovered = bucket_cell::recover(&*bucket, cell_id, None).await.unwrap();
    assert_eq!(recovered.state.root.as_deref(), Some(&b"seg-257"[..]));
}

/// Board 16779: when background scratch-version drop retries fail before reaching
/// `writer.drop_versions` (e.g. `upload::drop_versions` failpoint), `Happened::Dropped` must
/// requeue the scratch ID with backoff instead of clearing `in_flight` and waking retention.
#[tokio::test(flavor = "multi_thread")]
async fn failed_scratch_retry_stays_pending_until_drop_succeeds() {
    let dir = tempfile::tempdir().unwrap();
    let host = Arc::new(crate::Host::new());
    let bucket_url = "memory://board-16779";
    let storage = bucket_cell::testing::ratchet_at(bucket_cell::layout::STORAGE_EPOCH_STATES);
    let bucket = Arc::new(
        bucket_cell::object_bucket::ObjectBucket::new(
            Arc::new(object_store::memory::InMemory::new()),
            "",
        )
        .with_ratchet(storage)
        .unrouted(),
    );
    host_cell::use_bucket_on(&host, bucket_url, Arc::clone(&bucket));

    let path = dir.path().join("parent");
    let parent = Opening::here_on(Arc::clone(&host))
        .unwrap()
        .create_kept(&path, 64 << 20, CellOf::New(host_cell::DEFAULT_TENANT), bucket_url)
        .await
        .unwrap();
    write(&parent, id(&parent, 1), 0, &pattern(0x11, BLOCK)).await.unwrap();
    parent.commit(Some(b"a")).await.unwrap();
    parent.wait_uploaded().await.unwrap();
    let user_a = parent.make_version(None).await.unwrap();
    parent.wait_uploaded().await.unwrap();

    // Cut an uploaded scratch version S, arm `upload::drop_versions` to fail the first two
    // background attempts before clearing, and enqueue S for background removal.
    let scratch_s = parent.make_version(None).await.unwrap();
    parent.wait_uploaded().await.unwrap();
    let uploader = parent.uploader().unwrap();
    let guard = fail::FailGuard::new("upload::drop_versions", "2*return").unwrap();
    uploader.drop_versions_background(std::collections::BTreeSet::from([scratch_s]));

    // `MakeVersion(keep_last=2)` must stay blocked until the third background retry removes S
    // so user version A is preserved instead of being pruned beside still-named S.
    let user_b =
        tokio::time::timeout(std::time::Duration::from_secs(10), parent.make_version(Some(2)))
            .await
            .expect("make_version must complete after background scratch drop retry succeeds")
            .unwrap();
    parent.wait_uploaded().await.unwrap();
    drop(guard);

    let versions: Vec<u64> = parent.versions().await.into_iter().map(|v| v.id).collect();
    assert_eq!(
        versions,
        vec![user_a, user_b],
        "board 16779: failed scratch retry must stay pending so user version A is not pruned"
    );
    parent.close().await;
}

/// Board 16784: inspecting a closed layout-39 cell mid-take (between a taker's claim/freeze and
/// its first state) must bound recovery to the newest state's `end` so a delayed segment uploaded
/// by the previous epoch past what the take froze is never reported as uploaded.
#[tokio::test(flavor = "multi_thread")]
async fn inspect_closed_cell_mid_take_ignores_late_unstated_segment() {
    let dir = tempfile::tempdir().unwrap();
    let host = Arc::new(crate::Host::new());
    let bucket_url = "memory://board-16784";
    let storage = bucket_cell::testing::ratchet_at(bucket_cell::layout::STORAGE_EPOCH_STATES);
    let bucket = Arc::new(
        bucket_cell::object_bucket::ObjectBucket::new(
            Arc::new(object_store::memory::InMemory::new()),
            "",
        )
        .with_ratchet(storage)
        .unrouted(),
    );
    host_cell::use_bucket_on(&host, bucket_url, Arc::clone(&bucket));

    // Create a layout-39 cell, commit 1, and close cleanly so a checkpoint + state lands covering
    // commit 1.
    let path = dir.path().join("cell");
    let opts = local_cell::upload::Options { token: 1, ..local_cell::upload::Options::default() };
    let open1 = Opening::keeping_on(Arc::clone(&host), opts.clone())
        .create_kept(&path, 64 << 20, CellOf::New(host_cell::DEFAULT_TENANT), bucket_url)
        .await
        .unwrap();
    let cell_id = open1.cell();
    write(&open1, id(&open1, 1), 0, &pattern(0x21, BLOCK)).await.unwrap();
    open1.commit(Some(b"c1")).await.unwrap();
    open1.wait_uploaded().await.unwrap();
    let committed_c1 = open1.committed().unwrap();
    open1.close().await;

    // Reopen with `checkpoint_min_on_close = u64::MAX`, commit 2 (no frees, no versions), and
    // close cleanly without writing a new checkpoint/state so commit 2 remains an unstated segment
    // past the newest state's `end`.
    let open = Opening::keeping_on(
        Arc::clone(&host),
        local_cell::upload::Options { checkpoint_min_on_close: u64::MAX, ..opts.clone() },
    )
    .open(&path)
    .await
    .unwrap();
    write(&open, id(&open, 2), 0, &pattern(0x22, BLOCK)).await.unwrap();
    open.commit(Some(b"c2")).await.unwrap();
    open.wait_uploaded().await.unwrap();
    let committed_c2 = open.committed().unwrap();
    assert!(committed_c2 > committed_c1);
    open.close().await;

    // 1. Not mid-take: inspecting the closed cell walks epoch 1 and sees commit 2 as uploaded.
    let before = Opening::keeping_on(Arc::clone(&host), opts.clone()).inspect(&path).await.unwrap();
    assert_eq!(
        before.durable.as_ref().unwrap().uploaded,
        committed_c2,
        "steady-state closed cell inspection must still report unstated acknowledged commits"
    );

    // 2. Simulate host B claiming the cell mid-take (epoch 2 claimed, first state not written yet),
    //    using the same placement token so `check_takeable` allows inspection on this host.
    let read = bucket_cell::head::read(&*bucket, cell_id).await.unwrap();
    let taking = bucket_cell::head::Taking {
        holder: 999,
        token: read.head().unwrap().unwrap().token,
        ..bucket_cell::head::Taking::default()
    };
    let held_b = bucket_cell::head::take(&*bucket, cell_id, read, &taking).await.unwrap();
    assert!(held_b.head.mid_take(), "claimed take without first state must be mid_take");

    // Mid-take inspection MUST reject the untrusted state (returning ESTALE after bounded retries
    // rather than reporting an unkept segment or a late uncounted state of the previous epoch;
    // board 16784, review 928 #5380/#5381).
    let mid_err = Opening::keeping_on(Arc::clone(&host), opts.clone())
        .inspect(&path)
        .await
        .expect_err("board 16784: mid-take inspection must refuse untrusted state");
    assert_eq!(
        mid_err.errno(),
        Some(Errno::ESTALE),
        "board 16784: mid-take inspection must return retryable ESTALE, got {mid_err:#}"
    );

    // 3. Once a writer finishes its take (publishing a trusted first state), inspecting the closed
    //    cell succeeds cleanly and reports the kept state.
    let writer =
        bucket_cell::Writer::open(Arc::clone(&bucket), cell_id, 1000, opts.token).await.unwrap();
    drop(writer);
    let after = Opening::keeping_on(Arc::clone(&host), opts).inspect(&path).await.unwrap();
    assert_eq!(
        after.durable.as_ref().unwrap().uploaded,
        committed_c2,
        "after a take publishes its first state, closed-cell inspection must succeed"
    );
}

/// Review 928 #5381 & Review 931 #5395: when a concurrent take freezes at commit 1 between
/// closed-cell `inspect`'s initial record GET (epoch 2, `mid_take() == false`) and its epoch-2
/// state listing, and the fenced epoch-2 writer writes a late version-cut segment + state naming
/// commit 2 (`recovered.end() == found.end == c2`), `inspect` MUST revalidate `states::unchanged`
/// unconditionally, retry, and report commit 1 (never the dropped commit 2).
#[tokio::test]
async fn inspect_closed_cell_rejects_late_state_when_take_races_between_record_and_states() {
    use bucket_cell::object_bucket::ObjectBucket;
    use object_store::ObjectStore;

    #[derive(Debug)]
    struct GateStatesListStore {
        inner: Arc<object_store::memory::InMemory>,
        gate: std::sync::Mutex<Option<(Arc<tokio::sync::Semaphore>, Arc<tokio::sync::Notify>)>>,
    }

    impl std::fmt::Display for GateStatesListStore {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "GateStatesListStore")
        }
    }

    impl ObjectStore for GateStatesListStore {
        fn put_opts<'life0, 'life1, 'async_trait>(
            &'life0 self,
            location: &'life1 object_store::path::Path,
            payload: object_store::PutPayload,
            opts: object_store::PutOptions,
        ) -> futures::future::BoxFuture<'async_trait, object_store::Result<object_store::PutResult>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            self.inner.put_opts(location, payload, opts)
        }
        fn put_multipart_opts<'life0, 'life1, 'async_trait>(
            &'life0 self,
            location: &'life1 object_store::path::Path,
            opts: object_store::PutMultipartOptions,
        ) -> futures::future::BoxFuture<
            'async_trait,
            object_store::Result<Box<dyn object_store::MultipartUpload>>,
        >
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            self.inner.put_multipart_opts(location, opts)
        }
        fn get_opts<'life0, 'life1, 'async_trait>(
            &'life0 self,
            location: &'life1 object_store::path::Path,
            options: object_store::GetOptions,
        ) -> futures::future::BoxFuture<'async_trait, object_store::Result<object_store::GetResult>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            self.inner.get_opts(location, options)
        }
        fn delete_stream(
            &self,
            locations: futures::stream::BoxStream<
                'static,
                object_store::Result<object_store::path::Path>,
            >,
        ) -> futures::stream::BoxStream<'static, object_store::Result<object_store::path::Path>>
        {
            self.inner.delete_stream(locations)
        }
        fn list(
            &self,
            prefix: Option<&object_store::path::Path>,
        ) -> futures::stream::BoxStream<'static, object_store::Result<object_store::ObjectMeta>>
        {
            let gate = if prefix.is_some_and(|p| p.as_ref().ends_with("/state")) {
                self.gate.lock().unwrap().take()
            } else {
                None
            };
            let Some((sem, entered)) = gate else {
                return self.inner.list(prefix);
            };
            let inner = Arc::clone(&self.inner);
            let owned_prefix = prefix.cloned();
            use futures::StreamExt as _;
            Box::pin(
                futures::stream::once(async move {
                    entered.notify_one();
                    let _permit = sem.acquire().await.unwrap();
                    inner.list(owned_prefix.as_ref())
                })
                .flatten(),
            )
        }
        fn list_with_delimiter<'life0, 'life1, 'async_trait>(
            &'life0 self,
            prefix: Option<&'life1 object_store::path::Path>,
        ) -> futures::future::BoxFuture<'async_trait, object_store::Result<object_store::ListResult>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            self.inner.list_with_delimiter(prefix)
        }
        fn copy_opts<'life0, 'life1, 'life2, 'async_trait>(
            &'life0 self,
            from: &'life1 object_store::path::Path,
            to: &'life2 object_store::path::Path,
            options: object_store::CopyOptions,
        ) -> futures::future::BoxFuture<'async_trait, object_store::Result<()>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            'life2: 'async_trait,
            Self: 'async_trait,
        {
            self.inner.copy_opts(from, to, options)
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let raw_store = Arc::new(object_store::memory::InMemory::new());
    let sem = Arc::new(tokio::sync::Semaphore::new(0));
    let entered = Arc::new(tokio::sync::Notify::new());
    let gated_store = Arc::new(GateStatesListStore {
        inner: Arc::clone(&raw_store),
        gate: std::sync::Mutex::new(None),
    });

    let bucket_url = "memory://board-16784-racing-take";
    let raw_bucket = Arc::new(ObjectBucket::new(raw_store.clone(), "board-16784-race").unrouted());
    let gated_bucket =
        Arc::new(ObjectBucket::new(gated_store.clone(), "board-16784-race").unrouted());

    let host_setup = crate::Host::new();
    host_cell::use_bucket_on(&host_setup, bucket_url, Arc::clone(&raw_bucket));
    let host_inspect = crate::Host::new();
    host_cell::use_bucket_on(&host_inspect, bucket_url, Arc::clone(&gated_bucket));

    // 1. Create cell, commit 1, upload, and close cleanly.
    let path = dir.path().join("cell");
    let opts = local_cell::upload::Options { token: 1, ..local_cell::upload::Options::default() };
    let open1 = Opening::keeping_on(Arc::clone(&host_setup), opts.clone())
        .create_kept(&path, 64 << 20, CellOf::New(host_cell::DEFAULT_TENANT), bucket_url)
        .await
        .unwrap();
    let cell_id = open1.cell();
    write(&open1, id(&open1, 1), 0, &pattern(0x31, BLOCK)).await.unwrap();
    open1.commit(Some(b"c1")).await.unwrap();
    open1.wait_uploaded().await.unwrap();
    let committed_c1 = open1.committed().unwrap();
    open1.close().await;

    // 2. Open writer A at epoch 2 (trusted state at `committed_c1`, `mid_take() == false`) and
    //    stage a version-cut segment for `committed_c2` without uploading it yet.
    let writer_a =
        bucket_cell::Writer::open(Arc::clone(&raw_bucket), cell_id, 100, opts.token).await.unwrap();
    let committed_c2 = committed_c1 + 1;
    let mut chain = writer_a.chain();
    let builder = bucket_cell::SegmentBuilder::from(bucket_cell::Commit {
        tag: committed_c2,
        extents: Vec::new(),
        own: Vec::new(),
        own_preframed: Vec::new(),
        frees: Vec::new(),
        root: Some(b"late-c2".to_vec()),
        capacity: None,
        next_sequence: 0,
    });
    let unframed =
        builder.cut(extent_frame::segment::NewVersion { id: 1, keep_last: None }, &mut chain);
    let seg = writer_a
        .add_segment(unframed.frame_as(writer_a.keys().encrypting(), writer_a.framing()))
        .unwrap();

    // 3. Arm the gate on the first `/state` listing and launch `inspect` in the background. It
    //    reads epoch 2's record (`mid_take() == false`), lists epochs `[1, 2]`, and pauses right
    //    before listing epoch 2's states.
    *gated_store.gate.lock().unwrap() = Some((Arc::clone(&sem), Arc::clone(&entered)));
    let inspect_path = path.clone();
    let inspect_opts = opts.clone();
    let inspect_task = tokio::spawn(async move {
        Opening::keeping_on(host_inspect, inspect_opts).inspect(&inspect_path).await
    });
    entered.notified().await;

    // 4. While `inspect` holds epoch 2's stale record:
    //    (a) Writer B takes over at epoch 3, freezing at `committed_c1` and writing epoch 3's
    //        trusted first state at `committed_c1`.
    //    (b) Fenced writer A uploads its late version-cut segment (`committed_c2`) and calls
    //        `acknowledge()`, which writes a real epoch-2 state naming `committed_c2` before its
    //        confirmation GET observes epoch 3 and fails with `Error::Fenced`.
    let writer_b =
        bucket_cell::Writer::open(Arc::clone(&raw_bucket), cell_id, 200, opts.token).await.unwrap();
    assert_eq!(writer_b.head().await.end, committed_c1);
    drop(writer_b);

    writer_a.upload(seg).await.unwrap();
    let ack_err = writer_a
        .acknowledge()
        .await
        .expect_err("writer A must be fenced after writer B claimed epoch 3");
    assert!(
        matches!(ack_err, bucket_cell::Error::Fenced),
        "expected Fenced for writer A, got {ack_err:?}"
    );

    // 5. Release `inspect`. Attempt 1 joins epoch 2's stale record (`mid_take() == false`) to
    //    writer A's late epoch-2 state (`recovered.end() == found.end == committed_c2`). Only
    //    unconditional `states::unchanged` detects the stale record, retries against epoch 3, and
    //    reports `committed_c1` instead of the unkept `committed_c2`.
    sem.add_permits(1);
    let inspected = inspect_task.await.unwrap().unwrap();
    assert_eq!(
        inspected.durable.as_ref().unwrap().uploaded,
        committed_c1,
        "board 16784 / review 928 #5381: closed-cell inspect must reject late previous-epoch \
         state when a take races between record GET and state listing"
    );
}
