// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs: encrypted cells, opened as a host opens them (TASK-411.3, doc-16): their
//! KEK and their DEKs kept wrapped, unwrapped once a taking of the cell; their objects
//! encrypted, and refused in the clear, or copied to another's key; a host's fetchers reading them
//! under the keys of the cells it serves.

use super::*;
use crate::{BucketData, Description, File, MemDir};
use bucket_cell::cell;
use bucket_cell::fetch::{Fetcher, Limits, Memory, Priority};
use bucket_cell::layout::{self, CellId, Head, Location, TEST_CELL, test_cell};
use extent_device::ExtentId;
use extent_frame::KeyId;
use extent_keys::kms::{Kms, LocalKms};
use extent_keys::testing::Counted;
use futures::TryStreamExt as _;
use object_store::ObjectStore as _;

/// The tenant of [`TEST_CELL`], whose KEK the tests' KMS keeps.
const TENANT: u64 = TEST_CELL.tenant;

/// The cell most tests write.
const CELL: CellId = test_cell(7);

/// Another tenant, whose KEK tests that fork across tenants have the KMS keep (TASK-411.4).
const OTHER: u64 = 2;

/// What the tests' hosts share: a bucket, its objects as object storage holds them, and a KMS,
/// counting its calls, holding [`TENANT`]'s KEK: a [`LocalKms`], or another (board 2054). Its
/// hosts run on the test's runtime.
struct World<K: Kms = LocalKms> {
    objects: Arc<object_store::memory::InMemory>,
    bucket: Arc<ObjectBucket>,
    kms: Arc<Counted<K>>,
    _kms: Option<tempfile::TempDir>,
}

/// A host: its runtime, keys and all, and what its fetchers keep, whose keys are its runtime's.
struct Host {
    runtime: Runtime,
    memory: Arc<Memory>,
    token: u64,
}

impl World {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let local = LocalKms::open(dir.path().join("kms")).unwrap();
        local.create(TENANT).unwrap();
        World { _kms: Some(dir), ..World::with_kms(local) }
    }
}

impl<K: Kms> World<K> {
    /// A world whose KMS is `kms`, which holds [`TENANT`]'s KEK.
    fn with_kms(kms: K) -> Self {
        let objects = Arc::new(object_store::memory::InMemory::new());
        let bucket = Arc::new(ObjectBucket::new(objects.clone(), ""));
        Self { objects, bucket, kms: Arc::new(Counted::new(kms)), _kms: None }
    }

    /// A host of placement `token`, its KMS this world's, unwrapping anew what it asks.
    fn host(&self, token: u64) -> Host {
        let memory = Memory::new();
        let kms: extent_keys::kms::Shared = self.kms.clone();
        let keys = keys::Host::new(keys::CachingKms::new(kms), memory.keys().clone());
        let uploads = Budget::new(Limits::UNBOUNDED);
        Host {
            runtime: Runtime { handle: tokio::runtime::Handle::current(), uploads, keys },
            memory,
            token,
        }
    }

    /// The KMS's wraps and unwraps since it was made or reset.
    fn calls(&self) -> (u64, u64) {
        (self.kms.wraps(), self.kms.unwraps())
    }

    /// Every object's key and bytes.
    async fn objects(&self) -> Vec<(String, Vec<u8>)> {
        (async {
            let listed: Vec<_> = self.objects.list(None).try_collect().await.unwrap();
            let mut objects = Vec::new();
            for meta in listed {
                let key = meta.location.to_string();
                let object = bucket_cell::bucket::get(&*self.bucket, &key).await.unwrap().unwrap();
                objects.push((key, object.bytes.to_vec()));
            }
            objects.sort();
            objects
        })
        .await
    }

    /// The bytes of the object at `key`.
    async fn object(&self, key: &str) -> Vec<u8> {
        let got = bucket_cell::bucket::get(&*self.bucket, key).await.unwrap();
        got.unwrap_or_else(|| panic!("no object at {key}")).bytes.to_vec()
    }

    /// `cell`'s head.
    async fn head(&self, cell: CellId) -> Head {
        self.head_of(cell).await.unwrap()
    }

    /// `cell`'s head, if it has one.
    async fn head_of(&self, cell: CellId) -> Option<Head> {
        bucket_cell::head::get(&*self.bucket, cell).await.unwrap()
    }
}

/// A deletion may disappear before acquiring the writer hold. Even without a
/// checkpoint, another host must be able to recover every commit from the bucket.
#[tokio::test(flavor = "multi_thread")]
async fn cancelled_deletion_preserves_close_upload() {
    let world = World::new();
    for (cell, deleting) in [(test_cell(7), false), (test_cell(8), true)] {
        let options = Options {
            interval: Duration::from_secs(3600),
            upload_closed: false,
            checkpoint_every: 100,
            checkpoint_min_on_close: 1,
            ..Options::default()
        };
        let (open_cell, uploader) =
            open_with(&world, &world.host(5), &made(cell), options).await.unwrap();
        let extent = ExtentId::new(cell.id, 1);
        let data = noise(1, 4096);
        open_cell.write(extent, 0, &data).await.unwrap();
        open_cell.commit(None).await.unwrap();
        if deleting {
            uploader.hurry_close()(CloseRequest::Delete);
        }
        uploader.close().await;
        drop(open_cell);
        let head = world.head(cell).await;
        // Recovery walks past the last published state (doc-33). Its end alone
        // cannot tell us whether the last segment made it to the bucket.
        assert_eq!(head.checkpoint.is_some(), !deleting);
        let next = world.host(6);
        let (reopened, _remote) = open_on(&world, &next, &made(cell)).await.unwrap();
        assert_eq!(read(&world, &next, &reopened, extent, data.len()).await, Ok(data));
    }
}

/// A cell directory, made, of `cell`, of a cell several of these tests' cells share: none
/// is the cell (doc-20), so that each opens.
fn made(cell: CellId) -> MemDir {
    let dir = MemDir::new();
    let description = Description { block_size: 4096, capacity: 1 << 30, cell };
    LocalCell::make(&dir, description, Some("memory:///encrypted"), None).unwrap();
    dir
}

/// The cell in `dir`, opened by `host`, made whole if it was unmade; checkpointed each segment.
async fn open_on<K: Kms>(
    world: &World<K>,
    host: &Host,
    dir: &MemDir,
) -> Result<(Arc<LocalCell<MemDir>>, Uploader<MemDir>), Failure> {
    open_with(world, host, dir, Options { checkpoint_every: 1, ..Options::default() }).await
}

/// The cell in `dir`, opened by `host` as [`open_on`] opens it, its uploader's options `options`
/// but for its placement's token, `host`'s.
async fn open_with<K: Kms>(
    world: &World<K>,
    host: &Host,
    dir: &MemDir,
    options: Options,
) -> Result<(Arc<LocalCell<MemDir>>, Uploader<MemDir>), Failure> {
    let recovering = match LocalCell::recover(dir.clone()) {
        Ok(recovering) => recovering,
        // A new cell: its cell made, as its maker makes it, its KEK from the host's pool, refused
        // as the KMS refuses it; but a fork's child's, which its fork made, and a version's.
        Err(err) if err.is::<crate::Unmade>() => {
            let recovering = LocalCell::recover_unmade(dir.clone())?;
            let cell = recovering.cell();
            if world.head_of(cell).await.is_none() {
                let making =
                    keys::make(&*world.bucket, &host.runtime.keys.kms, cell, rand::random());
                making.await?;
            }
            recovering
        }
        Err(err) => return Err(err.into()),
    };
    let options = Options { token: host.token, ..options };
    let holding = (rand::random(), options);
    let opened =
        open(recovering, crate::Options::default(), world.bucket.clone(), holding, &host.runtime)
            .await?;
    opened.0.made()?;
    Ok(opened)
}

/// Data that compresses not: from a xorshift generator seeded with `seed`.
fn noise(seed: u64, len: usize) -> Vec<u8> {
    let mut state = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state as u8
        })
        .collect()
}

/// Writes `data` to `extent`, commits and waits for its upload ([`recorded`]).
async fn written(
    cell: &LocalCell<MemDir>,
    uploader: &Uploader<MemDir>,
    extent: ExtentId,
    data: &[u8],
) {
    cell.write(extent, 0, data).await.unwrap();
    cell.commit(None).await.unwrap();
    recorded(cell, uploader).await;
}

/// Waits for the cell's commits uploaded, and their acknowledgement recorded, which a wait on
/// their upload comes before (board 16616): the cell then holds their extents in the bucket.
async fn recorded(cell: &LocalCell<MemDir>, uploader: &Uploader<MemDir>) {
    let last = cell.last_commit().unwrap();
    uploader.uploaded(last).await.unwrap();
    uploader.recorded(last).await.unwrap();
}

/// The data of `extent`, `len` bytes, as `cell` reads it: through `host`'s fetchers, if its data
/// is in the bucket.
async fn read<K: Kms>(
    world: &World<K>,
    host: &Host,
    cell: &LocalCell<MemDir>,
    extent: ExtentId,
    len: usize,
) -> Result<Vec<u8>, bucket_cell::Error> {
    let mut buf = vec![0; len];
    let location = match cell.read(extent, 0, &mut buf) {
        Ok(()) => return Ok(buf),
        Err(err) => match err.downcast_ref::<BucketData>() {
            Some(uploader) => uploader.location.clone(),
            None => panic!("{err:#}"),
        },
    };
    fetched(world, &host.memory, extent, &location).await
}

/// `extent`'s data at `location`, read by a fetcher keeping what it reads in `memory`.
async fn fetched<K: Kms>(
    world: &World<K>,
    memory: &Arc<Memory>,
    extent: ExtentId,
    location: &Location,
) -> Result<Vec<u8>, bucket_cell::Error> {
    let budget = Budget::new(Limits::UNBOUNDED);
    let fetcher = Fetcher::new(world.bucket.clone(), budget, memory.clone(), None);
    fetcher.read(extent, location, 0, location.len, Priority::Demand).await
}

/// Where `extent`'s data is in the bucket, as `cell` names it.
fn location(cell: &LocalCell<MemDir>, extent: ExtentId) -> Location {
    let mut buf = vec![0; 4096];
    let err = cell.read(extent, 0, &mut buf).unwrap_err();
    err.downcast_ref::<BucketData>().unwrap_or_else(|| panic!("{err:#}")).location.clone()
}

/// Whether `bytes` hold `piece` anywhere.
fn holds(bytes: &[u8], piece: &[u8]) -> bool {
    bytes.windows(piece.len()).any(|window| window == piece)
}

/// The key the segment at `key`, `bytes`, its data noise, closed as its cell wrote it, is encrypted
/// under: framed in place, its raw file's XTS sectors (TASK-411.23); or, holding no data, in a
/// copy, encrypted with AES-GCM. Panics otherwise.
fn segment_key(key: &str, bytes: &[u8]) -> KeyId {
    let frame = extent_frame::Frame::of(bytes).unwrap();
    match (frame.data_len, frame.encryption) {
        (1.., extent_frame::Encryption::Sectors { key, .. }) => key,
        (0, extent_frame::Encryption::Encrypted { key, .. }) => key,
        (len, encryption) => panic!("{key}, of {len} bytes of data: {encryption:?}"),
    }
}

/// The paths of the files of `dir` that hold any of `data`'s sectors' first 32 bytes: data the
/// cell wrote, in the clear.
fn clear_files(dir: &MemDir, data: &[u8]) -> Vec<String> {
    in_the_clear(dir.files(), data)
}

/// The names of `files`, by their names and bytes, that hold any of `data`'s sectors' first 32
/// bytes.
fn in_the_clear(files: Vec<(String, Vec<u8>)>, data: &[u8]) -> Vec<String> {
    let pieces: std::collections::HashSet<&[u8]> =
        data.chunks(4096).map(|sector| &sector[..32]).collect();
    (files.into_iter())
        .filter(|(_, bytes)| bytes.windows(32).any(|window| pieces.contains(window)))
        .map(|(name, _)| name)
        .collect()
}

/// The bytes of the files of `dir` whose paths start with `kind`, by their paths.
fn files_of(dir: &MemDir, kind: &str) -> Vec<(String, Vec<u8>)> {
    dir.files().into_iter().filter(|(path, _)| path.starts_with(kind)).collect()
}

/// TASK-411.5, AC #1, #2, #4: what an encrypted cell's guest writes is in no file of its directory,
/// its open segment's raw file, its log and a large extent's raw file among them, written,
/// committed, or framed; reads of the extents, open, sealed in the open segment or in a file of
/// their own, and framed, give it back; its logs are headed `wal::LOG_MAGIC`. TASK-411.15:
/// [`crate::on_disk`], holding no key, finds none of its framed files and logs in the clear; and
/// copies of them made as cells wrote them in the clear before TASK-411.28, a framed file's
/// encryption of kind 0 and a log headed `FXLOG\0\0\x02`, all so.
#[tokio::test(flavor = "multi_thread")]
async fn encrypted_cells_raw_files_and_logs_hold_no_plaintext() {
    let world = World::new();
    let host = world.host(5);
    let cell = test_cell(7);
    let dir = made(cell);
    let quiet =
        Options { interval: Duration::from_secs(3600), upload_closed: false, ..Options::default() };
    let (open_cell, uploader) = open_with(&world, &host, &dir, quiet).await.unwrap();
    assert!(open_cell.keys().encrypts());
    let (small, large) = (ExtentId::new(cell.id, 1), ExtentId::new(cell.id, 2));
    let small_data = noise(1, 8 * 4096);
    let large_data = noise(2, crate::Options::default().large_extent as usize);
    open_cell.write(small, 0, &small_data).await.unwrap();
    open_cell.write(large, 0, &large_data).await.unwrap();
    let check = |when: &str| {
        for (extent, data) in [(small, &small_data), (large, &large_data)] {
            let mut buf = vec![0; data.len()];
            open_cell.read(extent, 0, &mut buf).unwrap();
            assert!(buf == **data, "{when}: {extent:?} read back");
        }
        let mut found = clear_files(&dir, &small_data);
        found.extend(clear_files(&dir, &large_data));
        assert_eq!(found, Vec::<String>::new(), "{when}");
    };
    check("written");
    open_cell.commit(None).await.unwrap();
    check("committed");
    open_cell.close_segment().unwrap();
    open_cell.commit(None).await.unwrap();
    open_cell.closed(usize::MAX).await.unwrap();
    check("framed");
    let logs = files_of(&dir, "logs/");
    assert!(!logs.is_empty());
    for (path, log) in &logs {
        assert_eq!(&log[..8], crate::wal::LOG_MAGIC, "{path}");
    }
    // TASK-411.15: and so a reader holding no key tells, by their trailers and headers.
    let on_disk = crate::on_disk(&dir).unwrap().unwrap();
    assert_eq!(on_disk.bucket.as_deref(), Some("memory:///encrypted"));
    assert_eq!(on_disk.cell, cell);
    assert_eq!(on_disk.clear, Vec::new(), "{on_disk:?}");
    assert!(on_disk.read >= 3, "{on_disk:?}");
    // Copies headed and encrypted as cells in the clear wrote them: found so.
    let (log, mut header) = logs[0].clone();
    header[..8].copy_from_slice(crate::CLEAR_LOG_MAGIC);
    let framed = files_of(&dir, "segments/").into_iter().chain(files_of(&dir, "extents/"));
    for (path, mut bytes) in framed.chain([(log, header)]) {
        if !path.starts_with("logs/") {
            let at = bytes.len() - extent_frame::TRAILER as usize;
            // The trailer's encryption's kind, after the lengths of its data, parts and footer, and
            // the footer's CRC.
            bytes[at + 28] = 0;
            assert!(extent_frame::in_the_clear(&bytes), "{path}");
        }
        dir.open(&path, false).unwrap().write_at(&bytes, 0).unwrap();
    }
    let on_disk = crate::on_disk(&dir).unwrap().unwrap();
    let clear: BTreeSet<&str> = on_disk.clear.iter().map(|file| file.what).collect();
    let expected = BTreeSet::from(["a framed extent", "a framed segment", "a segment's log"]);
    assert_eq!(clear, expected, "{on_disk:?}");
    uploader.cut_short()();
    assert_eq!(crate::on_disk(&MemDir::new()).unwrap(), None, "no cell");
}

/// TASK-421, TASK-400 in an encrypted cell: an encrypted cell's segment that compresses has its
/// whole parts packed and held as they are written, compressed alone, in memory; its framing, in a
/// copy, reads only its last part back, never whole, and encrypts what was held under its object's
/// key: nothing of its data in any file of its directory, nor held once framed, and read back as
/// written. Both on a directory whose I/O is its callers' alone, which packs ahead then and there,
/// so that what is held is known at the commit. Before, an encrypted cell held nothing and read all
/// its parts back (TASK-411.5).
#[tokio::test(flavor = "multi_thread")]
async fn encrypted_cells_hold_parts_packed_ahead_and_encrypt_them_framing() {
    const MIB: usize = 1 << 20;
    // Letters at random, sixteen of them: compresses by about half, framed in a copy.
    let text = |seed: u64, len: usize| -> Vec<u8> {
        noise(seed, len).into_iter().map(|byte| b'a' + byte % 16).collect()
    };
    let data = |sequence: u64| text(sequence, if sequence <= 6 { MIB } else { 4096 });
    {
        let world = World::new();
        let host = world.host(5);
        let cell = test_cell(7);
        let dir = MemDir::serial();
        let description = Description { block_size: 4096, capacity: 1 << 30, cell };
        let kind = cell::Kind::RemovedFxfs;
        LocalCell::make(&dir, description, Some("memory:///encrypted"), Some(kind)).unwrap();
        let held = crate::HeldParts::new();
        let interval = Duration::from_secs(3600);
        let options = Options {
            interval,
            upload_closed: false,
            held: Some(held.clone()),
            ..Options::default()
        };
        let (open_cell, uploader) = open_with(&world, &host, &dir, options).await.unwrap();
        assert!(open_cell.keys().encrypts());
        for sequence in 1..=7 {
            open_cell.write(ExtentId::new(cell.id, sequence), 0, &data(sequence)).await.unwrap();
        }
        open_cell.commit(None).await.unwrap();
        let holding = held.counts();
        assert!(holding.bytes > 2 * MIB as u64, "held {holding:?}");
        let before = crate::framing_reads().0;
        open_cell.close_segment().unwrap();
        open_cell.commit(None).await.unwrap();
        open_cell.closed(usize::MAX).await.unwrap();
        let read_back = crate::framing_reads().0 - before;
        assert_eq!(read_back, 4096, "the last part alone read back");
        assert_eq!(held.counts().bytes, 0, "taken");
        for sequence in 1..=7 {
            let (extent, data) = (ExtentId::new(cell.id, sequence), data(sequence));
            let mut buf = vec![0; data.len()];
            open_cell.read(extent, 0, &mut buf).unwrap();
            assert!(buf == data, "{extent:?} read back");
            assert_eq!(clear_files(&dir, &data), Vec::<String>::new(), "{extent:?}");
        }
        uploader.cut_short()();
    }
}

/// The encrypts of the framed files of `dir` whose paths start with `kind`, by their paths.
fn encryptions_of(dir: &MemDir, kind: &str) -> Vec<(String, extent_frame::Encryption)> {
    let files = files_of(dir, kind).into_iter();
    files.map(|(path, bytes)| (path, extent_frame::Frame::of(&bytes).unwrap().encryption)).collect()
}

/// TASK-411.23, AC #2: an encrypted cell frames in place what compresses too little, as cells in
/// the clear did before TASK-411.28, writing what they wrote: a segment of noise, and of a little
/// text, whose framing compresses it all to tell, framed in place, its tail alone written, the
/// object of its raw file's XTS sectors (`Seal::Sectors`); a large extent of noise encrypted in
/// place, its raw file its framed file; one of noise then text framed in a copy, encrypted with
/// AES-GCM, and so one whose text follows a framing chunk of noise, framed anew whole
/// (`LocalCell::seal_own`). The guests' data written once, raw, none copied, the segment's tail
/// alone framed. Before, an encrypted cell framed every segment and large extent in a copy, writing
/// its data twice. Nothing of the data is in the clear in the encrypted cell's directory nor its
/// bucket, and all of it reads back, here and fetched.
#[tokio::test(flavor = "multi_thread")]
async fn encrypted_cells_frame_in_place_writing_what_clear_cells_write() {
    const MIB: usize = 1 << 20;
    let text = |seed: u64, len: usize| -> Vec<u8> {
        noise(seed, len).into_iter().map(|byte| b'a' + byte % 16).collect()
    };
    let large = crate::Options::default().large_extent as usize;
    let data = |sequence: u64| match sequence {
        1..=6 => noise(sequence, MIB),
        7 => text(sequence, MIB / 2),
        8 => noise(sequence, large + 8 * 4096),
        9 => [noise(sequence, large), text(sequence, MIB)].concat(),
        // A framing chunk's worth of noise, then text: framed anew in a copy, encrypted.
        _ => [noise(sequence, crate::cell::OWN_CHUNK as usize), text(sequence, MIB)].concat(),
    };
    {
        let world = World::new();
        let host = world.host(5);
        let cell = test_cell(7);
        let dir = made(cell);
        let quiet = Options {
            interval: Duration::from_secs(3600),
            upload_closed: false,
            ..Options::default()
        };
        let (open_cell, uploader) = open_with(&world, &host, &dir, quiet).await.unwrap();
        assert!(open_cell.keys().encrypts());
        let before = (crate::written(), crate::segments_framed_in_place());
        for sequence in 1..=10 {
            open_cell.write(ExtentId::new(cell.id, sequence), 0, &data(sequence)).await.unwrap();
        }
        open_cell.commit(None).await.unwrap();
        open_cell.close_segment().unwrap();
        open_cell.commit(None).await.unwrap();
        open_cell.wait_framed().await.unwrap();
        let (after, in_place) = (crate::written(), crate::segments_framed_in_place() - before.1);
        assert_eq!(in_place, 1, "the segment framed in place");
        let delta = |of: fn(&crate::Written) -> u64| of(&after) - of(&before.0);
        let written =
            (delta(|w| w.raw), delta(|w| w.copied), delta(|w| w.framed), delta(|w| w.own));
        let guests: u64 = (1..=10).map(|sequence| data(sequence).len() as u64).sum();
        assert_eq!(written.0, guests, "raw, as the guests wrote");
        assert_eq!(written.1, 0, "nothing copied");
        assert!(written.2 < 64 << 10, "the segment's tail alone: {written:?}");
        let copies = (data(9).len() + data(10).len()) as u64;
        let noise = (large + crate::cell::OWN_CHUNK as usize) as u64;
        assert!(
            written.3 > noise && written.3 < copies,
            "extents 9 and 10, their text compressed: {written:?}"
        );
        // In place: the raw file's sectors, encrypted.
        let in_place = |encryption: &extent_frame::Encryption| {
            matches!(encryption, extent_frame::Encryption::Sectors { .. })
        };
        let segments = encryptions_of(&dir, "segments/");
        assert_eq!(segments.len(), 1, "{segments:?}");
        assert!(in_place(&segments[0].1), "{segments:?}");
        let own = encryptions_of(&dir, "extents/");
        let own: Vec<_> =
            own.into_iter().map(|(path, encryption)| (path, in_place(&encryption))).collect();
        let extent_of =
            |sequence: u64| crate::layout::extent_path(ExtentId::new(cell.id, sequence));
        let expected = vec![(extent_of(8), true), (extent_of(9), false), (extent_of(10), false)];
        assert_eq!(own, expected, "8 in place, 9 and 10 in copies");
        let all: Vec<u8> = (1..=10).flat_map(data).collect();
        for sequence in 1..=10 {
            let (extent, data) = (ExtentId::new(cell.id, sequence), data(sequence));
            let mut buf = vec![0; data.len()];
            open_cell.read(extent, 0, &mut buf).unwrap();
            assert!(buf == data, "{extent:?} read back");
        }
        recorded(&open_cell, &uploader).await;
        {
            assert_eq!(clear_files(&dir, &all), Vec::<String>::new());
            assert_eq!(in_the_clear(world.objects().await, &all), Vec::<String>::new());
            for sequence in [1, 8] {
                let extent = ExtentId::new(cell.id, sequence);
                let at = location(&open_cell, extent);
                let encryption =
                    extent_frame::Frame::of(&world.object(&at.key).await).unwrap().encryption;
                assert!(
                    matches!(encryption, extent_frame::Encryption::Sectors { .. }),
                    "{}: {encryption:?}",
                    at.key
                );
                let fetched = fetched(&world, &host.memory, extent, &at).await.unwrap();
                assert!(fetched == data(sequence), "{extent:?} fetched");
            }
        }
        uploader.cut_short()();
    }
}

/// TASK-411.23, the TASK-411.9 pattern: an encrypted cell crashed as a segment framed in place is
/// being made durable, its framed file, the raw file's sectors and their tail, written under its
/// own name (`layout::framing_path`) and linked, not synced: each crash closes the segment again
/// from its raw file and log, in a copy, encrypted (its raw file's tail past its runs not read),
/// reopened with its directory failing after each of the opening's operations in turn until one
/// opens, no file holding its data in the clear at any point; it reads back. Crashed once its
/// framing is durable, the cell reads the segment from its framed file, the object of its raw
/// file's sectors, framed in place.
#[tokio::test(flavor = "multi_thread")]
async fn segments_framed_in_place_encrypted_recover_from_crashes() {
    use std::sync::Mutex;
    use std::sync::mpsc::channel;
    let world = World::new();
    let host = world.host(5);
    let cell = test_cell(7);
    let dir = made(cell);
    let quiet =
        Options { interval: Duration::from_secs(3600), upload_closed: false, ..Options::default() };
    let extent = ExtentId::new(cell.id, 1);
    let data = noise(1, (2 << 20) + 8 * 4096);
    let (open_cell, remote) = open_with(&world, &host, &dir, quiet.clone()).await.unwrap();
    open_cell.write(extent, 0, &data).await.unwrap();
    open_cell.commit(None).await.unwrap();
    open_cell.flush().await.unwrap();
    let (framing, framed) = channel();
    let framing = Mutex::new(framing);
    let framing = fail::FailGuard::with_callback("segments::framing", move || {
        let _ = framing.lock().unwrap().send(());
    })
    .unwrap();
    let (holding, held) = channel();
    let (go, gone) = channel::<()>();
    let (holding, gone) = (Mutex::new(holding), Mutex::new(gone));
    let durable = fail::FailGuard::with_callback("segments::making_durable", move || {
        let _ = holding.lock().unwrap().send(());
        let _ = gone.lock().unwrap().recv();
    })
    .unwrap();
    let before = crate::segments_framed_in_place();
    open_cell.close_segment().unwrap();
    open_cell.commit(None).await.unwrap();
    framed.recv().unwrap();
    held.recv().unwrap();
    assert_eq!(crate::segments_framed_in_place() - before, 1, "framed in place");
    let torn = (0..4).map(|seed| dir.crash(seed)).collect::<Vec<_>>();
    drop((framing, durable, go));
    open_cell.wait_framed().await.unwrap();
    let whole = dir.crash(0);
    remote.cut_short()();
    drop(open_cell);

    for (seed, crashed) in torn.iter().enumerate() {
        assert_eq!(clear_files(crashed, &data), Vec::<String>::new(), "seed {seed}");
        let (open_cell, remote) =
            open_with(&world, &host, &crashed.crash(0), quiet.clone()).await.unwrap();
        assert_eq!(
            read(&world, &host, &open_cell, extent, data.len()).await,
            Ok(data.clone()),
            "seed {seed}"
        );
        let segments: Vec<String> =
            files_of(crashed, "segments/").into_iter().map(|(path, _)| path).collect();
        assert!(segments.iter().all(|path| path.contains("framing")), "seed {seed}: {segments:?}");
        remote.cut_short()();
    }
    let crashed = &torn[0];
    let mut attempts = 0;
    let (open_cell, remote) = loop {
        let attempt = crashed.crash(0);
        attempt.fail_after(Some(attempts));
        let opened = open_with(&world, &host, &attempt, quiet.clone());
        assert_eq!(clear_files(&attempt, &data), Vec::<String>::new(), "budget {attempts}");
        match opened.await {
            Ok(opened) if !attempt.has_failed() => break opened,
            Ok((_, remote)) => remote.cut_short()(),
            Err(_) => {}
        }
        attempts += 1;
    };
    assert!(attempts > 10, "the opening took {attempts} operations");
    assert_eq!(read(&world, &host, &open_cell, extent, data.len()).await, Ok(data.clone()));
    remote.cut_short()();
    drop(open_cell);

    // Durable: read from its framed file, framed in place.
    let segments = encryptions_of(&whole, "segments/");
    let [(_, encryption)] = &segments[..] else { panic!("{segments:?}") };
    assert!(matches!(encryption, extent_frame::Encryption::Sectors { .. }), "{encryption:?}");
    let (open_cell, remote) = open_with(&world, &host, &whole, quiet).await.unwrap();
    assert_eq!(read(&world, &host, &open_cell, extent, data.len()).await, Ok(data.clone()));
    assert_eq!(clear_files(&whole, &data), Vec::<String>::new());
    remote.cut_short()();
}

/// A host of placement `token` as [`World::host`] makes one, but its KMS the one `url` names, as
/// `CLADEFS_KMS` names a host's: made anew, as another process's would be.
fn host_of_kms(url: &str, token: u64) -> Host {
    host_over(extent_keys::kms::from_url(url).unwrap(), token)
}

/// A host of placement `token` as [`World::host`] makes one, but its KMS `kms`, its own.
fn host_over(kms: extent_keys::kms::Shared, token: u64) -> Host {
    let memory = Memory::new();
    let keys = keys::Host::new(keys::CachingKms::new(kms), memory.keys().clone());
    let uploads = Budget::new(Limits::UNBOUNDED);
    Host {
        runtime: Runtime { handle: tokio::runtime::Handle::current(), uploads, keys },
        memory,
        token,
    }
}

/// TASK-411.17 AC #4: a cell of an encrypted cell opened end to end through AWS KMS, as
/// `CLADEFS_KMS=aws-kms://REGION?key=alias/cladefs-tenant-{tenant}&endpoint=...` names it, over
/// local-kms, its emulator (scripts/test-local-kms.sh): the cell's KEK wrapped under the tenant's
/// KMS key, its header naming the backend and the key; its segments encrypted; another host taking
/// the cell unwraps it there and reads; the key disabled, no host opens it (revoked) until it is
/// enabled again; scheduled for deletion, none does (destroyed).
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs local-kms: scripts/test-local-kms.sh, CI's object-stores job"]
async fn local_kms_encrypted_cells_open_through_aws_kms() {
    let world = World::new();
    let emulator = extent_keys::testing::LocalAwsKms::start();
    let key_id = emulator.create_key();
    emulator.create_alias("alias/cladefs-tenant-1", &key_id);
    let url = emulator.url("alias/cladefs-tenant-{tenant}");
    let cell = test_cell(7);
    let extent = ExtentId::new(cell.id, 1);
    let dir = made(cell);
    let first = host_of_kms(&url, 5);
    let (open_cell, remote) = open_on(&world, &first, &dir).await.unwrap();
    let data = noise(1, 4 * 4096);
    written(&open_cell, &remote, extent, &data).await;
    assert_eq!(open_cell.keys().encrypting().1, KeyId { cell: cell.id, generation: 1 });
    drop((open_cell, remote));

    let object = world.head(CELL).await;
    let [kek] = &object.keks[..] else { panic!("{:?}", object.keks) };
    assert_eq!(&kek.wrapped.0[..29], b"fxka\x01\x00\x16alias/cladefs-tenant-1");
    // Every segment of the cell encrypted, whatever its number and its writer's epoch (TASK-407).
    let objects = world.objects().await;
    let segments: Vec<_> =
        objects.iter().filter(|(key, _)| matches!(layout::kind(key), layout::Kind::Segment { cell: of, .. } if of == cell)).collect();
    assert!(!segments.is_empty(), "no segment of {cell}");
    for (key, segment) in segments {
        assert_eq!(segment_key(key, segment), KeyId { cell: cell.id, generation: 1 });
    }
    for (key, bytes) in objects {
        assert!(!holds(&bytes, &data[..64]), "{key} holds the data");
    }

    let second = host_of_kms(&url, 6);
    let (open_cell, _remote) = open_on(&world, &second, &dir.crash(0)).await.unwrap();
    assert_eq!(world.head(CELL).await.epoch, 2);
    assert_eq!(read(&world, &second, &open_cell, extent, 4 * 4096).await, Ok(data.clone()));
    drop((open_cell, _remote));

    emulator.disable(&key_id);
    let refused = open_on(&world, &host_of_kms(&url, 7), &dir.crash(0)).await.map(drop);
    let refused = refused.unwrap_err();
    assert_eq!(
        refused,
        Failure::Bucket(bucket_cell::Error::Kms("tenant 1: its KEK is revoked".into()))
    );
    emulator.enable(&key_id);
    let third = host_of_kms(&url, 8);
    let (open_cell, _remote) = open_on(&world, &third, &dir.crash(0)).await.unwrap();
    assert_eq!(read(&world, &third, &open_cell, extent, 4 * 4096).await, Ok(data));
    drop((open_cell, _remote));

    emulator.schedule_deletion(&key_id);
    let refused = open_on(&world, &host_of_kms(&url, 9), &dir.crash(0)).await.map(drop);
    let refused = refused.unwrap_err();
    assert_eq!(
        refused,
        Failure::Bucket(bucket_cell::Error::Kms("tenant 1: its KEK is destroyed".into()))
    );
}

/// TASK-411.16, AC #4: a sealed cell, made, taken and refused through OpenBao's Transit engine, a
/// real KMS (`bao server -dev`; the test is skipped, saying so, without `bao`), as through
/// [`LocalKms`]: the cell's KEK wrapped under its tenant's Transit key, the header naming OpenBao,
/// the tenant and the key; one unwrap for a host taking the cell, which reads what was written; a
/// host taking it once cladefs's token may use the key no more refused, naming the tenant, and
/// opening once it may again; a tenant with no Transit key's cell refused, no cell made.
#[tokio::test(flavor = "multi_thread")]
async fn sealed_cells_open_through_openbao() {
    use extent_keys::kms::openbao::{OpenBao, Token};
    use extent_keys::testing::openbao::DevServer;
    let Some(bao) = DevServer::start() else { return };
    bao.transit("transit");
    bao.bao(&["write", "-f", &format!("transit/keys/cladefs-tenant-{}", base32_id::Short(TENANT))]);
    let policy = DevServer::cladefs_policy("transit", "cladefs-tenant-*");
    bao.policy("cladefs", &policy);
    let url = bao.url("transit", "key=cladefs-tenant-{tenant}");
    let world = World::with_kms(OpenBao::new(&url, Token::Value(bao.token("cladefs"))).unwrap());

    let dir = made(test_cell(7));
    let (cell, remote) = open_on(&world, &world.host(5), &dir).await.unwrap();
    let data = noise(1, 4 * 4096);
    written(&cell, &remote, ExtentId::new(7, 1), &data).await;
    assert_eq!(cell.keys().encrypting().1, KeyId { cell: 7, generation: 1 });
    assert_eq!(world.calls(), (1, 0));
    drop((cell, remote));
    let object = world.head(CELL).await;
    let [kek] = &object.keks[..] else { panic!("{:?}", object.keks) };
    let header = [&b"fxkm\x01\x07openbao"[..], &TENANT.to_be_bytes(), b"\0\x10cladefs-tenant-1"];
    assert!(kek.wrapped.0.starts_with(&header.concat()), "{:?}", kek.wrapped);
    assert!(kek.wrapped.0[header.concat().len()..].starts_with(b"vault:v1:"));

    world.kms.reset();
    let host = world.host(6);
    let (cell, _remote) = open_on(&world, &host, &dir.crash(0)).await.unwrap();
    assert_eq!(world.calls(), (0, 1));
    assert_eq!(read(&world, &host, &cell, ExtentId::new(7, 1), data.len()).await, Ok(data.clone()));
    drop(cell);

    bao.policy("cladefs", &DevServer::cladefs_policy("transit", "others-*"));
    let refused = open_on(&world, &world.host(7), &dir.crash(0)).await.map(drop).unwrap_err();
    assert_eq!(refused.to_string(), "tenant 1: its KEK is revoked");
    bao.policy("cladefs", &policy);
    let host = world.host(8);
    let (cell, _remote) = open_on(&world, &host, &dir.crash(0)).await.unwrap();
    assert_eq!(read(&world, &host, &cell, ExtentId::new(7, 1), data.len()).await, Ok(data));

    // A tenant with no key in OpenBao: its cell opens not, refused (TASK-411.28).
    let keyless = CellId { tenant: OTHER, id: 9 };
    let refused = open_on(&world, &host, &made(keyless)).await.map(drop).unwrap_err();
    assert_eq!(refused.to_string(), "tenant 2: no KEK in the KMS");
    assert_eq!(world.head_of(keyless).await, None);
}

/// Board 19224: during a v21 (`storage >= 9`) upload backlog, `sector_in_place` frames newly
/// closed local segments as uncompressed `Encryption::Sectors` so dead 1 MiB parts can be
/// hole-punched locally. When S3 recovers (including after a crash/reboot), a single-segment
/// upload group isolated by a `MakeVersion` cut MUST repack compressible `Encryption::Sectors`
/// data into compressed `Encryption::Encrypted` rather than uploading it verbatim uncompressed,
/// while genuinely incompressible `Encryption::Sectors` data stays `Encryption::Sectors`.
#[tokio::test(flavor = "multi_thread")]
async fn sector_in_place_compressible_single_segment_repacks_compressed_on_upload() {
    let world = World::new();
    let host1 = world.host(5);
    let cell = test_cell(7);
    let dir = made(cell);
    let paused = Options {
        interval: Duration::from_secs(3600),
        upload_closed: false,
        checkpoint_every: 100,
        ..Options::default()
    };
    let (open_cell, uploader) = open_with(&world, &host1, &dir, paused).await.unwrap();
    assert!(open_cell.local_punch_enabled());

    // Create one untaken closed segment ending at a `MakeVersion` cut and invoke
    // `punch_dead_local_segments()` so `sector_in_place` enables cleanly (same state as an S3
    // outage backlog), while isolating the next segment into a 1-segment upload group.
    let primer = ExtentId::new(cell.id, 1);
    open_cell.write(primer, 0, &vec![0x11u8; 4096]).await.unwrap();
    open_cell.commit(None).await.unwrap();
    open_cell
        .commit_version(bucket_cell::layout::NewVersion { id: 1, keep_last: None }, false)
        .await
        .unwrap();
    open_cell.flush().await.unwrap();
    open_cell.wait_framed().await.unwrap();
    open_cell.punch_dead_local_segments().await.unwrap();

    // Segment 1: 256 KiB of highly compressible data ending at a `MakeVersion` cut (so it becomes
    // a single-segment upload group with zero frees and zero punched parts).
    let ext_comp = ExtentId::new(cell.id, 2);
    let comp_data = vec![0x5Au8; 256 << 10];
    open_cell.write(ext_comp, 0, &comp_data).await.unwrap();
    open_cell.commit(None).await.unwrap();
    open_cell
        .commit_version(bucket_cell::layout::NewVersion { id: 2, keep_last: None }, false)
        .await
        .unwrap();
    open_cell.flush().await.unwrap();
    open_cell.wait_framed().await.unwrap();

    // Segment 2: 256 KiB of incompressible noise ending at a third `MakeVersion` cut.
    let ext_noise = ExtentId::new(cell.id, 3);
    let noise_data = noise(77, 256 << 10);
    open_cell.write(ext_noise, 0, &noise_data).await.unwrap();
    open_cell.commit(None).await.unwrap();
    open_cell
        .commit_version(bucket_cell::layout::NewVersion { id: 3, keep_last: None }, false)
        .await
        .unwrap();
    open_cell.flush().await.unwrap();
    open_cell.wait_framed().await.unwrap();

    // Both segments were framed locally as uncompressed `Encryption::Sectors` under backlog.
    let local_segs = encryptions_of(&dir, "segments/");
    let local_sectors = local_segs
        .iter()
        .filter(|(_, enc)| matches!(enc, extent_frame::Encryption::Sectors { .. }))
        .count();
    assert!(local_sectors >= 2, "expected >= 2 local Encryption::Sectors segments: {local_segs:?}");

    // Crash/reboot so recovery has no in-memory state from before the crash, then upload.
    uploader.cut_short()();
    drop(open_cell);
    let crashed = dir.crash(0);
    let host2 = world.host(6);
    let (reopened, uploader2) = open_on(&world, &host2, &crashed).await.unwrap();
    recorded(&reopened, &uploader2).await;

    let comp_loc = location(&reopened, ext_comp);
    let comp_obj = world.object(&comp_loc.key).await;
    let comp_enc = extent_frame::Frame::of(&comp_obj).unwrap().encryption;
    assert!(
        matches!(comp_enc, extent_frame::Encryption::Encrypted { .. }),
        "compressible sector-framed segment must repack to Encrypted on S3 upload: key={} len={} enc={comp_enc:?}",
        comp_loc.key,
        comp_obj.len()
    );
    assert!(
        comp_obj.len() < (64 << 10),
        "compressible 256 KiB segment must upload compressed (< 64 KiB), got {} bytes",
        comp_obj.len()
    );
    // Verify the re-encoded bucket object preserved and re-authenticated the restamped epoch-2
    // footer from `closed.bytes()` (host2 took epoch 2 after host1's epoch-1 local framing).
    let comp_raw_footer = extent_frame::footer(&comp_obj, &reopened.keys().of(cell.id)).unwrap();
    let comp_footer = crate::segments::segment_footer(comp_raw_footer).unwrap().unwrap();
    assert_eq!(
        comp_footer.epoch, 2,
        "re-encoded Encrypted segment must keep restamped epoch-2 footer, got {comp_footer:?}"
    );
    assert_eq!(fetched(&world, &host2.memory, ext_comp, &comp_loc).await.unwrap(), comp_data);

    let noise_loc = location(&reopened, ext_noise);
    let noise_obj = world.object(&noise_loc.key).await;
    let noise_enc = extent_frame::Frame::of(&noise_obj).unwrap().encryption;
    assert!(
        matches!(noise_enc, extent_frame::Encryption::Sectors { .. }),
        "genuinely incompressible sector-framed segment must stay Encryption::Sectors: key={} enc={noise_enc:?}",
        noise_loc.key
    );
    assert_eq!(fetched(&world, &host2.memory, ext_noise, &noise_loc).await.unwrap(), noise_data);

    uploader2.cut_short()();
}

/// Board 19224: on a healthy v21 (`local_punch_enabled`) cell with open upload slots, closing
/// consecutive compressible segments must NOT spuriously flip `sector_in_place = true` before
/// `gather()` takes the freshly closed segment, so segments keep framing and uploading compressed.
#[tokio::test(flavor = "multi_thread")]
async fn healthy_v21_uploads_do_not_spuriously_disable_compression() {
    let world = World::new();
    let host = world.host(5);
    let cell = test_cell(8);
    let dir = made(cell);
    let options = Options {
        interval: Duration::from_secs(3600),
        upload_closed: true,
        checkpoint_every: 100,
        ..Options::default()
    };
    let (open_cell, uploader) = open_with(&world, &host, &dir, options).await.unwrap();
    assert!(open_cell.local_punch_enabled());

    let payload = vec![0x3Cu8; 256 << 10];
    let mut seqs = Vec::new();
    for i in 1..=4u64 {
        let ext = ExtentId::new(cell.id, i);
        open_cell.write(ext, 0, &payload).await.unwrap();
        open_cell.commit(None).await.unwrap();
        open_cell.close_segment().unwrap();
        open_cell.commit(None).await.unwrap();
        open_cell.flush().await.unwrap();
        open_cell.wait_framed().await.unwrap();
        // Assert no local segment was framed uncompressed as `Encryption::Sectors`.
        let local_sectors: Vec<_> = encryptions_of(&dir, "segments/")
            .into_iter()
            .filter(|(_, enc)| matches!(enc, extent_frame::Encryption::Sectors { .. }))
            .collect();
        assert!(
            local_sectors.is_empty(),
            "healthy v21 upload round {i} must not spuriously frame as Encryption::Sectors: {local_sectors:?}"
        );
        // Wait for the uploader to process `SegmentReady` and PUT this segment to the bucket
        // (explicit event wait rather than a fixed sleep; default `ack_coalesce` keeps the WAL
        // non-empty across rounds so a premature `sector_in_place` flip would persist).
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        loop {
            let uploaded_segs = world
                .objects()
                .await
                .into_iter()
                .filter(|(k, _)| {
                    matches!(layout::kind(k), layout::Kind::Segment { cell: of, .. } if of == cell)
                })
                .count();
            if uploaded_segs >= i as usize {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for segment {i} upload"
            );
            tokio::task::yield_now().await;
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        seqs.push(ext);
    }
    recorded(&open_cell, &uploader).await;

    let mut total_s3 = 0usize;
    let mut seen_keys = std::collections::BTreeSet::new();
    for ext in seqs {
        let loc = location(&open_cell, ext);
        if seen_keys.insert(loc.key.clone()) {
            let obj = world.object(&loc.key).await;
            let enc = extent_frame::Frame::of(&obj).unwrap().encryption;
            assert!(
                matches!(enc, extent_frame::Encryption::Encrypted { .. }),
                "healthy v21 upload must stay compressed Encrypted, got {enc:?} (len={}) at {}",
                obj.len(),
                loc.key
            );
            total_s3 += obj.len();
        }
    }
    assert!(
        total_s3 < (64 << 10),
        "4 x 256 KiB compressible segments must upload < 64 KiB total, got {total_s3}"
    );
    uploader.cut_short()();
}
