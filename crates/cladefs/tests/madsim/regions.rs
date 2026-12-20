// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Board 14521 (doc-23): cells across the buckets of cloud regions, under madsim, on the daemon's
//! own path. Each cloud region is a bucket of its own, with its own faults, its own KMS and its own
//! hosts, two each; every daemon boots as production boots one, naming its home bucket by its URL
//! (`CLADEFSD_BUCKET`), which it opens routed (`RoutedBucket`), the other regions' buckets found in
//! the registry of buckets and opened by it (`Registered`), each under the KMS its entry records,
//! which a host reaches as far as it trusts it (`extent_keys::kms::trust`). Nothing here hands a
//! daemon a bucket, a resolver or a KMS: the simulation serves the clouds
//! (`bucket_cell::clouds`), and the daemons reach them.
//!
//! What it checks is what `spec_models::buckets` models, on the code: a version forked
//! into another region's bucket is read from its cell's bucket until its mirror is marked, and
//! from its child's own after, its cell's bucket out of reach; mirrors raced, stopped by their
//! hosts' crashes and taken over, their versions dropped and their cells deleted under them; each
//! region's collector passing meanwhile; and, every cell deleted, nothing of any of it left.

use super::*;
use bucket_cell::faults::{Odds, Seeded, SeededBackend};
use bucket_cell::identity::{self, Details};
use bucket_cell::layout::{self, CellId, Kind, MirrorState};
use bucket_cell::object_bucket::Registered;
use bucket_cell::sweep::{Limits, Mode, Sweep, Swept};
use cladefs::cladefsd::control::proto::{DeleteCellRequest, DropVersionsRequest};
use futures::StreamExt as _;
use futures::stream::BoxStream;
use madsim::runtime::NodeHandle;
use object_store::path::Path as Location;
use object_store::{
    CopyOptions, GetOptions, GetResult, ListResult, MultipartUpload, ObjectMeta, ObjectStore,
    PutMultipartOptions, PutOptions, PutPayload, PutResult,
};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;

/// The hosts of each cloud region: hosts 1 and 2 are region 1's, 3 and 4 region 2's, and so on.
const HOSTS_EACH: u8 = 2;

/// The cloud region host `host` is of, by its home bucket's number.
fn region_of(host: u8) -> u16 {
    u16::from((host - 1) / HOSTS_EACH) + 1
}

/// The hosts of cloud region `region`.
fn hosts_of(region: u16) -> [u8; HOSTS_EACH as usize] {
    let first = (region as u8 - 1) * HOSTS_EACH + 1;
    [first, first + 1]
}

/// The URL of cloud region `region`'s bucket, as its hosts name it and the registry records it.
fn url_of(region: u16) -> String {
    format!("memory:///region{region}")
}

/// What was written to a region's bucket, or deleted from it, once it landed.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Landed {
    /// An object written: a mirror's marker's state, if it is one.
    Put(Option<MirrorState>),
    Deleted,
}

/// A cloud region's bucket as the cloud has it: its objects, and every write and deletion of them
/// that landed, in order, by their keys. It is under the region's faults, so that a request the
/// faults fail before it lands is none of its, and one they fail after it landed is.
#[derive(Debug)]
struct Journal {
    objects: Arc<dyn ObjectStore>,
    /// What every key of the bucket begins with in `objects`: its URL's path.
    prefix: String,
    /// The simulation's buckets' count of what landed, which orders it across them.
    order: Arc<std::sync::atomic::AtomicU64>,
    /// What landed: its place in that order, when by the simulation's clock, in milliseconds, its
    /// key, and what it was.
    landed: Arc<Mutex<Vec<(u64, u64, String, Landed)>>>,
}

impl Journal {
    fn new(region: u16, order: Arc<std::sync::atomic::AtomicU64>) -> Arc<Self> {
        Arc::new(Self {
            objects: Arc::new(object_store::memory::InMemory::new()),
            prefix: format!("region{region}/"),
            order,
            landed: Arc::default(),
        })
    }

    /// Notes that `landed` did, of the object at `key`.
    fn note(
        order: &std::sync::atomic::AtomicU64,
        all: &Mutex<Vec<(u64, u64, String, Landed)>>,
        key: String,
        landed: Landed,
    ) {
        let at = order.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap();
        all.lock().unwrap().push((at, now.as_millis() as u64, key, landed));
    }

    /// The key of the object at `location`.
    fn key(prefix: &str, location: &Location) -> String {
        let location = location.as_ref();
        location.strip_prefix(prefix).unwrap_or(location).to_owned()
    }

    /// What landed, in order, each with its place among what landed in any of the simulation's
    /// buckets, and when.
    fn landed(&self) -> Vec<(u64, u64, String, Landed)> {
        self.landed.lock().unwrap().clone()
    }
}

impl std::fmt::Display for Journal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Journal({})", self.prefix)
    }
}

#[async_trait::async_trait]
impl ObjectStore for Journal {
    async fn put_opts(
        &self,
        location: &Location,
        payload: PutPayload,
        opts: PutOptions,
    ) -> object_store::Result<PutResult> {
        let key = Self::key(&self.prefix, location);
        let marker = matches!(layout::kind(&key), Kind::Mirror { .. }).then(|| {
            let bytes: Vec<u8> = payload.iter().flat_map(|chunk| chunk.iter().copied()).collect();
            layout::Mirror::decode(&bytes).expect("a marker written decodes").state
        });
        let put = self.objects.put_opts(location, payload, opts).await?;
        Self::note(&self.order, &self.landed, key, Landed::Put(marker));
        Ok(put)
    }

    async fn put_multipart_opts(
        &self,
        location: &Location,
        opts: PutMultipartOptions,
    ) -> object_store::Result<Box<dyn MultipartUpload>> {
        self.objects.put_multipart_opts(location, opts).await
    }

    async fn get_opts(
        &self,
        location: &Location,
        options: GetOptions,
    ) -> object_store::Result<GetResult> {
        self.objects.get_opts(location, options).await
    }

    fn delete_stream(
        &self,
        locations: BoxStream<'static, object_store::Result<Location>>,
    ) -> BoxStream<'static, object_store::Result<Location>> {
        let (order, landed, prefix) =
            (self.order.clone(), self.landed.clone(), self.prefix.clone());
        let deleted = self.objects.delete_stream(locations).inspect(move |deleted| {
            if let Ok(location) = deleted {
                Self::note(&order, &landed, Self::key(&prefix, location), Landed::Deleted);
            }
        });
        deleted.boxed()
    }

    fn list(
        &self,
        prefix: Option<&Location>,
    ) -> BoxStream<'static, object_store::Result<ObjectMeta>> {
        self.objects.list(prefix)
    }

    async fn list_with_delimiter(
        &self,
        prefix: Option<&Location>,
    ) -> object_store::Result<ListResult> {
        self.objects.list_with_delimiter(prefix).await
    }

    async fn copy_opts(
        &self,
        from: &Location,
        to: &Location,
        options: CopyOptions,
    ) -> object_store::Result<()> {
        self.objects.copy_opts(from, to, options).await
    }
}

/// A cloud region of the simulation.
struct Region {
    number: u16,
    /// Its bucket, as the cloud has it.
    journal: Arc<Journal>,
    /// Its bucket's faults, its own: how its requests are delayed and failed, and whether the
    /// whole of it is out of reach.
    faults: Arc<Seeded>,
    /// Its bucket as the checks read it: at once, whatever its faults ([`Own`]).
    seen: Arc<ObjectBucket>,
}

impl Region {
    /// Its whole bucket out of reach, every request of it failing, until [`Region::mend`].
    fn cut(&self) {
        let out_for = Duration::from_secs(24 * 3600);
        self.faults.set(Odds { out_of_reach: 1.0, out_for, ..Odds::NONE });
    }

    /// Its bucket in reach again, its requests as `odds` says.
    fn mend(&self, odds: Odds) {
        // None first, which ends a stretch out of reach under way.
        self.faults.set(Odds::NONE);
        self.faults.set(odds);
    }
}

/// How the regions' buckets fare while a case runs, each by its own seed: as the one bucket of the
/// other profiles does ([`world`]).
const FAULTY: Odds = Odds {
    fail_before: 0.05,
    fail_after: 0.05,
    out_of_reach: 0.01,
    out_for: Duration::from_millis(500),
};

/// Every region's own cells, as one bucket, as the checks that go over them all read them
/// (`bucket_cell::testing`'s `uncollected` and `uncollected_copies_of_daemons`): each read at once
/// and whole, whatever its bucket's faults; a request goes to the bucket its key's cell is of, and
/// a listing of no cell's prefix lists each region's bucket's own objects, a hold kept there for
/// another's mirror among them, not the copies it keeps of other regions' cells.
struct Own(Vec<Arc<ObjectBucket>>);

impl Own {
    fn of(&self, key: &str) -> &ObjectBucket {
        let number = layout::routed_to(key).unwrap_or(identity::ROOT);
        &self.0[usize::from(number) - 1]
    }
}

impl bucket_cell::Bucket for Own {
    async fn get(
        &self,
        key: &str,
    ) -> Result<bucket_cell::bucket::Object, bucket_cell::bucket::Error> {
        self.of(key).get(key).await
    }

    async fn get_range(
        &self,
        key: &str,
        range: bucket_cell::bucket::ByteRange,
    ) -> Result<Vec<u8>, bucket_cell::bucket::Error> {
        self.of(key).get_range(key, range).await
    }

    async fn head(
        &self,
        key: &str,
    ) -> Result<bucket_cell::bucket::Meta, bucket_cell::bucket::Error> {
        self.of(key).head(key).await
    }

    async fn list(
        &self,
        prefix: &str,
    ) -> Result<Vec<bucket_cell::bucket::Meta>, bucket_cell::bucket::Error> {
        if layout::routed_to(prefix).is_some() {
            return self.of(prefix).list(prefix).await;
        }
        let mut listed = Vec::new();
        for (number, bucket) in (1u16..).zip(&self.0) {
            let own = bucket.list(prefix).await?;
            let own = own
                .into_iter()
                .filter(|meta| layout::routed_to(&meta.key).is_none_or(|of| of == number));
            listed.extend(own);
        }
        Ok(listed)
    }

    async fn list_delimited(
        &self,
        prefix: &str,
        page: bucket_cell::bucket::Page<'_>,
    ) -> Result<bucket_cell::bucket::Listing, bucket_cell::bucket::Error> {
        self.of(prefix).list_delimited(prefix, page).await
    }

    async fn put(
        &self,
        key: &str,
        _: bucket_cell::Bytes,
        _: bucket_cell::bucket::PutMode,
    ) -> Result<bucket_cell::bucket::Version, bucket_cell::bucket::Error> {
        panic!("a check writing {key}")
    }

    async fn delete(&self, key: &str) -> Result<(), bucket_cell::bucket::Error> {
        panic!("a check deleting {key}")
    }

    fn now(&self) -> u64 {
        self.0[0].now()
    }

    fn stopping(&self) -> impl std::future::Future<Output = ()> + Send {
        self.0[0].stopping()
    }

    fn ratchet(&self) -> &bucket_cell::gates::Ratchet {
        self.0[0].ratchet()
    }
}

/// Host-disk scratch directory for a simulation's `LocalKms` trees (board 14617).
///
/// Must not use `tempfile::tempdir()`: `tempfile` seeds `fastrand` from `Instant::now()` (which
/// madsim pins to `0ns` on every run) and `thread::current().id()` (identical across concurrent
/// `--exact` subprocesses), so >= 4 parallel madsim processes collide on the first 3 names and
/// trigger `tempfile`'s `getrandom::u64()` re-seed — which madsim interposes onto `GlobalRng`,
/// breaking `MADSIM_TEST_CHECK_DETERMINISM=1` at `0ns` / `79ns` / `99ns`.
///
/// Instead, allocate the lowest unused in-process slot under `std::env::temp_dir()` keyed by
/// `std::process::id()` via atomic `mkdir` alone (never calling `getrandom` or `fastrand`).
/// Sequential `check_determinism` runs drop slot 0 before run 2 starts, reusing the exact same
/// directory path byte-for-byte, while parallel `--test-threads` runs take distinct slots.
struct KmsDirs {
    path: PathBuf,
    slot: usize,
}

impl KmsDirs {
    fn active() -> &'static Mutex<BTreeSet<usize>> {
        // Process-wide registry of live host-disk KMS scratch slots across simulations in this
        // process (outside the simulation).
        static ACTIVE: std::sync::OnceLock<Mutex<BTreeSet<usize>>> = std::sync::OnceLock::new();
        ACTIVE.get_or_init(Default::default)
    }

    fn create() -> Self {
        let slot = {
            let mut active = Self::active().lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            let slot = (0usize..).find(|slot| !active.contains(slot)).unwrap();
            active.insert(slot);
            slot
        };
        let pid = std::process::id();
        let base = std::env::temp_dir();
        let mut builder = std::fs::DirBuilder::new();
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        for attempt in 0u64.. {
            let path = base.join(format!("cladefs-madsim-kms-{pid}-{slot}-{attempt}"));
            match builder.create(&path) {
                Ok(()) => return Self { path, slot },
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(err) => {
                    Self::active()
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner())
                        .remove(&slot);
                    panic!("creating KMS directory {}: {err}", path.display());
                }
            }
        }
        unreachable!()
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for KmsDirs {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
        Self::active().lock().unwrap_or_else(|poisoned| poisoned.into_inner()).remove(&self.slot);
    }
}

/// Cloud regions, their buckets, KMSes and hosts.
struct Regions {
    regions: Vec<Region>,
    /// Hosts 1 on, [`HOSTS_EACH`] of each region.
    nodes: Vec<NodeHandle>,
    /// The regions' KMSes' directories, on the real host's disk: a KMS is no host's, and outlives
    /// every host's crash.
    _kmses: KmsDirs,
}

/// What a region's hosts trust of the KMSes the registry of buckets records: whether each allows
/// a recorded `local://` one (`CLADEFSD_KMS_LOCAL`), by its place in the region.
#[derive(Clone, Copy)]
struct Kms {
    local: [bool; HOSTS_EACH as usize],
}

impl Kms {
    /// A region whose hosts trust the other regions' `local://` KMSes, as the simulation's are.
    const fn trusting() -> Self {
        Self { local: [true; HOSTS_EACH as usize] }
    }
}

/// A region's bucket as a build before `metadata.json` left it, and its hosts (board 17383).
#[derive(Clone)]
struct Older {
    /// Its `formats` (format gates v1): these gates, or none, a pre-ratchet bucket's.
    gates: Option<formats::Gates>,
    /// Optional explicit `metadata.json` bytes written instead of `formats` v1.
    metadata: Option<Vec<u8>>,
    /// What its hosts keep.
    kept: Kept,
    /// Whether its hosts are configured with the next region's KMS, not the one its registry entry
    /// records: hosts of another cluster pointed at its bucket by mistake, which refuse to boot.
    foreign_kms: bool,
}

impl Regions {
    /// Regions 1 to `kmses`' count, their buckets formatted and added to region 1's, the root's,
    /// as an operator does (`cladefsctl format-bucket`, `add-bucket`), each recording its URL and
    /// its KMS; each KMS holding tenant 0's KEK; their hosts booted, their buckets' requests going
    /// as `odds` says from then on.
    async fn boot(kmses: Vec<Kms>, odds: Odds) -> Self {
        Self::boot_older(kmses, odds, |_| None).await
    }

    /// [`Regions::boot`], each region's bucket and hosts as `older` says by its number, if it says:
    /// its `formats` rewritten once it was formatted and added, before its hosts boot.
    async fn boot_older(kmses: Vec<Kms>, odds: Odds, older: impl Fn(u16) -> Option<Older>) -> Self {
        // Once a process: a determinism check runs the test twice in it.
        let _ = cladefs::cladefsd::logging::to_stderr();
        bucket_cell::buggify::enable(madsim::runtime::Handle::current().seed());
        let kms_dirs = KmsDirs::create();
        let count = kmses.len() as u16;
        let order = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let journals: Vec<Arc<Journal>> =
            (1..=count).map(|region| Journal::new(region, order.clone())).collect();
        let seen: Vec<Arc<ObjectBucket>> = (1..=count)
            .zip(&journals)
            .map(|(region, journal)| {
                Arc::new(ObjectBucket::new(journal.clone(), &format!("region{region}")))
            })
            .collect();
        let mut regions = Vec::new();
        let mut own_kms = Vec::new();
        for ((region, journal), seen) in (1..=count).zip(&journals).zip(&seen) {
            // Its requests let go one at a time, the one its seed picks of those waiting, as the
            // one bucket of the other worlds lets its own ([`world`]).
            let faults = Arc::new(Seeded::new(journal.clone(), madsim::rand::random(), Odds::NONE));
            madsim::task::spawn(faults.clone().schedule(SCHEDULED_EVERY));
            bucket_cell::clouds::serve(&url_of(region), Arc::new(SeededBackend(faults.clone())));
            let dir = kms_dirs.path().join(format!("region{region}"));
            extent_keys::kms::LocalKms::open(&dir).unwrap().create(0).unwrap();
            own_kms.push(format!("local://{}", dir.display()));
            let (journal, seen) = (journal.clone(), seen.clone());
            regions.push(Region { number: region, journal, faults, seen });
        }
        // The operator's: each bucket reached by its URL, as its hosts will reach it.
        let details = |region: u16| Details {
            provider: Some("memory".to_owned()),
            region: Some(format!("region-{region}")),
            url: Some(url_of(region)),
            kms: Some(own_kms[usize::from(region) - 1].clone()),
            ..Details::default()
        };
        let opened: Vec<ObjectBucket> =
            (1..=count).map(|region| ObjectBucket::from_url(&url_of(region)).unwrap()).collect();
        identity::format(&opened[0], &details(1)).await.unwrap();
        let mut registry = identity::registry(&opened[0]).await.unwrap().unwrap();
        for region in 2..=count {
            let new = &opened[usize::from(region) - 1];
            let (added, with) =
                identity::add(&opened[0], &details(1), new, details(region)).await.unwrap();
            assert_eq!(added.number, region);
            registry = with;
        }
        for entry in &registry.buckets {
            let bucket = &opened[usize::from(entry.number) - 1];
            identity::spread_to(&registry, entry, bucket).await.unwrap();
        }
        for (region, bucket) in (1..=count).zip(&opened) {
            let Some(Older { gates, metadata, .. }) = older(region) else { continue };
            bucket_cell::Bucket::delete(bucket, layout::METADATA).await.unwrap();
            bucket_cell::Bucket::delete(bucket, layout::FORMATS).await.unwrap();
            if let Some(bytes) = metadata {
                let made = bucket_cell::bucket::create(bucket, layout::METADATA, bytes);
                assert!(matches!(made.await.unwrap(), bucket_cell::bucket::Created::Created(_)));
            } else if let Some(gates) = gates {
                let made =
                    bucket_cell::bucket::create(bucket, layout::FORMATS, crate::formats_v1(gates));
                assert!(matches!(made.await.unwrap(), bucket_cell::bucket::Created::Created(_)));
            }
        }
        for region in &regions {
            region.faults.set(odds);
        }
        let hosts = count as u8 * HOSTS_EACH;
        // Every host told every host, of its region or not: a host's peers are its region's
        // alone, whatever its list says (TASK-633.4).
        let peers: Vec<String> = (1..=hosts).map(|host| peer(host).to_string()).collect();
        let nodes = (1..=hosts)
            .map(|host| {
                let region = region_of(host);
                let (kept, foreign) = older(region)
                    .map_or((Kept::NONE, false), |older| (older.kept, older.foreign_kms));
                let kms = &kmses[usize::from(region) - 1];
                let kms_of = if foreign { region % count + 1 } else { region };
                let root = Path::new(ROOTS).join(format!("host{host}"));
                let home = Home::At {
                    url: url_of(region),
                    kms_url: Some(own_kms[usize::from(kms_of) - 1].clone()),
                    allow_local: kms.local[usize::from((host - 1) % HOSTS_EACH)],
                    peer_address: Some(peer(host).to_string()),
                    peers: peers.clone(),
                    part_cache: true,
                };
                node_local::build_node(
                    |b| b.name(format!("host{host}")).ip(control(host).ip()),
                    move || {
                        let (root, home) = (root.clone(), home.clone());
                        async move { boot(host, &root, home, kept).await }
                    },
                )
            })
            .collect();
        Self { regions, nodes, _kmses: kms_dirs }
    }

    fn region(&self, number: u16) -> &Region {
        &self.regions[usize::from(number) - 1]
    }

    /// Each region's bucket as the checks see it, by its number less one.
    fn seen_each(&self) -> Vec<Arc<ObjectBucket>> {
        self.regions.iter().map(|region| region.seen.clone()).collect()
    }

    /// Host `host`'s node, as it is now: one started again is a node anew.
    fn node(&self, host: u8) -> NodeHandle {
        let id = self.nodes[usize::from(host) - 1].id();
        madsim::runtime::Handle::current().get_node(id).unwrap()
    }

    /// Every region's bucket, as the checks see it.
    fn seen(&self) -> Vec<Arc<ObjectBucket>> {
        self.regions.iter().map(|region| region.seen.clone()).collect()
    }

    /// `cell`'s head, as its region's bucket has it.
    async fn head(&self, cell: CellId) -> Option<layout::Head> {
        let region = layout::routed_to(&cell.prefix()).expect("a cell of a region's bucket");
        bucket_cell::head::get(&*self.region(region).seen, cell).await.unwrap()
    }

    /// Whether `origin`'s version is marked mirrored in region `number`'s bucket.
    async fn marked(&self, number: u16, origin: layout::Origin) -> bool {
        let marker = layout::mirror(origin.parent, origin.at);
        let found = bucket_cell::bucket::get(&*self.region(number).seen, &marker).await.unwrap();
        found.is_some_and(|object| layout::Mirror::decode(&object.bytes).unwrap().is_marked())
    }

    /// Whether any mirror run still holds a pin for `origin`'s version in region `number`'s
    /// bucket.
    async fn pinned(&self, number: u16, origin: layout::Origin) -> bool {
        let prefix = layout::origin(origin.parent, origin.at);
        let listed = bucket_cell::bucket::list(&*self.region(number).seen, &prefix).await.unwrap();
        listed.iter().any(|meta| matches!(layout::kind(&meta.key), Kind::Pin { .. }))
    }

    /// The keys region `number`'s bucket holds of mirrors: copies of other regions' cells'
    /// objects, markers and pins; and holds, in whichever bucket.
    async fn of_mirrors(&self, number: u16) -> Vec<String> {
        let listed = bucket_cell::bucket::list(&*self.region(number).seen, "").await.unwrap();
        let of_mirror = |key: &String| {
            layout::routed_to(key).is_some_and(|of| of != number)
                || matches!(layout::kind(key), Kind::Hold { .. } | Kind::Pin { .. })
                || matches!(layout::kind(key), Kind::Mirror { .. })
        };
        listed.into_iter().map(|meta| meta.key).filter(of_mirror).collect()
    }

    /// What every region's bucket keeps that it should not, its collectors done, and what it keeps
    /// short (`bucket_cell::testing`'s checks, the other simulator's): of its own cells', and of
    /// its copies of other regions', their markers never without their holds, nor their copies
    /// short, nor leaving a live child referring in its version's cell's bucket alone.
    async fn uncollected(&self) -> Vec<String> {
        let own = Own(self.seen());
        let mut left = bucket_cell::testing::uncollected(&own).await;
        for region in &self.regions {
            let copies = bucket_cell::testing::uncollected_copies_of_daemons(
                &own,
                &*region.seen,
                region.number,
            );
            left.extend(copies.await);
        }
        left
    }
}

/// The value of the daemon's metric `series`, a name and its labels as `/metrics` says them, in
/// `metrics`: 0 if it says none.
fn metric(metrics: &str, series: &str) -> u64 {
    let found = metrics.lines().find_map(|line| line.strip_prefix(series)?.strip_prefix(' '));
    found.map_or(0, |value| value.trim().parse().expect("a metric's value is a count"))
}

/// This host's daemon's metrics, once it serves.
async fn metrics() -> String {
    loop {
        if let Some(daemon) = current_daemon().filter(|daemon| daemon.serving()) {
            return daemon.metrics();
        }
        madsim::time::sleep(Duration::from_millis(100)).await;
    }
}

/// How many blocks a parent's first version holds, each committed uploaded on its own, so that
/// each is in an object of its own: those of the first half are read as a case goes, lazily; the
/// rest not until a check reads them, so that it reads them from a bucket.
const BLOCKS: u64 = 8;

/// How many blocks more a parent's second version holds, which shares the first's objects.
const MORE: u64 = 2;

/// A parent: a cell of one region, versions of which hosts of other regions fork.
#[derive(Clone, Copy, Debug)]
struct Parent {
    cell: u64,
    /// The host it was made on, which holds it.
    host: u8,
}

impl Parent {
    fn id(&self) -> CellId {
        CellId { tenant: 0, id: self.cell }
    }
}

/// Makes a version of a cell on this host: `count` blocks of `round`'s more written to `cell`, a
/// new cell if none, each committed uploaded, then the version made, and uploaded. The cell, the
/// version, and the blocks written, by their extents' sequences; none if a write or a commit of it
/// failed.
async fn cut_version(cell: Option<u64>, round: u64, count: u64) -> Option<(u64, u64, Blocks)> {
    let guest = guest().await;
    let cell = match cell {
        Some(cell) => guest.open_cell(CellId { tenant: 0, id: cell }).await.ok()?,
        None => guest.open_new(0, 64 << 20).await.ok()?,
    };
    let first = guest.next_sequence().await.ok()?;
    let mut blocks = Blocks::new();
    for sequence in first..first + count {
        let block = block_of(2000 + round, sequence);
        guest.write(cladefs::ExtentId { cell, sequence }, 0, &block).await.ok()?;
        guest.commit(cladefs::Commit::Uploaded).await.ok()?;
        blocks.insert(sequence, block);
    }
    let version = guest.make_version().await.ok()?;
    // Uploaded, which has the head name it, as a fork of it reads.
    guest.commit(cladefs::Commit::Uploaded).await.ok()?;
    guest.close();
    Some((cell, version, blocks))
}

/// A child: a fork of a parent's version, a cell of the forking host's region.
#[derive(Clone, Debug)]
struct Child {
    cell: u64,
    /// The host that holds it: the one that forked it, until another takes it.
    host: u8,
    of: Parent,
    /// The version it was forked from, as its head names it.
    origin: layout::Origin,
    /// The blocks it inherits: its parent's as of its version.
    inherits: Blocks,
    /// Its own blocks told uploaded.
    told: Blocks,
}

impl Child {
    fn id(&self) -> CellId {
        CellId { tenant: 0, id: self.cell }
    }

    /// The sequences of the blocks it inherits that are read as a case goes: its parent's first
    /// version's first half.
    fn lazily(&self) -> Vec<u64> {
        self.inherits.keys().copied().take(BLOCKS as usize / 2).collect()
    }

    /// Those no host reads until a check does: the rest.
    fn unread(&self) -> Vec<u64> {
        self.inherits.keys().copied().skip(BLOCKS as usize / 2).collect()
    }
}

/// The control API of host `host`'s daemon, asked once: unreached, as a host killed is, is a call
/// failed.
async fn reach(
    host: u8,
) -> Result<
    cladefs::cladefsd::control::proto::cladefsd_client::CladefsdClient<tonic::transport::Channel>,
    tonic::Status,
> {
    let connecting = cladefs::cladefsd::control::connect(control(host)).await;
    connecting.map_err(|err| tonic::Status::unavailable(format!("{err:?}")))
}

/// Calls `call` on host `host`'s control API, again while the buckets, a peer or the host itself
/// fail it, `tries` times at most, half a second apart: what it answered, or none if it never did,
/// as a call needing a bucket out of reach, or a host killed, has it.
async fn asked<T, F>(
    host: u8,
    tries: u32,
    call: impl Fn() -> F,
) -> Option<Result<T, cladefs::Errno>>
where
    F: std::future::Future<Output = Result<T, tonic::Status>>,
{
    for _ in 0..tries {
        match call().await {
            Ok(done) => return Some(Ok(done)),
            Err(status) => match cladefs::cladefsd::control::errno(&status) {
                Some(errno) if !matches!(errno, cladefs::Errno::ENOTCONN | cladefs::Errno::EIO) => {
                    return Some(Err(errno));
                }
                errno => log::info!("host {host}: {errno:?} {}", status.message()),
            },
        }
        madsim::time::sleep(Duration::from_millis(500)).await;
    }
    None
}

/// Forks `version` of `parent` on host `host`, as the VM manager does, within a minute: the child's
/// cell, or none if it was refused, as a fork of a version dropped is, or never made, as one whose
/// version's cell's bucket is out of reach, or whose host was killed, is. Fails if it was refused
/// otherwise: as by a KMS (`EACCES`), say, where every host trusts every region's and a bucket
/// failing a request refuses nothing (board 14562). The child synced once told made, as a VM
/// manager does that wants it in the bucket: a fork is made on its host, its protocol, its head's
/// making among it, after ForkCell answers (doc-33, board 16305), and one whose host dies first, or
/// whose version goes first, is lost or given up, never made (board 16370).
async fn fork_on(
    (host, node): (u8, madsim::task::NodeId),
    seen: Vec<Arc<ObjectBucket>>,
    parent: u64,
    version: u64,
) -> Result<Option<u64>, String> {
    let before = crate::daemon_now(node);
    let forking = || async move {
        let request = ForkCellRequest { version, cell: parent, ..ForkCellRequest::default() };
        reach(host).await?.fork_cell(request).await
    };
    let forked = asked(host, 120, forking).await;
    if let Some(Ok(forked)) = &forked {
        let child = forked.get_ref().cell;
        // Its host gone (unreachable throughout), or the fork lost with it (`ENOENT`), or given
        // up, its version gone first (`EROFS`): never made. Any other answer, a host answering
        // `EIO` throughout among them, is a finding (hotbed review 710 #4411).
        let mut last = None;
        let mut synced = false;
        for _ in 0..120 {
            let syncing = async move {
                reach(host).await?.sync_cell(SyncCellRequest { tenant: 0, cell: child }).await
            };
            match syncing.await.map_err(|status| cladefs::cladefsd::control::errno(&status)) {
                Ok(_) => {
                    synced = true;
                    break;
                }
                // Given up: the fork's own check found its version gone.
                Err(Some(cladefs::Errno::EROFS)) => break,
                // No head of it: lost with its host started again since, or given up before its
                // head was created, its version gone; else a finding (hotbed review 712 #4414).
                Err(Some(cladefs::Errno::ENOENT)) => {
                    if crate::started_again_since(node, &before)
                        || !named(&seen, parent, version).await?
                    {
                        break;
                    }
                    return Err(format!(
                        "host {host}: the fork {child} of {parent}'s version {version}, told \
                         made: no head of it, its host living, its version named"
                    ));
                }
                Err(errno @ (None | Some(cladefs::Errno::ENOTCONN | cladefs::Errno::EIO))) => {
                    last = errno;
                    madsim::time::sleep(Duration::from_millis(500)).await;
                }
                Err(errno) => {
                    return Err(format!(
                        "host {host}: the fork {child} of {parent}'s version {version}, told \
                         made: synced not, {errno:?}, nothing refusing it so"
                    ));
                }
            }
        }
        if !synced {
            // A host answering throughout (EIO: a fork whose making failed answers so while its
            // child is open): given up if its head is ended, lost if none is and its host started
            // again since; a finding otherwise.
            if last == Some(cladefs::Errno::EIO) {
                let id = CellId { tenant: 0, id: child };
                let region = layout::routed_to(&id.prefix()).expect("a cell of a region's bucket");
                let head = bucket_cell::head::get(&*seen[usize::from(region) - 1], id).await;
                let head = head.map_err(|err| format!("the fork {child}'s head: {err}"))?;
                // Ended: given up. Made and live: a finding. Being made still (its protocol never
                // done: its giving up, or the collector, ends it) or none: as no head.
                let excused = match &head {
                    Some(head) if head.deleted() => true,
                    Some(head) if head.forking().is_none() => false,
                    _ => {
                        crate::started_again_since(node, &before)
                            || !named(&seen, parent, version).await?
                    }
                };
                if !excused {
                    return Err(format!(
                        "host {host}: the fork {child} of {parent}'s version {version}, told \
                         made: its syncs answered EIO throughout, its head {head:?}"
                    ));
                }
            }
            log::info!("host {host}: the fork {child}, told made, lost or given up: {last:?}");
            return Ok(None);
        }
    }
    match forked {
        Some(Ok(forked)) => Ok(Some(forked.into_inner().cell)),
        // Its version dropped, or its cell deleted.
        Some(Err(cladefs::Errno::ENOENT)) => Ok(None),
        Some(Err(errno)) => Err(format!(
            "host {host}: forking {parent}'s version {version}: {errno:?}, nothing refusing it so"
        )),
        None => Ok(None),
    }
}

/// Whether `parent`'s head, as `seen` (each region's bucket, by its number less one) has it, names
/// `version`, the cell live.
async fn named(seen: &[Arc<ObjectBucket>], parent: u64, version: u64) -> Result<bool, String> {
    let id = CellId { tenant: 0, id: parent };
    let region = layout::routed_to(&id.prefix()).expect("a cell of a region's bucket");
    let head = bucket_cell::head::get(&*seen[usize::from(region) - 1], id).await;
    let head = head.map_err(|err| format!("{parent}'s head: {err}"))?;
    Ok(head.is_some_and(|head| !head.deleted() && head.version(version).is_some()))
}

/// Deletes `cell` on host `host`, as the VM manager does, retrying transient `ENOTCONN`, `EIO`,
/// and `EBUSY` (e.g. right after a fire-and-forget `Guest::close` before the daemon's connection
/// loop polls EOF and marks the writer going, board 16728).
async fn delete_on_result(host: u8, cell: u64) -> Option<Result<(), cladefs::Errno>> {
    for _ in 0..60 {
        let deleted = async move {
            reach(host).await?.delete_cell(DeleteCellRequest { tenant: 0, cell }).await
        }
        .await;
        match deleted {
            Ok(_) => {
                log::info!("host {host}: deleting {cell}: Some(true)");
                return Some(Ok(()));
            }
            Err(status) => match cladefs::cladefsd::control::errno(&status) {
                Some(errno)
                    if !matches!(
                        errno,
                        cladefs::Errno::ENOTCONN | cladefs::Errno::EIO | cladefs::Errno::EBUSY
                    ) =>
                {
                    log::info!("host {host}: deleting {cell}: Some(Err({errno:?}))");
                    return Some(Err(errno));
                }
                errno => log::info!("host {host}: deleting {cell}: {errno:?} {}", status.message()),
            },
        }
        madsim::time::sleep(Duration::from_millis(500)).await;
    }
    log::info!("host {host}: deleting {cell}: None");
    None
}

/// Deletes `cell` on host `host`, as the VM manager does: whether it was told deleted.
async fn delete_on(host: u8, cell: u64) -> bool {
    matches!(delete_on_result(host, cell).await, Some(Ok(())))
}

/// Drops `version` of `cell` on host `host`, and has the cell's head say so: whether both were
/// told done.
async fn drop_on(host: u8, cell: u64, version: u64) -> bool {
    let dropping = || async move {
        let request = DropVersionsRequest { versions: vec![version], tenant: 0, cell };
        reach(host).await?.drop_versions(request).await
    };
    let syncing =
        || async move { reach(host).await?.sync_cell(SyncCellRequest { tenant: 0, cell }).await };
    let dropped = matches!(asked(host, 60, dropping).await, Some(Ok(_)))
        && matches!(asked(host, 60, syncing).await, Some(Ok(_)));
    log::info!("host {host}: dropping {cell}'s version {version}: {dropped}");
    dropped
}

/// What a guest of this host's read of `child`: each of `sequences`' extents of the cell `of`, its
/// first block, or the errno. None if the child opened not.
async fn read_blocks(
    child: u64,
    of: u64,
    sequences: Vec<u64>,
) -> Option<Vec<(u64, Result<Vec<u8>, cladefs::Errno>)>> {
    let guest = guest().await;
    if let Err(errno) = guest.open_cell(CellId { tenant: 0, id: child }).await {
        log::info!("opening {child}: {errno:?}");
        return None;
    }
    let mut read = Vec::new();
    for sequence in sequences {
        let extent = cladefs::ExtentId { cell: of, sequence };
        read.push((sequence, guest.read(extent, 0, 4096).await));
    }
    guest.close();
    Some(read)
}

/// The blocks of `read` that are not `wanted`'s: read otherwise, or, if `failing`, not at all.
/// While the buckets fail, a read's failure is none of a block's loss; one read is as written
/// always.
fn misread(
    read: &[(u64, Result<Vec<u8>, cladefs::Errno>)],
    wanted: &Blocks,
    failing: bool,
) -> Vec<u64> {
    let wrong = |(sequence, block): &&(u64, Result<Vec<u8>, cladefs::Errno>)| match block {
        Ok(block) => wanted.get(sequence) != Some(block),
        Err(_) => !failing,
    };
    read.iter().filter(wrong).map(|(sequence, _)| *sequence).collect()
}

/// Writes a block of `round`'s to the child `child` on this host and commits it uploaded: its
/// sequence and the block, once told uploaded.
async fn write_own(child: u64, round: u64) -> Option<(u64, Vec<u8>)> {
    let guest = guest().await;
    let cell = guest.open_cell(CellId { tenant: 0, id: child }).await.ok()?;
    let sequence = guest.next_sequence().await.ok()?;
    let block = block_of(3000 + round, sequence);
    guest.write(cladefs::ExtentId { cell, sequence }, 0, &block).await.ok()?;
    guest.commit(cladefs::Commit::Uploaded).await.ok()?;
    guest.close();
    Some((sequence, block))
}

/// What `work` gave on `node`, or none if its host was killed under it.
async fn on<T: Send + 'static>(
    node: NodeHandle,
    work: impl std::future::Future<Output = T> + Send + 'static,
) -> Option<T> {
    match node.spawn(work).await {
        Ok(done) => Some(done),
        Err(ended) if ended.is_cancelled() => None,
        Err(ended) => panic!("{:?}: {ended}", node.id()),
    }
}

/// A region's collector's node, which sweeps the region's bucket as `cladefs-gc` does.
fn collector_of(region: u16) -> NodeHandle {
    let handle = madsim::runtime::Handle::current();
    let ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 110 + region as u8));
    handle.create_node().name(format!("collector{region}")).ip(ip).build()
}

/// A sweep of `cladefs-gc`'s over region `region`'s bucket, on this node: the bucket opened by its
/// URL, routed, the other regions' found in the registry; every cell of it passed over, and the
/// copies it keeps of other regions' cells' versions.
async fn sweep(region: u16) -> Swept {
    let resolve = Arc::new(Registered::from_env());
    let bucket = Arc::new(resolve.open_url(&url_of(region)).unwrap().routed(resolve.clone()));
    let sweep = Sweep { mode: Mode::Delete, at_once: 4, lease: 60_000, slowest: 0, spawned: true };
    let limits = Limits { refused_in_a_row: Some(8), ..Limits::default() };
    let own = bucket.own();
    let mut swept = sweep.run_limited(&bucket, Some(&own), None, &limits, |_| {}).await;
    // As `cladefs-gc` does after a sweep that did all it was to: the probes' objects left behind.
    if swept.complete() {
        match bucket_cell::bucket::reap_probes(&*own).await {
            Ok(reaped) => swept.report.deleted += reaped,
            Err(refused) => {
                log::info!("collector {region}: the probes' objects left behind: {refused}");
                swept.failed += 1;
            }
        }
    }
    if swept.report.deleted + swept.report.retired + swept.failed > 0 {
        log::info!("collector {region}: {:?}, failed {}", swept.report, swept.failed);
    }
    swept
}

/// Sweeps every region's bucket, one after another, until two rounds in a row delete and retire
/// nothing, each sweep complete: fails if eight rounds still do something.
async fn sweep_until_quiet(collectors: &[NodeHandle]) -> Result<(), String> {
    let mut quiet = 0;
    for _ in 0..8 {
        let mut did = 0;
        for (region, collector) in (1u16..).zip(collectors) {
            let swept = collector.spawn(sweep(region)).await.unwrap();
            if !swept.complete() {
                return Err(format!("region {region}'s sweep, the buckets whole: {swept:?}"));
            }
            did += swept.report.deleted + swept.report.retired;
        }
        quiet = if did == 0 { quiet + 1 } else { 0 };
        if quiet == 2 {
            return Ok(());
        }
    }
    Err("8 rounds of the regions' collectors alone, which kept doing something".to_owned())
}

/// What a run of a case reached, by what it is called, counted: so that a set of seeds that never
/// reaches one of them fails, rather than passing having checked nothing of it.
type Reached = BTreeMap<&'static str, usize>;

/// What a set of seeds of [`mirrored`] must reach ([`Reached`]).
const OUTCOMES: [&str; 11] = [
    // A child read a block it inherits with no marker of its version in its bucket, before the
    // read and after: from its version's cell's bucket, which its reads go to until then.
    "read before its marker",
    // A child, taken by a host that never had it, read blocks no host read before and committed,
    // its version's cell's bucket out of reach: from its own bucket.
    "read from its own bucket",
    // A version's mirror marked.
    "marked",
    // Two versions of one cell, sharing objects, marked in one bucket.
    "marked, sharing objects",
    // Two runs of one version's mirror into one bucket under way at once.
    "raced",
    // A host killed at a step of its mirror, or of its fork's leaving its version's cell's bucket.
    "crashed at a step",
    // A host stopped at such a step for longer than a pin stands, then going on.
    "stalled past its lease",
    // A marker's slot taken over by another run, its owner's pin stale.
    "taken over",
    // A version pinned for its mirror, and never marked: dropped, or its cell deleted, under it.
    "given up",
    // A copy collected, its cell and its children gone, before the end.
    "collected",
    // Nothing of any mirror left, every cell deleted.
    "torn down",
];

/// What the journals of `world`'s buckets say of mirrors, added to `reached`: markers marked,
/// runs racing, slots taken over, mirrors of `unnamed`'s cells given up, copies collected.
fn journalled(world: &Regions, unnamed: &BTreeSet<CellId>, reached: &mut Reached) {
    let mut count = |outcome: &'static str, by: usize| *reached.entry(outcome).or_default() += by;
    for region in &world.regions {
        // Of each version mirrored here: its runs' pins standing, each with when it was last
        // written, and whether it was marked.
        let mut pins: BTreeMap<(CellId, u64), BTreeMap<String, u64>> = BTreeMap::new();
        let mut owners: BTreeMap<(CellId, u64), u64> = BTreeMap::new();
        let (mut pinned, mut marked) = (BTreeSet::new(), BTreeSet::new());
        let mut collected = BTreeSet::new();
        for (_, now, key, landed) in region.journal.landed() {
            match (layout::kind(&key), landed) {
                (Kind::Pin { parent, at }, Landed::Put(_)) => {
                    pinned.insert((parent, at));
                    let standing = pins.entry((parent, at)).or_default();
                    // Another run's pin standing, and not stale: its run under way, as a pin
                    // written again, refreshed, or one a dead host left is not.
                    let fresh = |written: &u64| now < written + bucket_cell::mirror::PIN_STALE;
                    let racing =
                        standing.iter().any(|(other, written)| *other != key && fresh(written));
                    if standing.insert(key, now).is_none() && racing {
                        count("raced", 1);
                    }
                }
                (Kind::Pin { parent, at }, Landed::Deleted) => {
                    pins.entry((parent, at)).or_default().remove(&key);
                }
                (Kind::Mirror { cell, at }, Landed::Put(Some(MirrorState::Copying { owner }))) => {
                    if owners.insert((cell, at), owner).is_some_and(|was| was != owner) {
                        count("taken over", 1);
                    }
                }
                (Kind::Mirror { cell, at }, Landed::Put(Some(MirrorState::Marked))) => {
                    if marked.insert((cell, at)) {
                        count("marked", 1);
                    }
                }
                (Kind::Mirror { cell, at }, Landed::Deleted) => {
                    owners.remove(&(cell, at));
                    collected.insert(cell);
                }
                (Kind::Segment { cell, .. } | Kind::Checkpoint { cell, .. }, Landed::Deleted)
                    if layout::routed_to(&key).is_some_and(|of| of != region.number) =>
                {
                    collected.insert(cell);
                }
                _ => {}
            }
        }
        let given_up = pinned.difference(&marked).filter(|(cell, _)| unnamed.contains(cell));
        count("given up", given_up.count());
        count("collected", collected.len());
        let cells: BTreeSet<CellId> = marked.iter().map(|&(cell, _)| cell).collect();
        let sharing = |cell: &&CellId| marked.iter().filter(|(of, _)| of == *cell).count() > 1;
        count("marked, sharing objects", cells.iter().filter(sharing).count());
    }
}

/// What the journals of `world`'s buckets say went wrong, read together in the order things landed
/// (`MarkersWhole`, `MarkedHeld`, of `spec_models::buckets`, at every moment and not at a check's alone):
///
/// - a marker marked with no hold of its bucket's standing in its cell's bucket, or its version's
///   checkpoint not copied, or an object of its cell's copy deleted since its run claimed its slot
///   (`mirrorHolds`, `markerAfterCopy`, `marksOwn`, `mirrorPins`);
/// - an object of a copy deleted while a marker of its cell stood marked there, which a read sent
///   there for it then finds gone (`markerGoesFirst`): a collector deletes a copy whole, its
///   markers first.
fn journal_broken(world: &Regions) -> Vec<String> {
    let mut landed: Vec<(u64, u16, String, Landed)> = Vec::new();
    for region in &world.regions {
        let own = region.journal.landed().into_iter();
        landed.extend(own.map(|(at, _, key, landed)| (at, region.number, key, landed)));
    }
    landed.sort_by_key(|(at, ..)| *at);
    let mut broken = Vec::new();
    // By bucket: the versions marked, when each marker's slot was last claimed, when an object of
    // each cell's copy was last deleted, and the holds and copies' checkpoints there.
    let mut marked: BTreeSet<(u16, CellId, u64)> = BTreeSet::new();
    let mut claimed: BTreeMap<(u16, CellId, u64), u64> = BTreeMap::new();
    let mut deleted: BTreeMap<(u16, CellId), u64> = BTreeMap::new();
    let mut there: BTreeSet<(u16, String)> = BTreeSet::new();
    for (order, region, key, landed) in landed {
        let copied = layout::routed_to(&key).is_some_and(|of| of != region);
        match (layout::kind(&key), landed) {
            (Kind::Hold { .. }, Landed::Put(_)) => {
                there.insert((region, key));
            }
            (Kind::Hold { .. }, Landed::Deleted) => {
                there.remove(&(region, key));
            }
            (Kind::Checkpoint { .. }, Landed::Put(_)) if copied => {
                there.insert((region, key));
            }
            (
                Kind::Segment { cell, .. }
                | Kind::Extent { cell, .. }
                | Kind::Checkpoint { cell, .. },
                Landed::Deleted,
            ) if copied => {
                if marked.iter().any(|&(of, parent, _)| (of, parent) == (region, cell)) {
                    broken.push(format!(
                        "@{region}/{key}: deleted, a marker of its cell's marked there"
                    ));
                }
                deleted.insert((region, cell), order);
                there.remove(&(region, key));
            }
            (Kind::Mirror { cell, at }, Landed::Put(Some(MirrorState::Copying { .. }))) => {
                claimed.insert((region, cell, at), order);
            }
            (Kind::Mirror { cell, at }, Landed::Put(Some(MirrorState::Marked))) => {
                marked.insert((region, cell, at));
                let home = layout::routed_to(&cell.prefix());
                let held = there.iter().any(|(of, key)| {
                    Some(*of) == home
                        && matches!(
                            layout::kind(key),
                            Kind::Hold { parent, at: held, bucket }
                                if (parent, held, bucket) == (cell, at, region)
                        )
                });
                let checkpointed = there.iter().any(|(of, key)| {
                    *of == region
                        && matches!(
                            layout::kind(key),
                            Kind::Checkpoint { cell: of, segment, .. } if (of, segment) == (cell, at)
                        )
                });
                let since = claimed.get(&(region, cell, at)).copied().unwrap_or(0);
                let short = deleted.get(&(region, cell)).is_some_and(|&gone| gone > since);
                if !held || !checkpointed || short {
                    broken.push(format!(
                        "@{region}/{key}: marked: its hold standing: {held}; its checkpoint \
                         copied: {checkpointed}; an object of its cell's copy deleted since its \
                         run claimed it: {short}"
                    ));
                }
            }
            (Kind::Mirror { cell, at }, Landed::Deleted) => {
                marked.remove(&(region, cell, at));
            }
            _ => {}
        }
    }
    broken
}

/// What a case does to its mirrors as they go, besides its buckets' faults.
#[derive(Clone, Copy, Debug)]
struct Plan {
    /// Whether a host is stopped at a step of its mirror ([`STEPS`]): killed there and started
    /// again, or stalled there for longer than a pin stands, then going on.
    stops: bool,
    /// Whether versions are dropped, and their cells deleted, as their mirrors go.
    drops: bool,
    /// Whether a region's whole bucket is out of reach for stretches.
    cuts: bool,
}

impl Plan {
    const ALL: Self = Self { stops: true, drops: true, cuts: true };
}

/// What a round does to its parent once it is forked, as the seed says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Fate {
    /// Nothing: it lives on, its version named.
    Kept,
    /// Its version dropped.
    Dropped,
    /// Its cell deleted.
    Deleted,
    /// Its cell deleted, and the children forked of it this round after it.
    DeletedWithChildren,
}

/// The steps a round may stop a host at, by their failpoints: a fork's of a version
/// (`lifecycle::fork_version`, in its order, `version::unmarked` its reading of no marker before
/// it refers in its version's cell's bucket, `version::rechecked` its leaving that bucket for its
/// own), and a mirror's (`bucket_cell::mirror`, in its order).
const STEPS: [&str; 15] = [
    "version::recorded",
    "version::unmarked",
    "version::referred",
    "version::checked",
    "version::rechecked",
    "version::made",
    "mirror::pinned",
    "mirror::held",
    "mirror::checked",
    "mirror::copying",
    "mirror::copied",
    "mirror::refreshed",
    "mirror::marked",
    "mirror::moved",
    "mirror::referred",
];

/// Has the first of `hosts`' nodes to come to `step` stop there, as a host's process stopped does
/// (a VM stalled, a `SIGSTOP`): what it awaits next it goes on with once resumed, or never, killed.
/// The node, once one stopped. A fault aimed at the protocol's state, the daemon's own code
/// running on from where it stood; that it is no BUGGIFY site's is hotbed question 619.
fn stop_at(
    step: &'static str,
    hosts: Vec<madsim::task::NodeId>,
) -> Arc<Mutex<Option<madsim::task::NodeId>>> {
    let stopped: Arc<Mutex<Option<madsim::task::NodeId>>> = Arc::default();
    let at = stopped.clone();
    // The failpoints are the process's, and madsim numbers every simulation's nodes alike: this
    // simulation's hosts alone, by its thread.
    let simulation = std::thread::current().id();
    let stop = move || {
        if std::thread::current().id() != simulation {
            return;
        }
        let node = madsim::plugin::node();
        let mut at = at.lock().unwrap();
        if at.is_none() && hosts.contains(&node) {
            node_local::pause(node);
            *at = Some(node);
        }
    };
    fail::cfg_callback(step, stop).unwrap();
    stopped
}

/// The case (board 14521): three cloud regions, two hosts each. In rounds, a parent made in one
/// region, a version of it forked by both hosts of another at once, whose mirrors of it race;
/// then, as the seed and `plan` say: a host of theirs stopped at a step of its mirror, killed
/// there and started again, or stalled past its pin's lease; the version dropped, or its cell
/// deleted, its children after it or not; a second version made, sharing the first's objects, and
/// forked; a region's whole bucket out of reach a while; the children reading what they inherit
/// and committing meanwhile, each region's collector sweeping. Then the buckets heal, and:
///
/// - every child reads every block it inherits, and its own told uploaded;
/// - every mirror begun ends: a version its cell's head names still, a child of it living in
///   another region, is marked there, its children referring there and no more in its cell's
///   bucket, none of its copy short (`MarkersWhole`, `MirroredChildrenOnB`, `HoldsMarked`);
/// - its cell's bucket out of reach, each child of a marked version is taken by a host that never
///   had it, reads blocks no host read before, and commits;
/// - every cell deleted, the collectors leave no copy, hold, pin or marker.
///
/// What it lost, or what it reached.
async fn mirrored(plan: Plan) -> Result<Reached, String> {
    use madsim::rand::Rng as _;
    const ROUNDS: u64 = 4;
    const REGIONS: u16 = 3;
    let draw = |odds: f64| madsim::rand::thread_rng().gen_bool(odds);
    let within = |most: u64| Duration::from_millis(madsim::rand::thread_rng().gen_range(0..most));
    let world = Regions::boot(vec![Kms::trusting(); usize::from(REGIONS)], FAULTY).await;
    let manager = manager();
    let mut reached = Reached::new();
    let collectors: Vec<NodeHandle> = (1..=REGIONS).map(collector_of).collect();
    // How long a pin stands, and a while more: what a mirror stopped waits to be begun again.
    let stale = Duration::from_millis(bucket_cell::mirror::PIN_STALE) + Duration::from_secs(30);
    // The collectors' sweeps meanwhile, each region's on its own, until told to stop: a sweep
    // stopped midway would hold its cells for its lease.
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let sweeping: Vec<_> = (1..=REGIONS)
        .zip(&collectors)
        .map(|(region, collector)| {
            let stop = stop.clone();
            collector.spawn(async move {
                while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                    let after = madsim::rand::thread_rng().gen_range(500..4000);
                    madsim::time::sleep(Duration::from_millis(after)).await;
                    sweep(region).await;
                }
            })
        })
        .collect();
    let synced = |host: u8, cell: u64| {
        let syncing = move || async move {
            reach(host).await?.sync_cell(SyncCellRequest { tenant: 0, cell }).await
        };
        let synced = manager.spawn(async move { asked(host, 120, syncing).await });
        async move { matches!(synced.await.unwrap(), Some(Ok(_))) }
    };
    let mut parents: Vec<Parent> = Vec::new();
    let mut children: Vec<Child> = Vec::new();
    // The children told deleted, and parents targeted for deletion during rounds.
    let mut gone: BTreeSet<u64> = BTreeSet::new();
    let mut deleted_parents: BTreeSet<u64> = BTreeSet::new();
    // The tasks that mend the regions cut, which the heal aborts.
    let mut mending: Vec<madsim::task::JoinHandle<()>> = Vec::new();
    for round in 0..ROUNDS {
        let from = (round % u64::from(REGIONS)) as u16 + 1;
        let into = (from + madsim::rand::thread_rng().gen_range(0..REGIONS - 1)) % REGIONS + 1;
        let source = hosts_of(from)[madsim::rand::thread_rng().gen_range(0..2)];
        let made = on(world.node(source), cut_version(None, round, BLOCKS)).await.flatten();
        let Some((cell, version, mut blocks)) = made else {
            log::info!("round {round}: no parent made");
            continue;
        };
        if !synced(source, cell).await {
            log::info!("round {round}: its parent's version not uploaded");
            continue;
        }
        let parent = Parent { cell, host: source };
        parents.push(parent);
        // As the seed says: one of the two regions' whole buckets out of reach a while.
        if plan.cuts && draw(0.4) {
            let cut = world.region(if draw(0.5) { from } else { into });
            let (faults, mended) = (cut.faults.clone(), within(8000));
            cut.cut();
            mending.push(madsim::task::spawn(async move {
                madsim::time::sleep(mended).await;
                faults.set(Odds::NONE);
                faults.set(FAULTY);
            }));
        }
        // As the seed says: the first of the forking hosts to come to a step stops there.
        let [first, second] = hosts_of(into);
        let stopping = (plan.stops && draw(0.7)).then(|| {
            let step = STEPS[madsim::rand::thread_rng().gen_range(0..STEPS.len())];
            let hosts = [first, second].map(|host| world.nodes[usize::from(host) - 1].id());
            (step, stop_at(step, hosts.to_vec()), draw(0.5))
        });
        // Both hosts of the other region fork the version at once: each begins its mirror.
        let forks: Vec<_> = [first, second]
            .map(|host| {
                let at = (host, world.nodes[usize::from(host) - 1].id());
                (host, manager.spawn(fork_on(at, world.seen_each(), cell, version)), blocks.clone())
            })
            .into();
        let mut stopped = None;
        if let Some((step, at, _)) = &stopping {
            for _ in 0..100 {
                stopped = *at.lock().unwrap();
                if stopped.is_some() {
                    break;
                }
                madsim::time::sleep(Duration::from_millis(100)).await;
            }
            fail::remove(step);
            // Re-read after removing the failpoint so a node paused during the final sleep is
            // always resumed or killed instead of staying frozen forever.
            stopped = *at.lock().unwrap();
            log::info!("round {round}: stopped at {step}: {stopped:?}");
        }
        // What the forks made so far: one whose host is stopped in it waits for its host.
        let mut forked = Vec::new();
        let mut waiting = Vec::new();
        for (host, mut fork, inherits) in forks {
            match madsim::time::timeout(Duration::from_secs(20), &mut fork).await {
                Ok(made) => {
                    if let Some(child) = made.unwrap()? {
                        forked.push(children.len());
                        children.push(adopted(&world, parent, host, child, inherits).await?);
                    }
                }
                Err(_) => waiting.push((host, fork, inherits)),
            }
        }
        let stalled = matches!((stopped, &stopping), (Some(_), Some((_, _, false))));
        // As the seed says: its version dropped, or its cell deleted, as its mirrors go, its
        // children after it or not: the likelier a mirror stalled, whose copy is then collected
        // under it.
        let fate = match (plan.drops, madsim::rand::thread_rng().gen_range(0..6)) {
            (true, 0) => Fate::Dropped,
            (true, 1) => Fate::Deleted,
            (true, 2) => Fate::DeletedWithChildren,
            (true, 3 | 4) if stalled => Fate::DeletedWithChildren,
            _ => Fate::Kept,
        };
        if fate != Fate::Kept {
            if matches!(fate, Fate::Deleted | Fate::DeletedWithChildren) {
                deleted_parents.insert(cell);
            }
            madsim::time::sleep(within(2000)).await;
            let ending = manager.spawn(async move {
                match fate {
                    Fate::Dropped => drop_on(source, cell, version).await,
                    _ => delete_on(source, cell).await,
                }
            });
            ending.await.unwrap();
        }
        let running = |host: &u8| Some(world.nodes[usize::from(*host) - 1].id()) != stopped;
        if fate == Fate::DeletedWithChildren {
            for &child in &forked {
                let (host, cell) = (children[child].host, children[child].cell);
                let deleted = match running(&host) {
                    true => manager.spawn(delete_on(host, cell)).await.unwrap(),
                    // Its host stopped: deleted as an operator deletes it.
                    false => {
                        let seen = &*world.region(into).seen;
                        let deleted =
                            bucket_cell::lifecycle::delete(seen, children[child].id(), 1, u64::MAX);
                        deleted.await.map_err(|err| format!("deleting {cell}: {err}"))?;
                        true
                    }
                };
                if deleted {
                    gone.insert(cell);
                }
            }
        }
        // As the seed says: the version forked once more, a while after, as its mirror goes or
        // is done: by a host that runs.
        if draw(0.4) {
            madsim::time::sleep(within(3000)).await;
            let host = shuffled(vec![first, second]).into_iter().find(running).unwrap();
            let at = (host, world.nodes[usize::from(host) - 1].id());
            waiting.push((
                host,
                manager.spawn(fork_on(at, world.seen_each(), cell, version)),
                blocks.clone(),
            ));
        }
        // As the seed says: a second version of it, sharing the first's objects, forked by a host
        // of the same region.
        if fate == Fate::Kept && draw(0.5) {
            let more = on(world.node(source), cut_version(Some(cell), round, MORE)).await.flatten();
            if let Some((_, second_version, added)) = more
                && synced(source, cell).await
            {
                blocks.extend(added);
                let host = [first, second].into_iter().find(running).unwrap();
                let at = (host, world.nodes[usize::from(host) - 1].id());
                let fork = manager.spawn(fork_on(at, world.seen_each(), cell, second_version));
                waiting.push((host, fork, blocks.clone()));
            }
        }
        // The host stopped: killed, and started again a while after; or going on, once its pin
        // stood stale a while, which another run of its mirror takes over meanwhile.
        if let (Some(node), Some((_, _, killed))) = (stopped, &stopping) {
            if *killed {
                // Replaced by `node_local::restart` after the outage window.
                let _ = node_local::kill(node).await;
                madsim::time::sleep(within(3000)).await;
                node_local::restart(node).await;
                *reached.entry("crashed at a step").or_default() += 1;
            } else {
                madsim::time::sleep(stale).await;
                node_local::resume(node);
                *reached.entry("stalled past its lease").or_default() += 1;
            }
        }
        for (host, fork, inherits) in waiting {
            let Some(child) = fork.await.unwrap()? else { continue };
            forked.push(children.len());
            children.push(adopted(&world, parent, host, child, inherits).await?);
        }
        // The children there are read what they inherit, one of the blocks read as the case goes,
        // and commit one of their own, as the seed says.
        for child in children.iter_mut().filter(|child| !gone.contains(&child.cell)) {
            let here = region_of(child.host);
            if draw(0.6) {
                let lazily = child.lazily();
                let sequence = lazily[madsim::rand::thread_rng().gen_range(0..lazily.len())];
                let unmarked = !world.marked(here, child.origin).await;
                let (cell, of) = (child.cell, child.of.cell);
                let reading = read_blocks(cell, of, vec![sequence]);
                if let Some(Some(read)) = on(world.node(child.host), reading).await {
                    let misread = misread(&read, &child.inherits, true);
                    if !misread.is_empty() {
                        return Err(format!(
                            "round {round}: child {cell} read block {misread:?} of {of} otherwise"
                        ));
                    }
                    let read = read.iter().all(|(_, block)| block.is_ok());
                    if read && unmarked && !world.marked(here, child.origin).await {
                        *reached.entry("read before its marker").or_default() += 1;
                    }
                }
            }
            if draw(0.5) {
                let cell = child.cell;
                let wrote = on(world.node(child.host), write_own(cell, round)).await.flatten();
                child.told.extend(wrote);
            }
        }
        if fate == Fate::DeletedWithChildren {
            for &child in &forked {
                let (host, cell) = (children[child].host, children[child].cell);
                if !gone.contains(&cell) && manager.spawn(delete_on(host, cell)).await.unwrap() {
                    gone.insert(cell);
                }
            }
        }
    }

    // Healed: every bucket whole, the sweeps under way ended.
    for task in mending {
        task.abort();
    }
    for region in &world.regions {
        region.mend(Odds::NONE);
    }
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    for sweeping in sweeping {
        sweeping.await.unwrap();
    }
    let living = |children: &[Child], gone: &BTreeSet<u64>| -> Vec<usize> {
        (0..children.len()).filter(|&at| !gone.contains(&children[at].cell)).collect()
    };

    // Every child reads what it inherits, of the blocks read as the case went, and its own told
    // uploaded: where it is, opened again, which begins its version's mirror if none stands.
    for at in living(&children, &gone) {
        let child = &children[at];
        let (cell, of, own) = (child.cell, child.of.cell, child.told.keys().copied().collect());
        let read =
            read_whole(&world, child.host, cell, [(of, child.lazily()), (cell, own)]).await?;
        let lost =
            [misread(&read[0], &child.inherits, false), misread(&read[1], &child.told, false)];
        if lost.iter().any(|lost| !lost.is_empty()) {
            return Err(format!(
                "child {cell} of {of}: blocks it inherits lost or other: {:?}; its own told \
                 uploaded: {:?}",
                lost[0], lost[1]
            ));
        }
    }

    // Every mirror begun ends. One stopped by its host's crash is begun again once its pin is
    // stale: by its region's collector, or its child's next opening.
    madsim::time::sleep(stale).await;
    sweep_until_quiet(&collectors).await?;
    for at in living(&children, &gone) {
        let (host, cell) = (children[at].host, children[at].cell);
        read_whole(&world, host, cell, [(cell, Vec::new())]).await?;
    }
    // The versions their cells' heads name still, by the regions their children live in; and the
    // parents a version forked of which is named no more.
    let mut named = BTreeSet::new();
    let mut unnamed = BTreeSet::new();
    for child in &children {
        let head = world.head(child.of.id()).await.filter(|head| !head.deleted());
        let names = head.is_some_and(|head| head.versions.iter().any(|v| v.at == child.origin.at));
        if !names {
            unnamed.insert(child.of.id());
        } else if !gone.contains(&child.cell) {
            named.insert((region_of(child.host), child.origin.parent, child.origin.at));
        }
    }
    let mut unmarked = named.clone();
    for _ in 0..300 {
        let mut still = BTreeSet::new();
        for &(region, parent, at) in &unmarked {
            if !world.marked(region, layout::Origin { parent, at, epoch: 0 }).await {
                still.insert((region, parent, at));
            }
        }
        unmarked = still;
        if unmarked.is_empty() {
            break;
        }
        madsim::time::sleep(Duration::from_secs(1)).await;
    }
    if !unmarked.is_empty() {
        return Err(format!(
            "versions named still, children of theirs living in other regions, never marked \
             mirrored there (region, cell, version's end): {unmarked:?}"
        ));
    }
    // The mirrors that marked them done: their children's references moved.
    madsim::time::sleep(Duration::from_secs(30)).await;
    sweep_until_quiet(&collectors).await?;
    let left = world.uncollected().await;
    if !left.is_empty() {
        return Err(format!("the mirrors done, the collectors quiet: {left:#?}"));
    }
    // Each child of a version named and marked refers in its own bucket, and no more in its
    // version's cell's (`MirroredChildrenOnB`).
    for at in living(&children, &gone) {
        let child = &children[at];
        let (home, here) = (region_of(child.of.host), region_of(child.host));
        if !named.contains(&(here, child.origin.parent, child.origin.at)) {
            continue;
        }
        let reference = layout::reference(child.origin.parent, child.origin.at, child.id());
        let refers = |region: u16| {
            let seen = world.region(region).seen.clone();
            let reference = reference.clone();
            async move { bucket_cell::bucket::head(&*seen, &reference).await.unwrap().is_some() }
        };
        let (there, own) = (refers(home).await, refers(here).await);
        if there || !own {
            return Err(format!(
                "child {} of a version named and marked in region {here}: referring in its \
                 version's cell's bucket: {there}; in its own: {own}",
                child.cell
            ));
        }
    }

    // Its cell's bucket out of reach, each child of a marked version is taken by the host of its
    // region that never had it, which reads there the blocks no host read before, and commits.
    let mut token = 1000;
    for home in 1..=REGIONS {
        let mut cut = false;
        for at in living(&children, &gone) {
            let here = region_of(children[at].host);
            if region_of(children[at].of.host) != home
                || !world.marked(here, children[at].origin).await
            {
                continue;
            }
            if !std::mem::replace(&mut cut, true) {
                world.region(home).cut();
            }
            let other = hosts_of(here).into_iter().find(|&host| host != children[at].host).unwrap();
            let (cell, of) = (children[at].cell, children[at].of.cell);
            token += 1;
            let taken = token;
            let alone = async {
                manager.spawn(async move { take(other, cell, taken).await }).await.unwrap();
                let own = children[at].told.keys().copied().collect();
                let wanted = [(of, children[at].unread()), (cell, own)];
                let read = read_whole(&world, other, cell, wanted).await?;
                let wrote = on(world.node(other), write_own(cell, ROUNDS)).await.flatten();
                Ok::<_, String>((read, wrote))
            };
            let alone = madsim::time::timeout(Duration::from_secs(300), alone).await;
            let (read, wrote) = alone.map_err(|_| {
                format!(
                    "child {cell} of {of}'s version, marked mirrored in region {here}: taken, \
                     read and committed by host {other} not within 300 s, region {home}'s bucket \
                     out of reach"
                )
            })??;
            let lost = [
                misread(&read[0], &children[at].inherits, false),
                misread(&read[1], &children[at].told, false),
            ];
            if lost.iter().any(|lost| !lost.is_empty()) || wrote.is_none() {
                return Err(format!(
                    "child {cell} of {of}, region {home}'s bucket out of reach: blocks it \
                     inherits lost or other: {:?}; its own: {:?}; its commit told uploaded: {}",
                    lost[0],
                    lost[1],
                    wrote.is_some()
                ));
            }
            children[at].host = other;
            children[at].told.extend(wrote);
            *reached.entry("read from its own bucket").or_default() += 1;
        }
        world.region(home).mend(Odds::NONE);
    }
    journalled(&world, &unnamed, &mut reached);

    // Torn down: every cell deleted, by the host that holds it. Also include children acknowledged
    // as deleted during earlier rounds (`gone`) so a false-positive `DeleteCell` cannot slip past
    // into the operator cleanup loop below (review 877 #5113).
    let mut told: Vec<_> =
        children.iter().filter(|child| gone.contains(&child.cell)).map(Child::id).collect();
    for at in living(&children, &gone) {
        let (host, cell) = (children[at].host, children[at].cell);
        let res = manager.spawn(delete_on_result(host, cell)).await.unwrap();
        if res != Some(Ok(())) {
            return Err(format!(
                "{}: teardown delete on host {host} failed: {res:?}",
                children[at].id()
            ));
        }
        told.push(children[at].id());
    }
    for parent in &parents {
        let (host, cell) = (parent.host, parent.cell);
        let res = manager.spawn(delete_on_result(host, cell)).await.unwrap();
        // Only parents targeted for deletion during earlier rounds may already be absent on their
        // host (`ENOENT`); parents with `Fate::Kept` or `Fate::Dropped` (version-only) must still
        // exist and delete cleanly (review 877 #5112).
        let ok = if deleted_parents.contains(&cell) {
            matches!(res, Some(Ok(()) | Err(cladefs::Errno::ENOENT)))
        } else {
            res == Some(Ok(()))
        };
        if !ok {
            return Err(format!("{}: teardown delete on host {host} failed: {res:?}", parent.id()));
        }
        told.push(parent.id());
    }
    for cell in told {
        if world.head(cell).await.is_some_and(|head| !head.deleted()) {
            return Err(format!("{cell}: deleted by its host, as it was told, and living"));
        }
    }
    // And those no host knows: a fork's child whose host was killed before it answered, made or
    // being made still, which the VM manager's retry left for another cell (board 14559), deleted
    // as an operator deletes it (`cladefs-gc --delete-cell`).
    for region in &world.regions {
        for meta in bucket_cell::bucket::list(&*region.seen, "").await.unwrap() {
            let Kind::Head { cell } = layout::kind(&meta.key) else { continue };
            if layout::routed_to(&meta.key) != Some(region.number) {
                continue;
            }
            let head = bucket_cell::head::get(&*region.seen, cell).await.unwrap();
            if head.is_some_and(|head| !head.deleted()) {
                log::info!("{cell}: no host's, deleted as an operator deletes it");
                let deleted = bucket_cell::lifecycle::delete(&*region.seen, cell, 1, u64::MAX);
                deleted.await.map_err(|err| format!("deleting {cell}: {err}"))?;
            }
        }
    }
    // Its hosts gone, and a week and more: what a sweep leaves for a while, a mirror's stale pin,
    // an orphaned reader pin, read evidence and a probe's own object, it leaves no more.
    for node in &world.nodes {
        crate::kill_down(node.id()).await;
    }
    let kept = bucket_cell::evidence::KEPT_FOR + bucket_cell::bucket::PROBE_KEPT;
    madsim::time::sleep(Duration::from_millis(kept) + stale).await;
    sweep_until_quiet(&collectors).await?;
    let mut left = world.uncollected().await;
    for region in &world.regions {
        let of_mirrors = world.of_mirrors(region.number).await;
        left.extend(of_mirrors.into_iter().map(|key| format!("@{}/{key}", region.number)));
    }
    if !left.is_empty() {
        return Err(format!("every cell deleted, the collectors quiet, left behind: {left:#?}"));
    }
    let broken = journal_broken(&world);
    if !broken.is_empty() {
        return Err(format!("the buckets' journals: {broken:#?}"));
    }
    *reached.entry("torn down").or_default() += 1;
    Ok(reached)
}

/// The child `child`, told forked on host `host` of `parent`'s version, inheriting `inherits`: with
/// the version its head names.
async fn adopted(
    world: &Regions,
    parent: Parent,
    host: u8,
    child: u64,
    inherits: Blocks,
) -> Result<Child, String> {
    let id = CellId { tenant: 0, id: child };
    let origin = world.head(id).await.and_then(|head| head.origin());
    let origin = origin.ok_or(format!("{id}, told forked on host {host}: no fork's head"))?;
    Ok(Child { cell: child, host, of: parent, origin, inherits, told: Blocks::new() })
}

/// What a guest of host `host`'s read of `child`, opened: each of `wanted`'s extents, a cell's and
/// its sequences. Again if its host starts anew meanwhile, or the child opens not yet: fails if it
/// never opens.
async fn read_whole<const N: usize>(
    world: &Regions,
    host: u8,
    child: u64,
    wanted: [(u64, Vec<u64>); N],
) -> Result<[Vec<(u64, Result<Vec<u8>, cladefs::Errno>)>; N], String> {
    for _ in 0..60 {
        let wanted = wanted.clone();
        let reading = async move {
            let guest = guest().await;
            guest.open_cell(CellId { tenant: 0, id: child }).await.ok()?;
            let mut read = Vec::new();
            for (of, sequences) in wanted {
                let mut blocks = Vec::new();
                for sequence in sequences {
                    let extent = cladefs::ExtentId { cell: of, sequence };
                    blocks.push((sequence, guest.read(extent, 0, 4096).await));
                }
                read.push(blocks);
            }
            guest.close();
            Some(read)
        };
        if let Some(Some(read)) = on(world.node(host), reading).await {
            return Ok(read.try_into().expect("each of the wanted read"));
        }
        madsim::time::sleep(Duration::from_secs(1)).await;
    }
    Err(format!("child {child} never opened on host {host}"))
}

/// Board 14521: [`mirrored`], everything it does to its mirrors at once, as the seed says.
#[madsim::test]
async fn versions_forked_across_regions_are_mirrored_and_read_there() {
    match mirrored(Plan::ALL).await {
        Ok(reached) => eprintln!("reached: {reached:?}"),
        Err(lost) => panic!("{lost}"),
    }
}

/// What a seed's process of [`mirrors_across_regions_needs_every_outcome_reached`] says on its
/// standard output before what it reached, on a line.
const REACHED: &str = "cladefs-madsim-regions reached: ";

/// Board 14521: the regions' case reaches what it checks, over its seeds: each of [`OUTCOMES`] in
/// one seed at least of [`REACHING`], as a case no seed takes to a mirror raced, a host crashed
/// copying, a copy read with its cell's bucket out of reach, checks nothing of them and passes. A
/// seed that fails fails it too. Each seed a process of its own, as the rules' searches' are
/// ([`searched`]). Replay each seed: a timer registration order that differs between runs can
/// change which mirror write takes its turn first, even when both runs finish (board 17947).
#[test]
fn mirrors_across_regions_needs_every_outcome_reached() {
    /// How many seeds it runs.
    const REACHING: u64 = 40;
    /// How long a seed may take, in real time: its hosts wait out a mirror's pin, ten minutes of
    /// theirs, twice.
    const SEED_TIME: Duration = Duration::from_secs(600);
    let name = "regions::mirrors_across_regions_needs_every_outcome_reached";
    if let Ok(seed) = std::env::var(SEARCH_SEED) {
        let seed = seed.parse().expect("a seed is a number");
        let reached =
            madsim::runtime::Runtime::check_determinism(seed, Default::default(), || async {
                // The runtime discards the first return value. Report a loss on either run.
                mirrored(Plan::ALL).await.inspect_err(|lost| println!("{LOST}{lost}"))
            });
        if let Ok(reached) = reached {
            let reached: Vec<String> =
                reached.iter().map(|(outcome, count)| format!("{outcome}={count}")).collect();
            println!("{REACHED}{}", reached.join(";"));
        }
        return;
    }
    let binary = std::env::current_exe().unwrap();
    let mut reached = BTreeMap::<String, usize>::new();
    for seed in 1..=REACHING {
        let said = searched(&binary, name, seed, SEED_TIME)
            .unwrap_or_else(|| panic!("seed {seed} ran past {SEED_TIME:?}"));
        if let Some((_, lost)) = said.split_once(LOST) {
            panic!("seed {seed}: {}", lost.lines().next().unwrap_or_default());
        }
        let (_, line) = said
            .split_once(REACHED)
            .unwrap_or_else(|| panic!("seed {seed} said nothing of what it reached: {said}"));
        for outcome in line.lines().next().unwrap_or_default().split(';') {
            let (outcome, count) = outcome.split_once('=').expect("an outcome and its count");
            *reached.entry(outcome.to_owned()).or_default() += count.parse::<usize>().unwrap();
        }
    }
    eprintln!("reached over {REACHING} seeds: {reached:?}");
    for outcome in OUTCOMES {
        assert!(reached.get(outcome).is_some_and(|&count| count > 0), "no seed: {outcome}");
    }
}

/// The peers' counts of this host's daemon, as its metrics say them: the parts its peers gave it,
/// and those it served them.
async fn peer_parts() -> (u64, u64) {
    let metrics = metrics().await;
    let given = metric(&metrics, "cladefsd_peer_parts_total{outcome=\"given\"}");
    let served = metric(&metrics, "cladefsd_peer_served_parts_total{outcome=\"served\"}");
    (given, served)
}

/// Like [`cut_version`], writing incompressible extents larger than both the 64 KiB suffix tail
/// GET (board 16871) and the 512 KiB small-segment coalescing threshold (board 16875) so each
/// commit stays a distinct segment and reading them fetches enough independent parts through the
/// region's consistent-hash peer owners regardless of seed.
async fn cut_large_version(round: u64, count: u64) -> Option<(u64, u64, Blocks)> {
    const EXTENT_BYTES: usize = 576 << 10;
    let guest = guest().await;
    let cell = guest.open_new(0, 64 << 20).await.ok()?;
    let first = guest.next_sequence().await.ok()?;
    let mut blocks = Blocks::new();
    for sequence in first..first + count {
        let mut payload = Vec::with_capacity(EXTENT_BYTES);
        let mut state = round.wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ sequence;
        while payload.len() < EXTENT_BYTES {
            state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = state;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^= z >> 31;
            payload.extend_from_slice(&z.to_le_bytes());
        }
        guest.write(cladefs::ExtentId { cell, sequence }, 0, &payload).await.ok()?;
        guest.commit(cladefs::Commit::Uploaded).await.ok()?;
        blocks.insert(sequence, payload[..4096].to_vec());
    }
    let version = guest.make_version().await.ok()?;
    guest.commit(cladefs::Commit::Uploaded).await.ok()?;
    guest.close();
    Some((cell, version, blocks))
}

/// Board 17986. A failed move must be resumable even though the marker makes
/// every later open skip the mirror. Isolate the process-wide return failpoint.
#[test]
fn collector_resumes_failed_reference_move() {
    if std::env::var_os(SEARCH_SEED).is_none() {
        let name = test_path(module_path!(), "collector_resumes_failed_reference_move");
        let said = searched(&std::env::current_exe().unwrap(), &name, 1, Duration::from_secs(120))
            .expect("reference move timed out");
        assert!(said.contains("reference move recovered"), "{said}");
        return;
    }
    let runtime = madsim::runtime::Runtime::with_seed_and_config(1, Default::default());
    runtime.block_on(async {
        let (world, manager, cell, version) = mirrored_base().await;
        let collectors = [collector_of(1), collector_of(2)];
        fail::cfg("mirror::moved", "return").unwrap();
        let child = manager
            .spawn(fork_on((3, world.nodes[2].id()), world.seen_each(), cell, version))
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let child = CellId { tenant: 0, id: child };
        let origin = world.head(child).await.unwrap().origin().unwrap();
        let key = layout::reference(origin.parent, origin.at, child);
        let refers = async |region| {
            bucket_cell::bucket::head(&*world.region(region).seen, &key).await.unwrap().is_some()
        };
        madsim::time::timeout(Duration::from_secs(120), async {
            while !refers(2).await {
                madsim::time::sleep(Duration::from_millis(100)).await;
            }
        })
        .await
        .expect("mirror never copied the reference");
        assert!(world.marked(2, origin).await && refers(1).await);
        madsim::time::sleep(Duration::from_millis(bucket_cell::mirror::PIN_STALE + 1)).await;
        fail::remove("mirror::moved");
        sweep_until_quiet(&collectors).await.unwrap();
        assert_eq!((refers(1).await, refers(2).await), (false, true));
        assert!(!world.pinned(2, origin).await);
    });
    println!("reference move recovered");
}

async fn mirrored_base() -> (Regions, NodeHandle, u64, u64) {
    let world = Regions::boot(vec![Kms::trusting(); 2], Odds::NONE).await;
    let manager = manager();
    let (cell, version, _) = on(world.node(1), cut_version(None, 1, 2)).await.flatten().unwrap();
    manager
        .spawn(async move {
            connect(1).await.sync_cell(SyncCellRequest { tenant: 0, cell }).await.unwrap();
        })
        .await
        .unwrap();
    (world, manager, cell, version)
}

/// Board 17164. Deleting all parents hides growth on a long-lived base. Drain the
/// collectors after each child and compare the entire remaining copy by key.
#[madsim::test]
async fn mirrored_base_returns_to_its_original_size() {
    let (world, manager, cell, version) = mirrored_base().await;
    let collectors = [collector_of(1), collector_of(2)];
    let mut baseline = None;
    for _ in 0..4 {
        let child = manager
            .spawn(fork_on((3, world.nodes[2].id()), world.seen_each(), cell, version))
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let head = world.head(CellId { tenant: 0, id: child }).await.unwrap();
        let origin = head.origin().unwrap();
        // Wait for the mirror run to finish completely (marked, references moved, and pin
        // released): `collect_copy` defers pruning `Kind::Retired` marks while any mirror pin
        // stands, and `of_mirrors` includes `Kind::Pin`, so sweeping as soon as `marked` flips
        // races with an in-flight `refer_here` + `pin.release` (board 17164 comment 17306).
        madsim::time::timeout(Duration::from_secs(120), async {
            while !world.marked(2, origin).await || world.pinned(2, origin).await {
                madsim::time::sleep(Duration::from_millis(100)).await;
            }
        })
        .await
        .expect("mirror never finished");
        assert!(manager.spawn(delete_on(3, child)).await.unwrap());
        // Deletion can race the reference move after marking (board 17249). A fresh
        // pin forbids pruning even if two sweeps do no work. Require the mirror to
        // release it itself, well before PIN_STALE, before measuring retained keys.
        let pins = layout::pins(origin.parent, origin.at);
        madsim::time::timeout(Duration::from_secs(30), async {
            while !bucket_cell::bucket::list(&*world.region(2).seen, &pins)
                .await
                .unwrap()
                .is_empty()
            {
                madsim::time::sleep(Duration::from_millis(100)).await;
            }
        })
        .await
        .expect("marked mirror never released its pin");
        sweep_until_quiet(&collectors).await.unwrap();
        let keys = world.of_mirrors(2).await;
        assert!(world.marked(2, origin).await);
        assert!(!keys.iter().any(|key| matches!(layout::kind(key), Kind::Pin { .. })), "{keys:?}");
        assert!(
            !keys
                .iter()
                .any(|key| matches!(layout::kind(key), Kind::Retired { .. } | Kind::Pin { .. })),
            "{keys:?}"
        );
        assert_eq!(baseline.get_or_insert_with(|| keys.clone()), &keys);
    }
    assert!(manager.spawn(delete_on(1, cell)).await.unwrap());
    sweep_until_quiet(&collectors).await.unwrap();
    assert!(world.of_mirrors(2).await.is_empty());
    assert!(world.of_mirrors(1).await.is_empty());
}

/// Board 14521, TASK-633.4: peers serve parts within their cloud region alone, whatever a host's
/// list of them says. Two regions, two hosts each, every host told all four as its peers. A cell
/// of region 1's, taken by its second host, is read there; a version of it forked in region 2,
/// taken by its second host, is read there: each region's hosts are given parts by their peers,
/// which serve parts of either bucket, and every part a region's hosts are given one of that
/// region's hosts served, none another's.
#[madsim::test]
async fn peers_serve_parts_within_their_cloud_region_alone() {
    let world = Regions::boot(vec![Kms::trusting(); 2], Odds::NONE).await;
    let manager = manager();
    // Extents enough that some of their parts' owners are the readers' peers, whatever the seed:
    // an owner is a host of the region, the reader itself as often as its peer.
    let made = on(world.node(1), cut_large_version(0, 4 * BLOCKS)).await.flatten();
    let (cell, version, blocks) = made.expect("a parent made");
    manager
        .spawn(async move {
            let syncing = || async move {
                connect(1).await.sync_cell(SyncCellRequest { tenant: 0, cell }).await
            };
            calling(1, syncing).await.unwrap();
        })
        .await
        .unwrap();
    let child = manager
        .spawn(fork_on((3, world.nodes[2].id()), world.seen_each(), cell, version))
        .await
        .unwrap()
        .unwrap()
        .expect("its version forked");
    let sequences: Vec<u64> = blocks.keys().copied().collect();
    // Each taken by its region's other host, which has nothing of it, and read there whole: its
    // parts asked of their owners among its peers.
    for (host, opened) in [(2, cell), (4, child)] {
        manager.spawn(async move { take(host, opened, 100).await }).await.unwrap();
        let read = read_whole(&world, host, opened, [(cell, sequences.clone())]).await.unwrap();
        assert_eq!(misread(&read[0], &blocks, false), Vec::<u64>::new(), "host {host}");
    }
    let mut parts = Vec::new();
    for host in 1..=4 {
        parts.push(on(world.node(host), peer_parts()).await.unwrap());
    }
    eprintln!("the parts each host was given, and served: {parts:?}");
    for region in 1..=2 {
        let of = hosts_of(region).map(|host| parts[usize::from(host) - 1]);
        let (given, served) = (of[0].0 + of[1].0, of[0].1 + of[1].1);
        assert_eq!(given, served, "region {region}: its hosts given, and what its hosts served");
        assert!(served > 0, "region {region}'s hosts served no part: {parts:?}");
    }
}

/// Board 14521, board 8525: a KMS URL the registry of buckets records reaches what a host trusts
/// alone, on the daemon's own path. Two regions, each host's own KMS a `local://` one
/// (`CLADEFS_KMS`, trusted as its own configuration), which its region's entry records. A version
/// of region 1's cell forks on region 2's first host, which allows recorded `local://` KMSes
/// (`CLADEFSD_KMS_LOCAL`), and not on its second, which allows none (`EACCES`, the reason in the
/// daemon's log): each host's own environment's say. Their own region's cells, under their own KMS,
/// both make and fork.
///
/// What a recorded URL may reach besides (`CLADEFSD_KMS_HOSTS`, the GCP projects, the AWS
/// accounts) no simulated daemon tells from its absence: a KMS at a host not allowed and one
/// allowed and not there both refuse the call, and the simulation has no KMS's server.
#[madsim::test]
async fn recorded_kms_urls_reach_what_the_host_trusts_alone() {
    let kmses = vec![Kms::trusting(), Kms { local: [true, false] }];
    let world = Regions::boot(kmses, Odds::NONE).await;
    let manager = manager();
    let mut versions = Vec::new();
    for host in [1, 3] {
        let made = on(world.node(host), cut_version(None, 0, BLOCKS)).await.flatten();
        let (cell, version, _) =
            made.unwrap_or_else(|| panic!("host {host} made no cell under its own KMS"));
        manager
            .spawn(async move {
                let syncing = || async move {
                    connect(host).await.sync_cell(SyncCellRequest { tenant: 0, cell }).await
                };
                calling(host, syncing).await.unwrap();
            })
            .await
            .unwrap();
        versions.push((cell, version));
    }
    let fork = |host: u8, (cell, version): (u64, u64)| {
        manager.spawn(async move {
            let request = ForkCellRequest { version, cell, ..ForkCellRequest::default() };
            let forked = connect(host).await.fork_cell(request).await;
            forked.map(drop).map_err(|status| cladefs::cladefsd::control::errno(&status))
        })
    };
    // Their own region's, under their own KMS.
    for host in [3, 4] {
        assert_eq!(fork(host, versions[1]).await.unwrap(), Ok(()), "host {host}, its own region's");
    }
    // Region 1's, its KMS recorded `local://`: by the host that allows it alone.
    assert_eq!(
        fork(3, versions[0]).await.unwrap(),
        Ok(()),
        "host 3 allows recorded local:// KMSes"
    );
    let refused = Err(Some(cladefs::Errno::EACCES));
    assert_eq!(fork(4, versions[0]).await.unwrap(), refused, "host 4 allows none");
}

/// Board 17383: `[bucket] ratchet = "latest"`, and buckets moved to `metadata.json`. Both regions'
/// buckets are gated at the oldest supported storage version in `formats` v1, as a build before
/// `metadata.json` left them. Region 1's hosts boot under `ratchet = "latest"` at once, region 2's
/// under the default, an operator ratchets each bucket meanwhile to a version between (`cladefsctl
/// ratchet`), and every bucket's requests fail as the seed says. Region 1's hosts ratchet their
/// own bucket to this build's latest as they boot, each from what the other and the operator wrote
/// (CAS), and spread it to region 2's, whose own hosts never ratchet it: every bucket ends at the
/// latest, never lowered on the way, and region 1's hosts write the latest, to their own bucket
/// and region 2's. Each bucket moves to `metadata.json`, its `formats` left as builds before the
/// move refuse, and its storage versions every one its gates were seen at.
#[madsim::test]
async fn hosts_ratcheting_to_the_latest_spread_it_to_every_bucket() {
    use bucket_cell::gates;
    use cladefs_core::config::RatchetPolicy;
    use formats::gates::{CURRENT_STORAGE, Gates, OLDEST_STORAGE};
    use madsim::rand::Rng as _;
    let older = |region| {
        Some(match region {
            1 => Older {
                gates: Some(Gates::oldest()),
                metadata: None,
                kept: Kept::NONE.with_ratchet(RatchetPolicy::Latest),
                foreign_kms: false,
            },
            _ => Older {
                gates: Some(Gates::oldest()),
                metadata: None,
                kept: Kept::NONE,
                foreign_kms: false,
            },
        })
    };
    let world = Regions::boot_older(vec![Kms::trusting(); 2], ODDS, older).await;
    let operator = world.seen().into_iter().map(|seen| {
        let mut rng = madsim::rand::thread_rng();
        let after = Duration::from_millis(rng.gen_range(0..2000));
        // Below the latest, so that only region 1's hosts bring a bucket to it (review 1153).
        let storage = rng.gen_range(OLDEST_STORAGE + 1..CURRENT_STORAGE);
        async move {
            madsim::time::sleep(after).await;
            match gates::ratchet(&*seen, Some(storage), None).await {
                // Region 1's hosts ratcheted it further first.
                Ok(_)
                | Err(bucket_cell::Error::Gates(formats::GateError::CannotDowngrade { .. })) => {}
                Err(err) => panic!("the operator's ratchet to storage {storage}: {err}"),
            }
        }
    });
    let operator = madsim::task::spawn(futures::future::join_all(operator));
    let latest = Gates::current();
    let mut last = [Gates::oldest(); 2];
    // Both regions start gated at OLDEST_STORAGE before any ratchet.
    let mut seen_at = [(); 2].map(|()| std::collections::BTreeSet::from([OLDEST_STORAGE]));
    madsim::time::timeout(Duration::from_secs(120), async {
        loop {
            let mut at_latest = true;
            for ((seen, last), seen_at) in world.seen().iter().zip(&mut last).zip(&mut seen_at) {
                let now = gates::get(&**seen).await.unwrap().unwrap_or(Gates::oldest());
                assert_eq!(now.merge_monotonic(*last), now, "lowered from {last:?} to {now:?}");
                seen_at.insert(now.storage);
                *last = now;
                at_latest &= now == latest;
            }
            if at_latest {
                return;
            }
            madsim::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("the buckets' gates stopped at {last:?}, not {latest:?}"));
    operator.await.unwrap();
    for (seen, seen_at) in world.seen().iter().zip(&seen_at) {
        let stored = bucket_cell::Bucket::get(&**seen, layout::METADATA).await.unwrap();
        let metadata = gates::Metadata::decode(&stored.bytes).unwrap();
        assert_eq!(metadata.gates(), latest);
        assert!(
            metadata.storage_versions.is_superset(seen_at),
            "{:?} lacks a storage version the gates were seen at, of {seen_at:?}",
            metadata.storage_versions
        );
        let refused = bucket_cell::Bucket::get(&**seen, layout::FORMATS).await.unwrap();
        let (_, version) = Gates::decode_versioned(&refused.bytes).unwrap();
        assert_eq!(version, formats::gates::MOVED, "builds before the move read its `formats`");
    }
    // Both buckets have advanced under faults. Heal before bounding how long *every*
    // host takes to catch up: a member's retry backs off to 60 s, and a continuing
    // outage can refuse any number of those retries (board 18034).
    for region in &world.regions {
        region.mend(Odds::NONE);
    }
    // What region 1's hosts write: gated as their own bucket is, and as region 2's is.
    madsim::time::timeout(Duration::from_secs(120), async {
        for host in hosts_of(1) {
            loop {
                let daemon = daemon_on(world.node(host).id()).filter(|daemon| daemon.serving());
                let writes = daemon.map(|daemon| {
                    let home = daemon.home_bucket().expect("a booted daemon's home bucket");
                    let member = home.resolved_members().into_iter().find(|(n, _)| *n == 2);
                    let member =
                        member.map(|(_, it)| bucket_cell::Bucket::ratchet(&*it).snapshot());
                    (daemon.host().bucket_host().ratchet().snapshot(), member)
                });
                if writes == Some((latest, Some(latest))) {
                    break;
                }
                madsim::time::sleep(Duration::from_millis(100)).await;
            }
        }
    })
    .await
    .expect("region 1's hosts never wrote the latest to both buckets");
}

/// Review 1153, under the default `[bucket] ratchet = "manual"`, whose boot moved its bucket
/// before its checks as `latest`'s did (review 1160): [`a_boot_refused_leaves_its_gates`].
#[madsim::test]
async fn a_boot_refused_leaves_its_buckets_gates_as_they_were() {
    a_boot_refused_leaves_its_gates(cladefs_core::config::RatchetPolicy::Manual).await;
}

/// Review 1153, under `[bucket] ratchet = "latest"`: [`a_boot_refused_leaves_its_gates`].
#[madsim::test]
async fn a_boot_refused_ratcheting_to_the_latest_leaves_its_buckets_gates_as_they_were() {
    a_boot_refused_leaves_its_gates(cladefs_core::config::RatchetPolicy::Latest).await;
}

/// Review 1153: a host's boot writes nothing of its home bucket's gates until it has checked the
/// bucket is its own. Region 1's bucket keeps its gates in `formats` v1, as a build before
/// `metadata.json` left it; its hosts boot under `[bucket] ratchet` `policy`, configured with
/// region 2's KMS, not the one region 1's registry entry records, as hosts of another cluster
/// pointed at it by mistake are: each boot is refused, again and again, and the bucket stays as it
/// was, its `formats` v1, no `metadata.json`, for the hosts and collectors whose bucket it is.
async fn a_boot_refused_leaves_its_gates(policy: cladefs_core::config::RatchetPolicy) {
    let gated = formats::Gates::oldest();
    let older = |region| {
        (region == 1).then_some(Older {
            gates: Some(gated),
            metadata: None,
            kept: Kept::NONE.with_ratchet(policy),
            foreign_kms: true,
        })
    };
    let world = Regions::boot_older(vec![Kms::trusting(); 2], Odds::NONE, older).await;
    // Long enough for each of region 1's hosts to boot, be refused and start again several times
    // (`node_local::exit_and_restart`, 1 to 10 s apart).
    madsim::time::sleep(Duration::from_secs(60)).await;
    let seen = &world.region(1).seen;
    let formats = bucket_cell::Bucket::get(&**seen, layout::FORMATS).await.unwrap();
    let as_left =
        format!("cladefs format 1\nstorage {}\nfxfs {}\n", gated.storage, gated.removed_fxfs);
    assert_eq!(String::from_utf8_lossy(&formats.bytes), as_left, "its `formats` was written");
    let metadata = bucket_cell::Bucket::get(&**seen, layout::METADATA).await;
    assert!(
        matches!(metadata, Err(bucket_cell::bucket::Error::NotFound)),
        "its `metadata.json` was written: {metadata:?}"
    );
    for host in hosts_of(1) {
        let serving = daemon_on(world.node(host).id()).is_some_and(|daemon| daemon.serving());
        assert!(!serving, "host {host} booted under a KMS its bucket doesn't record");
    }
}

/// Board 18791: a bucket ratcheted below this build's write floor (`OLDEST_WRITABLE_STORAGE - 1`)
/// is refused at daemon boot under `ratchet = "manual"` (leaving the bucket's metadata untouched),
/// including when a registry member bucket is below the floor; `ratchet = "latest"` raises it and
/// boots.
#[madsim::test]
async fn boot_refuses_below_write_floor_and_registry_member_below_floor() {
    use cladefs_core::config::RatchetPolicy;
    use formats::gates::{CURRENT_REMOVED_FXFS, CURRENT_STORAGE, Gates, OLDEST_WRITABLE_STORAGE};
    let below = Gates { storage: OLDEST_WRITABLE_STORAGE - 1, removed_fxfs: CURRENT_REMOVED_FXFS };
    // Region 1 is at CURRENT_STORAGE, region 2 is below the write floor (storage 7); both use
    // `Manual`, so hosts in BOTH regions refuse to boot (region 2 on its home bucket, region 1 on
    // its reachable registry member bucket 2), leaving region 2's `formats` v1 untouched.
    let older = |region| {
        (region == 2).then_some(Older {
            gates: Some(below),
            metadata: None,
            kept: Kept::NONE.with_ratchet(RatchetPolicy::Manual),
            foreign_kms: false,
        })
    };
    let world = Regions::boot_older(vec![Kms::trusting(); 2], Odds::NONE, older).await;
    madsim::time::sleep(Duration::from_secs(30)).await;
    for host in hosts_of(1).into_iter().chain(hosts_of(2)) {
        let serving = daemon_on(world.node(host).id()).is_some_and(|daemon| daemon.serving());
        assert!(!serving, "host {host} booted despite bucket 2 being below write floor");
    }
    let seen2 = &world.region(2).seen;
    let formats = bucket_cell::Bucket::get(&**seen2, layout::FORMATS).await.unwrap();
    let as_left =
        format!("cladefs format 1\nstorage {}\nfxfs {}\n", below.storage, below.removed_fxfs);
    assert_eq!(String::from_utf8_lossy(&formats.bytes), as_left, "bucket 2 `formats` was written");
    assert!(matches!(
        bucket_cell::Bucket::get(&**seen2, layout::METADATA).await,
        Err(bucket_cell::bucket::Error::NotFound)
    ));
    // Once an operator ratchets region 2 to `CURRENT_STORAGE`, both regions' hosts boot cleanly!
    bucket_cell::gates::ratchet(&**seen2, Some(CURRENT_STORAGE), None).await.unwrap();
    madsim::time::timeout(Duration::from_secs(60), async {
        for host in hosts_of(1).into_iter().chain(hosts_of(2)) {
            while !daemon_on(world.node(host).id()).is_some_and(|daemon| daemon.serving()) {
                madsim::time::sleep(Duration::from_millis(100)).await;
            }
        }
    })
    .await
    .expect("hosts never booted after operator ratcheted bucket 2");
}

/// Board 18791: a bucket whose `metadata.json` lists an unreadable storage version
/// (`CURRENT_STORAGE + 1`) alongside a readable `storage` gate (`CURRENT_STORAGE`) is refused at
/// daemon boot even under `ratchet = "latest"`.
#[madsim::test]
async fn boot_refuses_unreadable_storage_versions_even_under_latest() {
    use cladefs_core::config::RatchetPolicy;
    use formats::gates::{CURRENT_STORAGE, Gates};
    let bad = bucket_cell::metadata::Metadata::new(
        Gates::current(),
        std::collections::BTreeSet::from([CURRENT_STORAGE, CURRENT_STORAGE + 1]),
    )
    .encode();
    let world = Regions::boot_older(vec![Kms::trusting(); 1], Odds::NONE, |_| {
        Some(Older {
            gates: None,
            metadata: Some(bad.clone()),
            kept: Kept::NONE.with_ratchet(RatchetPolicy::Latest),
            foreign_kms: false,
        })
    })
    .await;
    madsim::time::sleep(Duration::from_secs(30)).await;
    for host in hosts_of(1) {
        let serving = daemon_on(world.node(host).id()).is_some_and(|daemon| daemon.serving());
        assert!(!serving, "host {host} booted on unreadable storage_versions");
    }
}
