// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Single-bucket storage-version ratchet and format-gate boot tests under madsim (boards 17383,
//! 18791; review 1153).

use super::*;
use bucket_cell::faults::{Odds, Seeded, SeededBackend};
use bucket_cell::identity::{self, Details};
use bucket_cell::layout;
use madsim::runtime::NodeHandle;
use std::collections::BTreeSet;
use std::sync::Mutex;

const URL: &str = "memory:///home";
const HOSTS: u8 = 2;

/// Host-disk scratch directory for a simulation's `LocalKms` trees (board 14617).
///
/// Allocates the lowest unused in-process slot under `std::env::temp_dir()` via atomic `mkdir`
/// alone so `MADSIM_TEST_CHECK_DETERMINISM=1` never diverges on `tempfile`'s RNG draws.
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

struct GateSetup {
    gates: Option<formats::Gates>,
    metadata: Option<Vec<u8>>,
    kept: Kept,
    foreign_kms: bool,
}

struct GateWorld {
    seen: Arc<ObjectBucket>,
    faults: Arc<Seeded>,
    nodes: Vec<NodeHandle>,
    _kmses: KmsDirs,
}

impl GateWorld {
    async fn boot(odds: Odds, setup: GateSetup) -> Self {
        let _ = cladefs::cladefsd::logging::to_stderr();
        bucket_cell::buggify::enable(madsim::runtime::Handle::current().seed());
        let kms_dirs = KmsDirs::create();
        let objects = Arc::new(object_store::memory::InMemory::new());
        let seen = Arc::new(ObjectBucket::new(objects.clone(), "home"));
        let faults = Arc::new(Seeded::new(objects, madsim::rand::random(), Odds::NONE));
        madsim::task::spawn(faults.clone().schedule(SCHEDULED_EVERY));
        bucket_cell::clouds::serve(URL, Arc::new(SeededBackend(faults.clone())));

        let dir1 = kms_dirs.path().join("kms1");
        extent_keys::kms::LocalKms::open(&dir1).unwrap().create(0).unwrap();
        let kms1 = format!("local://{}", dir1.display());

        let dir2 = kms_dirs.path().join("kms2");
        extent_keys::kms::LocalKms::open(&dir2).unwrap().create(0).unwrap();
        let kms2 = format!("local://{}", dir2.display());

        let details = Details {
            provider: Some("memory".to_owned()),
            region: Some("region-1".to_owned()),
            url: Some(URL.to_owned()),
            kms: Some(kms1.clone()),
            ..Details::default()
        };
        let opened = ObjectBucket::from_url(URL).unwrap();
        identity::format(&opened, &details).await.unwrap();

        bucket_cell::Bucket::delete(&opened, layout::METADATA).await.unwrap();
        bucket_cell::Bucket::delete(&opened, layout::FORMATS).await.unwrap();
        if let Some(bytes) = setup.metadata {
            let made = bucket_cell::bucket::create(&opened, layout::METADATA, bytes);
            assert!(matches!(made.await.unwrap(), bucket_cell::bucket::Created::Created(_)));
        } else if let Some(gates) = setup.gates {
            let made =
                bucket_cell::bucket::create(&opened, layout::FORMATS, crate::formats_v1(gates));
            assert!(matches!(made.await.unwrap(), bucket_cell::bucket::Created::Created(_)));
        }

        faults.set(odds);
        let host_kms = if setup.foreign_kms { kms2 } else { kms1 };
        let peers: Vec<String> = (1..=HOSTS).map(|host| peer(host).to_string()).collect();
        let nodes = (1..=HOSTS)
            .map(|host| {
                let root = Path::new(ROOTS).join(format!("host{host}"));
                let home = Home::At {
                    url: URL.to_owned(),
                    kms_url: Some(host_kms.clone()),
                    allow_local: true,
                    peer_address: Some(peer(host).to_string()),
                    peers: peers.clone(),
                    part_cache: true,
                };
                let kept = setup.kept;
                node_local::build_node(
                    |b| b.name(format!("host{host}")).ip(control(host).ip()),
                    move || {
                        let (root, home) = (root.clone(), home.clone());
                        async move { boot(host, &root, home, kept).await }
                    },
                )
            })
            .collect();
        Self { seen, faults, nodes, _kmses: kms_dirs }
    }

    fn node(&self, host: u8) -> NodeHandle {
        let id = self.nodes[usize::from(host) - 1].id();
        madsim::runtime::Handle::current().get_node(id).unwrap()
    }
}

/// Board 17383: `[bucket] ratchet = "latest"` moves a `formats` v1 bucket to `metadata.json` and
/// ratchets monotonically to `CURRENT_STORAGE` under faults and concurrent operator ratchets.
#[madsim::test]
async fn hosts_ratcheting_to_the_latest_advance_their_bucket() {
    use bucket_cell::gates;
    use cladefs_core::config::RatchetPolicy;
    use formats::gates::{CURRENT_STORAGE, Gates, OLDEST_STORAGE};
    use madsim::rand::Rng as _;
    let world = GateWorld::boot(
        ODDS,
        GateSetup {
            gates: Some(Gates::oldest()),
            metadata: None,
            kept: Kept::NONE.with_ratchet(RatchetPolicy::Latest),
            foreign_kms: false,
        },
    )
    .await;
    let seen = world.seen.clone();
    let mut rng = madsim::rand::thread_rng();
    let after = Duration::from_millis(rng.gen_range(0..2000));
    let storage = rng.gen_range(OLDEST_STORAGE + 1..CURRENT_STORAGE);
    let operator = madsim::task::spawn(async move {
        madsim::time::sleep(after).await;
        match gates::ratchet(&*seen, Some(storage), None).await {
            Ok(_) | Err(bucket_cell::Error::Gates(formats::GateError::CannotDowngrade { .. })) => {}
            Err(err) => panic!("the operator's ratchet to storage {storage}: {err}"),
        }
    });
    let latest = Gates::current();
    let mut last = Gates::oldest();
    let mut seen_at = BTreeSet::from([OLDEST_STORAGE]);
    madsim::time::timeout(Duration::from_secs(120), async {
        loop {
            let now = gates::get(&*world.seen).await.unwrap().unwrap_or(Gates::oldest());
            assert_eq!(now.merge_monotonic(last), now, "lowered from {last:?} to {now:?}");
            seen_at.insert(now.storage);
            last = now;
            if now == latest {
                return;
            }
            madsim::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("bucket gates stopped at {last:?}, not {latest:?}"));
    operator.await.unwrap();
    let stored = bucket_cell::Bucket::get(&*world.seen, layout::METADATA).await.unwrap();
    let metadata = gates::Metadata::decode(&stored.bytes).unwrap();
    assert_eq!(metadata.gates(), latest);
    assert!(
        metadata.storage_versions.is_superset(&seen_at),
        "{:?} lacks a storage version the gates were seen at, of {seen_at:?}",
        metadata.storage_versions
    );
    let refused = bucket_cell::Bucket::get(&*world.seen, layout::FORMATS).await.unwrap();
    let (_, version) = Gates::decode_versioned(&refused.bytes).unwrap();
    assert_eq!(version, formats::gates::MOVED, "builds before the move read its `formats`");
    world.faults.set(Odds::NONE);
    madsim::time::timeout(Duration::from_secs(120), async {
        for host in 1..=HOSTS {
            loop {
                let ratchet = daemon_on(world.node(host).id())
                    .filter(|daemon| daemon.serving())
                    .map(|daemon| daemon.host().bucket_host().ratchet().snapshot());
                if ratchet == Some(latest) {
                    break;
                }
                madsim::time::sleep(Duration::from_millis(100)).await;
            }
        }
    })
    .await
    .expect("hosts never served at latest");
}

/// Review 1153, under the default `[bucket] ratchet = "manual"`.
#[madsim::test]
async fn a_boot_refused_leaves_its_buckets_gates_as_they_were() {
    a_boot_refused_leaves_its_gates(cladefs_core::config::RatchetPolicy::Manual).await;
}

/// Review 1153, under `[bucket] ratchet = "latest"`.
#[madsim::test]
async fn a_boot_refused_ratcheting_to_the_latest_leaves_its_buckets_gates_as_they_were() {
    a_boot_refused_leaves_its_gates(cladefs_core::config::RatchetPolicy::Latest).await;
}

async fn a_boot_refused_leaves_its_gates(policy: cladefs_core::config::RatchetPolicy) {
    let gated = formats::Gates::oldest();
    let world = GateWorld::boot(
        Odds::NONE,
        GateSetup {
            gates: Some(gated),
            metadata: None,
            kept: Kept::NONE.with_ratchet(policy),
            foreign_kms: true,
        },
    )
    .await;
    madsim::time::sleep(Duration::from_secs(60)).await;
    let formats = bucket_cell::Bucket::get(&*world.seen, layout::FORMATS).await.unwrap();
    let as_left =
        format!("cladefs format 1\nstorage {}\nfxfs {}\n", gated.storage, gated.removed_fxfs);
    assert_eq!(String::from_utf8_lossy(&formats.bytes), as_left, "its `formats` was written");
    let metadata = bucket_cell::Bucket::get(&*world.seen, layout::METADATA).await;
    assert!(
        matches!(metadata, Err(bucket_cell::bucket::Error::NotFound)),
        "its `metadata.json` was written: {metadata:?}"
    );
    for host in 1..=HOSTS {
        let serving = daemon_on(world.node(host).id()).is_some_and(|daemon| daemon.serving());
        assert!(!serving, "host {host} booted under a KMS its bucket doesn't record");
    }
}

/// Board 18791: a bucket ratcheted below this build's write floor (`OLDEST_WRITABLE_STORAGE - 1`)
/// is refused at daemon boot under `ratchet = "manual"` (leaving its `formats` v1 untouched), and
/// boots cleanly once an operator ratchets it to `CURRENT_STORAGE`.
#[madsim::test]
async fn boot_refuses_below_write_floor_and_recovers_after_ratchet() {
    use cladefs_core::config::RatchetPolicy;
    use formats::gates::{CURRENT_REMOVED_FXFS, CURRENT_STORAGE, Gates, OLDEST_WRITABLE_STORAGE};
    let below = Gates { storage: OLDEST_WRITABLE_STORAGE - 1, removed_fxfs: CURRENT_REMOVED_FXFS };
    let world = GateWorld::boot(
        Odds::NONE,
        GateSetup {
            gates: Some(below),
            metadata: None,
            kept: Kept::NONE.with_ratchet(RatchetPolicy::Manual),
            foreign_kms: false,
        },
    )
    .await;
    madsim::time::sleep(Duration::from_secs(30)).await;
    for host in 1..=HOSTS {
        let serving = daemon_on(world.node(host).id()).is_some_and(|daemon| daemon.serving());
        assert!(!serving, "host {host} booted despite bucket being below write floor");
    }
    let formats = bucket_cell::Bucket::get(&*world.seen, layout::FORMATS).await.unwrap();
    let as_left =
        format!("cladefs format 1\nstorage {}\nfxfs {}\n", below.storage, below.removed_fxfs);
    assert_eq!(String::from_utf8_lossy(&formats.bytes), as_left, "bucket `formats` was written");
    assert!(matches!(
        bucket_cell::Bucket::get(&*world.seen, layout::METADATA).await,
        Err(bucket_cell::bucket::Error::NotFound)
    ));
    bucket_cell::gates::ratchet(&*world.seen, Some(CURRENT_STORAGE), None).await.unwrap();
    madsim::time::timeout(Duration::from_secs(60), async {
        for host in 1..=HOSTS {
            while !daemon_on(world.node(host).id()).is_some_and(|daemon| daemon.serving()) {
                madsim::time::sleep(Duration::from_millis(100)).await;
            }
        }
    })
    .await
    .expect("hosts never booted after operator ratcheted bucket");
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
        BTreeSet::from([CURRENT_STORAGE, CURRENT_STORAGE + 1]),
    )
    .encode();
    let world = GateWorld::boot(
        Odds::NONE,
        GateSetup {
            gates: None,
            metadata: Some(bad),
            kept: Kept::NONE.with_ratchet(RatchetPolicy::Latest),
            foreign_kms: false,
        },
    )
    .await;
    madsim::time::sleep(Duration::from_secs(30)).await;
    for host in 1..=HOSTS {
        let serving = daemon_on(world.node(host).id()).is_some_and(|daemon| daemon.serving());
        assert!(!serving, "host {host} booted on unreadable storage_versions");
    }
}

/// Board 19258 (AC #1 + AC #2 under real `cladefsd` daemons): runs `sweep_bucket` live against a
/// 2-host MadSim cluster booted at `OLDEST_WRITABLE_STORAGE` while host 1 actively serves guest
/// writes and reads AND the bucket also holds a legacy pre-39 (`layout 37`) cell with
/// `storage_versions = [1, 3, OLDEST_WRITABLE_STORAGE]`. Verifies:
/// - zero false fencing and zero lost commits on host 1's live writer across the ratchet + sweep;
/// - `storage_versions` shrinks to `[CURRENT_STORAGE]` after the virtual-time settle window lets
///   live daemons' 20 s `GatesPoller` observe `CURRENT_STORAGE`;
/// - host 2 takes over the live cell with every commit intact, and opens + forks the swept
///   layout-37 cell with its data byte-for-byte unchanged.
#[madsim::test]
async fn sweep_storage_upgrades_live_daemons_and_pre39_cells_without_fencing_or_loss() {
    use bucket_cell::bucket::{self, Bucket as _, PutMode};
    use bucket_cell::bucket_kms::BucketKms;
    use bucket_cell::cell::Kind as CellKind;
    use bucket_cell::keys::{CachingKms, FIRST, Kek};
    use bucket_cell::layout::{self, CellId, Head};
    use bucket_cell::metadata::Metadata;
    use bucket_cell::record::Made;
    use bucket_cell::upgrade::legacy::encode_legacy;
    use cladefs::cladefsd::control::proto::MakeVersionRequest;
    use cladefs_core::config::RatchetPolicy;
    use extent_device::ExtentId;
    use extent_frame::segment::{Contents, Footer, NewVersion};
    use extent_keys::Secret;
    use extent_keys::kms::master::{MASTER_KEY_VAR, MasterKeys};
    use formats::gates::{CURRENT_REMOVED_FXFS, CURRENT_STORAGE, OLDEST_WRITABLE_STORAGE};
    use sim::coverage_guards::{SimCellKind, SimFsync};
    use sim::rpc::{CreateSpec, ForkSpec, TakeSpec, create_cell_req, fork_cell_req, take_cell_req};

    let mut cfg = sim::config::ClusterConfig::standard_3host();
    cfg.host_count = 2;
    cfg.initial_storage = Some(OLDEST_WRITABLE_STORAGE);
    cfg.ratchet_policy = RatchetPolicy::Manual;
    let cluster = Cluster::boot(cfg).await;

    // 1. Create a live Disk cell on host 1 at storage v11 (layout 43) and write initial commits.
    let live_cell_id: u64 = cluster
        .manager_handle()
        .spawn(async {
            let mut cli = connect(1).await;
            let resp = cli
                .create_cell(create_cell_req(CreateSpec {
                    tenant: 0,
                    capacity: 16 * 1024 * 1024,
                    kind: SimCellKind::Disk,
                    fsync: SimFsync::Ordered,
                    token: Some(1),
                    ephemeral: false,
                    upload_interval_ms: None,
                }))
                .await
                .unwrap()
                .into_inner();
            resp.cell
        })
        .await
        .unwrap();

    let expected_live: Arc<Mutex<Vec<(ExtentId, Vec<u8>)>>> = Arc::new(Mutex::new(Vec::new()));
    let exp_init = expected_live.clone();
    let g1 = cluster.connect_guest(1).await.unwrap();
    let g1 = Cluster::node_handle(cluster.host_node(1))
        .spawn(async move {
            g1.open_cell(cladefs::CellId { tenant: 0, id: live_cell_id }).await.unwrap();
            for i in 0u8..3 {
                let seq = g1.next_sequence().await.unwrap();
                let ext = ExtentId::new(live_cell_id, seq);
                let data = vec![0x10u8.wrapping_add(i); 4096];
                g1.write(ext, 0, &data).await.unwrap();
                g1.commit(cladefs::Commit::Uploaded).await.unwrap();
                exp_init.lock().unwrap().push((ext, data));
            }
            g1
        })
        .await
        .unwrap();

    // Cut a version on the live cell so a checkpoint + version also exist at storage v11.
    cluster
        .manager_handle()
        .spawn(async move {
            let mut cli = connect(1).await;
            cli.make_version(MakeVersionRequest { tenant: 0, cell: live_cell_id, keep_last: 2 })
                .await
                .unwrap();
            cli.sync_cell(SyncCellRequest { tenant: 0, cell: live_cell_id }).await.unwrap();
        })
        .await
        .unwrap();

    // 2. Seed a legacy layout-37 cell (flat segment + version + layout-37 Head) directly in the
    //    bucket and record legacy `storage_versions = [1, 3, OLDEST_WRITABLE_STORAGE]`.
    let legacy_cell = CellId { tenant: 0, id: 0x0001_0000_0000_0042 };
    let legacy_ext = ExtentId::new(legacy_cell.id, 1);
    let legacy_payload = vec![0x7au8; 4096];
    let legacy_version = 0x55aa_u64;
    {
        let b = cluster.bucket.clone();
        let payload = legacy_payload.clone();
        cluster
            .manager_handle()
            .spawn(async move {
                let mk = MasterKeys::parse(&master_key(), MASTER_KEY_VAR).unwrap();
                let kms = CachingKms::new(Arc::new(BucketKms::new(b.clone(), mk)));
                let (kek_sec, wrapped_kek) = kms.new_kek(legacy_cell).await.unwrap();
                let kek = Kek { generation: FIRST, wrapped: wrapped_kek };
                let dek_sec = Secret::random();
                let dek =
                    bucket_cell::keys::wrap_dek((&kek_sec, FIRST), legacy_cell, FIRST, &dek_sec);
                let kid = extent_frame::KeyId { cell: legacy_cell.id, generation: FIRST };
                let seg_footer = Footer {
                    cell: legacy_cell,
                    segment: 0,
                    epoch: 1,
                    contents: Contents {
                        commits: vec![1],
                        extents: vec![(legacy_ext, 0, payload.len() as u64)],
                        next_sequence: 2,
                        capacity: Some(16 * 1024 * 1024),
                        versions: vec![NewVersion { id: legacy_version, keep_last: None }],
                        ..Contents::default()
                    },
                };
                bucket::create(
                    &*b,
                    &layout::flat::segment(legacy_cell, 0, 1),
                    layout::Segment { data: payload, footer: seg_footer }
                        .encode_as((&dek_sec, kid), 37),
                )
                .await
                .unwrap();
                let head37 = Head {
                    format: 37,
                    owner: 0,
                    made: Made::Root,
                    kind: Some(CellKind::Disk),
                    keks: vec![kek],
                    deks: vec![dek],
                    epoch: 1,
                    holder: 1,
                    token: 1,
                    end: 1,
                    swaps: 1,
                    runs: vec![(0, 1)],
                    versions: vec![layout::Version {
                        id: legacy_version,
                        at: 0,
                        epoch: 1,
                        shared: false,
                    }],
                    ..Head::default()
                };
                bucket::create(&*b, &layout::head(legacy_cell), encode_legacy::head_v37(&head37))
                    .await
                    .unwrap();
                let meta = Metadata::new(
                    formats::Gates {
                        storage: OLDEST_WRITABLE_STORAGE,
                        removed_fxfs: CURRENT_REMOVED_FXFS,
                    },
                    BTreeSet::from([formats::gates::OLDEST_STORAGE, 8, OLDEST_WRITABLE_STORAGE]),
                );
                b.put(layout::METADATA, meta.encode().into(), PutMode::Overwrite).await.unwrap();
            })
            .await
            .unwrap();
    }

    // 3. Concurrently drive continuous live guest commits on host 1 WHILE `sweep_bucket` runs
    //    (including its 25 s virtual-time settle wait so host 1's 20 s `GatesPoller` observes
    //    `CURRENT_STORAGE` mid-flight!).
    let exp_bg = expected_live.clone();
    let live_writer = Cluster::node_handle(cluster.host_node(1)).spawn(async move {
        for step in 0u8..8 {
            let seq = g1.next_sequence().await.unwrap();
            let ext = ExtentId::new(live_cell_id, seq);
            let data = vec![0x80u8.wrapping_add(step); 4096];
            g1.write(ext, 0, &data).await.unwrap();
            let barrier =
                if step % 2 == 0 { cladefs::Commit::Uploaded } else { cladefs::Commit::Ordered };
            g1.commit(barrier).await.unwrap();
            exp_bg.lock().unwrap().push((ext, data));
            madsim::time::sleep(Duration::from_secs(4)).await;
        }
        // Final uploaded commit + read verification of all blocks on host 1 (must NOT be fenced!).
        let seq = g1.next_sequence().await.unwrap();
        let ext = ExtentId::new(live_cell_id, seq);
        let data = vec![0xeeu8; 4096];
        g1.write(ext, 0, &data).await.unwrap();
        g1.commit(cladefs::Commit::Uploaded).await.unwrap();
        exp_bg.lock().unwrap().push((ext, data));
        let snapshot = exp_bg.lock().unwrap().clone();
        for (ext, want) in snapshot {
            let got = g1.read(ext, 0, want.len() as u64).await.unwrap();
            assert_eq!(got, want, "host 1 live read mismatch for {ext:?}");
        }
        g1.close();
    });

    // Dry run first, then live sweep with 25 s virtual settle window.
    let dry = cluster.sweep_storage_live(true, true, Duration::ZERO).await.unwrap();
    assert!(dry.failed.is_empty(), "dry failed: {:?}", dry.failed);
    assert!(dry.by_storage_version.contains_key(&3), "expected layout-37 storage 3 in dry run");
    assert!(
        dry.by_storage_version.contains_key(&OLDEST_WRITABLE_STORAGE),
        "expected storage {OLDEST_WRITABLE_STORAGE} live objects in dry run"
    );

    let report = cluster.sweep_storage_live(false, true, Duration::from_secs(25)).await.unwrap();
    live_writer.await.unwrap();

    assert!(report.failed.is_empty(), "live sweep failed: {:?}", report.failed);
    assert!(report.unknown_keys.is_empty(), "unknown keys: {:?}", report.unknown_keys);
    assert_eq!(report.storage_to, CURRENT_STORAGE);
    assert_eq!(report.storage_versions_after, BTreeSet::from([CURRENT_STORAGE]));
    assert!(report.storage_versions_shrunk);

    // 4. Take over the live cell on host 2 and verify every pre-sweep, mid-sweep, and post-sweep
    //    commit reads back unchanged.
    cluster
        .manager_handle()
        .spawn(async move {
            let mut cli = connect(2).await;
            cli.create_cell(take_cell_req(TakeSpec {
                tenant: 0,
                cell: live_cell_id,
                capacity: 16 * 1024 * 1024,
                kind: SimCellKind::Disk,
                fsync: SimFsync::Ordered,
                token: 2,
                force_drop_wal: false,
            }))
            .await
            .unwrap();
        })
        .await
        .unwrap();
    let exp_takeover = expected_live.lock().unwrap().clone();
    let g2_take = cluster.connect_guest(2).await.unwrap();
    Cluster::node_handle(cluster.host_node(2))
        .spawn(async move {
            g2_take.open_cell(cladefs::CellId { tenant: 0, id: live_cell_id }).await.unwrap();
            for (ext, want) in exp_takeover {
                let got = g2_take.read(ext, 0, want.len() as u64).await.unwrap();
                assert_eq!(got, want, "host 2 takeover read mismatch for {ext:?}");
            }
            g2_take.close();
        })
        .await
        .unwrap();

    // 5. Open AND fork the swept layout-37 cell through real `cladefsd` on host 2, and verify its
    //    data reads unchanged on both the swept cell and its fork child.
    let forked_child_id: u64 = cluster
        .manager_handle()
        .spawn(async move {
            let mut cli = connect(2).await;
            cli.create_cell(take_cell_req(TakeSpec {
                tenant: 0,
                cell: legacy_cell.id,
                capacity: 16 * 1024 * 1024,
                kind: SimCellKind::Disk,
                fsync: SimFsync::Ordered,
                token: 2,
                force_drop_wal: false,
            }))
            .await
            .unwrap();
            let forked = cli
                .fork_cell(fork_cell_req(ForkSpec {
                    tenant: 0,
                    cell: legacy_cell.id,
                    version: legacy_version,
                    target_tenant: None,
                    persistent: true,
                    warm: false,
                    token: Some(1),
                    capacity: Some(16 * 1024 * 1024),
                    fsync: SimFsync::Ordered,
                }))
                .await
                .unwrap()
                .into_inner();
            forked.cell
        })
        .await
        .unwrap();

    let want_legacy = legacy_payload.clone();
    let g2_legacy = cluster.connect_guest(2).await.unwrap();
    let g2_fork = cluster.connect_guest(2).await.unwrap();
    Cluster::node_handle(cluster.host_node(2))
        .spawn(async move {
            g2_legacy.open_cell(cladefs::CellId { tenant: 0, id: legacy_cell.id }).await.unwrap();
            let got = g2_legacy.read(legacy_ext, 0, want_legacy.len() as u64).await.unwrap();
            assert_eq!(got, want_legacy, "swept layout-37 cell data mismatch");

            g2_fork.open_cell(cladefs::CellId { tenant: 0, id: forked_child_id }).await.unwrap();
            let got_fork = g2_fork.read(legacy_ext, 0, want_legacy.len() as u64).await.unwrap();
            assert_eq!(got_fork, want_legacy, "forked child of swept layout-37 cell mismatch");
            g2_legacy.close();
            g2_fork.close();
        })
        .await
        .unwrap();
}
