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
