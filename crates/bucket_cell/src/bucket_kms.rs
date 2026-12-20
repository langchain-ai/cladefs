// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs: the bucket KMS (doc-16, The bucket KMS; TASK-411.27): each tenant's KEK kept in the
//! bucket itself, at `tenants/<tenant>/kek` ([`layout::kek`]), wrapped by a master key the host is
//! given in its environment (`CLADEFS_MASTER_KEY`, `CLADEFS_MASTER_KEY_FILE`;
//! `extent_keys::kms::master`). What the objects and keys hold is `extent_keys::kms::bucket`'s;
//! here is where they are kept, and how hosts agree on them.
//!
//! - **Made on a tenant's first wrap** ([`BucketKms`]): no setup a tenant. A host finding no KEK
//!   object makes a random KEK and creates its object, create-only; hosts racing to make one all
//!   take the one that landed, a create finding another's object there using it, its own KEK
//!   dropped unused. Every tenant is so encrypted.
//! - **Shredding a tenant** ([`destroy`]) replaces its KEK object by a tombstone: every key wrapped
//!   under its KEK unwraps no more, and the tenant reads as destroyed, never made a KEK again, on
//!   every host. Only as strong as the bucket keeps no older version of the object, as for a cell
//!   shredded (doc-16, Shredding). A KEK object deleted outright, not by [`destroy`], loses what
//!   its KEK wrapped as shredding does, its keys refused as another KEK's; the tenant's next wrap
//!   makes it a new KEK, never a cell in the clear (TASK-411.28: no cell is; the encrypted marker
//!   that refused such a tenant, TASK-411.19, went). But a host's cells made after from KEKs it
//!   pooled, or wrapped under the old KEK it held, are under the old KEK, and lost with it at
//!   their next taking, what was written to them too (TASK-411.29).
//! - **Rotating the master keys** ([`rotate`]): a host given several unwraps under any of them and
//!   makes KEK objects under the first, the newest; [`rotate`] rewraps every tenant's KEK object
//!   under it, each by a conditional update, after which the older keys are no longer needed. The
//!   KEKs themselves stay, and every key they wrapped with them.
//! - **What a host keeps:** each tenant's KEK unwrapped, zeroed when dropped, read from the bucket
//!   again once [`FRESH_FOR`] old, so that a tenant shredded on another host is refused here within
//!   that time even if this host is not told; dropped at once by `Kms::forget`, which a host told
//!   the tenant's keys are revoked or destroyed calls (`keys::CachingKms::revoked`).
//! - **Which KMS a host uses** ([`from_env`]): `CLADEFS_KMS`'s if it names one; else, given a
//!   master key, this one, over the host's bucket; else none, which every process opening cells
//!   refuses to start with, naming both (TASK-411.28: every cell is encrypted). The cells of other
//!   buckets, of other cloud regions, are each under their own bucket's KMS ([`ByBucket`],
//!   TASK-633.6): the one the registry of buckets names for it, or its own variables do, or the
//!   bucket KMS over that bucket, its tenants' KEKs kept there.

use crate::bucket::{self, Bucket, Created, Updated};
use crate::identity::{self, NAMED};
use crate::keys::{KmsKey, Kmses, Unfound};
use crate::layout;
use crate::object_bucket::{ObjectBucket, RoutedBucket};
use extent_keys::kms::bucket::{self as formats, KekObject, TenantKek};
use extent_keys::kms::master::{MASTER_KEY_FILE_VAR, MASTER_KEY_VAR, MasterKeyId, MasterKeys};
use extent_keys::kms::{self, Error, Kms, Origin, Trust, Vars};
use extent_keys::{Secret, Unauthentic, Wrapped};
use futures::StreamExt as _;
use futures::future::BoxFuture;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};
use tokio::sync::OnceCell;

/// The variable naming a host's KMS by its URL (`extent_keys::kms::from_url`), which [`from_env`]
/// takes over a master key.
pub use extent_keys::kms::KMS_VAR;

/// How long a host uses a tenant's KEK as it last read it before reading its object again: so
/// that a tenant shredded elsewhere is refused here within it, told or not, and the bucket is
/// asked once a tenant that long at most however many cells' KEKs the host wraps and unwraps.
pub const FRESH_FOR: Duration = Duration::from_secs(60);

/// Shared master-key cell and its sealing fence (board 10466, hotbed review 117): every
/// [`BucketKms`] on a host naming the same master-key file shares both, so a reload removing a
/// master key fences sealing across every existing and lazily-opened bucket sharing that file.
struct SharedKeys {
    /// Its master keys: as given, or as a reload gave them since ([`ByBucket::reload`], board
    /// 8487).
    keys: Mutex<Arc<MasterKeys>>,
    /// Held shared by each KEK object's making, from its master key taken until its create is
    /// answered, and whole by a reload removing master keys from its checks until its keys are
    /// in use ([`BucketKms::fenced`]): so that no object sealed under a key removed lands unseen
    /// by the check (board 8487, hotbed review 79, hotbed review 117).
    sealing: Arc<tokio::sync::RwLock<()>>,
}

impl SharedKeys {
    fn new(keys: MasterKeys) -> Arc<Self> {
        Arc::new(Self { keys: Mutex::new(Arc::new(keys)), sealing: Arc::default() })
    }
}

/// A KMS over a bucket: tenants' KEKs kept in it, each wrapped by a master key (see the module).
pub struct BucketKms<B> {
    bucket: Arc<B>,
    shared: Arc<SharedKeys>,
    held: Mutex<HeldKeks>,
    fresh_for: Duration,
    /// The identity of its bucket (TASK-633.6), which the keys it wraps name, once read: 0 for a
    /// bucket of none, its keys bound to no bucket.
    identity: Mutex<Option<u64>>,
}

#[derive(Default)]
struct HeldKeks {
    tenants: HashMap<u64, Held>,
    /// Advanced by every forget, under the same lock that publishes reads, even if no KEK was
    /// held: what a read begun at one generation compares a forget of its tenant's with.
    generation: u64,
    /// The generation each tenant was last forgotten at, while reads are in flight: a read of a
    /// tenant forgotten since it began publishes nothing, and fails; a forget of another tenant
    /// fails no read (board 14742, its host forgetting tenants often). Emptied whenever no read
    /// is in flight, which bounds it.
    forgotten: HashMap<u64, u64>,
    /// The reads in flight ([`Reading`]).
    reading: usize,
}

/// A KEK read in flight, counted in its [`HeldKeks`] while it is: dropped, done or cancelled.
struct Reading<'a>(&'a Mutex<HeldKeks>);

impl Drop for Reading<'_> {
    fn drop(&mut self) {
        let mut held = self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        held.reading -= 1;
        if held.reading == 0 {
            held.forgotten.clear();
        }
    }
}

/// A tenant's KEK as a host read it.
struct Held {
    kek: Arc<TenantKek>,
    read: Instant,
}

impl<B: Bucket> BucketKms<B> {
    /// The KMS keeping tenants' KEKs in `bucket`, under `keys`, the newest first.
    pub fn new(bucket: Arc<B>, keys: MasterKeys) -> Self {
        Self::with_shared_keys(bucket, SharedKeys::new(keys))
    }

    /// cladefs: the same, sharing `shared` (master keys and sealing fence) with other bucket
    /// KMSes on the same host naming the same master-key file (board 10466, hotbed review 117).
    fn with_shared_keys(bucket: Arc<B>, shared: Arc<SharedKeys>) -> Self {
        Self {
            bucket,
            shared,
            held: Mutex::default(),
            fresh_for: FRESH_FOR,
            identity: Mutex::default(),
        }
    }

    /// Its shared master-key and fence cell (board 10466, hotbed review 117).
    fn shared_keys(&self) -> Arc<SharedKeys> {
        self.shared.clone()
    }

    /// Has it take `identity` as its bucket's, known from elsewhere (the registry of buckets).
    pub fn identify(&self, identity: u64) {
        *self.identity.lock().unwrap() = Some(identity);
    }

    /// The identity of its bucket, which the keys it wraps name, read once (or again if `afresh`):
    /// 0 for a bucket of none.
    async fn identity(&self, tenant: u64, afresh: bool) -> Result<u64, Error> {
        if let Some(identity) = *self.identity.lock().unwrap()
            && !afresh
        {
            return Ok(identity);
        }
        let read = crate::identity::get(&*self.bucket).await.map_err(|err| Error::Io {
            tenant,
            source: std::io::Error::other(format!("the bucket's identity: {err}")),
        })?;
        let identity = read.map_or(0, |identity| identity.id);
        *self.identity.lock().unwrap() = Some(identity);
        Ok(identity)
    }

    /// The same, reading a tenant's KEK object again once it is `fresh_for` old: tests'.
    pub fn fresh_for(self, fresh_for: Duration) -> Self {
        Self { fresh_for, ..self }
    }

    /// The bucket it keeps tenants' KEKs in.
    pub fn bucket(&self) -> &Arc<B> {
        &self.bucket
    }

    /// Its master keys, as now.
    pub fn keys(&self) -> Arc<MasterKeys> {
        self.shared.keys.lock().unwrap().clone()
    }

    /// cladefs: has it use `keys` from its next KEK object on (board 8487): its KEKs held stay, as
    /// they are the same whatever key wraps their objects.
    fn set_keys(&self, keys: Arc<MasterKeys>) {
        *self.shared.keys.lock().unwrap() = keys;
    }

    /// cladefs: refuses removing `removed`, of its master keys, its bucket numbered `number`, while
    /// a KEK object in it is under one (its tenant would open no cell here once its KEK was read
    /// again). Caller holds `self.shared.sealing` exclusively so no KEK object is made under a
    /// removed key concurrently across any bucket sharing `self.shared` (hotbed review 117).
    async fn check_unsealed(&self, number: u16, removed: &[MasterKeyId]) -> Result<(), Unreloaded> {
        let name = format!("bucket {number}");
        match sealed_under(&*self.bucket, removed, &name).await? {
            None => Ok(()),
            Some((tenant, id)) => Err(Unreloaded::InUse(format!(
                "{name}: tenant {tenant}'s KEK object is under master key {id}: rotate them under \
                 another first (cladefs-gc --rotate-master-key), then remove it"
            ))),
        }
    }

    /// Shreds `tenant` ([`destroy`]), and forgets its KEK here.
    pub async fn destroy(&self, tenant: u64) -> Result<Destroyed, bucket::Refused> {
        let destroyed = destroy(&*self.bucket, tenant).await;
        self.forget(tenant);
        destroyed
    }

    /// `tenant`'s KEK: as held, if fresh; else read from its object, or, if it has none and
    /// `make`, made. Refused if the object is a tombstone, or missing and not to be made: the
    /// tenant is destroyed.
    async fn kek(&self, tenant: u64, make: bool) -> Result<Arc<TenantKek>, Error> {
        let (read, generation, _reading) = {
            let mut held = self.held.lock().unwrap();
            if let Some(kept) = held.tenants.get(&tenant)
                && kept.read.elapsed() < self.fresh_for
            {
                return Ok(kept.kek.clone());
            }
            held.reading += 1;
            (Instant::now(), held.generation, Reading(&self.held))
        };
        let kek = self.read(tenant, make).await;
        let mut held = self.held.lock().unwrap();
        if held.forgotten.get(&tenant).is_some_and(|&forgotten| forgotten > generation) {
            return Err(Error::Io {
                tenant,
                source: std::io::Error::new(
                    std::io::ErrorKind::Interrupted,
                    "the bucket KMS cache was invalidated during a KEK read",
                ),
            });
        }
        match &kek {
            Ok(kek) => held.tenants.insert(tenant, Held { kek: kek.clone(), read }),
            // Unread: none held, so that the next asks again; the error is the caller's.
            Err(_) => held.tenants.remove(&tenant),
        };
        kek
    }

    /// `tenant`'s KEK, read from its object; or, none there and `make`, made, create-only. A create
    /// finding another host's object there takes that.
    async fn read(&self, tenant: u64, make: bool) -> Result<Arc<TenantKek>, Error> {
        let key = layout::kek(tenant);
        let refused = |refused| refused_kms(tenant, refused);
        if let Some(object) = bucket::get(&*self.bucket, &key).await.map_err(refused)? {
            return self.opened(tenant, &object.bytes);
        }
        // A key wrapped under a KEK names one that was there: deleted since, by someone other than
        // `destroy`.
        if !make {
            return Err(Error::Destroyed { tenant });
        }
        check_writable_refused(&*self.bucket, &key).await.map_err(refused)?;
        let kek = TenantKek::random();
        // Held until its create is answered: no reload removes its key meanwhile.
        let _sealing = self.shared.sealing.read().await;
        let keys = self.keys();
        let newest = keys.newest();
        let sealed = KekObject::seal(newest, tenant, &kek);
        match bucket::create(&*self.bucket, &key, sealed).await.map_err(refused)? {
            Created::Created(_) => {
                log::info!(
                    "cladefs: tenant {tenant}: its KEK made, {key}, under master key {}",
                    newest.id()
                );
                Ok(Arc::new(kek))
            }
            Created::Exists(object) => self.opened(tenant, &object.bytes),
        }
    }

    /// The KEK of `bytes`, `tenant`'s KEK object, unwrapped by one of its master keys.
    fn opened(&self, tenant: u64, bytes: &[u8]) -> Result<Arc<TenantKek>, Error> {
        KekObject::decode(tenant, bytes)?.open(&self.keys()).map(Arc::new)
    }
}

impl<B: Bucket> Kms for BucketKms<B> {
    async fn wrap(&self, tenant: u64, key: &Secret) -> Result<Wrapped, Error> {
        let identity = self.identity(tenant, false).await?;
        let kek = self.kek(tenant, true).await?;
        Ok(formats::wrap(tenant, identity, &kek, key))
    }

    async fn unwrap(&self, tenant: u64, wrapped: &Wrapped) -> Result<Secret, Error> {
        let unauthentic = |source| Error::Unauthentic { tenant, source };
        let (of, kept_in, id) = formats::kek_of(wrapped).map_err(unauthentic)?;
        if of != tenant {
            return Err(unauthentic(Unauthentic("a wrapped key, wrapped for another tenant")));
        }
        // Another bucket's key says nothing of the tenant's KEK here: never read as destroyed. A
        // key bound to no bucket (0) was wrapped before its bucket had an identity.
        let mut identity = self.identity(tenant, false).await?;
        if kept_in != 0 && kept_in != identity && identity == 0 {
            // Given one since, perhaps.
            identity = self.identity(tenant, true).await?;
        }
        if kept_in != 0 && kept_in != identity {
            return Err(Error::Elsewhere { tenant, bucket: kept_in });
        }
        let identity = kept_in;
        let mut kek = self.kek(tenant, false).await?;
        if kek.id != id {
            // Held from before its object changed, perhaps: read it again.
            self.forget(tenant);
            kek = self.kek(tenant, false).await?;
        }
        formats::unwrap(tenant, identity, &kek, wrapped).map_err(unauthentic)
    }

    fn forget(&self, tenant: u64) {
        let mut held = self.held.lock().unwrap();
        held.generation += 1;
        let generation = held.generation;
        if held.reading > 0 {
            held.forgotten.insert(tenant, generation);
        }
        held.tenants.remove(&tenant);
    }

    fn prewrap(&self) -> bool {
        false
    }
}

/// cladefs: what the KMS answers when the bucket refuses `tenant`'s KEK object's request for good
/// (board 5861): the KMS failed, as it does when out of reach, saying why, never a revocation.
fn refused_kms(tenant: u64, refused: bucket::Refused) -> Error {
    let kind = match refused.refusal {
        bucket::Refusal::Denied => std::io::ErrorKind::PermissionDenied,
        bucket::Refusal::Request => std::io::ErrorKind::InvalidInput,
        bucket::Refusal::Unreadable => std::io::ErrorKind::InvalidData,
        bucket::Refusal::NoBucket(_) => std::io::ErrorKind::NotFound,
        bucket::Refusal::BelowWriteFloor { .. } => std::io::ErrorKind::Unsupported,
    };
    Error::Io { tenant, source: std::io::Error::new(kind, refused) }
}

/// Holds `bucket` to this build's write floor before a bucket-KMS write, a level below it
/// answered as [`bucket::Refusal::BelowWriteFloor`]. A bucket below the floor when its gates were
/// last read has them read again first ([`crate::gates::check_member_writable`]): a `ByBucket`
/// keeps a member's `BucketKms` for as long as it runs, and a bucket ratcheted since is written
/// with no restart (review 1457 #6289). At or above the floor nothing is asked of the bucket: a
/// level only rises.
async fn check_writable_refused(bucket: &impl Bucket, key: &str) -> Result<(), bucket::Refused> {
    use ::formats::GateError;
    let refuse = |refusal| bucket::Refused::of(key, refusal);
    match crate::gates::check_member_writable(bucket, true).await {
        Ok(()) => Ok(()),
        Err(crate::Error::Gates(GateError::BelowWriteFloor { gated, floor })) => {
            Err(refuse(bucket::Refusal::BelowWriteFloor { gated, floor }))
        }
        Err(crate::Error::Refused(refused)) => Err(refused),
        Err(crate::Error::Gates(_)) => Err(refuse(bucket::Refusal::Unreadable)),
        // Its gates unread this time: the bucket is below the floor as they were last read, and
        // the write is refused as that; the next write asks again.
        Err(err) => {
            log::warn!("bucket: reading its gates again, for {key}: {err}");
            Err(refuse(bucket::Refusal::BelowWriteFloor {
                gated: bucket.ratchet().storage(),
                floor: ::formats::gates::OLDEST_WRITABLE_STORAGE,
            }))
        }
    }
}

/// What [`destroy`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Destroyed {
    /// It put the tombstone there: the tenant's KEK is destroyed, or, had it none, never made.
    Now,
    /// One was there already.
    Already,
}

/// Shreds `tenant` in `bucket` (doc-16, Shredding): its KEK object replaced by a tombstone, by a
/// conditional update, or created one if it has none, so that it is never made a KEK. Needs no
/// master key. Every host reading it from then on refuses the tenant as destroyed: those holding
/// its KEK within [`FRESH_FOR`], or at once once told (`ForgetTenantKeys`). Only as strong as the
/// bucket keeps no older version of the object: with versioning on, a lifecycle rule must expire
/// non-current versions of `tenants/<tenant>/kek`. cladefs: refused by the bucket, [`bucket::Refused`]
/// (board 5861).
pub async fn destroy(bucket: &impl Bucket, tenant: u64) -> Result<Destroyed, bucket::Refused> {
    let key = layout::kek(tenant);
    check_writable_refused(bucket, &key).await?;
    loop {
        let Some(object) = bucket::get(bucket, &key).await? else {
            match bucket::create(bucket, &key, KekObject::tombstone(tenant)).await? {
                Created::Created(_) => return Ok(Destroyed::Now),
                Created::Exists(_) => continue,
            }
        };
        // A KEK object, or bytes that are none: a tombstone in their place all the same.
        if let Ok(KekObject::Tombstone { .. }) = KekObject::decode(tenant, &object.bytes) {
            return Ok(Destroyed::Already);
        }
        let tombstone = KekObject::tombstone(tenant);
        match bucket::update(bucket, &key, tombstone, &object.meta.version).await? {
            Updated::Updated(_) => return Ok(Destroyed::Now),
            Updated::Changed => {}
        }
    }
}

/// cladefs: shreds `tenant` across `home` and every other bucket recorded in its registry (and the
/// root bucket's registry), needing **no master key**: replaces `tenants/<tenant>/kek` with a
/// tombstone in every bucket under a bucket KMS, records any bucket under a named external KMS in
/// [`Shredded::named`] without opening it, and records any unreachable/failing bucket in
/// [`Shredded::failed`]. Once at least one bucket is tombstoned, publishes
/// [`crate::events::Publish::TenantShredded`] to the root bucket's `events` object so every extent
/// daemon halts open cells and `cladefs-gc` reaps the tenant's cells without host fan-out.
pub async fn shred_buckets(
    home: &RoutedBucket,
    vars: &Vars,
    tenant: u64,
    wait: Duration,
) -> Shredded {
    shred_buckets_inner(home, None, vars, tenant, wait).await
}

/// Selects the named external KMS URL for a bucket given its optional registry `entry` and scoped
/// `vars`, returning `Ok(Some((url, recorded_in_registry)))` for an external KMS, `Ok(None)` for a
/// bucket-local `BucketKms`, or `Err(why)` on conflicting registry metadata (board 15296, review
/// 272 #1519). Shared between wrapping (`ByBucket::other`) and shredding (`shred_buckets_inner`)
/// so both always choose the same backend.
fn select_named_kms<'a>(
    entry: Option<&'a identity::Entry>,
    vars: &'a Vars,
) -> Result<Option<(&'a str, bool)>, String> {
    if let Some(entry) = entry {
        match (entry.details.kms.as_deref(), entry.details.master_key_id.as_deref()) {
            (Some(url), Some(master)) => {
                return Err(format!(
                    "bucket {} registry entry sets both kms ({url}) and master_key_id ({master})",
                    entry.number
                ));
            }
            (Some(recorded_url), None) => {
                // If this host locally configured a KMS URL whose portable identity matches the
                // recorded pin, prefer the host's URL (`Origin::Host`) so host-local `ca=`/`keys=`
                // options remain active and share the cached client (review 427 #2659).
                if let Some(host_url) = vars.get(KMS_VAR)
                    && kms::portable_url(host_url) == kms::portable_url(recorded_url)
                {
                    return Ok(Some((host_url, false)));
                }
                return Ok(Some((recorded_url, true)));
            }
            (None, Some(_)) => return Ok(None),
            (None, None) => {}
        }
    }
    Ok(vars.get(KMS_VAR).map(|url| (url, false)))
}

/// Shared keyless multi-bucket shredding core used by both [`shred_buckets`] and
/// [`ByBucket::shred`]. When `own_override` is `Some`, it overrides the home bucket's KMS kind
/// (used by [`ByBucket::shred`] so its constructed `HostKms` matches tests without env vars).
async fn shred_buckets_inner(
    home: &RoutedBucket,
    own_override: Option<Option<&str>>,
    vars: &Vars,
    tenant: u64,
    wait: Duration,
) -> Shredded {
    let mut shredded = Shredded::default();
    let found = identity::get(&*home.own()).await;
    let mut registries = Vec::new();
    let home_registry = identity::registry_once(&*home.own()).await;
    match &home_registry {
        Ok(reg) => registries.push(reg.clone()),
        Err(err) => shredded.failed.push((identity::ROOT, format!("the registry: {err}"))),
    }
    // The home bucket's number, as a booting host establishes it: its identity; with none, the
    // root a formatting's registry records (`identity::format` writes the registry first, board
    // 16149, review 675 #4252), or the identity read again once its registry records more buckets
    // (review 682 #4300). Neither telling, its KMS is unknown and nothing is destroyed in it.
    let own = match (found, &home_registry) {
        (Ok(Some(found)), _) => Ok(Some(found.number)),
        (Err(why), _) => Err(format!("the host's bucket's identity: {why}")),
        // The registry's error is in `failed` already, from its read above.
        (Ok(None), Err(_)) => Err("the host's bucket's identity: none, its registry unread".into()),
        (Ok(None), Ok(None)) => Ok(None),
        (Ok(None), Ok(Some(registry))) => match identity::formatting(registry) {
            Some(entry) => Ok(Some(entry.number)),
            None => match identity::get(&*home.own()).await {
                Ok(Some(found)) => Ok(Some(found.number)),
                Ok(None) => Err(format!(
                    "the host's bucket's identity: none, its registry recording {} buckets",
                    registry.buckets.len()
                )),
                Err(why) => Err(format!("the host's bucket's identity: {why}")),
            },
        },
    };
    let (own, home_known) = match own {
        // Its registry unread, the KMS its entry pins is unknown, whatever its identity says
        // (review 687 #4306): its failure said above, nothing destroyed in it.
        Ok(own) => (own, home_registry.is_ok()),
        Err(why) => {
            shredded.failed.push((NAMED, why));
            (None, false)
        }
    };
    if own.is_some_and(|n| n != identity::ROOT) {
        match home.numbered(identity::ROOT).await {
            Ok(root) => match identity::registry_once(&*root).await {
                Ok(reg) => registries.push(reg),
                Err(err) => shredded.failed.push((identity::ROOT, format!("the registry: {err}"))),
            },
            Err(err) => shredded.failed.push((identity::ROOT, err.to_string())),
        }
    }

    let entry_of = |number: u16| -> Option<identity::Entry> {
        registries.iter().rev().flatten().find_map(|reg| reg.bucket(number).cloned())
    };

    // Determine whether the home bucket is under a named external KMS or a bucket KMS using the
    // same effective numbered home scope as boot (`vars.numbered(n)`) (board 15296, review 272
    // #1519, review 430 #2683). On an unpinned home bucket, also check global `vars` so a bucket
    // that auto-formatted on first cell creation under a global named KMS is never treated as a
    // bucket KMS while the external KEK still lives (review 431 #2699).
    let own_num = own.unwrap_or(NAMED);
    let own_entry = own.and_then(&entry_of);
    let own_vars = own.map(|n| vars.numbered(n));
    let effective_own_vars = own_vars.as_ref().unwrap_or(vars);
    let own_selected = match own_override {
        Some(named) => Ok(named.map(str::to_owned)),
        None => match select_named_kms(own_entry.as_ref(), effective_own_vars) {
            Ok(Some((u, _))) => Ok(Some(u.to_owned())),
            Ok(None) => {
                select_named_kms(own_entry.as_ref(), vars).map(|opt| opt.map(|(u, _)| u.to_owned()))
            }
            Err(why) => Err(why),
        },
    };
    // Preflight every destination (home, every bucket-KMS member, and the root events authority)
    // against this build's write floor before writing to any bucket, so a floor refusal leaves no
    // tenant half shredded.
    let mut floor_refused = false;
    let mut home_ready = false;
    match own_selected {
        // Its backend unknown: nothing destroyed in it, its failure said above.
        _ if !home_known => {}
        Err(why) => shredded.failed.push((own_num, why)),
        Ok(Some(url)) => shredded.named.push((own_num, url)),
        Ok(None) => match crate::gates::load_for_writer(&*home.own(), home.own().ratchet()).await {
            Ok(_) => home_ready = true,
            Err(err @ crate::Error::Gates(_)) => {
                floor_refused = true;
                shredded.failed.push((own_num, format!("its format gates: {err}")));
            }
            Err(err) => shredded.failed.push((own_num, format!("its format gates: {err}"))),
        },
    }

    let mut numbers = BTreeSet::new();
    for reg in registries.iter().flatten() {
        numbers.extend(reg.buckets.iter().map(|e| e.number));
    }
    let others = numbers.into_iter().filter(|&number| Some(number) != own);
    enum MemberPreflight {
        Ready(Arc<ObjectBucket>),
        Named(String),
        GateRefused(String),
        Failed(String),
    }
    let preflighting = others.map(|number| {
        let entry = entry_of(number);
        async move {
            let bucket_vars = vars.numbered(number);
            let selected = match select_named_kms(entry.as_ref(), &bucket_vars) {
                Ok(selected) => selected,
                Err(why) => return (number, MemberPreflight::Failed(why)),
            };
            if let Some((url, _)) = selected {
                return (number, MemberPreflight::Named(url.to_owned()));
            }
            let work = async {
                match home.numbered_writable(number).await {
                    Ok(member) => MemberPreflight::Ready(member),
                    Err(err @ crate::Error::Gates(_)) => {
                        MemberPreflight::GateRefused(format!("the bucket: {err}"))
                    }
                    Err(err) => MemberPreflight::Failed(format!("the bucket: {err}")),
                }
            };
            // Timeout Elapsed error: recorded in `shredded.failed` so the caller knows to retry.
            let outcome = match tokio::time::timeout(wait, work).await {
                Ok(outcome) => outcome,
                Err(_elapsed) => MemberPreflight::Failed(format!("no answer within {wait:?}")),
            };
            (number, outcome)
        }
    });
    let mut ready_members: Vec<(u16, Arc<ObjectBucket>)> = Vec::new();
    for (number, outcome) in futures::future::join_all(preflighting).await {
        match outcome {
            MemberPreflight::Ready(member) => ready_members.push((number, member)),
            MemberPreflight::Named(url) => shredded.named.push((number, url)),
            MemberPreflight::GateRefused(why) => {
                floor_refused = true;
                shredded.failed.push((number, why));
            }
            MemberPreflight::Failed(why) => shredded.failed.push((number, why)),
        }
    }

    // And the root's events authority, before any bucket is modified, whenever a bucket-KMS
    // destination would be tombstoned: whatever else of the root failed above (its registry
    // unread, its KMS unknown), which says nothing of its level (review 1457 #6288). Unreached,
    // its level is unknown: the tombstones are written all the same, as an outage never held a
    // shred back, and the event is the retry's to publish.
    let mut events_auth: Option<Arc<ObjectBucket>> = None;
    if home_ready || !ready_members.is_empty() {
        match tokio::time::timeout(wait, crate::events::authority_writable(home)).await {
            Ok(Ok(auth)) => events_auth = Some(auth),
            Ok(Err(err @ crate::Error::Gates(_))) => {
                floor_refused = true;
                shredded.failed.push((identity::ROOT, format!("events authority: {err}")));
            }
            Ok(Err(err)) => {
                shredded.failed.push((identity::ROOT, format!("events authority: {err}")));
            }
            Err(_elapsed) => {
                shredded.failed.push((identity::ROOT, format!("events: no answer within {wait:?}")))
            }
        }
    }

    if floor_refused {
        return shredded;
    }

    if home_ready {
        // Its `formats` first, as this build writes it before any other object of a bucket
        // (board 16149, review 675 #4253): a tombstone alone in a new bucket would make it pass
        // for pre-ratchet to its first daemon.
        match crate::gates::ensure_formatted(&*home.own()).await {
            Ok(_) => shredded.destroying(own_num, destroy(&*home.own(), tenant).await),
            Err(err) => shredded.failed.push((own_num, format!("its format gates: {err}"))),
        }
    }

    let shredding = ready_members.into_iter().map(|(number, member)| async move {
        let within = tokio::time::timeout(wait, destroy(&*member, tenant)).await;
        let out_of_reach = || format!("no answer within {wait:?}");
        (number, within.map_err(|_| out_of_reach()))
    });
    for (number, shred) in futures::future::join_all(shredding).await {
        match shred {
            Err(why) => shredded.failed.push((number, why)),
            Ok(destroyed) => shredded.destroying(number, destroyed),
        }
    }

    // Publish TenantShredded to the root bucket's `events` object once at least one bucket was
    // tombstoned so every extent daemon halts open cells and `cladefs-gc` reaps the tenant.
    // Its authority unreached above, its failure is said there already.
    if let Some(auth) = events_auth
        && !shredded.destroyed.is_empty()
    {
        let publish = async {
            crate::events::publish(&*auth, crate::events::Publish::TenantShredded(tenant))
                .await
                .map(drop)
                .map_err(|err| format!("publishing events: {err}"))
        };
        match tokio::time::timeout(wait, publish).await {
            Ok(Ok(())) => {}
            Ok(Err(why)) => shredded.failed.push((identity::ROOT, why)),
            // Timeout Elapsed error: recorded in `shredded.failed` so the caller knows to retry.
            Err(_elapsed) => {
                shredded.failed.push((identity::ROOT, format!("events: no answer within {wait:?}")))
            }
        }
    }

    shredded
}

/// What [`rotate`] did, tenant by tenant.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Rotated {
    /// KEK objects it rewrapped under the newest master key.
    pub rewrapped: usize,
    /// KEK objects under it already.
    pub newest: usize,
    /// Tombstones: tenants shredded.
    pub destroyed: usize,
    /// KEK objects it could not open, each refusal naming its tenant: under a master key none of
    /// those given, or not KEK objects. Left as they are.
    pub refused: Vec<String>,
}

/// Rewraps every tenant's KEK object in `bucket` under the newest of `keys` (doc-16, The bucket
/// KMS): each one under an older key, one of `keys`, by a conditional update, read again and done
/// again if another changed it meanwhile. The KEKs stay as they are. Once done, refusing none,
/// hosts need the newest key alone: the others may be dropped from `CLADEFS_MASTER_KEY`, once the
/// registry of buckets records it too ([`rotate_recorded`], which hosts of other buckets go by,
/// board 8483). Tenants
/// are listed a page at a time; done again, it rewraps nothing more. cladefs: refused by the bucket,
/// [`bucket::Refused`] (board 5861), what it rewrapped before rewrapped.
pub async fn rotate<B: Bucket>(bucket: &B, keys: &MasterKeys) -> Result<Rotated, bucket::Refused> {
    check_writable_refused(bucket, layout::TENANTS).await?;
    let mut rotated = Rotated::default();
    let mut tenants = std::pin::pin!(bucket::prefixes(bucket, layout::TENANTS.to_owned()));
    while let Some(prefix) = tenants.next().await {
        let prefix = prefix?;
        let Some(tenant) = layout::tenant_of_prefix(&prefix) else { continue };
        let key = layout::kek(tenant);
        loop {
            let Some(object) = bucket::get(bucket, &key).await? else { break };
            let resealed = KekObject::decode(tenant, &object.bytes)
                .and_then(|kek| Ok((kek.resealed(keys)?, kek)));
            match resealed {
                Err(error) => rotated.refused.push(error.to_string()),
                Ok((None, KekObject::Tombstone { .. })) => rotated.destroyed += 1,
                Ok((None, KekObject::Kek { .. })) => rotated.newest += 1,
                Ok((Some(bytes), _)) => {
                    match bucket::update(bucket, &key, bytes, &object.meta.version).await? {
                        Updated::Updated(_) => rotated.rewrapped += 1,
                        Updated::Changed => continue,
                    }
                }
            }
            break;
        }
    }
    Ok(rotated)
}

/// cladefs: what [`rotate_recorded`] made of the registry of buckets (board 8483).
#[derive(Debug, PartialEq, Eq)]
pub enum Recorded {
    /// The rotation refused a KEK object: nothing recorded, the older master keys still needed.
    Refused,
    /// The bucket is in no registry, never formatted, or its entry records no master key: none to
    /// record.
    Unrecorded,
    /// Its entry records the newest master key, in the root's registry and in every bucket's copy
    /// but those that failed, by number, and why: recording again, a rotation run again, finishes
    /// them.
    Recorded { failed: Vec<(u16, String)> },
}

/// cladefs: [`rotate`] of `home`'s own bucket under `keys`; then, refusing none, the newest of
/// `keys` recorded as the master key of its tenants' KEKs in the registry of buckets (board 8483):
/// its entry in the root's registry, by a conditional update ([`identity::record_master_key`]),
/// then every bucket's copy ([`identity::spread`]), the root's first, each reached by `home`'s
/// routes, as its own hosts reach it. Hosts for which the bucket is another than their own choose
/// its bucket KMS by that entry, refusing it unless they hold the key it names ([`ByBucket`]),
/// and read it from their own bucket's copy first: left naming a key dropped from their
/// `CLADEFSD_BUCKET_<N>_CLADEFS_MASTER_KEY` since, they would refuse every cell of the bucket. An
/// entry recording no master key records none still (hotbed question 460). Refused by the bucket, or
/// the registry not to be read or written, says why.
pub async fn rotate_recorded<B: Bucket>(
    home: &RoutedBucket<B>,
    keys: &MasterKeys,
) -> Result<(Rotated, Recorded), String> {
    rotate_recorded_within(home, keys, SPREAD_WITHIN).await
}

/// cladefs: how long [`rotate_recorded`] waits for each bucket's copy of the registry to be
/// written before it says it failed, the bucket out of reach, as [`ByBucket::shred`] waits: the
/// bucket's requests are asked again until it answers, and one out of reach would hold the rest
/// (hotbed review 47). Recording again finishes it.
pub const SPREAD_WITHIN: Duration = Duration::from_secs(30);

/// [`rotate_recorded`], waiting `within` for each copy.
async fn rotate_recorded_within<B: Bucket>(
    home: &RoutedBucket<B>,
    keys: &MasterKeys,
    within: Duration,
) -> Result<(Rotated, Recorded), String> {
    let own = home.own();
    let rotated = rotate(&*own, keys).await.map_err(|err| err.to_string())?;
    if !rotated.refused.is_empty() {
        return Ok((rotated, Recorded::Refused));
    }
    let registry = |err: crate::Error| format!("the registry of buckets: {err}");
    let Some(ours) = identity::get(&*own).await.map_err(registry)? else {
        return Ok((rotated, Recorded::Unrecorded));
    };
    let root = match ours.number {
        identity::ROOT => own.clone(),
        _ => home.numbered_writable(identity::ROOT).await.map_err(registry)?,
    };
    let newest = keys.newest().id().to_string();
    let recorded = identity::record_master_key(&*root, ours.number, &newest).await;
    let Some(recorded) = recorded.map_err(registry)? else {
        return Ok((rotated, Recorded::Unrecorded));
    };
    // Every copy at once, each within `within`.
    let (recorded, own, root) = (&recorded, &own, &root);
    let spreads = recorded.buckets.iter().map(|entry| async move {
        let spread = async {
            let bucket = match entry.number {
                number if number == ours.number => own.clone(),
                identity::ROOT => root.clone(),
                number => home.numbered_writable(number).await?,
            };
            identity::spread(recorded, &*bucket).await
        };
        let spread = match tokio::time::timeout(within, spread).await {
            Ok(spread) => spread.map_err(|err| err.to_string()),
            Err(_) => Err(format!("no answer within {within:?}")),
        };
        (entry.number, spread)
    });
    let spread = futures::future::join_all(spreads).await;
    let failed = spread.into_iter().filter_map(|(number, spread)| Some((number, spread.err()?)));
    Ok((rotated, Recorded::Recorded { failed: failed.collect() }))
}

/// A host's KMS, as [`from_env`] chose it.
pub enum HostKms<B> {
    /// The one `CLADEFS_KMS` names, by its URL.
    Named(String, kms::Shared),
    /// The bucket KMS, over the host's bucket.
    Bucket(Arc<BucketKms<B>>),
}

impl<B: Bucket> HostKms<B> {
    /// It, as a host holds any KMS.
    pub fn shared(&self) -> kms::Shared {
        match self {
            Self::Named(_, kms) => kms.clone(),
            Self::Bucket(kms) => kms.clone(),
        }
    }

    /// The bucket KMS, if it is that.
    pub fn bucket(&self) -> Option<&Arc<BucketKms<B>>> {
        match self {
            Self::Named(..) => None,
            Self::Bucket(kms) => Some(kms),
        }
    }

    /// Verifies this already-selected host KMS against a formatted home bucket's registry entry
    /// (review 424 #2635, #2639).
    pub fn verify_home_entry(&self, entry: &identity::Entry) -> Result<(), String> {
        match (entry.details.kms.as_deref(), entry.details.master_key_id.as_deref()) {
            (Some(url), Some(master)) => Err(format!(
                "bucket {} registry entry sets both kms ({url}) and master_key_id ({master})",
                entry.number
            )),
            (Some(recorded_kms), None) => match self {
                Self::Named(host_kms, _) => {
                    if kms::portable_url(host_kms) != kms::portable_url(recorded_kms) {
                        Err(format!(
                            "home bucket {} pins KMS {recorded_kms:?}, but host configured \
                             {host_kms:?}",
                            entry.number
                        ))
                    } else {
                        Ok(())
                    }
                }
                Self::Bucket(_) => Err(format!(
                    "home bucket {} pins external KMS {recorded_kms:?}, but host configured \
                     bucket KMS (master key)",
                    entry.number
                )),
            },
            (None, Some(recorded_master)) => match self {
                Self::Named(host_kms, _) => Err(format!(
                    "home bucket {} pins bucket KMS master key {recorded_master:?}, but host \
                     configured external KMS {host_kms:?}",
                    entry.number
                )),
                Self::Bucket(bk) => {
                    let keys = bk.keys();
                    if keys.ids().iter().any(|held| held.to_string() == recorded_master) {
                        Ok(())
                    } else {
                        Err(format!(
                            "home bucket {} pins master key {recorded_master}, which this host has \
                             not (it has {})",
                            entry.number,
                            keys.named_ids()
                        ))
                    }
                }
            },
            (None, None) => Ok(()),
        }
    }
}

/// Why a host has no KMS ([`from_env`]): neither variable gives one. Every cell is encrypted
/// (TASK-411.28), so a process that opens cells refuses to start so, saying this.
pub fn no_kms() -> String {
    format!(
        "no KMS: {KMS_VAR} names none, and neither {MASTER_KEY_VAR} nor {MASTER_KEY_FILE_VAR} \
         gives a master key; every cell is encrypted (doc-16): set {KMS_VAR} to a KMS's URL, or \
         {MASTER_KEY_VAR} to a master key (openssl rand -hex 32) to keep tenants' KEKs in the \
         bucket"
    )
}

/// The KMS a host's environment chooses, the one place every process that opens cells asks
/// (cladefsd, cladefsctl, the cladefs CLI's mounts through `cladefs::bucket::kms`;
/// `cladefs-gc-fill`): the KMS [`KMS_VAR`] names, if it names one; else, given master keys
/// (`CLADEFS_MASTER_KEY` or `CLADEFS_MASTER_KEY_FILE`), the bucket KMS over `bucket()`, the host's
/// bucket; else refused ([`no_kms`]), as every cell is encrypted (TASK-411.28). A KMS named, or
/// master keys given, that can't be had is refused, saying why, never what a key holds.
pub fn from_env<B: Bucket>(
    bucket: impl FnOnce() -> Result<Arc<B>, String>,
) -> Result<HostKms<B>, String> {
    from_vars(&Vars::from_env()?, bucket)
}

/// cladefs: selects and validates the host's home-bucket KMS against the bucket's registry entry
/// (if the bucket is formatted and pins `kms` or `master_key_id`, board 15645):
///
/// - Registry pins `kms`:
///   - Host sets a different `[kms].url` -> refused.
///   - Host sets matching `[kms].url` -> opens under [`Origin::Host`].
///   - Host configures bucket KMS (master key) instead -> refused.
///   - Host sets neither -> derives the KMS from the bucket registry under [`Origin::Recorded`]
///     validated against the host's [`Trust`] allowlists.
/// - Registry pins `master_key_id`:
///   - Host sets `[kms].url` -> refused.
///   - Host's master keys do not contain that ID -> refused.
///   - Otherwise opens [`HostKms::Bucket`] over the home bucket.
/// - Registry sets both `kms` and `master_key_id` -> refused (conflicting metadata).
/// - Registry is absent or pins neither -> falls back to [`from_vars`].
pub fn for_home_bucket<B: Bucket>(
    entry: Option<&identity::Entry>,
    vars: &Vars,
    bucket: impl FnOnce() -> Result<Arc<B>, String>,
) -> Result<HostKms<B>, String> {
    let Some(entry) = entry else {
        return from_vars(vars, bucket);
    };
    match (entry.details.kms.as_deref(), entry.details.master_key_id.as_deref()) {
        (Some(url), Some(master)) => Err(format!(
            "bucket {} registry entry sets both kms ({url}) and master_key_id ({master})",
            entry.number
        )),
        (Some(recorded_kms), None) => {
            if let Some(host_kms) = vars.get(KMS_VAR) {
                if kms::portable_url(host_kms) != kms::portable_url(recorded_kms) {
                    return Err(format!(
                        "home bucket {} pins KMS {recorded_kms:?}, but host configured {host_kms:?}",
                        entry.number
                    ));
                }
                let kms = named(vars, host_kms, Origin::Host, KMS_VAR, None)?;
                Ok(HostKms::Named(host_kms.to_owned(), kms))
            } else if vars.get(MASTER_KEY_VAR).is_some() || vars.get(MASTER_KEY_FILE_VAR).is_some()
            {
                Err(format!(
                    "home bucket {} pins external KMS {recorded_kms:?}, but host configured \
                     bucket KMS (master key)",
                    entry.number
                ))
            } else {
                let trust = Trust::of(vars)?;
                let kms = named(
                    vars,
                    recorded_kms,
                    Origin::Recorded(&trust),
                    "the home bucket's registry",
                    None,
                )?;
                Ok(HostKms::Named(recorded_kms.to_owned(), kms))
            }
        }
        (None, Some(recorded_master)) => {
            if let Some(host_kms) = vars.get(KMS_VAR) {
                return Err(format!(
                    "home bucket {} pins bucket KMS master key {recorded_master:?}, but host \
                     configured external KMS {host_kms:?}",
                    entry.number
                ));
            }
            let keys = MasterKeys::from_vars(vars)?.ok_or_else(|| {
                format!(
                    "home bucket {} pins master key {recorded_master}, but neither \
                     {MASTER_KEY_VAR} nor {MASTER_KEY_FILE_VAR} is set",
                    entry.number
                )
            })?;
            if !keys.ids().iter().any(|held| held.to_string() == recorded_master) {
                return Err(format!(
                    "home bucket {} pins master key {recorded_master}, which this host has not \
                     (it has {})",
                    entry.number,
                    keys.named_ids()
                ));
            }
            let bucket = bucket().map_err(|why| {
                format!(
                    "{MASTER_KEY_VAR}: the bucket KMS keeps tenants' KEKs in the host's bucket: \
                     {why}"
                )
            })?;
            Ok(HostKms::Bucket(Arc::new(BucketKms::new(bucket, keys))))
        }
        (None, None) => from_vars(vars, bucket),
    }
}

/// cladefs: the same, of `vars`, the host's environment as it read it once ([`Vars::from_env`],
/// board 8593), which its [`ByBucket`] keeps.
pub fn from_vars<B: Bucket>(
    vars: &Vars,
    bucket: impl FnOnce() -> Result<Arc<B>, String>,
) -> Result<HostKms<B>, String> {
    match vars.get(KMS_VAR) {
        Some(url) => {
            let kms = named(vars, url, Origin::Host, KMS_VAR, None)?;
            Ok(HostKms::Named(url.to_owned(), kms))
        }
        None => over_bucket(vars, bucket),
    }
}

/// The KMS named by `url`, with the credentials `vars` give, sharing `keys=FILE` cells in `files`.
fn named(
    vars: &Vars,
    url: &str,
    origin: Origin,
    source: &str,
    files: Option<&kms::OverrideFiles>,
) -> Result<kms::Shared, String> {
    let given =
        [MASTER_KEY_VAR, MASTER_KEY_FILE_VAR].into_iter().find(|name| vars.get(name).is_some());
    if let Some(name) = given {
        log::warn!("cladefs: {name} is set, and unused: {source} names the KMS");
    }
    kms::from_url_with_files(url, vars, origin, files).map_err(|why| format!("{source}: {why}"))
}

/// cladefs: the bucket KMS over `bucket()`, given master keys, as [`from_vars`] chooses it when no
/// KMS is named; else refused ([`no_kms`]).
fn over_bucket<B: Bucket>(
    vars: &Vars,
    bucket: impl FnOnce() -> Result<Arc<B>, String>,
) -> Result<HostKms<B>, String> {
    let keys = MasterKeys::from_vars(vars)?.ok_or_else(no_kms)?;
    let bucket = bucket().map_err(|why| {
        format!("{MASTER_KEY_VAR}: the bucket KMS keeps tenants' KEKs in the host's bucket: {why}")
    })?;
    Ok(HostKms::Bucket(Arc::new(BucketKms::new(bucket, keys))))
}

/// cladefs: the KMSes of the buckets a host reaches (TASK-633.6; backlog doc-23, KMS per bucket),
/// each the one its own hosts use:
///
/// - the host's own bucket's, and the cells tests name (bucket number 0): the host's, as its
///   environment chose it ([`from_env`]);
/// - another bucket's: the KMS its entry in the registry of buckets names (`kms`, as `cladefsctl
///   add-bucket --kms` records it); else the one its variables name (`CLADEFS_KMS`, as
///   `CLADEFSD_BUCKET_<N>_CLADEFS_KMS` overrides it: [`Vars::numbered`]); else,
///   given master keys there (`CLADEFS_MASTER_KEY`, or `CLADEFSD_BUCKET_<N>_CLADEFS_MASTER_KEY`),
///   the bucket KMS over that bucket itself, its tenants' KEKs kept in it, refused unless the
///   master key its entry records (`master_key_id`), if any, is among them; else none, refusing
///   every call for its cells, never as a revocation.
///
/// Each reads its credentials from the variables of its bucket's own over the host's, a group at a
/// time ([`Vars::numbered`], board 8485). A KMS is named by its URL and whose credentials it calls
/// with, one for every bucket naming it with the host's, so that its refusal of a tenant refuses
/// the tenant in all of them and no other ([`keys::CachingKms`]), one of its own for a bucket with
/// credentials of its own; a bucket KMS by its bucket. A KMS URL its registry entry records reaches
/// what the host allows alone ([`Trust`], board 8525).
pub struct ByBucket {
    home: Arc<RoutedBucket>,
    own: HostKms<ObjectBucket>,
    /// Cache/identity key for `own`, credential-scoped when the home bucket was opened with
    /// bucket-specific credentials (`CLADEFSD_BUCKET_<N>_*`; review 430 #2681).
    own_key: KmsKey,
    /// The host's environment, as it read it once: the variables its KMSes read alone, zeroed when
    /// dropped (board 8593).
    vars: Arc<Vars>,
    /// The home bucket number used to open `own` at boot (immutable so `reload` always reads the
    /// same master-key scope as boot; review 430 #2682).
    boot_home_number: Option<u16>,
    /// The home bucket's number, cached once it has an identity (board 6400).
    own_number: Mutex<Option<u16>>,
    chosen: Mutex<BTreeMap<u16, Arc<OnceCell<Chosen>>>>,
    named: Mutex<HashMap<KmsKey, Arc<OnceCell<kms::Shared>>>>,
    /// Per-host shared `keys=FILE` override cells (board 10466): read once on first use and
    /// changed only by [`ByBucket::reload`].
    override_files: kms::OverrideFiles,
    /// Per-host shared master-key file cells (board 10466, hotbed review 117): read once on first
    /// use and changed only by [`ByBucket::reload`]. Weak so failed constructions leave no stale
    /// entry.
    master_key_files: Mutex<HashMap<PathBuf, Weak<SharedKeys>>>,
    /// How long [`ByBucket::shred`] waits for each other bucket: [`SHRED_WITHIN`], but in tests.
    shred_within: std::time::Duration,
    /// Held by a reload ([`ByBucket::reload`]): one at a time, so that what one checked is what it
    /// applies.
    reloading: tokio::sync::Mutex<()>,
}

/// Credential-aware client cache key for `url` under `vars` and optional bucket `number`.
/// A bucket with its own credentials gets a distinct key from the host's global credentials so
/// neither home nor member clients can ever leak credentials across the shared cache (board 8485,
/// review 430 #2681).
fn kms_key_for(vars: &Vars, number: Option<u16>, url: &str) -> KmsKey {
    if let Some(n) = number
        && vars.own_credentials(n, url)
    {
        KmsKey(format!("bucket {n}'s credentials: {url}").into())
    } else {
        KmsKey(url.into())
    }
}

impl ByBucket {
    /// The KMSes of the buckets `home`, the host's routed bucket, reaches, its own `own`, the
    /// others' chosen from the registry and `vars`, the host's environment ([`Vars::from_env`]).
    pub fn new(home: Arc<RoutedBucket>, own: HostKms<ObjectBucket>, vars: Arc<Vars>) -> Self {
        Self::with_home_number(home, own, vars, None)
    }

    /// Like [`Self::new`], knowing the home bucket's allocated number so a numbered
    /// `CLADEFSD_BUCKET_<N>_CLADEFS_MASTER_KEY_FILE` is registered for live reload (review 427
    /// #2656) and numbered home KMS credentials receive a distinct cache key (review 430 #2681).
    pub fn with_home_number(
        home: Arc<RoutedBucket>,
        own: HostKms<ObjectBucket>,
        vars: Arc<Vars>,
        home_number: Option<u16>,
    ) -> Self {
        let override_files = kms::OverrideFiles::default();
        let mut master_key_files = HashMap::new();
        let (own_key, named) = match &own {
            HostKms::Named(url, kms) => {
                if let Some(names) = kms.names_dyn() {
                    override_files.register(names);
                }
                let key = kms_key_for(&vars, home_number, url);
                (
                    key.clone(),
                    HashMap::from([(key, Arc::new(OnceCell::new_with(Some(kms.clone()))))]),
                )
            }
            HostKms::Bucket(kms) => {
                let home_vars = home_number.map(|n| vars.numbered(n));
                let effective = home_vars.as_ref().unwrap_or(&vars);
                if let Some(path) = effective.get(MASTER_KEY_FILE_VAR) {
                    master_key_files
                        .insert(PathBuf::from(path), Arc::downgrade(&kms.shared_keys()));
                }
                (KmsKey("the host's bucket KMS".into()), HashMap::new())
            }
        };
        Self {
            home,
            own,
            own_key,
            vars,
            boot_home_number: home_number,
            own_number: Mutex::new(home_number),
            chosen: Mutex::default(),
            named: Mutex::new(named),
            override_files,
            master_key_files: Mutex::new(master_key_files),
            shred_within: SHRED_WITHIN,
            reloading: tokio::sync::Mutex::new(()),
        }
    }

    /// Shreds `tenant` in every bucket it reaches (doc-16, Shredding; TASK-633.6): its KEK object
    /// replaced by a tombstone in each bucket under a bucket KMS ([`BucketKms::destroy`]), the
    /// host's own first, then each other bucket the registry records, its copy in the host's
    /// bucket and the root bucket's, the authority. A bucket under a KMS named by its URL keeps
    /// the tenant's KEK there, out of reach: destroyed there, out of band (doc-16). Says which.
    /// cladefs: the other buckets at once, each within [`SHRED_WITHIN`], the registries read once:
    /// a bucket out of reach, opened before or not, is said failed, and the others shredded
    /// all the same (board 5528).
    pub async fn shred(&self, tenant: u64) -> Shredded {
        let own_override = match &self.own {
            HostKms::Bucket(_) => Some(None),
            HostKms::Named(url, _) => Some(Some(url.as_str())),
        };
        let shredded =
            shred_buckets_inner(&self.home, own_override, &self.vars, tenant, self.shred_within)
                .await;
        if let HostKms::Bucket(kms) = &self.own {
            kms.forget(tenant);
        }
        let cached: Vec<Arc<BucketKms<ObjectBucket>>> = self
            .chosen
            .lock()
            .unwrap()
            .values()
            .filter_map(|chosen| chosen.get())
            .filter_map(|(_, kms)| kms.clone())
            .collect();
        for kms in cached {
            kms.forget(tenant);
        }
        shredded
    }

    /// The home bucket's number, cached once it has an identity (board 6400): `None` is never
    /// cached, because an unformatted bucket acquires an identity on first cell creation.
    async fn own_number(&self) -> Result<Option<u16>, String> {
        if let Some(own) = *self.own_number.lock().unwrap() {
            return Ok(Some(own));
        }
        let own = identity::get(&*self.home).await.map_err(|err| err.to_string())?;
        let own = own.map(|identity| identity.number);
        if let Some(number) = own {
            *self.own_number.lock().unwrap() = Some(number);
        }
        Ok(own)
    }

    /// cladefs: reloads the host's KMS configuration that reloads live (board 8487; doc-16, What
    /// reloads): the `keys` file of every KMS it holds that is named by a URL, and the master keys
    /// of every bucket KMS it holds, `CLADEFS_MASTER_KEY_FILE`'s (`CLADEFSD_BUCKET_<N>_`'s for
    /// bucket N's), each read again as at the start. Applied whole or not at all: refused, changing
    /// nothing, if a file is not to be read or holds what is not one ([`Unreloaded::Malformed`],
    /// naming it and its line); if it would lose what is in use ([`Unreloaded::InUse`]): a
    /// tenant's KEK renamed (an override added, changed or removed) while the tenant has cells in
    /// a bucket under that KMS, which would no longer open (board 2062), or a master key removed
    /// while the registry of buckets records it as its bucket's or a KEK object is under it; or if
    /// a bucket to check is out of reach ([`Unreloaded::Unreached`]). Its URLs, credentials and
    /// choice of KMS a bucket stay as they are: those are the process's for its life.
    ///
    /// What a host holds of what it renamed (its pools of new cell KEKs, wrapped under the old
    /// names) is its caller's to drop ([`crate::keys::CachingKms::renamed`]). The tenants' cells
    /// it checks are those of the buckets it reaches under each KMS so far: the host's own and
    /// those it asked for; every host reloads, and checks its own.
    pub async fn reload(&self) -> Result<Reloaded, Unreloaded> {
        let _one = self.reloading.lock().await;
        let mut staged = Vec::new();
        let mut override_texts = HashMap::new();
        let named: Vec<(KmsKey, kms::Shared)> = self
            .named
            .lock()
            .unwrap()
            .iter()
            .filter_map(|(key, kms)| Some((key.clone(), kms.get()?.clone())))
            .collect();
        for (key, kms) in &named {
            let Some(names) = kms.names_dyn() else { continue };
            let reread = names
                .reread_in(&mut override_texts)
                .map_err(|why| Unreloaded::Malformed(format!("{key}: {why}")))?;
            staged.extend(reread.map(|reread| (key.clone(), reread)));
        }
        let mut pending = Vec::new();
        let mut master_file_keys: HashMap<PathBuf, Arc<MasterKeys>> = HashMap::new();
        for (number, kms, own) in self.bucket_kmses_held().await? {
            let source = format!("bucket {number}'s bucket KMS");
            // Keep the exact boot-time numbered scope for the home bucket so reload never switches
            // a numbered home bucket onto global master keys (review 430 #2682).
            let numbered;
            let vars = match own {
                true => match self.boot_home_number {
                    Some(n) => {
                        numbered = self.vars.numbered(n);
                        &numbered
                    }
                    None => &*self.vars,
                },
                false => {
                    numbered = self.vars.numbered(number);
                    &numbered
                }
            };
            let given = match (vars.get(MASTER_KEY_VAR), vars.get(MASTER_KEY_FILE_VAR)) {
                (None, None) => {
                    return Err(Unreloaded::Malformed(format!(
                        "{source}: no master key given any more"
                    )));
                }
                (Some(_), Some(_)) => {
                    return Err(Unreloaded::Malformed(format!(
                        "{source}: both {MASTER_KEY_VAR} and {MASTER_KEY_FILE_VAR} are set: give \
                         the master keys one way"
                    )));
                }
                (Some(text), None) => Arc::new(
                    MasterKeys::parse(text, MASTER_KEY_VAR)
                        .map_err(|why| Unreloaded::Malformed(format!("{source}: {why}")))?,
                ),
                (None, Some(path)) => {
                    let path_buf = PathBuf::from(path);
                    match master_file_keys.get(&path_buf) {
                        Some(cached) => cached.clone(),
                        None => {
                            let loaded = Arc::new(MasterKeys::from_file(Path::new(path)).map_err(
                                |why| Unreloaded::Malformed(format!("{source}: {why}")),
                            )?);
                            master_file_keys.insert(path_buf, loaded.clone());
                            loaded
                        }
                    }
                }
            };
            let held = kms.keys();
            if given.ids() == held.ids() {
                continue;
            }
            let (given_ids, held_ids) = (given.ids(), held.ids());
            let added: Vec<_> =
                given_ids.iter().filter(|id| !held_ids.contains(id)).copied().collect();
            let removed: Vec<_> =
                held_ids.iter().filter(|id| !given_ids.contains(id)).copied().collect();
            pending.push((kms, given, MasterKeysReloaded { bucket: number, added, removed }));
        }
        // Acquire the shared sealing write fence once per unique SharedKeys cell that removes keys,
        // before checking any bucket (hotbed review 117). This blocks both existing and lazily
        // opened buckets sharing that file from sealing under a removed key until reload finishes.
        let mut fences: Vec<(Arc<SharedKeys>, tokio::sync::OwnedRwLockWriteGuard<()>)> = Vec::new();
        for (kms, _, changed) in &pending {
            if changed.removed.is_empty() {
                continue;
            }
            let shared = kms.shared_keys();
            if fences.iter().any(|(locked, _)| Arc::ptr_eq(locked, &shared)) {
                continue;
            }
            let label = format!("bucket {}'s KEK objects being made", changed.bucket);
            let guard = within(label, shared.sealing.clone().write_owned()).await?;
            fences.push((shared, guard));
        }
        // Re-scan held buckets AFTER acquiring the shared sealing fences so any bucket lazily
        // opened against one of those shared master-key files before the fence was acquired is
        // checked for unrecorded/sealed KEKs too (hotbed review 117).
        if !fences.is_empty() {
            for (number, kms, _) in self.bucket_kmses_held().await? {
                if pending.iter().any(|(_, _, changed)| changed.bucket == number) {
                    continue;
                }
                let shared = kms.shared_keys();
                let Some((_, given, sibling)) =
                    pending.iter().find(|(other, _, _)| Arc::ptr_eq(&other.shared_keys(), &shared))
                else {
                    continue;
                };
                pending.push((
                    kms,
                    given.clone(),
                    MasterKeysReloaded {
                        bucket: number,
                        added: sibling.added.clone(),
                        removed: sibling.removed.clone(),
                    },
                ));
            }
        }
        for (kms, _, changed) in &pending {
            if !changed.removed.is_empty() {
                self.unrecorded(changed.bucket, &changed.removed).await?;
                kms.check_unsealed(changed.bucket, &changed.removed).await?;
            }
        }
        for (key, staged) in &staged {
            for &tenant in staged.renamed() {
                self.cell_less(key, tenant).await?;
            }
        }
        let mut reloaded = Reloaded::default();
        for (_, staged) in &staged {
            reloaded.renamed.extend_from_slice(staged.renamed());
        }
        // One reload at a time (`reloading`), and only a reload swaps the overrides; instances
        // sharing one `keys=FILE` cell swap it once (board 10466).
        kms::Staged::apply_all(staged.into_iter().map(|(_, s)| s))
            .expect("reloads are one at a time");
        reloaded.renamed.sort_unstable();
        reloaded.renamed.dedup();
        // Swap every changed master-key cell while every fence is still held.
        for (kms, given, changed) in pending {
            kms.set_keys(given);
            log::warn!(
                "cladefs: bucket {}'s bucket KMS: master keys reloaded, now {}",
                changed.bucket,
                kms.keys().named_ids()
            );
            reloaded.master_keys.push(changed);
        }
        drop(fences);
        if !reloaded.renamed.is_empty() {
            log::warn!(
                "cladefs: the KMS's key overrides reloaded, renaming tenants {:?}",
                reloaded.renamed
            );
        }
        Ok(reloaded)
    }

    /// Every bucket KMS it holds, by its bucket's number (the host's own's, or [`NAMED`] if it has
    /// none yet), and whether it is the host's own, its master keys the host's variables' rather
    /// than its bucket's ([`Vars::numbered`]).
    async fn bucket_kmses_held(
        &self,
    ) -> Result<Vec<(u16, Arc<BucketKms<ObjectBucket>>, bool)>, Unreloaded> {
        let mut all = Vec::new();
        if let HostKms::Bucket(kms) = &self.own {
            let identity = "the host's bucket's identity".to_owned();
            let own = within(identity.clone(), self.own_number())
                .await?
                .map_err(|why| Unreloaded::Unreached(format!("{identity}: {why}")))?;
            all.push((own.unwrap_or(NAMED), kms.clone(), true));
        }
        all.extend(self.chosen.lock().unwrap().iter().filter_map(|(&number, chosen)| {
            let (_, kms) = chosen.get()?;
            Some((number, kms.as_ref()?.clone(), false))
        }));
        Ok(all)
    }

    /// Refuses removing `removed`, master keys of bucket `number`'s bucket KMS, while the registry
    /// of buckets records one as the bucket's (board 8483: hosts of other buckets choose it by
    /// that, and would refuse its cells).
    async fn unrecorded(&self, number: u16, removed: &[MasterKeyId]) -> Result<(), Unreloaded> {
        if number == NAMED {
            return Ok(());
        }
        let entry = match within(format!("bucket {number}"), self.entry(number)).await? {
            Ok(entry) => Some(entry),
            // Unrecorded: none to keep.
            Err(crate::Error::NoBucket(_)) => None,
            Err(err) => {
                let why = format!("bucket {number}: its entry in the registry: {err}");
                return Err(Unreloaded::Unreached(why));
            }
        };
        let recorded = entry.and_then(|entry| entry.details.master_key_id);
        match recorded.filter(|id| removed.iter().any(|key| key.to_string() == *id)) {
            None => Ok(()),
            Some(id) => Err(Unreloaded::InUse(format!(
                "bucket {number}: the registry of buckets records master key {id} as its tenants' \
                 KEKs': rotate them under another first (cladefs-gc --rotate-master-key), then \
                 remove it"
            ))),
        }
    }

    /// Refuses renaming `tenant`'s KEK in the KMS named `key` if the tenant has a cell in a bucket
    /// it reached under that KMS: the host's own, or another it asked for.
    async fn cell_less(&self, key: &KmsKey, tenant: u64) -> Result<(), Unreloaded> {
        let mut buckets = Vec::new();
        if matches!(&self.own, HostKms::Named(url, _) if *url == *key.0) {
            buckets.push(("the host's bucket".to_owned(), Ok(self.home.own())));
        }
        let others: Vec<u16> = (self.chosen.lock().unwrap().iter())
            .filter_map(|(&number, chosen)| {
                let ((of, _), _) = chosen.get()?;
                (of == key).then_some(number)
            })
            .collect();
        for number in others {
            let name = format!("bucket {number}");
            buckets.push((name.clone(), within(name, self.home.numbered(number)).await?));
        }
        for (bucket_name, bucket) in buckets {
            let unreached = |why: String| Unreloaded::Unreached(format!("{bucket_name}: {why}"));
            let bucket = bucket.map_err(|err| unreached(err.to_string()))?;
            let first =
                async { std::pin::pin!(crate::cell::of_tenant(&*bucket, tenant)).next().await };
            match within(bucket_name.clone(), first).await? {
                None => {}
                Some(Err(refused)) => return Err(unreached(refused.to_string())),
                Some(Ok(cell)) => {
                    return Err(Unreloaded::InUse(format!(
                        "{key}: tenant {tenant}'s KEK would be renamed, and it has cells in \
                         {bucket_name} ({cell} among them), whose KEKs are wrapped under its \
                         name now and would open no more (board 2062): keep its name"
                    )));
                }
            }
        }
        Ok(())
    }

    /// The host's own KMS, and its name.
    fn own(&self) -> (KmsKey, kms::Shared) {
        match &self.own {
            HostKms::Named(_, kms) => (self.own_key.clone(), kms.clone()),
            HostKms::Bucket(kms) => (self.own_key.clone(), kms.clone()),
        }
    }

    /// What the registry records of the bucket numbered `number`: its copy in the home bucket's
    /// root, or, for a number that copy lacks, the root bucket's registry, the authority, the root
    /// reached by the home bucket's routes, as its requests of the root's cells are. `NoBucket` for
    /// a number neither records. Each read asked once (board 5528).
    async fn entry(&self, number: u16) -> Result<identity::Entry, crate::Error> {
        let copy = identity::registry_once(&*self.home).await?;
        if let Some(entry) = copy.as_ref().and_then(|copy| copy.bucket(number)) {
            return Ok(entry.clone());
        }
        let ours = identity::get_once(&*self.home).await?.ok_or(crate::Error::NoBucket(number))?;
        let root = copy.as_ref().and_then(|copy| copy.bucket(identity::ROOT));
        if ours.number == identity::ROOT || root.is_none() {
            return Err(crate::Error::NoBucket(number));
        }
        let root = self.home.numbered(identity::ROOT).await?;
        let registry = identity::registry_once(&*root).await?;
        let entry = registry.as_ref().and_then(|registry| registry.bucket(number));
        entry.cloned().ok_or(crate::Error::NoBucket(number))
    }

    /// Master keys for a bucket's `vars`, reusing the shared per-host cell (keys and sealing
    /// fence) when `vars` names a master-key file another live bucket KMS on this host already
    /// loaded (board 10466, hotbed review 117).
    fn master_keys_for(&self, vars: &Vars) -> Result<Arc<SharedKeys>, String> {
        match (vars.get(MASTER_KEY_VAR), vars.get(MASTER_KEY_FILE_VAR)) {
            (None, None) => Err(no_kms()),
            (Some(_), Some(_)) => Err(format!(
                "both {MASTER_KEY_VAR} and {MASTER_KEY_FILE_VAR} are set: give the master keys \
                 one way"
            )),
            (Some(text), None) => {
                let keys = MasterKeys::parse(text, MASTER_KEY_VAR)?;
                Ok(SharedKeys::new(keys))
            }
            (None, Some(path)) => {
                let mut files = self.master_key_files.lock().unwrap();
                let key_path = Path::new(path);
                if let Some(shared) = files.get(key_path).and_then(Weak::upgrade) {
                    return Ok(shared);
                }
                let loaded = MasterKeys::from_file(key_path)?;
                let shared = SharedKeys::new(loaded);
                files.insert(key_path.to_path_buf(), Arc::downgrade(&shared));
                Ok(shared)
            }
        }
    }

    /// The KMS of the bucket numbered `number`, another than the host's, chosen (see the type).
    /// Its bucket KMS too, if it is that.
    async fn other(&self, number: u16) -> Result<Chosen, Unfound> {
        let entry = self.entry(number).await.map_err(|err| {
            let why = format!("its entry in the registry: {err}");
            // A read of the registry failing, asked once: the bucket out of reach, which says
            // nothing of its KMS (board 14562).
            match identity::unreached(&err) {
                true => Unfound::Unreached(why),
                false => Unfound::Refused(why),
            }
        })?;
        let vars = self.vars.numbered(number);
        if let Some((url, recorded)) =
            select_named_kms(Some(&entry), &vars).map_err(Unfound::Refused)?
        {
            let trust = recorded.then(|| Trust::of(&vars)).transpose()?;
            return Ok((self.named(number, &vars, url, trust.as_ref()).await?, None));
        }
        // The bucket is opened only when it keeps its tenants' KEKs (board 5528).
        let shared_keys = self.master_keys_for(&vars)?;
        let keys = shared_keys.keys.lock().unwrap().clone();
        if let Some(id) = &entry.details.master_key_id
            && !keys.ids().iter().any(|held| held.to_string() == *id)
        {
            let refused = format!(
                "its tenants' KEKs are kept under master key {id}, which this host has \
                 not (it has {}): CLADEFSD_BUCKET_{number}_{MASTER_KEY_VAR}",
                keys.named_ids()
            );
            return Err(Unfound::Refused(refused));
        }
        let bucket = self.home.numbered(number).await.map_err(|err| {
            let why = format!(
                "{MASTER_KEY_VAR}: the bucket KMS keeps tenants' KEKs in the host's bucket: \
                 the bucket: {err}"
            );
            // Its identity's read failing, asked once, as its registry entry's.
            match identity::unreached(&err) {
                true => Unfound::Unreached(why),
                false => Unfound::Refused(why),
            }
        })?;
        let kms = Arc::new(BucketKms::with_shared_keys(bucket, shared_keys));
        kms.identify(entry.id);
        let key = KmsKey(format!("the bucket KMS of bucket {number}").into());
        Ok(((key, kms.clone()), Some(kms)))
    }

    /// The instance for a URL and credentials, constructed once.
    async fn named(
        &self,
        number: u16,
        vars: &Vars,
        url: &str,
        trust: Option<&Trust>,
    ) -> Result<(KmsKey, kms::Shared), String> {
        // A bucket's own credentials give it a distinct name (board 8485, review 430 #2681).
        let key = kms_key_for(&self.vars, Some(number), url);
        let recorded = "the registry of buckets";
        if let Some(trust) = trust {
            // This bucket's trust can differ from that of the first caller, including the
            // host's own configuration. Authorize the recorded URL before sharing it.
            kms::check_recorded_url(url, trust).map_err(|why| format!("{recorded}: {why}"))?;
        }
        let (origin, source) = match trust {
            Some(trust) => (Origin::Recorded(trust), recorded),
            None => (Origin::Host, KMS_VAR),
        };
        let slot = self.named.lock().unwrap().entry(key.clone()).or_default().clone();
        let kms = slot
            .get_or_try_init(|| async {
                named(vars, url, origin, source, Some(&self.override_files))
            })
            .await?;
        Ok((key, kms.clone()))
    }

    /// Coalesces cold opens of a bucket. Failed or cancelled lookups can be tried again.
    async fn chosen(&self, number: u16) -> Result<Chosen, Unfound> {
        let chosen = self.chosen.lock().unwrap().entry(number).or_default().clone();
        chosen.get_or_try_init(|| self.other(number)).await.cloned()
    }
}

/// cladefs: how long [`ByBucket::shred`] waits for each other bucket's shredding before it says
/// it failed, the bucket out of reach: shredding again finishes it (board 5528).
pub const SHRED_WITHIN: std::time::Duration = std::time::Duration::from_secs(30);

/// cladefs: how long [`ByBucket::reload`] waits for each bucket it checks before it refuses, the
/// bucket out of reach: reloading again does it.
pub const RELOAD_WITHIN: Duration = Duration::from_secs(30);

/// cladefs: what `future` gives, within [`RELOAD_WITHIN`]; or, `what` not answered by then,
/// [`Unreloaded::Unreached`] (hotbed review 79): a bucket's requests are asked again until it
/// answers.
async fn within<T>(what: String, future: impl Future<Output = T>) -> Result<T, Unreloaded> {
    tokio::time::timeout(RELOAD_WITHIN, future)
        .await
        .map_err(|_| Unreloaded::Unreached(format!("{what}: no answer within {RELOAD_WITHIN:?}")))
}

/// cladefs: what [`ByBucket::reload`] changed (board 8487).
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Reloaded {
    /// The tenants whose KEK's name changed, in order, in any KMS: an override added, changed or
    /// removed.
    pub renamed: Vec<u64>,
    /// The bucket KMSes whose master keys changed.
    pub master_keys: Vec<MasterKeysReloaded>,
}

/// cladefs: a bucket KMS's master keys reloaded ([`ByBucket::reload`]).
#[derive(Debug, PartialEq, Eq)]
pub struct MasterKeysReloaded {
    /// Its bucket's number: [`NAMED`] for the host's own, numbered none yet.
    pub bucket: u16,
    /// The keys added, the newest first.
    pub added: Vec<MasterKeyId>,
    /// The keys removed.
    pub removed: Vec<MasterKeyId>,
}

/// cladefs: why [`ByBucket::reload`] refused, changing nothing.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum Unreloaded {
    /// A file not to be read, or holding what is not one: naming it, and its line.
    #[error("{0}")]
    Malformed(String),
    /// What it would change is in use: a tenant's KEK renamed while it has cells, a master key
    /// removed while it is held.
    #[error("{0}")]
    InUse(String),
    /// A bucket to check is out of reach.
    #[error("{0}")]
    Unreached(String),
    /// The host has no KMSes by bucket to reload: no bucket of its own to check against.
    #[error("{0}")]
    Unsupported(String),
}

/// cladefs: the first tenant whose KEK object in `bucket`, `name`d so, is under one of `keys`, and
/// that key, if any: a listing of every tenant's, as [`rotate`] lists them, each request answered
/// within [`RELOAD_WITHIN`], however many tenants (hotbed review 78).
async fn sealed_under<B: Bucket>(
    bucket: &B,
    keys: &[MasterKeyId],
    name: &str,
) -> Result<Option<(u64, MasterKeyId)>, Unreloaded> {
    let refused = |refused: bucket::Refused| Unreloaded::Unreached(format!("{name}: {refused}"));
    let mut tenants = std::pin::pin!(bucket::prefixes(bucket, layout::TENANTS.to_owned()));
    while let Some(prefix) = within(name.to_owned(), tenants.next()).await? {
        let Some(tenant) = layout::tenant_of_prefix(&prefix.map_err(refused)?) else { continue };
        let got = within(name.to_owned(), bucket::get(bucket, &layout::kek(tenant))).await?;
        let Some(object) = got.map_err(refused)? else { continue };
        // An object that is no KEK object is opened by no key, removed or kept: none to keep.
        if let Ok(KekObject::Kek { master, .. }) = KekObject::decode(tenant, &object.bytes)
            && keys.contains(&master)
        {
            return Ok(Some((tenant, master)));
        }
    }
    Ok(None)
}

/// What [`ByBucket::other`] chose: the KMS and its name, and the bucket KMS it is, if it is one.
type Chosen = ((KmsKey, kms::Shared), Option<Arc<BucketKms<ObjectBucket>>>);

/// What [`ByBucket::shred`] did, bucket by bucket, each by its number (0: the host's own bucket,
/// numbered none).
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Shredded {
    /// The buckets under a bucket KMS, and what destroying the tenant's KEK object there did.
    pub destroyed: Vec<(u16, Destroyed)>,
    /// The buckets under a KMS named by its URL, which keeps the tenant's KEK: to destroy there.
    pub named: Vec<(u16, String)>,
    /// The buckets it could not shred in, and why: shredding again finishes them.
    pub failed: Vec<(u16, String)>,
}

impl Shredded {
    /// Notes what destroying the tenant's KEK object in bucket `number` did: destroyed, or
    /// refused by the bucket (board 5861), shredding again to finish it.
    pub fn destroying(&mut self, number: u16, destroyed: Result<Destroyed, bucket::Refused>) {
        match destroyed {
            Ok(destroyed) => self.destroyed.push((number, destroyed)),
            Err(refused) => self.failed.push((number, refused.to_string())),
        }
    }
}

impl Kmses for ByBucket {
    fn of(&self, bucket: u16) -> BoxFuture<'_, Result<(KmsKey, kms::Shared), Unfound>> {
        Box::pin(async move {
            // An unformatted home bucket has no registry and takes bucket 1 (ROOT) once formatted,
            // so bucket-1 cells (e.g. a standalone image `.bucket` opened before the daemon creates
            // its first cell in an empty `CLADEFSD_BUCKET`) use the host's own KMS (board 6400).
            if bucket == NAMED || self.own_number().await?.unwrap_or(identity::ROOT) == bucket {
                return Ok(self.own());
            }
            self.chosen(bucket).await.map(|(chosen, _)| chosen)
        })
    }
}

#[cfg(all(test, feature = "full"))]
mod tests {
    use super::*;
    use crate::bucket::PutMode;
    use crate::object_bucket::ObjectBucket;
    use crate::routed::Resolve;
    use ::formats::gates::{CURRENT_REMOVED_FXFS, CURRENT_STORAGE, Gates, OLDEST_WRITABLE_STORAGE};
    use object_store::memory::InMemory;
    use std::collections::BTreeSet;

    struct MemberResolver {
        number: u16,
        member: Arc<ObjectBucket>,
    }

    impl Resolve<ObjectBucket> for MemberResolver {
        fn open<'a>(
            &'a self,
            _: &'a ObjectBucket,
            number: u16,
        ) -> futures::future::BoxFuture<'a, Result<Arc<ObjectBucket>, crate::Error>> {
            assert_eq!(number, self.number, "unexpected bucket number {number}");
            let member = self.member.clone();
            Box::pin(async move {
                crate::gates::load_once_for_host(&*member, member.ratchet()).await?;
                Ok(member)
            })
        }

        fn loads_gates(&self) -> bool {
            true
        }
    }

    #[test]
    fn shred_buckets_refuses_member_below_write_floor_without_modifying_any_bucket() {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(async {
            let below = OLDEST_WRITABLE_STORAGE - 1;
            let root = Arc::new(ObjectBucket::new(Arc::new(InMemory::new()), ""));
            let member = Arc::new(ObjectBucket::new(Arc::new(InMemory::new()), ""));

            let (_, registry) = identity::add(
                &*root,
                &identity::Details::default(),
                &*member,
                identity::Details::default(),
            )
            .await
            .unwrap();
            identity::spread(&registry, &*member).await.unwrap();

            // Seed tenant 1's KEK object in both buckets while both are writable.
            let master_hex = "11".repeat(32);
            let root_keys = MasterKeys::parse(&master_hex, MASTER_KEY_VAR).unwrap();
            let member_keys = MasterKeys::parse(&master_hex, MASTER_KEY_VAR).unwrap();
            let root_kms = BucketKms::new(root.clone(), root_keys);
            let member_kms = BucketKms::new(member.clone(), member_keys);
            let dek = Secret::from_bytes(&[0x42u8; 32]);
            root_kms.wrap(1, &dek).await.unwrap();
            member_kms.wrap(1, &dek).await.unwrap();

            // Lower member (bucket 2) below the write floor while keeping root (bucket 1) at
            // CURRENT_STORAGE.
            let member_meta = crate::metadata::Metadata::new(
                Gates { storage: below, removed_fxfs: CURRENT_REMOVED_FXFS },
                BTreeSet::from([below]),
            )
            .encode();
            member
                .put(layout::METADATA, bytes::Bytes::from(member_meta), PutMode::Overwrite)
                .await
                .unwrap();
            let root_meta = crate::metadata::Metadata::new(
                Gates { storage: CURRENT_STORAGE, removed_fxfs: CURRENT_REMOVED_FXFS },
                BTreeSet::from([CURRENT_STORAGE]),
            )
            .encode();
            root.put(layout::METADATA, bytes::Bytes::from(root_meta), PutMode::Overwrite)
                .await
                .unwrap();

            let kek_key = layout::kek(1);
            let root_kek_before = root.get(&kek_key).await.unwrap();
            let member_kek_before = member.get(&kek_key).await.unwrap();
            assert!(matches!(root.get(layout::EVENTS).await, Err(crate::bucket::Error::NotFound)));

            // Fresh handles as a standalone `cladefsctl shred-tenant` process opens them.
            let routed_root = RoutedBucket::new(
                root.clone(),
                Arc::new(MemberResolver { number: 2, member: member.clone() }),
            );
            let shredded =
                shred_buckets(&routed_root, &Vars::new([]), 1, Duration::from_secs(5)).await;

            assert!(
                shredded.destroyed.is_empty(),
                "shred must refuse before writing to any bucket, got destroyed={:?} failed={:?}",
                shredded.destroyed,
                shredded.failed
            );
            assert!(
                shredded.failed.iter().any(|(number, why)| {
                    *number == 2
                        && why.contains("write floor")
                        && why.contains("cladefsctl ratchet")
                }),
                "shred must report member bucket 2 below write floor, got {:?}",
                shredded.failed
            );
            let root_kek_after = root.get(&kek_key).await.unwrap();
            assert_eq!(
                (root_kek_after.meta.version, root_kek_after.bytes),
                (root_kek_before.meta.version, root_kek_before.bytes),
                "root bucket KEK must remain unchanged"
            );
            let member_kek_after = member.get(&kek_key).await.unwrap();
            assert_eq!(
                (member_kek_after.meta.version, member_kek_after.bytes),
                (member_kek_before.meta.version, member_kek_before.bytes),
                "member bucket KEK must remain unchanged"
            );
            assert!(
                matches!(root.get(layout::EVENTS).await, Err(crate::bucket::Error::NotFound)),
                "root events object must not be written"
            );
        });
    }

    /// `bucket`'s metadata written at `storage`, as a build of that level left it.
    async fn gated_at(bucket: &ObjectBucket, storage: u32) {
        let metadata = crate::metadata::Metadata::new(
            Gates { storage, removed_fxfs: CURRENT_REMOVED_FXFS },
            BTreeSet::from([storage]),
        )
        .encode();
        bucket
            .put(layout::METADATA, bytes::Bytes::from(metadata), PutMode::Overwrite)
            .await
            .unwrap();
    }

    /// The root's events authority is held to the write floor before any tombstone is written,
    /// whatever else of the root failed first (review 1457 #6288): here its registry entry, which
    /// names both a KMS and a master key, so that its KMS is unknown. The root is the events
    /// authority of a shred from bucket 2 all the same, and is below the floor.
    #[test]
    fn shred_buckets_checks_the_events_authority_though_the_roots_kms_is_unknown() {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(async {
            let root = Arc::new(ObjectBucket::new(Arc::new(InMemory::new()), ""));
            let home = Arc::new(ObjectBucket::new(Arc::new(InMemory::new()), ""));
            let conflicting = identity::Details {
                kms: Some("vault://kms.invalid/cladefs".to_owned()),
                master_key_id: Some("11".repeat(8)),
                ..identity::Details::default()
            };
            let (_, registry) =
                identity::add(&*root, &conflicting, &*home, identity::Details::default())
                    .await
                    .unwrap();
            identity::spread(&registry, &*home).await.unwrap();

            let keys = MasterKeys::parse(&"11".repeat(32), MASTER_KEY_VAR).unwrap();
            BucketKms::new(home.clone(), keys)
                .wrap(1, &Secret::from_bytes(&[0x42u8; 32]))
                .await
                .unwrap();
            gated_at(&home, CURRENT_STORAGE).await;
            gated_at(&root, OLDEST_WRITABLE_STORAGE - 1).await;
            let kek_key = layout::kek(1);
            let kek_before = home.get(&kek_key).await.unwrap();

            let routed_home = RoutedBucket::new(
                home.clone(),
                Arc::new(MemberResolver { number: identity::ROOT, member: root.clone() }),
            );
            let shredded =
                shred_buckets(&routed_home, &Vars::new([]), 1, Duration::from_secs(5)).await;

            assert!(
                shredded.destroyed.is_empty(),
                "nothing is destroyed while the events authority is below the floor: {shredded:?}"
            );
            assert!(
                shredded.failed.iter().any(|(number, why)| {
                    *number == identity::ROOT && why.contains("events authority")
                }) && shredded.failed.iter().any(|(_, why)| why.contains("write floor")),
                "the root is named as below the write floor: {:?}",
                shredded.failed
            );
            let kek_after = home.get(&kek_key).await.unwrap();
            assert_eq!(
                (kek_after.meta.version, kek_after.bytes),
                (kek_before.meta.version, kek_before.bytes),
                "the home bucket's KEK object is as it was"
            );
            assert!(
                matches!(root.get(layout::EVENTS).await, Err(crate::bucket::Error::NotFound)),
                "no event is published in the root"
            );
        });
    }

    /// A `BucketKms` kept over a bucket below the write floor makes a tenant's first KEK once the
    /// bucket is ratcheted, with no restart (review 1457 #6289): the bucket's gates are read again
    /// before the refusal, which went by the level cached when the bucket was opened.
    #[test]
    fn a_kept_bucket_kms_makes_a_kek_once_its_bucket_is_ratcheted() {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(async {
            let bucket = Arc::new(ObjectBucket::new(Arc::new(InMemory::new()), ""));
            gated_at(&bucket, OLDEST_WRITABLE_STORAGE - 1).await;
            crate::gates::load_once_for_host(&*bucket, bucket.ratchet()).await.unwrap();
            assert_eq!(bucket.ratchet().storage(), OLDEST_WRITABLE_STORAGE - 1);

            let keys = MasterKeys::parse(&"11".repeat(32), MASTER_KEY_VAR).unwrap();
            let kms = BucketKms::new(bucket.clone(), keys);
            let dek = Secret::from_bytes(&[0x42u8; 32]);
            let kek_key = layout::kek(7);
            let refused = kms.wrap(7, &dek).await.unwrap_err();
            assert!(
                matches!(
                    &refused,
                    Error::Io { source, .. } if source.kind() == std::io::ErrorKind::Unsupported
                ),
                "below the floor, no KEK is made: {refused:?}"
            );
            assert!(matches!(bucket.get(&kek_key).await, Err(crate::bucket::Error::NotFound)));

            // Another process ratchets the bucket; this one's handle still holds the old level.
            gated_at(&bucket, OLDEST_WRITABLE_STORAGE).await;
            assert_eq!(bucket.ratchet().storage(), OLDEST_WRITABLE_STORAGE - 1);

            kms.wrap(7, &dek).await.expect("the KEK is made once the bucket is at the floor");
            assert!(bucket.get(&kek_key).await.is_ok());
            assert_eq!(bucket.ratchet().storage(), OLDEST_WRITABLE_STORAGE);
        });
    }
}
