// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs: multi-bucket routing and cross-bucket mirroring (`RoutedBucket<B>`, backlog doc-23,
//! TASK-633.4, TASK-633.8, board 6023).
//!
//! Separates routing from single-bucket [`ObjectBucket`] so the home bucket is already unrouted
//! (`RoutedBucket::own`), eliminating shadow clones (`twin()`) and duplicate counts/marks/decoded
//! caches.

use crate::bucket::{
    Bucket, ByteRange, Error, Listing, Meta, Object, Page, PutMode, Refusal, Refused, Version,
};
use crate::layout;
use crate::object_bucket::{ObjectBucket, Registered, Stats};
use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// How long a routed bucket goes by what it last listed of a cell's mirror markers here before
/// listing them again ([`RoutedBucket::mirrored`]).
const MIRRORED_FOR: Duration = Duration::from_secs(10);

/// Opens the bucket numbered `number`, other than `home`, for `home`'s requests of that bucket's
/// cells (TASK-633.4): [`Registered`] reads it in the registry of buckets.
pub trait Resolve<B: Bucket = ObjectBucket>: Send + Sync {
    fn open<'a>(
        &'a self,
        home: &'a B,
        number: u16,
    ) -> futures::future::BoxFuture<'a, Result<Arc<B>, crate::Error>>;

    /// Whether `open` already validates and loads the destination member bucket's `formats` gate
    /// into `member.ratchet()` (true for [`Registered`]), allowing cold [`Bucket::storage_for_once`]
    /// calls to avoid a redundant second `formats` GET (review 290 finding 1675).
    fn loads_gates(&self) -> bool {
        false
    }
}

/// A routing bucket's other buckets: how it opens them, its own number once read, and those it
/// opened, each once.
struct Route<B: Bucket> {
    resolve: Arc<dyn Resolve<B>>,
    home: Mutex<Option<u16>>,
    members: Mutex<BTreeMap<u16, Arc<B>>>,
}

/// A bucket wrapper routing requests for other buckets' cells to their resolved member buckets
/// while serving local keys and mirrors directly from `home` (board 6023).
pub struct RoutedBucket<B: Bucket = ObjectBucket> {
    home: Arc<B>,
    route: Option<Route<B>>,
    mirrored: Mutex<BTreeMap<layout::CellId, (bool, Instant)>>,
    mirrors: crate::mirror::Mirrors,
    /// cladefs: its host's stop ([`Bucket::stopping`], board 18482).
    stopping: Stopping,
}

/// cladefs: a host's stop, which every bucket it keeps hears ([`Bucket::stopping`], board 18482):
/// told once, for good, as its daemon drains. Of a bucket given none, never told.
#[derive(Clone)]
pub struct Stopping(Arc<tokio::sync::watch::Sender<bool>>);

impl Default for Stopping {
    fn default() -> Self {
        Self(Arc::new(tokio::sync::watch::channel(false).0))
    }
}

impl Stopping {
    /// Tells every bucket holding it that its host stops.
    pub fn stop(&self) {
        self.0.send_replace(true);
    }

    /// Completes once its host stops ([`Self::stop`]): at once if it has.
    pub fn stopped(&self) -> impl Future<Output = ()> + Send + 'static {
        let mut told = self.0.subscribe();
        async move {
            // Its sender gone, every holder of it gone with it: never told, not told it stopped.
            if told.wait_for(|stopped| *stopped).await.is_err() {
                std::future::pending::<()>().await;
            }
        }
    }
}

impl<B: Bucket> RoutedBucket<B> {
    /// Routes requests for other buckets' cells via `resolve`, keeping `home`'s own unrouted.
    pub fn new(home: Arc<B>, resolve: Arc<dyn Resolve<B>>) -> Self {
        Self {
            home,
            route: Some(Route { resolve, home: Mutex::default(), members: Mutex::default() }),
            mirrored: Mutex::default(),
            mirrors: crate::mirror::Mirrors::default(),
            stopping: Stopping::default(),
        }
    }

    /// Wraps a single bucket with routing disabled.
    pub fn unrouted(home: Arc<B>) -> Self {
        Self {
            home,
            route: None,
            mirrored: Mutex::default(),
            mirrors: crate::mirror::Mirrors::default(),
            stopping: Stopping::default(),
        }
    }

    /// Attaches a host-wide mirror copy limiter shared across all routed buckets on the host
    /// (board 15097, review 318 #1840).
    pub fn with_mirror_limiter(mut self, limiter: crate::mirror::MirrorLimiter) -> Self {
        self.mirrors = crate::mirror::Mirrors::with_limiter(limiter);
        self
    }

    /// Share object storage across simulated hosts, keeping daemon state local.
    pub fn for_host(&self) -> Self {
        match &self.route {
            Some(route) => Self::new(self.own(), route.resolve.clone()),
            None => Self::unrouted(self.own()),
        }
    }

    /// cladefs: hears `stopping`, its host's stop ([`Bucket::stopping`], board 18482).
    pub fn with_stopping(mut self, stopping: Stopping) -> Self {
        self.stopping = stopping;
        self
    }

    /// Its own unrouted home bucket: shared directly with zero shadow clone (board 6023).
    pub fn own(&self) -> Arc<B> {
        self.home.clone()
    }

    /// Whether this bucket routes requests for other buckets' cells.
    pub fn is_routed(&self) -> bool {
        self.route.is_some()
    }

    /// Synchronously returns the cached live storage format gate for `cell`'s owning bucket if
    /// known without I/O: `home.ratchet().storage()` for unrouted/home cells, or the resolved
    /// member bucket's `member.ratchet().storage()` when `resolve.loads_gates()` is true. Returns
    /// `None` for unresolved or uncached member buckets so callers never fall back to the home
    /// bucket's ratchet for another member's cell.
    pub fn cached_storage_for(&self, cell: layout::CellId) -> Option<u32> {
        let Some(route) = &self.route else {
            return Some(self.home.ratchet().storage());
        };
        let key = layout::head(cell);
        let Some(number) = layout::routed_to(&key) else {
            return Some(self.home.ratchet().storage());
        };
        if *route.home.lock().unwrap() == Some(number) {
            return Some(self.home.ratchet().storage());
        }
        if !route.resolve.loads_gates() {
            return None;
        }
        route.members.lock().unwrap().get(&number).map(|member| member.ratchet().storage())
    }

    /// Returns all currently resolved routed member buckets `(number, bucket)` so periodic gate
    /// polling advances member ratchets live even for writerless cells (review 453 #2899).
    pub fn resolved_members(&self) -> Vec<(u16, Arc<B>)> {
        let Some(route) = &self.route else {
            return Vec::new();
        };
        route.members.lock().unwrap().iter().map(|(&n, b)| (n, b.clone())).collect()
    }

    /// The bucket numbered `number`, opened by its resolver once. `NoBucket` if unrouted.
    ///
    /// For read-only access (and [`crate::gates::spread_to_member`], which raises a member's
    /// level). Every member write resolves through [`Self::numbered_writable`] so a member below
    /// this build's write floor is refused before any write lands.
    pub async fn numbered(&self, number: u16) -> Result<Arc<B>, crate::Error> {
        let route = self.route.as_ref().ok_or(crate::Error::NoBucket(number))?;
        if let Some(member) = route.members.lock().unwrap().get(&number) {
            return Ok(member.clone());
        }
        let opened = route.resolve.open(&self.home, number).await?;
        Ok(route.members.lock().unwrap().entry(number).or_insert(opened).clone())
    }

    /// Like [`Self::numbered`], holding the resolved member bucket to this build's write floor
    /// (`formats::gates::OLDEST_WRITABLE_STORAGE`) before any write or delete lands in it.
    pub async fn numbered_writable(&self, number: u16) -> Result<Arc<B>, crate::Error> {
        let route = self.route.as_ref().ok_or(crate::Error::NoBucket(number))?;
        let member = self.numbered(number).await?;
        crate::gates::check_member_writable(&*member, route.resolve.loads_gates()).await?;
        Ok(member)
    }

    /// cladefs: the numbers of the buckets an ephemeral cell's reference may be in, which
    /// decommissioning a host lists and retires in (board 8517): those its home's root records
    /// ([`crate::lifecycle::ephemeral_buckets`]), and, routing, those the root bucket's registry
    /// records, the authority, which a copy its spread missed lacks, as [`Registered`] reads it.
    pub async fn ephemeral_buckets(&self) -> Result<BTreeSet<u16>, crate::Error> {
        use crate::identity::ROOT;
        let mut numbers = crate::lifecycle::ephemeral_buckets(&*self.home).await?;
        let own = crate::identity::get(&*self.home).await?.map(|identity| identity.number);
        if self.route.is_some() && own.is_some_and(|own| own != ROOT) {
            let root = crate::identity::registry(&*self.numbered(ROOT).await?).await?;
            numbers.extend(root.iter().flat_map(|root| &root.buckets).map(|entry| entry.number));
        }
        Ok(numbers)
    }

    async fn own_number(&self, route: &Route<B>) -> Result<Option<u16>, Error> {
        if let Some(number) = *route.home.lock().unwrap() {
            return Ok(Some(number));
        }
        let identity = match self.home.get(layout::IDENTITY).await {
            // cladefs: unreadable, read the same again: refused, never retried (board 5534).
            Ok(object) => crate::identity::parse(&object.bytes).map_err(|err| {
                log::error!("bucket: reading its own identity: {err}");
                Error::Refused(Refusal::Unreadable)
            })?,
            Err(Error::NotFound) => return Ok(None),
            Err(err) => return Err(err),
        };
        *route.home.lock().unwrap() = Some(identity.number);
        Ok(Some(identity.number))
    }

    /// Its own number, [`RoutedBucket::own_number`], asked until its bucket answers: refused for
    /// good, or its identity unreadable, refused. Never none for a bucket out of reach, which a
    /// fork would take for no mirror here, and refer in its version's bucket.
    async fn own_number_answered(&self, route: &Route<B>) -> Result<Option<u16>, Refused> {
        let mut failures = 0u32;
        loop {
            match self.own_number(route).await {
                Ok(number) => return Ok(number),
                Err(Error::Refused(refusal)) => {
                    return Err(Refused::of(layout::IDENTITY, refusal));
                }
                // Out of reach: asked again, as every request of a bucket is.
                Err(_) => {
                    failures = failures.saturating_add(1);
                    self.pause(failures).await;
                }
            }
        }
    }

    /// Checks whether `cell`'s owning bucket (when routed) is recorded in this router, returning
    /// `Err(crate::Error::NoBucket(number))` promptly when unrecorded (board 14543).
    pub async fn check_bucket_for(&self, cell: layout::CellId) -> Result<(), crate::Error> {
        let Some(route) = &self.route else { return Ok(()) };
        let Some(number) = layout::routed_to(&cell.prefix()) else { return Ok(()) };
        match self.own_number(route).await {
            Ok(Some(own)) if own == number => return Ok(()),
            Ok(_) => {}
            Err(Error::Refused(refusal)) => {
                return Err(Refused::of(layout::IDENTITY, refusal).into());
            }
            Err(err) => return Err(crate::Error::Read(format!("{}: {err}", layout::IDENTITY))),
        }
        self.numbered(number).await.map(drop)
    }

    /// Retry transport failures and an identity still being written by identity::add.
    async fn resolve_member(&self, number: u16) -> Result<Arc<B>, crate::Error> {
        let mut failures = 0u32;
        loop {
            match self.numbered(number).await {
                Ok(member) => return Ok(member),
                Err(err) if is_transient_route_error(&err) => {
                    failures = failures.saturating_add(1);
                    self.home.pause(failures).await;
                }
                Err(err) => return Err(err),
            }
        }
    }

    /// Like [`Self::resolve_member`], holding the member bucket to this build's write floor.
    async fn resolve_member_writable(&self, number: u16) -> Result<Arc<B>, crate::Error> {
        let mut failures = 0u32;
        loop {
            match self.numbered_writable(number).await {
                Ok(member) => return Ok(member),
                Err(err) if is_transient_route_error(&err) => {
                    failures = failures.saturating_add(1);
                    self.home.pause(failures).await;
                }
                Err(err) => return Err(err),
            }
        }
    }

    async fn numbered_answered(&self, number: u16, key: &str) -> Result<Arc<B>, Refused> {
        self.resolve_member(number).await.map_err(|err| match err {
            crate::Error::Refused(refusal) => refusal,
            crate::Error::NoBucket(missing) => {
                log::error!(
                    "bucket: reaching bucket {missing}, for {key}: no bucket {missing} is recorded"
                );
                Refused::of(key, Refusal::NoBucket(missing))
            }
            err => {
                log::error!("bucket: reaching bucket {number}, for {key}: {err}");
                Refused::of(key, Refusal::Unreadable)
            }
        })
    }

    /// Whether this bucket holds a mirror of any version of `cell`, a cell of another bucket. Its
    /// markers' listing failing fails it (board 5526).
    async fn mirrored(&self, cell: layout::CellId) -> Result<bool, Error> {
        if let Some(&(held, listed)) = self.mirrored.lock().unwrap().get(&cell)
            && listed.elapsed() < MIRRORED_FOR
        {
            return Ok(held);
        }
        let listed = Instant::now();
        let markers = self.home.list(&layout::mirrors(cell)).await?;
        let mut held = false;
        for meta in &markers {
            if !matches!(layout::kind(&meta.key), layout::Kind::Mirror { .. }) {
                continue;
            }
            match self.home.get(&meta.key).await {
                Ok(object) => {
                    // Unreadable or future-format markers are not treated as marked here; the
                    // explicit `Here::marked` path surfaces `Error::BucketFormat`.
                    if layout::Mirror::decode(&object.bytes).is_ok_and(|m| m.is_marked()) {
                        held = true;
                        break;
                    }
                }
                Err(Error::NotFound) => continue,
                Err(err) => return Err(err),
            }
        }
        self.mirrored.lock().unwrap().insert(cell, (held, listed));
        Ok(held)
    }

    async fn read_here_first(&self, key: &str) -> Result<bool, Error> {
        let Some(route) = &self.route else { return Ok(false) };
        let Some(number) = layout::routed_to(key) else { return Ok(false) };
        if !crate::peer::served(key) || self.own_number(route).await? == Some(number) {
            return Ok(false);
        }
        let Some(cell) = layout::cell_of(key) else { return Ok(false) };
        self.mirrored(cell).await
    }

    async fn member(&self, key: &str) -> Result<Option<Arc<B>>, Error> {
        let Some(route) = &self.route else { return Ok(None) };
        let Some(number) = layout::routed_to(key) else { return Ok(None) };
        if self.own_number(route).await? == Some(number) {
            return Ok(None);
        }
        self.numbered(number).await.map(Some).map_err(|err| map_route_error(number, key, err))
    }

    async fn member_writable(&self, key: &str) -> Result<Option<Arc<B>>, Error> {
        let Some(route) = &self.route else { return Ok(None) };
        let Some(number) = layout::routed_to(key) else { return Ok(None) };
        if self.own_number(route).await? == Some(number) {
            return Ok(None);
        }
        self.numbered_writable(number)
            .await
            .map(Some)
            .map_err(|err| map_route_error(number, key, err))
    }

    /// Mirrors `origin` into this bucket if `child` is of this bucket and `origin.parent` is of
    /// another (TASK-633.8).
    pub fn mirror_wanted(
        self: &Arc<Self>,
        child: layout::CellId,
        origin: layout::Origin,
    ) -> impl Future<Output = Result<Option<crate::mirror::Mirrored>, crate::Error>> + Send + 'static
    {
        let turn = self.route.as_ref().and_then(|_| self.mirrors.turn(origin));
        let bucket = self.clone();
        async move {
            let Some(turn) = turn else { return Ok(None) };
            let route = bucket.route.as_ref().expect("routed");
            let number = bucket
                .own_number(route)
                .await
                .map_err(|err| crate::Error::Read(format!("its identity: {err}")))?;
            let Some(number) = number else { return Ok(None) };
            turn.mirror(&*bucket, &*bucket.home, number, child, origin).await
        }
    }

    /// Mirrors the version `cell` was forked from into this bucket if needed (TASK-633.8).
    pub async fn mirror_for(
        self: Arc<Self>,
        cell: layout::CellId,
    ) -> Result<Option<(layout::Origin, crate::mirror::Mirrored)>, crate::Error> {
        if self.route.is_none() {
            return Ok(None);
        }
        let Some(origin) = crate::head::get(&*self, cell).await?.and_then(|head| head.origin())
        else {
            return Ok(None);
        };
        let mirrored = self.mirror_wanted(cell, origin).await?;
        Ok(mirrored.map(|mirrored| (origin, mirrored)))
    }
}

impl RoutedBucket<ObjectBucket> {
    /// Requests and bytes of the home bucket.
    pub fn stats(&self) -> Stats {
        self.home.stats()
    }

    /// Requests and bytes of the home bucket and every member bucket opened so far, by number.
    pub fn stats_by_bucket(&self) -> Vec<(u16, Stats)> {
        let own = self.route.as_ref().and_then(|route| *route.home.lock().unwrap());
        let mut all = vec![(own.unwrap_or(0), self.home.stats())];
        if let Some(route) = &self.route {
            let members = route.members.lock().unwrap();
            all.extend(members.iter().map(|(number, member)| (*number, member.stats())));
        }
        all
    }

    /// Seeds the home bucket's validated `(number, storage_gate)` learned during daemon boot so
    /// routing (`own_number`) and object-ID allocation (`warm_objectid` / `new_objectid`) avoid
    /// redundant `identity`, `formats`, and `buckets` GETs (board 16544).
    pub fn seed_home_metadata(&self, number: u16, storage: u32) {
        if crate::identity::given(number)
            && let Some(route) = &self.route
        {
            let mut home = route.home.lock().unwrap();
            if home.is_none() {
                *home = Some(number);
            }
        }
        self.home.seed_objectid_metadata(number, storage);
    }

    /// Allocates a new cell ID from the home bucket's allocator.
    pub async fn new_objectid(&self) -> Result<u64, crate::Error> {
        let id = self.home.new_objectid().await?;
        if let Some(number) = self.home.cached_objectid_number()
            && let Some(route) = &self.route
        {
            let mut home = route.home.lock().unwrap();
            if home.is_none() {
                *home = Some(number);
            }
        }
        Ok(id)
    }

    /// Pre-warms the home bucket's object-ID allocator block without consuming an ID (board 15702).
    pub async fn warm_objectid(&self) -> Result<(), crate::Error> {
        self.home.warm_objectid().await?;
        if let Some(number) = self.home.cached_objectid_number()
            && let Some(route) = &self.route
        {
            let mut home = route.home.lock().unwrap();
            if home.is_none() {
                *home = Some(number);
            }
        }
        Ok(())
    }

    /// Whether this bucket handle's home identity, probe, and object-ID block are already warm
    /// (board 16544).
    pub fn is_warm(&self) -> bool {
        self.home.is_warm()
            && self.route.as_ref().is_none_or(|route| route.home.lock().unwrap().is_some())
    }

    /// Checks conditional write support on the home bucket.
    pub async fn probed(&self, nonce: u64) -> Result<(), String> {
        self.home.probed(nonce).await
    }

    /// Like [`Self::probed`], returning the probe object key for asynchronous deletion off the
    /// daemon boot critical path (board 16876).
    pub async fn probed_defer_delete(&self, nonce: u64) -> Result<Option<String>, String> {
        self.home.probed_defer_delete(nonce).await
    }
}

impl From<ObjectBucket> for RoutedBucket<ObjectBucket> {
    fn from(bucket: ObjectBucket) -> Self {
        Self::unrouted(Arc::new(bucket))
    }
}

/// Whether `err` is a transient routing failure that should be retried: either an unreachable
/// transport error or a newly added bucket whose `identity` object has not yet been written by
/// concurrent `identity::add` (`Mismatched { found: None, .. }`, review 483 #3050).
fn is_transient_route_error(err: &crate::Error) -> bool {
    crate::identity::unreached(err) || matches!(err, crate::Error::Mismatched { found: None, .. })
}

/// Maps a routed member lookup/write-floor error to a [`bucket::Error`]: permanent routing and
/// write-floor refusals fail fast without retry, while transient transport errors stay retryable.
fn map_route_error(number: u16, key: &str, err: crate::Error) -> Error {
    match err {
        crate::Error::Gates(formats::GateError::BelowWriteFloor { gated, floor }) => {
            log::error!("bucket: writing to bucket {number}, for {key}: {err}");
            Error::Refused(Refusal::BelowWriteFloor { gated, floor })
        }
        // cladefs: an unrecorded bucket or permanent routing error will not appear by waiting;
        // refuse immediately so callers fail promptly instead of retrying forever (board 14543).
        crate::Error::NoBucket(missing) => {
            log::error!("bucket: reaching bucket {missing}, for {key}: {err}");
            Error::Refused(Refusal::NoBucket(missing))
        }
        crate::Error::Refused(refused) => Error::Refused(refused.refusal),
        // Transient transport errors or a newly added bucket whose `identity` object has not yet
        // been written by concurrent `identity::add` (`Mismatched { found: None, .. }`) remain
        // retryable (review 483 #3050).
        err if is_transient_route_error(&err) => {
            log::warn!("bucket: reaching bucket {number}, for {key}: {err}");
            Error::Unavailable
        }
        err => {
            log::error!("bucket: reaching bucket {number}, for {key}: {err}");
            Error::Refused(Refusal::Unreadable)
        }
    }
}

impl From<Arc<ObjectBucket>> for RoutedBucket<ObjectBucket> {
    fn from(bucket: Arc<ObjectBucket>) -> Self {
        Self::unrouted(bucket)
    }
}

impl<B: Bucket> Bucket for RoutedBucket<B> {
    async fn wal_lost(&self, id: [u8; 16]) -> Result<bool, crate::Error> {
        // Use the verified home number when boot already installed it. Propagate
        // transport failures to the caller's retry budget.
        let root = if let Some(route) = &self.route
            && self
                .own_number(route)
                .await
                .map_err(|e| crate::Error::Read(format!("{}: {e}", layout::IDENTITY)))?
                .is_some_and(|number| number != crate::identity::ROOT)
        {
            self.numbered(crate::identity::ROOT).await?
        } else {
            self.own()
        };
        crate::wal_loss::declared(&*root, id).await
    }

    fn decoded(&self) -> Option<&crate::recovery::Decoded> {
        self.home.decoded()
    }

    fn mirrors(&self) -> Option<&dyn crate::mirror::Here> {
        self.route.as_ref().map(|_| self as &dyn crate::mirror::Here)
    }

    fn ephemeral_buckets(
        &self,
    ) -> Option<crate::bucket::BucketFuture<'_, Result<BTreeSet<u16>, crate::Error>>> {
        Some(Box::pin(self.ephemeral_buckets()))
    }

    fn events_object(
        &self,
    ) -> Option<crate::bucket::BucketFuture<'_, Result<Option<Object>, crate::Error>>> {
        Some(Box::pin(async move {
            let auth = crate::events::authority(self).await?;
            Ok(crate::bucket::get(&*auth, crate::layout::EVENTS).await?)
        }))
    }

    fn random_u64(&self) -> u64 {
        self.home.random_u64()
    }

    fn ratchet(&self) -> &formats::Ratchet {
        self.home.ratchet()
    }

    async fn storage_for(&self, cell: layout::CellId) -> Result<u32, crate::Error> {
        let Some(route) = &self.route else {
            return Ok(self.home.ratchet().storage());
        };
        let key = layout::head(cell);
        let Some(number) = layout::routed_to(&key) else {
            return Ok(self.home.ratchet().storage());
        };
        if self.own_number_answered(route).await? == Some(number) {
            return Ok(self.home.ratchet().storage());
        }
        // Retry only transient transport failures while resolving the member bucket; fail fast on
        // permanent errors such as `Error::NoBucket`, corrupt identity, or refusal (board 15199).
        let member = self.resolve_member(number).await?;
        let probe = formats::Ratchet::current();
        match crate::gates::load_for_host(&*member, &probe).await? {
            Some(gates) => {
                member.ratchet().advance(gates)?;
                Ok(gates.storage)
            }
            None => Err(crate::gates::pre_ratchet_error()),
        }
    }

    async fn storage_for_once(&self, cell: layout::CellId) -> Result<u32, crate::Error> {
        let Some(route) = &self.route else {
            return Ok(self.home.ratchet().storage());
        };
        let key = layout::head(cell);
        let Some(number) = layout::routed_to(&key) else {
            return Ok(self.home.ratchet().storage());
        };
        match self.own_number(route).await {
            Ok(Some(own)) if own == number => return Ok(self.home.ratchet().storage()),
            Ok(_) => {}
            Err(Error::Refused(refusal)) => {
                return Err(crate::bucket::Refused::of(layout::IDENTITY, refusal).into());
            }
            Err(err) => return Err(crate::Error::Read(format!("{}: {err}", layout::IDENTITY))),
        }
        let cached = route.members.lock().unwrap().get(&number).cloned();
        let member = match cached {
            Some(member) => member,
            None => {
                let member = self.numbered(number).await?;
                if route.resolve.loads_gates() {
                    return Ok(member.ratchet().storage());
                }
                member
            }
        };
        let probe = formats::Ratchet::current();
        let gates = crate::gates::load_once_for_host(&*member, &probe).await?;
        Ok(gates.storage)
    }

    async fn get(&self, key: &str) -> Result<Object, Error> {
        // cladefs: the cell's bucket asked only where the mirror copied not what is asked, never
        // as this bucket fails (board 8547): its failure is the read's, asked again as it is.
        if self.read_here_first(key).await? {
            match self.home.get(key).await {
                Err(Error::NotFound) => {}
                answered => return answered,
            }
        }
        match self.member(key).await? {
            Some(member) => member.get(key).await,
            None => self.home.get(key).await,
        }
    }

    async fn get_if_changed(
        &self,
        key: &str,
        if_none_match: &Version,
    ) -> Result<Option<Object>, Error> {
        if self.read_here_first(key).await? {
            match self.home.get_if_changed(key, if_none_match).await {
                Err(Error::NotFound) => {}
                answered => return answered,
            }
        }
        match self.member(key).await? {
            Some(member) => member.get_if_changed(key, if_none_match).await,
            None => self.home.get_if_changed(key, if_none_match).await,
        }
    }

    async fn get_range(&self, key: &str, range: ByteRange) -> Result<Vec<u8>, Error> {
        // cladefs: the cell's bucket asked only where the mirror copied not what is asked, never
        // as this bucket fails (board 8547): its failure is the read's, asked again as it is.
        if self.read_here_first(key).await? {
            match self.home.get_range(key, range.clone()).await {
                Err(Error::NotFound) => {}
                answered => return answered,
            }
        }
        match self.member(key).await? {
            Some(member) => member.get_range(key, range).await,
            None => self.home.get_range(key, range).await,
        }
    }

    async fn head(&self, key: &str) -> Result<Meta, Error> {
        // cladefs: the cell's bucket asked only where the mirror copied not what is asked, never
        // as this bucket fails (board 8547): its failure is the read's, asked again as it is.
        if self.read_here_first(key).await? {
            match self.home.head(key).await {
                Err(Error::NotFound) => {}
                answered => return answered,
            }
        }
        match self.member(key).await? {
            Some(member) => member.head(key).await,
            None => self.home.head(key).await,
        }
    }

    async fn list(&self, prefix: &str) -> Result<Vec<Meta>, Error> {
        match self.member(prefix).await? {
            Some(member) => member.list(prefix).await,
            None => self.home.list(prefix).await,
        }
    }

    async fn list_delimited(&self, prefix: &str, page: Page<'_>) -> Result<Listing, Error> {
        match self.member(prefix).await? {
            Some(member) => member.list_delimited(prefix, page).await,
            None => self.home.list_delimited(prefix, page).await,
        }
    }

    async fn list_any<'a>(
        &'a self,
        prefix: &'a str,
        matches: &'a (dyn Fn(&str) -> bool + Send + Sync),
    ) -> Result<bool, crate::bucket::Refused> {
        // Resolve the target member through `own_number_answered` / `numbered_answered` so
        // permanent resolution errors (such as `NoBucket`) fail fast rather than retrying forever
        // (review 347 #2064).
        let member = match (&self.route, layout::routed_to(prefix)) {
            (Some(route), Some(number))
                if self.own_number_answered(route).await? != Some(number) =>
            {
                Some(self.numbered_answered(number, prefix).await?)
            }
            _ => None,
        };
        match member {
            Some(member) => member.list_any(prefix, matches).await,
            None => self.home.list_any(prefix, matches).await,
        }
    }

    async fn put(&self, key: &str, bytes: crate::Bytes, mode: PutMode) -> Result<Version, Error> {
        match self.member_writable(key).await? {
            Some(member) => member.put(key, bytes, mode).await,
            None => self.home.put(key, bytes, mode).await,
        }
    }

    async fn delete(&self, key: &str) -> Result<(), Error> {
        match self.member_writable(key).await? {
            Some(member) => member.delete(key).await,
            None => self.home.delete(key).await,
        }
    }

    async fn delete_batch(&self, keys: &[&str]) -> Result<(), Error> {
        if self.route.is_none() {
            return self.home.delete_batch(keys).await;
        }
        let mut here = Vec::new();
        let mut there: Vec<(Arc<B>, Vec<&str>)> = Vec::new();
        for &key in keys {
            match self.member_writable(key).await? {
                None => here.push(key),
                Some(member) => match there.iter_mut().find(|(m, _)| Arc::ptr_eq(m, &member)) {
                    Some((_, keys)) => keys.push(key),
                    None => there.push((member, vec![key])),
                },
            }
        }
        if !here.is_empty() {
            self.home.delete_batch(&here).await?;
        }
        for (member, keys) in there {
            member.delete_batch(&keys).await?;
        }
        Ok(())
    }

    /// cladefs: the least of the clocks of the buckets it reached that read a time (board 8467's
    /// review): a time it reads is compared with dates of, and written into, the bucket a request
    /// routes to, which it can't name; each bucket's clock reads its backend's time at most, so the
    /// least reads each's at most, a window in any closing late, never early. A clock that reads
    /// no time (0) yet is a bucket it never had an answer of, whose dates it compares none of.
    fn now(&self) -> u64 {
        let members = self.route.as_ref().map(|route| route.members.lock().unwrap());
        let members = members.iter().flat_map(|members| members.values());
        let clocks = std::iter::once(self.home.now()).chain(members.map(|member| member.now()));
        clocks.filter(|&now| now > 0).min().unwrap_or(0)
    }

    fn pause(&self, failures: u32) -> impl Future<Output = ()> + Send {
        self.home.pause(failures)
    }

    /// Its host's stop, or its home bucket's.
    fn stopping(&self) -> impl Future<Output = ()> + Send {
        let (host, home) = (self.stopping.stopped(), self.home.stopping());
        async move {
            futures::future::select(std::pin::pin!(host), std::pin::pin!(home)).await;
        }
    }
}

impl<B: Bucket> crate::mirror::Here for RoutedBucket<B> {
    fn marked(
        &self,
        parent: layout::CellId,
        at: u64,
    ) -> futures::future::BoxFuture<'_, Result<bool, crate::Error>> {
        Box::pin(async move {
            let Some(route) = &self.route else { return Ok(false) };
            let Some(of) = layout::routed_to(&parent.prefix()) else { return Ok(false) };
            if self.own_number_answered(route).await?.is_none_or(|number| number == of) {
                return Ok(false);
            }
            let marker = layout::mirror(parent, at);
            let Some(object) = crate::bucket::get(&*self.home, &marker).await? else {
                return Ok(false);
            };
            if !layout::Mirror::decode(&object.bytes)?.is_marked() {
                return Ok(false);
            }
            self.mirrored.lock().unwrap().insert(parent, (true, Instant::now()));
            self.mirrors.marked(parent, at);
            Ok(true)
        })
    }

    fn create<'a>(
        &'a self,
        key: &'a str,
        bytes: Vec<u8>,
    ) -> futures::future::BoxFuture<'a, Result<(), crate::bucket::Refused>> {
        Box::pin(async move {
            crate::bucket::create(&*self.home, key, bytes).await?;
            Ok(())
        })
    }

    fn retire<'a>(
        &'a self,
        keys: &'a [&'a str],
    ) -> futures::future::BoxFuture<'a, Result<usize, crate::Error>> {
        Box::pin(async move {
            let Some(route) = &self.route else { return Ok(0) };
            // cladefs: its identity asked until its bucket answers, as `marked` asks it (board
            // 8547): none only for a bucket never formatted, whose references are all its own.
            let Some(number) = self.own_number_answered(route).await? else { return Ok(0) };
            // cladefs: each reference retired in its child's own bucket, where mirrors of its
            // parent's versions for that child live, never in an unrelated home bucket if
            // `collect_cell` was called through another bucket's router (board 10446).
            let mut by_bucket: std::collections::BTreeMap<u16, Vec<&str>> =
                std::collections::BTreeMap::new();
            for &key in keys {
                let layout::Kind::Reference { parent, child, .. } = layout::kind(key) else {
                    continue;
                };
                let child_bucket = layout::routed_to(&child.prefix()).unwrap_or(number);
                if layout::routed_to(&parent.prefix()).is_some_and(|of| of != child_bucket) {
                    by_bucket.entry(child_bucket).or_default().push(key);
                }
            }
            let mut retired = 0;
            for (target, group) in by_bucket {
                if target == number {
                    crate::lifecycle::retire_direct(&*self.home, &group).await?;
                } else {
                    let member = self.resolve_member_writable(target).await?;
                    crate::lifecycle::retire_direct(&*member, &group).await?;
                }
                retired += group.len();
            }
            Ok(retired)
        })
    }

    fn limiter(&self) -> Option<&crate::mirror::MirrorLimiter> {
        Some(self.mirrors.limiter())
    }
}

impl Resolve<ObjectBucket> for Registered {
    fn open<'a>(
        &'a self,
        home: &'a ObjectBucket,
        number: u16,
    ) -> futures::future::BoxFuture<'a, Result<Arc<ObjectBucket>, crate::Error>> {
        Box::pin(async move { Ok(Arc::new(self.reach(&self.entry(home, number).await?).await?)) })
    }

    fn loads_gates(&self) -> bool {
        true
    }
}
