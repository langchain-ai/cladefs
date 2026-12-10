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
}

impl<B: Bucket> RoutedBucket<B> {
    /// Routes requests for other buckets' cells via `resolve`, keeping `home`'s own unrouted.
    pub fn new(home: Arc<B>, resolve: Arc<dyn Resolve<B>>) -> Self {
        Self {
            home,
            route: Some(Route { resolve, home: Mutex::default(), members: Mutex::default() }),
            mirrored: Mutex::default(),
            mirrors: crate::mirror::Mirrors::default(),
        }
    }

    /// Wraps a single bucket with routing disabled.
    pub fn unrouted(home: Arc<B>) -> Self {
        Self {
            home,
            route: None,
            mirrored: Mutex::default(),
            mirrors: crate::mirror::Mirrors::default(),
        }
    }

    /// Attaches a host-wide mirror copy limiter shared across all routed buckets on the host
    /// (board 15097, review 318 #1840).
    pub fn with_mirror_limiter(mut self, limiter: crate::mirror::MirrorLimiter) -> Self {
        self.mirrors = crate::mirror::Mirrors::with_limiter(limiter);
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
    pub async fn numbered(&self, number: u16) -> Result<Arc<B>, crate::Error> {
        let route = self.route.as_ref().ok_or(crate::Error::NoBucket(number))?;
        if let Some(member) = route.members.lock().unwrap().get(&number) {
            return Ok(member.clone());
        }
        let opened = route.resolve.open(&self.home, number).await?;
        Ok(route.members.lock().unwrap().entry(number).or_insert(opened).clone())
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

    async fn numbered_answered(&self, number: u16, key: &str) -> Result<Arc<B>, Refused> {
        let mut failures = 0u32;
        loop {
            match self.numbered(number).await {
                Ok(member) => return Ok(member),
                Err(crate::Error::Refused(refusal)) => return Err(refusal),
                Err(crate::Error::NoBucket(missing)) => {
                    log::error!(
                        "bucket: reaching bucket {missing}, for {key}: no bucket {missing} is recorded"
                    );
                    return Err(Refused::of(key, Refusal::NoBucket(missing)));
                }
                // Out of reach while reading identity or the registry, or a newly added bucket
                // whose `identity` object has not yet been written by concurrent `identity::add`:
                // asked again, as every request of a bucket is (review 483 #3050).
                Err(err) if is_transient_route_error(&err) => {
                    failures = failures.saturating_add(1);
                    self.pause(failures).await;
                }
                // cladefs: mismatched, corrupt, wrong-format or malformed-URL buckets fail for
                // good, never retried forever (board 10446, hotbed review 94).
                Err(err) => {
                    log::error!("bucket: reaching bucket {number}, for {key}: {err}");
                    return Err(Refused::of(key, Refusal::Unreadable));
                }
            }
        }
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
        self.numbered(number).await.map(Some).map_err(|err| match err {
            // cladefs: an unrecorded bucket or permanent routing error will not appear by waiting;
            // refuse immediately so callers fail promptly instead of retrying forever (board 14543).
            crate::Error::NoBucket(missing) => {
                log::error!("bucket: reaching bucket {missing}, for {key}: {err}");
                Error::Refused(Refusal::NoBucket(missing))
            }
            crate::Error::Refused(refused) => Error::Refused(refused.refusal),
            // Transient transport errors or a newly added bucket whose `identity` object has not
            // yet been written by concurrent `identity::add` (`Mismatched { found: None, .. }`)
            // remain retryable (review 483 #3050).
            err if is_transient_route_error(&err) => {
                log::warn!("bucket: reaching bucket {number}, for {key}: {err}");
                Error::Unavailable
            }
            err => {
                log::error!("bucket: reaching bucket {number}, for {key}: {err}");
                Error::Refused(Refusal::Unreadable)
            }
        })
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

impl From<Arc<ObjectBucket>> for RoutedBucket<ObjectBucket> {
    fn from(bucket: Arc<ObjectBucket>) -> Self {
        Self::unrouted(bucket)
    }
}

impl<B: Bucket> Bucket for RoutedBucket<B> {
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
        let mut failures = 0u32;
        let member = loop {
            match self.numbered(number).await {
                Ok(member) => break member,
                Err(err) if is_transient_route_error(&err) => {
                    failures = failures.saturating_add(1);
                    self.home.pause(failures).await;
                }
                Err(err) => return Err(err),
            }
        };
        match crate::gates::get(&*member).await? {
            Some(gates) => {
                member.ratchet().advance(gates)?;
                Ok(gates.storage)
            }
            None => Ok(formats::gates::OLDEST_STORAGE),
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
        match member.get(layout::FORMATS).await {
            Ok(object) => {
                let gates = formats::Gates::decode(&object.bytes)?;
                gates.validate()?;
                Ok(gates.storage)
            }
            Err(Error::NotFound) => Ok(formats::gates::OLDEST_STORAGE),
            Err(Error::Refused(refusal)) => {
                Err(crate::bucket::Refused::of(layout::FORMATS, refusal).into())
            }
            Err(err) => Err(crate::Error::Read(format!("{}: {err}", layout::FORMATS))),
        }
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
        match self.member(key).await? {
            Some(member) => member.put(key, bytes, mode).await,
            None => self.home.put(key, bytes, mode).await,
        }
    }

    async fn rewritable(&self, key: &str) {
        match self.member(key).await {
            Ok(Some(member)) => member.rewritable(key).await,
            // Out of reach: spaced as this bucket's writes are; the write itself goes to its own
            // bucket, which answers for it.
            Ok(None) | Err(_) => self.home.rewritable(key).await,
        }
    }

    fn rewrites_spaced(&self) -> bool {
        self.home.rewrites_spaced()
    }

    async fn delete(&self, key: &str) -> Result<(), Error> {
        match self.member(key).await? {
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
            match self.member(key).await? {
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
    ) -> futures::future::BoxFuture<'a, Result<usize, crate::bucket::Refused>> {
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
                    let member = self.numbered_answered(target, group[0]).await?;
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

#[cfg(test)]
mod tests {
    use super::*;
    #[allow(unused_imports)]
    use crate::layout::Keys as _;
    use crate::testing::{Direct, SimBucket};
    use futures::executor::block_on;
    use std::collections::VecDeque;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// A cell of bucket 2, whose version at 3 bucket 1 holds a mirror of.
    const PARENT: layout::CellId = layout::CellId { tenant: 1, id: 2 << 48 | 5 };

    /// A bucket of the simulation's, whose reads of `failing` fail as `fails` says, each in turn,
    /// and which counts the requests it is asked.
    struct Scripted {
        objects: Direct,
        failing: String,
        fails: Mutex<VecDeque<Error>>,
        requests: AtomicUsize,
    }

    impl Scripted {
        fn new(failing: &str) -> Self {
            let (fails, requests) = Default::default();
            Self { objects: Direct(SimBucket::new()), failing: failing.to_owned(), fails, requests }
        }

        /// One whose hosts are gated at `storage`, whatever `CLADEFS_TEST_STORAGE` says: of tests
        /// of a home and a member bucket gated apart (board 16382, review 706).
        fn gated(storage: u32) -> Self {
            let objects = SimBucket::new().with_ratchet(crate::testing::ratchet_at(storage));
            Self { objects: Direct(objects), ..Self::new("") }
        }

        /// What a read of `key` fails with, if it does: counted either way.
        fn fails(&self, key: &str) -> Option<Error> {
            self.requests.fetch_add(1, Ordering::Relaxed);
            (key == self.failing).then(|| self.fails.lock().unwrap().pop_front()).flatten()
        }
    }

    impl Bucket for Scripted {
        async fn get(&self, key: &str) -> Result<Object, Error> {
            match self.fails(key) {
                Some(error) => Err(error),
                None => self.objects.get(key).await,
            }
        }

        async fn get_range(&self, key: &str, range: ByteRange) -> Result<Vec<u8>, Error> {
            match self.fails(key) {
                Some(error) => Err(error),
                None => self.objects.get_range(key, range).await,
            }
        }

        async fn head(&self, key: &str) -> Result<Meta, Error> {
            match self.fails(key) {
                Some(error) => Err(error),
                None => self.objects.head(key).await,
            }
        }

        async fn list(&self, prefix: &str) -> Result<Vec<Meta>, Error> {
            match self.fails(prefix) {
                Some(error) => Err(error),
                None => self.objects.list(prefix).await,
            }
        }

        async fn list_delimited(&self, prefix: &str, page: Page<'_>) -> Result<Listing, Error> {
            self.requests.fetch_add(1, Ordering::Relaxed);
            self.objects.list_delimited(prefix, page).await
        }

        async fn put(
            &self,
            key: &str,
            bytes: crate::Bytes,
            mode: PutMode,
        ) -> Result<Version, Error> {
            self.requests.fetch_add(1, Ordering::Relaxed);
            self.objects.put(key, bytes, mode).await
        }

        async fn delete(&self, key: &str) -> Result<(), Error> {
            self.requests.fetch_add(1, Ordering::Relaxed);
            self.objects.delete(key).await
        }

        fn now(&self) -> u64 {
            self.objects.now()
        }

        fn ratchet(&self) -> &formats::Ratchet {
            self.objects.ratchet()
        }
    }

    /// Opens each bucket of the numbers it holds as the one it holds.
    struct Members(BTreeMap<u16, Arc<Scripted>>);

    impl Resolve<Scripted> for Members {
        fn open<'a>(
            &'a self,
            _: &'a Scripted,
            number: u16,
        ) -> futures::future::BoxFuture<'a, Result<Arc<Scripted>, crate::Error>> {
            let found = self.0.get(&number).cloned().ok_or(crate::Error::NoBucket(number));
            Box::pin(std::future::ready(found))
        }
    }

    /// Wraps `Scripted` and panics if `pause` is called more than twice, catching unbounded
    /// retry loops on permanent errors without relying on wall-clock timers.
    struct FailOnSpin(Scripted);

    impl Bucket for FailOnSpin {
        async fn get(&self, key: &str) -> Result<Object, Error> {
            self.0.get(key).await
        }
        async fn get_range(&self, key: &str, range: ByteRange) -> Result<Vec<u8>, Error> {
            self.0.get_range(key, range).await
        }
        async fn head(&self, key: &str) -> Result<Meta, Error> {
            self.0.head(key).await
        }
        async fn list(&self, prefix: &str) -> Result<Vec<Meta>, Error> {
            self.0.list(prefix).await
        }
        async fn list_delimited(&self, prefix: &str, page: Page<'_>) -> Result<Listing, Error> {
            self.0.list_delimited(prefix, page).await
        }
        async fn put(
            &self,
            key: &str,
            bytes: crate::Bytes,
            mode: PutMode,
        ) -> Result<Version, Error> {
            self.0.put(key, bytes, mode).await
        }
        async fn delete(&self, key: &str) -> Result<(), Error> {
            self.0.delete(key).await
        }
        fn now(&self) -> u64 {
            self.0.now()
        }
        fn ratchet(&self) -> &formats::Ratchet {
            self.0.ratchet()
        }
        fn pause(&self, failures: u32) -> impl Future<Output = ()> + Send {
            async move {
                assert!(
                    failures < 3,
                    "storage_for spun {failures} times retrying permanent bucket-resolution error"
                );
            }
        }
    }

    struct MissingMember;

    impl Resolve<FailOnSpin> for MissingMember {
        fn open<'a>(
            &'a self,
            _: &'a FailOnSpin,
            number: u16,
        ) -> futures::future::BoxFuture<'a, Result<Arc<FailOnSpin>, crate::Error>> {
            Box::pin(std::future::ready(Err(crate::Error::NoBucket(number))))
        }
    }

    /// Reproducer: `RoutedBucket::storage_for` loops forever on permanent member-resolution errors
    /// (such as `Error::NoBucket`) because `self.member(&key)` collapses all resolution errors into
    /// `Error::Unavailable`, which `storage_for` retries forever.
    #[test]
    fn storage_for_fails_fast_on_unknown_member_bucket() {
        let home = Arc::new(FailOnSpin(Scripted::new("")));
        block_on(crate::identity::format(&home.0.objects, &Default::default())).unwrap();
        let routed = RoutedBucket::new(home, Arc::new(MissingMember));
        let unknown = layout::CellId { tenant: 1, id: (99u64 << 48) | 1 };
        let res = block_on(routed.storage_for(unknown));
        assert!(res.is_err(), "expected fast error for unrecorded member bucket 99, got {res:?}");
    }

    /// Review 347 #2064: `RoutedBucket::list_any` must propagate permanent member-resolution
    /// errors (`NoBucket`) immediately instead of retrying forever.
    #[test]
    fn list_any_fails_fast_on_unknown_member_bucket() {
        let home = Arc::new(FailOnSpin(Scripted::new("")));
        block_on(crate::identity::format(&home.0.objects, &Default::default())).unwrap();
        let routed = RoutedBucket::new(home, Arc::new(MissingMember));
        let unknown = layout::CellId { tenant: 1, id: (99u64 << 48) | 1 };
        let prefix = layout::origin(unknown, 1);
        let res = block_on(crate::bucket::list_any(&routed, &prefix, &|_| true));
        assert!(res.is_err(), "expected fast error for unrecorded member bucket 99, got {res:?}");
    }

    /// Regression test (board 15151 / board 15200): cross-bucket writes (`lifecycle::fork_version`
    /// -> `refer`, `lifecycle::retire` -> `mark_retired`, `evidence::write`) routed from a
    /// storage-2 home bucket to a storage-1 member bucket must encode v35 objects using the target
    /// member's `storage_for(parent)` gate rather than `home.ratchet()`.
    #[test]
    fn cross_bucket_refer_retire_and_evidence_respect_member_storage_gate() {
        let home = Arc::new(Scripted::gated(formats::gates::CURRENT_STORAGE));
        let member = Arc::new(Scripted::gated(1));
        let child_in_1 = layout::CellId { tenant: 1, id: (1u64 << 48) | 7 };
        block_on(async {
            crate::identity::format(&home.objects, &Default::default()).await.unwrap();
            let v1_gates =
                formats::Gates { storage: 1, removed_fxfs: formats::gates::CURRENT_REMOVED_FXFS };
            crate::bucket::create(&member.objects, layout::FORMATS, v1_gates.encode())
                .await
                .unwrap();

            let routed = RoutedBucket::new(
                home.clone(),
                Arc::new(Members(BTreeMap::from([(2, member.clone())]))),
            );
            assert_eq!(
                routed.ratchet().storage(),
                formats::gates::CURRENT_STORAGE,
                "home bucket must be on CURRENT_STORAGE"
            );
            assert_eq!(
                routed.storage_for(PARENT).await.unwrap(),
                1,
                "member bucket 2 must be gated at storage 1"
            );

            let (writer, origin) = crate::testing::versioned(
                &member,
                PARENT,
                vec![(extent_device::ExtentId::new(PARENT.id, 1), b"data".to_vec())],
            )
            .await;

            // 1. Cross-bucket fork writes `Reference` into member bucket 2.
            crate::testing::fork_version(&routed, child_in_1, crate::testing::VERSION, origin, 42)
                .await
                .unwrap();
            let ref_key = layout::reference(PARENT, origin.at, child_in_1);
            let ref_obj =
                member.objects.get(&ref_key).await.expect("reference written in bucket 2");
            let ref_ver: u32 = layout::decode(&ref_obj.bytes[..4]).unwrap();
            assert_eq!(
                ref_ver,
                layout::FORMAT_STORAGE_V1,
                "cross-bucket Reference in storage-1 member bucket must be v35, got v{ref_ver}"
            );

            // 2. Cross-bucket evidence writes `Evidence` into member bucket 2.
            let ev_key = crate::evidence::write(
                &routed,
                crate::evidence::Of { origin, tenant: PARENT.tenant },
                &[crate::evidence::Unit {
                    extent: extent_device::ExtentId::new(PARENT.id, 1),
                    mib: 0,
                    first: 0,
                }],
                writer.keys().encrypting(),
            )
            .await
            .unwrap();
            let ev_obj = member.objects.get(&ev_key).await.expect("evidence written in bucket 2");
            let footer_bytes =
                extent_frame::footer(&ev_obj.bytes, &writer.keys().of(PARENT.id)).unwrap();
            let ev_footer = crate::evidence::Footer::decode(footer_bytes).unwrap();
            assert_eq!(
                ev_footer.format,
                layout::FORMAT_STORAGE_V1,
                "cross-bucket Evidence in storage-1 member bucket must be v35, got v{}",
                ev_footer.format
            );

            // 3. Cross-bucket retire writes `Retired` mark into member bucket 2.
            crate::lifecycle::retire(&routed, &[ref_key.as_str()]).await.unwrap();
            let mark_key = layout::retired_of(&ref_key).unwrap();
            let mark_obj =
                member.objects.get(&mark_key).await.expect("retired mark written in bucket 2");
            let mark_ver: u32 = layout::decode(&mark_obj.bytes[..4]).unwrap();
            assert_eq!(
                mark_ver,
                layout::FORMAT_STORAGE_V1,
                "cross-bucket Retired mark in storage-1 member bucket must be v35, got v{mark_ver}"
            );
        });
    }

    /// Reproducer (board 15200): `Writer` opened on a `RoutedBucket` whose home bucket is at
    /// storage 2 while the target cell's member bucket is gated at storage 1 reads
    /// `self.bucket.ratchet().storage()` (home's ratchet = 2) in `Writer::bucket_format()`,
    /// `Writer::checkpoint()`, and `Writer::acknowledge_with_checkpoint()`, encoding v36 segments
    /// and checkpoints into the storage-1 member bucket.
    #[test]
    fn routed_writer_respects_member_storage_gate() {
        let home = Arc::new(Scripted::gated(formats::gates::CURRENT_STORAGE));
        let member = Arc::new(Scripted::gated(1));
        block_on(async {
            crate::identity::format(&home.objects, &Default::default()).await.unwrap();
            let v1_gates =
                formats::Gates { storage: 1, removed_fxfs: formats::gates::CURRENT_REMOVED_FXFS };
            crate::bucket::create(&member.objects, layout::FORMATS, v1_gates.encode())
                .await
                .unwrap();
            crate::gates::load_for_host(&member.objects, member.objects.ratchet()).await.unwrap();
            crate::lifecycle::create(&member.objects, PARENT, 0).await.unwrap();

            let routed = Arc::new(RoutedBucket::new(
                home.clone(),
                Arc::new(Members(BTreeMap::from([(2, member.clone())]))),
            ));
            assert_eq!(
                routed.ratchet().storage(),
                formats::gates::CURRENT_STORAGE,
                "home bucket must be on CURRENT_STORAGE"
            );
            assert_eq!(
                routed.storage_for(PARENT).await.unwrap(),
                1,
                "member bucket 2 must be gated at storage 1"
            );

            let writer = crate::writer::Writer::open(routed, PARENT, 1, 0).await.unwrap();
            let writer_fmt = writer.bucket_format();

            // Write and acknowledge one segment, then write a checkpoint into bucket 2.
            let mut chain = writer.chain();
            let encrypting = writer.keys().try_encrypting().unwrap();
            let ext = extent_device::ExtentId::new(PARENT.id, chain.next_sequence());
            let commit = crate::batch::Commit {
                tag: chain.tag(1),
                extents: vec![(ext, b"payload".to_vec())],
                own: Vec::new(),
                own_preframed: Vec::new(),
                frees: Vec::new(),
                root: Some(b"root".to_vec()),
                capacity: None,
                next_sequence: chain.next_sequence() + 1,
            };
            let objects = crate::batch::SegmentBuilder::from(commit)
                .close(&mut chain)
                .frame_as(encrypting, layout::Framing::flat(layout::FORMAT_STORAGE_V1));
            let seg = writer.add_segment(objects).unwrap();
            writer.upload(seg).await.unwrap();
            writer.acknowledge().await.unwrap();
            let ckpt_seg = writer.checkpoint().await.unwrap().expect("checkpoint written");
            let ckpt_key = writer.paths().checkpoint(PARENT, ckpt_seg, writer.epoch());
            let ckpt_obj =
                member.objects.get(&ckpt_key).await.expect("checkpoint written in bucket 2");
            let ckpt_footer =
                extent_frame::footer(&ckpt_obj.bytes, &writer.keys().of(PARENT.id)).unwrap();
            let ckpt_ver: u32 = layout::decode(&ckpt_footer[..4]).unwrap();

            assert_eq!(
                writer_fmt,
                layout::FORMAT_STORAGE_V1,
                "Writer::bucket_format() for storage-1 member cell must be v35, got v{writer_fmt}"
            );
            assert_eq!(
                ckpt_ver,
                layout::FORMAT_STORAGE_V1,
                "Writer::checkpoint() in storage-1 member bucket must be v35, got v{ckpt_ver}"
            );
        });
    }
}
