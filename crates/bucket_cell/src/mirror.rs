// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs: mirrors (backlog doc-23, Mirrors; TASK-633.8). A version of a cell forked into another
//! bucket is copied there, byte for byte at the same keys, so that the children there read it from
//! their own bucket, cheaply, and with the cell's own bucket out of reach. One mirror serves every
//! child of the version in that bucket.
//!
//! A mirror of `parent`'s version at `at` into this bucket, B, from the parent's, A, in the order
//! `spec_models::buckets` checks:
//!
//! 1. In B, a best-effort prefix `LIST` on [`layout::pins`] checks for an active (non-stale) pin
//!    from another mirror run to avoid duplicate cross-region copy egress ([`Mirrored::UnderWay`]).
//!    If none stands, this run draws a fresh random run ID and creates its own write-once **pin**
//!    ([`layout::pin`], `PutMode::Create`), a reference under the parent's prefix that keeps what
//!    it copies from B's collector while it copies ([`crate::collector::Collector::collect_copy`]).
//!    A pin unrefreshed for [`PIN_STALE`] is stale, its host dead: another mirror run proceeds with
//!    its own fresh run ID, and B's collector reaps stale pins.
//! 2. Its **marker slot claimed in B** ([`layout::mirror`]): if already
//!    [`layout::MirrorState::Marked`] (marked by a mirror begun before), on to step 7
//!    (`mirrorResumesMarked`), with no hold: the marking mirror's stands until B's collector
//!    deletes all holds for this bucket via prefix `LIST`, with the marker, and one written again
//!    after that would stand for good (`mirrorHoldsUnmarked`). Otherwise this run claims the slot
//!    in [`layout::MirrorState::Copying`] (`PutMode::Create`, or conditional `PutMode::Update`
//!    over a prior `Copying` slot whose owner's pin is absent or stale, board 9498).
//! 3. In A, its own write-once **hold** ([`layout::hold`], `PutMode::Create`), a reference under
//!    the parent's prefix there (`mirrorHolds`), before it reads the head: it keeps the version
//!    whole in A, and the parent's cell from being removed with what the version inherits from
//!    other cells, which the mirror does not copy, while the copy stands. B's collector deletes
//!    all holds matching [`layout::holds`] as the copy goes.
//! 4. The parent's **head read in A**, naming the version, or the mirror is given up, its own hold
//!    and pin dropped (`mirrorChecks`): [`Mirrored::Unnamed`].
//! 5. **Every object of the version under the parent's prefix copied** into B, create-only: the
//!    checkpoint at the version, what recovering it read and the objects its extents are in, read
//!    where the router sends them. An object gone from A gives the mirror up, whatever order the
//!    copies end in (board 8439). Its pin refreshed as it goes, by its host's clock (board 8469),
//!    the mirror given up if its pin was reaped as stale.
//! 6. In B, the **marker** ([`layout::mirror`]) transitioned conditionally (`PutMode::Update`)
//!    from `Copying` to [`layout::MirrorState::Marked`] once every object is copied
//!    (`markerAfterCopy`, `marksOwn`, board 9498): if another run took over `Copying` after this
//!    run's pin went stale or B's collector deleted the copy meanwhile, the conditional update is
//!    rejected however late it lands. From then on, reads of the version in B are served there
//!    ([`crate::object_bucket::ObjectBucket`]).
//! 7. **The children of B referring in A listed**, after the marker (`mirrorListsAfterMark`), and
//!    their references written in B; then, the head read again in A naming the version still
//!    (`mirrorRereadsBeforeRetiring`), retired in A.
//! 8. Once step 7 succeeds, delete this run's pin. On error leave it for the collector.
//!
//! Each run's pin and hold keys are write-once and disjoint per run (board 11699, `releasesOwn`):
//! letting go deletes its own hold (first) and pin with plain unconditional `DELETE`
//! ([`bucket::delete`]), so a delete landing however late never removes another run's pin or hold
//! and requires zero conditional-DELETE support on any backend. Marking is fenced by the
//! conditional `Copying -> Marked` version transition on [`layout::mirror`] (`marksOwn`, board
//! 9498), with no lease-window assumption on request flight time.
//!
//! Every step is create-only, idempotent, or a deletion of this run's own key: a mirror stopped
//! anywhere is resumed by a fresh run, what earlier runs wrote kept, and B's collector reaps stale
//! pins (deleting their matching hold in A first when unmarked). The next fork of the version into
//! B, and the next opening of a child of it in B, begin one stopped before its marker once its pin
//! is stale: one stopped after it, they find marked, and leave to B's collector, the children not
//! yet moved referring in A.
//!
//! A fork into B refers in B once the marker is there ([`Here`], [`crate::lifecycle`]).

use crate::bucket::{self, Bucket, Created, Meta, Refused, Updated, Version};
use crate::layout::{self, CellId, Keys as _, Kind, Mirror, Reference};
use crate::recovery::{self, Checkpoints};
use crate::{Error, lifecycle};
use futures::future::BoxFuture;
use std::collections::BTreeSet;
use std::time::Duration;
use tokio::time::Instant;

/// What a mirror came to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Mirrored {
    /// Marked: the objects it copied (those there already counted too), the references of this
    /// bucket's children it wrote here, and how many of them it retired in the parent's bucket,
    /// whether there or not: all, if its head named the version still, else none.
    Done { copied: usize, referred: usize, retired: usize },
    /// Given up, its version named no more by its cell's head, or its cell deleted: no mirror of it
    /// is wanted again.
    Unnamed,
    /// Given up, as the reason says: an object of it gone, or its pin taken over.
    GaveUp(String),
    /// Another mirror of the version holds its pin: under way, or its host dead not long enough
    /// ago to tell ([`PIN_STALE`]).
    UnderWay,
}

/// cladefs: how long, by its bucket's clock, a mirror's pin stands unrefreshed before it is held
/// stale: its mirror's host dead, or stopped as long. A stale pin keeps nothing from B's collector
/// ([`crate::collector::Collector::collect_copy`]), and the next mirror of its version takes over
/// the marker slot. A mirror refreshes its pin a tenth of that apart while it copies
/// ([`PIN_REFRESH`]), and right before its conditional marker transition.
pub const PIN_STALE: u64 = 10 * 60 * 1000;

/// How long a mirror goes from one refresh of its pin to the next while it copies, by its host's
/// monotonic clock (board 8469): the bucket's, which a pin's staleness is told by, may be stepped,
/// back or forward, as NTP steps a host's.
const PIN_REFRESH: Duration = Duration::from_millis(PIN_STALE / 10);

/// Whether the pin `meta` lists in `own` is stale ([`PIN_STALE`]).
pub fn stale(own: &impl Bucket, meta: &Meta) -> bool {
    meta.modified.saturating_add(PIN_STALE) < own.now()
}

/// cladefs: a bucket as forks into it see the mirrors there of versions of other buckets' cells
/// (doc-23, Mirrors; TASK-633.8): [`Bucket::mirrors`]. A fork refers in this bucket once the
/// version's marker is there, and in the parent's before; having referred there, it reads the
/// marker again after the parent's head, and refers here if it is there then (`forksRecheck`,
/// `forksLeaveA`).
pub trait Here: Send + Sync {
    /// Whether the mirror of `parent`'s version at `at` is marked in this bucket, read there now:
    /// never for a cell of this bucket's own. Refuses a marker of an unsupported format
    /// ([`Error::BucketFormat`]).
    fn marked(&self, parent: CellId, at: u64) -> BoxFuture<'_, Result<bool, Error>>;

    /// Creates `bytes` at `key` in this bucket, whatever cell `key` is of ([`bucket::create`]).
    fn create<'a>(&'a self, key: &'a str, bytes: Vec<u8>) -> BoxFuture<'a, Result<(), Refused>>;

    /// Retires the references at `keys` of cells of other buckets in this bucket, marked first
    /// ([`lifecycle::retire`]): those of children of this bucket a mirror moved here, or forks
    /// wrote here, their cells dead. Others it leaves. How many it retired, whether there or not,
    /// as a pass counts its retirements ([`crate::collector::Report::retired`]).
    fn retire<'a>(&'a self, keys: &'a [&'a str]) -> BoxFuture<'a, Result<usize, Error>>;

    /// Shared host-wide concurrency limiter for full-object mirror reads/copies (board 15097,
    /// review 318 #1840).
    fn limiter(&self) -> Option<&MirrorLimiter> {
        None
    }
}

/// A mirror run's write-once pin, held: its disjoint `run` ID, key, bytes, and the version of its
/// last refresh.
struct Pin {
    run: u64,
    key: String,
    bytes: Vec<u8>,
    version: Version,
    /// When the write of it that landed last was sent, by the host's monotonic clock (board 8469):
    /// before its bucket took it, so that the pin is no older than this says, whatever the
    /// bucket's clock is stepped to.
    sent: Instant,
}

/// What [`claim_marker`] found at [`layout::mirror`].
enum Claimed {
    /// This run owns [`layout::mirror`] in [`layout::MirrorState::Copying`] at this version.
    Copying(Version),
    /// [`layout::mirror`] is already [`layout::MirrorState::Marked`].
    Marked,
    /// Another mirror actively owns [`layout::mirror`] in `Copying` (or won a concurrent takeover).
    UnderWay,
}

/// Claims [`layout::mirror`] in `own` in [`layout::MirrorState::Copying`] for `run`, taking over
/// a prior `Copying` slot conditionally when its owner's pin is absent or stale, or returns
/// [`Claimed::Marked`] / [`Claimed::UnderWay`] (board 9498).
async fn claim_marker(
    own: &impl Bucket,
    parent: CellId,
    at: u64,
    marker: &str,
    run: u64,
) -> Result<Claimed, Error> {
    let format = layout::format_for_storage(own.ratchet().storage())?;
    let copying = layout::encode(&Mirror::copying_as(run, format));
    match bucket::create(own, marker, copying.clone()).await? {
        Created::Created(version) => Ok(Claimed::Copying(version)),
        Created::Exists(found) => match Mirror::decode(&found.bytes)?.state {
            layout::MirrorState::Marked => Ok(Claimed::Marked),
            layout::MirrorState::Copying { owner } => {
                if let Some(meta) = bucket::head(own, &layout::pin(parent, at, owner)).await?
                    && !stale(own, &meta)
                {
                    return Ok(Claimed::UnderWay);
                }
                match bucket::update(own, marker, copying, &found.meta.version).await? {
                    Updated::Updated(version) => Ok(Claimed::Copying(version)),
                    Updated::Changed => Ok(Claimed::UnderWay),
                }
            }
        },
    }
}

/// Transitions `marker` from `Copying` to [`layout::MirrorState::Marked`] conditionally on
/// `version` (`PutMode::Update`, board 9498): returns `false` if another mirror took over the
/// marker slot or B's collector deleted the copy meanwhile, however late the request lands.
async fn mark(own: &impl Bucket, marker: &str, version: &Version) -> Result<bool, Error> {
    let format = layout::format_for_storage(own.ratchet().storage())?;
    let marked = layout::encode(&Mirror::marked_as(format));
    Ok(matches!(bucket::update(own, marker, marked, version).await?, Updated::Updated(_)))
}

impl Pin {
    /// Creates a fresh per-run pin of `parent`'s version at `at` in `own` (`PutMode::Create`),
    /// after a best-effort prefix `LIST` on [`layout::pins`] to skip copying when another mirror
    /// already holds a non-stale pin ([`Mirrored::UnderWay`], board 11699).
    async fn take(own: &impl Bucket, parent: CellId, at: u64) -> Result<Option<Self>, Error> {
        let existing = bucket::list(own, &layout::pins(parent, at)).await?;
        if existing
            .iter()
            .any(|meta| matches!(layout::kind(&meta.key), Kind::Pin { .. }) && !stale(own, meta))
        {
            return Ok(None);
        }
        let run = own.random_u64();
        let key = layout::pin(parent, at, run);
        let format = layout::format_for_storage(own.ratchet().storage())?;
        let bytes = layout::encode(&Reference::of_format(run, format));
        let sent = Instant::now();
        let Created::Created(version) = bucket::create(own, &key, bytes.clone()).await? else {
            return Ok(None);
        };
        Ok(Some(Self { run, key, bytes, version, sent }))
    }

    /// The write-once hold key of this mirror run in the parent's bucket (board 11699).
    fn hold_key(&self, parent: CellId, at: u64, number: u16) -> String {
        layout::hold(parent, at, number, self.run)
    }

    /// The bytes of this mirror run's hold, encoded for the target parent bucket's layout format
    /// (board 15205).
    fn hold_as(&self, format: u32) -> Vec<u8> {
        layout::encode(&Reference::of_format(self.run, format))
    }

    /// Writes it again, if [`PIN_REFRESH`] passed since it was last written, by its host's clock,
    /// or `now`: false if it was reaped as stale or overwritten.
    async fn refresh(&mut self, own: &impl Bucket, now: bool) -> Result<bool, Refused> {
        if !now && self.sent.elapsed() < PIN_REFRESH {
            return Ok(true);
        }
        let sent = Instant::now();
        Ok(match bucket::update(own, &self.key, self.bytes.clone(), &self.version).await? {
            Updated::Updated(version) => {
                (self.version, self.sent) = (version, sent);
                true
            }
            Updated::Changed => false,
        })
    }

    /// Unconditionally deletes this run's own pin (board 11699): disjoint per run, so even a
    /// delete landing arbitrarily late never removes another run's pin (`releasesOwn`).
    async fn release(self, own: &impl Bucket) -> Result<(), Refused> {
        bucket::delete(own, &self.key).await
    }

    /// Unconditionally deletes this run's own `hold` in `bucket` first, then this run's own pin
    /// in `own` (board 11699): disjoint per run, so neither delete can remove another run's hold
    /// or pin however late it lands. Deleting `hold` before `pin` ensures that a crash between
    /// the two leaves the pin in B for B's collector to reap.
    async fn release_holding(
        self,
        own: &impl Bucket,
        bucket: &impl Bucket,
        hold: &str,
    ) -> Result<(), Refused> {
        bucket::delete(bucket, hold).await?;
        self.release(own).await
    }
}

/// How many objects a mirror copies at once.
const COPIES_AT_ONCE: usize = 8;

/// A version, by its cell and the segment it ends.
type Of = (CellId, u64);

/// Host-wide concurrency cap shared across all [`Mirrors`] / [`crate::routed::RoutedBucket`]s on a
/// host so concurrent mirrors of distinct versions (and across multiple buckets or collector
/// resumes) bound total full-object checkpoint and segment downloads to [`COPIES_AT_ONCE`]
/// (board 15097, review 318 #1840/#1841).
#[derive(Clone)]
pub struct MirrorLimiter {
    permits: std::sync::Arc<tokio::sync::Semaphore>,
}

impl Default for MirrorLimiter {
    fn default() -> Self {
        Self { permits: std::sync::Arc::new(tokio::sync::Semaphore::new(COPIES_AT_ONCE)) }
    }
}

impl MirrorLimiter {
    async fn acquire(&self) -> tokio::sync::SemaphorePermit<'_> {
        self.permits.acquire().await.expect("mirror copy semaphore never closes")
    }
}

/// What a process knows of the mirrors into its bucket (doc-23, Mirrors): the versions marked
/// here, or found named no more, of which it wants no mirror, and its mirrors' turns, its mirrors
/// of one version made one after another, so that one asked for later finds the version marked
/// rather than another mirror under way. Shared by its clones; a process's own, which its death
/// takes with it.
#[derive(Clone, Default)]
pub struct Mirrors {
    known: std::sync::Arc<std::sync::Mutex<Known>>,
    /// Host-wide cap on concurrent full-object reads/copies across all versions (board 15097).
    limiter: MirrorLimiter,
}

#[derive(Default)]
struct Known {
    marked: std::collections::HashSet<Of>,
    /// Those whose mirrors found them named no more: none of them is wanted again.
    unnamed: std::collections::HashSet<Of>,
    making: std::collections::HashMap<Of, std::sync::Arc<tokio::sync::Mutex<()>>>,
}

impl Mirrors {
    /// Creates a mirror coordinator sharing the host-wide copy `limiter` (review 318 #1840).
    pub fn with_limiter(limiter: MirrorLimiter) -> Self {
        Self { known: std::sync::Arc::default(), limiter }
    }

    /// Returns this coordinator's shared copy limiter.
    pub fn limiter(&self) -> &MirrorLimiter {
        &self.limiter
    }
    /// Notes `parent`'s version at `at` marked here, as a read of its marker found it.
    pub fn marked(&self, parent: CellId, at: u64) {
        self.known.lock().unwrap().marked.insert((parent, at));
    }

    /// The turn of a mirror of `origin`'s version, taken as it is asked for, if free, else to be
    /// waited for ([`Turn::mirror`]): none if the version is known marked or unnamed.
    pub fn turn(&self, origin: layout::Origin) -> Option<Turn> {
        let version = (origin.parent, origin.at);
        let mut known = self.known.lock().unwrap();
        if known.marked.contains(&version) || known.unnamed.contains(&version) {
            return None;
        }
        let one = known.making.entry(version).or_default().clone();
        // Held by another mirror of the version: this one waits its turn (Turn::mirror).
        let held = one.clone().try_lock_owned().ok();
        Some(Turn { mirrors: self.clone(), version, one: Some(one), held })
    }

    /// Whether no mirror holds or waits for a turn.
    pub fn idle(&self) -> bool {
        self.known.lock().unwrap().making.is_empty()
    }
}

/// A mirror's turn among its process's mirrors of one version ([`Mirrors::turn`]): let go as it
/// drops, the version's lock with it once no other turn holds it.
pub struct Turn {
    mirrors: Mirrors,
    version: Of,
    one: Option<std::sync::Arc<tokio::sync::Mutex<()>>>,
    held: Option<tokio::sync::OwnedMutexGuard<()>>,
}

impl Turn {
    /// Waits for its turn, then the mirror its child `child` wants ([`wanted`]): the version found
    /// unnamed noted so, wanted no more.
    pub async fn mirror(
        mut self,
        bucket: &impl Bucket,
        own: &impl Bucket,
        number: u16,
        child: CellId,
        origin: layout::Origin,
    ) -> Result<Option<Mirrored>, Error> {
        if self.held.is_none()
            && let Some(one) = &self.one
        {
            self.held = Some(one.clone().lock_owned().await);
        }
        let mirrored =
            wanted_with(bucket, own, number, child, origin, Some(&self.mirrors.limiter)).await?;
        if mirrored == Some(Mirrored::Unnamed) {
            self.mirrors.known.lock().unwrap().unnamed.insert(self.version);
        }
        Ok(mirrored)
    }
}

impl Drop for Turn {
    fn drop(&mut self) {
        self.held = None;
        let mut known = self.mirrors.known.lock().unwrap();
        self.one = None;
        if known.making.get(&self.version).is_some_and(|one| std::sync::Arc::strong_count(one) == 1)
        {
            known.making.remove(&self.version);
        }
    }
}

/// The mirror into this bucket, numbered `number`, whose own bucket is `own`, of the version
/// `child` was forked from, `origin`, which the child's fork, or its cell's opening, asks for
/// (doc-23: the first fork of a version into a bucket starts its mirror there): none unless `child`
/// is of this bucket and `origin`'s parent of another, as a host of a third bucket opening `child`
/// copies nothing its own bucket's children read; none if `bucket` routes nothing, or the version
/// is marked here already. Else [`mirror`].
pub async fn wanted(
    bucket: &impl Bucket,
    own: &impl Bucket,
    number: u16,
    child: CellId,
    origin: layout::Origin,
) -> Result<Option<Mirrored>, Error> {
    wanted_with(bucket, own, number, child, origin, None).await
}

async fn wanted_with(
    bucket: &impl Bucket,
    own: &impl Bucket,
    number: u16,
    child: CellId,
    origin: layout::Origin,
    copies: Option<&MirrorLimiter>,
) -> Result<Option<Mirrored>, Error> {
    let layout::Origin { parent, at, .. } = origin;
    let ours = layout::routed_to(&child.prefix()) == Some(number);
    let theirs = layout::routed_to(&parent.prefix()).is_some_and(|of| of != number);
    let Some(here) = bucket.mirrors().filter(|_| ours && theirs) else { return Ok(None) };
    if here.marked(parent, at).await? {
        return Ok(None);
    }
    // Boxed (board 16216): the mirror's future is large, and one held inline in every future
    // that waits on it is copied, wrapper by wrapper, onto the stack of whatever spawns or polls
    // it: a cell's opening spawning its mirror overflowed madsim's thread.
    Box::pin(mirror_with(bucket, own, number, parent, at, copies)).await.map(Some)
}

/// Mirrors `parent`'s version at `at` into this bucket, whose own bucket is `own` and number
/// `number`, through `bucket`, routed, which reads the parent's bucket (see the module). Begun
/// again after a crash, it goes on from where it was, once its pin is stale.
pub async fn mirror(
    bucket: &impl Bucket,
    own: &impl Bucket,
    number: u16,
    parent: CellId,
    at: u64,
) -> Result<Mirrored, Error> {
    // Boxed, as `wanted_with` boxes it (board 16216).
    Box::pin(mirror_with(bucket, own, number, parent, at, None)).await
}

async fn mirror_with(
    bucket: &impl Bucket,
    own: &impl Bucket,
    number: u16,
    parent: CellId,
    at: u64,
    copies: Option<&MirrorLimiter>,
) -> Result<Mirrored, Error> {
    // Refuse mirroring into or placing a hold in a bucket below this build's write floor before
    // writing any pin, marker, or hold (board 18791).
    own.ratchet().check_writable()?;
    let parent_storage = bucket.storage_for(parent).await?;
    formats::gates::check_writable_storage(parent_storage)?;
    // Fall back to the routed bucket's host-wide mirror limiter when invoked directly (e.g.
    // collector stale-pin resume, review 318 #1840).
    let copies = copies.or_else(|| bucket.mirrors().and_then(|here| here.limiter()));
    let Some(mut pin) = Pin::take(own, parent, at).await? else {
        return Ok(Mirrored::UnderWay);
    };
    let hold = pin.hold_key(parent, at, number);
    failpoint!("mirror::pinned");
    let marker = layout::mirror(parent, at);
    let copied = match claim_marker(own, parent, at, &marker, pin.run).await {
        // Another active run holds the marker slot (or won a concurrent takeover): release our
        // pin (no hold was written yet) and step aside.
        Ok(Claimed::UnderWay) => {
            pin.release(own).await?;
            return Ok(Mirrored::UnderWay);
        }
        // Marked already, by a mirror begun before: its copy whole, and the hold that mirror wrote
        // standing until B's collector deletes it, with the marker (`mirrorHoldsUnmarked`). One
        // written again here, after that collector listed the copy before this pin and deleted
        // the holds, would stand for good.
        Ok(Claimed::Marked) => 0,
        // Its hold in the parent's bucket, before it reads the head there (`mirrorHolds`).
        Ok(Claimed::Copying(marker_version)) => {
            match hold_then_copy(bucket, own, &mut pin, (parent, at), &hold, copies).await {
                Ok(Copied::Whole { count }) => {
                    if !pin.refresh(own, true).await? {
                        let_go(bucket, own, pin, &hold).await?;
                        return Ok(Mirrored::GaveUp(TAKEN.to_owned()));
                    }
                    // A host stopped here, its pin its own still as it last heard, marks late (a
                    // test's).
                    failpoint!("mirror::refreshed");
                    // Transition `Copying -> Marked` conditionally on `marker_version` (`marksOwn`,
                    // board 9498). On `Err`, the conditional update may have landed before the
                    // transient failure, so leave this run's hold and pin for `collect_copy` to
                    // reap (`MarkedHeld`).
                    if mark(own, &marker, &marker_version).await? {
                        failpoint!("mirror::marked");
                        count
                    } else {
                        let_go(bucket, own, pin, &hold).await?;
                        return Ok(Mirrored::GaveUp(TAKEN.to_owned()));
                    }
                }
                // Pin was lost during copy, before `PUT marker` was ever sent: release our own hold
                // and pin so neither leaks.
                Ok(Copied::Taken) => {
                    let_go(bucket, own, pin, &hold).await?;
                    return Ok(Mirrored::GaveUp(TAKEN.to_owned()));
                }
                Ok(Copied::Unnamed) => {
                    let_go(bucket, own, pin, &hold).await?;
                    return Ok(Mirrored::Unnamed);
                }
                Ok(Copied::Short(why)) => {
                    let_go(bucket, own, pin, &hold).await?;
                    return Ok(Mirrored::GaveUp(why));
                }
                Err(error) => {
                    // cladefs: the copy's failure what it fails with, whatever letting go came to.
                    if let Err(refused) = let_go(bucket, own, pin, &hold).await {
                        log::warn!("cladefs: a mirror of {parent} at {at}, letting go: {refused}");
                    }
                    return Err(error);
                }
            }
        }
        Err(error) => {
            if let Err(refused) = pin.release(own).await {
                log::warn!("cladefs: a mirror of {parent} at {at}, releasing pin: {refused}");
            }
            return Err(error);
        }
    };
    // Once marked, opens skip this mirror. Keep its pin on any move error so the
    // collector resumes it when stale, just as after a crash (board 17986).
    let (referred, retired) = refer_here(bucket, own, number, parent, at).await?;
    failpoint!("mirror::referred");
    pin.release(own).await?;
    Ok(Mirrored::Done { copied, referred, retired })
}

/// Writes `hold`, then copies (`mirrorHolds`).
async fn hold_then_copy(
    bucket: &impl Bucket,
    own: &impl Bucket,
    pin: &mut Pin,
    (parent, at): (CellId, u64),
    hold: &str,
    copies: Option<&MirrorLimiter>,
) -> Result<Copied, Error> {
    write_hold(bucket, hold, pin).await?;
    failpoint!("mirror::held");
    copy(bucket, own, pin, parent, at, copies).await
}

/// Creates this run's write-once `hold` (`PutMode::Create`, board 11699): disjoint per run, never
/// colliding with another mirror run's hold. Encodes the hold `Reference` using the target parent
/// bucket's storage gate rather than `own.ratchet()` (board 15205).
async fn write_hold(bucket: &impl Bucket, hold: &str, pin: &Pin) -> Result<(), Error> {
    let storage = match layout::cell_of(hold) {
        Some(parent) => bucket.storage_for(parent).await?,
        None => bucket.ratchet().storage(),
    };
    let format = layout::format_for_storage(storage)?;
    bucket::create(bucket, hold, pin.hold_as(format)).await.map(drop)?;
    Ok(())
}

/// Gives a mirror run up: unconditionally deletes this run's own `hold` in the parent's bucket,
/// then its own `pin` in `own` (board 11699).
async fn let_go(
    bucket: &impl Bucket,
    own: &impl Bucket,
    pin: Pin,
    hold: &str,
) -> Result<(), Refused> {
    pin.release_holding(own, bucket, hold).await
}

/// Why a mirror whose pin is no longer its own gives up.
const TAKEN: &str = "its pin, stale, taken over";

/// What a mirror's copy came to.
#[derive(Debug, PartialEq, Eq)]
enum Copied {
    /// Every object copied, this many.
    Whole { count: usize },
    /// Its pin taken over, as it refreshed it.
    Taken,
    /// Short of the version, its cell's head naming it no more.
    Unnamed,
    /// Short of an object, as it says.
    Short(String),
}

/// Copies every object of `parent`'s version at `at` under its prefix into `own`, after reading
/// its head (`mirrorChecks`), refreshing `pin` as it goes.
///
/// What it copies: the checkpoint at the version and what recovering it read, and the object each
/// extent is in, which the parent's bucket's collector keeps for the version (doc-7, A pass over a
/// cell): one gone gives the mirror up.
async fn copy(
    bucket: &impl Bucket,
    own: &impl Bucket,
    pin: &mut Pin,
    parent: CellId,
    at: u64,
    copies: Option<&MirrorLimiter>,
) -> Result<Copied, Error> {
    let head = crate::states::trusted_waiting(bucket, parent).await?;
    let named = head.as_ref().filter(|head| !head.deleted()).and_then(|head| {
        head.versions.iter().any(|version| version.at == at).then(|| head.epoch_of(at)).flatten()
    });
    let Some(epoch) = named else { return Ok(Copied::Unnamed) };
    // The keys its parent's record gives its epochs (doc-33, Keys).
    let head_paths = head.as_ref().map_or(layout::Paths::FLAT, |head| head.paths);
    failpoint!("mirror::checked");
    // Budget the checkpoint recovery download under the same host-wide limiter and build the key
    // list inside the permit scope so both `Checkpoints` (which caches the decoded `Arc<State>`)
    // and `state` are dropped before releasing the permit or waiting on `copy_objects` (review
    // 318 #1841, review 319 #1851).
    let keys: Vec<String> = {
        let _permit = match copies {
            Some(limiter) => Some(limiter.acquire().await),
            None => None,
        };
        let checkpoints = Checkpoints::new(bucket, 1);
        let (state, touched) = match recovery::recover_at(&checkpoints, parent, at).await {
            Ok(recovered) => recovered,
            Err(Error::Lost(lost)) => {
                return Ok(Copied::Short(format!("{lost}: gone from its bucket")));
            }
            Err(error) => return Err(error),
        };
        // The checkpoint at the version, which a fork of it here reads first: none yet in the
        // parent's bucket, the mirror is short of it, before it copies anything (board 16402).
        let checkpoint = head_paths.checkpoint(parent, at, epoch);
        if !touched.contains(&checkpoint) {
            return Ok(Copied::Short(format!("{checkpoint}: not in its bucket")));
        }
        // What this bucket serves of the version ([`crate::peer::served`]), and nothing else that
        // recovering it read: its head, read in its own bucket only, copied here would be kept
        // for good (board 16402).
        let ours = |key: &String| layout::owner(key) == Some(parent) && crate::peer::served(key);
        let mut needed: BTreeSet<String> = touched.into_iter().filter(ours).collect();
        needed.extend(state.extents.values().map(|location| location.key.to_string()).filter(ours));
        needed.into_iter().collect()
    };
    copy_objects(bucket, own, pin, &keys, copies).await
}

/// Copies the objects at `keys` into `own`, [`COPIES_AT_ONCE`] at once (bounded globally by
/// `copies` when running under [`Mirrors`]), refreshing `pin` as each copy ends. Short of the
/// first found gone, as each copy says so of its own key (board 8439): what it comes to never
/// depends on the order the copies end in.
async fn copy_objects(
    bucket: &impl Bucket,
    own: &impl Bucket,
    pin: &mut Pin,
    keys: &[String],
    copies: Option<&MirrorLimiter>,
) -> Result<Copied, Error> {
    use futures::StreamExt as _;
    if !pin.refresh(own, false).await? {
        return Ok(Copied::Taken);
    }
    // The copies' futures made first: a stream mapping them in holds the closure in its type,
    // which a future awaiting this one is then not seen to be `Send` with.
    let copies: Vec<_> = keys.iter().map(|key| copy_one(bucket, own, key, copies)).collect();
    let mut copies = futures::stream::iter(copies).buffer_unordered(COPIES_AT_ONCE);
    let mut count = 0;
    while let Some(copied) = copies.next().await {
        match copied? {
            One::Copied => count += 1,
            One::Gone(key) => return Ok(Copied::Short(format!("{key}: gone from its bucket"))),
        }
        if !pin.refresh(own, false).await? {
            return Ok(Copied::Taken);
        }
    }
    failpoint!("mirror::copied");
    Ok(Copied::Whole { count })
}

/// What a copy of one object came to ([`copy_one`]).
enum One<'a> {
    /// Copied, or there already.
    Copied,
    /// Gone from where the mirror reads it: the object at its key.
    Gone(&'a str),
}

/// Copies the object at `key` into `own`, unless it is there, which a HEAD tells
/// (board 8435): none of its bytes read here. One there already, from an earlier copy, B's
/// collector keeps while the parent's cell lives
/// ([`crate::collector::Collector::collect_copy`]): no version of it this mirror copies outlives
/// it.
async fn copy_one<'a>(
    bucket: &impl Bucket,
    own: &impl Bucket,
    key: &'a str,
    copies: Option<&MirrorLimiter>,
) -> Result<One<'a>, Refused> {
    if bucket::head(own, key).await?.is_some() {
        return Ok(One::Copied);
    }
    let _permit = match copies {
        Some(limiter) => Some(limiter.acquire().await),
        None => None,
    };
    let Some(object) = bucket::get(bucket, key).await? else {
        return Ok(One::Gone(key));
    };
    bucket::create(own, key, object.bytes).await?;
    drop(_permit);
    // A crash with some objects copied, others not (a test's).
    fail::fail_point!("mirror::copying");
    Ok(One::Copied)
}

/// Moves the references of the children of this bucket, numbered `number`, to `parent`'s version
/// at `at` from the parent's bucket to `own` (`mirrorListsAfterMark`): each written here; then, the
/// parent's head read again naming the version still (`mirrorRereadsBeforeRetiring`), retired
/// there. A version dropped by then, they stay there too: B's collector, which reads the head
/// before it lists the copy, may have listed it before they were written here, and goes on to
/// delete it, its hold with it. How many it wrote here, and how many it retired there.
async fn refer_here(
    bucket: &impl Bucket,
    own: &impl Bucket,
    number: u16,
    parent: CellId,
    at: u64,
) -> Result<(usize, usize), Error> {
    let own_format = layout::format_for_storage(own.ratchet().storage())?;
    // flat-refs-list: best-effort migration of fork references to `own`; only retires exact keys
    // already copied to `own`, never decides origin emptiness (a newly created key stays safely
    // in `bucket`).
    let listed = bucket::list(bucket, &layout::origin(parent, at)).await?;
    let mut moved = Vec::new();
    for meta in listed {
        let Kind::Reference { child, .. } = layout::kind(&meta.key) else { continue };
        if crate::objectid::bucket_of(child.id) != number {
            continue;
        }
        let Some(object) = bucket::get(bucket, &meta.key).await? else { continue };
        let reference = layout::Reference::decode(&object.bytes)?;
        // Re-encode the reference under `own`'s storage ratchet so a lower-gated home bucket never
        // receives bytes from a higher-gated parent bucket (board 15205).
        let encoded = layout::encode(&Reference::of_format(reference.owner, own_format));
        bucket::create(own, &meta.key, encoded).await?;
        moved.push(meta.key);
    }
    // A crash or error with the references written here, still standing there.
    failpoint!("mirror::moved");
    if moved.is_empty() {
        return Ok((0, 0));
    }
    let head = crate::states::trusted_waiting(bucket, parent).await?;
    let named = head.as_ref().filter(|head| !head.deleted());
    if named.is_some_and(|head| head.versions.iter().any(|version| version.at == at)) {
        let keys: Vec<&str> = moved.iter().map(String::as_str).collect();
        lifecycle::retire(bucket, &keys).await?;
        return Ok((moved.len(), moved.len()));
    }
    Ok((moved.len(), 0))
}
