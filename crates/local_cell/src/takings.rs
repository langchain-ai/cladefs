// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs: what this host's openings of its cells leave to the next opening here (board 16305,
//! doc-33 "Cells made off the bucket path").
//!
//! A cell's head is a key GCS takes one write of a second: every write of it on a control RPC's
//! path waited that out, a VM's boot 6.6 s of 8.4 s. Two things an opening here leaves, so that the
//! next opening here writes nothing:
//!
//! - **Its taking** ([`Takings::keep`]): the head as its writer last wrote it, which the next
//!   opening goes on from with no take, if the head is still that object ([`head::Read::left_by`]).
//! - **Its unborn cell** ([`Unborn`]): a cell made here, a root or a local fork, whose head its
//!   making creates in the background, closed before the making was done. Its close waits for
//!   nothing: what the next opening here opens on (its state, keys and planned head) and the making
//!   itself are kept, its Ordered commits in its local log, and the next opening adopts them,
//!   opening at once ([`Takings::adopt`]). A making done with no opening of the cell keeps its
//!   taking; its commits left behind, the host's daemon is told to upload them
//!   ([`Takings::on_unuploaded`]).
//!
//! What this keeps is in memory alone, but for an unborn cell's making, which its maker keeps in
//! its cell's directory too ([`crate::making_record`], board 18522): a boot of the host resumes it
//! (`upload::resume_making`), an unborn cell with nothing to open on at once ([`Unborn::opens`]),
//! whose next opening waits for its making, then takes it as any opening does.

use crate::upload::Failure;
use bucket_cell::State;
use bucket_cell::head;
use bucket_cell::keys::Ring;
use bucket_cell::layout::{CellId, Head};
use futures::future::{BoxFuture, Shared};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

/// A cell's making, shared by whichever opening waits for it: the head it created, made, held.
pub(crate) type Making = Shared<BoxFuture<'static, Result<head::Held, Failure>>>;

/// Spawns a `MakingCounted`-tracked task raising a settled taking's bucket head to the desired
/// placement token (`Arc<AtomicU64>`), serializing final handoff back through
/// [`Takings::finish_raise`] under `self.left` (boards 16432, 16433). The `bool` carries whether
/// the cell had unuploaded local commits left behind before settlement.
pub(crate) type Raiser = Arc<dyn Fn(head::Held, Arc<AtomicU64>, bool) + Send + Sync>;

/// The maker and all openings share one reference. Success releases it
/// for everyone. After a failure the last opening releases it.
pub(crate) type ParentHold = Arc<Mutex<Option<Arc<dyn Send + Sync>>>>;

/// A cell made on this host whose head is being made in the background ([`crate::upload::First`]):
/// what any opening of it here opens on, with no request, and the making its uploading waits for.
pub(crate) struct Unborn {
    pub(crate) cell: CellId,
    /// The URL of the bucket its cell is kept in, as its directory's description names it: an
    /// opening of a cell of the same ID in another bucket adopts it never (hotbed review 701
    /// #4353).
    pub(crate) bucket: Option<String>,
    /// Its head as planned, in the form its making creates it in, claimed by its first writer
    /// (epoch, holder, kind, keys), its token as of its planning.
    pub(crate) head: Head,
    /// What an opening adopting it opens on at once, with no request: none of a making a boot
    /// resumed ([`crate::making_record`]), whose openings wait for its making, then take it.
    pub(crate) opens: Option<Opens>,
    pub(crate) parent_hold: Option<ParentHold>,
    /// The placement token its head carries before anything of it is uploaded: its planned head's,
    /// raised as an opening of a later placement adopts it (PlaceCell since).
    pub(crate) token: Arc<AtomicU64>,
    /// Initial placement token the making started with; placements at or below this token are
    /// already guaranteed by the making's first publish without waiting (review 862 finding 5060).
    pub(crate) initial_token: u64,
    /// Flipped to `true` (with `SeqCst`, before loading `token`) once the maker enters its final
    /// live-head publish (review 862 finding 5060). While `false`, no live head exists in the
    /// bucket and any `PlaceCell` raising `token` is folded into that publish write with 0 waits.
    pub(crate) published: Arc<AtomicBool>,
    /// Highest placement token confirmed published on the bucket head (updated only after the
    /// bucket confirms the write, never by a requested or cancelled `PlaceCell`; review 862
    /// finding 5059).
    pub(crate) confirmed_token: Arc<AtomicU64>,
    pub(crate) making: Making,
    /// Background token raiser used when settlement or a subsequent `PlaceCell` observes a higher
    /// placement token than `held.head.token` (boards 16432, 16433).
    pub(crate) raiser: Option<Raiser>,
    /// Set once its deleter committed its local tombstone and waits for its making
    /// ([`crate::GivenUpUnborn::into_making`]): a making waiting out its parent's take mid-way
    /// gives up then, its child deleted by its caller, rather than hold the deletion up for as
    /// long as the take stays mid-way (board 17464).
    pub(crate) deleting: tokio::sync::watch::Sender<bool>,
    /// Whether an opening that closed before its head was made left commits not uploaded.
    unuploaded: AtomicBool,
}

/// What an opening adopting an unborn cell opens on at once ([`Unborn::opens`]).
pub(crate) struct Opens {
    /// Its keys, under which it is read and written.
    pub(crate) keys: Arc<Ring>,
    /// The state its writer opens on, as recovered before any segment of its own: a new root's,
    /// or a fork's origin's, inherited.
    pub(crate) state: State,
    /// The decoded state its extents' map shares, a fork's origin's.
    pub(crate) layer: Option<Arc<State>>,
}

/// What an unborn cell opens on, as its maker planned it ([`Unborn`]'s fields but its making).
pub(crate) struct Plan {
    pub(crate) cell: CellId,
    pub(crate) bucket: Option<String>,
    pub(crate) head: Head,
    pub(crate) opens: Option<Opens>,
    pub(crate) parent_hold: Option<ParentHold>,
    pub(crate) token: Arc<AtomicU64>,
    pub(crate) initial_token: u64,
    pub(crate) published: Arc<AtomicBool>,
    pub(crate) confirmed_token: Arc<AtomicU64>,
    pub(crate) raiser: Option<Raiser>,
    pub(crate) deleting: tokio::sync::watch::Sender<bool>,
}

impl Unborn {
    /// What an opening adopting it opens on at once: refused of a making a boot resumed, which
    /// opens once made ([`Unborn::opens`]), as `upload`'s `start` has it.
    pub(crate) fn opens(&self) -> Result<&Opens, crate::upload::Failure> {
        self.opens.as_ref().ok_or_else(|| {
            crate::upload::Failure::msg(format!(
                "cell {}: its making resumed, it opens once made",
                self.cell
            ))
        })
    }

    pub(crate) fn new(plan: Plan, making: Making) -> Self {
        let Plan {
            cell,
            bucket,
            head,
            opens,
            parent_hold,
            token,
            initial_token,
            published,
            confirmed_token,
            raiser,
            deleting,
        } = plan;
        let unuploaded = AtomicBool::new(false);
        Self {
            cell,
            bucket,
            head,
            opens,
            parent_hold,
            token,
            initial_token,
            published,
            confirmed_token,
            making,
            raiser,
            deleting,
            unuploaded,
        }
    }
}

/// A taking an opening's writer left its host's next opening of the cell to go on from
/// ([`Takings::keep`]).
pub(crate) struct Kept {
    /// The head as the writer last wrote it, held.
    pub(crate) held: head::Held,
}

impl Kept {
    pub(crate) fn of(held: head::Held) -> Self {
        Self { held }
    }
}

/// What an opening left of a cell ([`Takings`]).
enum Left {
    /// Its taking, with the placement token it was taken with and optional background token raiser.
    Taken { token: u64, kept: Kept, raiser: Option<Raiser> },
    /// A cell whose bucket head is currently being raised to `desired` after a racing or
    /// post-settlement `PlaceCell` or closed adopter (boards 16432, 16433, review 859 findings
    /// 5027, 5028). `bg` is `true` for background settle raises that a synchronous `PlaceCell`
    /// may supersede immediately without waiting on backoff sleeps.
    Raising { desired: Arc<AtomicU64>, notify: Arc<event_listener::Event>, bg: bool },
    /// Its cell, unborn.
    Unborn(Arc<Unborn>),
}

/// Next step returned atomically by [`Takings::place_sync_step`] for synchronous `PlaceCell`
/// bucket fencing (boards 16432, 16433, review 859 findings 5027, 5028).
pub(crate) enum PlaceStep {
    /// Bucket head (or in-flight unborn making) already carries at least the requested token.
    Done,
    /// Unborn making is already resolved; settle it and re-check.
    SettleUnborn(Key),
    /// Unborn making was started below the requested token; await it and re-check.
    AwaitMaking { key: Key, making: Making },
    /// Another synchronous placement is raising the bucket head; wait for notification and re-check.
    WaitRaising(event_listener::EventListener),
    /// A background settle raise is running; raise directly on the bucket without cancelling the
    /// background retry loop (so transient errors never lose background retries).
    RaiseDirect,
    /// Caller owns `Left::Raising` and must run `lifecycle::place_token` synchronously.
    RaiseNow {
        key: Key,
        desired: Arc<AtomicU64>,
        hint: Option<head::Held>,
        raiser: Option<Raiser>,
        unuploaded: bool,
    },
}

/// What a [`Takings`] keeps what an opening left under: the cell, and the URL of the bucket it is
/// kept in, as its directory's description names it, so that cells of one ID in two buckets a host
/// serves never stand for each other (hotbed review 701 #4353, review 704 #4370).
pub(crate) type Key = (CellId, Option<String>);

/// The [`Key`] of `cell` of the bucket `bucket` names.
fn key(cell: CellId, bucket: Option<&str>) -> Key {
    (cell, bucket.map(str::to_owned))
}

/// What this host's openings left of its cells, for their next openings here (the module's docs).
#[derive(Default)]
pub(crate) struct Takings {
    left: Mutex<HashMap<Key, Left>>,
    /// What the host's daemon does with a cell whose head was made with no opening of it here, its
    /// commits left not uploaded: opens it to upload them.
    unuploaded: Mutex<Option<Arc<dyn Fn(CellId) + Send + Sync>>>,
    /// The makings not done yet, which a daemon draining waits for ([`Takings::settled`]).
    makings: AtomicUsize,
    settled: event_listener::Event,
    /// The cells whose directories an opening of this daemon's run found keeping no making record,
    /// that found absence made durable (board 18522, hotbed review 1407 #6214): a record removed
    /// by a run before, its removal's sync lost with that run's process, never back once a take
    /// went past its making. Synced once a run: this run's removals are synced as they are made.
    kept_none: Mutex<HashSet<Key>>,
    /// Active making-record directories on this host, updated if a staged cell is renamed to its
    /// canonical path (`move_making_dir`) or its directory is deleted (`remove_making_dir`).
    making_dirs: Mutex<Vec<(CellId, Arc<Mutex<MakingPath>>)>>,
    making_dirs_changed: event_listener::Event,
}

/// Where an in-flight making's directory currently lives on disk.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum MakingPath {
    At(std::path::PathBuf),
    Removed,
}

/// Tracks one in-flight making's directory path in [`Takings::making_dirs`] until dropped.
pub(crate) struct MakingDirHandle {
    host: Arc<crate::Host>,
    state: Arc<Mutex<MakingPath>>,
}

impl MakingDirHandle {
    pub(crate) fn current(&self) -> MakingPath {
        self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone()
    }

    pub(crate) fn listen(&self) -> event_listener::EventListener {
        self.host.takings.making_dirs_changed.listen()
    }
}

impl Drop for MakingDirHandle {
    fn drop(&mut self) {
        let mut dirs = self
            .host
            .takings
            .making_dirs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        dirs.retain(|(_, entry)| !Arc::ptr_eq(entry, &self.state));
    }
}

/// A making under way, counted until it is done, whatever ends it ([`Takings::making`]).
pub(crate) struct MakingCounted(Arc<crate::Host>);

impl Drop for MakingCounted {
    fn drop(&mut self) {
        let takings = &self.0.takings;
        if takings.makings.fetch_sub(1, Ordering::AcqRel) == 1 {
            takings.settled.notify(usize::MAX);
        }
    }
}

impl Takings {
    /// The most takings it keeps: one for each cell an opening here closed lately, of a host's
    /// thousands. Unborn cells are never let go of: their commits are in no other's hands.
    const MOST: usize = 4096;

    /// Keeps `kept`, the taking of `cell`, of the bucket `bucket` names, as its writer, taken with
    /// `token`, left it.
    pub(crate) fn keep(
        &self,
        (cell, bucket): (CellId, Option<&str>),
        token: u64,
        kept: Kept,
        raiser: Option<Raiser>,
    ) {
        let key = key(cell, bucket);
        let mut left = self.left.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let replaced_notify = match left.get(&key) {
            Some(Left::Unborn(_)) => return,
            Some(Left::Raising { desired, .. }) if desired.load(Ordering::Acquire) > token => {
                return;
            }
            Some(Left::Raising { notify, .. }) => Some(Arc::clone(notify)),
            _ => None,
        };
        Self::kept(&mut left, key, token, kept, raiser);
        drop(left);
        if let Some(notify) = replaced_notify {
            notify.notify(usize::MAX);
        }
    }

    /// `left` keeping `kept`, `key`'s cell's taking with `token`, in place of what it kept of it:
    /// another taking let go of to make room, if it keeps [`Takings::MOST`] already, so that the
    /// takings kept stay bounded however many cells this host's openings closed, a settled unborn
    /// cell's among them (hotbed review 701 #4351). Unborn and raising entries are let go of never.
    fn kept(
        left: &mut HashMap<Key, Left>,
        key: Key,
        token: u64,
        kept: Kept,
        raiser: Option<Raiser>,
    ) {
        left.insert(key.clone(), Left::Taken { token, kept, raiser });
        while left.len() > Self::MOST {
            let taken = |(other, left): (&Key, &Left)| {
                (*other != key && matches!(left, Left::Taken { .. })).then(|| other.clone())
            };
            let Some(evicted) = left.iter().find_map(taken) else { break };
            left.remove(&evicted);
        }
    }

    /// The taking of `cell`, of the bucket `bucket` names, kept, if one is, taken with `token`, and
    /// `read` found the head as it left it: once, whatever it finds, its next opening's to keep
    /// again. If a background raise is in flight for a token at or below `token`, clears the
    /// raising entry so [`Takings::finish_raise`] does not cache a stale pre-open head behind the
    /// live writer.
    pub(crate) fn take(
        &self,
        (cell, bucket): (CellId, Option<&str>),
        token: u64,
        read: &head::Read,
    ) -> Option<Kept> {
        let key = key(cell, bucket);
        let mut left = self.left.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        match left.get(&key) {
            Some(Left::Taken { .. }) => {
                let Some(Left::Taken { token: kept_token, kept, .. }) = left.remove(&key) else {
                    return None;
                };
                (kept_token == token && read.left_by(&kept.held)).then_some(kept)
            }
            Some(Left::Raising { desired, .. }) if token >= desired.load(Ordering::Acquire) => {
                let notify = match left.remove(&key) {
                    Some(Left::Raising { notify, .. }) => Some(notify),
                    _ => None,
                };
                drop(left);
                if let Some(notify) = notify {
                    notify.notify(usize::MAX);
                }
                None
            }
            _ => None,
        }
    }

    /// `cell`, of the bucket `bucket` names, unborn, as an opening here left it, for the opening
    /// adopting it now: none if no opening left it so.
    pub(crate) fn adopt(&self, cell: CellId, bucket: Option<&str>) -> Option<Arc<Unborn>> {
        let key = key(cell, bucket);
        let mut left = self.left.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(Left::Unborn(_)) = left.get(&key) else { return None };
        let Some(Left::Unborn(unborn)) = left.remove(&key) else { return None };
        Some(unborn)
    }

    /// Whether an opening of this daemon's run found `cell`'s directory, of the bucket `bucket`
    /// names, keeping no making record, durably ([`Takings::kept_none`]).
    pub(crate) fn keeps_none(&self, cell: CellId, bucket: Option<&str>) -> bool {
        let kept = self.kept_none.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        kept.contains(&key(cell, bucket))
    }

    /// Notes that `cell`'s directory, of the bucket `bucket` names, keeps no making record, its
    /// absence durable: what a later opening's look for one need not sync again.
    pub(crate) fn kept_none(&self, cell: CellId, bucket: Option<&str>) {
        let mut kept = self.kept_none.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        kept.insert(key(cell, bucket));
    }

    /// Whether `cell`, of the bucket `bucket` names, is unborn as an opening here left it, for an
    /// opening to adopt, which this leaves it for.
    pub(crate) fn unborn(&self, cell: CellId, bucket: Option<&str>) -> bool {
        let left = self.left.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        matches!(left.get(&key(cell, bucket)), Some(Left::Unborn(_)))
    }

    /// Returns a handle to `cell` if it is currently unborn on this host and its background making
    /// has not yet resolved, leaving it in `left` for a later opening to adopt (board 16475). If
    /// the making has already finished, settles it and returns `None` so read-only inspection
    /// queries the bucket directly.
    pub(crate) fn peek_unborn(&self, cell: CellId, bucket: Option<&str>) -> Option<Arc<Unborn>> {
        let key = key(cell, bucket);
        let left = self.left.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(Left::Unborn(unborn)) = left.get(&key) else {
            return None;
        };
        if unborn.making.peek().is_some() {
            drop(left);
            self.settle(key);
            return None;
        }
        Some(Arc::clone(unborn))
    }

    /// Atomically checks whether `(cell, bucket)` has an unborn or raising entry with a placement
    /// token higher than `token` (returning `Err(())` for `ESTALE`), and if it is `Left::Unborn`
    /// with `unborn.token <= token`, removes and returns it for deletion (boards 16430, 16431).
    pub(crate) fn give_up_at_least(
        &self,
        cell: CellId,
        bucket: Option<&str>,
        token: u64,
    ) -> Result<Option<Arc<Unborn>>, ()> {
        let key = key(cell, bucket);
        let mut left = self.left.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        match left.get(&key) {
            Some(Left::Unborn(unborn)) => {
                if token < unborn.token.load(Ordering::Acquire) {
                    return Err(());
                }
                let Some(Left::Unborn(unborn)) = left.remove(&key) else { return Ok(None) };
                Ok(Some(unborn))
            }
            Some(Left::Raising { desired, .. }) => {
                if token < desired.load(Ordering::Acquire) {
                    return Err(());
                }
                Ok(None)
            }
            Some(Left::Taken { .. }) | None => Ok(None),
        }
    }

    /// `cell`, of the bucket `bucket` names, placed at `token` (`PlaceCell`): serialized under
    /// `self.left` with [`Takings::settle`] and [`Takings::finish_raise`] so a placement racing
    /// making settlement or landing on an already-settled taking reconciles the bucket head to
    /// `token` instead of leaving a stale lower-token head cached (boards 16432, 16433).
    pub(crate) fn place(&self, cell: CellId, bucket: Option<&str>, token: u64) {
        let key = key(cell, bucket);
        let mut left = self.left.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        match left.get(&key) {
            Some(Left::Unborn(unborn)) => {
                unborn.token.fetch_max(token, Ordering::AcqRel);
            }
            Some(Left::Raising { desired, .. }) => {
                desired.fetch_max(token, Ordering::AcqRel);
            }
            Some(Left::Taken { token: kept_token, .. }) if token > *kept_token => {
                let Some(Left::Taken { kept, raiser, .. }) = left.remove(&key) else { return };
                if let Some(raiser) = raiser {
                    let desired = Arc::new(AtomicU64::new(token));
                    let notify = Arc::new(event_listener::Event::new());
                    left.insert(
                        key,
                        Left::Raising { desired: Arc::clone(&desired), notify, bg: true },
                    );
                    drop(left);
                    raiser(kept.held, desired, false);
                }
            }
            Some(Left::Taken { .. }) | None => {}
        }
    }

    /// Advances synchronous bucket-head fencing for `PlaceCell` on `(cell, bucket)` at `token`
    /// atomically under `self.left` (boards 16432, 16433, review 859 findings 5027, 5028).
    pub(crate) fn place_sync_step(
        &self,
        cell: CellId,
        bucket: Option<&str>,
        token: u64,
    ) -> PlaceStep {
        let key = key(cell, bucket);
        let mut left = self.left.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        match left.get(&key) {
            Some(Left::Unborn(unborn)) => {
                // Dekker pair with maker's `published.store(true, SeqCst); token.load(SeqCst)`:
                // - If `token <= initial_token`, the making never publishes a lower token.
                // - If `!published`, the maker has not entered live-head publication yet and is
                //   guaranteed to fold `token` into its publish write (review 862 finding 5060).
                // - If `confirmed_token >= token`, the bucket head is already confirmed at
                //   `>= token` (unlike `unborn.token`, never bumped by cancelled callers; review
                //   862 finding 5059).
                unborn.token.fetch_max(token, Ordering::SeqCst);
                if token <= unborn.initial_token
                    || !unborn.published.load(Ordering::SeqCst)
                    || unborn.confirmed_token.load(Ordering::Acquire) >= token
                {
                    return PlaceStep::Done;
                }
                if unborn.making.peek().is_some() {
                    return PlaceStep::SettleUnborn(key);
                }
                PlaceStep::AwaitMaking { key, making: unborn.making.clone() }
            }
            Some(Left::Taken { token: kept_token, .. }) if *kept_token >= token => PlaceStep::Done,
            Some(Left::Taken { .. }) => {
                let Some(Left::Taken { kept, raiser, .. }) = left.remove(&key) else {
                    return PlaceStep::Done;
                };
                let desired = Arc::new(AtomicU64::new(token));
                let notify = Arc::new(event_listener::Event::new());
                left.insert(
                    key.clone(),
                    Left::Raising { desired: Arc::clone(&desired), notify, bg: false },
                );
                PlaceStep::RaiseNow {
                    key,
                    desired,
                    hint: Some(kept.held),
                    raiser,
                    unuploaded: false,
                }
            }
            Some(Left::Raising { desired, notify, bg, .. }) if !bg => {
                desired.fetch_max(token, Ordering::AcqRel);
                PlaceStep::WaitRaising(notify.listen())
            }
            Some(Left::Raising { desired, .. }) => {
                desired.fetch_max(token, Ordering::AcqRel);
                PlaceStep::RaiseDirect
            }
            None => {
                let desired = Arc::new(AtomicU64::new(token));
                let notify = Arc::new(event_listener::Event::new());
                left.insert(
                    key.clone(),
                    Left::Raising { desired: Arc::clone(&desired), notify, bg: false },
                );
                PlaceStep::RaiseNow { key, desired, hint: None, raiser: None, unuploaded: false }
            }
        }
    }

    /// Whether `desired` is still the active `Left::Raising` owner for `key`.
    pub(crate) fn still_raising(&self, key: &Key, desired: &Arc<AtomicU64>) -> bool {
        let left = self.left.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        matches!(left.get(key), Some(Left::Raising { desired: cur, .. }) if Arc::ptr_eq(cur, desired))
    }

    /// Leaves `unborn` to the next opening here, as an opening closing before its head was made
    /// does, `unuploaded` if it left commits not uploaded; settled at once if its making is done.
    pub(crate) fn leave(&self, unborn: Arc<Unborn>, unuploaded: bool) {
        let key = key(unborn.cell, unborn.bucket.as_deref());
        if unuploaded {
            unborn.unuploaded.store(true, Ordering::Release);
        }
        let mut left = self.left.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        left.insert(key.clone(), Left::Unborn(unborn));
        drop(left);
        self.settle(key);
    }

    /// `key`'s cell, if left unborn and its making is done: its taking kept, if made, for the next
    /// opening here, which goes on from it with no take; if `unborn.token` rose past
    /// `held.head.token` (via `PlaceCell` or an adopter that closed before making finished),
    /// transitions atomically under `self.left` into `Left::Raising` to reconcile the bucket head
    /// instead of discarding the higher token (boards 16432, 16433). Its commits left not
    /// uploaded, the daemon is told to upload them.
    pub(crate) fn settle(&self, key: Key) {
        let cell = key.0;
        let mut left = self.left.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(Left::Unborn(unborn)) = left.get(&key) else { return };
        let Some(made) = unborn.making.peek().cloned() else { return };
        // Its making failed or not: a fork given up has its head ended, which the daemon's upload
        // finds, and a head made whose token's raise failed is the daemon's to upload to, or to
        // find another's (hotbed review 704 #4369). Not of a making left to the next boot, nor of
        // a cell found another's (`making_leaves_upload`, hotbed review 1380 #6184, #6185).
        let unuploaded = unborn.unuploaded.load(Ordering::Acquire)
            && made.as_ref().err().is_none_or(crate::upload::making_leaves_upload);
        match made {
            Ok(held) => {
                let desired_val = unborn.token.load(Ordering::Acquire);
                let raiser = unborn.raiser.clone();
                if held.head.token < desired_val {
                    if let Some(raiser) = raiser {
                        let desired = Arc::clone(&unborn.token);
                        let notify = Arc::new(event_listener::Event::new());
                        left.insert(
                            key,
                            Left::Raising { desired: Arc::clone(&desired), notify, bg: true },
                        );
                        drop(left);
                        raiser(held, desired, unuploaded);
                        return;
                    }
                    // No raiser available: never cache a stale lower-token taking.
                    left.remove(&key);
                } else {
                    let token = held.head.token;
                    Self::kept(&mut left, key, token, Kept::of(held), raiser);
                }
            }
            // Failed: said to its opening, if any (`unborn_failed`), and nothing left to adopt; its
            // plan made again never (board 16429).
            Err(_) => {
                left.remove(&key);
            }
        }
        drop(left);
        if unuploaded {
            self.tell_unuploaded(cell);
        }
    }

    /// Completes a token raise for `key` under `self.left`. Returns `Some(hint)` if `desired` rose
    /// again while `lifecycle::place_token` was in flight so the caller raises again before
    /// finishing (boards 16432, 16433, review 859 findings 5027, 5028).
    pub(crate) fn finish_raise(
        &self,
        key: &Key,
        desired: &Arc<AtomicU64>,
        result: Result<(head::Held, bool), ()>,
        raiser: Option<Raiser>,
        unuploaded: bool,
    ) -> Option<Option<head::Held>> {
        let cell = key.0;
        let mut left = self.left.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let notify = match left.get(key) {
            Some(Left::Raising { desired: cur, notify, .. }) if Arc::ptr_eq(cur, desired) => {
                Some(Arc::clone(notify))
            }
            _ => None,
        };
        if let Some(notify) = notify {
            match result {
                Ok((held, same_holder)) => {
                    if held.head.token < desired.load(Ordering::Acquire) {
                        return Some(same_holder.then_some(held));
                    }
                    if same_holder {
                        let token = held.head.token;
                        Self::kept(&mut left, key.clone(), token, Kept::of(held), raiser);
                    } else {
                        left.remove(key);
                    }
                }
                // Raise stopped (terminal bucket outcome or synchronous error): drop the raising
                // entry rather than caching a stale lower-token taking; waiters re-check.
                Err(()) => {
                    left.remove(key);
                }
            }
            drop(left);
            notify.notify(usize::MAX);
            if unuploaded {
                self.tell_unuploaded(cell);
            }
            return None;
        }
        drop(left);
        None
    }

    /// Registers an in-flight making's directory path so [`Self::move_making_dir`] and
    /// [`Self::remove_making_dir`] can follow staged renames and directory deletions.
    pub(crate) fn track_making_dir(
        host: &Arc<crate::Host>,
        cell: CellId,
        path: std::path::PathBuf,
    ) -> MakingDirHandle {
        let state = Arc::new(Mutex::new(MakingPath::At(path)));
        let mut dirs =
            host.takings.making_dirs.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        dirs.push((cell, Arc::clone(&state)));
        MakingDirHandle { host: Arc::clone(host), state }
    }

    /// Updates any in-flight making of `cell` whose directory moved from `from` to `to`.
    pub(crate) fn move_making_dir(&self, cell: CellId, from: &std::path::Path, to: &std::path::Path) {
        let dirs = self.making_dirs.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut moved = false;
        for (entry_cell, state) in dirs.iter() {
            if *entry_cell != cell {
                continue;
            }
            let mut guard = state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            if matches!(&*guard, MakingPath::At(path) if path == from) {
                *guard = MakingPath::At(to.to_path_buf());
                moved = true;
            }
        }
        drop(dirs);
        if moved {
            self.making_dirs_changed.notify(usize::MAX);
        }
    }

    /// Marks any in-flight making whose directory at `path` was removed on disk.
    pub(crate) fn remove_making_dir(&self, path: &std::path::Path) {
        let dirs = self.making_dirs.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut removed = false;
        for (_, state) in dirs.iter() {
            let mut guard = state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            if matches!(&*guard, MakingPath::At(cur) if cur == path) {
                *guard = MakingPath::Removed;
                removed = true;
            }
        }
        drop(dirs);
        if removed {
            self.making_dirs_changed.notify(usize::MAX);
        }
    }

    /// Tells the host's daemon `cell` holds commits not uploaded that no opening of it here will
    /// upload, its making done: the daemon uploads them, or finds why it may not, its drain waiting
    /// meanwhile.
    pub(crate) fn tell_unuploaded(&self, cell: CellId) {
        let told = self.unuploaded.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        match told.clone() {
            Some(told) => told(cell),
            None => log::warn!(
                "cladefs: cell {cell}'s commits left not uploaded until its next opening here: \
                 no daemon to upload them"
            ),
        }
    }

    /// Has `told` called with each cell whose head was made with no opening of it here, its
    /// commits left not uploaded ([`Takings::settle`]): the host's daemon, which uploads them.
    pub(crate) fn on_unuploaded(&self, told: Arc<dyn Fn(CellId) + Send + Sync>) {
        *self.unuploaded.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Some(told);
    }

    /// A making begun on `host`, counted until what this returns is dropped.
    pub(crate) fn making(host: &Arc<crate::Host>) -> MakingCounted {
        host.takings.makings.fetch_add(1, Ordering::AcqRel);
        MakingCounted(Arc::clone(host))
    }

    /// Returns once no making is under way.
    pub(crate) async fn settled(&self) {
        loop {
            let listener = self.settled.listen();
            if self.makings.load(Ordering::Acquire) == 0 {
                return;
            }
            listener.await;
        }
    }

    /// Number of unborn cell head-makings currently in flight (board 17273).
    pub(crate) fn pending(&self) -> usize {
        self.makings.load(Ordering::Acquire)
    }
}
