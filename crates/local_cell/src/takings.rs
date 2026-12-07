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
//!   opening goes on from with no take, if the head is still that object ([`head::Read::left_by`]);
//!   of a cell at the Fast WAL level, with where its writer left its epoch's WAL, which the next
//!   opening's goes on with at the same epoch, fencing nothing (board 16392, [`Kept`]).
//! - **Its unborn cell** ([`Unborn`]): a cell made here, a root or a local fork, whose head its
//!   making creates in the background, closed before the making was done. Its close waits for
//!   nothing: what the next opening here opens on (its state, keys and planned head) and the making
//!   itself are kept, its Ordered commits in its local log, and the next opening adopts them,
//!   opening at once ([`Takings::adopt`]). A making done with no opening of the cell keeps its
//!   taking; its commits left behind, the host's daemon is told to upload them
//!   ([`Takings::on_unuploaded`]).

use crate::fast_wal::WalLeft;
use crate::upload::Failure;
use bucket_cell::State;
use bucket_cell::head;
use bucket_cell::keys::Ring;
use bucket_cell::layout::{self, CellId, Head};
use futures::future::{BoxFuture, Shared};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

/// A cell's making, shared by whichever opening waits for it: the head it created, made, held.
pub(crate) type Making = Shared<BoxFuture<'static, Result<head::Held, Failure>>>;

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
    /// Its keys, under which it is read and written.
    pub(crate) keys: Arc<Ring>,
    /// The state its writer opens on, as recovered before any segment of its own: a new root's,
    /// or a fork's origin's, inherited.
    pub(crate) state: State,
    /// The decoded state its extents' map shares, a fork's origin's.
    pub(crate) layer: Option<Arc<State>>,
    /// The placement token its head carries before anything of it is uploaded: its planned head's,
    /// raised as an opening of a later placement adopts it (PlaceCell since).
    pub(crate) token: Arc<AtomicU64>,
    pub(crate) making: Making,
    /// Whether an opening that closed before its head was made left commits not uploaded.
    unuploaded: AtomicBool,
}

/// What an unborn cell opens on, as its maker planned it ([`Unborn`]'s fields but its making).
pub(crate) struct Plan {
    pub(crate) cell: CellId,
    pub(crate) bucket: Option<String>,
    pub(crate) head: Head,
    pub(crate) keys: Arc<Ring>,
    pub(crate) state: State,
    pub(crate) layer: Option<Arc<State>>,
    pub(crate) token: Arc<AtomicU64>,
}

impl Unborn {
    pub(crate) fn new(plan: Plan, making: Making) -> Self {
        let Plan { cell, bucket, head, keys, state, layer, token } = plan;
        let unuploaded = AtomicBool::new(false);
        Self { cell, bucket, head, keys, state, layer, token, making, unuploaded }
    }
}

/// A taking an opening's writer left its host's next opening of the cell to go on from
/// ([`Takings::keep`]).
pub(crate) struct Kept {
    /// The head as the writer last wrote it, held.
    pub(crate) held: head::Held,
    /// Where it left the fast WAL its head names active at its own epoch, which it ended cleanly,
    /// every commit it held acknowledged cold (specs/fast-wal's `Close`): none for a head naming
    /// none.
    pub(crate) wal: Option<WalLeft>,
}

impl Kept {
    /// What a writer left with no fast WAL, its head naming none, or a cell made here whose
    /// making is done ([`Takings::settle`]): a fast WAL its head names is taken again, as no
    /// writer of it said where it left it.
    pub(crate) fn of(held: head::Held) -> Self {
        Self { held, wal: None }
    }

    /// Whether an opening wanting a fast WAL if `want_fast_wal` goes on from it, the cell's head,
    /// of epoch `epoch`, naming `active` the WAL active (board 16392): with no fast WAL, as its
    /// writer left none; or with the WAL of the head's own epoch, as its writer left it, of the
    /// kind it left. Never with a WAL of an epoch before, which a take fences.
    pub(crate) fn continues(
        &self,
        epoch: u64,
        active: Option<&layout::ActiveWal>,
        want_fast_wal: bool,
    ) -> bool {
        match (active, &self.wal) {
            (None, None) => !want_fast_wal,
            (Some(active), Some(wal)) => {
                let kind = matches!(
                    (wal, &active.shared),
                    (WalLeft::Cell { .. }, None) | (WalLeft::Stream, Some(_))
                );
                want_fast_wal && active.epoch == epoch && kind
            }
            (None, Some(_)) | (Some(_), None) => false,
        }
    }
}

/// What an opening left of a cell ([`Takings`]).
enum Left {
    /// Its taking, with the placement token it was taken with.
    Taken(u64, Kept),
    /// Its cell, unborn.
    Unborn(Arc<Unborn>),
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
    pub(crate) fn keep(&self, (cell, bucket): (CellId, Option<&str>), token: u64, kept: Kept) {
        let key = key(cell, bucket);
        let mut left = self.left.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if !matches!(left.get(&key), Some(Left::Unborn(_))) {
            Self::kept(&mut left, key, token, kept);
        }
    }

    /// `left` keeping `kept`, `key`'s cell's taking with `token`, in place of what it kept of it:
    /// another taking let go of to make room, if it keeps [`Takings::MOST`] already, so that the
    /// takings kept stay bounded however many cells this host's openings closed, a settled unborn
    /// cell's among them (hotbed review 701 #4351). Unborn cells are let go of never.
    fn kept(left: &mut HashMap<Key, Left>, key: Key, token: u64, kept: Kept) {
        left.insert(key.clone(), Left::Taken(token, kept));
        while left.len() > Self::MOST {
            let taken = |(other, left): (&Key, &Left)| {
                (*other != key && matches!(left, Left::Taken(..))).then(|| other.clone())
            };
            let Some(evicted) = left.iter().find_map(taken) else { break };
            left.remove(&evicted);
        }
    }

    /// The taking of `cell`, of the bucket `bucket` names, kept, if one is, taken with `token`, and
    /// `read` found the head as it left it: once, whatever it finds, its next opening's to keep
    /// again.
    pub(crate) fn take(
        &self,
        (cell, bucket): (CellId, Option<&str>),
        token: u64,
        read: &head::Read,
    ) -> Option<Kept> {
        let key = key(cell, bucket);
        let mut left = self.left.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(Left::Taken(..)) = left.get(&key) else { return None };
        let Some(Left::Taken(kept_token, kept)) = left.remove(&key) else { return None };
        (kept_token == token && read.left_by(&kept.held)).then_some(kept)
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

    /// `cell`, of the bucket `bucket` names, unborn as an opening here left it, given up on, as
    /// its deletion does: adopted by no opening after; its making, which its deleter waits for to
    /// end what it made, and its placement's token.
    pub(crate) fn give_up(&self, cell: CellId, bucket: Option<&str>) -> Option<Arc<Unborn>> {
        self.adopt(cell, bucket)
    }

    /// `cell`, of the bucket `bucket` names, unborn as an opening here left it, placed at `token`
    /// (PlaceCell): its head is created carrying it if its making reads it after, or raised to it
    /// as an opening adopting the cell takes it (doc-33: PlaceCell sets the token the cell's head
    /// is created or next claimed with; hotbed review 701 #4346). A placement after its making read
    /// its token reaches the head at its next claim, as any closed cell's does (review 704 #4366).
    pub(crate) fn place(&self, cell: CellId, bucket: Option<&str>, token: u64) {
        let left = self.left.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(Left::Unborn(unborn)) = left.get(&key(cell, bucket)) {
            unborn.token.fetch_max(token, Ordering::AcqRel);
        }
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
    /// opening here, which goes on from it with no take; nothing kept, if its making failed. Its
    /// commits left not uploaded, the daemon is told to upload them.
    pub(crate) fn settle(&self, key: Key) {
        let cell = key.0;
        let mut left = self.left.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(Left::Unborn(unborn)) = left.get(&key) else { return };
        let Some(made) = unborn.making.peek().cloned() else { return };
        // Its making failed or not: a fork given up has its head ended, which the daemon's upload
        // finds, and a head made whose token's raise failed is the daemon's to upload to, or to
        // find another's (hotbed review 704 #4369).
        let unuploaded = unborn.unuploaded.load(Ordering::Acquire);
        match made {
            Ok(held) => {
                let token = held.head.token;
                Self::kept(&mut left, key, token, Kept::of(held));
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
}
