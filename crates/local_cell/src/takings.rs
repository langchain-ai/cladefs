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

use crate::upload::Failure;
use bucket_cell::State;
use bucket_cell::head;
use bucket_cell::keys::Ring;
use bucket_cell::layout::{CellId, Head};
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

impl Unborn {
    pub(crate) fn new(
        (cell, head, keys): (CellId, Head, Arc<Ring>),
        (state, layer): (State, Option<Arc<State>>),
        token: Arc<AtomicU64>,
        making: Making,
    ) -> Self {
        let unuploaded = AtomicBool::new(false);
        Self { cell, head, keys, state, layer, token, making, unuploaded }
    }
}

/// What an opening left of a cell ([`Takings`]).
enum Left {
    /// Its taking, with the placement token it was taken with.
    Taken(u64, head::Held),
    /// Its cell, unborn.
    Unborn(Arc<Unborn>),
}

/// What this host's openings left of its cells, for their next openings here (the module's docs).
#[derive(Default)]
pub(crate) struct Takings {
    left: Mutex<HashMap<CellId, Left>>,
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

    /// Keeps `held`, the head of `cell` as its writer, taken with `token`, left it.
    pub(crate) fn keep(&self, cell: CellId, token: u64, held: head::Held) {
        let mut left = self.left.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if left.len() >= Self::MOST && !left.contains_key(&cell) {
            let evicted = left.iter().find(|(_, left)| matches!(left, Left::Taken(..)));
            if let Some(&evicted) = evicted.map(|(cell, _)| cell) {
                left.remove(&evicted);
            }
        }
        if !matches!(left.get(&cell), Some(Left::Unborn(_))) {
            left.insert(cell, Left::Taken(token, held));
        }
    }

    /// The taking of `cell` kept, if one is, taken with `token`, and `read` found the head as it
    /// left it: once, whatever it finds, its next opening's to keep again.
    pub(crate) fn take(&self, cell: CellId, token: u64, read: &head::Read) -> Option<head::Held> {
        let mut left = self.left.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(Left::Taken(..)) = left.get(&cell) else { return None };
        let Some(Left::Taken(kept_token, held)) = left.remove(&cell) else { return None };
        (kept_token == token && read.left_by(&held)).then_some(held)
    }

    /// `cell`, unborn, as an opening here left it, for the opening adopting it now: none if no
    /// opening left it so.
    pub(crate) fn adopt(&self, cell: CellId) -> Option<Arc<Unborn>> {
        let mut left = self.left.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(Left::Unborn(_)) = left.get(&cell) else { return None };
        let Some(Left::Unborn(unborn)) = left.remove(&cell) else { return None };
        Some(unborn)
    }

    /// `cell`, unborn as an opening here left it, given up on, as its deletion does: adopted by
    /// no opening after; its making, which its deleter waits for to end what it made.
    pub(crate) fn give_up(&self, cell: CellId) -> Option<Making> {
        self.adopt(cell).map(|unborn| unborn.making.clone())
    }

    /// Leaves `unborn` to the next opening here, as an opening closing before its head was made
    /// does, `unuploaded` if it left commits not uploaded; settled at once if its making is done.
    pub(crate) fn leave(&self, unborn: Arc<Unborn>, unuploaded: bool) {
        let cell = unborn.cell;
        if unuploaded {
            unborn.unuploaded.store(true, Ordering::Release);
        }
        let mut left = self.left.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        left.insert(cell, Left::Unborn(unborn));
        drop(left);
        self.settle(cell);
    }

    /// `cell`, if left unborn and its making is done: its taking kept, if made, for the next
    /// opening here, which goes on from it with no take; nothing kept, if its making failed. Its
    /// commits left not uploaded, the daemon is told to upload them.
    pub(crate) fn settle(&self, cell: CellId) {
        let mut left = self.left.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(Left::Unborn(unborn)) = left.get(&cell) else { return };
        let Some(made) = unborn.making.peek().cloned() else { return };
        let unuploaded = unborn.unuploaded.load(Ordering::Acquire);
        match made {
            Ok(held) => {
                let token = held.head.token;
                left.insert(cell, Left::Taken(token, held));
            }
            Err(_) => {
                left.remove(&cell);
            }
        }
        drop(left);
        if unuploaded {
            let told = self.unuploaded.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            match told.clone() {
                Some(told) => told(cell),
                None => log::warn!(
                    "cladefs: cell {cell}'s head made, its commits left not uploaded until its \
                     next opening here: no daemon to upload them"
                ),
            }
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
