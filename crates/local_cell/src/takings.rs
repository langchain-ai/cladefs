// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs: what this host's closed openings leave to the next opening here: the head as its
//! writer last wrote it ([`Takings::keep`]), which the next opening goes on from with no take if
//! the head is still that object ([`head::Read::left_by`]).

use bucket_cell::head;
use bucket_cell::layout::CellId;
use std::collections::BTreeMap;
use std::sync::Mutex;

/// A taking an opening's writer left its host's next opening or `PlaceCell` to go on from
/// ([`Takings::keep`]).
pub(crate) struct Kept {
    /// The head as the writer last wrote it, held.
    pub(crate) held: head::Held,
    /// Whether the next opening on this host may reuse the same `(epoch, holder)` without a new
    /// take (`true` only when the closed writer uploaded no segments or periodic checkpoints).
    /// Even when `false`, `PlaceCell` may still raise `token` in-place on this cleanly-stopped
    /// `(epoch, holder)` without bumping the epoch into `mid_take`.
    pub(crate) reopenable: bool,
}

impl Kept {
    pub(crate) fn of(held: head::Held, reopenable: bool) -> Self {
        Self { held, reopenable }
    }
}

/// What a [`Takings`] keeps a taking under: the cell, and the URL of the bucket it is kept in, as
/// its directory's description names it, so that cells of one ID in two buckets a host serves
/// never stand for each other (hotbed review 701 #4353, review 704 #4370).
pub(crate) type Key = (CellId, Option<String>);

/// The [`Key`] of `cell` of the bucket `bucket` names.
fn key(cell: CellId, bucket: Option<&str>) -> Key {
    (cell, bucket.map(str::to_owned))
}

/// What this host's closed openings left of its born cells, for their next openings here.
#[derive(Default)]
pub(crate) struct Takings {
    left: Mutex<BTreeMap<Key, (u64, Kept)>>,
}

impl Takings {
    /// The most takings it keeps: one for each cell an opening here closed lately.
    const MOST: usize = 4096;

    /// Keeps `kept`, the taking of `cell`, of the bucket `bucket` names, as its writer, taken with
    /// `token`, left it.
    pub(crate) fn keep(&self, (cell, bucket): (CellId, Option<&str>), token: u64, kept: Kept) {
        let key = key(cell, bucket);
        let mut left = self.left.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        left.insert(key.clone(), (token, kept));
        while left.len() > Self::MOST {
            let Some(evicted) = left.keys().find(|other| **other != key).cloned() else { break };
            left.remove(&evicted);
        }
    }

    /// The taking of `cell`, of the bucket `bucket` names, kept, if one is reopenable, taken with
    /// `token`, and `read` found the head as it left it: once, whatever it finds, its next
    /// opening's to keep again.
    pub(crate) fn take(
        &self,
        (cell, bucket): (CellId, Option<&str>),
        token: u64,
        read: &head::Read,
    ) -> Option<Kept> {
        let key = key(cell, bucket);
        let mut left = self.left.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let (kept_token, kept) = left.remove(&key)?;
        (kept.reopenable && kept_token == token && read.left_by(&kept.held)).then_some(kept)
    }

    /// Drops any kept taking for `(cell, bucket)` whose token is strictly below `token` so a
    /// subsequent opening after `PlaceCell` never reuses a lower-token taking.
    pub(crate) fn invalidate_below(&self, cell: CellId, bucket: Option<&str>, token: u64) {
        let key = key(cell, bucket);
        let mut left = self.left.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if left.get(&key).is_some_and(|(kept_token, _)| *kept_token < token) {
            left.remove(&key);
        }
    }

    /// Removes and returns any kept taking for `(cell, bucket)` so `PlaceCell` can raise its
    /// token in place without bumping the epoch, and never leaves a stale taking cached if the
    /// bucket write fails or races.
    pub(crate) fn take_for_place(
        &self,
        cell: CellId,
        bucket: Option<&str>,
    ) -> Option<(head::Held, bool)> {
        let key = key(cell, bucket);
        let mut left = self.left.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        left.remove(&key).map(|(_, kept)| (kept.held, kept.reopenable))
    }
}
