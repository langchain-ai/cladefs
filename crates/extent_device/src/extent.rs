// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

// cladefs's own: where a device keeps data, as backlog doc-4's extent store names it.

use crate::Mutex;
use formats::TypeFingerprint;
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::ops::Range;

/// An extent's ID: the cell that wrote the extent, and the sequence number that cell gave it.
///
/// IDs sort by sequence number, then cell, so that keys holding them sort by when their extents
/// were made, and a tree can seek by the sequence number.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, TypeFingerprint,
)]
pub struct ExtentId {
    pub cell: u64,
    pub sequence: u64,
}

impl ExtentId {
    pub const fn new(cell: u64, sequence: u64) -> Self {
        Self { cell, sequence }
    }
}

impl Ord for ExtentId {
    fn cmp(&self, other: &Self) -> Ordering {
        (self.sequence, self.cell).cmp(&(other.sequence, other.cell))
    }
}

impl PartialOrd for ExtentId {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// The error of reading an extent the device doesn't hold: one never written, or freed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("no extent {0:?}")]
pub struct NoExtent(pub ExtentId);

/// cladefs: the error of a grant the host has no room for ([`crate::Device::grant`]), or of a
/// write past the grant held, which a full host refuses (doc-4's `F_GRANT`, board 14982).
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("the host has no room for {0} bytes")]
pub struct NoRoom(pub u64);

/// The error of writing an extent that is sealed: written before the last barrier (backlog doc-4).
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("extent {0:?} is sealed")]
pub struct SealedExtent(pub ExtentId);

/// The error of writing an extent of another cell than the device's: one a fork inherited
/// (backlog doc-4).
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("extent {0:?} is another cell's")]
pub struct OtherCell(pub ExtentId);

/// Marker attached to a fused `POST_BARRIER` write error when the failure happened before the
/// root commit began, so callers such as `BlockDevice` know the committed root is untouched and
/// the device remains usable for retry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("write failed before root commit")]
pub struct BeforeCommit;

/// What a device knows to be open: the extents its filesystem minted since the last seal. An extent
/// goes minted, open, sealed, and never back (TASK-153.3). A write opens nothing: one sent after a
/// seal to an extent minted before it, which no request reached, finds a store that takes it, as
/// the seal sealed nothing of it there, and an extent read as sealed read as open again, for a
/// reader and a writer to meet on (TASK-99, TASK-140), or before a refusal (TASK-91.9).
///
/// A filesystem's sequence numbers only grow, so those open are a range, which a seal empties, and
/// which starts no earlier than it did: there is no way to have a sealed extent read as open.
#[derive(Debug, Default)]
pub struct OpenExtents(Mutex<Minted>);

/// The sequence numbers `first..next` of `cell` minted since the last seal.
#[derive(Debug, Default)]
struct Minted {
    cell: u64,
    first: u64,
    next: u64,
}

impl OpenExtents {
    /// Records that `extent` was just minted. One no newer than the last of its cell is as it
    /// was, sealed if it is. A cell takes over from another as a store forks, sealed.
    pub fn minted(&self, extent: ExtentId) {
        let mut minted = self.0.lock();
        if extent.cell != minted.cell {
            *minted = Minted { cell: extent.cell, first: extent.sequence, next: 0 };
        }
        if extent.sequence >= minted.next {
            if minted.first == minted.next {
                minted.first = extent.sequence;
            }
            minted.next = extent.sequence + 1;
        }
    }

    /// A seal: none of those minted so far is open from now on.
    pub fn seal(&self) {
        let mut minted = self.0.lock();
        minted.first = minted.next;
    }

    /// Whether `extent` is open: minted, and no seal since.
    pub fn contains(&self, extent: ExtentId) -> bool {
        let minted = self.0.lock();
        extent.cell == minted.cell && (minted.first..minted.next).contains(&extent.sequence)
    }
}

/// What deserializes as an `ExtentRange`: one only if it doesn't run backwards, as what an image
/// says may, so that nothing that reads one need ask.
#[derive(Deserialize)]
struct SerdeExtentRange {
    extent: ExtentId,
    range: Range<u64>,
}

impl TryFrom<SerdeExtentRange> for ExtentRange {
    type Error = &'static str;

    fn try_from(range: SerdeExtentRange) -> Result<Self, Self::Error> {
        if range.range.start > range.range.end {
            return Err("An extent's range must not run backwards");
        }
        Ok(Self { extent: range.extent, range: range.range })
    }
}

/// A range of bytes within an extent.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, TypeFingerprint)]
#[serde(try_from = "SerdeExtentRange")]
#[cfg_attr(fuzz, derive(arbitrary::Arbitrary))]
pub struct ExtentRange {
    pub extent: ExtentId,
    pub range: Range<u64>,
}

impl ExtentRange {
    pub fn new(extent: ExtentId, range: Range<u64>) -> Self {
        Self { extent, range }
    }

    /// The range's length in bytes.
    pub fn len(&self) -> u64 {
        self.range.end - self.range.start
    }

    pub fn is_empty(&self) -> bool {
        self.range.start >= self.range.end
    }
}

impl Ord for ExtentRange {
    fn cmp(&self, other: &Self) -> Ordering {
        self.extent
            .cmp(&other.extent)
            .then(self.range.start.cmp(&other.range.start))
            .then(self.range.end.cmp(&other.range.end))
    }
}

impl PartialOrd for ExtentRange {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}
