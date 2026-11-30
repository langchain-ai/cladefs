// Copyright 2021 The Fuchsia Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

// Fuchsia's `src/storage/fxfs/src/object_store/allocator.rs`, over an extent store (backlog doc-4,
// TASK-26.3). The device holds extents, named by IDs the allocator mints: one per allocation, of
// the device's cell and a sequence number the allocator keeps (AllocatorInfoV60). The tree holds
// each extent's ranges with their owners: allocated (count 1), or deallocated while the rest of the
// extent is not (count 0), so that the extent's size is known until it dies. An extent dies when
// its last range is deallocated, or its owner deleted; the allocator frees it on the device once
// the device has been flushed (see "Dead extents" below). There is no free space to track: no
// allocation strategy, no temporary allocations, and no trimming. Capacity counts whole extents,
// dead or alive, until they are freed. Each extent's state, from its minting to the seal of its
// free, is the extent table's (`extent_table`), whose transitions give the records the tree holds
// of it. A compaction merges the tree's newer layers, as an object store's does, rather than all of
// them: the tree holds a record or more for each extent, which never coalesce (see "Compactions"
// below). cladefs snapshots (volume snapshots that share their source's layers and extents) deviate
// from upstream too: allocations are recorded under a store's current data owner, which a snapshot
// changes; a snapshot freezes the source's owner, whose extents the stores sharing them never
// deallocate one by one, and which is deleted once no store shares it (AllocatorInfoV60, the
// Snapshot mutation, `deallocate`, `is_shared`, `frozen_ranges`).

//! # The Allocator
//!
//! The allocator in Fxfs is filesystem-wide entity responsible for managing the allocation of
//! extents of the device to "owners" (which are `ObjectStore`).
//!
//! Allocations are tracked in an LSMTree with coalescing used to merge neighboring allocations
//! with the same properties (owner and reference count).
//!
//! There are a number of important implementation features of the allocator that warrant further
//! documentation.
//!
//! ## Byte limits
//!
//! Fxfs is a multi-volume filesystem. Fuchsia with fxblob currently uses two primary volumes -
//! an unencrypted volume for blob storage and an encrypted volume for data storage.
//! Byte limits ensure that no one volume can consume all available storage. This is important
//! as software updates must always be possible (blobs) and conversely configuration data should
//! always be writable (data).
//!
//! ## Reservation tracking
//!
//! Fxfs on Fuchsia leverages write-back caching which allows us to buffer writes in RAM until
//! memory pressure, an explicit flush or a file close requires us to persist data to storage.
//!
//! To ensure that we do not over-commit in such cases (e.g. by writing many files to RAM only to
//! find out tha there is insufficient disk to store them all), the allocator includes a simple
//! reservation tracking mechanism.
//!
//! Reservation tracking is implemented hierarchically such that a reservation can portion out
//! sub-reservations, each of which may be "reserved" or "forgotten" when it comes time to actually
//! allocate space.
//!
//! ## System extents (super-block and journal)
//!
//! cladefs: the super-block extent and position-derived journal span extents are minted from the
//! allocator's monotonic sequence counter (`mint_system_extent`, `mint_journal_span`) so they
//! never collide with regular allocations, but are tracked and reclaimed by `Root` and `Journal`
//! rather than stored in the allocator's LSM tree (boards 6923, 6926).
//! allocations, whose extents the allocator mints.
//!
//! ## Dead extents
//!
//! An extent is not freed on the device until after a flush. Transactions are not guaranteed to be
//! persisted until after a successful flush, so freeing an extent before then, followed by power
//! loss, may leave the filesystem referring to an extent that is gone.
//!
//! Dead extents are tracked in RAM until the device is flushed. The device's capacity counts them
//! until they are freed: when they stand in the way of an allocation, the allocator flushes.
//!
//! Extents whose transactions are dropped die too, as their data may have been written.
//!
//! A free is on the device only once a later flush is: until then, a crash may undo it. An extent
//! that dies leaves the tree, so a compaction of the tree, once on the device, would leave nothing
//! to find such an extent by. Each compaction keeps the extents dead or freed since the last flush,
//! which might yet be on the device, in AllocatorInfo (`dying`), and a mount frees them again.
//!
//! cladefs: `extent_table` describes the states an extent goes through, from its minting to the seal
//! of its free, and keeps them.
//!
//! ## Allocated but uncommitted extents
//!
//! These are allocated extents that are not (yet) persisted to disk. They are regular
//! file allocations, but are not stored on persistent storage until their transaction is committed
//! and safely flushed to disk.
//!
//! ## Shared extents (cladefs)
//!
//! Small allocations share extents, so that a directory of many small files doesn't take an extent
//! each (`allocate_shared`, as writeback's small writes allocate: `write_many`): they take the next
//! blocks of the staging extent, minted for them and open until the device's next barrier seals
//! it, or until it is full, when the next is minted. A write that finds it sealed between its
//! allocation and its write is refused by the device, and tried again in a new transaction.
//! Such an extent dies, as any does, once its last range is deallocated; but not while it is the
//! staging extent, or while transactions not yet committed have allocated in it (it is pinned): it
//! dies, if nothing is allocated in it, once neither holds. Its dead ranges stay stored until it
//! does (backlog doc-4). Until one of its allocations commits, it is pending, and then, once
//! nothing is allocated in it, empty (`extent_table`).
//!
//! ## Orphaned extents
//!
//! A crash may leave extents on the device whose transactions were lost. Their sequence numbers
//! follow those of the allocations the tree holds, and precede the device's next sequence number,
//! but may precede those of allocations the journal holds, as transactions commit in no particular
//! order: after replay, the allocator frees those between that nothing holds, and mints from there.
//!
//! ## Volume deletion
//!
//! We make use of an optimisation in the case where an entire volume is deleted. In such cases,
//! rather than individually deallocate all extents associated with that volume, we make note of
//! the deletion and perform special merge operation on the next LSMTree compaction that filters out
//! allocations for the deleted volume. Its extents die at once; a compaction filters out an owner's
//! allocations only once its extents have been freed, and merges all the tree's layers then (see
//! "Compactions").
//!
//! ## Compactions (cladefs)
//!
//! Upstream, a compaction merges all the tree's layers into one: allocations coalesce into runs of
//! the device's blocks, which keeps the tree small. Over an extent store, each allocation is an
//! extent of its own, whose records never coalesce with another's: the tree holds a record or more
//! for each extent alive, about one for each file, and merging all of it on each journal flush
//! costs the square of the files over a filesystem's life. A compaction merges the newer layers, as
//! an object store's does (`tree::layers_to_merge`), and keeps the older layers much larger than
//! they are, which it doesn't write again: a record is written once for each tier of layers it
//! passes through, as many as the logarithm of the tree's size.
//!
//! The layers kept may hold records of the extents the newer layers remove (`AllocatorValue::None`,
//! see `extent_table`), and of owners marked for deletion: a compaction of newer layers writes the
//! removals, and those owners' records, as they are, and keeps the owners marked, so that the older
//! records stay hidden. A mount finds no records of the extents that died, as before: those whose
//! frees the device might not hold are in AllocatorInfo (`dying`, see "Dead extents"), whatever
//! the compaction merged. Only a compaction of all the layers leaves out removals, and the records
//! of owners whose extents are freed, which gives back what they took of the metadata reservation.
//!
//! `tree::layers_to_merge` counts only the layers on disk. It merges the layer sealed in memory with
//! the newest on disk, and with each older one while those newer than it together reach three
//! quarters of its size; but with none on disk when that is the newest alone, and it is larger than
//! `journal::DEFAULT_RECLAIM_SIZE` (a constant: the reclaim size a journal is configured with may be
//! larger). So it picks all the layers by itself while those on disk are together no larger than
//! that constant, as there is then one at most: a layer is first kept only when it is the only one
//! on disk, and larger. Of two or more on disk, it picks all once each but the newest has newer
//! layers that together reach three quarters of its size. It never picks a lone layer on disk that
//! is larger than the constant by itself, however large the layer sealed in memory is. A compaction
//! merges all the layers, whatever their sizes, when:
//!
//! - the journal asks for a major compaction, as the metadata reservation runs low;
//! - an owner marked for deletion has had its extents freed, so that its records, which may be much
//!   of the tree, go at once.
//!
//! None merges all for a layer of an older version (doc-28, board 10050: old frozen versions stay
//! readable in place through `versioned_type!` without rewriting).
//!
//! The tree's layers are the allocator's own: snapshots share stores' layers, not these.
mod extent_table;
pub mod merge;

use crate::errors::FxfsError;
use crate::filesystem::{
    ApplyContext, ApplyMode, FlushReason, ForceMajor, FxFilesystem, JournalingObject, SyncOptions,
};
use crate::log::*;
use crate::lsm_tree::types::{
    FuzzyHash, Item, ItemRef, LayerIterator, LayerKey, MergeType, OrdLowerBound, OrdUpperBound,
    SortByU64, Value,
};
use crate::lsm_tree::{LSMTree, Query, compact_with_iterator, layer_from_handle, open_layers};
use crate::object_handle::{INVALID_OBJECT_ID, ObjectHandle, ReadObjectHandle};
use crate::object_store::object_manager::ReservationUpdate;
use crate::object_store::transaction::{
    AllocatorMutation, AssocObj, LockKey, Mutation, Options, Transaction, WriteGuard, lock_keys,
};
use crate::object_store::{
    DataObjectHandle, DirectWriter, Extent, HandleOptions, ObjectStore, tree,
};
use crate::range::RangeExt;
use crate::serialized_types::{
    EARLIEST_SUPPORTED_VERSION, LATEST_VERSION, Version, Versioned, VersionedLatest,
};
use anyhow::{Context, Error, anyhow, bail, ensure};
use async_trait::async_trait;
use either::Either::{Left, Right};
use extent_table::{Applied, Dropped, ExtentTable, Loading, Records, Recount};
use fprint::TypeFingerprint;
use fuchsia_async as fasync;
use fuchsia_sync::Mutex;
use futures::future::BoxFuture;
use fxfs_macros::SerializeKey;
use merge::{filter_marked_for_deletion, filter_tombstones, merge};
use serde::{Deserialize, Serialize};
use std::any::Any;
use std::borrow::Borrow;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::hash::Hash;

/// cladefs: how `Allocator::record_reaches_inner` commits its `AllocatorMutation::Reach`
/// transaction (board 7617, board 11651).
enum ReachCommitMode {
    Normal,
    HoldingCommits,
    ForFlush,
}
use std::marker::PhantomData;
use std::num::Saturating;
use std::ops::Range;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Weak};
use storage_device::{ExtentId, ExtentRange};
use storage_units::BlockSize;

/// This trait is implemented by things that own reservations.
pub trait ReservationOwner: Send + Sync {
    /// Report that bytes are being released from the reservation back to the the |ReservationOwner|
    /// where |owner_object_id| is the owner under the root object store associated with the
    /// reservation.
    fn release_reservation(&self, owner_object_id: Option<u64>, amount: u64);
}

/// A reservation guarantees that when it comes time to actually allocate, it will not fail due to
/// lack of space.  Sub-reservations (a.k.a. holds) are possible which effectively allows part of a
/// reservation to be set aside until it's time to commit.  Reservations do offer some
/// thread-safety, but some responsibility is born by the caller: e.g. calling `forget` and
/// `reserve` at the same time from different threads is unsafe. Reservations are have an
/// |owner_object_id| which associates it with an object under the root object store that the
/// reservation is accounted against.
pub struct ReservationImpl<T: Borrow<U>, U: ReservationOwner + ?Sized> {
    owner: T,
    owner_object_id: Option<u64>,
    inner: Mutex<ReservationInner>,
    phantom: PhantomData<U>,
}

#[derive(Debug, Default)]
struct ReservationInner {
    // Amount currently held by this reservation.
    amount: u64,

    // Amount reserved by sub-reservations.
    reserved: u64,
}

impl<T: Borrow<U>, U: ReservationOwner + ?Sized> std::fmt::Debug for ReservationImpl<T, U> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.inner.lock().fmt(f)
    }
}

impl<T: Borrow<U> + Clone + Send + Sync, U: ReservationOwner + ?Sized> ReservationImpl<T, U> {
    pub fn new(owner: T, owner_object_id: Option<u64>, amount: u64) -> Self {
        Self {
            owner,
            owner_object_id,
            inner: Mutex::new(ReservationInner { amount, reserved: 0 }),
            phantom: PhantomData,
        }
    }

    pub fn owner_object_id(&self) -> Option<u64> {
        self.owner_object_id
    }

    /// Returns the total amount of the reservation, not accounting for anything that might be held.
    pub fn amount(&self) -> u64 {
        self.inner.lock().amount
    }

    /// Adds more to the reservation.
    pub fn add(&self, amount: u64) {
        self.inner.lock().amount += amount;
    }

    /// Returns the entire amount of the reservation.  The caller is responsible for maintaining
    /// consistency, i.e. updating counters, etc, and there can be no sub-reservations (an assert
    /// will fire otherwise).
    pub fn forget(&self) -> u64 {
        let mut inner = self.inner.lock();
        assert_eq!(inner.reserved, 0);
        std::mem::take(&mut inner.amount)
    }

    /// Takes some of the reservation.  The caller is responsible for maintaining consistency,
    /// i.e. updating counters, etc.  This will assert that the amount being forgotten does not
    /// exceed the available reservation amount; the caller should ensure that this is the case.
    pub fn forget_some(&self, amount: u64) {
        let mut inner = self.inner.lock();
        inner.amount -= amount;
        assert!(inner.reserved <= inner.amount);
    }

    /// Returns a partial amount of the reservation. |amount| is passed the |limit| and should
    /// return the amount, which can be zero.
    fn reserve_with(&self, amount: impl FnOnce(u64) -> u64) -> ReservationImpl<&Self, Self> {
        let mut inner = self.inner.lock();
        let taken = amount(inner.amount - inner.reserved);
        inner.reserved += taken;
        ReservationImpl::new(self, self.owner_object_id, taken)
    }

    /// Reserves *exactly* amount if possible.
    pub fn reserve(&self, amount: u64) -> Option<ReservationImpl<&Self, Self>> {
        let mut inner = self.inner.lock();
        if inner.amount - inner.reserved < amount {
            None
        } else {
            inner.reserved += amount;
            Some(ReservationImpl::new(self, self.owner_object_id, amount))
        }
    }

    /// Commits a previously reserved amount from this reservation.  The caller is responsible for
    /// ensuring the amount was reserved.
    pub fn commit(&self, amount: u64) {
        let mut inner = self.inner.lock();
        inner.reserved -= amount;
        inner.amount -= amount;
    }

    /// Returns some of the reservation.
    pub fn give_back(&self, amount: u64) {
        self.owner.borrow().release_reservation(self.owner_object_id, amount);
        let mut inner = self.inner.lock();
        inner.amount -= amount;
        assert!(inner.reserved <= inner.amount);
    }

    /// Moves `amount` from this reservation to another reservation.
    pub fn move_to<V: Borrow<W> + Clone + Send + Sync, W: ReservationOwner + ?Sized>(
        &self,
        other: &ReservationImpl<V, W>,
        amount: u64,
    ) {
        assert_eq!(self.owner_object_id, other.owner_object_id());
        let mut inner = self.inner.lock();
        if let Some(amount) = inner.amount.checked_sub(amount) {
            inner.amount = amount;
        } else {
            std::mem::drop(inner);
            panic!("Insufficient reservation space");
        }
        other.add(amount);
    }
}

impl<T: Borrow<U>, U: ReservationOwner + ?Sized> Drop for ReservationImpl<T, U> {
    fn drop(&mut self) {
        let inner = self.inner.get_mut();
        assert_eq!(inner.reserved, 0);
        let owner_object_id = self.owner_object_id;
        if inner.amount > 0 {
            self.owner
                .borrow()
                .release_reservation(owner_object_id, std::mem::take(&mut inner.amount));
        }
    }
}

impl<T: Borrow<U> + Send + Sync, U: ReservationOwner + ?Sized> ReservationOwner
    for ReservationImpl<T, U>
{
    fn release_reservation(&self, owner_object_id: Option<u64>, amount: u64) {
        // Sub-reservations should belong to the same owner (or lack thereof).
        assert_eq!(owner_object_id, self.owner_object_id);
        let mut inner = self.inner.lock();
        assert!(inner.reserved >= amount, "{} >= {}", inner.reserved, amount);
        inner.reserved -= amount;
    }
}

pub type Reservation = ReservationImpl<Arc<dyn ReservationOwner>, dyn ReservationOwner>;

pub type Hold<'a> = ReservationImpl<&'a Reservation, Reservation>;

/// Our allocator implementation tracks extents with a reference count: 1 where they are allocated,
/// and 0 where they were deallocated and the rest of their extent was not.
pub type AllocatorKey = AllocatorKeyV60;

/// A range of bytes within an extent.
#[derive(
    Clone,
    Debug,
    Deserialize,
    Eq,
    Hash,
    Ord,
    PartialEq,
    PartialOrd,
    Serialize,
    TypeFingerprint,
    SerializeKey,
    Versioned,
)]
#[cfg_attr(fuzz, derive(arbitrary::Arbitrary))]
pub struct AllocatorKeyV60 {
    pub extent: ExtentId,
    pub range: Extent,
}

impl SortByU64 for AllocatorKey {
    fn get_leading_u64(&self) -> u64 {
        self.extent.sequence
    }
}

/// cladefs: the most sequence numbers a mount looks for orphans among in each of its windows
/// ([`orphan_windows`]).
const MAX_ORPHANS_SOUGHT: u64 = 1 << 16;

/// cladefs: the sequence numbers a mount looks for orphans among, those from `start`, past the
/// allocations the tree holds, to the device's `next`: the first [`MAX_ORPHANS_SOUGHT`] of them,
/// where a crash's orphans follow what it allocated; and the last as many, where a mount that
/// crashed minted its own, past its floor, another writer's range, far past the last. One window,
/// if the two meet. Orphans what replay discarded names wait for the journal to record the discard,
/// past the mount's floor: a mount cut short after recording it left them, of the range before,
/// which a search below the device's next alone never found again (TASK-149.41).
fn orphan_windows(start: u64, next: u64) -> Vec<std::ops::Range<u64>> {
    let first = start..start.saturating_add(MAX_ORPHANS_SOUGHT).min(next);
    let last = next.saturating_sub(MAX_ORPHANS_SOUGHT).max(start)..next;
    if last.start <= first.end { vec![start..next] } else { vec![first, last] }
}

const EXTENT_HASH_BUCKET_SIZE: BlockSize = BlockSize::SIZE_1MIB;

/// cladefs: the most bytes a staging extent holds (see "Shared extents").
pub const STAGING_SIZE: u64 = 2 << 20;

/// cladefs: the most bytes one shared allocation takes.
pub const STAGED_MAX: u64 = 256 << 10;

pub struct AllocatorKeyPartitionIterator {
    extent: ExtentId,
    range: Range<u64>,
}

impl Iterator for AllocatorKeyPartitionIterator {
    type Item = u64;

    fn next(&mut self) -> Option<Self::Item> {
        if self.range.start >= self.range.end {
            None
        } else {
            let start = self.range.start;
            self.range.start = start.saturating_add(EXTENT_HASH_BUCKET_SIZE.get());
            let end = std::cmp::min(self.range.start, self.range.end);
            let key = AllocatorKey { extent: self.extent, range: Extent(start..end) };
            let hash = crate::stable_hash::stable_hash(key);
            Some(hash)
        }
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let len = if self.range.start >= self.range.end {
            0
        } else {
            let diff = self.range.end - self.range.start;
            let count = EXTENT_HASH_BUCKET_SIZE.align_up_to_blocks(diff);
            usize::try_from(count).unwrap_or(usize::MAX)
        };
        (len, Some(len))
    }
}

impl ExactSizeIterator for AllocatorKeyPartitionIterator {}

impl FuzzyHash for AllocatorKey {
    fn fuzzy_hash(&self) -> impl ExactSizeIterator<Item = u64> {
        AllocatorKeyPartitionIterator {
            extent: self.extent,
            range: EXTENT_HASH_BUCKET_SIZE.align_down(self.range.start)
                ..EXTENT_HASH_BUCKET_SIZE.align_up(self.range.end).unwrap_or(u64::MAX),
        }
    }

    fn is_range_key(&self) -> bool {
        true
    }
}

impl AllocatorKey {
    pub fn new(extent: ExtentId, range: Range<u64>) -> Self {
        Self { extent, range: Extent(range) }
    }

    /// Returns a search key for `merge_into` that finds any touching predecessor to coalesce with.
    ///
    /// Extents in the tree are sorted by `cmp_upper_bound` as `(end, -start)`:
    ///
    /// ```text
    /// Tree:       [  Predecessor  ) [ Key to insert )
    /// Offsets:    X              10                20
    ///
    /// Search key:                 | (10..10)
    /// ```
    ///
    /// Searching with `10..10` has end=10, len=0. Because shorter extents sort earlier when
    /// ends match, `10..10` sorts before any valid extent `X..10` (len > 0). This positions the
    /// iterator at `X..10` so it can be merged with `10..20`.
    pub fn lower_bound_for_merge_into(&self) -> AllocatorKey {
        AllocatorKey { extent: self.extent, range: self.range.key_for_merge_into() }
    }

    /// The range within the extent, as an `ExtentRange`.
    pub fn extent_range(&self) -> ExtentRange {
        ExtentRange::new(self.extent, self.range.0.clone())
    }

    /// Whether this key's range ends before `other`'s starts: an earlier extent, or an earlier
    /// range of the same extent.
    pub fn is_before(&self, other: &AllocatorKey) -> bool {
        self.extent < other.extent
            || (self.extent == other.extent && self.range.end <= other.range.start)
    }
}

impl LayerKey for AllocatorKey {
    fn merge_type(&self) -> MergeType {
        MergeType::OptimizedMerge
    }

    fn next_key(&self) -> Option<Self> {
        Some(Self { extent: self.extent, range: Extent::search_key_from_offset(self.range.end) })
    }

    fn search_key(&self) -> Option<Self> {
        Some(Self { extent: self.extent, range: self.range.search_key() })
    }

    fn is_search_key(&self) -> bool {
        self.range.is_search_key()
    }

    fn overlaps(&self, other: &Self) -> bool {
        self.extent == other.extent && self.range.overlaps(&other.range)
    }

    /// cladefs: an allocator's item is what its value says it may be
    /// (`AllocatorValue::is_valid_for`).
    fn is_valid_item<V: 'static>(&self, value: &V, block_size: BlockSize) -> bool {
        let value: &dyn Any = value;
        (value.downcast_ref::<AllocatorValue>())
            .is_none_or(|value| value.is_valid_for(self, block_size))
    }
}

impl OrdUpperBound for AllocatorKey {
    fn cmp_upper_bound(&self, other: &AllocatorKey) -> std::cmp::Ordering {
        // Defer to cmp_upper_bound ordering provided by Extent type which
        // uses (end, len) to order ranges.
        self.extent.cmp(&other.extent).then_with(|| self.range.cmp_upper_bound(&other.range))
    }
}

impl OrdLowerBound for AllocatorKey {
    fn cmp_lower_bound(&self, other: &AllocatorKey) -> std::cmp::Ordering {
        // The ordering over range.end is significant here as it is used in
        // the heap ordering that feeds into our merge function and
        // a total ordering over range lets us remove a symmetry case from
        // the allocator merge function.
        self.extent.cmp(&other.extent).then_with(|| self.range.cmp(&other.range))
    }
}

/// Allocations are "owned" by a single ObjectStore and are reference counted
/// (for future snapshot/clone support).
pub type AllocatorValue = AllocatorValueV32;
impl Value for AllocatorValue {
    const DELETED_MARKER: Self = Self::None;
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, TypeFingerprint, Versioned)]
#[cfg_attr(fuzz, derive(arbitrary::Arbitrary))]
pub enum AllocatorValueV32 {
    // Tombstone variant indicating an extent is no longer allocated.
    None,
    // Used when we know there are no possible allocations below us in the stack.
    // This is currently all the time. We used to have a related Delta type but
    // it has been removed due to correctness issues (https://fxbug.dev/42179428).
    // cladefs: a count of 0 is a deallocated range of an extent another range of which is still
    // allocated.
    Abs { count: u64, owner_object_id: u64 },
}

impl AllocatorValue {
    /// cladefs: whether this is what an allocator's item of `key` may hold, in a filesystem of
    /// `block_size` blocks: a range on blocks, of an owner, with a non-exhausted extent sequence
    /// (board 15305), as the journal's allocations must be (`Journal::validate_mutation`), checked
    /// of a layer's items as they're read (`LayerKey::is_valid_item`).
    #[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
    pub fn is_valid_for(&self, key: &AllocatorKey, block_size: BlockSize) -> bool {
        let owned = match self {
            AllocatorValue::None => true,
            AllocatorValue::Abs { owner_object_id, .. } => *owner_object_id != INVALID_OBJECT_ID,
        };
        owned
            && key.extent.sequence < u64::MAX
            && !key.range.is_empty()
            && block_size.is_aligned(&key.range.0)
    }
}

pub type AllocatorItem = Item<AllocatorKey, AllocatorValue>;

/// Serialized information about the allocator.
pub type AllocatorInfo = AllocatorInfoV66;

#[derive(Debug, Default, Clone, Deserialize, Serialize, TypeFingerprint)]
pub struct AllocatorInfoV66 {
    /// Holds the set of layer file object_id for the LSM tree (newest first).
    pub layers: Vec<u64>,
    /// Maps from owner_object_id to bytes allocated.
    pub allocated_bytes: BTreeMap<u64, u64>,
    /// Set of owner_object_id that we should ignore if found in layer files. cladefs: an owner stays
    /// here until a compaction of all the layers filters out its allocations, which waits for its
    /// extents to be freed (see "Compactions").
    pub marked_for_deletion: HashSet<u64>,
    /// cladefs: the current data owner of each store a snapshot gave a new one, by store object id.
    /// A store not here allocates under its own object id.
    pub data_owners: BTreeMap<u64, u64>,
    /// cladefs: the owners snapshots froze, with the number of stores sharing their extents. Their
    /// extents are never deallocated one by one; they are freed once no store shares them.
    pub frozen_owners: BTreeMap<u64, u64>,
    /// cladefs: the frozen owners whose extents each store shares, by store object id.
    pub shared_owners: BTreeMap<u64, Vec<u64>>,
    /// cladefs: one more than the highest sequence number of any extent allocated, of any cell.
    pub next_sequence: u64,
    /// cladefs: the extents that died before the compaction that wrote this, and that the device
    /// might hold, as it might not have their frees, which a mount repeats.
    pub dying: Vec<ExtentId>,
}

/// cladefs: the info holds the extents dying, as many as freeing files leaves between compactions,
/// which can take more than a record's usual limit: it has none, and is read whole.
impl Versioned for AllocatorInfoV66 {
    fn max_serialized_size() -> Option<u64> {
        None
    }
}

/// An extent for tests whose records need one, of cell 0, which no allocator mints.
#[cfg(test)]
pub(crate) const TEST_EXTENT: ExtentId = ExtentId::new(0, 100);

/// Computes the target maximum extent size based on the block size of the allocator.
///
/// cladefs: `ExtentMode::Cow` writes emit empty checksums (`Checksums::fletcher(Vec::new())`,
/// board 10535), so extent records no longer grow with extent length and are no longer capped at
/// 448 blocks by `DEFAULT_MAX_SERIALIZED_RECORD_SIZE`. Cap at the extent store's maximum extent
/// size (`storage_device::MAX_EXTENT`), aligned down to `block_size`.
pub fn max_extent_size_for_block_size(block_size: BlockSize) -> u64 {
    block_size.align_down(storage_device::MAX_EXTENT).max(block_size.get())
}

/// cladefs: what [`Allocator::make_room`] asks its host for past what is needed, at least: a grant
/// asked for each reservation would be a round trip to the host each (board 14982).
pub const GRANT_CHUNK: u64 = 64 << 20;

pub struct Allocator {
    filesystem: Weak<FxFilesystem>,
    block_size: BlockSize,
    /// The device's capacity. cladefs: it changes while mounted, as the extent store is resized
    /// ([`Allocator::set_device_size`]).
    device_size: AtomicU64,
    /// cladefs: what the device's host granted it to hold (doc-4's `F_GRANT`, board 14982), which
    /// reservations and allocations keep within, as within its capacity: `u64::MAX` of a device
    /// that grants nothing ([`Allocator::make_room`] raises it).
    granted: AtomicU64,
    /// cladefs: held while the host is asked for a grant: one ask at a time, so that one asked
    /// later, for less, never arrives after one asked for more ([`Allocator::make_room`]).
    granting: futures::lock::Mutex<()>,
    /// cladefs: incremented under `self.inner` whenever [`Allocator::set_cell`] resets the cell
    /// and grant, so an in-flight `make_room` from before a freeze/restore can never overwrite the
    /// reset grant (board 14982, hotbed review 253).
    grant_epoch: AtomicU64,
    /// The cell whose extents the allocator mints. cladefs: it changes as the filesystem thaws in
    /// a VM restored from a snapshot, whose store is a fork of its own ([`Allocator::set_cell`]).
    cell: AtomicU64,
    object_id: u64,
    max_extent_size_bytes: u64,
    tree: LSMTree<AllocatorKey, AllocatorValue>,
    inner: Mutex<Inner>,
    /// cladefs: the frees of the extents the last device flush let die, in progress
    /// (`did_flush_device`), and of those before them. Held while waiting for them, so that all
    /// who wait do.
    freeing: futures::lock::Mutex<Option<fasync::Task<Result<(), Error>>>>,
}

/// cladefs: the allocator's used bytes, divided (`Allocator::usage`): they are the sum of these.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Usage {
    /// The bytes each owner's extents alive take, whole: a store's for the objects in it (the
    /// root parent store's are the journal's and the root store's layers; the root store's, the
    /// other stores' and the allocator's layers), a volume's data owner's for its files' data,
    /// as far as the staging extent it has reached.
    pub held: BTreeMap<u64, u64>,
    /// The bytes the extents pending take, which no committed allocation owns yet.
    pub pending: u64,
    /// The bytes allocated for transactions not yet committed.
    pub uncommitted: u64,
    /// The bytes reserved, the object manager's metadata reservation among them.
    pub reserved: u64,
}

impl Usage {
    /// The used bytes.
    pub fn used(&self) -> u64 {
        self.held.values().sum::<u64>() + self.pending + self.uncommitted + self.reserved
    }
}

/// Tracks the different stages of byte allocations for an individual owner.
#[derive(Debug, Default, PartialEq)]
struct ByteTracking {
    /// This value is the up-to-date count of the number of allocated bytes per owner_object_id
    /// whereas the value in `Info::allocated_bytes` is the value as it was when we last flushed.
    /// This field should be regarded as *untrusted*; it can be invalid due to filesystem
    /// inconsistencies, and this is why it is `Saturating<u64>` rather than just `u64`.  Any
    /// computations that use this value should typically propagate `Saturating` so that it is clear
    /// the value is *untrusted*.
    allocated_bytes: Saturating<u64>,

    /// This value is the number of bytes allocated to uncommitted allocations.
    /// (Bytes allocated, but not yet persisted to disk)
    uncommitted_allocated_bytes: u64,

    /// This value is the number of bytes allocated to reservations.
    reserved_bytes: u64,
}

/// cladefs: counts of an extent's ranges, which don't overlap, by where they start: a range not in
/// it counts none.
#[derive(Debug, Default)]
pub(crate) struct RangeCounts(BTreeMap<u64, (u64, u64)>);

impl RangeCounts {
    /// The parts of `range`, in order, with their counts.
    pub(crate) fn counts(&self, range: Range<u64>) -> Vec<(Range<u64>, u64)> {
        let mut parts = Vec::new();
        let mut offset = range.start;
        for (start, end, count) in self.overlapping(&range) {
            let (start, end) = (start.max(range.start), end.min(range.end));
            if offset < start {
                parts.push((offset..start, 0));
            }
            parts.push((start..end, count));
            offset = end;
        }
        if offset < range.end {
            parts.push((offset..range.end, 0));
        }
        parts
    }

    /// Sets the count of `range`, wholly.
    pub(crate) fn set(&mut self, range: Range<u64>, count: u64) {
        for (start, end, old) in self.overlapping(&range) {
            self.0.remove(&start);
            if start < range.start {
                self.0.insert(start, (range.start, old));
            }
            if end > range.end {
                self.0.insert(range.end, (end, old));
            }
        }
        if count > 0 {
            self.0.insert(range.start, (range.end, count));
        }
    }

    /// Adds one to the count of each part of `range`.
    pub(crate) fn add(&mut self, range: Range<u64>) {
        for (part, count) in self.counts(range) {
            self.set(part, count + 1);
        }
    }

    /// The ranges counted, in order, with their counts.
    pub(crate) fn iter(&self) -> impl Iterator<Item = (Range<u64>, u64)> + '_ {
        self.0.iter().map(|(start, (end, count))| (*start..*end, *count))
    }

    /// The entries overlapping `range`, in order: the one before it may reach into it.
    fn overlapping(&self, range: &Range<u64>) -> Vec<(u64, u64, u64)> {
        let from =
            self.0.range(..=range.start).next_back().map_or(range.start, |(start, _)| *start);
        self.0
            .range(from..range.end)
            .filter(|(_, (end, _))| *end > range.start)
            .map(|(start, (end, count))| (*start, *end, *count))
            .collect()
    }
}

struct Inner {
    info: AllocatorInfo,
    /// cladefs: `info`'s next sequence number before replay, where orphans may start.
    next_sequence_opened: u64,
    /// cladefs: the sequence numbers the mount sought orphans among ([`orphan_windows`]).
    orphans_sought: Vec<std::ops::Range<u64>>,

    /// The allocator can only be opened if there have been no allocations and it has not already
    /// been opened or initialized.
    opened: bool,

    /// The per-owner counters for bytes at various stages of the data life-cycle. From initial
    /// reservation through until the bytes are unallocated.
    owner_bytes: BTreeMap<u64, ByteTracking>,

    /// This value is the number of bytes allocated to reservations but not tracked as part of a
    /// particular volume.
    unattributed_reserved_bytes: u64,

    /// cladefs: the extents, from their minting to the seal of their frees.
    extents: ExtentTable,

    /// cladefs: the ranges of shared extents that allocations which dropped took, with their owners,
    /// which the journal doesn't yet record (`record_reaches`, TASK-213).
    unrecorded_reaches: Vec<(ExtentRange, u64)>,
}

impl Inner {
    fn allocated_bytes(&self) -> Saturating<u64> {
        let mut total = Saturating(0);
        for (_, bytes) in &self.owner_bytes {
            total += bytes.allocated_bytes;
        }
        total
    }

    fn uncommitted_allocated_bytes(&self) -> u64 {
        self.owner_bytes.values().map(|x| &x.uncommitted_allocated_bytes).sum()
    }

    fn reserved_bytes(&self) -> u64 {
        self.owner_bytes.values().map(|x| &x.reserved_bytes).sum::<u64>()
            + self.unattributed_reserved_bytes
    }

    // Returns the amount that is not available to be allocated: the extents alive, whole, those
    // allocated for transactions that haven't committed yet, and those that died but which the
    // device hasn't been flushed for, so can't be freed yet.
    fn unavailable_bytes(&self) -> u64 {
        self.extents.alive_bytes() + self.uncommitted_allocated_bytes() + self.extents.dead_bytes()
    }

    // Returns the total number of bytes that are taken either from reservations, the extents alive,
    // whole, or uncommitted allocations.
    fn used_bytes(&self) -> u64 {
        self.extents.alive_bytes() + self.uncommitted_allocated_bytes() + self.reserved_bytes()
    }

    fn add_reservation(&mut self, owner_object_id: Option<u64>, amount: u64) {
        match owner_object_id {
            Some(owner) => self.owner_bytes.entry(owner).or_default().reserved_bytes += amount,
            None => self.unattributed_reserved_bytes += amount,
        };
    }

    fn remove_reservation(&mut self, owner_object_id: Option<u64>, amount: u64) {
        match owner_object_id {
            Some(owner) => {
                let owner_entry = self.owner_bytes.entry(owner).or_default();
                assert!(
                    owner_entry.reserved_bytes >= amount,
                    "{} >= {}",
                    owner_entry.reserved_bytes,
                    amount
                );
                owner_entry.reserved_bytes -= amount;
            }
            None => {
                assert!(
                    self.unattributed_reserved_bytes >= amount,
                    "{} >= {}",
                    self.unattributed_reserved_bytes,
                    amount
                );
                self.unattributed_reserved_bytes -= amount
            }
        };
    }

    /// cladefs: commits the allocation of `range` for `owner_object_id` as a transaction applied
    /// in `context` does, and returns its record (`ExtentTable::commit`).
    #[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
    fn commit(
        &mut self,
        range: &ExtentRange,
        owner_object_id: u64,
        context: &ApplyContext<'_, '_>,
    ) -> Result<Records, Error> {
        // Cell 0's extents are those no allocator mints; reject exhausted sequences before
        // mutating `self.extents` or `owner_bytes` (board 15305).
        let next_sequence = if range.extent.cell != 0 {
            Some(range.extent.sequence.checked_add(1).ok_or_else(|| {
                anyhow!(FxfsError::Inconsistent).context("allocator extent sequence overflow")
            })?)
        } else {
            None
        };
        let len = range.len();
        let next_owner_allocated = self
            .owner_bytes
            .get(&owner_object_id)
            .map_or(0u64, |b| b.allocated_bytes.0)
            .checked_add(len)
            .ok_or_else(|| {
                anyhow!(FxfsError::Inconsistent).context("allocator owner allocated_bytes overflow")
            })?;
        let records = self.extents.commit(range, owner_object_id, Applied::of(context))?;
        let bytes = self.owner_bytes.entry(owner_object_id).or_default();
        bytes.allocated_bytes = std::num::Saturating(next_owner_allocated);
        // Live, the bytes were counted as uncommitted, and held by the transaction's reservation if
        // it has one, since it allocated them (`allocate_in`).
        if let ApplyMode::Live(transaction) = context.mode {
            bytes.uncommitted_allocated_bytes =
                bytes.uncommitted_allocated_bytes.saturating_sub(len);
            if let Some(reservation) = transaction.allocator_reservation {
                reservation.commit(len);
            }
        }
        if let Some(next_sequence) = next_sequence {
            self.info.next_sequence = self.info.next_sequence.max(next_sequence);
        }
        Ok(records)
    }

    /// cladefs: changes how many times each part of `range` is referenced by `delta`, as a
    /// transaction applied in `context` does, and returns the records of it
    /// (`ExtentTable::recount`).
    fn recount(
        &mut self,
        range: &ExtentRange,
        delta: i64,
        context: &ApplyContext<'_, '_>,
    ) -> Result<Records, Error> {
        let Recount { records, owner_object_id, deallocated, died } =
            self.extents.recount(range, delta, Applied::of(context))?;
        if let Some(bytes) = self.owner_bytes.get_mut(&owner_object_id) {
            bytes.allocated_bytes -= deallocated;
        }
        // The device's room for an extent that dies comes back once it is freed, which the
        // transaction can count on, as allocations wait for that.
        if let Some(size) = died
            && let ApplyMode::Live(Transaction { allocator_reservation: Some(reservation), .. }) =
                context.mode
        {
            self.add_reservation(reservation.owner_object_id(), size);
            reservation.add(size);
        }
        Ok(records)
    }
}

impl Allocator {
    pub fn new(filesystem: Arc<FxFilesystem>, object_id: u64) -> Allocator {
        let block_size = filesystem.block_size();
        // We expect device size to be a multiple of block size. Throw away any tail.
        let device_size = block_size.align_down(filesystem.device().size());
        if device_size != filesystem.device().size() {
            warn!("Device size is not block aligned. Rounding down.");
        }
        let max_extent_size_bytes = max_extent_size_for_block_size(block_size)
            .min(block_size.align_down(filesystem.device().max_extent()))
            .max(block_size.get());
        Allocator {
            filesystem: Arc::downgrade(&filesystem),
            block_size,
            device_size: AtomicU64::new(device_size),
            granted: AtomicU64::new(if filesystem.device().grants() { 0 } else { u64::MAX }),
            granting: futures::lock::Mutex::new(()),
            grant_epoch: AtomicU64::new(0),
            cell: AtomicU64::new(filesystem.device().cell()),
            object_id,
            max_extent_size_bytes,
            tree: LSMTree::new(merge, None),
            inner: Mutex::new(Inner {
                info: AllocatorInfo::default(),
                next_sequence_opened: 0,
                orphans_sought: Vec::new(),
                opened: false,
                owner_bytes: BTreeMap::new(),
                unattributed_reserved_bytes: 0,
                extents: ExtentTable::default(),
                unrecorded_reaches: Vec::new(),
            }),
            freeing: futures::lock::Mutex::new(None),
        }
    }

    pub fn tree(&self) -> &LSMTree<AllocatorKey, AllocatorValue> {
        &self.tree
    }

    /// Returns an iterator that yields all allocations, filtering out tombstones and any
    /// owner_object_id that have been marked as deleted. cladefs: dead ranges of extents still alive
    /// (count 0) are yielded too.
    pub async fn filter<'a>(
        &self,
        iter: impl LayerIterator<AllocatorKey, AllocatorValue> + 'a,
    ) -> Result<impl LayerIterator<AllocatorKey, AllocatorValue> + 'a, Error> {
        let marked_for_deletion = self.inner.lock().info.marked_for_deletion.clone();
        let iter =
            filter_marked_for_deletion(filter_tombstones(iter).await?, marked_for_deletion).await?;
        Ok(iter)
    }

    /// Creates a new (empty) allocator.
    pub async fn create(&self, transaction: &mut Transaction<'_>) -> Result<(), Error> {
        // Mark the allocator as opened before creating the file because creating a new
        // transaction requires a reservation.
        assert_eq!(std::mem::replace(&mut self.inner.lock().opened, true), false);

        let filesystem = self.filesystem.upgrade().unwrap();
        // Minting starts past any extent of the cell the device holds already, and past its
        // floor.
        let device = filesystem.device();
        let next_sequence = device.next_sequence().await?.max(device.sequence_floor().await?);
        self.inner.lock().extents.mint_from(next_sequence);
        let root_store = filesystem.root_store();
        ObjectStore::create_object_with_id(
            &root_store,
            transaction,
            self.object_id(),
            HandleOptions::default(),
        )?;
        root_store.update_last_object_id(self.object_id());
        Ok(())
    }

    // Opens the allocator.  This is not thread-safe; this should be called prior to
    // replaying the allocator's mutations.
    pub async fn open(self: &Arc<Self>) -> Result<(), Error> {
        let filesystem = self.filesystem.upgrade().unwrap();
        let root_store = filesystem.root_store();

        let handle =
            ObjectStore::open_object(&root_store, self.object_id, HandleOptions::default())
                .await
                .context("Failed to open allocator object")?;

        // Bound AllocatorInfo reads before allocating so a crafted sparse allocator object
        // (up to MAX_FILE_SIZE) cannot OOM-abort mount (board 15285).
        const MAX_ALLOCATOR_INFO_SERIALIZED_SIZE: usize = 4 * 1024 * 1024;
        if handle.get_size() > 0 {
            ensure!(
                handle.get_size() <= MAX_ALLOCATOR_INFO_SERIALIZED_SIZE as u64,
                anyhow!(FxfsError::Inconsistent).context(format!(
                    "AllocatorInfo size {} exceeds limit {MAX_ALLOCATOR_INFO_SERIALIZED_SIZE}",
                    handle.get_size()
                ))
            );
            let serialized_info = handle
                .contents(MAX_ALLOCATOR_INFO_SERIALIZED_SIZE)
                .await
                .context("Failed to read AllocatorInfo")?;
            let mut cursor = std::io::Cursor::new(serialized_info);
            let (info, version) = AllocatorInfo::deserialize_with_version(&mut cursor)
                .context("Failed to deserialize AllocatorInfo")?;
            // cladefs: refuse AllocatorInfo outside EARLIEST_SUPPORTED_VERSION..=LATEST_VERSION
            // (doc-28, board 10050).
            ensure!(
                (EARLIEST_SUPPORTED_VERSION..=LATEST_VERSION).contains(&version),
                anyhow!(FxfsError::InvalidVersion)
                    .context(format!("Unsupported AllocatorInfo version: {version:?}"))
            );
            // cladefs: per-volume snapshots are retired (board 11695); v66 fields stay on-disk for
            // passive compatibility, but non-empty snapshot maps are refused cleanly.
            ensure!(
                info.frozen_owners.is_empty()
                    && info.shared_owners.is_empty()
                    && info.data_owners.is_empty(),
                anyhow!(FxfsError::NotSupported)
                    .context("volume snapshot allocator metadata is not supported")
            );

            let (layers, total_size) = open_layers(&root_store, info.layers.iter().cloned())
                .await
                .context("Failed to open allocator layer file")?;

            {
                let mut inner = self.inner.lock();

                // cladefs: the bytes allocated are checked against the device once replay is done
                // (`on_replay_complete`), not here: the device may have shrunk below those the last
                // compaction recorded, as the deallocations replay finds made room for the shrink.
                for (&owner_object_id, &bytes) in &info.allocated_bytes {
                    inner.owner_bytes.entry(owner_object_id).or_default().allocated_bytes =
                        Saturating(bytes);
                }

                inner.next_sequence_opened = info.next_sequence;
                inner.info = info;
            }

            self.tree.append_open_layers(layers);
            self.filesystem.upgrade().unwrap().object_manager().update_reservation(
                self.object_id,
                tree::reservation_amount_from_layer_size(total_size),
            );

            self.load_extents().await.context("Failed to load extents")?;
        }

        Ok(())
    }

    /// cladefs: finds the extents the tree holds, before replay: those alive, and those of owners
    /// marked for deletion, which are dead.
    async fn load_extents(&self) -> Result<(), Error> {
        let mut loading = Loading::default();
        let layer_set = self.tree.layer_set();
        let mut merger = layer_set.merger();
        let mut iter = filter_tombstones(merger.query(Query::FullScan).await?).await?;
        while let Some(ItemRef { key, value, .. }) = iter.get() {
            let AllocatorValue::Abs { count, owner_object_id } = *value else {
                unreachable!("filtered out");
            };
            loading.add(key, count, owner_object_id)?;
            iter.advance().await?;
        }
        let mut inner = self.inner.lock();
        let Inner { info, extents, .. } = &mut *inner;
        // The extents dying when the tree was last compacted, which it doesn't hold, are freed again.
        let records =
            extents.load(loading, std::mem::take(&mut info.dying), &info.marked_for_deletion)?;
        self.record(records);
        Ok(())
    }

    /// cladefs: mints a single extent in the current cell for system metadata (a super-block)
    /// without touching `AllocatorInfo::next_sequence` (which is the committed allocator-tree
    /// watermark; `Root::super_block` carries the committed super-block sequence on mount)
    /// (board 6926).
    pub fn mint_system_extent(&self) -> ExtentId {
        let device = self.filesystem.upgrade().unwrap().device();
        let cell = self.cell();
        let mut inner = self.inner.lock();
        inner.extents.mint_system(cell, &*device)
    }

    /// cladefs: reserves `blocks` contiguous sequence numbers in the current cell for a
    /// position-derived journal span without touching `AllocatorInfo::next_sequence` (`Root` and
    /// `JournalRecord::JournalSpan` carry committed span sequences on mount) (board 6923).
    /// Returns `(cell, base_sequence)`.
    pub fn mint_journal_span(&self, blocks: u64) -> Result<(u64, u64), Error> {
        let cell = self.cell();
        let mut inner = self.inner.lock();
        let base = inner.extents.mint_span(blocks).ok_or_else(|| {
            anyhow!(FxfsError::Inconsistent).context("journal span sequence overflow")
        })?;
        Ok((cell, base))
    }

    /// cladefs: ensures minting is past the device's current `next_sequence` and `sequence_floor`,
    /// used when thawing onto a new cell (snapshot restore).
    pub async fn advance_sequence_floor(&self) -> Result<(), Error> {
        let device = self.filesystem.upgrade().unwrap().device();
        let floor = device.next_sequence().await?.max(device.sequence_floor().await?);
        let mut inner = self.inner.lock();
        inner.extents.mint_from(floor);
        Ok(())
    }

    /// cladefs: `discarded`, the extents named by what replay read of the journal but discarded,
    /// which a replay after may read again, settles when what the mount found dead may be freed
    /// (`extent_table::ExtentTable::settle_replay`). `live_system` protects the live super-block
    /// and live journal block extents from orphan sweeping; `retired_system` (retired super-blocks
    /// and superseded journal blocks) and `unused_tail` (unreplayed tail blocks of the last span,
    /// filtered to `< device_next_sequence`) are freed and sealed before writing past the floor
    /// (boards 6923, 6926).
    pub async fn on_replay_complete(
        self: &Arc<Self>,
        discarded: &HashSet<ExtentId>,
        live_system: &HashSet<ExtentId>,
        retired_system: &[ExtentId],
        unused_tail: &[ExtentId],
        min_next_sequence: u64,
    ) -> Result<(), Error> {
        let filesystem = self.filesystem.upgrade().unwrap();
        // Minting resumes past every extent of the cell the device holds, including those a
        // crash left, whose transactions were lost: orphans, which die. Those what replay discarded
        // names are freed with the flush the mount makes (`Journal::flush_for_frees`), once the
        // journal records the discard, and the flush (see `Journal::flush_device`): replay
        // verifies the checksums of writes to them otherwise. The rest are freed now, and their
        // frees sealed, before the mount writes past its floor (below).
        // cladefs: and past the device's floor, another writer's range's start, which no extent the
        // device holds need reach: orphans are looked for below what it holds only.
        let device_next_sequence = filesystem.device().next_sequence().await?;
        let floor = filesystem.device().sequence_floor().await?;
        let orphans = {
            let mut inner = self.inner.lock();
            // Check allocated_bytes fits within the device. cladefs: as replay leaves them, which a
            // shrink holds to (`set_device_size`), and not as the last compaction recorded them.
            ensure!(
                inner.allocated_bytes().0 <= self.device_size(),
                anyhow!(FxfsError::Inconsistent).context(format!(
                    "Allocated bytes exceeds device size: {:?}",
                    inner
                        .owner_bytes
                        .iter()
                        .map(|(owner_object_id, bytes)| (*owner_object_id, bytes.allocated_bytes.0))
                        .collect::<BTreeMap<_, _>>()
                ))
            );
            let cell = self.cell();
            let next_sequence = inner.info.next_sequence.max(min_next_sequence);
            inner.info.next_sequence = next_sequence;
            inner.extents.mint_from(next_sequence.max(device_next_sequence).max(floor));
            // Sequence numbers are the store's, and far apart: the search is of those since the
            // last compaction, or since the oldest extent alive if it is older, as a filesystem's
            // first extent may be millions past nothing, and of few of those at most.
            let lowest_system = live_system
                .iter()
                .filter(|extent| extent.cell == cell)
                .map(|extent| extent.sequence)
                .min();
            let lowest = match (inner.extents.lowest_sequence(cell), lowest_system) {
                (Some(a), Some(b)) => a.min(b),
                (Some(a), None) => a,
                (None, Some(b)) => b,
                (None, None) => next_sequence,
            };
            let start = inner.next_sequence_opened.max(lowest).min(next_sequence);
            inner.extents.settle_replay(discarded);
            let mut orphans = 0;
            inner.orphans_sought = orphan_windows(start, device_next_sequence);
            for sought in inner.orphans_sought.clone() {
                orphans += inner.extents.kill_orphans(cell, sought, discarded, live_system);
            }
            let retired =
                retired_system.iter().copied().filter(|extent| extent.cell == cell).chain(
                    unused_tail.iter().copied().filter(|extent| {
                        extent.cell == cell && extent.sequence < device_next_sequence
                    }),
                );
            orphans += inner.extents.kill_system_extents(retired, live_system);
            if orphans > 0 {
                info!(count = orphans; "Extents a crash left will be freed");
            }
            assert_eq!(std::mem::replace(&mut inner.opened, true), false);
            orphans
        };
        // What the mount found dead is freed now, unless what replay discarded names it, however it
        // died, when it waits for the journal to record the discard, and the mount's flush frees it
        // (`Journal::flush_for_frees`): the rest at once, as a full device's mount needs its room
        // to renew the journal's tail first.
        if !filesystem.options().read_only {
            self.free_dead(&*filesystem.device(), 0, false)
                .await
                .context("Failed to free dead extents")?;
            // cladefs: the orphans' frees sealed before the mount writes anything, which it does past
            // its floor, another writer's range, as a lease may move at any mount: orphans are
            // sought below the device's next alone, so that a mount cut short after writing there
            // left those it had found, of the range before, unfreed and never sought again, in room
            // no one counts (TASK-149.41). Sealed, a compaction doesn't record them dying either
            // (TASK-149.3).
            if orphans > 0 {
                self.will_flush_device();
                filesystem.device().flush().await.context("sealing the orphans' frees")?;
                self.sealed();
            }
        }
        Ok(())
    }

    /// Returns all objects that exist in the parent store that pertain to this allocator.
    pub fn parent_objects(&self) -> Vec<u64> {
        // The allocator tree needs to store a file for each of the layers in the tree, so we return
        // those, since nothing else references them.
        self.inner.lock().info.layers.clone()
    }

    /// Returns owner bytes debug information.
    pub fn owner_bytes_debug(&self) -> String {
        format!("{:?}", self.inner.lock().owner_bytes)
    }

    /// Physical bytes currently held (or buffered) by system extents (super-block + unfreed
    /// journal blocks) outside `ExtentTable`. Leaf lock only; call before locking `self.inner`.
    fn system_bytes(&self) -> u64 {
        self.filesystem.upgrade().map_or(0, |fs| fs.journal().system_bytes())
    }

    /// Whether allocating `len` bytes needs the device flushed first, so that dead extents can be
    /// freed to make room. Includes physical system bytes plus headroom for upcoming journal and
    /// super-block writes.
    fn needs_sync(&self, len: u64) -> bool {
        let system_bytes =
            self.filesystem.upgrade().map_or(0, |fs| fs.journal().sync_headroom_bytes());
        let inner = self.inner.lock();
        inner.extents.dead_bytes() > 0
            && inner.unavailable_bytes().saturating_add(system_bytes).saturating_add(len)
                > self.budget()
    }

    fn is_system_store(&self, owner_object_id: u64) -> bool {
        let fs = self.filesystem.upgrade().unwrap();
        owner_object_id == fs.object_manager().root_store_object_id()
            || owner_object_id == fs.object_manager().root_parent_store_object_id()
    }

    /// Updates the accounting to track that a byte reservation has been moved out of an owner to
    /// the unattributed pool.
    pub fn disown_reservation(&self, old_owner_object_id: Option<u64>, amount: u64) {
        if old_owner_object_id.is_none() || amount == 0 {
            return;
        }
        // These 2 mutations should behave as though they're a single atomic mutation.
        let mut inner = self.inner.lock();
        inner.remove_reservation(old_owner_object_id, amount);
        inner.add_reservation(None, amount);
    }
}

impl Drop for Allocator {
    fn drop(&mut self) {
        let inner = self.inner.lock();
        // Uncommitted and reserved should be released back using RAII, so they should be zero.
        assert_eq!(inner.uncommitted_allocated_bytes(), 0);
        assert_eq!(inner.reserved_bytes(), 0);
    }
}

impl Allocator {
    /// Returns the object ID for the allocator.
    pub fn object_id(&self) -> u64 {
        self.object_id
    }

    /// Returns information about the allocator such as the layer files storing persisted
    /// allocations.
    pub fn info(&self) -> AllocatorInfo {
        self.inner.lock().info.clone()
    }

    fn reservation_description(&self, reservation: &Reservation) -> String {
        let metadata_info = self.filesystem.upgrade().and_then(|fs| {
            let om = fs.object_manager();
            if om.is_metadata_reservation(reservation) {
                Some((om.borrowed_metadata_space(), om.max_store_reservation()))
            } else {
                None
            }
        });
        match metadata_info {
            Some((borrowed, max_store_reservation)) => {
                format!(
                    "reservation with {} bytes available (borrowed metadata space: {}, max store \
                    reservation: {})",
                    reservation.amount(),
                    borrowed,
                    max_store_reservation
                )
            }
            None => {
                format!("reservation with {} bytes available", reservation.amount())
            }
        }
    }

    /// Tries to allocate enough space for |object_range| in the specified object and returns the
    /// extent allocated, a new one, whose range is from 0.
    /// The allocated range may be short (e.g. due to the reservation), in which case the caller can
    /// simply call allocate again until they have enough blocks.
    ///
    /// We also store the object store ID of the store that the allocation should be assigned to so
    /// that we have a means to delete stores without walking their objects.
    pub async fn allocate(
        self: &Arc<Self>,
        transaction: &mut Transaction<'_>,
        owner_object_id: u64,
        len: u64,
    ) -> Result<ExtentRange, Error> {
        self.allocate_in(transaction, owner_object_id, len, false).await
    }

    /// cladefs: as `allocate`, but of at most STAGED_MAX bytes, which share the staging extent with
    /// other allocations (see "Shared extents"): open until the device's next barrier, so that
    /// they can be written until then.
    pub async fn allocate_shared(
        self: &Arc<Self>,
        transaction: &mut Transaction<'_>,
        owner_object_id: u64,
        len: u64,
    ) -> Result<ExtentRange, Error> {
        self.allocate_in(transaction, owner_object_id, len.min(STAGED_MAX), true).await
    }

    /// cladefs: the bytes the allocator counts `extent` taking, alive or pending, which the device
    /// mustn't hold more of: for the staging extent, while it is open, as far as it may yet reach.
    pub fn extent_counted(&self, extent: ExtentId) -> u64 {
        let device = self.filesystem.upgrade().unwrap().device();
        self.inner.lock().extents.counted(extent, &*device)
    }

    /// cladefs: how far `extent` reaches, as allocated, or for the staging extent, while it is open,
    /// may yet be.
    pub fn extent_size(&self, extent: ExtentId) -> Option<u64> {
        let device = self.filesystem.upgrade().unwrap().device();
        self.inner.lock().extents.extent_size(extent, &*device)
    }

    async fn allocate_in(
        self: &Arc<Self>,
        transaction: &mut Transaction<'_>,
        owner_object_id: u64,
        mut len: u64,
        shared: bool,
    ) -> Result<ExtentRange, Error> {
        assert!(self.block_size.is_aligned(len));
        len = std::cmp::min(len, self.max_extent_size_bytes);
        debug_assert_ne!(owner_object_id, INVALID_OBJECT_ID);

        let requested_len = len;
        // Make sure we have space reserved before we try and find the space.
        let reservation = if let Some(reservation) = transaction.allocator_reservation {
            match reservation.owner_object_id {
                // If there is no owner, this must be a system store that we're allocating for.
                None => assert!(self.is_system_store(owner_object_id)),
                // If it has an owner, it should not be different than the allocating owner.
                Some(res_owner_object_id) => assert_eq!(owner_object_id, res_owner_object_id),
            };
            // Reservation limits aren't necessarily a multiple of the block size.
            let r = reservation
                .reserve_with(|limit| std::cmp::min(len, self.block_size.align_down(limit)));
            len = r.amount();
            Left(r)
        } else {
            // cladefs: reserve atomically against the host grant so concurrent writers or
            // `give_back` cannot consume newly granted room between `make_room` and reservation;
            // if the full `len` cannot be granted, fall back to a partial block-aligned extent
            // (board 14982, hotbed review 253).
            let try_reserve = |min_len: u64| {
                let system_bytes = self.system_bytes();
                let mut inner = self.inner.lock();
                assert!(inner.opened);
                let device_used = inner.used_bytes() + system_bytes;
                let limit = self.budget().saturating_sub(device_used);
                let got = self.block_size.align_down(std::cmp::min(len, limit));
                if got < min_len {
                    return None;
                }
                let owner_entry = inner.owner_bytes.entry(owner_object_id).or_default();
                owner_entry.reserved_bytes += got;
                Some((
                    got,
                    Right(ReservationImpl::<_, Self>::new(&**self, Some(owner_object_id), got)),
                ))
            };
            let reserved = match self.with_grant(len, || try_reserve(len)).await? {
                Some(got) => Some(got),
                None if len > self.block_size.get() => {
                    self.with_grant(self.block_size.get(), || try_reserve(self.block_size.get()))
                        .await?
                }
                None => None,
            };
            match reserved {
                Some((got, r)) => {
                    len = got;
                    r
                }
                None => {
                    len = 0;
                    Right(ReservationImpl::<_, Self>::new(&**self, Some(owner_object_id), 0))
                }
            }
        };

        if len == 0 {
            if let Some(reservation) = transaction.allocator_reservation {
                bail!(anyhow!(FxfsError::NoSpace).context(format!(
                    "Failed to allocate {} bytes for owner {} from {}",
                    requested_len,
                    owner_object_id,
                    self.reservation_description(reservation),
                )));
            } else {
                let system_bytes = self.system_bytes();
                let inner = self.inner.lock();
                bail!(anyhow!(FxfsError::NoSpace).context(format!(
                    "Failed to allocate {} bytes for owner {} (device_used: {}, budget: {}, \
                     device_size: {})",
                    requested_len,
                    owner_object_id,
                    inner.used_bytes() + system_bytes,
                    self.budget(),
                    self.device_size()
                )));
            }
        }

        // If dead extents take the room the allocation needs, sync and flush the device, so that
        // they are freed.
        //
        // We can't hold the allocator's lock whilst we sync here because apply_mutation takes it,
        // when journal locks are held, and sync takes those same locks. Sync holds its own lock to
        // guard against multiple syncs occurring at the same time, and we can supply a precondition
        // that is evaluated under that lock to ensure we don't sync twice if we don't need to.
        // cladefs: check `needs_sync` and mint/account `uncommitted_allocated_bytes` under the
        // same `self.inner` lock so concurrent allocations with dead extents cannot both pass
        // `needs_sync` and push host usage past `budget()` (board 14982, hotbed review 253).
        let reservation_owner =
            reservation.as_ref().either(|l| l.owner_object_id(), |r| r.owner_object_id());
        let device = self.filesystem.upgrade().unwrap().device();
        let mut syncs = 0;
        let result = loop {
            let sync_needed = {
                let system_bytes =
                    self.filesystem.upgrade().map_or(0, |fs| fs.journal().sync_headroom_bytes());
                let mut inner = self.inner.lock();
                if inner.extents.dead_bytes() > 0
                    && inner.unavailable_bytes().saturating_add(system_bytes).saturating_add(len)
                        > self.budget()
                {
                    true
                } else {
                    let result = if shared {
                        let (range, records) =
                            inner.extents.stage(self.cell(), owner_object_id, len, &*device);
                        self.record(records);
                        range
                    } else {
                        ExtentRange::new(inner.extents.mint(self.cell(), &*device), 0..len)
                    };
                    let owner_entry = inner.owner_bytes.entry(owner_object_id).or_default();
                    owner_entry.uncommitted_allocated_bytes += len;
                    // If the reservation has an owner, ensure they are the same.
                    assert_eq!(owner_object_id, reservation_owner.unwrap_or(owner_object_id));
                    inner.remove_reservation(reservation_owner, len);
                    break result;
                }
            };
            if sync_needed {
                // Cap number of sync attempts before giving up on finding free space.
                ensure!(
                    syncs < 10,
                    anyhow!(FxfsError::NoSpace)
                        .context("Sync failed to yield sufficient free space.")
                );
                syncs += 1;
                // cladefs: box rare `sync` in a non-inlined frame so `allocate_in` stays small on
                // 16 KiB guest kernel stacks (TASK-26.9).
                let fs = self.filesystem.upgrade().unwrap();
                crate::boxed_pin(|| {
                    fs.sync(SyncOptions {
                        flush_device: true,
                        precondition: Some(Box::new(|| self.needs_sync(len))),
                        // cladefs: the journal's own transaction's, as a commit makes room (TASK-233).
                        holding_commits: transaction.holding_commits,
                        ..Default::default()
                    })
                })
                .await?;
            }
        };

        reservation.either(
            // Left means we got an outside reservation.
            |l| l.forget_some(len),
            |r| r.forget_some(len),
        );

        debug!(device_range:? = result; "allocate");
        let mutation =
            AllocatorMutation::Allocate { device_range: result.clone(), owner_object_id };
        assert!(transaction.add(self.object_id(), Mutation::Allocator(mutation)).is_none());

        Ok(result)
    }

    /// cladefs: whether dropped shared-extent allocations have unrecorded reaches that must be
    /// journaled before a barrier seals them (TASK-213, board 6011).
    pub fn has_unrecorded_reaches(&self) -> bool {
        !self.inner.lock().unrecorded_reaches.is_empty()
    }

    /// cladefs: records the ranges of shared extents alive that allocations which dropped took
    /// (`AllocatorMutation::Reach`), in transactions of their own: before a sync, whose barrier
    /// seals what was written there with nothing in the journal to say how far the extent reaches.
    /// A mount counted such an extent only as far as its allocations that committed, short of what
    /// the device holds (TASK-213). A transaction that drops gives its ranges back to record.
    pub async fn record_reaches(&self) -> Result<(), Error> {
        self.record_reaches_inner(ReachCommitMode::Normal).await
    }

    /// cladefs: as [`Self::record_reaches`], when the caller already holds `commit_mutex` (such as
    /// `SyncOptions::holding_commits` during `Journal::make_room` or guest `FIFREEZE`; board
    /// 11651, TASK-233), committing directly under `writer_mutex` without re-acquiring
    /// `commit_mutex`.
    pub(crate) async fn record_reaches_holding_commits(&self) -> Result<(), Error> {
        self.record_reaches_inner(ReachCommitMode::HoldingCommits).await
    }

    /// cladefs: whether the owning filesystem has begun `close()` (board 11651).
    pub(crate) fn filesystem_closed(&self) -> bool {
        self.filesystem.upgrade().is_none_or(|fs| fs.is_closed())
    }

    /// cladefs: as [`Self::record_reaches`], called from `Journal::flush` (`flush_task`) before a
    /// barrier: acquires `commit_mutex` non-blockingly unless `fsck` holds it so a `holding_commits`
    /// sync waiting on `flush_task` can never deadlock (board 7617, board 11651).
    pub(crate) async fn record_reaches_for_flush(&self) -> Result<(), Error> {
        self.record_reaches_inner(ReachCommitMode::ForFlush).await
    }

    async fn record_reaches_inner(&self, mode: ReachCommitMode) -> Result<(), Error> {
        /// Reaches a transaction records at most: a few bytes of the journal each.
        const REACHES_A_TRANSACTION: usize = 256;
        let filesystem = self.filesystem.upgrade().unwrap();
        loop {
            let reaches: Vec<_> = {
                let mut inner = self.inner.lock();
                let Inner { unrecorded_reaches, extents, .. } = &mut *inner;
                unrecorded_reaches.retain(|(range, _)| extents.is_alive(range.extent));
                let at_most = unrecorded_reaches.len().min(REACHES_A_TRANSACTION);
                unrecorded_reaches.drain(..at_most).collect()
            };
            if reaches.is_empty() {
                return Ok(());
            }
            let options = Options {
                skip_journal_checks: true,
                borrow_metadata_space: true,
                ..Default::default()
            };
            let mut transaction =
                match filesystem.root_store().new_transaction(lock_keys![], options).await {
                    Ok(transaction) => transaction,
                    Err(error) => {
                        self.inner.lock().unrecorded_reaches.extend(reaches);
                        return Err(error.context("recording what dropped allocations took"));
                    }
                };
            for (device_range, owner_object_id) in reaches {
                let reach = AllocatorMutation::Reach { device_range, owner_object_id };
                transaction.add(self.object_id(), Mutation::Allocator(reach));
            }
            match mode {
                ReachCommitMode::Normal => {
                    transaction
                        .commit()
                        .await
                        .context("recording what dropped allocations took")?;
                }
                ReachCommitMode::HoldingCommits => {
                    transaction.holding_commits = true;
                    filesystem
                        .hooks()
                        .on_pre_commit(&transaction)
                        .context("recording what dropped allocations took")?;
                    filesystem
                        .journal()
                        .commit_holding_commits(&mut transaction)
                        .context("recording what dropped allocations took")?;
                }
                ReachCommitMode::ForFlush => {
                    transaction.holding_commits = true;
                    filesystem
                        .hooks()
                        .on_pre_commit(&transaction)
                        .context("recording what dropped allocations took")?;
                    let _fsck_guard = filesystem.lock_fsck_for_reaches().await;
                    filesystem
                        .journal()
                        .commit_holding_commits(&mut transaction)
                        .context("recording what dropped allocations took")?;
                }
            }
        }
    }

    /// Deallocates the given range for the specified object. Its extent dies once the last of it is
    /// deallocated.
    pub async fn deallocate(
        &self,
        transaction: &mut Transaction<'_>,
        owner_object_id: u64,
        dealloc_range: ExtentRange,
    ) -> Result<u64, Error> {
        debug!(device_range:? = dealloc_range; "deallocate");
        ensure!(dealloc_range.range.is_valid(), FxfsError::InvalidArgs);
        // cladefs: the parts referenced more than once lose a reference (see "References").
        let deallocated = dealloc_range.len();
        let mutation =
            AllocatorMutation::Deallocate { device_range: dealloc_range.clone(), owner_object_id };
        // A range a file's extents reference twice (a reflink within it) may be deallocated
        // twice in a transaction, which holds the mutation once: the second is a reference
        // fewer.
        if transaction.add(self.object_id(), Mutation::Allocator(mutation)).is_some() {
            transaction.add_reference(self.object_id(), dealloc_range, owner_object_id, -1);
        }
        Ok(deallocated)
    }

    /// cladefs: whether `range` is shared, and must not be overwritten in place: some of it is
    /// referenced more than once (see "References").
    pub async fn is_shared(&self, range: ExtentRange) -> Result<bool, Error> {
        Ok(self.inner.lock().extents.is_referenced_more_than_once(&range))
    }

    /// cladefs: references `range`, which `owner_object_id`'s store has allocated, once more: for
    /// another extent of a file to share it (a reflink, `DataObjectHandle::txn_clone_range`).
    pub fn reference(
        &self,
        transaction: &mut Transaction<'_>,
        owner_object_id: u64,
        range: ExtentRange,
    ) {
        transaction.add_reference(self.object_id(), range, owner_object_id, 1);
    }

    /// cladefs: the sequence numbers of this allocator's cell the mount sought orphans among, for
    /// tests that look for extents no one knows (TASK-149.41).
    pub fn orphans_sought(&self) -> Vec<std::ops::Range<u64>> {
        self.inner.lock().orphans_sought.clone()
    }

    /// cladefs: the extents alive, with their owners and the bytes of them allocated, for fsck.
    pub fn extents(&self) -> HashMap<ExtentId, (u64, u64)> {
        let inner = self.inner.lock();
        inner
            .extents
            .alive()
            .map(|(extent, owner, allocated)| (extent, (owner, allocated)))
            .collect()
    }

    /// cladefs: the extents that died and are not yet freed.
    pub fn dead_extents(&self) -> Vec<ExtentId> {
        self.inner.lock().extents.dead().collect()
    }

    /// Marks allocations associated with a given |owner_object_id| for deletion.
    ///
    /// This is used as part of deleting volumes (ObjectStore) without walking their objects.
    ///
    /// MarkForDeletion mutations eventually manipulates allocator metadata (AllocatorInfo) instead
    /// of the mutable layer but we must be careful not to do this too early and risk premature
    /// freeing of extents.
    ///
    /// Replay is not guaranteed until the *device* gets flushed, so we cannot free the deleted
    /// extents until we've flushed the device.
    ///
    /// TODO(b/316827348): Consider removing the use of mark_for_deletion in AllocatorInfo and
    /// just compacting?
    ///
    /// After an allocator.flush() (i.e. a major compaction), we know that there is no data left
    /// in the layer files for this owner_object_id and we are able to clear `marked_for_deletion`.
    /// cladefs: the first after the owner's extents are freed, which merges all the layers (see
    /// "Compactions").
    pub fn mark_for_deletion(&self, transaction: &mut Transaction<'_>, owner_object_id: u64) {
        // Note that because the actual time of deletion (the next major compaction) is undefined,
        // |owner_object_id| should not be reused after this call.
        transaction.add(
            self.object_id(),
            Mutation::Allocator(AllocatorMutation::MarkForDeletion(owner_object_id)),
        );
    }

    /// cladefs: whether freeing the extents that died before `log_file_offset` needs a record of
    /// the device's flush to it (see `extent_table::FreeAfter::RecordedFlush`).
    pub fn needs_recorded_flush(&self, log_file_offset: u64) -> bool {
        self.inner.lock().extents.needs_recorded_flush(log_file_offset)
    }

    /// Called when the device has been flush and indicates what the journal log offset was when
    /// that happened, and whether the journal records that. The extents that died before then are
    /// freed.
    ///
    /// cladefs: freed in the background, as `freed` waits for: each free is a round trip to the
    /// device, which a sync need not wait for (`SyncOptions::background_frees`).
    pub async fn did_flush_device(self: &Arc<Self>, flush_log_offset: u64, recorded: bool) {
        self.sealed();
        let device = self.filesystem.upgrade().unwrap().device();
        let this = self.clone();
        let mut freeing = self.freeing.lock().await;
        let before = freeing.take();
        *freeing = Some(fasync::Task::spawn(async move {
            let before = match before {
                Some(before) => before.await,
                None => Ok(()),
            };
            let freed = this.free_dead(&*device, flush_log_offset, recorded).await;
            if freed.is_ok() {
                this.give_back(&*device).await;
            }
            before.and(freed)
        }));
    }

    /// cladefs: waits for the frees of the extents that the device flushes so far let die
    /// (`did_flush_device`).
    pub async fn freed(&self) -> Result<(), Error> {
        let mut freeing = self.freeing.lock().await;
        match freeing.as_mut() {
            Some(task) => {
                let freed = task.await;
                *freeing = None;
                freed
            }
            None => Ok(()),
        }
    }

    /// cladefs: called as the device begins a flush, which seals the frees issued before it.
    pub fn will_flush_device(&self) {
        self.inner.lock().extents.seal_begins();
    }

    /// cladefs: called as the device ends a flush, of which `did_flush_device` frees nothing.
    pub fn sealed(&self) {
        self.inner.lock().extents.sealed();
    }

    /// Frees the dead extents that a flush of the journal to `log_file_offset`, recorded if
    /// `recorded`, allows. cladefs: the table keeps them dying while the device frees them, so that
    /// a compaction meanwhile records them for a mount to free again (`Flusher::start`). One call
    /// at a time: the mount's, and then each device flush's, after the last's (`did_flush_device`).
    async fn free_dead(
        &self,
        device: &dyn storage_device::Device,
        log_file_offset: u64,
        recorded: bool,
    ) -> Result<(), Error> {
        let extents = self.inner.lock().extents.start_freeing(log_file_offset, recorded);
        if extents.is_empty() {
            return Ok(());
        }
        // cladefs: an extent the device holds open was written, or mapped writably, since the last
        // seal: something uses it, which its free takes from under it (TASK-121).
        for (extent, dead) in self.inner.lock().extents.freeing_described() {
            if device.is_open(extent) {
                error!(extent:?, dead:%; "Freeing an extent open on the device");
            }
        }
        let results = device.free_extents(&extents).await;
        self.inner.lock().extents.finish_freeing(results)
    }

    /// Returns a reservation that can be used later, or None if there is insufficient space. The
    /// |owner_object_id| indicates which object in the root object store the reservation is for.
    pub fn reserve(
        self: Arc<Self>,
        owner_object_id: Option<u64>,
        amount: u64,
    ) -> Option<Reservation> {
        {
            let system_bytes = self.system_bytes();
            let mut inner = self.inner.lock();

            let device_free = self.budget().saturating_sub(inner.used_bytes() + system_bytes);
            if device_free < amount {
                return None;
            }
            inner.add_reservation(owner_object_id, amount);
        }
        Some(Reservation::new(self, owner_object_id, amount))
    }

    /// Like reserve, but takes a callback is passed the |limit| and should return the amount,
    /// which can be zero.
    pub fn reserve_with(
        self: Arc<Self>,
        owner_object_id: Option<u64>,
        amount: impl FnOnce(u64) -> u64,
    ) -> Reservation {
        let amount = {
            let system_bytes = self.system_bytes();
            let mut inner = self.inner.lock();

            let device_free = self.budget().saturating_sub(inner.used_bytes() + system_bytes);
            let amount = amount(device_free);

            inner.add_reservation(owner_object_id, amount);

            amount
        };

        Reservation::new(self, owner_object_id, amount)
    }

    /// cladefs: whether extents wait to be freed: those a crash orphaned among them, of a size no one
    /// knows, which `dead_bytes` doesn't count.
    pub fn has_dead_extents(&self) -> bool {
        self.inner.lock().extents.dead().len() > 0
    }

    /// Returns the total number of allocated bytes.
    pub fn get_allocated_bytes(&self) -> u64 {
        self.inner.lock().allocated_bytes().0
    }

    /// Returns the size of bytes available to allocate.
    pub fn get_disk_bytes(&self) -> u64 {
        self.device_size()
    }

    /// The device's capacity, as it is now.
    fn device_size(&self) -> u64 {
        self.device_size.load(Ordering::Acquire)
    }

    /// cladefs: what reservations and allocations keep within: the device's capacity, and its
    /// host's grant (board 14982).
    pub(crate) fn budget(&self) -> u64 {
        self.device_size().min(self.granted.load(Ordering::Acquire))
    }

    /// cladefs: unreserved free bytes currently available inside [`Self::budget`] (board 14982,
    /// hotbed review 253).
    pub(crate) fn free_budget(&self) -> u64 {
        let system_bytes = self.system_bytes();
        self.budget().saturating_sub(self.inner.lock().used_bytes().saturating_add(system_bytes))
    }

    /// cladefs: what the device's host granted it to hold, `u64::MAX` of one that grants nothing
    /// (board 14982).
    pub fn granted(&self) -> u64 {
        self.granted.load(Ordering::Acquire)
    }

    /// cladefs: core grant-growth step with `self.granting` already held. Returns `Ok(true)` if
    /// `self.granted` strictly increased, `Ok(false)` if already sufficient, if the host refused
    /// `NoRoom`, or if a concurrent [`Self::set_cell`] changed `grant_epoch`.
    async fn make_room_locked(
        &self,
        device: &dyn storage_device::Device,
        amount: u64,
    ) -> Result<bool, Error> {
        let system_bytes = self.system_bytes();
        let (epoch, target, asks) = {
            let inner = self.inner.lock();
            let epoch = self.grant_epoch.load(Ordering::Acquire);
            let needed = inner
                .used_bytes()
                .saturating_add(system_bytes)
                .saturating_add(amount)
                .max(inner.unavailable_bytes().saturating_add(system_bytes));
            let size = self.device_size();
            let target = needed.min(size);
            if target <= self.granted() {
                return Ok(false);
            }
            let chunk = GRANT_CHUNK.max(target / 8);
            let roomy = target.saturating_add(chunk).min(size);
            let asks =
                if roomy > target { [Some(roomy), Some(target)] } else { [Some(target), None] };
            (epoch, target, asks)
        };
        let _ = target;
        for ask in asks.into_iter().flatten() {
            match device.grant(ask).await {
                Ok(()) => {
                    let _inner = self.inner.lock();
                    if self.grant_epoch.load(Ordering::Acquire) != epoch {
                        return Ok(false);
                    }
                    let next = ask.min(self.device_size());
                    let prev = self.granted();
                    if next > prev {
                        self.granted.store(next, Ordering::Release);
                        return Ok(true);
                    }
                    return Ok(false);
                }
                Err(error) if error.is::<storage_device::NoRoom>() => continue,
                Err(error) => return Err(error.context("asking the host for a grant")),
            }
        }
        Ok(false)
    }

    /// cladefs: has the device's host grant room for `amount` bytes more reserved, asking it for
    /// more, `amount` and a chunk past what is held ([`GRANT_CHUNK`], or an eighth of it), or, if
    /// it has no room for that, for `amount` alone (doc-4's `RESERVE`, board 14982). Asked here,
    /// before a reservation, where waiting for the host is allowed, rather than in the
    /// reservation, which must not wait: a reservation within the grant is then never refused for
    /// the host's room, and its writes, the journal's among them, never refused by the host. If
    /// the host has no room even for `amount`, the reservation that follows finds none, `NoSpace`,
    /// where the filesystem refuses cleanly. Nothing of a device that grants nothing.
    pub async fn make_room(&self, amount: u64) -> Result<(), Error> {
        let Some(filesystem) = self.filesystem.upgrade() else { return Ok(()) };
        let device = filesystem.device();
        if !device.grants() {
            return Ok(());
        }
        let _granting = self.granting.lock().await;
        let _ = self.make_room_locked(&*device, amount).await?;
        Ok(())
    }

    /// cladefs: like [`Self::make_room`], but fails with [`FxfsError::NoSpace`] if the host
    /// refuses to grant enough room for the allocator's current usage plus `amount` (capped at
    /// `device_size`), rather than leaving `granted` short (board 14982, hotbed review 253).
    pub async fn ensure_room(&self, amount: u64) -> Result<(), Error> {
        let Some(filesystem) = self.filesystem.upgrade() else { return Ok(()) };
        let device = filesystem.device();
        if !device.grants() {
            return Ok(());
        }
        let _granting = self.granting.lock().await;
        let _ = self.make_room_locked(&*device, amount).await?;
        let system_bytes = self.system_bytes();
        let (target, granted) = {
            let inner = self.inner.lock();
            let needed = inner
                .used_bytes()
                .saturating_add(system_bytes)
                .saturating_add(amount)
                .max(inner.unavailable_bytes().saturating_add(system_bytes));
            (needed.min(self.device_size()), self.granted())
        };
        ensure!(
            granted >= target,
            anyhow!(FxfsError::NoSpace)
                .context(format!("host refused grant for {target} bytes (granted {granted})"))
        );
        Ok(())
    }

    /// cladefs: runs `try_reserve` against the current grant; if it finds no room on a granted
    /// device, acquires `self.granting` (blocking concurrent `give_back` and serializing grant
    /// growth), retries, asks the host for `amount` more, and retries while still holding
    /// `self.granting` so concurrent writers or `give_back` cannot race newly granted room away
    /// (board 14982, hotbed review 253).
    pub async fn with_grant<T>(
        &self,
        amount: u64,
        mut try_reserve: impl FnMut() -> Option<T>,
    ) -> Result<Option<T>, Error> {
        if let Some(got) = try_reserve() {
            return Ok(Some(got));
        }
        let Some(filesystem) = self.filesystem.upgrade() else { return Ok(None) };
        let device = filesystem.device();
        if !device.grants() {
            return Ok(None);
        }
        let _granting = self.granting.lock().await;
        loop {
            if let Some(got) = try_reserve() {
                return Ok(Some(got));
            }
            if !self.make_room_locked(&*device, amount).await? {
                return Ok(try_reserve());
            }
        }
    }

    /// cladefs: reserves `amount` bytes, growing the host grant atomically under `self.granting`
    /// if needed (board 14982, hotbed review 253).
    pub async fn reserve_with_grant(
        self: Arc<Self>,
        owner_object_id: Option<u64>,
        amount: u64,
    ) -> Result<Option<Reservation>, Error> {
        self.with_grant(amount, || self.clone().reserve(owner_object_id, amount)).await
    }

    /// cladefs: lowers the host's grant once free space within it has grown past two chunks
    /// (doc-4's `RESERVE`, board 14982), so a guest that deleted a large working set returns its
    /// standing pledge on the host's disk without ping-ponging. Lowers `self.granted` under
    /// `self.inner` before sending `RESERVE` so no concurrent reservation can spend past the
    /// lowered ceiling while the RPC is in flight.
    async fn give_back(&self, device: &dyn storage_device::Device) {
        if !device.grants() {
            return;
        }
        let _granting = self.granting.lock().await;
        let system_bytes = self.system_bytes();
        let target = {
            let inner = self.inner.lock();
            let current = self.granted();
            if current == u64::MAX {
                return;
            }
            let held =
                inner.used_bytes().max(inner.unavailable_bytes()).saturating_add(system_bytes);
            let chunk = GRANT_CHUNK.max(held / 8);
            if current <= held.saturating_add(chunk.saturating_mul(2)) {
                return;
            }
            let target = held.saturating_add(chunk).min(self.device_size());
            if target >= current {
                return;
            }
            self.granted.store(target, Ordering::Release);
            target
        };
        if let Err(error) = device.grant(target).await {
            warn!(error:?; "cladefs: giving back grant to {target} bytes failed");
        }
    }

    /// The cell whose extents the allocator mints.
    fn cell(&self) -> u64 {
        self.cell.load(Ordering::Acquire)
    }

    /// cladefs: the allocator mints extents of `cell` from now on: the device's, as the filesystem
    /// thaws in a VM restored from a snapshot, whose store is a fork of its own, and nothing is
    /// open. Extents staged before, sealed, are not staged in again. A restored cell holds no grant
    /// until asked again (board 14982, hotbed review 253).
    pub fn set_cell(&self, cell: u64) {
        let _inner = self.inner.lock();
        self.cell.store(cell, Ordering::Release);
        self.grant_epoch.fetch_add(1, Ordering::AcqRel);
        if self.filesystem.upgrade().is_some_and(|fs| fs.device().grants()) {
            self.granted.store(0, Ordering::Release);
        }
    }

    /// cladefs: the device's capacity is `size` bytes from now on, as the extent store is resized
    /// while mounted: more, or fewer, but no fewer than the allocator holds, its extents alive,
    /// allocations not yet committed, and reservations, and its dead extents (`NoSpace`). The
    /// allocator's info records no size, so a mount after takes the device's.
    pub fn set_device_size(&self, size: u64) -> Result<(), Error> {
        let size = self.block_size.align_down(size);
        let system_bytes = self.system_bytes();
        let inner = self.inner.lock();
        let held = inner.used_bytes().max(inner.unavailable_bytes()) + system_bytes;
        ensure!(
            size >= held,
            anyhow!(FxfsError::NoSpace)
                .context(format!("the allocator holds {held} bytes, more than {size}"))
        );
        self.device_size.store(size, Ordering::Release);
        // cladefs: clamp any active grant ceiling to the shrunk device size (board 14982, hotbed
        // review 253). Every writer to `self.granted` holds `self.inner`.
        let granted = self.granted();
        if granted != u64::MAX && granted > size {
            self.granted.store(size, Ordering::Release);
        }
        Ok(())
    }

    /// Returns the total number of allocated bytes per owner_object_id.
    /// Note that this is quite an expensive operation as it copies the collection.
    /// This is intended for use in fsck() and friends, not general use code.
    pub fn get_owner_allocated_bytes(&self) -> BTreeMap<u64, u64> {
        self.inner.lock().owner_bytes.iter().map(|(k, v)| (*k, v.allocated_bytes.0)).collect()
    }

    /// Returns the number of bytes the extents alive take, whole, with those reserved,
    /// allocated but not yet committed, and physical system extents (super-block + journal).
    pub fn get_used_bytes(&self) -> Saturating<u64> {
        let system_bytes = self.system_bytes();
        Saturating(self.inner.lock().used_bytes() + system_bytes)
    }

    /// cladefs: what the used bytes (`get_used_bytes`) are made of, at one moment: what the free
    /// space a statfs reports changes by, divided, as a check of it needs (TASK-257).
    pub fn usage(&self) -> Usage {
        let system_bytes = self.system_bytes();
        let root_parent_id =
            self.filesystem.upgrade().map(|fs| fs.object_manager().root_parent_store_object_id());
        let inner = self.inner.lock();
        let (mut held, pending) = inner.extents.held();
        if system_bytes > 0
            && let Some(owner) = root_parent_id
        {
            *held.entry(owner).or_default() += system_bytes;
        }
        Usage {
            held,
            pending,
            uncommitted: inner.uncommitted_allocated_bytes(),
            reserved: inner.reserved_bytes(),
        }
    }

    pub async fn flush(&self) -> Result<Version, Error> {
        self.flush_with_reason(FlushReason::Journal(ForceMajor::False)).await
    }

    /// cladefs: flushes for `reason`, which may ask for a compaction of all the tree's layers (see
    /// "Compactions").
    async fn flush_with_reason(&self, reason: FlushReason) -> Result<Version, Error> {
        let filesystem = self.filesystem.upgrade().unwrap();
        let object_manager = filesystem.object_manager();
        let earliest_version = self.tree.get_earliest_version();
        // cladefs: skip idle flushes even if older frozen layers are present (doc-28 rule 3, board
        // 10050): only a major compaction merges all layers when nothing needs flushing.
        if reason != FlushReason::Journal(ForceMajor::True)
            && !object_manager.needs_flush(self.object_id())
        {
            // Early exit, but still return the earliest version used by a struct in the tree
            return Ok(earliest_version);
        }

        let fs = self.filesystem.upgrade().unwrap();
        let mut flusher = Flusher::new(self, &fs).await;
        // cladefs: box `Flusher::start`/`finish` and the returned `(handle, info)` pair in
        // non-inlined frames to keep `Allocator::flush` small on 16 KiB guest stacks (TASK-26.9).
        let started = crate::boxed(|| flusher.start()).await?;
        crate::boxed(|| flusher.finish(started, reason)).await
    }
}

impl ReservationOwner for Allocator {
    fn release_reservation(&self, owner_object_id: Option<u64>, amount: u64) {
        self.inner.lock().remove_reservation(owner_object_id, amount);
    }
}

impl Allocator {
    /// cladefs: merges `records`, which changes of the extents' states imply (`ExtentTable`), into
    /// the tree. Called under the inner lock, as the table's changes are made, so that the tree
    /// changes with it.
    fn record(&self, records: Records) {
        for item in records {
            let lower_bound = item.key.lower_bound_for_merge_into();
            self.tree.merge_into(item, &lower_bound);
        }
    }
}

#[async_trait]
impl JournalingObject for Allocator {
    fn apply_mutation(
        &self,
        mutation: Mutation,
        context: &ApplyContext<'_, '_>,
        _assoc_obj: AssocObj<'_>,
    ) -> Result<(), Error> {
        // cladefs: extents that die are freed once the device is flushed past this transaction, or,
        // for those whose deallocation replay finds, as the mount settles them (`Applied`).
        match mutation {
            Mutation::Allocator(AllocatorMutation::MarkForDeletion(owner_object_id)) => {
                let mut inner = self.inner.lock();
                inner.owner_bytes.remove(&owner_object_id);
                // The owner's allocations are ignored from now on, and filtered out of the
                // tree by a compaction once its extents are freed.
                inner.info.marked_for_deletion.insert(owner_object_id);
                inner.extents.kill_owners(&[owner_object_id], Applied::of(context));
            }
            Mutation::Allocator(AllocatorMutation::Snapshot { .. }) => {
                bail!(
                    anyhow!(FxfsError::NotSupported)
                        .context("AllocatorMutation::Snapshot is not supported")
                );
            }
            Mutation::Allocator(AllocatorMutation::Allocate { device_range, owner_object_id }) => {
                let mut inner = self.inner.lock();
                let records = inner.commit(&device_range, owner_object_id, context)?;
                self.record(records);
            }
            Mutation::Allocator(AllocatorMutation::Reference { device_range, delta, .. }) => {
                let mut inner = self.inner.lock();
                let records = inner.recount(&device_range, delta, context)?;
                self.record(records);
            }
            Mutation::Allocator(AllocatorMutation::Reach { device_range, .. }) => {
                let records = self.inner.lock().extents.reach(&device_range)?;
                self.record(records);
            }
            Mutation::Allocator(AllocatorMutation::Deallocate { device_range, .. }) => {
                let mut inner = self.inner.lock();
                let records = inner.recount(&device_range, -1, context)?;
                self.record(records);
            }
            Mutation::BeginFlush => {
                self.tree.seal();
                // Transfer our running count for allocated_bytes so that it gets written to the new
                // info file when flush completes.
                let mut inner = self.inner.lock();
                let allocated_bytes =
                    inner.owner_bytes.iter().map(|(k, v)| (*k, v.allocated_bytes.0)).collect();
                inner.info.allocated_bytes = allocated_bytes;
            }
            Mutation::EndFlush => {}
            _ => bail!("unexpected mutation: {:?}", mutation),
        }
        Ok(())
    }

    fn drop_mutation(&self, mutation: Mutation, transaction: &Transaction<'_>) {
        if let Mutation::Allocator(AllocatorMutation::Allocate { device_range, owner_object_id }) =
            mutation
        {
            let len = device_range.len();
            let mut inner = self.inner.lock();
            inner.owner_bytes.entry(owner_object_id).or_default().uncommitted_allocated_bytes -=
                len;
            // cladefs: the extent's data may have been written: it dies, unless a shared extent's
            // other allocations keep it, which then takes the range, as one allocated
            // (`ExtentTable::drop_allocation`). What it takes is the reservation's, as a commit
            // takes it; the rest goes back. Given back, it was taken twice: the next allocation in
            // the extent counted it again, and a full device's mount then found less free than its
            // filesystem had held (TASK-211).
            let Dropped { records, kept } =
                if transaction.sealed_extent == Some(device_range.extent) {
                    inner.extents.drop_sealed_allocation(&device_range, owner_object_id)
                } else {
                    inner.extents.drop_allocation(&device_range, owner_object_id)
                };
            if let Some(reservation) = transaction.allocator_reservation {
                let res_owner = reservation.owner_object_id();
                inner.add_reservation(res_owner, len - kept);
                reservation.release_reservation(res_owner, len - kept);
                reservation.commit(kept);
            }
            // What the extent took, nothing records: the next sync does (`record_reaches`).
            if kept > 0 {
                inner.unrecorded_reaches.push((device_range, owner_object_id));
            }
            self.record(records);
        } else if let Mutation::Allocator(AllocatorMutation::Reach {
            device_range,
            owner_object_id,
        }) = mutation
        {
            // Its transaction dropped: the next sync records it again.
            self.inner.lock().unrecorded_reaches.push((device_range, owner_object_id));
        }
    }

    async fn flush(&self, reason: FlushReason) -> Result<Version, Error> {
        self.flush_with_reason(reason).await
    }
}

// The merger is unable to merge extents that exist like the following:
//
//     |----- +1 -----|
//                    |----- -1 -----|
//                    |----- +2 -----|
//
// It cannot coalesce them because it has to emit the +1 record so that it can move on and merge the
// -1 and +2 records. To address this, we add another stage that applies after merging which
// coalesces records after they have been emitted.  This is a bit simpler than merging because the
// records cannot overlap, so it's just a question of merging adjacent records if they happen to
// have the same delta and object_id.

pub struct CoalescingIterator<I> {
    iter: I,
    item: Option<AllocatorItem>,
}

impl<I: LayerIterator<AllocatorKey, AllocatorValue>> CoalescingIterator<I> {
    pub async fn new(iter: I) -> Result<CoalescingIterator<I>, Error> {
        let mut iter = Self { iter, item: None };
        iter.advance().await?;
        Ok(iter)
    }
}

impl<I: LayerIterator<AllocatorKey, AllocatorValue>> LayerIterator<AllocatorKey, AllocatorValue>
    for CoalescingIterator<I>
{
    async fn advance(&mut self) -> Result<(), Error> {
        self.item = self.iter.get().map(|x| x.cloned());
        if self.item.is_none() {
            return Ok(());
        }
        let left = self.item.as_mut().unwrap();
        loop {
            self.iter.advance().await?;
            match self.iter.get() {
                None => return Ok(()),
                Some(right) => {
                    // The two records cannot overlap.
                    ensure!(left.key.is_before(right.key), FxfsError::Inconsistent);
                    // We can only coalesce records if they are touching, in the same extent, and
                    // have the same value.
                    if left.key.extent != right.key.extent
                        || left.key.range.end < right.key.range.start
                        || left.value != *right.value
                    {
                        return Ok(());
                    }
                    left.key.range.end = right.key.range.end;
                }
            }
        }
    }

    fn advance_dyn<'a>(&'a mut self) -> Result<Option<BoxFuture<'a, Result<(), Error>>>, Error> {
        Ok(Some(Box::pin(self.advance())))
    }

    fn get(&self) -> Option<ItemRef<'_, AllocatorKey, AllocatorValue>> {
        self.item.as_ref().map(|x| x.as_item_ref())
    }
}

struct Flusher<'a> {
    allocator: &'a Allocator,
    fs: &'a Arc<FxFilesystem>,
    _guard: WriteGuard<'a>,
}

impl<'a> Flusher<'a> {
    async fn new(allocator: &'a Allocator, fs: &'a Arc<FxFilesystem>) -> Self {
        let keys = lock_keys![LockKey::flush(allocator.object_id())];
        Self { allocator, fs, _guard: fs.lock_manager().write_lock(keys).await }
    }

    fn txn_options(allocator_reservation: &Reservation) -> Options<'_> {
        Options {
            skip_journal_checks: true,
            borrow_metadata_space: true,
            allocator_reservation: Some(allocator_reservation),
            ..Default::default()
        }
    }

    // cladefs: return `Box<(handle, info)>` so `Allocator::flush` does not hold `AllocatorInfo`
    // and `DataObjectHandle` by value on its 16 KiB guest kernel stack frame (TASK-26.9).
    async fn start(
        &mut self,
    ) -> Result<Box<(DataObjectHandle<ObjectStore>, AllocatorInfo)>, Error> {
        let object_manager = self.fs.object_manager();
        let root_store = self.fs.root_store();
        let mut transaction = root_store
            .new_transaction(lock_keys![], Self::txn_options(object_manager.metadata_reservation()))
            .await?;
        let layer_object_handle = ObjectStore::create_object(
            &root_store,
            &mut transaction,
            HandleOptions { skip_journal_checks: true, ..Default::default() },
        )
        .await?;
        root_store.add_to_graveyard(&mut transaction, layer_object_handle.object_id());
        // It's important that this transaction does not include any allocations because we use
        // BeginFlush as a snapshot point for mutations to the tree: other allocator mutations
        // within this transaction might get applied before seal (which would be OK), but they could
        // equally get applied afterwards (since Transaction makes no guarantees about the order in
        // which mutations are applied whilst committing), in which case they'd get lost on replay
        // because the journal will only send mutations that follow this transaction.
        transaction.add(self.allocator.object_id(), Mutation::BeginFlush);
        let info = transaction
            .commit_with_callback(|_| {
                // We must capture `info` as it is when we start flushing. Subsequent transactions
                // can end up modifying `info` and we shouldn't capture those here.
                // cladefs: with the extents dying, of which a mount finds no records in the tree the
                // compaction leaves, and those not yet committed, which may be lost.
                let inner = self.allocator.inner.lock();
                AllocatorInfo { dying: inner.extents.recorded_dying(), ..inner.info.clone() }
            })
            .await?;
        Ok(Box::new((layer_object_handle, info)))
    }

    async fn finish(
        self,
        started: Box<(DataObjectHandle<ObjectStore>, AllocatorInfo)>,
        reason: FlushReason,
    ) -> Result<Version, Error> {
        let (layer_object_handle, mut info) = *started;
        let object_manager = self.fs.object_manager();
        let txn_options = Self::txn_options(object_manager.metadata_reservation());

        // cladefs: the owners marked for deletion whose extents have all been freed, whose
        // allocations the compaction filters out. The others' stay until their extents are freed,
        // which a mount does if the filesystem doesn't first.
        let freed_owners: HashSet<u64> = {
            let inner = self.allocator.inner.lock();
            info.marked_for_deletion
                .iter()
                .copied()
                .filter(|owner| !inner.extents.holds_dead_of(*owner))
                .collect()
        };

        // cladefs: the compaction merges the newer layers, as an object store's does, unless it is to
        // merge them all (see "Compactions"): a major compaction, which gives back what removals
        // took, or one that filters out the allocations of owners freed, which older layers hold
        // too.
        let full_compaction =
            reason == FlushReason::Journal(ForceMajor::True) || !freed_owners.is_empty();
        let (layer_set, layers_to_keep) =
            tree::layers_to_merge(&self.allocator.tree, full_compaction);
        let total_len = layer_set.sum_len();
        // cladefs: box each compaction branch directly so `Flusher::finish` does not carry an
        // extra 2.8 KiB wrapper frame on top of `compact_with_iterator` (TASK-26.9).
        {
            let start_time = std::time::Instant::now();
            let mut merger = layer_set.merger();
            let block_size = layer_object_handle.block_size();
            let yielder = Some(self.fs.journal().get_compaction_yielder());
            // cladefs: only a compaction of all the layers leaves out removals, and the records of
            // owners freed: the layers kept may hold records they hide.
            let bytes_written = if layers_to_keep.is_empty() {
                crate::boxed(|| async {
                    let iter = merger.query(Query::FullScan).await?;
                    let writer = DirectWriter::new(&layer_object_handle, txn_options).await;
                    let iter = filter_marked_for_deletion(
                        filter_tombstones(iter).await?,
                        freed_owners.clone(),
                    )
                    .await?;
                    let iter = CoalescingIterator::new(iter).await?;
                    compact_with_iterator(iter, total_len, writer, block_size, yielder).await
                })
                .await?
            } else {
                crate::boxed(|| async {
                    let iter = merger.query(Query::FullScan).await?;
                    let writer = DirectWriter::new(&layer_object_handle, txn_options).await;
                    let iter = CoalescingIterator::new(iter).await?;
                    compact_with_iterator(iter, total_len, writer, block_size, yielder).await
                })
                .await?
            };

            self.allocator.tree.report_compaction_metrics(bytes_written, start_time.elapsed());
        }

        let root_store = self.fs.root_store();

        // Both of these forward-declared variables need to outlive the transaction.
        let object_handle;
        let reservation_update;
        // cladefs: box `new_transaction` and `open_object` so `Flusher::finish` stays small on
        // 16 KiB guest kernel stacks (TASK-26.9).
        let mut transaction = crate::boxed(|| {
            root_store.new_transaction(
                lock_keys![LockKey::object(
                    root_store.store_object_id(),
                    self.allocator.object_id()
                )],
                txn_options,
            )
        })
        .await?;
        let mut serialized_info = Vec::new();

        debug!(oid = layer_object_handle.object_id(); "new allocator layer file");
        object_handle = crate::boxed(|| {
            ObjectStore::open_object(
                &root_store,
                self.allocator.object_id(),
                HandleOptions::default(),
            )
        })
        .await?;

        // Move all the existing layers to the graveyard. cladefs: those merged; those kept stay.
        for layer in &layer_set.layers {
            if let Some(handle) = layer.handle() {
                root_store.add_to_graveyard(&mut transaction, handle.object_id());
            }
        }

        // Write out updated info.

        // After successfully flushing, all the stores that were marked for deletion at the time of
        // the BeginFlush transaction, and whose extents have been freed, no longer need to be
        // marked for deletion.  There can be stores that have been deleted since the BeginFlush
        // transaction, but they will be covered by a MarkForDeletion mutation. cladefs: owners freed
        // make the compaction one of all the layers.
        info.marked_for_deletion.retain(|owner| !freed_owners.contains(owner));

        // cladefs: the layer written, with those kept, older, which the info names, and whose sizes
        // the reservation is for, as an object store's flush does.
        let layer_object_id = layer_object_handle.object_id();
        // cladefs: box `layer_from_handle` in a non-inlined frame to keep `Flusher::finish` small
        // on 16 KiB guest kernel stacks (TASK-26.9).
        let mut layers = vec![crate::boxed(|| layer_from_handle(layer_object_handle)).await?];
        layers.extend(layers_to_keep.iter().map(|layer| (*layer).clone()));
        info.layers = layers
            .iter()
            .filter_map(|layer| layer.handle())
            .map(|handle| handle.object_id())
            .collect();

        info.serialize_with_version(&mut serialized_info)?;

        let mut buf = object_handle.allocate_buffer(serialized_info.len()).await;
        buf.copy_from_slice(&serialized_info);
        // cladefs: box `txn_write`, `commit_with_callback`, and `tombstone_object` so
        // `Flusher::finish` stays small on 16 KiB guest kernel stacks (TASK-26.9).
        crate::boxed(|| object_handle.txn_write(&mut transaction, 0u64, buf.as_ref())).await?;

        reservation_update = ReservationUpdate::new(tree::reservation_amount_from_layer_size(
            layers.iter().filter_map(|layer| layer.handle()).map(ReadObjectHandle::get_size).sum(),
        ));

        // It's important that EndFlush is in the same transaction that we write AllocatorInfo,
        // because we use EndFlush to make the required adjustments to allocated_bytes.
        transaction.add_with_object(
            self.allocator.object_id(),
            Mutation::EndFlush,
            AssocObj::Borrowed(&reservation_update),
        );
        root_store.remove_from_graveyard(&mut transaction, layer_object_id);

        crate::boxed(|| {
            transaction.commit_with_callback(|_| {
                self.allocator.tree.set_layers(layers);

                // At this point we've committed the new layers to disk so we can start using them.
                // This means we can also switch to the new AllocatorInfo which clears
                // marked_for_deletion.
                let mut inner = self.allocator.inner.lock();
                inner.info.layers = info.layers;
                for owner_id in freed_owners {
                    inner.info.marked_for_deletion.remove(&owner_id);
                }
            })
        })
        .await?;

        // Now close the layers and purge them. cladefs: those merged.
        for layer in layer_set.layers {
            let object_id = layer.handle().map(|h| h.object_id());
            layer.close_layer().await;
            if let Some(object_id) = object_id {
                crate::boxed(|| root_store.tombstone_object(object_id, txn_options, None)).await?;
            }
        }

        // Return the earliest version used by a struct in the tree
        Ok(self.allocator.tree.get_earliest_version())
    }
}

#[cfg(test)]
mod tests {
    use super::TEST_EXTENT;
    use crate::errors::FxfsError;
    use crate::filesystem::{
        FlushReason, ForceMajor, FxFilesystem, FxFilesystemBuilder, JournalingObject,
        OpenFxFilesystem, SyncOptions,
    };
    use crate::fsck::fsck;
    use crate::hooks::Hooks;
    use crate::lsm_tree::skip_list_layer::SkipListLayer;
    use crate::lsm_tree::types::{FuzzyHash as _, Item, ItemRef, LayerIterator, LayerKey as _};
    use crate::lsm_tree::{LSMTree, Query};
    use crate::object_handle::{ObjectHandle, ReadObjectHandle, WriteObjectHandle};
    use crate::object_store::allocator::merge::merge;
    use crate::object_store::allocator::{
        Allocator, AllocatorKey, AllocatorValue, CoalescingIterator, EXTENT_HASH_BUCKET_SIZE,
        STAGING_SIZE,
    };
    use crate::object_store::extent::MIN_BLOCK_SIZE;
    use crate::object_store::journal::{DEFAULT_RECLAIM_SIZE, JournalOptions};
    use crate::object_store::transaction::{
        Mutation, Options, TRANSACTION_METADATA_MAX_AMOUNT, Transaction, lock_keys,
    };
    use crate::object_store::volume::{RootVolume, root_volume};
    use crate::object_store::{
        DataObjectHandle, Directory, HandleOptions, LockKey, NewChildStoreOptions, ObjectStore,
        tree,
    };
    use crate::serialized_types::{LATEST_VERSION, Versioned};
    use crate::testing;
    use bincode::Options as _;
    use fuchsia_async as fasync;
    use futures::channel::oneshot;
    use std::cmp::{max, min};
    use std::collections::{HashMap, HashSet};
    use std::ops::Bound;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
    use storage_device::fake_device::{DEFAULT_CELL, FakeDevice, Op};
    use storage_device::{Device, DeviceHolder, ExtentId, ExtentRange};

    #[test]
    fn test_allocator_key_is_range_based() {
        // Make sure we disallow using allocator keys with point queries.
        assert!(AllocatorKey::new(TEST_EXTENT, 0..100).is_range_key());
    }

    #[test]
    fn test_allocator_key_fuzzy_hash_len() {
        let key = AllocatorKey::new(TEST_EXTENT, 0..512);
        let mut iter = key.fuzzy_hash();
        assert_eq!(iter.len(), 1);
        assert_eq!(iter.size_hint(), (1, Some(1)));
        assert!(iter.next().is_some());
        assert_eq!(iter.len(), 0);
        assert_eq!(iter.size_hint(), (0, Some(0)));
        assert_eq!(iter.next(), None);

        let key = AllocatorKey::new(TEST_EXTENT, 0..3 * EXTENT_HASH_BUCKET_SIZE);
        let mut iter = key.fuzzy_hash();
        assert_eq!(iter.len(), 3);
        assert_eq!(iter.size_hint(), (3, Some(3)));
        assert!(iter.next().is_some());
        assert_eq!(iter.len(), 2);
        assert_eq!(iter.size_hint(), (2, Some(2)));
        assert!(iter.next().is_some());
        assert_eq!(iter.len(), 1);
        assert_eq!(iter.size_hint(), (1, Some(1)));
        assert!(iter.next().is_some());
        assert_eq!(iter.len(), 0);
        assert_eq!(iter.size_hint(), (0, Some(0)));
        assert_eq!(iter.next(), None);
    }

    #[test]
    fn test_allocator_key_search_key() {
        let key = AllocatorKey::new(TEST_EXTENT, MIN_BLOCK_SIZE.get()..3 * MIN_BLOCK_SIZE);
        assert!(!key.is_search_key());
        let search_key = key.search_key().unwrap();
        assert!(search_key.is_search_key());
        assert_eq!(
            search_key,
            AllocatorKey::new(TEST_EXTENT, MIN_BLOCK_SIZE.get()..2 * MIN_BLOCK_SIZE)
        );
    }

    /// cladefs: a key is its extent's ID and the range within it, which bincode serializes as it does
    /// the pair.
    #[test]
    fn test_allocator_key_serialization_compatibility() {
        let range = 1024..2048;
        let key = AllocatorKey::new(TEST_EXTENT, range.clone());

        // 1. Serialize the extent and the range directly using bincode.
        let options = bincode::DefaultOptions::new().allow_trailing_bytes();
        let expected_bytes = options.serialize(&(TEST_EXTENT, range)).unwrap();

        // 2. Serialize AllocatorKey via our derived Versioned implementation
        let mut key_bytes = Vec::new();
        key.serialize_into(&mut key_bytes).unwrap();

        // Verify they are byte-compatible
        assert_eq!(key_bytes, expected_bytes);

        // 3. Deserialize the pair as AllocatorKey via our derived Versioned implementation
        let deserialized_key =
            AllocatorKey::deserialize_from(&mut &expected_bytes[..], LATEST_VERSION).unwrap();
        assert_eq!(deserialized_key, key);
    }

    #[fuchsia_async::run_singlethreaded(test)]
    async fn test_coalescing_iterator() {
        let skip_list = SkipListLayer::new(100);
        let items = [
            Item::new(
                AllocatorKey::new(TEST_EXTENT, 0..100 * 512),
                AllocatorValue::Abs { count: 1, owner_object_id: 99 },
            ),
            Item::new(
                AllocatorKey::new(TEST_EXTENT, 100 * 512..200 * 512),
                AllocatorValue::Abs { count: 1, owner_object_id: 99 },
            ),
        ];
        skip_list.insert(items[1].clone()).expect("insert error");
        skip_list.insert(items[0].clone()).expect("insert error");
        let mut iter =
            CoalescingIterator::new(skip_list.seek(Bound::Unbounded)).await.expect("new failed");
        let ItemRef { key, value, .. } = iter.get().expect("get failed");
        assert_eq!(
            (key, value),
            (
                &AllocatorKey::new(TEST_EXTENT, 0..200 * 512),
                &AllocatorValue::Abs { count: 1, owner_object_id: 99 }
            )
        );
        iter.advance().await.expect("advance failed");
        assert!(iter.get().is_none());
    }

    #[fuchsia_async::run_singlethreaded(test)]
    async fn test_merge_and_coalesce_across_three_layers() {
        let lsm_tree = LSMTree::new(merge, None);
        lsm_tree
            .insert(Item::new(
                AllocatorKey::new(TEST_EXTENT, 100 * 512..200 * 512),
                AllocatorValue::Abs { count: 1, owner_object_id: 99 },
            ))
            .expect("insert error");
        lsm_tree.seal();
        lsm_tree
            .insert(Item::new(
                AllocatorKey::new(TEST_EXTENT, 0..100 * 512),
                AllocatorValue::Abs { count: 1, owner_object_id: 99 },
            ))
            .expect("insert error");

        let layer_set = lsm_tree.layer_set();
        let mut merger = layer_set.merger();
        let mut iter =
            CoalescingIterator::new(merger.query(Query::FullScan).await.expect("seek failed"))
                .await
                .expect("new failed");
        let ItemRef { key, value, .. } = iter.get().expect("get failed");
        assert_eq!(
            (key, value),
            (
                &AllocatorKey::new(TEST_EXTENT, 0..200 * 512),
                &AllocatorValue::Abs { count: 1, owner_object_id: 99 }
            )
        );
        iter.advance().await.expect("advance failed");
        assert!(iter.get().is_none());
    }

    #[fuchsia_async::run_singlethreaded(test)]
    async fn test_merge_and_coalesce_wont_merge_across_object_id() {
        let lsm_tree = LSMTree::new(merge, None);
        lsm_tree
            .insert(Item::new(
                AllocatorKey::new(TEST_EXTENT, 100 * 512..200 * 512),
                AllocatorValue::Abs { count: 1, owner_object_id: 99 },
            ))
            .expect("insert error");
        lsm_tree.seal();
        lsm_tree
            .insert(Item::new(
                AllocatorKey::new(TEST_EXTENT, 0..100 * 512),
                AllocatorValue::Abs { count: 1, owner_object_id: 98 },
            ))
            .expect("insert error");

        let layer_set = lsm_tree.layer_set();
        let mut merger = layer_set.merger();
        let mut iter =
            CoalescingIterator::new(merger.query(Query::FullScan).await.expect("seek failed"))
                .await
                .expect("new failed");
        let ItemRef { key, value, .. } = iter.get().expect("get failed");
        assert_eq!(
            (key, value),
            (
                &AllocatorKey::new(TEST_EXTENT, 0..100 * 512),
                &AllocatorValue::Abs { count: 1, owner_object_id: 98 },
            )
        );
        iter.advance().await.expect("advance failed");
        let ItemRef { key, value, .. } = iter.get().expect("get failed");
        assert_eq!(
            (key, value),
            (
                &AllocatorKey::new(TEST_EXTENT, 100 * 512..200 * 512),
                &AllocatorValue::Abs { count: 1, owner_object_id: 99 }
            )
        );
        iter.advance().await.expect("advance failed");
        assert!(iter.get().is_none());
    }

    /// cladefs: keys sort by extent, and within an extent, by range; records of different extents
    /// never coalesce.
    #[fuchsia_async::run_singlethreaded(test)]
    async fn test_merge_and_coalesce_wont_merge_across_extents() {
        let lsm_tree = LSMTree::new(merge, None);
        let (a, b) = (ExtentId::new(1, 2), ExtentId::new(1, 3));
        lsm_tree
            .insert(Item::new(
                AllocatorKey::new(b, 0..100 * 512),
                AllocatorValue::Abs { count: 1, owner_object_id: 99 },
            ))
            .expect("insert error");
        lsm_tree.seal();
        lsm_tree
            .insert(Item::new(
                AllocatorKey::new(a, 0..100 * 512),
                AllocatorValue::Abs { count: 1, owner_object_id: 99 },
            ))
            .expect("insert error");

        let layer_set = lsm_tree.layer_set();
        let mut merger = layer_set.merger();
        let mut iter =
            CoalescingIterator::new(merger.query(Query::FullScan).await.expect("seek failed"))
                .await
                .expect("new failed");
        for extent in [a, b] {
            let ItemRef { key, value, .. } = iter.get().expect("get failed");
            assert_eq!(
                (key, value),
                (
                    &AllocatorKey::new(extent, 0..100 * 512),
                    &AllocatorValue::Abs { count: 1, owner_object_id: 99 }
                )
            );
            iter.advance().await.expect("advance failed");
        }
        assert!(iter.get().is_none());
    }

    fn overlap(a: &ExtentRange, b: &ExtentRange) -> u64 {
        if a.extent == b.extent && a.range.end > b.range.start && a.range.start < b.range.end {
            min(a.range.end, b.range.end) - max(a.range.start, b.range.start)
        } else {
            0
        }
    }

    /// The ranges allocated, in order: those of extents still alive that are deallocated aren't.
    async fn collect_allocations(allocator: &Allocator) -> Vec<ExtentRange> {
        let layer_set = allocator.tree.layer_set();
        let mut merger = layer_set.merger();
        let mut iter = allocator
            .filter(merger.query(Query::FullScan).await.expect("seek failed"))
            .await
            .expect("build iterator");
        let mut allocations: Vec<ExtentRange> = Vec::new();
        while let Some(ItemRef { key, value, .. }) = iter.get() {
            if let AllocatorValue::Abs { count: 0, .. } = value {
                iter.advance().await.expect("advance failed");
                continue;
            }
            if let Some(r) = allocations.last() {
                assert!(r.extent < key.extent || key.range.start >= r.range.end);
            }
            allocations.push(key.extent_range());
            iter.advance().await.expect("advance failed");
        }
        allocations
    }

    async fn check_allocations(allocator: &Allocator, expected_allocations: &[ExtentRange]) {
        let mut found = 0;
        for range in collect_allocations(allocator).await {
            let mut l = range.len();
            found += l;
            // Make sure that the entire range we have found completely overlaps with all the
            // allocations we expect to find.
            for expected in expected_allocations {
                l -= overlap(expected, &range);
                if l == 0 {
                    break;
                }
            }
            assert_eq!(l, 0, "range {:?} not covered by expectations", range);
        }
        // Make sure the total we found adds up to what we expect.
        assert_eq!(found, expected_allocations.iter().map(|r| r.len()).sum::<u64>());
    }

    /// Whether the device holds `extent`.
    async fn device_holds(device: &Arc<dyn Device>, extent: ExtentId) -> bool {
        let mut buffer = device.allocate_buffer(device.block_size() as usize).await;
        device.read(extent, 0, buffer.as_mut()).await.is_ok()
    }

    /// Commits a transaction allocating a block for a store, and returns the allocation.
    async fn commit_allocation(fs: &OpenFxFilesystem) -> ExtentRange {
        let mut transaction = fs
            .root_store()
            .new_transaction(lock_keys![], Options::default())
            .await
            .expect("new failed");
        let range = fs
            .allocator()
            .allocate(&mut transaction, 99, fs.block_size().get())
            .await
            .expect("allocate failed");
        transaction.commit().await.expect("commit failed");
        range
    }

    async fn test_fs() -> (OpenFxFilesystem, Arc<Allocator>) {
        let device = DeviceHolder::new(FakeDevice::new(4096, 4096));
        let fs = FxFilesystem::new_empty(device).await.expect("new_empty failed");
        let allocator = fs.allocator();
        (fs, allocator)
    }

    fn extent(sequence: u64) -> ExtentId {
        ExtentId::new(DEFAULT_CELL, sequence)
    }

    /// cladefs: orphans are sought past what the tree holds, and below the device's next, and in one
    /// window if those meet.
    #[test]
    fn test_orphan_windows() {
        let most = super::MAX_ORPHANS_SOUGHT;
        assert_eq!(super::orphan_windows(10, 20), vec![10..20]);
        assert_eq!(super::orphan_windows(10, 10), vec![10..10]);
        assert_eq!(super::orphan_windows(0, 2 * most), vec![0..2 * most]);
        assert_eq!(
            super::orphan_windows(5, (1 << 40) + 7),
            vec![5..5 + most, (1 << 40) + 7 - most..(1 << 40) + 7]
        );
    }

    /// cladefs: a mount frees the orphans it found, and seals their frees with a flush, before it
    /// writes anything, which it does past its floor once a lease has moved, or in what the
    /// journal holds (TASK-149.41). A mount
    /// cut short after writing there left the orphans of the range before unfreed, and the next
    /// sought orphans below the device's next alone, past the floor: they stayed on the device,
    /// in room no one counts, as fxfs-posix's model test found of power cuts during replays.
    #[fuchsia_async::run_singlethreaded(test)]
    async fn test_orphans_are_freed_and_sealed_before_a_mount_writes() {
        use std::sync::Mutex;
        use std::sync::atomic::AtomicBool;
        use storage_device::fake_device::Op;

        #[derive(Clone, Copy, Debug, PartialEq)]
        enum Event {
            Free,
            Flush,
            Write(ExtentId),
        }
        let (log, recording) = (Arc::new(Mutex::new(Vec::new())), Arc::new(AtomicBool::new(false)));
        let floor = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let mut device = FakeDevice::new(4096, 4096).calm().with_sequence_floor(floor.clone());
        let (ops, on) = (log.clone(), recording.clone());
        device.set_op_callback(move |op| {
            let event = match op {
                Op::Free => Some(Event::Free),
                Op::Flush => Some(Event::Flush),
                _ => None,
            };
            if let Some(event) = event.filter(|_| on.load(Ordering::Relaxed)) {
                ops.lock().unwrap().push(event);
            }
            Ok(())
        });
        let (writes, on) = (log.clone(), recording.clone());
        device.set_write_hook(move |extent| {
            if on.load(Ordering::Relaxed) {
                writes.lock().unwrap().push(Event::Write(extent));
            }
            Box::pin(async {})
        });
        let fs =
            FxFilesystem::new_empty(DeviceHolder::new(device)).await.expect("new_empty failed");
        fs.close().await.expect("close failed");
        let device = fs.take_device().await;
        device.reopen(false);
        let held = device.next_sequence().await.expect("next_sequence failed");
        let orphans = [extent(held), extent(held + 1)];
        let buffer = device.allocate_buffer(device.block_size() as usize).await;
        for orphan in orphans {
            device.write(orphan, 0, buffer.as_ref()).await.expect("write failed");
        }
        drop(buffer);
        floor.store(1 << 40, Ordering::Relaxed);

        recording.store(true, Ordering::Relaxed);
        let fs = FxFilesystemBuilder::new().open(device).await.expect("open failed");
        commit_allocation(&fs).await;
        fs.sync(SyncOptions { flush_device: true, ..Default::default() })
            .await
            .expect("sync failed");
        recording.store(false, Ordering::Relaxed);
        let log = log.lock().unwrap().clone();
        let first_write = log.iter().position(|event| matches!(event, Event::Write(_)));
        let first_write = first_write.expect("the mount wrote nothing");
        let before = &log[..first_write];
        let freed = before.iter().position(|event| *event == Event::Free);
        let freed = freed.unwrap_or_else(|| panic!("no free before the first write: {log:?}"));
        assert!(
            before[freed..].contains(&Event::Flush),
            "the orphans' frees weren't sealed before the first write: {log:?}"
        );
        for orphan in orphans {
            assert!(!device_holds(&fs.device(), orphan).await, "{orphan:?} isn't freed");
        }
        fs.close().await.expect("close failed");
    }

    /// cladefs: a filesystem reopened on a device whose floor is far past what it holds, as when
    /// another writer of its cell takes it over (backlog doc-7, The head), mints from the floor,
    /// and looks for extents a crash left below what the device holds only: not across the gap to
    /// the floor, which took a guest's allocator ever.
    #[fuchsia_async::run_singlethreaded(test)]
    async fn test_mints_past_the_sequence_floor() {
        const STORE_OBJECT_ID: u64 = 99;
        let floor = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let device = FakeDevice::new(4096, 4096).calm().with_sequence_floor(floor.clone());
        let fs =
            FxFilesystem::new_empty(DeviceHolder::new(device)).await.expect("new_empty failed");
        fs.close().await.expect("close failed");
        let device = fs.take_device().await;
        device.reopen(false);
        let held = device.next_sequence().await.expect("next_sequence failed");
        floor.store(1 << 40, Ordering::Relaxed);

        let fs = FxFilesystemBuilder::new().open(device).await.expect("open failed");
        let mut transaction = fs
            .root_store()
            .new_transaction(lock_keys![], Options::default())
            .await
            .expect("new failed");
        let range = fs
            .allocator()
            .allocate(&mut transaction, STORE_OBJECT_ID, fs.block_size().get())
            .await
            .expect("allocate failed");
        // Mount rotates the journal onto a fresh 32-block span starting at the floor (1 << 40),
        // so the first user allocation starts at (1 << 40) + 32.
        assert_eq!(range, ExtentRange::new(extent((1 << 40) + 32), 0..4096));
        assert!(held < 1 << 10, "the device held {held} sequence numbers");
        transaction.commit().await.expect("commit failed");
        fs.close().await.expect("close failed");
    }

    #[fuchsia_async::run_singlethreaded(test)]
    async fn test_allocations() {
        const STORE_OBJECT_ID: u64 = 99;
        let (fs, allocator) = test_fs().await;
        let mut transaction = fs
            .root_store()
            .new_transaction(lock_keys![], Options::default())
            .await
            .expect("new failed");
        let mut device_ranges = collect_allocations(&allocator).await;

        // Expected extents in the allocator tree: only the root store's info (the journal uses
        // position-derived spans and the super-block lives in Root, neither in the allocator).
        let first = device_ranges[0].extent.sequence;
        let block = |sequence| ExtentRange::new(extent(first + sequence), 0..4096);
        let expected: Vec<_> = [0].into_iter().map(block).collect();
        assert_eq!(device_ranges, expected);
        let next_sequence = allocator.inner.lock().extents.next_sequence();
        for i in 0..2 {
            let range = allocator
                .allocate(&mut transaction, STORE_OBJECT_ID, fs.block_size().get())
                .await
                .expect("allocate failed");
            // Each allocation is an extent of its own, which it starts.
            assert_eq!(range, ExtentRange::new(extent(next_sequence + i), 0..4096));
            device_ranges.push(range);
        }
        transaction.commit().await.expect("commit failed");
        let mut transaction = fs
            .root_store()
            .new_transaction(lock_keys![], Options::default())
            .await
            .expect("new failed");
        device_ranges.push(
            allocator
                .allocate(&mut transaction, STORE_OBJECT_ID, fs.block_size().get())
                .await
                .expect("allocate failed"),
        );
        assert_eq!(device_ranges.last().unwrap().extent, extent(next_sequence + 2));
        transaction.commit().await.expect("commit failed");

        check_allocations(&allocator, &device_ranges).await;
    }

    #[fuchsia_async::run_singlethreaded(test)]
    async fn test_allocate_more_than_max_size() {
        const STORE_OBJECT_ID: u64 = 99;
        // Device capacity (128 MiB) must exceed `max_extent_size_bytes` (64 MiB) so the allocation
        // is capped by the extent size limit rather than device capacity.
        let device = DeviceHolder::new(FakeDevice::new(32768, 4096));
        let fs = FxFilesystem::new_empty(device).await.expect("new_empty failed");
        let allocator = fs.allocator();
        assert_eq!(allocator.max_extent_size_bytes, storage_device::MAX_EXTENT);
        let mut transaction = fs
            .root_store()
            .new_transaction(lock_keys![], Options::default())
            .await
            .expect("new failed");
        let mut device_ranges = collect_allocations(&allocator).await;
        device_ranges.push(
            allocator
                .allocate(&mut transaction, STORE_OBJECT_ID, fs.device().size())
                .await
                .expect("allocate failed"),
        );
        assert_eq!(device_ranges.last().unwrap().len(), allocator.max_extent_size_bytes);
        transaction.commit().await.expect("commit failed");

        check_allocations(&allocator, &device_ranges).await;
    }

    /// An extent dies once it is deallocated, and is freed once the device has been flushed.
    #[fuchsia_async::run_singlethreaded(test)]
    async fn test_deallocations() {
        const STORE_OBJECT_ID: u64 = 99;
        let (fs, allocator) = test_fs().await;
        let initial_allocations = collect_allocations(&allocator).await;

        let mut transaction = fs
            .root_store()
            .new_transaction(lock_keys![], Options::default())
            .await
            .expect("new failed");
        let device_range1 = allocator
            .allocate(&mut transaction, STORE_OBJECT_ID, fs.block_size().get())
            .await
            .expect("allocate failed");
        assert_eq!(device_range1.len(), fs.block_size());
        transaction.commit().await.expect("commit failed");
        let device = fs.device();
        let mut buffer = device.allocate_buffer(fs.block_size().get() as usize).await;
        device.write(device_range1.extent, 0, buffer.as_ref()).await.expect("write failed");

        let mut transaction = fs
            .root_store()
            .new_transaction(lock_keys![], Options::default())
            .await
            .expect("new failed");
        allocator
            .deallocate(&mut transaction, STORE_OBJECT_ID, device_range1.clone())
            .await
            .expect("deallocate failed");
        transaction.commit().await.expect("commit failed");

        check_allocations(&allocator, &initial_allocations).await;
        assert_eq!(allocator.dead_extents(), vec![device_range1.extent]);
        assert!(device_holds(&device, device_range1.extent).await);

        fs.sync(SyncOptions { flush_device: true, ..Default::default() })
            .await
            .expect("sync failed");
        assert_eq!(allocator.dead_extents(), vec![]);
        assert!(!device_holds(&device, device_range1.extent).await);
        assert!(device.read(device_range1.extent, 0, buffer.as_mut()).await.is_err());
    }

    /// cladefs: an extent part of which is deallocated is alive until the rest is, and keeps its
    /// size meanwhile, across remounts.
    #[fuchsia_async::run_singlethreaded(test)]
    async fn test_partial_deallocations() {
        const STORE_OBJECT_ID: u64 = 99;
        let (fs, allocator) = test_fs().await;
        let bs = fs.block_size();
        let mut transaction = fs
            .root_store()
            .new_transaction(lock_keys![], Options::default())
            .await
            .expect("new failed");
        let range = allocator
            .allocate(&mut transaction, STORE_OBJECT_ID, 4 * bs)
            .await
            .expect("allocate failed");
        transaction.commit().await.expect("commit failed");
        let alive_bytes = allocator.inner.lock().extents.alive_bytes();

        let mut transaction = fs
            .root_store()
            .new_transaction(lock_keys![], Options::default())
            .await
            .expect("new failed");
        let tail = ExtentRange::new(range.extent, 2 * bs..4 * bs);
        allocator
            .deallocate(&mut transaction, STORE_OBJECT_ID, tail)
            .await
            .expect("deallocate failed");
        transaction.commit().await.expect("commit failed");
        // The extent takes its whole size until it dies.
        assert_eq!(allocator.inner.lock().extents.alive_bytes(), alive_bytes);
        assert!(allocator.dead_extents().is_empty());
        assert_eq!(allocator.extents()[&range.extent], (STORE_OBJECT_ID, 2 * bs));

        allocator.flush().await.expect("flush failed");
        fs.close().await.expect("close failed");
        let device = fs.take_device().await;
        device.reopen(false);
        let fs = FxFilesystemBuilder::new().open(device).await.expect("open failed");
        let allocator = fs.allocator();
        assert_eq!(allocator.extents()[&range.extent], (STORE_OBJECT_ID, 2 * bs));

        let mut transaction = fs
            .root_store()
            .new_transaction(lock_keys![], Options::default())
            .await
            .expect("new failed");
        let head = ExtentRange::new(range.extent, 0..2 * bs);
        allocator
            .deallocate(&mut transaction, STORE_OBJECT_ID, head)
            .await
            .expect("deallocate failed");
        transaction.commit().await.expect("commit failed");
        assert!(!allocator.extents().contains_key(&range.extent));
        assert_eq!(allocator.dead_extents(), vec![range.extent]);
        fs.close().await.expect("close failed");
    }

    /// cladefs: a transaction that is dropped kills the extents it allocated, which are never minted
    /// again.
    #[fuchsia_async::run_singlethreaded(test)]
    async fn test_dropped_transaction_kills_extents() {
        const STORE_OBJECT_ID: u64 = 99;
        let (fs, allocator) = test_fs().await;
        let mut device_ranges = collect_allocations(&allocator).await;
        let range = {
            let mut transaction = fs
                .root_store()
                .new_transaction(lock_keys![], Options::default())
                .await
                .expect("new failed");
            // First, allocate 2 blocks.
            allocator
                .allocate(&mut transaction, STORE_OBJECT_ID, 2 * fs.block_size())
                .await
                .expect("allocate failed")
            // Let the transaction drop.
        };
        assert_eq!(allocator.dead_extents(), vec![range.extent]);

        let mut transaction = fs
            .root_store()
            .new_transaction(lock_keys![], Options::default())
            .await
            .expect("new failed");

        // Allocating again mints another extent.
        device_ranges.push(
            allocator
                .allocate(&mut transaction, STORE_OBJECT_ID, fs.block_size().get())
                .await
                .expect("allocate failed"),
        );
        assert!(device_ranges.last().unwrap().extent > range.extent);
        transaction.commit().await.expect("commit failed");

        check_allocations(&allocator, &device_ranges).await;
    }

    #[fuchsia_async::run_singlethreaded(test)]
    async fn test_mark_for_deletion() {
        const STORE_OBJECT_ID: u64 = 99;
        let (fs, allocator) = test_fs().await;

        // Allocate some stuff.
        let initial_allocated_bytes = allocator.get_allocated_bytes();
        let initial_allocations = collect_allocations(&allocator).await;
        let mut device_ranges = initial_allocations.clone();
        let mut transaction = fs
            .root_store()
            .new_transaction(lock_keys![], Options::default())
            .await
            .expect("new failed");
        // Note we have a cap on individual allocation length so we allocate over multiple mutation.
        for _ in 0..15 {
            device_ranges.push(
                allocator
                    .allocate(&mut transaction, STORE_OBJECT_ID, 100 * fs.block_size())
                    .await
                    .expect("allocate failed"),
            );
            device_ranges.push(
                allocator
                    .allocate(&mut transaction, STORE_OBJECT_ID, 100 * fs.block_size())
                    .await
                    .expect("allocate2 failed"),
            );
        }
        transaction.commit().await.expect("commit failed");
        check_allocations(&allocator, &device_ranges).await;

        assert_eq!(
            allocator.get_allocated_bytes(),
            initial_allocated_bytes + fs.block_size() * 3000
        );

        // Mark for deletion.
        let mut transaction = fs
            .root_store()
            .new_transaction(lock_keys![], Options::default())
            .await
            .expect("new failed");
        allocator.mark_for_deletion(&mut transaction, STORE_OBJECT_ID);
        transaction.commit().await.expect("commit failed");

        // cladefs: expect that allocated bytes is updated immediately, and the owner's allocations
        // ignored, but its extents are only dead: they are freed once the device is flushed.
        assert_eq!(allocator.get_allocated_bytes(), initial_allocated_bytes);
        check_allocations(&allocator, &initial_allocations).await;
        assert_eq!(allocator.dead_extents().len(), 30);

        // Allocate more space than we have until we free the mark_for_deletion space.
        // This should force a flush on allocate(). (1500 * 3 > test_fs size of 4096 blocks).
        device_ranges.clear();

        let mut transaction = fs
            .root_store()
            .new_transaction(lock_keys![], Options::default())
            .await
            .expect("new failed");
        let target_bytes = 1500 * fs.block_size();
        while device_ranges.iter().map(|x| x.len()).sum::<u64>() != target_bytes {
            let len = std::cmp::min(
                target_bytes - device_ranges.iter().map(|x| x.len()).sum::<u64>(),
                100 * fs.block_size(),
            );
            device_ranges.push(
                allocator.allocate(&mut transaction, 100, len).await.expect("allocate failed"),
            );
        }
        transaction.commit().await.expect("commit failed");
        assert!(allocator.dead_extents().is_empty());

        // Have the deleted ranges cleaned up.
        allocator.flush().await.expect("flush failed");

        // The flush above seems to trigger an allocation for the allocator itself.
        // We will just check that we have the right size for the owner we care about.

        assert!(!allocator.get_owner_allocated_bytes().contains_key(&STORE_OBJECT_ID));
        assert_eq!(*allocator.get_owner_allocated_bytes().get(&100).unwrap(), target_bytes,);
        assert!(allocator.info().marked_for_deletion.is_empty());
    }

    async fn create_file(store: &Arc<ObjectStore>, size: usize) {
        let root_directory =
            Directory::open(store, store.root_directory_object_id()).await.expect("open failed");

        let mut transaction = store
            .filesystem()
            .root_store()
            .new_transaction(
                lock_keys![LockKey::object(
                    store.store_object_id(),
                    store.root_directory_object_id()
                )],
                Options::default(),
            )
            .await
            .expect("new_transaction failed");
        let file = root_directory
            .create_child_file(&mut transaction, &format!("foo {}", size))
            .await
            .expect("create_child_file failed");
        transaction.commit().await.expect("commit failed");

        let buffer = file.allocate_buffer(size).await;

        // Append some data to it.
        let mut transaction = file
            .new_transaction_with_options(Options {
                borrow_metadata_space: true,
                ..Default::default()
            })
            .await
            .expect("new_transaction_with_options failed");
        file.txn_write(&mut transaction, 0, buffer.as_ref()).await.expect("txn_write failed");
        transaction.commit().await.expect("commit failed");
    }

    #[fuchsia_async::run_singlethreaded(test)]
    async fn test_replay_with_deleted_store_and_compaction() {
        let (fs, _) = test_fs().await;

        const FILE_SIZE: usize = 10_000_000;

        let mut store_id = {
            let root_vol = root_volume(fs.clone()).await.expect("root_volume failed");
            let store = root_vol
                .new_volume("vol", NewChildStoreOptions::default())
                .await
                .expect("new_volume failed");

            create_file(&store, FILE_SIZE).await;
            store.store_object_id()
        };

        fs.close().await.expect("close failed");
        let device = fs.take_device().await;
        device.reopen(false);

        let mut fs = FxFilesystemBuilder::new().open(device).await.expect("open failed");

        // Compact so that when we replay the transaction to delete the store won't find any
        // mutations.
        fs.journal().force_compact().await.expect("compact failed");

        for _ in 0..2 {
            {
                let root_vol = root_volume(fs.clone()).await.expect("root_volume failed");

                let transaction = fs
                    .root_store()
                    .new_transaction(
                        lock_keys![
                            LockKey::object(
                                root_vol.volume_directory().store().store_object_id(),
                                root_vol.volume_directory().object_id(),
                            ),
                            LockKey::flush(store_id)
                        ],
                        Options { borrow_metadata_space: true, ..Default::default() },
                    )
                    .await
                    .expect("new_transaction failed");
                root_vol
                    .delete_volume("vol", transaction, || {})
                    .await
                    .expect("delete_volume failed");

                let store = root_vol
                    .new_volume("vol", NewChildStoreOptions::default())
                    .await
                    .expect("new_volume failed");
                create_file(&store, FILE_SIZE).await;
                store_id = store.store_object_id();
            }

            fs.close().await.expect("close failed");
            let device = fs.take_device().await;
            device.reopen(false);

            fs = FxFilesystemBuilder::new().open(device).await.expect("open failed");
        }

        fsck(fs.clone()).await.expect("fsck failed");
        fs.close().await.expect("close failed");
    }

    #[fuchsia_async::run(4, test)]
    async fn test_compaction_delete_race() {
        let (fs, _allocator) = test_fs().await;

        {
            const FILE_SIZE: usize = 10_000_000;

            let root_vol = root_volume(fs.clone()).await.expect("root_volume failed");
            let store = root_vol
                .new_volume("vol", NewChildStoreOptions::default())
                .await
                .expect("new_volume failed");

            create_file(&store, FILE_SIZE).await;

            // Race compaction with deleting a store.
            let fs_clone = fs.clone();

            // Even though the executor has 4 threads, it's hard to get it to run with
            // multiple threads.
            let executor_tasks = testing::force_executor_threads_to_run(4).await;

            let task = fasync::Task::spawn(async move {
                fs_clone.journal().force_compact().await.expect("compact failed");
            });

            // We don't need the executor tasks any more.
            drop(executor_tasks);

            // This range is chosen such that it caused this test to fail after quite a low number
            // of iterations for the bug that this test was introduced for.
            let sleep = rand::random_range(3000..6000);
            std::thread::sleep(std::time::Duration::from_micros(sleep));
            log::info!("sleep {sleep}us");

            let transaction = fs
                .root_store()
                .new_transaction(
                    lock_keys![
                        LockKey::object(
                            root_vol.volume_directory().store().store_object_id(),
                            root_vol.volume_directory().object_id(),
                        ),
                        LockKey::flush(store.store_object_id())
                    ],
                    Options { borrow_metadata_space: true, ..Default::default() },
                )
                .await
                .expect("new_transaction failed");
            root_vol.delete_volume("vol", transaction, || {}).await.expect("delete_volume failed");

            task.await;
        }

        fs.journal().force_compact().await.expect("compact failed");
        fs.close().await.expect("close failed");

        let device = fs.take_device().await;
        device.reopen(false);

        let fs = FxFilesystemBuilder::new().open(device).await.expect("open failed");
        fsck(fs.clone()).await.expect("fsck failed");
        fs.close().await.expect("close failed");
    }

    #[fuchsia_async::run_singlethreaded(test)]
    async fn test_delete_multiple_volumes() {
        let (mut fs, _) = test_fs().await;

        for _ in 0..50 {
            {
                let root_vol = root_volume(fs.clone()).await.expect("root_volume failed");
                let store = root_vol
                    .new_volume("vol", NewChildStoreOptions::default())
                    .await
                    .expect("new_volume failed");

                create_file(&store, 1_000_000).await;

                let transaction = fs
                    .root_store()
                    .new_transaction(
                        lock_keys![
                            LockKey::object(
                                root_vol.volume_directory().store().store_object_id(),
                                root_vol.volume_directory().object_id(),
                            ),
                            LockKey::flush(store.store_object_id())
                        ],
                        Options { borrow_metadata_space: true, ..Default::default() },
                    )
                    .await
                    .expect("new_transaction failed");
                root_vol
                    .delete_volume("vol", transaction, || {})
                    .await
                    .expect("delete_volume failed");

                fs.allocator().flush().await.expect("flush failed");
            }

            fs.close().await.expect("close failed");
            let device = fs.take_device().await;
            device.reopen(false);

            fs = FxFilesystemBuilder::new().open(device).await.expect("open failed");
        }

        fsck(fs.clone()).await.expect("fsck failed");
        fs.close().await.expect("close failed");
    }

    /// cladefs: the device's capacity changes while mounted: it grows, and shrinks no lower than
    /// what the allocator holds, which allocations then fit within.
    #[fuchsia_async::run_singlethreaded(test)]
    async fn test_device_size_changes() {
        const STORE_OBJECT_ID: u64 = 99;
        let (fs, allocator) = test_fs().await;
        let size = allocator.get_disk_bytes();
        let mut transaction = fs
            .root_store()
            .new_transaction(lock_keys![], Options::default())
            .await
            .expect("new failed");
        allocator
            .allocate(&mut transaction, STORE_OBJECT_ID, 100 * fs.block_size())
            .await
            .expect("allocate failed");
        transaction.commit().await.expect("commit failed");
        // What it holds, reservations included, in whole blocks.
        let held = allocator.get_used_bytes().0.next_multiple_of(fs.block_size().get());

        allocator.set_device_size(2 * size).expect("grow");
        assert_eq!(allocator.get_disk_bytes(), 2 * size);
        let refused = allocator.set_device_size(held - fs.block_size()).expect_err("shrink");
        assert!(crate::errors::FxfsError::NoSpace.matches(&refused), "{refused:?}");
        assert_eq!(allocator.get_disk_bytes(), 2 * size);
        allocator.set_device_size(held).expect("shrink to what it holds");
        assert_eq!(allocator.get_disk_bytes(), held);
        // Nothing more fits: not even a transaction's reservation.
        let full = fs.root_store().new_transaction(lock_keys![], Options::default()).await;
        assert!(crate::errors::FxfsError::NoSpace.matches(&full.err().expect("no room")));
        allocator.set_device_size(size).expect("grow again");
        fs.root_store()
            .new_transaction(lock_keys![], Options::default())
            .await
            .expect("room again");
    }

    /// Commits a transaction allocating `len` bytes for a store, in as many extents as that takes,
    /// and returns the allocations.
    async fn commit_allocations(fs: &OpenFxFilesystem, len: u64) -> Vec<ExtentRange> {
        let mut transaction = fs
            .root_store()
            .new_transaction(lock_keys![], Options::default())
            .await
            .expect("new failed");
        let mut ranges = Vec::new();
        let mut allocated = 0;
        while allocated < len {
            let range = fs
                .allocator()
                .allocate(&mut transaction, 99, len - allocated)
                .await
                .expect("allocate failed");
            allocated += range.len();
            ranges.push(range);
        }
        transaction.commit().await.expect("commit failed");
        ranges
    }

    /// cladefs: a filesystem shrunk below what it had allocated when the allocator's tree was last
    /// compacted, though not below what it holds, mounts again on the smaller device: the mount
    /// checks the bytes allocated as replay leaves them, not as that compaction recorded them.
    #[fuchsia_async::run_singlethreaded(test)]
    async fn test_remount_after_a_shrink() {
        const STORE_OBJECT_ID: u64 = 99;
        let (fs, allocator) = test_fs().await;
        // Grown past the device, which is as large as the shrink below leaves the store.
        let size = allocator.get_disk_bytes();
        allocator.set_device_size(2 * size).expect("grow");
        let ranges = commit_allocations(&fs, size + size / 2).await;
        allocator.flush().await.expect("flush failed");
        assert_eq!(allocator.info().allocated_bytes[&STORE_OBJECT_ID], size + size / 2);

        let mut transaction = fs
            .root_store()
            .new_transaction(lock_keys![], Options::default())
            .await
            .expect("new failed");
        for range in ranges {
            allocator
                .deallocate(&mut transaction, STORE_OBJECT_ID, range)
                .await
                .expect("deallocate failed");
        }
        transaction.commit().await.expect("commit failed");
        // Freed, the extents leave room for the shrink.
        flush_device(&fs).await;
        allocator.set_device_size(size).expect("shrink");
        fs.close().await.expect("close failed");

        let device = fs.take_device().await;
        device.reopen(false);
        let fs = FxFilesystemBuilder::new().open(device).await.expect("open failed");
        assert_eq!(fs.allocator().get_disk_bytes(), size);
        assert_eq!(fs.allocator().get_owner_allocated_bytes().get(&STORE_OBJECT_ID), Some(&0));
        fsck(fs.clone()).await.expect("fsck failed");
        fs.close().await.expect("close failed");
    }

    /// cladefs: a mount refuses a device smaller than the bytes allocated, as replay leaves them,
    /// though the allocator's tree, when last compacted, recorded fewer.
    #[fuchsia_async::run_singlethreaded(test)]
    async fn test_mount_refuses_a_device_smaller_than_what_is_allocated() {
        let (fs, allocator) = test_fs().await;
        let size = allocator.get_disk_bytes();
        allocator.set_device_size(2 * size).expect("grow");
        commit_allocations(&fs, size + size / 2).await;
        fs.close().await.expect("close failed");

        let device = fs.take_device().await;
        device.reopen(false);
        let refused = FxFilesystemBuilder::new().open(device).await.err().expect("opened");
        assert!(crate::errors::FxfsError::Inconsistent.matches(&refused), "{refused:?}");
        assert!(
            format!("{refused:?}").contains("Allocated bytes exceeds device size"),
            "{refused:?}"
        );
    }

    #[fuchsia_async::run_singlethreaded(test)]
    async fn test_allocate_free_reallocate() {
        const STORE_OBJECT_ID: u64 = 99;
        let (fs, allocator) = test_fs().await;

        // Allocate some stuff.
        let mut device_ranges = Vec::new();
        let mut transaction = fs
            .root_store()
            .new_transaction(lock_keys![], Options::default())
            .await
            .expect("new failed");
        for _ in 0..30 {
            device_ranges.push(
                allocator
                    .allocate(&mut transaction, STORE_OBJECT_ID, 100 * fs.block_size())
                    .await
                    .expect("allocate failed"),
            );
        }
        transaction.commit().await.expect("commit failed");

        assert_eq!(
            fs.block_size() * 3000,
            *allocator.get_owner_allocated_bytes().entry(STORE_OBJECT_ID).or_default()
        );

        // Delete it all.
        let mut transaction = fs
            .root_store()
            .new_transaction(lock_keys![], Options::default())
            .await
            .expect("new failed");
        for range in std::mem::replace(&mut device_ranges, Vec::new()) {
            allocator.deallocate(&mut transaction, STORE_OBJECT_ID, range).await.expect("dealloc");
        }
        transaction.commit().await.expect("commit failed");

        assert_eq!(0, *allocator.get_owner_allocated_bytes().entry(STORE_OBJECT_ID).or_default());

        // Allocate some more stuff. Due to storage pressure, this requires us to flush device
        // before the above extents are freed.
        let mut transaction = fs
            .root_store()
            .new_transaction(lock_keys![], Options::default())
            .await
            .expect("new failed");
        let target_len = 1500 * fs.block_size();
        while device_ranges.iter().map(|i| i.len()).sum::<u64>() != target_len {
            let len = target_len - device_ranges.iter().map(|i| i.len()).sum::<u64>();
            device_ranges.push(
                allocator
                    .allocate(&mut transaction, STORE_OBJECT_ID, len)
                    .await
                    .expect("allocate failed"),
            );
        }
        transaction.commit().await.expect("commit failed");

        assert_eq!(
            fs.block_size() * 1500,
            *allocator.get_owner_allocated_bytes().entry(STORE_OBJECT_ID).or_default()
        );
    }

    #[fuchsia_async::run_singlethreaded(test)]
    async fn test_flush() {
        const STORE_OBJECT_ID: u64 = 99;

        let mut device_ranges = Vec::new();
        let device = {
            let (fs, allocator) = test_fs().await;
            let mut transaction = fs
                .root_store()
                .new_transaction(lock_keys![], Options::default())
                .await
                .expect("new failed");
            for _ in 0..3 {
                device_ranges.push(
                    allocator
                        .allocate(&mut transaction, STORE_OBJECT_ID, fs.block_size().get())
                        .await
                        .expect("allocate failed"),
                );
            }
            transaction.commit().await.expect("commit failed");

            allocator.flush().await.expect("flush failed");

            fs.close().await.expect("close failed");
            fs.take_device().await
        };

        device.reopen(false);
        let fs = FxFilesystemBuilder::new().open(device).await.expect("open failed");
        let allocator = fs.allocator();

        let allocated = collect_allocations(&allocator).await;

        // Make sure the ranges we allocated earlier are still allocated.
        for i in &device_ranges {
            let mut overlapping = 0;
            for j in &allocated {
                overlapping += overlap(i, j);
            }
            assert_eq!(overlapping, i.len(), "Range {i:?} not allocated");
        }

        let mut transaction = fs
            .root_store()
            .new_transaction(lock_keys![], Options::default())
            .await
            .expect("new failed");
        let range = allocator
            .allocate(&mut transaction, STORE_OBJECT_ID, fs.block_size().get())
            .await
            .expect("allocate failed");

        // Make sure the extent just minted is new.
        for r in &allocated {
            assert!(r.extent < range.extent, "{r:?} isn't before {range:?}");
        }
        transaction.commit().await.expect("commit failed");
    }

    #[fuchsia_async::run_singlethreaded(test)]
    async fn test_dropped_transaction() {
        const STORE_OBJECT_ID: u64 = 99;
        let (fs, allocator) = test_fs().await;
        let allocated_range = {
            let mut transaction = fs
                .root_store()
                .new_transaction(lock_keys![], Options::default())
                .await
                .expect("new_transaction failed");
            allocator
                .allocate(&mut transaction, STORE_OBJECT_ID, fs.block_size().get())
                .await
                .expect("allocate failed")
        };
        // After dropping the transaction and attempting to allocate again, we should end up with
        // as much, because the reservation should have been released, in the next extent: the
        // dropped transaction's is dead.
        let mut transaction = fs
            .root_store()
            .new_transaction(lock_keys![], Options::default())
            .await
            .expect("new_transaction failed");
        let range = allocator
            .allocate(&mut transaction, STORE_OBJECT_ID, fs.block_size().get())
            .await
            .expect("allocate failed");
        assert_eq!(
            range,
            ExtentRange::new(
                ExtentId::new(DEFAULT_CELL, allocated_range.extent.sequence + 1),
                allocated_range.range
            )
        );
        assert_eq!(allocator.dead_extents(), vec![allocated_range.extent]);
    }

    #[fuchsia_async::run_singlethreaded(test)]
    async fn test_allocated_bytes() {
        const STORE_OBJECT_ID: u64 = 99;
        let (fs, allocator) = test_fs().await;

        let initial_allocated_bytes = allocator.get_allocated_bytes();

        // Verify allocated_bytes reflects allocation changes.
        let allocated_bytes = initial_allocated_bytes + fs.block_size();
        let allocated_range = {
            let mut transaction = fs
                .root_store()
                .new_transaction(lock_keys![], Options::default())
                .await
                .expect("new_transaction failed");
            let range = allocator
                .allocate(&mut transaction, STORE_OBJECT_ID, fs.block_size().get())
                .await
                .expect("allocate failed");
            transaction.commit().await.expect("commit failed");
            assert_eq!(allocator.get_allocated_bytes(), allocated_bytes);
            range
        };

        {
            let mut transaction = fs
                .root_store()
                .new_transaction(lock_keys![], Options::default())
                .await
                .expect("new_transaction failed");
            allocator
                .allocate(&mut transaction, STORE_OBJECT_ID, fs.block_size().get())
                .await
                .expect("allocate failed");

            // Prior to committing, the count of allocated bytes shouldn't change.
            assert_eq!(allocator.get_allocated_bytes(), allocated_bytes);
        }

        // After dropping the prior transaction, the allocated bytes still shouldn't have changed.
        assert_eq!(allocator.get_allocated_bytes(), allocated_bytes);

        // Verify allocated_bytes reflects deallocations.
        let deallocate_range = ExtentRange::new(
            allocated_range.extent,
            allocated_range.range.start + 20..allocated_range.range.end - 20,
        );
        let mut transaction = fs
            .root_store()
            .new_transaction(lock_keys![], Options::default())
            .await
            .expect("new failed");
        allocator
            .deallocate(&mut transaction, STORE_OBJECT_ID, deallocate_range)
            .await
            .expect("deallocate failed");

        // Before committing, there should be no change.
        assert_eq!(allocator.get_allocated_bytes(), allocated_bytes);

        transaction.commit().await.expect("commit failed");

        // After committing, all but 40 bytes should remain allocated.
        assert_eq!(allocator.get_allocated_bytes(), initial_allocated_bytes + 40);
    }

    #[fuchsia_async::run_singlethreaded(test)]
    async fn test_cleanup_removed_owner() {
        const STORE_OBJECT_ID: u64 = 99;
        let device = {
            let (fs, allocator) = test_fs().await;

            assert!(!allocator.get_owner_allocated_bytes().contains_key(&STORE_OBJECT_ID));
            {
                let mut transaction = fs
                    .root_store()
                    .new_transaction(lock_keys![], Options::default())
                    .await
                    .unwrap();
                allocator
                    .allocate(&mut transaction, STORE_OBJECT_ID, fs.block_size().get())
                    .await
                    .expect("Allocating")
                    .range;
                transaction.commit().await.expect("Committing.");
            }
            allocator.flush().await.expect("Flushing");
            assert!(allocator.get_owner_allocated_bytes().contains_key(&STORE_OBJECT_ID));
            {
                let mut transaction = fs
                    .root_store()
                    .new_transaction(lock_keys![], Options::default())
                    .await
                    .unwrap();
                allocator.mark_for_deletion(&mut transaction, STORE_OBJECT_ID);
                transaction.commit().await.expect("Committing.");
            }
            assert!(!allocator.get_owner_allocated_bytes().contains_key(&STORE_OBJECT_ID));
            fs.close().await.expect("Closing");
            fs.take_device().await
        };

        device.reopen(false);
        let fs = FxFilesystemBuilder::new().open(device).await.expect("open failed");
        let allocator = fs.allocator();
        assert!(!allocator.get_owner_allocated_bytes().contains_key(&STORE_OBJECT_ID));
    }

    #[fuchsia_async::run_singlethreaded(test)]
    async fn test_allocation_with_reservation_not_multiple_of_block_size() {
        const STORE_OBJECT_ID: u64 = 99;
        let (fs, allocator) = test_fs().await;

        // Reserve an amount that isn't a multiple of the block size.
        const RESERVATION_AMOUNT: u64 = TRANSACTION_METADATA_MAX_AMOUNT + 5000;
        let reservation =
            allocator.clone().reserve(Some(STORE_OBJECT_ID), RESERVATION_AMOUNT).unwrap();

        let mut transaction = fs
            .root_store()
            .new_transaction(
                lock_keys![],
                Options { allocator_reservation: Some(&reservation), ..Options::default() },
            )
            .await
            .expect("new failed");

        let range = allocator
            .allocate(
                &mut transaction,
                STORE_OBJECT_ID,
                fs.block_size().align_up(RESERVATION_AMOUNT).unwrap(),
            )
            .await
            .expect("allocate faiiled")
            .range;
        assert!(fs.block_size().is_aligned(range.end - range.start));

        println!("{}", range.end - range.start);
    }

    /// cladefs: extents that die in transactions the journal holds, whose frees a crash may have
    /// lost, are freed after replay, with the next flush.
    #[fuchsia_async::run_singlethreaded(test)]
    async fn test_replay_frees_dead_extents() {
        const STORE_OBJECT_ID: u64 = 99;
        let fail_frees = Arc::new(AtomicBool::new(false));
        let mut device = FakeDevice::new(4096, 4096);
        device.set_op_callback({
            let fail_frees = fail_frees.clone();
            move |op| {
                if matches!(op, Op::Free) && fail_frees.load(Ordering::Relaxed) {
                    anyhow::bail!("freeing fails");
                }
                Ok(())
            }
        });
        let fs = FxFilesystem::new_empty(DeviceHolder::new(device)).await.expect("new failed");
        let allocator = fs.allocator();
        let mut transaction = fs
            .root_store()
            .new_transaction(lock_keys![], Options::default())
            .await
            .expect("new failed");
        let range = allocator
            .allocate(&mut transaction, STORE_OBJECT_ID, fs.block_size().get())
            .await
            .expect("allocate failed");
        transaction.commit().await.expect("commit failed");
        let device = fs.device();
        {
            let buffer = device.allocate_buffer(fs.block_size().get() as usize).await;
            device.write(range.extent, 0, buffer.as_ref()).await.expect("write failed");
        }

        // The deallocation is flushed, but the free fails, as if a crash came first.
        fail_frees.store(true, Ordering::Relaxed);
        let mut transaction = fs
            .root_store()
            .new_transaction(lock_keys![], Options::default())
            .await
            .expect("new failed");
        allocator
            .deallocate(&mut transaction, STORE_OBJECT_ID, range.clone())
            .await
            .expect("deallocate failed");
        transaction.commit().await.expect("commit failed");
        fs.sync(SyncOptions { flush_device: true, ..Default::default() })
            .await
            .expect_err("freeing succeeded");
        assert_eq!(allocator.dead_extents(), vec![range.extent]);
        assert!(device_holds(&device, range.extent).await);
        let snapshot = device.snapshot().expect("snapshot failed");
        drop(device);
        fail_frees.store(false, Ordering::Relaxed);
        fs.close().await.expect("close failed");

        // The extent dies in replay, which found its deallocation on the device, and is freed.
        let fs = FxFilesystemBuilder::new().open(snapshot).await.expect("open failed");
        assert_eq!(fs.allocator().dead_extents(), vec![]);
        assert!(!device_holds(&fs.device(), range.extent).await);
        fs.close().await.expect("close failed");
    }

    /// cladefs: a sync that frees in the background returns with the extents its flush let die
    /// still dead; the next flush waits for their frees.
    #[fuchsia_async::run_singlethreaded(test)]
    async fn test_background_frees_finish_before_the_next_flush() {
        const STORE_OBJECT_ID: u64 = 99;
        // Calm: an awkward device may be done with the frees before the test looks.
        let device = DeviceHolder::new(FakeDevice::new(4096, 4096).calm());
        let fs = FxFilesystem::new_empty(device).await.expect("new_empty failed");
        let allocator = fs.allocator();
        let mut transaction = fs
            .root_store()
            .new_transaction(lock_keys![], Options::default())
            .await
            .expect("new failed");
        let range = allocator
            .allocate(&mut transaction, STORE_OBJECT_ID, fs.block_size().get())
            .await
            .expect("allocate failed");
        transaction.commit().await.expect("commit failed");
        let device = fs.device();
        {
            let buffer = device.allocate_buffer(fs.block_size().get() as usize).await;
            device.write(range.extent, 0, buffer.as_ref()).await.expect("write failed");
        }
        let mut transaction = fs
            .root_store()
            .new_transaction(lock_keys![], Options::default())
            .await
            .expect("new failed");
        allocator
            .deallocate(&mut transaction, STORE_OBJECT_ID, range.clone())
            .await
            .expect("deallocate failed");
        transaction.commit().await.expect("commit failed");

        let background =
            || SyncOptions { flush_device: true, background_frees: true, ..Default::default() };
        fs.sync(background()).await.expect("sync failed");
        assert_eq!(allocator.dead_extents(), vec![range.extent]);
        assert!(device_holds(&device, range.extent).await);

        fs.sync(background()).await.expect("sync failed");
        assert_eq!(allocator.dead_extents(), vec![]);
        assert!(!device_holds(&device, range.extent).await);
        drop(device);
        fs.close().await.expect("close failed");
    }

    /// A test waiting for the device's next op that `matches` matches.
    struct Waiting {
        matches: fn(&Op) -> bool,
        sender: oneshot::Sender<()>,
    }

    /// Tells a test of the device's next op it waits for (`FakeDevice::set_op_callback`).
    #[derive(Clone, Default)]
    struct NextOp(Arc<fuchsia_sync::Mutex<Option<Waiting>>>);

    impl NextOp {
        /// Waits for the next op `matches` matches, from now on.
        fn wait_for(&self, matches: fn(&Op) -> bool) -> oneshot::Receiver<()> {
            let (sender, receiver) = oneshot::channel();
            *self.0.lock() = Some(Waiting { matches, sender });
            receiver
        }

        /// Tells the test of `op`, if it waits for it.
        fn saw(&self, op: &Op) {
            let mut waiting = self.0.lock();
            if waiting.as_ref().is_some_and(|waiting| (waiting.matches)(op)) {
                let Waiting { sender, .. } = waiting.take().unwrap();
                // The test may have stopped waiting.
                let _ = sender.send(());
            }
        }
    }

    /// cladefs: a compaction while frees are in flight, as an extent store's are over their round
    /// trips, keeps their extents dying in the info it writes: a crash once the compaction is on
    /// the device, and before the frees are, leaves them to the mount to free again, not leaked
    /// (TASK-79.22).
    #[fuchsia_async::run_singlethreaded(test)]
    async fn test_compaction_during_frees_keeps_their_extents_dying() {
        let frees = Arc::new(futures::lock::Mutex::new(()));
        let next_op = NextOp::default();
        let mut device = FakeDevice::new(4096, 4096).with_frees_held_by(frees.clone());
        device.set_op_callback({
            let next_op = next_op.clone();
            move |op| {
                next_op.saw(&op);
                Ok(())
            }
        });
        let fs = FxFilesystem::new_empty(DeviceHolder::new(device)).await.expect("new failed");
        let range = commit_allocation(&fs).await;
        let device = fs.device();
        {
            let buffer = device.allocate_buffer(fs.block_size().get() as usize).await;
            device.write(range.extent, 0, buffer.as_ref()).await.expect("write failed");
        }
        commit_deallocation(&fs, range.clone()).await;

        // The device's flush lets the extent's free begin, in the background, held in flight.
        let held = frees.lock().await;
        let freeing = next_op.wait_for(|op| matches!(op, Op::Free));
        fs.sync(SyncOptions { flush_device: true, background_frees: true, ..Default::default() })
            .await
            .expect("sync failed");
        freeing.await.expect("no free began");
        fs.allocator().flush().await.expect("flush failed");

        // A crash once the journal is on the device as far as the compaction, before the free.
        let written = next_op.wait_for(|op| matches!(op, Op::PostBarrier));
        let sync = fasync::Task::spawn({
            let fs = fs.clone();
            async move { fs.sync(SyncOptions { flush_device: true, ..Default::default() }).await }
        });
        written.await.expect("the journal wasn't written");
        let crashed = device.snapshot().expect("snapshot failed");
        drop(held);
        sync.await.expect("sync failed");
        drop(device);
        fs.close().await.expect("close failed");

        let fs = FxFilesystemBuilder::new().open(crashed).await.expect("open failed");
        assert!(!device_holds(&fs.device(), range.extent).await, "{range:?}'s extent leaked");
        fs.close().await.expect("close failed");
    }

    /// cladefs: the allocator's info holds the extents dying, however many: more than a record of the
    /// default size holds, as removing many files at once leaves.
    #[test]
    fn test_info_with_many_extents_dying() {
        use crate::serialized_types::VersionedLatest;
        let info = super::AllocatorInfo {
            dying: (0..5000).map(|i| extent(1 << 40 | i)).collect(),
            ..Default::default()
        };
        let mut serialized = Vec::new();
        info.serialize_with_version(&mut serialized).expect("serialize failed");
        let (read, _version) =
            super::AllocatorInfo::deserialize_with_version(&mut std::io::Cursor::new(serialized))
                .expect("deserialize failed");
        assert_eq!(read.dying, info.dying);
    }

    /// cladefs: a crash may leave extents written whose transactions were lost: they are freed after
    /// replay, and their sequence numbers aren't minted again.
    #[fuchsia_async::run_singlethreaded(test)]
    async fn test_orphans_are_freed() {
        let (fs, allocator) = test_fs().await;
        let next_sequence = allocator.inner.lock().extents.next_sequence();
        fs.close().await.expect("close failed");
        let device = fs.take_device().await;
        device.reopen(false);
        let orphans = [extent(next_sequence), extent(next_sequence + 2)];
        let buffer = device.allocate_buffer(device.block_size() as usize).await;
        for orphan in orphans {
            device.write(orphan, 0, buffer.as_ref()).await.expect("write failed");
        }
        drop(buffer);

        // The orphans die, with the sequence numbers between them, which the device may hold too,
        // and the mount frees them: they take room on the device that nothing counts.
        let fs = FxFilesystemBuilder::new().open(device).await.expect("open failed");
        assert_eq!(fs.allocator().dead_extents(), vec![]);
        for orphan in orphans {
            assert!(!device_holds(&fs.device(), orphan).await, "{orphan:?} isn't freed");
        }
        // Past them, and past the floor, which may have moved on as the device reopened.
        let range = commit_allocation(&fs).await;
        assert!(range.extent.sequence >= next_sequence + 3, "minted {range:?}");
        fs.close().await.expect("close failed");
    }

    /// cladefs: transactions commit in no particular order, so that one lost may have minted its
    /// extent before one replay finds did: its extent is an orphan too, below the sequence numbers
    /// the journal holds, and was left on the device for good.
    #[fuchsia_async::run_singlethreaded(test)]
    async fn test_orphans_minted_before_a_later_commit_are_freed() {
        let (fs, allocator) = test_fs().await;
        let root_store = fs.root_store();
        let mut lost = root_store
            .new_transaction(lock_keys![], Options::default())
            .await
            .expect("new_transaction failed");
        let orphan = allocator
            .allocate(&mut lost, root_store.store_object_id(), fs.block_size().get())
            .await
            .expect("allocate failed");
        let device = fs.device();
        let buffer = device.allocate_buffer(device.block_size() as usize).await;
        device.write(orphan.extent, 0, buffer.as_ref()).await.expect("write failed");
        let later = commit_allocation(&fs).await;
        assert!(later.extent.sequence > orphan.extent.sequence);
        device.write(later.extent, 0, buffer.as_ref()).await.expect("write failed");
        drop(buffer);
        fs.sync(SyncOptions { flush_device: true, ..Default::default() })
            .await
            .expect("sync failed");
        let crashed = fs.device().snapshot().expect("snapshot failed");
        drop(lost);
        drop(root_store);
        fs.close().await.expect("close failed");

        crashed.reopen(false);
        let fs = FxFilesystemBuilder::new().open(crashed).await.expect("open failed");
        assert!(!device_holds(&fs.device(), orphan.extent).await, "{orphan:?} isn't freed");
        assert!(device_holds(&fs.device(), later.extent).await, "{later:?} was freed");
        fs.close().await.expect("close failed");
    }

    /// An allocation of a block a transaction not yet committed holds, its block written, after
    /// the commit of a later one, in a filesystem whose allocator is then compacted, as a mount
    /// then finds its next sequence number past the first.
    async fn allocation_across_a_compaction<'a>(
        fs: &'a OpenFxFilesystem,
        allocator: &Arc<Allocator>,
    ) -> (Transaction<'a>, ExtentRange) {
        let mut transaction = fs
            .root_store()
            .new_transaction(lock_keys![], Options::default())
            .await
            .expect("new_transaction failed");
        let range = allocator
            .allocate(&mut transaction, 99, fs.block_size().get())
            .await
            .expect("allocate failed");
        let device = fs.device();
        let buffer = device.allocate_buffer(device.block_size() as usize).await;
        device.write(range.extent, 0, buffer.as_ref()).await.expect("write failed");
        drop(buffer);
        let later = commit_allocation(fs).await;
        assert!(later.extent.sequence > range.extent.sequence);
        allocator.flush().await.expect("flush failed");
        (transaction, range)
    }

    /// cladefs: an extent minted before a compaction, whose transaction a crash loses after it, is
    /// below the sequence numbers the compaction recorded: an orphan a mount frees all the same.
    #[fuchsia_async::run_singlethreaded(test)]
    async fn test_orphans_minted_before_a_compaction_are_freed() {
        let (fs, allocator) = test_fs().await;
        let (lost, orphan) = allocation_across_a_compaction(&fs, &allocator).await;
        fs.sync(SyncOptions { flush_device: true, ..Default::default() })
            .await
            .expect("sync failed");
        let crashed = fs.device().snapshot().expect("snapshot failed");
        drop(lost);
        fs.close().await.expect("close failed");

        crashed.reopen(false);
        let fs = FxFilesystemBuilder::new().open(crashed).await.expect("open failed");
        assert!(!device_holds(&fs.device(), orphan.extent).await, "{orphan:?} isn't freed");
        fs.close().await.expect("close failed");
    }

    /// cladefs: an extent minted before a compaction, whose transaction commits after it, is alive
    /// after a replay: that the compaction recorded it as possibly lost mustn't free it.
    #[fuchsia_async::run_singlethreaded(test)]
    async fn test_extents_committed_after_a_compaction_survive_replay() {
        let (fs, allocator) = test_fs().await;
        let (committed, range) = allocation_across_a_compaction(&fs, &allocator).await;
        committed.commit().await.expect("commit failed");
        fs.sync(SyncOptions { flush_device: true, ..Default::default() })
            .await
            .expect("sync failed");
        let crashed = fs.device().snapshot().expect("snapshot failed");
        fs.close().await.expect("close failed");

        crashed.reopen(false);
        let fs = FxFilesystemBuilder::new().open(crashed).await.expect("open failed");
        assert!(device_holds(&fs.device(), range.extent).await, "{range:?} was freed");
        assert_eq!(fs.allocator().dead_extents(), vec![]);
        assert!(fs.allocator().extents().contains_key(&range.extent), "{range:?} isn't alive");
        fs.close().await.expect("close failed");
    }

    /// cladefs: sequence numbers are the store's, and far apart: a mount looks for orphans among a
    /// bounded number of them, however far the device's are from those the tree holds. Every one
    /// between was sought once, at 2 GiB of them, and the guest panicked with no memory for them.
    #[fuchsia_async::run_singlethreaded(test)]
    async fn test_orphans_are_sought_among_few_sequence_numbers() {
        let (fs, _allocator) = test_fs().await;
        fs.close().await.expect("close failed");
        let device = fs.take_device().await;
        device.reopen(false);
        let far = extent(device.next_sequence().await.expect("next_sequence failed") + (1 << 40));
        let buffer = device.allocate_buffer(device.block_size() as usize).await;
        device.write(far, 0, buffer.as_ref()).await.expect("write failed");
        drop(buffer);

        let fs = FxFilesystemBuilder::new().open(device).await.expect("open failed");
        assert!(!device_holds(&fs.device(), far).await, "{far:?} isn't freed");
        assert_eq!(fs.allocator().dead_extents(), vec![]);
        fs.close().await.expect("close failed");
    }

    /// cladefs: the numbers a mount seeks orphans among may be numbers the device never held: a
    /// writer's range begun far past the last's, as a lease moved, the mount that follows one kills
    /// as many as it seeks, whose records, which no journal record pays for as a compaction's
    /// metadata reservation counts on, took more room than it held: the compaction failed with
    /// NoSpace, and the journal closed. The mount frees them, and seals that, before any compaction.
    #[fuchsia_async::run_singlethreaded(test)]
    async fn test_a_mount_leaves_a_compaction_nothing_of_the_numbers_it_sought() {
        let floor = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let device = FakeDevice::new(4096, 4096).calm().with_sequence_floor(floor.clone());
        let fs =
            FxFilesystem::new_empty(DeviceHolder::new(device)).await.expect("new_empty failed");
        fs.close().await.expect("close failed");
        let device = fs.take_device().await;
        device.reopen(false);
        floor.store(1 << 40, Ordering::Relaxed);
        let fs = FxFilesystemBuilder::new().open(device).await.expect("open failed");
        let range = commit_allocation(&fs).await;
        assert_eq!(range.extent, extent((1 << 40) + 32));
        {
            let device = fs.device();
            let buffer = device.allocate_buffer(device.block_size() as usize).await;
            device.write(range.extent, 0, buffer.as_ref()).await.expect("write failed");
        }
        fs.close().await.expect("close failed");
        let device = fs.take_device().await;
        device.reopen(false);

        let fs = FxFilesystemBuilder::new().open(device).await.expect("open failed");
        assert_eq!(fs.allocator().inner.lock().extents.dying(), vec![]);
        fs.close().await.expect("close failed");
    }

    /// A transaction making a shared allocation of a block for a store, and the allocation.
    async fn shared_allocation(fs: &OpenFxFilesystem) -> (Transaction<'_>, ExtentRange) {
        let mut transaction = fs
            .root_store()
            .new_transaction(lock_keys![], Options::default())
            .await
            .expect("new failed");
        let range = fs
            .allocator()
            .allocate_shared(&mut transaction, 99, fs.block_size().get())
            .await
            .expect("allocate failed");
        (transaction, range)
    }

    /// cladefs: a shared allocation dropped leaves its range of the staging extent taken, as the
    /// extent is written once and the next allocation in it starts past it: the extent takes it from
    /// the drop on, and it isn't free for another to take, whether the transaction had a
    /// reservation of its own or not. Given back, a reservation took it, and the next commit in the
    /// extent took it again: the filesystem held more than the device, and its next mount couldn't
    /// reserve its metadata (TASK-211).
    #[fuchsia_async::run_singlethreaded(test)]
    async fn test_a_shared_allocation_dropped_stays_taken() {
        for reserved in [false, true] {
            let (fs, allocator) = test_fs().await;
            let bs = fs.block_size().get();
            let reservation = allocator.clone().reserve(Some(99), 4 << 20).expect("reserve failed");
            let options = Options {
                allocator_reservation: reserved.then_some(&reservation),
                ..Default::default()
            };
            let mut dropped =
                fs.root_store().new_transaction(lock_keys![], options).await.expect("new failed");
            let first = allocator.allocate_shared(&mut dropped, 99, bs).await.expect("allocate");
            let options = Options {
                allocator_reservation: reserved.then_some(&reservation),
                ..Default::default()
            };
            let mut committed =
                fs.root_store().new_transaction(lock_keys![], options).await.expect("new failed");
            let second = allocator.allocate_shared(&mut committed, 99, bs).await.expect("allocate");
            assert_eq!(second, ExtentRange::new(first.extent, bs..2 * bs));
            // Whatever is free, a reservation takes.
            let free = allocator.get_disk_bytes() - allocator.get_used_bytes().0;
            let rest = allocator.clone().reserve(None, free).expect("reserve failed");
            let held = || {
                let (used, disk) = (allocator.get_used_bytes().0, allocator.get_disk_bytes());
                assert!(used <= disk, "{used} bytes held of {disk}, reserved: {reserved}");
            };
            drop(dropped);
            held();
            committed.commit().await.expect("commit failed");
            held();
            drop((rest, reservation));
            fs.close().await.expect("close failed");
        }
    }

    /// Commits a transaction deallocating `range` of a store.
    async fn commit_deallocation(fs: &OpenFxFilesystem, range: ExtentRange) {
        let mut transaction = fs
            .root_store()
            .new_transaction(lock_keys![], Options::default())
            .await
            .expect("new failed");
        fs.allocator().deallocate(&mut transaction, 99, range).await.expect("deallocate failed");
        transaction.commit().await.expect("commit failed");
    }

    /// cladefs: a shared allocation dropped leaves its range of the staging extent written, which the
    /// extent takes while it lives (TASK-211): after a remount too, as the device holds it. Taken
    /// only as far as its last allocation that committed, the filesystem held less than its device
    /// did, which a full device's compactions, which its metadata reservation promises room,
    /// would find (TASK-213). The journal records it at the next sync, which a mount replays, or a
    /// compaction keeps.
    #[fuchsia_async::run_singlethreaded(test)]
    async fn test_a_shared_extent_takes_what_was_dropped_in_it_after_a_remount() {
        for compacted in [false, true] {
            let (fs, _) = test_fs().await;
            let bs = fs.block_size().get();
            let write = async |fs: &OpenFxFilesystem, range: &ExtentRange| {
                let device = fs.device();
                let mut buffer = device.allocate_buffer(range.len() as usize).await;
                buffer.as_mut().fill(1);
                device.write(range.extent, range.range.start, buffer.as_ref()).await
            };
            let (committed, first) = shared_allocation(&fs).await;
            write(&fs, &first).await.expect("write failed");
            committed.commit().await.expect("commit failed");
            let (dropped, second) = shared_allocation(&fs).await;
            assert_eq!(second, ExtentRange::new(first.extent, bs..2 * bs));
            write(&fs, &second).await.expect("write failed");
            drop(dropped);
            if compacted {
                flush_device(&fs).await;
                fs.journal().force_compact().await.expect("compaction failed");
            }
            fs.close().await.expect("close failed");
            let device = fs.take_device().await;
            device.reopen(false);
            let fs = FxFilesystemBuilder::new().open(device).await.expect("open failed");
            let allocator = fs.allocator();
            assert_eq!(allocator.extent_size(first.extent), Some(2 * bs), "{compacted}");
            fs.close().await.expect("close failed");
        }
    }

    async fn flush_device(fs: &OpenFxFilesystem) {
        fs.sync(SyncOptions { flush_device: true, ..Default::default() })
            .await
            .expect("sync failed");
    }

    /// cladefs: shared allocations take the staging extent's blocks in turn, open on the device, until
    /// it is sealed; it outlives its allocations while it is the staging extent, and dies once it
    /// isn't, and is freed.
    #[fuchsia_async::run_singlethreaded(test)]
    async fn test_shared_allocations() {
        let (fs, allocator) = test_fs().await;
        let bs = fs.block_size().get();
        let (transaction, first) = shared_allocation(&fs).await;
        transaction.commit().await.expect("commit failed");
        let (transaction, second) = shared_allocation(&fs).await;
        transaction.commit().await.expect("commit failed");
        let staging = first.extent;
        assert_eq!(first, ExtentRange::new(staging, 0..bs));
        assert_eq!(second, ExtentRange::new(staging, bs..2 * bs));
        assert!(fs.device().is_open(staging));
        assert_eq!(allocator.extent_size(staging), Some(STAGING_SIZE));
        assert_eq!(allocator.extents()[&staging], (99, 2 * bs));

        commit_deallocation(&fs, first).await;
        commit_deallocation(&fs, second).await;
        assert_eq!(allocator.extents()[&staging], (99, 0));
        assert!(allocator.dead_extents().is_empty());

        // Sealed, it is staging no more, and dies with the next shared allocation.
        flush_device(&fs).await;
        assert!(!fs.device().is_open(staging));
        let (transaction, third) = shared_allocation(&fs).await;
        transaction.commit().await.expect("commit failed");
        assert_eq!(
            third,
            ExtentRange::new(ExtentId::new(DEFAULT_CELL, staging.sequence + 1), 0..bs)
        );
        assert_eq!(allocator.extent_size(staging), None);
        assert_eq!(allocator.dead_extents(), vec![staging]);
        flush_device(&fs).await;
        assert!(allocator.dead_extents().is_empty());
        fs.close().await.expect("close failed");
    }

    /// cladefs: a shared extent emptied while it is the staging extent, the tree compacted then, and
    /// the filesystem closed with it staging still: the layers the compaction wrote hold its
    /// records, all counted 0, and no transaction journals the removal its last pin's going would
    /// have written. The next mount finds nothing of it allocated, kills it, and removes it from
    /// the tree, which fsck finds whole: it reported an ExtentMismatch (TASK-119.22, a guest's
    /// store after fxfs-guest-checks-dax).
    #[fuchsia_async::run_singlethreaded(test)]
    async fn test_staging_extent_empty_at_close() {
        let (fs, allocator) = test_fs().await;
        let (transaction, range) = shared_allocation(&fs).await;
        transaction.commit().await.expect("commit failed");
        let extent = range.extent;
        commit_deallocation(&fs, range).await;
        assert_eq!(allocator.extents()[&extent], (99, 0));
        fs.journal().force_compact().await.expect("compact failed");
        fs.close().await.expect("close failed");
        let device = fs.take_device().await;
        device.reopen(false);

        let fs = FxFilesystemBuilder::new().open(device).await.expect("open failed");
        assert!(!fs.allocator().extents().contains_key(&extent));
        fsck(fs.clone()).await.expect("fsck failed");
        fs.close().await.expect("close failed");
    }

    /// cladefs: a shared extent doesn't die while a transaction not yet committed has allocated in
    /// it, nor with a transaction that drops: it dies once neither it nor staging pins it.
    #[fuchsia_async::run_singlethreaded(test)]
    async fn test_shared_allocations_pin() {
        let (fs, allocator) = test_fs().await;
        let bs = fs.block_size().get();
        let (transaction, first) = shared_allocation(&fs).await;
        transaction.commit().await.expect("commit failed");
        let staging = first.extent;
        // Dropped, its allocation leaves a dead block.
        {
            let (_transaction, dropped) = shared_allocation(&fs).await;
            assert_eq!(dropped, ExtentRange::new(staging, bs..2 * bs));
        }
        assert_eq!(allocator.extents()[&staging], (99, bs));
        assert!(allocator.dead_extents().is_empty());

        let (pending, second) = shared_allocation(&fs).await;
        assert_eq!(second, ExtentRange::new(staging, 2 * bs..3 * bs));
        flush_device(&fs).await;
        commit_deallocation(&fs, first).await;
        // Staging moves on, but the transaction still pins it.
        let (transaction, _) = shared_allocation(&fs).await;
        transaction.commit().await.expect("commit failed");
        assert_eq!(allocator.extents()[&staging], (99, 0));
        assert!(allocator.dead_extents().is_empty());
        drop(pending);
        assert!(!allocator.extents().contains_key(&staging));
        assert_eq!(allocator.dead_extents(), vec![staging]);
        fs.close().await.expect("close failed");
    }

    /// cladefs: a shared extent whose allocations all go while a transaction not yet committed has
    /// allocated in it lives on, live and in replay, which kills it with the deallocation, and
    /// revives it with the allocation: replay doesn't free it.
    #[fuchsia_async::run_singlethreaded(test)]
    async fn test_shared_allocations_pin_replayed() {
        let (fs, allocator) = test_fs().await;
        let bs = fs.block_size().get();
        let (transaction, first) = shared_allocation(&fs).await;
        transaction.commit().await.expect("commit failed");
        let staging = first.extent;
        let (pending, second) = shared_allocation(&fs).await;
        commit_deallocation(&fs, first).await;
        pending.commit().await.expect("commit failed");
        assert_eq!(allocator.extents()[&staging], (99, bs));
        let device = fs.device();
        {
            let mut buffer = device.allocate_buffer(bs as usize).await;
            buffer.as_mut().fill(5);
            device.write(staging, second.range.start, buffer.as_ref()).await.expect("write");
        }
        // The journal on the device, as a crash would leave it, for replay.
        flush_device(&fs).await;
        let snapshot = device.snapshot().expect("snapshot failed");
        drop(device);
        fs.close().await.expect("close failed");

        let fs = FxFilesystemBuilder::new().open(snapshot).await.expect("open failed");
        let allocator = fs.allocator();
        assert_eq!(allocator.extents()[&staging], (99, bs));
        assert!(allocator.dead_extents().is_empty());
        flush_device(&fs).await;
        assert!(device_holds(&fs.device(), staging).await);
        fs.close().await.expect("close failed");
    }

    /// cladefs: a shared extent is alive, after a remount, until all its allocations are
    /// deallocated, and is checked as any other.
    #[fuchsia_async::run_singlethreaded(test)]
    async fn test_shared_allocations_remount() {
        let (fs, _) = test_fs().await;
        let bs = fs.block_size().get();
        let (transaction, first) = shared_allocation(&fs).await;
        transaction.commit().await.expect("commit failed");
        let (transaction, second) = shared_allocation(&fs).await;
        transaction.commit().await.expect("commit failed");
        fs.close().await.expect("close failed");
        let device = fs.take_device().await;
        device.reopen(false);
        let fs = FxFilesystemBuilder::new().open(device).await.expect("open failed");
        let allocator = fs.allocator();
        let staging = first.extent;
        assert_eq!(allocator.extents()[&staging], (99, 2 * bs));
        // It is staging no more.
        assert_eq!(allocator.extent_size(staging), Some(2 * bs));

        commit_deallocation(&fs, second).await;
        assert_eq!(allocator.extents()[&staging], (99, bs));
        commit_deallocation(&fs, first).await;
        assert_eq!(allocator.dead_extents(), vec![staging]);
        fs.close().await.expect("close failed");
    }

    /// cladefs: how many extents `tiered_fs`'s file has, and each extent's size: their records
    /// make a layer larger than `journal::DEFAULT_RECLAIM_SIZE` while fitting comfortably in the
    /// 2 GiB test device.
    const TIERED_EXTENTS: u64 = 96;
    const TIERED_EXTENT_SIZE: u64 = 448 * 4096;

    /// cladefs: a file `name` of `extents` extents, in `store`'s root directory, each deallocated
    /// every other block, which leaves a record per block in the allocator's tree. A transaction
    /// allocates `TIERED_EXTENTS` of them at most.
    async fn tiered_file(
        store: &Arc<ObjectStore>,
        name: &str,
        extents: u64,
    ) -> DataObjectHandle<ObjectStore> {
        let fs = store.filesystem();
        let directory =
            Directory::open(store, store.root_directory_object_id()).await.expect("open failed");
        let mut transaction = fs
            .root_store()
            .new_transaction(
                lock_keys![LockKey::object(store.store_object_id(), directory.object_id())],
                Options::default(),
            )
            .await
            .expect("new_transaction failed");
        let file =
            directory.create_child_file(&mut transaction, name).await.expect("create failed");
        transaction.commit().await.expect("commit failed");
        let extent_size = TIERED_EXTENT_SIZE;
        {
            let buf = file.allocate_buffer(extent_size as usize).await;
            for i in 0..extents {
                file.write_or_append(Some(i * extent_size), buf.as_ref())
                    .await
                    .expect("write_or_append failed");
            }
        }
        let bs = fs.block_size().get();
        let blocks = extents * extent_size / bs;
        for batch in (1..blocks).step_by(2).collect::<Vec<_>>().chunks(64) {
            let mut transaction = file.new_transaction().await.expect("new_transaction failed");
            for block in batch {
                file.zero(&mut transaction, block * bs..(block + 1) * bs)
                    .await
                    .expect("zero failed");
            }
            transaction.commit().await.expect("commit failed");
        }
        file
    }

    /// cladefs: a filesystem, opened by `builder`, whose allocator's tree is one layer larger than
    /// `journal::DEFAULT_RECLAIM_SIZE`, which a compaction of newer layers keeps (see
    /// "Compactions"), as tens of thousands of files make it over an extent store: the records of a
    /// `tiered_file` of `TIERED_EXTENTS` extents, in a volume of its own. Its device has room for a
    /// few times as many, and its journal is compacted, and too large to compact again on its own
    /// while a test runs. Returns the volume and the file.
    async fn tiered_fs(
        builder: FxFilesystemBuilder,
    ) -> (OpenFxFilesystem, Arc<ObjectStore>, DataObjectHandle<ObjectStore>) {
        let device = DeviceHolder::new(FakeDevice::new(1 << 19, 4096));
        let fs = builder
            .format(true)
            .journal_options(JournalOptions { reclaim_size: 32 << 20, ..Default::default() })
            .open(device)
            .await
            .expect("format failed");
        let store = root_volume(fs.clone())
            .await
            .expect("root_volume failed")
            .new_volume("vol", NewChildStoreOptions::default())
            .await
            .expect("new_volume failed");
        let file = tiered_file(&store, "file", TIERED_EXTENTS).await;
        fs.journal().force_compact().await.expect("compact failed");
        let layer_set = fs.allocator().tree().immutable_layer_set();
        let [layer] = &layer_set.layers[..] else {
            panic!("the allocator's tree is {} layers", layer_set.layers.len());
        };
        let size = layer.handle().expect("the layer is in memory").get_size();
        assert!(size > DEFAULT_RECLAIM_SIZE, "the allocator's layer is {size} bytes");
        (fs, store, file)
    }

    /// cladefs: deallocates block `block` of `file`, in a transaction of its own.
    async fn zero_block(file: &DataObjectHandle<ObjectStore>, block: u64) {
        let bs = file.block_size();
        let mut transaction = file.new_transaction().await.expect("new_transaction failed");
        file.zero(&mut transaction, block * bs..(block + 1) * bs).await.expect("zero failed");
        transaction.commit().await.expect("commit failed");
    }

    /// cladefs: closes `fs`, and mounts it again.
    async fn remount(fs: OpenFxFilesystem) -> OpenFxFilesystem {
        fs.close().await.expect("close failed");
        let device = fs.take_device().await;
        device.reopen(false);
        FxFilesystemBuilder::new().open(device).await.expect("open failed")
    }

    /// cladefs: truncates the last extent of `file`, a `tiered_file`, which dies. Returns it.
    async fn truncate_last_extent(
        allocator: &Allocator,
        file: &DataObjectHandle<ObjectStore>,
    ) -> ExtentId {
        let alive = allocator.extents();
        file.truncate(file.get_size() - TIERED_EXTENT_SIZE).await.expect("truncate failed");
        let left = allocator.extents();
        let died: Vec<ExtentId> =
            alive.keys().copied().filter(|extent| !left.contains_key(extent)).collect();
        let [extent] = died[..] else { panic!("{died:?} died") };
        extent
    }

    /// cladefs: the ranges of `extent` that the allocator's tree holds allocated.
    async fn allocated_in(allocator: &Allocator, extent: ExtentId) -> Vec<ExtentRange> {
        collect_allocations(allocator)
            .await
            .into_iter()
            .filter(|range| range.extent == extent)
            .collect()
    }

    /// cladefs: deletes `root_volume`'s volume `name`, whose store is `owner`.
    async fn delete_volume(
        fs: &OpenFxFilesystem,
        root_volume: &RootVolume,
        name: &str,
        owner: u64,
    ) {
        let directory = root_volume.volume_directory();
        let transaction = fs
            .root_store()
            .new_transaction(
                lock_keys![
                    LockKey::object(directory.store().store_object_id(), directory.object_id()),
                    LockKey::flush(owner)
                ],
                Options { borrow_metadata_space: true, ..Default::default() },
            )
            .await
            .expect("new_transaction failed");
        root_volume.delete_volume(name, transaction, || {}).await.expect("delete failed");
    }

    /// cladefs: a compaction of the allocator's tree merges its newer layers, and keeps a layer much
    /// larger than they are, which it doesn't write again (see "Compactions").
    #[fuchsia_async::run_singlethreaded(test)]
    async fn test_compaction_merges_newer_layers() {
        let (fs, _store, file) = tiered_fs(FxFilesystemBuilder::new()).await;
        let allocator = fs.allocator();
        let base = allocator.info().layers;
        zero_block(&file, 0).await;
        allocator.flush().await.expect("flush failed");
        fsck(fs.clone()).await.expect("fsck failed");
        let first = allocator.info().layers;
        assert_eq!(first.len(), 2, "{first:?}");
        assert_eq!(first[1], base[0]);

        // The next merges the newer layer, with what changed since, and keeps the base.
        zero_block(&file, 2).await;
        allocator.flush().await.expect("flush failed");
        fsck(fs.clone()).await.expect("fsck failed");
        let second = allocator.info().layers;
        assert_eq!(second.len(), 2, "{second:?}");
        assert_ne!(second[0], first[0]);
        assert_eq!(second[1], base[0]);

        // A mount finds what the layers hold.
        let extents = allocator.extents();
        let fs = remount(fs).await;
        assert_eq!(fs.allocator().info().layers, second);
        assert_eq!(fs.allocator().extents(), extents);
        fsck(fs.clone()).await.expect("fsck failed");
        fs.close().await.expect("close failed");
    }

    /// cladefs: a compaction of the allocator's newer layers keeps the removals of extents that died:
    /// the older layers it keeps hold their records, which they hide.
    #[fuchsia_async::run_singlethreaded(test)]
    async fn test_compaction_of_newer_layers_keeps_removals() {
        let (fs, _store, file) = tiered_fs(FxFilesystemBuilder::new()).await;
        let allocator = fs.allocator();
        let base = allocator.info().layers;
        // The file's last extent, which the base records, dies.
        let died = truncate_last_extent(&allocator, &file).await;
        allocator.flush().await.expect("flush failed");
        fsck(fs.clone()).await.expect("fsck failed");
        let layers = allocator.info().layers;
        assert_eq!(layers.len(), 2, "{layers:?}");
        assert_eq!(layers[1], base[0]);
        assert_eq!(allocated_in(&allocator, died).await, vec![]);

        let fs = remount(fs).await;
        assert!(!fs.allocator().extents().contains_key(&died));
        assert_eq!(allocated_in(&fs.allocator(), died).await, vec![]);
        fsck(fs.clone()).await.expect("fsck failed");
        fs.close().await.expect("close failed");
    }

    /// cladefs: a compaction that merges the allocator's middle layer with the newer, and keeps the
    /// oldest, keeps the removals the middle layer holds, of records the oldest holds. A layer on
    /// disk is kept while those newer than it are together less than three quarters of it, and the
    /// newest, alone, while it is larger than `journal::DEFAULT_RECLAIM_SIZE` (see "Compactions"):
    /// the test's files are sized for that.
    #[fuchsia_async::run_singlethreaded(test)]
    async fn test_compaction_of_middle_layer_keeps_its_removals() {
        let (fs, store, file) = tiered_fs(FxFilesystemBuilder::new()).await;
        let allocator = fs.allocator();
        // The oldest layer, three times as large as the middle, which a major compaction writes.
        tiered_file(&store, "oldest", 2 * TIERED_EXTENTS).await;
        JournalingObject::flush(&*allocator, FlushReason::Journal(ForceMajor::True))
            .await
            .expect("flush failed");
        let oldest = allocator.info().layers;
        assert_eq!(oldest.len(), 1, "{oldest:?}");

        // The middle layer, with the removal of the records of the file's last extent, which the
        // oldest holds.
        tiered_file(&store, "middle", TIERED_EXTENTS).await;
        let died = truncate_last_extent(&allocator, &file).await;
        allocator.flush().await.expect("flush failed");
        let middle = allocator.info().layers;
        assert_eq!(middle.len(), 2, "{middle:?}");
        assert_eq!(middle[1], oldest[0]);

        // The newest, which the next compaction writes on its own: the middle, less than three
        // quarters of the oldest, is the newest on disk alone, and larger than
        // `DEFAULT_RECLAIM_SIZE`.
        tiered_file(&store, "newest", TIERED_EXTENTS * 5 / 6).await;
        allocator.flush().await.expect("flush failed");
        let tiers = allocator.info().layers;
        assert_eq!(tiers.len(), 3, "{tiers:?}");
        assert_eq!(tiers[1..], middle[..]);

        // The newest is more than three quarters of the middle: the next compaction merges them,
        // and keeps the oldest.
        zero_block(&file, 0).await;
        allocator.flush().await.expect("flush failed");
        fsck(fs.clone()).await.expect("fsck failed");
        let merged = allocator.info().layers;
        assert_eq!(merged.len(), 2, "{merged:?}");
        assert!(!tiers.contains(&merged[0]), "{merged:?} after {tiers:?}");
        assert_eq!(merged[1], oldest[0]);
        assert_eq!(allocated_in(&allocator, died).await, vec![]);

        let fs = remount(fs).await;
        assert!(!fs.allocator().extents().contains_key(&died));
        assert_eq!(allocated_in(&fs.allocator(), died).await, vec![]);
        fsck(fs.clone()).await.expect("fsck failed");
        fs.close().await.expect("close failed");
    }

    /// cladefs: a compaction of the allocator's newer layers reserves the metadata space to compact
    /// all the layers it leaves, the one it writes and those it keeps, as a mount does.
    #[fuchsia_async::run_singlethreaded(test)]
    async fn test_compaction_of_newer_layers_reserves_for_all_layers() {
        let (fs, _store, file) = tiered_fs(FxFilesystemBuilder::new()).await;
        let allocator = fs.allocator();
        zero_block(&file, 0).await;
        allocator.flush().await.expect("flush failed");
        assert_eq!(allocator.info().layers.len(), 2);
        let size = allocator
            .tree
            .immutable_layer_set()
            .layers
            .iter()
            .map(|layer| layer.handle().expect("the layer is in memory").get_size())
            .sum();
        let reserved = Some(tree::reservation_amount_from_layer_size(size));
        assert_eq!(fs.object_manager().reservation(allocator.object_id()), reserved);

        let fs = remount(fs).await;
        assert_eq!(fs.object_manager().reservation(fs.allocator().object_id()), reserved);
        fs.close().await.expect("close failed");
    }

    /// cladefs: a compaction of the allocator's newer layers keeps a deleted volume's owner marked
    /// for deletion, as the older layers it keeps hold the owner's records; once the volume's
    /// extents are freed, the next compaction merges all the layers, without the owner's records.
    #[fuchsia_async::run_singlethreaded(test)]
    async fn test_compaction_of_newer_layers_keeps_owners_marked_for_deletion() {
        let (fs, _store, _file) = tiered_fs(FxFilesystemBuilder::new()).await;
        let allocator = fs.allocator();
        let base = allocator.info().layers;
        let root_volume = root_volume(fs.clone()).await.expect("root_volume failed");
        let doomed = root_volume
            .new_volume("doomed", NewChildStoreOptions::default())
            .await
            .expect("new_volume failed");
        create_file(&doomed, 3 * fs.block_size().get() as usize).await;
        let owner = doomed.store_object_id();
        allocator.flush().await.expect("flush failed");
        fsck(fs.clone()).await.expect("fsck failed");
        assert_eq!(allocator.info().layers.len(), 2);

        delete_volume(&fs, &root_volume, "doomed", owner).await;
        drop(doomed);
        assert!(allocator.inner.lock().extents.holds_dead_of(owner));
        allocator.flush().await.expect("flush failed");
        fsck(fs.clone()).await.expect("fsck failed");
        let layers = allocator.info().layers;
        assert_eq!(layers.len(), 2, "{layers:?}");
        assert_eq!(layers[1], base[0]);
        assert_eq!(allocator.info().marked_for_deletion, [owner].into());

        flush_device(&fs).await;
        assert!(!allocator.inner.lock().extents.holds_dead_of(owner));
        allocator.flush().await.expect("flush failed");
        fsck(fs.clone()).await.expect("fsck failed");
        assert_eq!(allocator.info().layers.len(), 1);
        assert_eq!(allocator.info().marked_for_deletion, [].into());

        drop(root_volume);
        let fs = remount(fs).await;
        assert_eq!(fs.allocator().info().marked_for_deletion, [].into());
        fsck(fs.clone()).await.expect("fsck failed");
        fs.close().await.expect("close failed");
    }

    /// cladefs: a mount, after a compaction of the allocator's newer layers kept a deleted volume's
    /// owner marked for deletion, kills the owner's extents, whose records are in the layer the
    /// compaction wrote and in the one it kept; once they are freed, the next compaction merges
    /// all the layers, without their records.
    #[fuchsia_async::run_singlethreaded(test)]
    async fn test_mount_kills_owners_marked_for_deletion_in_layers_kept() {
        let (fs, _store, _file) = tiered_fs(FxFilesystemBuilder::new()).await;
        let allocator = fs.allocator();
        let root_volume = root_volume(fs.clone()).await.expect("root_volume failed");
        let doomed = root_volume
            .new_volume("doomed", NewChildStoreOptions::default())
            .await
            .expect("new_volume failed");
        let owner = doomed.store_object_id();
        // A file of the volume's in the base, which a major compaction writes, and one after.
        let bs = fs.block_size().get() as usize;
        create_file(&doomed, 3 * bs).await;
        JournalingObject::flush(&*allocator, FlushReason::Journal(ForceMajor::True))
            .await
            .expect("flush failed");
        let base = allocator.info().layers;
        assert_eq!(base.len(), 1, "{base:?}");
        create_file(&doomed, 5 * bs).await;
        let extents: HashSet<ExtentId> = extents_of(&allocator, owner).into_keys().collect();
        assert_eq!(extents.len(), 2, "{extents:?}");
        let dead_of_owner = |allocator: &Allocator| -> HashSet<ExtentId> {
            allocator.dead_extents().into_iter().filter(|extent| extents.contains(extent)).collect()
        };

        delete_volume(&fs, &root_volume, "doomed", owner).await;
        drop(doomed);
        allocator.flush().await.expect("flush failed");
        fsck(fs.clone()).await.expect("fsck failed");
        let layers = allocator.info().layers;
        assert_eq!(layers.len(), 2, "{layers:?}");
        assert_eq!(layers[1], base[0]);
        assert_eq!(allocator.info().marked_for_deletion, [owner].into());

        drop(root_volume);
        let fs = remount(fs).await;
        let allocator = fs.allocator();
        assert_eq!(allocator.info().layers, layers);
        assert_eq!(allocator.info().marked_for_deletion, [owner].into());
        assert_eq!(extents_of(&allocator, owner), HashMap::new());
        fsck(fs.clone()).await.expect("fsck failed");

        // The mount frees them, the device flushed past it, with a record of it
        // (`FreeAfter::RecordedFlush`).
        assert_eq!(dead_of_owner(&allocator), HashSet::new());
        assert!(!allocator.inner.lock().extents.holds_dead_of(owner));
        allocator.flush().await.expect("flush failed");
        fsck(fs.clone()).await.expect("fsck failed");
        let merged = allocator.info().layers;
        assert_eq!(merged.len(), 1, "{merged:?}");
        assert_eq!(allocator.info().marked_for_deletion, [].into());

        // A mount of the layer that merge wrote finds the owner neither marked for deletion nor
        // holding extents, alive or dead.
        let fs = remount(fs).await;
        let allocator = fs.allocator();
        assert_eq!(allocator.info().layers, merged);
        assert_eq!(allocator.info().marked_for_deletion, [].into());
        assert_eq!(extents_of(&allocator, owner), HashMap::new());
        assert_eq!(dead_of_owner(&allocator), HashSet::new());
        fsck(fs.clone()).await.expect("fsck failed");
        fs.close().await.expect("close failed");
    }

    /// cladefs: a major compaction, which the journal asks for once the metadata reservation runs
    /// low, merges all the allocator's layers, whatever their sizes, which gives back what the
    /// removals took of it.
    #[fuchsia_async::run_singlethreaded(test)]
    async fn test_major_compaction_merges_all_layers() {
        let (fs, _store, file) = tiered_fs(FxFilesystemBuilder::new()).await;
        let allocator = fs.allocator();
        zero_block(&file, 0).await;
        allocator.flush().await.expect("flush failed");
        fsck(fs.clone()).await.expect("fsck failed");
        assert_eq!(allocator.info().layers.len(), 2);

        zero_block(&file, 2).await;
        JournalingObject::flush(&*allocator, FlushReason::Journal(ForceMajor::True))
            .await
            .expect("flush failed");
        fsck(fs.clone()).await.expect("fsck failed");
        assert_eq!(allocator.info().layers.len(), 1);
        fs.close().await.expect("close failed");
    }

    /// cladefs: where a crash in a compaction of the allocator's newer layers comes
    /// (`crash_in_compaction_of_newer_layers`).
    #[derive(Clone, Copy)]
    enum Crash {
        /// As it writes the layer it merges the newer ones into.
        Writing,
        /// As it ends, with the info naming the layers it wrote and kept.
        Ending,
        /// Once it has ended, as it purges a layer it merged.
        Purging,
    }

    /// cladefs: the extents of `owner_object_id` alive, with the bytes of them allocated.
    fn extents_of(allocator: &Allocator, owner_object_id: u64) -> HashMap<ExtentId, u64> {
        allocator
            .extents()
            .into_iter()
            .filter_map(|(extent, (owner, allocated))| {
                (owner == owner_object_id).then_some((extent, allocated))
            })
            .collect()
    }

    /// cladefs: a crash, at `crash`, in a compaction of the allocator's newer layers, which mounts
    /// with what the volume had allocated before, and checks. Returns the layers before the
    /// compaction, and the filesystem mounted after the crash.
    async fn crash_in_compaction_of_newer_layers(crash: Crash) -> (Vec<u64>, OpenFxFilesystem) {
        let (mut hooks, fs_hooks) = Hooks::new();
        let (fs, store, file) = tiered_fs(FxFilesystemBuilder::new().hooks(fs_hooks)).await;
        let allocator = fs.allocator();
        zero_block(&file, 0).await;
        allocator.flush().await.expect("flush failed");
        fsck(fs.clone()).await.expect("fsck failed");
        zero_block(&file, 2).await;
        let before = allocator.info().layers;
        let owner = store.store_object_id();
        let extents = extents_of(&allocator, owner);

        // The transaction the crash comes before fails, which ends the compaction there.
        const STARTED: u8 = 1;
        const ENDED: u8 = 2;
        let allocator_object_id = allocator.object_id();
        let phase = AtomicU8::new(0);
        hooks.set_pre_commit(move |transaction| {
            let has = |flush: &Mutation| {
                transaction.mutations().iter().any(|txn_mutation| {
                    txn_mutation.object_id == allocator_object_id && txn_mutation.mutation == *flush
                })
            };
            let (begins, ends) = (has(&Mutation::BeginFlush), has(&Mutation::EndFlush));
            let crashes = match crash {
                Crash::Writing => phase.load(Ordering::Relaxed) == STARTED,
                Crash::Ending => ends,
                Crash::Purging => phase.load(Ordering::Relaxed) == ENDED,
            };
            if crashes {
                anyhow::bail!("crashed");
            }
            if begins {
                phase.store(STARTED, Ordering::Relaxed);
            }
            if ends {
                phase.store(ENDED, Ordering::Relaxed);
            }
            Ok(())
        });
        allocator.flush().await.expect_err("the compaction didn't crash");
        drop(hooks);

        // What the crash leaves: the journal as far as the transaction that failed.
        flush_device(&fs).await;
        let crashed = fs.device().snapshot().expect("snapshot failed");
        fs.close().await.expect("close failed");
        let fs = FxFilesystemBuilder::new().open(crashed).await.expect("open failed");
        fsck(fs.clone()).await.expect("fsck failed");
        assert_eq!(extents_of(&fs.allocator(), owner), extents);
        (before, fs)
    }

    /// cladefs: a crash as a compaction of the allocator's newer layers writes the layer it merges
    /// them into leaves the layers as they were.
    #[fuchsia_async::run_singlethreaded(test)]
    async fn test_crash_writing_compaction_of_newer_layers() {
        let (before, fs) = crash_in_compaction_of_newer_layers(Crash::Writing).await;
        assert_eq!(before.len(), 2, "{before:?}");
        assert_eq!(fs.allocator().info().layers, before);
        fs.close().await.expect("close failed");
    }

    /// cladefs: a crash as a compaction of the allocator's newer layers ends leaves the layers as
    /// they were.
    #[fuchsia_async::run_singlethreaded(test)]
    async fn test_crash_ending_compaction_of_newer_layers() {
        let (before, fs) = crash_in_compaction_of_newer_layers(Crash::Ending).await;
        assert_eq!(before.len(), 2, "{before:?}");
        assert_eq!(fs.allocator().info().layers, before);
        fs.close().await.expect("close failed");
    }

    /// cladefs: a crash once a compaction of the allocator's newer layers has ended, as it purges
    /// the layers it merged, leaves the layer it wrote and those it kept, and the mount purges
    /// those it merged.
    #[fuchsia_async::run_singlethreaded(test)]
    async fn test_crash_purging_compaction_of_newer_layers() {
        let (before, fs) = crash_in_compaction_of_newer_layers(Crash::Purging).await;
        assert_eq!(before.len(), 2, "{before:?}");
        let after = fs.allocator().info().layers;
        assert_eq!(after.len(), 2, "{after:?}");
        assert!(!before.contains(&after[0]), "{after:?} after {before:?}");
        assert_eq!(after[1], before[1]);
        fs.graveyard().flush().await;
        let merged =
            ObjectStore::open_object(&fs.root_store(), before[0], HandleOptions::default()).await;
        assert!(FxfsError::NotFound.matches(&merged.err().expect("the merged layer is there")));
        fs.close().await.expect("close failed");
    }

    /// board 15075: `record_reaches_inner` filters `unrecorded_reaches` with `extents.is_alive()`,
    /// which returns `false` while a staging extent is still `ExtentState::Pending`. If T1 and T2
    /// both allocate from a fresh `Pending` staging extent, T2 writes and drops, a sync runs
    /// `record_reaches()`, and then T1 commits, T2's reach is permanently discarded and remounting
    /// undercounts the extent relative to what the device holds.
    #[fuchsia_async::run_singlethreaded(test)]
    #[ignore = "board 15075: record_reaches_inner drops unrecorded reaches for Pending staging extents"]
    async fn test_dropped_pending_shared_allocation_reach_survives_sync_and_remount() {
        let device = DeviceHolder::new(FakeDevice::new(8192, 4096));
        let fs = FxFilesystem::new_empty(device).await.expect("new_empty failed");
        let store = fs.root_store();
        let store_id = store.store_object_id();
        let allocator = fs.allocator();
        let bs = fs.block_size().get();

        // Seal any existing staging extent so the next shared allocations start a fresh Pending one.
        flush_device(&fs).await;

        let mut t1 = store
            .new_transaction(lock_keys![], Options::default())
            .await
            .expect("new_transaction t1 failed");
        let mut t2 = store
            .new_transaction(lock_keys![], Options::default())
            .await
            .expect("new_transaction t2 failed");

        let r1 = allocator
            .allocate_shared(&mut t1, store_id, bs)
            .await
            .expect("allocate_shared t1 failed");
        let r2 = allocator
            .allocate_shared(&mut t2, store_id, bs)
            .await
            .expect("allocate_shared t2 failed");
        assert_eq!(r1.extent, r2.extent, "expected both allocations in the same staging extent");
        assert_eq!(r1.range, 0..bs);
        assert_eq!(r2.range, bs..2 * bs);
        let staging = r1.extent;

        // T2 writes its range on the device, then aborts/drops without committing.
        let device = fs.device();
        let mut buf = device.allocate_buffer(bs as usize).await;
        buf.fill(0x55);
        device.write(staging, r2.range.start, buf.as_ref()).await.expect("write r2 failed");
        drop(t2);

        // A sync runs `record_reaches()` while `staging` is still `Pending` (T1 uncommitted).
        fs.sync(SyncOptions::default()).await.expect("sync failed");

        // Now T1 writes and commits `0..bs`, transitioning `staging` from Pending -> Allocated.
        device.write(staging, r1.range.start, buf.as_ref()).await.expect("write r1 failed");
        drop(buf);
        drop(device);
        t1.commit().await.expect("commit t1 failed");

        let fs = remount(fs).await;
        let device_len = fs.device().extent_len(staging).expect("staging extent missing on device");
        let counted = fs.allocator().extent_counted(staging);
        assert!(
            counted >= device_len,
            "remount undercounted staging extent {staging:?}: allocator counted {counted} bytes, \
             but extent store device holds {device_len} bytes"
        );
        fs.close().await.expect("close failed");
    }

    /// `Allocator::open` reads the allocator info object via
    /// `handle.contents(handle.get_size() as usize)` with no upper bound (unlike
    /// `ObjectStore::load_store_info_from_handle`, which caps reads at
    /// `MAX_STORE_INFO_SERIALIZED_SIZE`). A crafted disk image whose allocator object has a huge
    /// sparse `ObjectValue::Attribute { size }` (up to `MAX_FILE_SIZE`) causes `Allocator::open` to
    /// allocate and read unbounded memory on mount, OOM-aborting the host daemon or guest kernel.
    #[fuchsia_async::run_singlethreaded(test)]
    async fn test_allocator_open_rejects_oversized_allocator_info_without_reading_it() {
        use crate::object_store::{AttributeId, AttributeKey, ObjectKey, ObjectValue};

        const OVERSIZED_BYTES: u64 = 32 * 1024 * 1024; // 32 MiB >> MAX_STORE_INFO_SERIALIZED_SIZE

        let fs = FxFilesystem::new_empty(DeviceHolder::new(FakeDevice::new(4096, 4096)))
            .await
            .expect("new_empty failed");
        let root_store = fs.root_store();
        let allocator = fs.allocator();
        let allocator_object_id = allocator.object_id();

        // Flush once so `AllocatorInfo` is persisted in the allocator object.
        allocator.flush().await.expect("allocator flush failed");

        // Allocate a real 4 KiB extent and attach it at the tail of an oversized (32 MiB) sparse
        // allocator object so any unbounded `handle.contents(get_size())` must allocate 32 MiB and
        // read past the valid `AllocatorInfo` header at offset 0.
        let bs = fs.block_size().get();
        let mut txn = root_store
            .new_transaction(
                lock_keys![
                    LockKey::object(root_store.store_object_id(), allocator_object_id),
                    LockKey::object_attribute(
                        root_store.store_object_id(),
                        allocator_object_id,
                        AttributeId::DATA,
                    ),
                ],
                Options::default(),
            )
            .await
            .expect("new_transaction failed");
        let tail_range = allocator
            .allocate(&mut txn, root_store.store_object_id(), bs)
            .await
            .expect("allocate failed");
        let device = fs.device();
        let buf = device.allocate_buffer(bs as usize).await;
        device.write(tail_range.extent, tail_range.range.start, buf.as_ref()).await.unwrap();
        drop(buf);
        drop(device);
        txn.add(
            root_store.store_object_id(),
            Mutation::replace_or_insert_object(
                ObjectKey::extent(
                    allocator_object_id,
                    AttributeId::DATA,
                    (OVERSIZED_BYTES - bs)..OVERSIZED_BYTES,
                ),
                ObjectValue::extent(tail_range.extent, tail_range.range.start),
            ),
        );
        txn.add(
            root_store.store_object_id(),
            Mutation::replace_or_insert_object(
                ObjectKey::attribute(
                    allocator_object_id,
                    AttributeId::DATA,
                    AttributeKey::Attribute,
                ),
                ObjectValue::attribute(OVERSIZED_BYTES),
            ),
        );
        txn.commit().await.expect("commit failed");
        fs.close().await.expect("close failed");

        let device = fs.take_device().await;
        device.reopen(false);
        let opened = FxFilesystem::open(device).await;
        assert!(
            opened.is_err(),
            "Allocator::open accepted a 32 MiB AllocatorInfo object without enforcing a serialized size bound"
        );
    }

    /// Reproducer: `Journal::validate_mutation` and `AllocatorValue::is_valid_for` accept an
    /// `AllocatorMutation::Allocate` whose `device_range.extent.sequence == u64::MAX`, and
    /// `Inner::commit` then computes `range.extent.sequence + 1` unchecked. Replaying such a
    /// record from an untrusted disk image panics on mount in debug builds or wraps
    /// `next_sequence` to `0` in release builds.
    #[fuchsia_async::run_singlethreaded(test)]
    async fn test_replay_allocate_with_u64_max_sequence_does_not_overflow_next_sequence() {
        use crate::object_store::ApplyContext;
        use crate::object_store::allocator::{AllocatorMutation, ApplyMode};
        use crate::object_store::journal::{Journal, JournalCheckpoint};
        use crate::object_store::transaction::AssocObj;

        let fs = FxFilesystem::new_empty(DeviceHolder::new(FakeDevice::new(4096, 4096)))
            .await
            .expect("new_empty failed");
        let owner = fs.root_store().store_object_id();
        let mutation = Mutation::Allocator(AllocatorMutation::Allocate {
            device_range: ExtentRange::new(ExtentId::new(1, u64::MAX), 0..fs.block_size().get()),
            owner_object_id: owner,
        });
        assert!(
            !Journal::validate_mutation(&mutation, fs.block_size()),
            "Journal::validate_mutation must reject extent.sequence == u64::MAX"
        );
        let ctx =
            ApplyContext { mode: ApplyMode::Replay, checkpoint: JournalCheckpoint::default() };
        let res = fs.allocator().apply_mutation(mutation, &ctx, AssocObj::None);
        assert!(
            res.is_err(),
            "replaying an Allocate with extent.sequence == u64::MAX must be rejected cleanly \
             instead of panicking or wrapping next_sequence (got {res:?})"
        );
        fs.close().await.expect("close failed");
    }
}
