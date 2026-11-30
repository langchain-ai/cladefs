// Copyright 2023 The Fuchsia Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

// Fuchsia's `src/storage/fxfs/src/object_store/store_object_handle.rs`. cladefs deviates from upstream
// here: data lives in extents of an extent store (backlog doc-4), which are written once;
// overwrite/preallocation mode (`multi_overwrite`) is deleted (board 10600). Reads of extents that
// may never have been written (raw extents) read zeros if the store doesn't hold them.
// `ExtentMode::Cow` writes emit empty checksums (`Checksums::fletcher(Vec::new())`, board 10535)
// while preserving missing-extent error semantics (`NoExtent`, not `Raw` zeros), and Fletcher64
// per-block hashing runs only for `JournalRecord::DataChecksums` when `barriers_enabled` is false
// (split into `MAX_DATA_CHECKSUMS_PER_RECORD`-block records so extents > 448 blocks fit in a
// journal block). `multi_write_packed` packs small writes into the staging extent, which other
// small writes share (`Allocator::allocate_shared`): a guest's writeback. Extended attributes are
// set in a transaction of the caller's (`set_extended_attribute_impl`, public), and removed with
// the room it chooses (`remove_extended_attribute_with_options`).

use crate::checksum::{Checksum, Checksums};
use crate::errors::FxfsError;
use crate::lsm_tree::Query;
use crate::lsm_tree::merge::{Merger, MergerIterator};
use crate::lsm_tree::types::{ItemRef, LayerIterator};
use crate::object_handle::ObjectHandle;
use crate::object_store::allocator::STAGED_MAX;
use crate::object_store::extent_record::{ExtentMode, ExtentValue};
use crate::object_store::object_record::{
    AttributeKey, ExtendedAttributeValue, ObjectAttributes, ObjectKey, ObjectKeyData, ObjectValue,
    Timestamp,
};
use crate::object_store::transaction::{
    LockKey, Mutation, ObjectStoreMutation, Options, ReadGuard, Transaction, lock_keys,
};
use crate::object_store::{
    AttributeId, Extent, FileExtent, HandleOptions, HandleOwner, MutableNodeAttributes,
    ObjectStore, TrimMode, TrimResult,
};
use crate::range::RangeExt;
use anyhow::{Context, Error, anyhow, bail, ensure};
use futures::future::try_join_all;
use futures::stream::{FuturesOrdered, unfold};
use futures::{Stream, TryStreamExt, try_join};
use std::cmp::min;
use std::ops::Range;
use std::sync::Arc;
use storage_device::buffer::{Buffer, BufferFuture, BufferRef, MutableBufferRef};
use storage_device::{ExtentId, ExtentRange, NoExtent, WriteOptions};
use storage_units::BlockSize;

/// Maximum size for an extended attribute name.
pub const MAX_XATTR_NAME_SIZE: usize = 255;
/// Maximum size an extended attribute can be before it's stored in an object attribute instead of
/// inside the record directly.
pub const MAX_INLINE_XATTR_SIZE: usize = 256;
/// Maximum size for an extended attribute value. NB: the maximum size for an extended attribute is
/// 64kB, which we rely on for correctness when deleting attributes, so ensure it's always
/// enforced.
pub const MAX_XATTR_VALUE_SIZE: usize = 64000;

/// cladefs: the most `read_attr` reads: merkle trees and extended attributes are far shorter.
const MAX_ATTRIBUTE_READ: u64 = 32 << 20;

/// cladefs: the most per-block checksums emitted in one `JournalRecord::DataChecksums` record
/// when `barriers_enabled` is false (board 10535). 448 × 8 = 3,584 bytes plus framing stays well
/// under both `DEFAULT_MAX_SERIALIZED_RECORD_SIZE` and `Journal::BLOCK_SIZE` (4,096 bytes), so
/// extents larger than 448 blocks still commit cleanly without barriers.
pub(crate) const MAX_DATA_CHECKSUMS_PER_RECORD: usize = 448;

/// When writing, often the logic should be generic over whether or not checksums are generated.
/// This provides that and a handy way to convert to the more general ExtentMode that eventually
/// stores it on disk.
#[derive(Debug, Clone, PartialEq)]
pub enum MaybeChecksums {
    None,
    Fletcher(Vec<Checksum>),
}

impl MaybeChecksums {
    pub fn maybe_as_ref(&self) -> Option<&[Checksum]> {
        match self {
            Self::None => None,
            Self::Fletcher(sums) => Some(&sums),
        }
    }

    pub fn split_off(&mut self, at: usize) -> Self {
        match self {
            Self::None => Self::None,
            Self::Fletcher(sums) => Self::Fletcher(sums.split_off(at)),
        }
    }

    pub fn to_mode(self) -> ExtentMode {
        match self {
            Self::None => ExtentMode::Raw,
            Self::Fletcher(sums) => ExtentMode::Cow(Checksums::fletcher(sums)),
        }
    }

    pub fn into_option(self) -> Option<Vec<Checksum>> {
        match self {
            Self::None => None,
            Self::Fletcher(sums) => Some(sums),
        }
    }
}

/// The mode of operation when setting extended attributes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetExtendedAttributeMode {
    /// Create the extended attribute if it doesn't exist, replace the value if it does.
    Set,
    /// Create the extended attribute if it doesn't exist, fail if it does.
    Create,
    /// Replace the extended attribute value if it exists, fail if it doesn't.
    Replace,
}

/// StoreObjectHandle is the lowest-level, untyped handle to an object with the id [`object_id`] in
/// a particular store, [`owner`]. It provides functionality shared across all objects, such as
/// reading and writing attributes.
///
/// Since it's untyped, it doesn't do any object kind validation, and is generally meant to
/// implement higher-level typed handles.
///
/// For file-like objects with a data attribute, DataObjectHandle implements traits and helpers for
/// doing more complex extent management and caches the content size.
///
/// For directory-like objects, Directory knows how to add and remove child objects and enumerate
/// its children.
pub struct StoreObjectHandle<S: HandleOwner> {
    owner: Arc<S>,
    object_id: u64,
    options: HandleOptions,
}

impl<S: HandleOwner> ObjectHandle for StoreObjectHandle<S> {
    fn object_id(&self) -> u64 {
        return self.object_id;
    }

    fn allocate_buffer(&self, size: usize) -> BufferFuture<'_> {
        self.store().device.allocate_buffer(size)
    }

    fn block_size(&self) -> BlockSize {
        self.store().block_size()
    }
}

impl<S: HandleOwner> StoreObjectHandle<S> {
    /// Make a new StoreObjectHandle for the object with id [`object_id`] in store [`owner`].
    pub fn new(owner: Arc<S>, object_id: u64, options: HandleOptions) -> Self {
        Self { owner, object_id, options }
    }

    pub fn owner(&self) -> &Arc<S> {
        &self.owner
    }

    pub fn store(&self) -> &ObjectStore {
        self.owner.as_ref().as_ref()
    }

    /// Get the default set of transaction options for this object. This is mostly the overall
    /// default, modified by any [`HandleOptions`] held by this handle.
    pub fn default_transaction_options<'b>(&self) -> Options<'b> {
        Options { skip_journal_checks: self.options.skip_journal_checks, ..Default::default() }
    }

    pub async fn new_transaction_with_options<'b>(
        &self,
        attribute_id: AttributeId,
        options: Options<'b>,
    ) -> Result<Transaction<'b>, Error> {
        Ok(self
            .store()
            .new_transaction(
                lock_keys![
                    LockKey::object_attribute(
                        self.store().store_object_id(),
                        self.object_id(),
                        attribute_id,
                    ),
                    LockKey::object(self.store().store_object_id(), self.object_id()),
                ],
                options,
            )
            .await?)
    }

    pub async fn new_transaction<'b>(
        &self,
        attribute_id: AttributeId,
    ) -> Result<Transaction<'b>, Error> {
        self.new_transaction_with_options(attribute_id, self.default_transaction_options()).await
    }

    // If |transaction| has an impending mutation for the underlying object, returns that.
    // Otherwise, looks up the object from the tree.
    async fn txn_get_object_mutation(
        &self,
        transaction: &Transaction<'_>,
    ) -> Result<ObjectStoreMutation, Error> {
        self.store().txn_get_object_mutation(transaction, self.object_id()).await
    }

    // Returns the amount deallocated.
    pub(crate) async fn deallocate_old_extents(
        &self,
        transaction: &mut Transaction<'_>,
        attribute_id: AttributeId,
        range: Range<u64>,
    ) -> Result<u64, Error> {
        let block_size = self.block_size();
        assert!(block_size.is_aligned(&range));
        if range.start == range.end {
            return Ok(0);
        }
        let tree = &self.store().tree;
        let layer_set = tree.layer_set();
        let key = Extent(range);
        let lower_bound = ObjectKey::attribute(
            self.object_id(),
            attribute_id,
            AttributeKey::Extent(key.search_key()),
        );
        let mut merger = layer_set.merger();
        let mut iter = merger.query(Query::FullRange(&lower_bound)).await?;
        let allocator = self.store().allocator();
        let mut deallocated = 0;
        while let Some(ItemRef {
            key:
                ObjectKey {
                    object_id,
                    data: ObjectKeyData::Attribute(attr_id, AttributeKey::Extent(extent_key)),
                },
            value: ObjectValue::Extent(value),
            ..
        }) = iter.get()
        {
            if *object_id != self.object_id() || *attr_id != attribute_id {
                break;
            }
            if let ExtentValue::Some { extent, extent_offset, .. } = value {
                if let Some(overlap) = key.overlap(extent_key) {
                    let range = ExtentRange::new(
                        *extent,
                        extent_offset + overlap.start - extent_key.start
                            ..extent_offset + overlap.end - extent_key.start,
                    );
                    ensure!(block_size.is_aligned(&range.range), FxfsError::Inconsistent);
                    allocator
                        .deallocate(transaction, self.store().store_object_id(), range)
                        .await?;
                    deallocated += overlap.end - overlap.start;
                } else {
                    break;
                }
            }
            iter.advance().await?;
        }
        Ok(deallocated)
    }

    // Writes aligned data to the given offset in `extent` and computes checksums if requested. The
    // aligned data must be from a single logical file range.
    //
    // cladefs: `options` are forwarded to the underlying device (e.g. `WriteFlags::PRE_BARRIER`).
    async fn write_aligned(
        &self,
        buf: BufferRef<'_>,
        extent: ExtentId,
        extent_offset: u64,
        options: WriteOptions<'_>,
    ) -> Result<MaybeChecksums, Error> {
        let store = self.store();

        // cladefs: `ExtentMode::Cow` stores empty checksums (board 10535), so per-block Fletcher64
        // hashing is only needed for `JournalRecord::DataChecksums` when barriers are disabled.
        if !self.options.skip_checksums && !store.filesystem().options().barriers_enabled {
            let mut checksums = Vec::new();
            try_join!(store.device.write_with_opts(extent, extent_offset, buf, options), async {
                let block_size = self.block_size().get() as usize;
                for chunk in buf.as_slice().chunks(block_size) {
                    checksums.push(crate::checksum::fletcher64(chunk, 0));
                }
                Ok(())
            })?;
            Ok(MaybeChecksums::Fletcher(checksums))
        } else {
            store.device.write_with_opts(extent, extent_offset, buf, options).await?;
            Ok(MaybeChecksums::None)
        }
    }

    /// Flushes the underlying device.  This is expensive and should be used sparingly.
    pub async fn flush_device(&self) -> Result<(), Error> {
        self.store().device().flush().await
    }

    pub async fn update_allocated_size(
        &self,
        transaction: &mut Transaction<'_>,
        allocated: u64,
        deallocated: u64,
    ) -> Result<(), Error> {
        if allocated == deallocated {
            return Ok(());
        }
        let mut mutation = self.txn_get_object_mutation(transaction).await?;
        if let ObjectValue::Object { attributes: ObjectAttributes { allocated_size, .. }, .. } =
            &mut mutation.item.value
        {
            // The only way for these to fail are if the volume is inconsistent.
            *allocated_size = allocated_size
                .checked_add(allocated)
                .ok_or_else(|| anyhow!(FxfsError::Inconsistent).context("Allocated size overflow"))?
                .checked_sub(deallocated)
                .ok_or_else(|| {
                    anyhow!(FxfsError::Inconsistent).context("Allocated size underflow")
                })?;
        } else {
            // This can occur when the object mutation is created from an object in the tree which
            // was corrupt.
            bail!(anyhow!(FxfsError::Inconsistent).context("Unexpected object value"));
        }
        transaction.add(self.store().store_object_id, Mutation::ObjectStore(mutation));
        Ok(())
    }

    pub async fn update_attributes<'a>(
        &self,
        transaction: &mut Transaction<'a>,
        node_attributes: Option<&MutableNodeAttributes>,
        change_time: Option<Timestamp>,
    ) -> Result<(), Error> {
        self.store()
            .update_attributes(transaction, self.object_id, node_attributes, change_time)
            .await
    }

    /// Zeroes the given range.  The range must be aligned.  Returns the amount of data deallocated.
    pub async fn zero(
        &self,
        transaction: &mut Transaction<'_>,
        attribute_id: AttributeId,
        range: Range<u64>,
    ) -> Result<(), Error> {
        let deallocated =
            self.deallocate_old_extents(transaction, attribute_id, range.clone()).await?;
        if deallocated > 0 {
            self.update_allocated_size(transaction, 0, deallocated).await?;
            transaction.add(
                self.store().store_object_id,
                Mutation::merge_object(
                    ObjectKey::extent(self.object_id(), attribute_id, range),
                    ObjectValue::Extent(ExtentValue::deleted_extent()),
                ),
            );
        }
        Ok(())
    }

    // Returns a new aligned buffer (reading the head and tail blocks if necessary) with a copy of
    // the data from `buf`.
    pub async fn align_buffer(
        &self,
        attribute_id: AttributeId,
        offset: u64,
        buf: BufferRef<'_>,
    ) -> Result<(std::ops::Range<u64>, Buffer<'_>), Error> {
        let block_size = self.block_size();
        let end = offset + buf.len() as u64;
        let aligned = block_size.align_range_outwards(offset..end).ok_or(FxfsError::TooBig)?;

        let mut aligned_buf =
            self.store().device.allocate_buffer((aligned.end - aligned.start) as usize).await;
        self.read_unaligned_ends(attribute_id, offset..end, aligned_buf.as_mut()).await?;
        aligned_buf
            .subslice_mut((offset - aligned.start) as usize..(end - aligned.start) as usize)
            .copy_from_buffer(buf);

        Ok((aligned, aligned_buf))
    }

    /// cladefs: reads into `aligned_buf`, for `range` aligned outwards, the blocks `range` covers in
    /// part, its head and tail, as `align_buffer` does: what of them the attribute holds, and zeros
    /// past its end. Writing `range` there next makes the buffer what to write to the blocks.
    pub async fn read_unaligned_ends(
        &self,
        attribute_id: AttributeId,
        range: std::ops::Range<u64>,
        mut aligned_buf: MutableBufferRef<'_>,
    ) -> Result<(), Error> {
        let block_size = self.block_size();
        let (offset, end) = (range.start, range.end);
        let aligned = block_size.align_range_outwards(range).ok_or(FxfsError::TooBig)?;
        debug_assert_eq!(aligned_buf.len() as u64, aligned.end - aligned.start);

        // Deal with head alignment.
        if aligned.start < offset {
            let mut head_block = aligned_buf.reborrow().subslice_mut(0..block_size.get() as usize);
            let read =
                self.read_aligned(attribute_id, aligned.start, head_block.reborrow()).await?;
            let len = head_block.len();
            head_block.subslice_mut(read..len).fill(0);
        }

        // Deal with tail alignment.
        if aligned.end > end {
            let end_block_offset = aligned.end - block_size;
            // There's no need to read the tail block if we read it as part of the head block.
            if offset <= end_block_offset {
                let tail_start = aligned_buf.len() - block_size.get() as usize;
                let mut tail_block = aligned_buf.subslice_mut(tail_start..);
                let read = self
                    .read_aligned(attribute_id, end_block_offset, tail_block.reborrow())
                    .await?;
                let len = tail_block.len();
                tail_block.subslice_mut(read..len).fill(0);
            }
        }
        Ok(())
    }

    /// Trim an attribute's extents, potentially adding a graveyard trim entry if more trimming is
    /// needed, so the transaction can be committed without worrying about leaking data.
    ///
    /// This doesn't update the size stored in the attribute value - the caller is responsible for
    /// doing that to keep the size up to date.
    pub async fn shrink(
        &self,
        transaction: &mut Transaction<'_>,
        attribute_id: AttributeId,
        size: u64,
    ) -> Result<NeedsTrim, Error> {
        let store = self.store();
        let needs_trim = matches!(
            store
                .trim_some(transaction, self.object_id(), attribute_id, TrimMode::FromOffset(size))
                .await?,
            TrimResult::Incomplete
        );
        if needs_trim {
            // Add the object to the graveyard in case the following transactions don't get
            // replayed.
            let graveyard_id = store.graveyard_directory_object_id();
            // Check if the object is already in the graveyard.
            let in_graveyard = store
                .tree
                .find_map(&ObjectKey::graveyard_entry(graveyard_id, self.object_id()), |item| {
                    matches!(item.value, ObjectValue::Some | ObjectValue::Trim)
                })
                .await?
                .unwrap_or(false);
            if !in_graveyard {
                transaction.add(
                    store.store_object_id,
                    Mutation::replace_or_insert_object(
                        ObjectKey::graveyard_entry(graveyard_id, self.object_id()),
                        ObjectValue::Trim,
                    ),
                );
            }
        }
        Ok(NeedsTrim(needs_trim))
    }

    /// Reads `buffer` from `extent_offset` bytes into `extent`.
    pub async fn read_extent(
        &self,
        extent: ExtentId,
        extent_offset: u64,
        buffer: MutableBufferRef<'_>,
    ) -> Result<(), Error> {
        self.store().device.read(extent, extent_offset, buffer).await
    }

    /// Returns a stream of extents for the given attribute ID, mapping logical offsets to device
    /// offsets. Extents are sorted by logical offset and non-overlapping. Extents with no physical
    /// backing are skipped.
    pub async fn extent_stream<'a, 'b>(
        &'a self,
        merger: &'b mut Merger<'a, ObjectKey, ObjectValue>,
        attribute_id: AttributeId,
    ) -> Result<impl Stream<Item = Result<FileExtent, Error>> + 'b, Error> {
        let object_id = self.object_id();
        let iter = merger
            .query(Query::FullRange(&ObjectKey::attribute(
                object_id,
                attribute_id,
                AttributeKey::Extent(Extent::search_key_from_offset(0)),
            )))
            .await?;
        Ok(unfold(
            (iter, object_id, attribute_id),
            |(mut iter, object_id, attribute_id)| async move {
                loop {
                    match iter.get() {
                        Some(ItemRef {
                            key:
                                ObjectKey {
                                    object_id: id,
                                    data:
                                        ObjectKeyData::Attribute(
                                            attr_id,
                                            AttributeKey::Extent(extent_key),
                                        ),
                                },
                            value: ObjectValue::Extent(extent_value),
                            ..
                        }) if *id == object_id && *attr_id == attribute_id => {
                            let logical_range = extent_key.0.clone();
                            let device_range = match extent_value {
                                ExtentValue::Some { extent, extent_offset, .. } => {
                                    let len = logical_range.end - logical_range.start;
                                    Some(ExtentRange::new(
                                        *extent,
                                        *extent_offset..*extent_offset + len,
                                    ))
                                }
                                // Extent with no physical backing (e.g. deleted extent).
                                ExtentValue::None => None,
                            };

                            // Advance the iterator before returning so the next invocation sees the
                            // following entry.
                            if let Err(e) = iter.advance().await {
                                return Some((Err(e.into()), (iter, object_id, attribute_id)));
                            }

                            if let Some(device_range) = device_range {
                                return Some((
                                    FileExtent::new(logical_range.start, device_range),
                                    (iter, object_id, attribute_id),
                                ));
                            } else {
                                // Skip extents with no physical backing; loop to check the next
                                // entry.
                                continue;
                            }
                        }
                        // No more entries matching this object_id and attribute_id.
                        _ => return None,
                    }
                }
            },
        ))
    }

    /// Reads up to `buf.len()` bytes from attribute `attribute_id` starting at `offset`.
    ///
    /// Both `offset` and `buf.len()` must be aligned to the object's `block_size()`.
    ///
    /// Returns the number of bytes read. If `offset >= size`, returns 0. Holes/sparse extents
    /// within the read range are zero-filled. Callers should not make any assumptions about the
    /// contents of the buffer past the returned read amount.
    pub async fn read_aligned(
        &self,
        attribute_id: AttributeId,
        offset: u64,
        mut buf: MutableBufferRef<'_>,
    ) -> Result<usize, Error> {
        let block_size = self.block_size();
        ensure!(block_size.is_aligned(offset), FxfsError::InvalidArgs);
        ensure!(block_size.is_aligned(buf.len() as u64), FxfsError::InvalidArgs);
        let fs = self.store().filesystem();
        let guard = fs
            .lock_manager()
            .read_lock(lock_keys![LockKey::object_attribute(
                self.store().store_object_id(),
                self.object_id(),
                attribute_id,
            )])
            .await;

        let key = ObjectKey::attribute(self.object_id(), attribute_id, AttributeKey::Attribute);
        let size = self
            .store()
            .tree()
            .find_map(&key, |item| match item.value {
                ObjectValue::Attribute { size, .. } => Ok(*size),
                _ => Err(anyhow!(FxfsError::Inconsistent)),
            })
            .await?
            .transpose()?
            .unwrap_or(0);
        if offset >= size {
            return Ok(0);
        }
        let length = min(buf.len() as u64, size - offset) as usize;
        let aligned_length =
            block_size.align_up(length as u64).ok_or(FxfsError::Inconsistent)? as usize;
        buf = buf.subslice_mut(0..aligned_length);
        self.read_aligned_unchecked(attribute_id, offset, buf, &guard).await?;
        Ok(length)
    }

    /// Read `buf.len()` bytes from the attribute `attribute_id`, starting at `offset`, into `buf`.
    /// It's required that a read lock on this attribute id is taken before this is called.
    ///
    /// Both `offset` and `buf.len()` must be aligned to the object's `block_size()`.
    ///
    /// This function doesn't do any size checking - any portion of `buf` past the end of the file
    /// will be filled with zeros. The caller is responsible for enforcing the file size on reads.
    /// This is because, just looking at the extents, we can't tell the difference between the file
    /// actually ending and there just being a section at the end with no data (since attributes
    /// are sparse).
    pub async fn read_aligned_unchecked(
        &self,
        attribute_id: AttributeId,
        offset: u64,
        buf: MutableBufferRef<'_>,
        _guard: &ReadGuard<'_>,
    ) -> Result<(), Error> {
        self.read_aligned_locked(attribute_id, offset, buf).await
    }

    /// cladefs: `read_aligned_unchecked`, by a caller whose transaction locks the object, which
    /// keeps its extents as they are: read as every read is, holes and blocks allocated and never
    /// written, which the device doesn't hold (backlog doc-4), as zeros. What a file's last block
    /// holds past its end is read so (`txn_zero_tail`): read from its extent alone, a block an
    /// allocation left unwritten failed the growth that zeroes it (TASK-149.36).
    pub(crate) async fn read_aligned_locked(
        &self,
        attribute_id: AttributeId,
        offset: u64,
        buf: MutableBufferRef<'_>,
    ) -> Result<(), Error> {
        if buf.is_empty() {
            return Ok(());
        }
        let end_offset = offset + buf.len() as u64;
        let tree = &self.store().tree;
        let layer_set = tree.layer_set();
        let mut merger = layer_set.merger();
        let iter = merger
            .query(Query::LimitedRange(&ObjectKey::extent(
                self.object_id(),
                attribute_id,
                offset..end_offset,
            )))
            .await?;
        self.read_aligned_impl(attribute_id, offset, buf, iter).await
    }

    /// Reads an entire attribute.
    pub async fn read_attr(&self, attribute_id: AttributeId) -> Result<Option<Box<[u8]>>, Error> {
        let store = self.store();
        let tree = &store.tree;
        let layer_set = tree.layer_set();
        let mut merger = layer_set.merger();
        let key = ObjectKey::attribute(self.object_id(), attribute_id, AttributeKey::Attribute);
        let iter = merger.query(Query::FullRange(&key)).await?;
        match iter.get() {
            Some(item) if item.key == &key => match item.value {
                ObjectValue::Attribute { .. } => Ok(Some(self.read_attr_from_iter(iter).await?)),
                // Attribute was deleted.
                ObjectValue::None => Ok(None),
                _ => Err(FxfsError::Inconsistent.into()),
            },
            _ => Ok(None),
        }
    }

    /// Reads an entire attribute pointed to by `iter`. `iter` must be pointing to the
    /// `AttributeKey::Attribute` of the attribute.
    pub async fn read_attr_from_iter(
        &self,
        mut iter: MergerIterator<'_, '_, ObjectKey, ObjectValue>,
    ) -> Result<Box<[u8]>, Error> {
        let (mut buffer, size, attribute_id) = match iter.get() {
            Some(ItemRef {
                key:
                    ObjectKey {
                        object_id,
                        data: ObjectKeyData::Attribute(attribute_id, AttributeKey::Attribute),
                    },
                value: ObjectValue::Attribute { size, .. },
                ..
            }) if *object_id == self.object_id => {
                // TODO(https://fxbug.dev/42073113): size > max buffer size
                // cladefs: the size is what an image says, which may be more than a device's
                // transfer buffer could ever hold, however long this waited for it.
                ensure!(*size <= MAX_ATTRIBUTE_READ, FxfsError::Inconsistent);
                (
                    self.store()
                        .device
                        .allocate_buffer(self.block_size().align_up(*size).unwrap() as usize)
                        .await,
                    *size as usize,
                    *attribute_id,
                )
            }
            _ => bail!(FxfsError::InvalidArgs),
        };
        iter.advance().await?;
        self.read_aligned_impl(attribute_id, 0, buffer.as_mut(), iter).await?;
        Ok(buffer.as_ref().subslice(0..size).to_vec().into_boxed_slice())
    }

    /// Reads block-aligned data from `offset` for attribute `attribute_id` into `buf` using `iter`.
    ///
    /// Both `offset` and `buf.len()` must be aligned to the object's `block_size()`, and `buf`'s
    /// memory buffer range start must be aligned to the device block size.
    ///
    /// Extents from `iter` are read in parallel. Holes and any unallocated portions
    /// within `buf` are zero-filled.
    async fn read_aligned_impl(
        &self,
        attribute_id: AttributeId,
        mut offset: u64,
        mut buf: MutableBufferRef<'_>,
        mut iter: MergerIterator<'_, '_, ObjectKey, ObjectValue>,
    ) -> Result<(), Error> {
        if buf.is_empty() {
            return Ok(());
        }
        let block_size = self.block_size();
        debug_assert!(block_size.is_aligned(offset));
        debug_assert!(block_size.is_aligned(buf.len() as u64));
        let device_block_size = self.store().device.block_size() as u64;
        debug_assert!(
            (buf.as_ptr() as usize).is_multiple_of((device_block_size as usize).min(4096))
        );

        let mut reads = Vec::new();
        loop {
            let (mut extent_key, extent, mut extent_offset, mode) = match iter.get() {
                Some(ItemRef {
                    key:
                        ObjectKey {
                            object_id,
                            data:
                                ObjectKeyData::Attribute(attr_id, AttributeKey::Extent(extent_key)),
                        },
                    value: ObjectValue::Extent(extent_value),
                    ..
                }) if *object_id == self.object_id && *attr_id == attribute_id => {
                    match extent_value {
                        ExtentValue::Some { extent, extent_offset, mode } => {
                            ensure!(extent_key.is_valid(), FxfsError::Inconsistent);
                            ensure!(block_size.is_aligned(extent_key), FxfsError::Inconsistent);
                            ensure!(
                                extent_offset % device_block_size == 0,
                                FxfsError::Inconsistent
                            );
                            // The iterator shouldn't start entirely before the offset.
                            ensure!(extent_key.end > offset, FxfsError::Inconsistent);
                            (extent_key.0.clone(), *extent, *extent_offset, mode)
                        }
                        ExtentValue::None => {
                            // Treat deleted extents like holes.
                            iter.advance().await?;
                            continue;
                        }
                    }
                }
                _ => break,
            };
            if extent_key.start > offset {
                // Zero fill holes in the attribute.
                let split = std::cmp::min((extent_key.start - offset) as usize, buf.len());
                let (mut to_zero, remaining) = buf.split_at_mut(split);
                to_zero.fill(0);
                buf = remaining;
                if buf.is_empty() {
                    break;
                }
                offset = extent_key.start;
            }

            if extent_key.start < offset {
                let diff = offset - extent_key.start;
                extent_key.start = offset;
                extent_offset += diff;
            }
            if (extent_key.end - extent_key.start) > buf.len() as u64 {
                extent_key.end = extent_key.start + buf.len() as u64;
            }
            let (mut to_read, remaining) =
                buf.split_at_mut((extent_key.end - extent_key.start) as usize);
            buf = remaining;
            // cladefs: a raw extent may never have been written; the store then doesn't hold it
            // (backlog doc-4), and it reads as zeros.
            let may_be_unwritten = matches!(mode, ExtentMode::Raw);
            reads.push(async move {
                let read = self.read_extent(extent, extent_offset, to_read.reborrow()).await;
                match read {
                    Err(error)
                        if may_be_unwritten && error.downcast_ref::<NoExtent>().is_some() =>
                    {
                        to_read.fill(0)
                    }
                    read => {
                        read?;
                    }
                }
                Ok::<(), Error>(())
            });
            if buf.is_empty() {
                break;
            }
            offset = extent_key.end;
            iter.advance().await?;
        }
        match reads.len() {
            0 => {}
            1 => reads.pop().unwrap().await?,
            _ => {
                try_join_all(reads).await?;
            }
        }
        buf.fill(0);
        Ok(())
    }

    /// Writes potentially unaligned data at `extent_offset` in `extent` and returns checksums if
    /// requested.
    pub async fn write_at(
        &self,
        attribute_id: AttributeId,
        offset: u64,
        buf: MutableBufferRef<'_>,
        extent: ExtentId,
        extent_offset: u64,
    ) -> Result<MaybeChecksums, Error> {
        self.write_at_with_options(
            attribute_id,
            offset,
            buf,
            extent,
            extent_offset,
            WriteOptions::default(),
        )
        .await
    }

    /// Same as `write_at`, but allows passing `WriteOptions` (such as `WriteFlags::PRE_BARRIER`) to
    /// the underlying device write. cladefs: upstream's `write_at_with_flags`, which passes flags
    /// alone.
    pub async fn write_at_with_options(
        &self,
        attribute_id: AttributeId,
        offset: u64,
        buf: MutableBufferRef<'_>,
        extent: ExtentId,
        mut extent_offset: u64,
        options: WriteOptions<'_>,
    ) -> Result<MaybeChecksums, Error> {
        let mut transfer_buf;
        let block_size = self.block_size();
        let transfer_buf_ref = if offset % block_size == 0 && buf.len() as u64 % block_size == 0 {
            buf
        } else {
            let (range, buf) = self.align_buffer(attribute_id, offset, buf.as_ref()).await?;
            transfer_buf = buf;
            extent_offset -= offset - range.start;
            transfer_buf.as_mut()
        };
        self.write_aligned(transfer_buf_ref.as_ref(), extent, extent_offset, options).await
    }

    /// This is a low-level write function that writes to multiple ranges. Users should generally
    /// use `multi_write` instead of this function as this does not update the object's allocated
    /// size, mtime, atime, etc. cladefs: if `packed`, a write of at most STAGED_MAX bytes takes its
    /// blocks of the staging extent (`multi_write_packed`).
    ///
    /// Returns (allocated, deallocated) bytes on success.
    async fn multi_write_internal(
        &self,
        transaction: &mut Transaction<'_>,
        attribute_id: AttributeId,
        ranges: &[Range<u64>],
        mut buf: MutableBufferRef<'_>,
        packed: bool,
    ) -> Result<(u64, u64), Error> {
        if buf.is_empty() {
            return Ok((0, 0));
        }
        // Decided for the write as a whole, so that a large one's last allocation, short, doesn't.
        let shared = packed && buf.len() as u64 <= STAGED_MAX;
        let block_size = self.block_size();
        let store = self.store();
        let store_id = store.store_object_id();

        let mut allocated = 0;
        let allocator = store.allocator();
        // cladefs: records the staging extent if `write_aligned` is refused with `SealedExtent` so
        // dropping this transaction does not charge the unwritten range against the reservation
        // (TASK-592, board 2580). Declared before `writes` so it outlives the futures borrowing it.
        let sealed_extent = fuchsia_sync::Mutex::new(None);
        let mut writes = FuturesOrdered::new();

        while !buf.is_empty() {
            let len = buf.len() as u64;
            // cladefs: box `allocate_shared`/`allocate` and `writes` futures so
            // `multi_write_internal` stays small on 16 KiB guest kernel stacks (TASK-26.9).
            let allocated_range = if shared {
                crate::boxed(|| allocator.allocate_shared(transaction, store_id, len)).await
            } else {
                crate::boxed(|| allocator.allocate(transaction, store_id, len)).await
            }
            .context("allocation failed")?;
            let extent = allocated_range.extent;
            let device_range = allocated_range.range;
            let len = device_range.end - device_range.start;
            allocated += len;
            let (head, tail) = buf.split_at_mut(len as usize);
            buf = tail;

            // cladefs: box each `write_aligned` future so `FuturesOrdered` and
            // `multi_write_internal` stay small on 16 KiB guest kernel stacks (TASK-26.9).
            let sealed_ref = &sealed_extent;
            writes.push_back(crate::boxed(|| async move {
                let checksums = match self
                    .write_aligned(
                        head.as_ref(),
                        extent,
                        device_range.start,
                        WriteOptions::default(),
                    )
                    .await
                {
                    Ok(checksums) => checksums,
                    Err(error) => {
                        if shared
                            && error.chain().any(|cause| cause.is::<storage_device::SealedExtent>())
                        {
                            *sealed_ref.lock() = Some(extent);
                        }
                        return Err(error);
                    }
                };
                Result::<_, Error>::Ok((extent, device_range.start, len, checksums))
            }));
        }

        let extent_mode = if self.options.skip_checksums {
            ExtentMode::Raw
        } else {
            // cladefs: zero-format-change on frozen Fxfs v66 (board 10535): keep `ExtentMode::Cow`
            // so missing extents still fail with `NoExtent` rather than zero-filling like `Raw`,
            // while emitting empty checksums (`Checksums::fletcher(Vec::new())`).
            ExtentMode::Cow(Checksums::fletcher(Vec::new()))
        };

        // cladefs: box the `try_join!` branches so `multi_write` does not keep `writes` and
        // `deallocate_old_extents` side-by-side on 16 KiB guest kernel stacks (TASK-26.9).
        let joined = try_join!(
            crate::boxed(|| async {
                let mut current_range = 0..0;
                let mut mutations = Vec::new();
                let mut out_checksums = Vec::new();
                let mut ranges = ranges.iter();
                while let Some((extent, mut device_offset, mut len, mut checksums)) =
                    writes.try_next().await?
                {
                    while len > 0 {
                        if current_range.end <= current_range.start {
                            current_range = ranges.next().unwrap().clone();
                        }
                        let chunk_len = std::cmp::min(len, current_range.end - current_range.start);
                        let tail = checksums.split_off((chunk_len / block_size) as usize);
                        if let Some(checksums) = checksums.maybe_as_ref() {
                            out_checksums.push((
                                ExtentRange::new(extent, device_offset..device_offset + chunk_len),
                                checksums.to_owned(),
                            ));
                        }
                        mutations.push(Mutation::merge_object(
                            ObjectKey::extent(
                                self.object_id(),
                                attribute_id,
                                current_range.start..current_range.start + chunk_len,
                            ),
                            ObjectValue::Extent(ExtentValue::new(
                                extent,
                                device_offset,
                                extent_mode.clone(),
                            )),
                        ));
                        checksums = tail;
                        device_offset += chunk_len;
                        len -= chunk_len;
                        current_range.start += chunk_len;
                    }
                }
                Result::<_, Error>::Ok((mutations, out_checksums))
            }),
            crate::boxed(|| async {
                let mut deallocated = 0;
                for r in ranges {
                    deallocated +=
                        self.deallocate_old_extents(transaction, attribute_id, r.clone()).await?;
                }
                Result::<_, Error>::Ok(deallocated)
            })
        );
        let ((mutations, checksums), deallocated) = match joined {
            Ok(ok) => ok,
            Err(error) => {
                if let Some(extent) = *sealed_extent.lock() {
                    transaction.sealed_extent = Some(extent);
                }
                return Err(error);
            }
        };

        for m in mutations {
            transaction.add(store_id, m);
        }

        // Only store checksums in the journal if barriers are not enabled.
        // cladefs: split into `MAX_DATA_CHECKSUMS_PER_RECORD`-block records so extents larger than
        // 448 blocks still fit within `Journal::BLOCK_SIZE` / `DEFAULT_MAX_SERIALIZED_RECORD_SIZE`
        // (board 10535).
        if !store.filesystem().options().barriers_enabled {
            for (r, c) in checksums {
                for (i, chunk) in c.chunks(MAX_DATA_CHECKSUMS_PER_RECORD).enumerate() {
                    let start =
                        r.range.start + (i * MAX_DATA_CHECKSUMS_PER_RECORD) as u64 * block_size;
                    let end = start + chunk.len() as u64 * block_size;
                    transaction.add_checksum(
                        ExtentRange::new(r.extent, start..end),
                        chunk.to_vec(),
                        true,
                    );
                }
            }
        }
        Ok((allocated, deallocated))
    }

    /// Writes to multiple ranges with data provided in `buf`.  The ranges must all be aligned and
    /// no change to content size is applied; the caller is responsible for updating size if
    /// required.
    pub async fn multi_write(
        &self,
        transaction: &mut Transaction<'_>,
        attribute_id: AttributeId,
        ranges: &[Range<u64>],
        buf: MutableBufferRef<'_>,
    ) -> Result<(), Error> {
        self.multi_write_allocating(transaction, attribute_id, ranges, buf, false).await
    }

    /// cladefs: as `multi_write`, but a write of at most STAGED_MAX bytes takes its blocks of the
    /// staging extent, which other small writes share (`Allocator::allocate_shared`, the
    /// allocator's "Shared extents"), so that a directory of small files doesn't take an extent
    /// each, nor a DAX window a MAP each to read them. The staging extent may be sealed between the
    /// allocation and the write, by another's write to it and a barrier after, which the device
    /// then refuses (`SealedExtent`): the caller tries again in a new transaction, with
    /// `multi_write`, whose extents are its own, which nothing else reaches before it.
    pub async fn multi_write_packed(
        &self,
        transaction: &mut Transaction<'_>,
        attribute_id: AttributeId,
        ranges: &[Range<u64>],
        buf: MutableBufferRef<'_>,
    ) -> Result<(), Error> {
        self.multi_write_allocating(transaction, attribute_id, ranges, buf, true).await
    }

    async fn multi_write_allocating(
        &self,
        transaction: &mut Transaction<'_>,
        attribute_id: AttributeId,
        ranges: &[Range<u64>],
        buf: MutableBufferRef<'_>,
        packed: bool,
    ) -> Result<(), Error> {
        // cladefs: box `multi_write_internal` and `update_allocated_size` separately so
        // `multi_write`'s frame does not keep `multi_write_internal`'s 2.4 KiB locals live
        // across `update_allocated_size` on 16 KiB guest kernel stacks (TASK-26.9).
        let (allocated, deallocated) = crate::boxed(|| {
            self.multi_write_internal(transaction, attribute_id, ranges, buf, packed)
        })
        .await?;
        if allocated == 0 && deallocated == 0 {
            return Ok(());
        }
        crate::boxed(|| self.update_allocated_size(transaction, allocated, deallocated)).await
    }

    /// Writes an attribute that should not already exist and therefore does not require trimming.
    /// Breaks up the write into multiple transactions if `data.len()` is larger than `batch_size`.
    /// If writing the attribute requires multiple transactions, adds the attribute to the
    /// graveyard. The caller is responsible for removing the attribute from the graveyard when it
    /// commits the last transaction.
    pub async fn write_new_attr_in_batches<'a>(
        &'a self,
        transaction: &mut Transaction<'a>,
        attribute_id: AttributeId,
        data: &[u8],
        batch_size: usize,
    ) -> Result<(), Error> {
        transaction.add(
            self.store().store_object_id,
            Mutation::replace_or_insert_object(
                ObjectKey::attribute(self.object_id(), attribute_id, AttributeKey::Attribute),
                ObjectValue::attribute(data.len() as u64),
            ),
        );
        let chunks = data.chunks(batch_size);
        let num_chunks = chunks.len();
        if num_chunks > 1 {
            transaction.add(
                self.store().store_object_id,
                Mutation::replace_or_insert_object(
                    ObjectKey::graveyard_attribute_entry(
                        self.store().graveyard_directory_object_id(),
                        self.object_id(),
                        attribute_id,
                    ),
                    ObjectValue::Some,
                ),
            );
        }
        let mut start_offset = 0;
        for (i, chunk) in chunks.enumerate() {
            let rounded_len = self.block_size().align_up(chunk.len() as u64).unwrap();
            let mut buffer = self.store().device.allocate_buffer(rounded_len as usize).await;
            let slice = buffer.as_mut_slice();
            slice[0..chunk.len()].copy_from_slice(chunk);
            slice[chunk.len()..].fill(0);
            self.multi_write(
                transaction,
                attribute_id,
                &[start_offset..start_offset + rounded_len],
                buffer.as_mut(),
            )
            .await?;
            start_offset += rounded_len;
            // Do not commit the last chunk.
            if i < num_chunks - 1 {
                transaction.commit_and_continue().await?;
            }
        }
        Ok(())
    }

    /// Writes an entire attribute. Returns whether or not the attribute needs to continue being
    /// trimmed - if the new data is shorter than the old data, this will trim any extents beyond
    /// the end of the new size, but if there were too many for a single transaction, a commit
    /// needs to be made before trimming again, so the responsibility is left to the caller so as
    /// to not accidentally split the transaction when it's not in a consistent state.
    pub async fn write_attr(
        &self,
        transaction: &mut Transaction<'_>,
        attribute_id: AttributeId,
        data: &[u8],
    ) -> Result<NeedsTrim, Error> {
        let rounded_len = self.block_size().align_up(data.len() as u64).unwrap();
        let store = self.store();
        let tree = store.tree();
        let should_trim = tree
            .find_map(
                &ObjectKey::attribute(self.object_id(), attribute_id, AttributeKey::Attribute),
                |item| match item.value {
                    ObjectValue::Attribute { size } => Ok((data.len() as u64) < *size),
                    _ => Err(anyhow!(FxfsError::Inconsistent)),
                },
            )
            .await?
            .transpose()?
            .unwrap_or(false);
        let mut buffer = self.store().device.allocate_buffer(rounded_len as usize).await;
        let slice = buffer.as_mut_slice();
        slice[0..data.len()].copy_from_slice(data);
        slice[data.len()..].fill(0);
        self.multi_write(transaction, attribute_id, &[0..rounded_len], buffer.as_mut()).await?;
        transaction.add(
            self.store().store_object_id,
            Mutation::replace_or_insert_object(
                ObjectKey::attribute(self.object_id(), attribute_id, AttributeKey::Attribute),
                ObjectValue::attribute(data.len() as u64),
            ),
        );
        if should_trim {
            self.shrink(transaction, attribute_id, data.len() as u64).await
        } else {
            Ok(NeedsTrim(false))
        }
    }

    pub async fn list_extended_attributes(&self) -> Result<Vec<Vec<u8>>, Error> {
        let layer_set = self.store().tree().layer_set();
        let mut merger = layer_set.merger();
        // Seek to the first extended attribute key for this object.
        let mut iter = merger
            .query(Query::FullRange(&ObjectKey::extended_attribute(self.object_id(), Vec::new())))
            .await?;
        let mut out = Vec::new();
        while let Some(item) = iter.get() {
            // Skip deleted extended attributes.
            if item.value != &ObjectValue::None {
                match item.key {
                    ObjectKey { object_id, data: ObjectKeyData::ExtendedAttribute { name } }
                        if *object_id == self.object_id() =>
                    {
                        // cladefs: a long symlink target's chunks are no attributes of the user's.
                        if !name.starts_with(super::directory::LONG_SYMLINK_XATTR) {
                            out.push(name.clone());
                        }
                    }
                    // Once we hit a record belonging to another object, or one that is not an
                    // extended attribute key, we have reached the end of this object's extended
                    // attributes. Subsequent objects' records will start with lower variants
                    // (e.g. ObjectKeyData::Object) which trigger this break.
                    _ => break,
                }
            }
            iter.advance().await?;
        }
        Ok(out)
    }

    pub async fn get_extended_attribute(&self, name: Vec<u8>) -> Result<Vec<u8>, Error> {
        let value = self
            .store()
            .tree()
            .find_value(&ObjectKey::extended_attribute(self.object_id(), name))
            .await?
            .ok_or(FxfsError::NotFound)?;
        match value {
            ObjectValue::ExtendedAttribute(ExtendedAttributeValue::Inline(value)) => Ok(value),
            ObjectValue::ExtendedAttribute(ExtendedAttributeValue::AttributeId(id)) => {
                ensure!(id.is_xattr(), FxfsError::Inconsistent);
                Ok(self.read_attr(id).await?.ok_or(FxfsError::Inconsistent)?.into_vec())
            }
            _ => {
                bail!(
                    anyhow!(FxfsError::Inconsistent)
                        .context("get_extended_attribute: Expected ExtendedAttribute value")
                )
            }
        }
    }

    pub async fn set_extended_attribute(
        &self,
        name: Vec<u8>,
        value: Vec<u8>,
        mode: SetExtendedAttributeMode,
    ) -> Result<(), Error> {
        let store = self.store();
        // NB: We need to take this lock before we potentially look up the value to prevent racing
        // with another set.
        let keys = lock_keys![LockKey::object(store.store_object_id(), self.object_id())];
        let mut transaction = store.new_transaction(keys, Options::default()).await?;
        self.set_extended_attribute_impl(name, value, mode, &mut transaction).await?;
        transaction.commit().await?;
        Ok(())
    }

    /// cladefs: public, to set an extended attribute in a transaction of the caller's: a new
    /// object's, which its ACLs are made in with it (fxfs-posix's `create`), or one whose room
    /// the caller chooses.
    pub async fn set_extended_attribute_impl(
        &self,
        name: Vec<u8>,
        value: Vec<u8>,
        mode: SetExtendedAttributeMode,
        transaction: &mut Transaction<'_>,
    ) -> Result<(), Error> {
        ensure!(name.len() <= MAX_XATTR_NAME_SIZE, FxfsError::TooBig);
        ensure!(value.len() <= MAX_XATTR_VALUE_SIZE, FxfsError::TooBig);
        let tree = self.store().tree();
        let object_key = ObjectKey::extended_attribute(self.object_id(), name);

        let existing_attribute_id = {
            let find_result = tree
                .find_map(&object_key, |item| match item.value {
                    ObjectValue::ExtendedAttribute(ExtendedAttributeValue::Inline(..)) => Ok(None),
                    ObjectValue::ExtendedAttribute(ExtendedAttributeValue::AttributeId(id)) => {
                        ensure!(id.is_xattr(), FxfsError::Inconsistent);
                        Ok(Some(*id))
                    }
                    _ => Err(anyhow!(FxfsError::Inconsistent)
                        .context("expected extended attribute value")),
                })
                .await?;
            let (found, existing_attribute_id) = match find_result {
                Some(id) => (true, id?),
                None => (false, None),
            };
            match mode {
                SetExtendedAttributeMode::Create if found => {
                    bail!(FxfsError::AlreadyExists)
                }
                SetExtendedAttributeMode::Replace if !found => {
                    bail!(FxfsError::NotFound)
                }
                _ => (),
            }
            existing_attribute_id
        };

        if let Some(attribute_id) = existing_attribute_id {
            // If we already have an attribute id allocated for this extended attribute, we always
            // use it, even if the value has shrunk enough to be stored inline. We don't need to
            // worry about trimming here for the same reason we don't need to worry about it when
            // we delete xattrs - they simply aren't large enough to ever need more than one
            // transaction.
            let _ = self.write_attr(transaction, attribute_id, &value).await?;
        } else if value.len() <= MAX_INLINE_XATTR_SIZE {
            transaction.add(
                self.store().store_object_id(),
                Mutation::replace_or_insert_object(
                    object_key,
                    ObjectValue::inline_extended_attribute(value),
                ),
            );
        } else {
            // If there isn't an existing attribute id and we are going to store the value in
            // an attribute, find the next empty attribute id in the range. We search for fxfs
            // attribute records specifically, instead of the extended attribute records, because
            // even if the extended attribute record is removed the attribute may not be fully
            // trimmed yet.
            let mut attribute_id = AttributeId::XATTR_RANGE_START;
            let layer_set = tree.layer_set();
            let mut merger = layer_set.merger();
            let key = ObjectKey::attribute(self.object_id(), attribute_id, AttributeKey::Attribute);
            let mut iter = merger.query(Query::FullRange(&key)).await?;
            loop {
                match iter.get() {
                    // None means the key passed to seek wasn't found. That means the first
                    // attribute is available and we can just stop right away.
                    None => break,
                    Some(ItemRef {
                        key: ObjectKey { object_id, data: ObjectKeyData::Attribute(attr_id, _) },
                        value,
                        ..
                    }) if *object_id == self.object_id() => {
                        if matches!(value, ObjectValue::None) {
                            // This attribute was once used but is now deleted, so it's safe to use
                            // again.
                            break;
                        }
                        if attribute_id < *attr_id {
                            // We found a gap - use it.
                            break;
                        } else if attribute_id == *attr_id {
                            // This attribute id is in use, try the next one.
                            attribute_id = attribute_id.next();
                            if attribute_id == AttributeId::XATTR_RANGE_END {
                                bail!(FxfsError::NoSpace);
                            }
                        }
                        // If we don't hit either of those cases, we are still moving through the
                        // extent keys for the current attribute, so just keep advancing until the
                        // attribute id changes.
                    }
                    // As we are working our way through the iterator, if we hit anything that
                    // doesn't have our object id or attribute key data, we've gone past the end of
                    // this section and can stop.
                    _ => break,
                }
                iter.advance().await?;
            }

            // We know this won't need trimming because it's a new attribute.
            let _ = self.write_attr(transaction, attribute_id, &value).await?;
            transaction.add(
                self.store().store_object_id(),
                Mutation::replace_or_insert_object(
                    object_key,
                    ObjectValue::extended_attribute(attribute_id),
                ),
            );
        }

        Ok(())
    }

    pub async fn remove_extended_attribute(&self, name: Vec<u8>) -> Result<(), Error> {
        self.remove_extended_attribute_with_options(name, Options::default()).await
    }

    /// cladefs: `remove_extended_attribute`, its transaction's room as `options` say: borrowed, as
    /// what frees space works on a full filesystem (fxfs-posix's `remove_xattr`).
    pub async fn remove_extended_attribute_with_options(
        &self,
        name: Vec<u8>,
        options: Options<'_>,
    ) -> Result<(), Error> {
        let store = self.store();
        let keys = lock_keys![LockKey::object(store.store_object_id(), self.object_id())];
        let mut transaction = store.new_transaction(keys, options).await?;
        self.remove_extended_attribute_in_transaction(&mut transaction, name).await?;
        transaction.commit().await?;
        Ok(())
    }

    /// cladefs: removes extended attribute `name` within `transaction`, which must already hold
    /// `LockKey::object(store_id, self.object_id())`. Fails with `FxfsError::NotFound` if absent.
    pub async fn remove_extended_attribute_in_transaction(
        &self,
        transaction: &mut Transaction<'_>,
        name: Vec<u8>,
    ) -> Result<(), Error> {
        let store = self.store();
        let tree = store.tree();
        let object_key = ObjectKey::extended_attribute(self.object_id(), name);

        let attribute_to_delete = tree
            .find_map(&object_key, |item| match item.value {
                ObjectValue::ExtendedAttribute(ExtendedAttributeValue::AttributeId(id)) => {
                    ensure!(id.is_xattr(), FxfsError::Inconsistent);
                    Ok(Some(*id))
                }
                ObjectValue::ExtendedAttribute(ExtendedAttributeValue::Inline(..)) => Ok(None),
                _ => Err(anyhow!(FxfsError::Inconsistent)
                    .context("remove_extended_attribute: Expected ExtendedAttribute value")),
            })
            .await?
            .ok_or(FxfsError::NotFound)??;

        transaction.add(
            store.store_object_id(),
            Mutation::replace_or_insert_object(object_key, ObjectValue::None),
        );

        // If the attribute wasn't stored inline, we need to deallocate all the extents too. Usually
        // an extended attribute fits in a single transaction, but a heavily fragmented or crafted
        // attribute can return `TrimResult::Incomplete`: handle it across multiple transactions
        // (recording a graveyard attribute entry when the store has a graveyard for crash safety)
        // instead of panicking in release mode (cladefs board 15284).
        if let Some(attribute_id) = attribute_to_delete {
            let mut trim_result = store
                .trim_some(transaction, self.object_id(), attribute_id, TrimMode::FromOffset(0))
                .await?;
            let graveyard_id = store.graveyard_directory_object_id();
            let mut in_graveyard = false;
            while matches!(trim_result, TrimResult::Incomplete) {
                if !in_graveyard && graveyard_id != crate::object_store::INVALID_OBJECT_ID {
                    transaction.add(
                        store.store_object_id(),
                        Mutation::replace_or_insert_object(
                            ObjectKey::graveyard_attribute_entry(
                                graveyard_id,
                                self.object_id(),
                                attribute_id,
                            ),
                            ObjectValue::Some,
                        ),
                    );
                    in_graveyard = true;
                }
                transaction.commit_and_continue().await?;
                trim_result = store
                    .trim_some(transaction, self.object_id(), attribute_id, TrimMode::FromOffset(0))
                    .await?;
            }
            if in_graveyard {
                transaction.add(
                    store.store_object_id(),
                    Mutation::replace_or_insert_object(
                        ObjectKey::graveyard_attribute_entry(
                            graveyard_id,
                            self.object_id(),
                            attribute_id,
                        ),
                        ObjectValue::None,
                    ),
                );
            }
            transaction.add(
                store.store_object_id(),
                Mutation::replace_or_insert_object(
                    ObjectKey::attribute(self.object_id, attribute_id, AttributeKey::Attribute),
                    ObjectValue::None,
                ),
            );
        }

        Ok(())
    }
}

/// When truncating an object, sometimes it might not be possible to complete the transaction in a
/// single transaction, in which case the caller needs to finish trimming the object in subsequent
/// transactions (by calling ObjectStore::trim).
#[must_use]
pub struct NeedsTrim(pub bool);

#[cfg(test)]
mod tests {
    use crate::errors::FxfsError;
    use crate::filesystem::{FxFilesystem, OpenFxFilesystem};
    use crate::object_handle::{ObjectHandle, WriteObjectHandle};
    use crate::object_store::data_object_handle::WRITE_ATTR_BATCH_SIZE;
    use crate::object_store::transaction::{Mutation, Options, lock_keys};
    use crate::object_store::{
        AttributeId, AttributeKey, DataObjectHandle, Directory, HandleOptions, LockKey, ObjectKey,
        ObjectStore, ObjectValue, SetExtendedAttributeMode, StoreObjectHandle,
    };
    use fuchsia_async as fasync;
    use futures::{TryStreamExt, join};
    use std::sync::Arc;
    use storage_device::DeviceHolder;
    use storage_device::fake_device::FakeDevice;

    const TEST_DEVICE_BLOCK_SIZE: u32 = 512;
    const TEST_OBJECT_NAME: &str = "foo";

    /// cladefs: an attribute's size is what an image says: a size past what a transfer buffer could
    /// ever hold fails a read.
    #[fuchsia_async::run_singlethreaded(test)]
    async fn test_reads_of_what_an_image_says() {
        use crate::object_store::AttributeId;

        let fs = FxFilesystem::new_empty(DeviceHolder::new(FakeDevice::new(16384, 4096)))
            .await
            .expect("new_empty failed");
        let store = fs.root_store();
        let mut transaction = store
            .new_transaction(lock_keys![], Options::default())
            .await
            .expect("new_transaction failed");
        let handle = ObjectStore::create_object(&store, &mut transaction, HandleOptions::default())
            .await
            .expect("create_object failed");
        let key =
            ObjectKey::attribute(handle.object_id(), AttributeId::TEST_ID, AttributeKey::Attribute);
        let value = ObjectValue::attribute(u64::MAX);
        transaction.add(store.store_object_id(), Mutation::replace_or_insert_object(key, value));
        transaction.commit().await.expect("commit failed");

        let error = handle.read_attr(AttributeId::TEST_ID).await.expect_err("read");
        is_error(error, FxfsError::Inconsistent);
    }

    fn is_error(actual: anyhow::Error, expected: FxfsError) {
        assert_eq!(*actual.root_cause().downcast_ref::<FxfsError>().unwrap(), expected)
    }

    async fn test_filesystem() -> OpenFxFilesystem {
        let device = DeviceHolder::new(FakeDevice::new(16384, TEST_DEVICE_BLOCK_SIZE));
        FxFilesystem::new_empty(device).await.expect("new_empty failed")
    }

    async fn test_filesystem_and_empty_object() -> (OpenFxFilesystem, DataObjectHandle<ObjectStore>)
    {
        let fs = test_filesystem().await;
        let store = fs.root_store();

        let mut transaction = fs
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

        let object = ObjectStore::create_object(&store, &mut transaction, HandleOptions::default())
            .await
            .expect("create_object failed");

        let root_directory =
            Directory::open(&store, store.root_directory_object_id()).await.expect("open failed");
        root_directory
            .add_child_file(&mut transaction, TEST_OBJECT_NAME, &object)
            .await
            .expect("add_child_file failed");

        transaction.commit().await.expect("commit failed");

        (fs, object)
    }

    #[fuchsia_async::run_singlethreaded(test)]
    async fn test_extent_stream() {
        let (fs, object) = test_filesystem_and_empty_object().await;

        // Write 8KiB at offset 0 and 8KiB at offset 16KiB, leaving a hole in between.
        let mut buf = object.allocate_buffer(8192).await;
        buf.as_mut_slice().fill(0xaa);
        object.write_or_append(Some(0), buf.as_ref()).await.expect("write failed");
        object.write_or_append(Some(16384), buf.as_ref()).await.expect("write failed");

        let basic = StoreObjectHandle::new(
            object.owner().clone(),
            object.object_id(),
            HandleOptions::default(),
        );

        let store = fs.root_store();
        let layer_set = store.tree.layer_set();
        let mut merger = layer_set.merger();

        let stream = basic
            .extent_stream(&mut merger, AttributeId::DATA)
            .await
            .expect("extent_stream failed");

        let result: Vec<_> = stream.try_collect().await.expect("stream item error");

        // Expect 2 physical mappings
        assert_eq!(result.len(), 2);
        assert_eq!(result[0].logical_offset(), 0);
        assert_eq!(result[0].length(), 8192);
        assert_eq!(result[1].logical_offset(), 16384);
        assert_eq!(result[1].length(), 8192);
    }

    #[fuchsia_async::run(3, test)]
    async fn extended_attribute_double_remove() {
        // This test is intended to trip a potential race condition in remove. Removing an
        // attribute that doesn't exist is an error, so we need to check before we remove, but if
        // we aren't careful, two parallel removes might both succeed in the check and then both
        // remove the value.
        let (fs, object) = test_filesystem_and_empty_object().await;
        let basic = Arc::new(StoreObjectHandle::new(
            object.owner().clone(),
            object.object_id(),
            HandleOptions::default(),
        ));
        let basic_a = basic.clone();
        let basic_b = basic.clone();

        basic
            .set_extended_attribute(
                b"security.selinux".to_vec(),
                b"bar".to_vec(),
                SetExtendedAttributeMode::Set,
            )
            .await
            .expect("failed to set attribute");

        // Try to remove the attribute twice at the same time. One should succeed in the race and
        // return Ok, and the other should fail the race and return NOT_FOUND.
        let a_task = fasync::Task::spawn(async move {
            basic_a.remove_extended_attribute(b"security.selinux".to_vec()).await
        });
        let b_task = fasync::Task::spawn(async move {
            basic_b.remove_extended_attribute(b"security.selinux".to_vec()).await
        });
        match join!(a_task, b_task) {
            (Ok(()), Ok(())) => panic!("both remove calls succeeded"),
            (Err(_), Err(_)) => panic!("both remove calls failed"),

            (Ok(()), Err(e)) => is_error(e, FxfsError::NotFound),
            (Err(e), Ok(())) => is_error(e, FxfsError::NotFound),
        }

        fs.close().await.expect("Close failed");
    }

    #[fuchsia_async::run(3, test)]
    async fn extended_attribute_double_create() {
        // This test is intended to trip a potential race in set when using the create flag,
        // similar to above. If the create mode is set, we need to check that the attribute isn't
        // already created, but if two parallel creates both succeed in that check, and we aren't
        // careful with locking, they will both succeed and one will overwrite the other.
        let (fs, object) = test_filesystem_and_empty_object().await;
        let basic = Arc::new(StoreObjectHandle::new(
            object.owner().clone(),
            object.object_id(),
            HandleOptions::default(),
        ));
        let basic_a = basic.clone();
        let basic_b = basic.clone();

        // Try to set the attribute twice at the same time. One should succeed in the race and
        // return Ok, and the other should fail the race and return ALREADY_EXISTS.
        let a_task = fasync::Task::spawn(async move {
            basic_a
                .set_extended_attribute(
                    b"security.selinux".to_vec(),
                    b"one".to_vec(),
                    SetExtendedAttributeMode::Create,
                )
                .await
        });
        let b_task = fasync::Task::spawn(async move {
            basic_b
                .set_extended_attribute(
                    b"security.selinux".to_vec(),
                    b"two".to_vec(),
                    SetExtendedAttributeMode::Create,
                )
                .await
        });
        match join!(a_task, b_task) {
            (Ok(()), Ok(())) => panic!("both set calls succeeded"),
            (Err(_), Err(_)) => panic!("both set calls failed"),

            (Ok(()), Err(e)) => {
                assert_eq!(
                    basic
                        .get_extended_attribute(b"security.selinux".to_vec())
                        .await
                        .expect("failed to get xattr"),
                    b"one"
                );
                is_error(e, FxfsError::AlreadyExists);
            }
            (Err(e), Ok(())) => {
                assert_eq!(
                    basic
                        .get_extended_attribute(b"security.selinux".to_vec())
                        .await
                        .expect("failed to get xattr"),
                    b"two"
                );
                is_error(e, FxfsError::AlreadyExists);
            }
        }

        fs.close().await.expect("Close failed");
    }

    struct TestAttr {
        name: Vec<u8>,
        value: Vec<u8>,
    }

    impl TestAttr {
        fn new(name: impl AsRef<[u8]>, value: impl AsRef<[u8]>) -> Self {
            Self { name: name.as_ref().to_vec(), value: value.as_ref().to_vec() }
        }
        fn name(&self) -> Vec<u8> {
            self.name.clone()
        }
        fn value(&self) -> Vec<u8> {
            self.value.clone()
        }
    }

    #[fuchsia_async::run_singlethreaded(test)]
    async fn extended_attributes() {
        let (fs, object) = test_filesystem_and_empty_object().await;

        let test_attr = TestAttr::new(b"security.selinux", b"foo");

        assert_eq!(object.list_extended_attributes().await.unwrap(), Vec::<Vec<u8>>::new());
        is_error(
            object.get_extended_attribute(test_attr.name()).await.unwrap_err(),
            FxfsError::NotFound,
        );

        object
            .set_extended_attribute(
                test_attr.name(),
                test_attr.value(),
                SetExtendedAttributeMode::Set,
            )
            .await
            .unwrap();
        assert_eq!(object.list_extended_attributes().await.unwrap(), vec![test_attr.name()]);
        assert_eq!(
            object.get_extended_attribute(test_attr.name()).await.unwrap(),
            test_attr.value()
        );

        object.remove_extended_attribute(test_attr.name()).await.unwrap();
        assert_eq!(object.list_extended_attributes().await.unwrap(), Vec::<Vec<u8>>::new());
        is_error(
            object.get_extended_attribute(test_attr.name()).await.unwrap_err(),
            FxfsError::NotFound,
        );

        // Make sure we can object the same attribute being set again.
        object
            .set_extended_attribute(
                test_attr.name(),
                test_attr.value(),
                SetExtendedAttributeMode::Set,
            )
            .await
            .unwrap();
        assert_eq!(object.list_extended_attributes().await.unwrap(), vec![test_attr.name()]);
        assert_eq!(
            object.get_extended_attribute(test_attr.name()).await.unwrap(),
            test_attr.value()
        );

        object.remove_extended_attribute(test_attr.name()).await.unwrap();
        assert_eq!(object.list_extended_attributes().await.unwrap(), Vec::<Vec<u8>>::new());
        is_error(
            object.get_extended_attribute(test_attr.name()).await.unwrap_err(),
            FxfsError::NotFound,
        );

        fs.close().await.expect("close failed");
    }

    #[fuchsia_async::run_singlethreaded(test)]
    async fn extended_attribute_invalid_id_range() {
        let (fs, object) = test_filesystem_and_empty_object().await;

        let store = object.owner();
        let mut transaction = store
            .new_transaction(
                lock_keys![LockKey::object(store.store_object_id(), object.object_id())],
                Options::default(),
            )
            .await
            .unwrap();
        transaction.add(
            store.store_object_id(),
            Mutation::replace_or_insert_object(
                ObjectKey::extended_attribute(object.object_id(), b"bad_attr".to_vec()),
                ObjectValue::extended_attribute(AttributeId::DATA),
            ),
        );
        transaction.commit().await.unwrap();

        is_error(
            object.get_extended_attribute(b"bad_attr".to_vec()).await.unwrap_err(),
            FxfsError::Inconsistent,
        );
        is_error(
            object
                .set_extended_attribute(
                    b"bad_attr".to_vec(),
                    b"new_val".to_vec(),
                    SetExtendedAttributeMode::Set,
                )
                .await
                .unwrap_err(),
            FxfsError::Inconsistent,
        );
        is_error(
            object.remove_extended_attribute(b"bad_attr".to_vec()).await.unwrap_err(),
            FxfsError::Inconsistent,
        );

        fs.close().await.expect("close failed");
    }

    #[fuchsia_async::run_singlethreaded(test)]
    async fn large_extended_attribute() {
        let (fs, object) = test_filesystem_and_empty_object().await;

        let test_attr = TestAttr::new(b"security.selinux", vec![3u8; 300]);

        object
            .set_extended_attribute(
                test_attr.name(),
                test_attr.value(),
                SetExtendedAttributeMode::Set,
            )
            .await
            .unwrap();
        assert_eq!(
            object.get_extended_attribute(test_attr.name()).await.unwrap(),
            test_attr.value()
        );

        // Probe the fxfs attributes to make sure it did the expected thing. This relies on inside
        // knowledge of how the attribute id is chosen.
        assert_eq!(
            object
                .read_attr(AttributeId::XATTR_RANGE_START)
                .await
                .expect("read_attr failed")
                .expect("read_attr returned none")
                .into_vec(),
            test_attr.value()
        );

        object.remove_extended_attribute(test_attr.name()).await.unwrap();
        is_error(
            object.get_extended_attribute(test_attr.name()).await.unwrap_err(),
            FxfsError::NotFound,
        );

        // Make sure we can object the same attribute being set again.
        object
            .set_extended_attribute(
                test_attr.name(),
                test_attr.value(),
                SetExtendedAttributeMode::Set,
            )
            .await
            .unwrap();
        assert_eq!(
            object.get_extended_attribute(test_attr.name()).await.unwrap(),
            test_attr.value()
        );
        object.remove_extended_attribute(test_attr.name()).await.unwrap();
        is_error(
            object.get_extended_attribute(test_attr.name()).await.unwrap_err(),
            FxfsError::NotFound,
        );

        fs.close().await.expect("close failed");
    }

    #[fuchsia_async::run_singlethreaded(test)]
    async fn multiple_extended_attributes() {
        let (fs, object) = test_filesystem_and_empty_object().await;

        let attrs = [
            TestAttr::new(b"security.selinux", b"foo"),
            TestAttr::new(b"large.attribute", vec![3u8; 300]),
            TestAttr::new(b"an.attribute", b"asdf"),
            TestAttr::new(b"user.big", vec![5u8; 288]),
            TestAttr::new(b"user.tiny", b"smol"),
            TestAttr::new(b"this string doesn't matter", b"the quick brown fox etc"),
            TestAttr::new(b"also big", vec![7u8; 500]),
            TestAttr::new(b"all.ones", vec![1u8; 11111]),
        ];

        for i in 0..attrs.len() {
            object
                .set_extended_attribute(
                    attrs[i].name(),
                    attrs[i].value(),
                    SetExtendedAttributeMode::Set,
                )
                .await
                .unwrap();
            assert_eq!(
                object.get_extended_attribute(attrs[i].name()).await.unwrap(),
                attrs[i].value()
            );
        }

        for i in 0..attrs.len() {
            // Make sure expected attributes are still available.
            let mut found_attrs = object.list_extended_attributes().await.unwrap();
            let mut expected_attrs: Vec<Vec<u8>> = attrs.iter().skip(i).map(|a| a.name()).collect();
            found_attrs.sort();
            expected_attrs.sort();
            assert_eq!(found_attrs, expected_attrs);
            for j in i..attrs.len() {
                assert_eq!(
                    object.get_extended_attribute(attrs[j].name()).await.unwrap(),
                    attrs[j].value()
                );
            }

            object.remove_extended_attribute(attrs[i].name()).await.expect("failed to remove");
            is_error(
                object.get_extended_attribute(attrs[i].name()).await.unwrap_err(),
                FxfsError::NotFound,
            );
        }

        fs.close().await.expect("close failed");
    }

    #[fuchsia_async::run_singlethreaded(test)]
    async fn multiple_extended_attributes_delete() {
        let (fs, object) = test_filesystem_and_empty_object().await;
        let store = object.owner().clone();

        let attrs = [
            TestAttr::new(b"security.selinux", b"foo"),
            TestAttr::new(b"large.attribute", vec![3u8; 300]),
            TestAttr::new(b"an.attribute", b"asdf"),
            TestAttr::new(b"user.big", vec![5u8; 288]),
            TestAttr::new(b"user.tiny", b"smol"),
            TestAttr::new(b"this string doesn't matter", b"the quick brown fox etc"),
            TestAttr::new(b"also big", vec![7u8; 500]),
            TestAttr::new(b"all.ones", vec![1u8; 11111]),
        ];

        for i in 0..attrs.len() {
            object
                .set_extended_attribute(
                    attrs[i].name(),
                    attrs[i].value(),
                    SetExtendedAttributeMode::Set,
                )
                .await
                .unwrap();
            assert_eq!(
                object.get_extended_attribute(attrs[i].name()).await.unwrap(),
                attrs[i].value()
            );
        }

        // Unlink the file
        let root_directory =
            Directory::open(object.owner(), object.store().root_directory_object_id())
                .await
                .expect("open failed");
        let mut transaction = fs
            .root_store()
            .new_transaction(
                lock_keys![
                    LockKey::object(store.store_object_id(), store.root_directory_object_id()),
                    LockKey::object(store.store_object_id(), object.object_id()),
                ],
                Options::default(),
            )
            .await
            .expect("new_transaction failed");
        crate::object_store::directory::replace_child(
            &mut transaction,
            None,
            (&root_directory, TEST_OBJECT_NAME),
        )
        .await
        .expect("replace_child failed");
        transaction.commit().await.unwrap();
        store.tombstone_object(object.object_id(), Options::default(), None).await.unwrap();

        crate::fsck::fsck(fs.clone()).await.unwrap();

        fs.close().await.expect("close failed");
    }

    #[fuchsia_async::run_singlethreaded(test)]
    async fn extended_attribute_changing_sizes() {
        let (fs, object) = test_filesystem_and_empty_object().await;

        let test_name = b"security.selinux";
        let test_small_attr = TestAttr::new(test_name, b"smol");
        let test_large_attr = TestAttr::new(test_name, vec![3u8; 300]);

        object
            .set_extended_attribute(
                test_small_attr.name(),
                test_small_attr.value(),
                SetExtendedAttributeMode::Set,
            )
            .await
            .unwrap();
        assert_eq!(
            object.get_extended_attribute(test_small_attr.name()).await.unwrap(),
            test_small_attr.value()
        );

        // With a small attribute, we don't expect it to write to an fxfs attribute.
        assert!(
            object
                .read_attr(AttributeId::XATTR_RANGE_START)
                .await
                .expect("read_attr failed")
                .is_none()
        );

        crate::fsck::fsck(fs.clone()).await.unwrap();

        object
            .set_extended_attribute(
                test_large_attr.name(),
                test_large_attr.value(),
                SetExtendedAttributeMode::Set,
            )
            .await
            .unwrap();
        assert_eq!(
            object.get_extended_attribute(test_large_attr.name()).await.unwrap(),
            test_large_attr.value()
        );

        // Once the value is above the threshold, we expect it to get upgraded to an fxfs
        // attribute.
        assert_eq!(
            object
                .read_attr(AttributeId::XATTR_RANGE_START)
                .await
                .expect("read_attr failed")
                .expect("read_attr returned none")
                .into_vec(),
            test_large_attr.value()
        );

        crate::fsck::fsck(fs.clone()).await.unwrap();

        object
            .set_extended_attribute(
                test_small_attr.name(),
                test_small_attr.value(),
                SetExtendedAttributeMode::Set,
            )
            .await
            .unwrap();
        assert_eq!(
            object.get_extended_attribute(test_small_attr.name()).await.unwrap(),
            test_small_attr.value()
        );

        // Even though we are back under the threshold, we still expect it to be stored in an fxfs
        // attribute, because we don't downgrade to inline once we've allocated one.
        assert_eq!(
            object
                .read_attr(AttributeId::XATTR_RANGE_START)
                .await
                .expect("read_attr failed")
                .expect("read_attr returned none")
                .into_vec(),
            test_small_attr.value()
        );

        crate::fsck::fsck(fs.clone()).await.unwrap();

        object.remove_extended_attribute(test_small_attr.name()).await.expect("failed to remove");

        crate::fsck::fsck(fs.clone()).await.unwrap();

        fs.close().await.expect("close failed");
    }

    #[fuchsia_async::run_singlethreaded(test)]
    async fn extended_attribute_max_size() {
        let (fs, object) = test_filesystem_and_empty_object().await;

        let test_attr = TestAttr::new(
            vec![3u8; super::MAX_XATTR_NAME_SIZE],
            vec![1u8; super::MAX_XATTR_VALUE_SIZE],
        );

        object
            .set_extended_attribute(
                test_attr.name(),
                test_attr.value(),
                SetExtendedAttributeMode::Set,
            )
            .await
            .unwrap();
        assert_eq!(
            object.get_extended_attribute(test_attr.name()).await.unwrap(),
            test_attr.value()
        );
        assert_eq!(object.list_extended_attributes().await.unwrap(), vec![test_attr.name()]);
        object.remove_extended_attribute(test_attr.name()).await.unwrap();

        fs.close().await.expect("close failed");
    }

    #[fuchsia_async::run_singlethreaded(test)]
    async fn extended_attribute_remove_then_create() {
        let (fs, object) = test_filesystem_and_empty_object().await;

        let test_attr = TestAttr::new(
            vec![3u8; super::MAX_XATTR_NAME_SIZE],
            vec![1u8; super::MAX_XATTR_VALUE_SIZE],
        );

        object
            .set_extended_attribute(
                test_attr.name(),
                test_attr.value(),
                SetExtendedAttributeMode::Create,
            )
            .await
            .unwrap();
        fs.journal().force_compact().await.unwrap();
        object.remove_extended_attribute(test_attr.name()).await.unwrap();
        object
            .set_extended_attribute(
                test_attr.name(),
                test_attr.value(),
                SetExtendedAttributeMode::Create,
            )
            .await
            .unwrap();

        assert_eq!(
            object.get_extended_attribute(test_attr.name()).await.unwrap(),
            test_attr.value()
        );

        fs.close().await.expect("close failed");
    }

    #[fuchsia_async::run_singlethreaded(test)]
    async fn large_extended_attribute_max_number() {
        let (fs, object) = test_filesystem_and_empty_object().await;

        let max_xattrs = AttributeId::XATTR_RANGE_END.raw() - AttributeId::XATTR_RANGE_START.raw();
        for i in 0..max_xattrs {
            let test_attr = TestAttr::new(format!("{}", i).as_bytes(), vec![0x3; 300]);
            object
                .set_extended_attribute(
                    test_attr.name(),
                    test_attr.value(),
                    SetExtendedAttributeMode::Set,
                )
                .await
                .unwrap_or_else(|_| panic!("failed to set xattr number {}", i));
        }

        // That should have taken up all the attributes we've allocated to extended attributes, so
        // this one should return ERR_NO_SPACE.
        match object
            .set_extended_attribute(
                b"one.too.many".to_vec(),
                vec![0x3; 300],
                SetExtendedAttributeMode::Set,
            )
            .await
        {
            Ok(()) => panic!("set should not succeed"),
            Err(e) => is_error(e, FxfsError::NoSpace),
        }

        // But inline attributes don't need an attribute number, so it should work fine.
        object
            .set_extended_attribute(
                b"this.is.okay".to_vec(),
                b"small value".to_vec(),
                SetExtendedAttributeMode::Set,
            )
            .await
            .unwrap();

        // And updating existing ones should be okay.
        object
            .set_extended_attribute(b"11".to_vec(), vec![0x4; 300], SetExtendedAttributeMode::Set)
            .await
            .unwrap();
        object
            .set_extended_attribute(
                b"12".to_vec(),
                vec![0x1; 300],
                SetExtendedAttributeMode::Replace,
            )
            .await
            .unwrap();

        // And we should be able to remove an attribute and set another one.
        object.remove_extended_attribute(b"5".to_vec()).await.unwrap();
        object
            .set_extended_attribute(
                b"new attr".to_vec(),
                vec![0x3; 300],
                SetExtendedAttributeMode::Set,
            )
            .await
            .unwrap();

        fs.close().await.expect("close failed");
    }

    /// cladefs: a trim of an object looks for its next attribute, and past the last it finds the
    /// object's extended attributes, which end the walk: stepping over them, from one attribute ID
    /// to the next, the graveyard's task never ended.
    #[fuchsia_async::run_singlethreaded(test)]
    async fn trim_stops_at_extended_attributes() {
        let (fs, object) = test_filesystem_and_empty_object().await;
        object
            .set_extended_attribute(
                b"name".to_vec(),
                b"value".to_vec(),
                SetExtendedAttributeMode::Set,
            )
            .await
            .expect("set_extended_attribute failed");
        let attribute_id = AttributeId::TEST_ID;
        let mut transaction = (*object).new_transaction(attribute_id).await.unwrap();
        let store = object.store();
        let trimmed = store
            .trim_some(
                &mut transaction,
                object.object_id(),
                attribute_id,
                crate::object_store::TrimMode::UseSize,
            )
            .await
            .expect("trim_some failed");
        assert!(matches!(trimmed, crate::object_store::TrimResult::Done(None)));
        std::mem::drop(transaction);
        std::mem::drop(object);
        fs.close().await.expect("close failed");
    }

    #[fuchsia_async::run_singlethreaded(test)]
    async fn write_attr_trims_beyond_new_end() {
        // When writing, multi_write will deallocate old extents that overlap with the new data,
        // but it doesn't trim anything beyond that, since it doesn't know what the total size will
        // be. write_attr does know, because it writes the whole attribute at once, so we need to
        // make sure it cleans up properly.
        let (fs, object) = test_filesystem_and_empty_object().await;

        let block_size = fs.block_size();
        let buf_size = block_size * 2;
        let attribute_id = AttributeId::TEST_ID;

        let mut transaction = (*object).new_transaction(attribute_id).await.unwrap();
        let mut buffer = object.allocate_buffer(buf_size as usize).await;
        buffer.fill(3);
        // Writing two separate ranges, even if they are contiguous, forces them to be separate
        // extent records.
        object
            .multi_write(
                &mut transaction,
                attribute_id,
                &[0..block_size.get(), block_size.get()..block_size * 2],
                buffer.as_mut(),
            )
            .await
            .unwrap();
        transaction.add(
            object.store().store_object_id,
            Mutation::replace_or_insert_object(
                ObjectKey::attribute(object.object_id(), attribute_id, AttributeKey::Attribute),
                ObjectValue::attribute(block_size * 2),
            ),
        );
        transaction.commit().await.unwrap();

        crate::fsck::fsck(fs.clone()).await.unwrap();

        let mut transaction = (*object).new_transaction(attribute_id).await.unwrap();
        let needs_trim = (*object)
            .write_attr(&mut transaction, attribute_id, &vec![3u8; block_size.get() as usize])
            .await
            .unwrap();
        assert!(!needs_trim.0);
        transaction.commit().await.unwrap();

        crate::fsck::fsck(fs.clone()).await.unwrap();

        fs.close().await.expect("close failed");
    }

    #[fuchsia_async::run_singlethreaded(test)]
    async fn write_new_attr_in_batches_multiple_txns() {
        let (fs, object) = test_filesystem_and_empty_object().await;
        let merkle_tree = vec![1; 3 * WRITE_ATTR_BATCH_SIZE];
        let mut transaction = (*object).new_transaction(AttributeId::TEST_ID).await.unwrap();
        object
            .write_new_attr_in_batches(
                &mut transaction,
                AttributeId::TEST_ID,
                &merkle_tree,
                WRITE_ATTR_BATCH_SIZE,
            )
            .await
            .expect("failed to write merkle attribute");

        transaction.add(
            object.store().store_object_id,
            Mutation::replace_or_insert_object(
                ObjectKey::graveyard_attribute_entry(
                    object.store().graveyard_directory_object_id(),
                    object.object_id(),
                    AttributeId::TEST_ID,
                ),
                ObjectValue::None,
            ),
        );
        transaction.commit().await.unwrap();
        assert_eq!(
            object.read_attr(AttributeId::TEST_ID).await.expect("read_attr failed"),
            Some(merkle_tree.into())
        );

        fs.close().await.expect("close failed");
    }

    #[fuchsia_async::run_singlethreaded(test)]
    async fn test_read_large_buffer_excessive_partitions() {
        let (_fs, object) = test_filesystem_and_empty_object().await;

        // Write 5 MiB of data so that reading it spans > MAX_HASH_PARTITIONS (5 > 4 partitions).
        let size = 5 * 1024 * 1024;
        let mut buf = object.allocate_buffer(size).await;
        buf.as_mut_slice().fill(0xab);
        object.write_or_append(Some(0), buf.as_ref()).await.expect("write failed");

        // Flush to create persistent layers with bloom filters.
        object.owner().flush().await.expect("flush failed");

        // Read the entire 5 MiB buffer back.
        let mut read_buf = object.allocate_buffer(size).await;
        assert_eq!(object.read_aligned(0, read_buf.as_mut()).await.expect("read failed"), size);
        assert_eq!(read_buf.as_slice(), buf.as_slice());
    }

    /// cladefs: `ExtentMode::Cow` writes emit empty checksums (`Checksums::fletcher(Vec::new())`)
    /// while preserving missing-extent error semantics (`NoExtent`), unlike `ExtentMode::Raw`
    /// which zero-fills missing extents (board 10535).
    #[fuchsia_async::run_singlethreaded(test)]
    async fn test_cow_writes_emit_empty_checksums_and_fail_on_missing_extent() {
        use crate::checksum::Checksums;
        use crate::filesystem::FxFilesystemBuilder;
        use crate::lsm_tree::Query;
        use crate::lsm_tree::types::LayerIterator as _;
        use crate::object_store::{Extent, ExtentMode, ExtentValue};
        use storage_device::NoExtent;

        for barriers_enabled in [false, true] {
            let device = DeviceHolder::new(FakeDevice::new(4096, 4096));
            let fs = FxFilesystemBuilder::new()
                .format(true)
                .barriers_enabled(barriers_enabled)
                .open(device)
                .await
                .expect("open failed");
            let store = fs.root_store();
            let bs = fs.block_size().get();

            let mut transaction = store
                .new_transaction(
                    lock_keys![LockKey::object(
                        store.store_object_id(),
                        store.root_directory_object_id(),
                    )],
                    Options::default(),
                )
                .await
                .expect("new_transaction failed");
            let cow_obj =
                ObjectStore::create_object(&store, &mut transaction, HandleOptions::default())
                    .await
                    .expect("create_object cow failed");
            let raw_obj = ObjectStore::create_object(
                &store,
                &mut transaction,
                HandleOptions { skip_checksums: true, ..Default::default() },
            )
            .await
            .expect("create_object raw failed");
            let root =
                Directory::open(&store, store.root_directory_object_id()).await.expect("open");
            root.add_child_file(&mut transaction, "cow", &cow_obj).await.expect("add cow");
            root.add_child_file(&mut transaction, "raw", &raw_obj).await.expect("add raw");
            transaction.commit().await.expect("commit failed");

            let mut write_buf = cow_obj.allocate_buffer(3 * bs as usize).await;
            write_buf.as_mut_slice().fill(0x5a);
            cow_obj.write_or_append(Some(0), write_buf.as_ref()).await.expect("cow write");
            raw_obj.write_or_append(Some(0), write_buf.as_ref()).await.expect("raw write");

            // Partial middle overwrite exercises `ExtentValue::shrunk` and `offset_by` on empty
            // Cow checksums during LSM merge.
            let mut patch = cow_obj.allocate_buffer(bs as usize).await;
            patch.as_mut_slice().fill(0x3c);
            cow_obj.write_or_append(Some(bs), patch.as_ref()).await.expect("cow patch");
            store.flush().await.expect("flush failed");
            crate::fsck::fsck(fs.clone()).await.expect("fsck failed");

            // Verify every Cow extent record has `ExtentMode::Cow(Checksums::fletcher(vec![]))`.
            let layer_set = store.tree().layer_set();
            let mut merger = layer_set.merger();
            let mut iter = merger
                .query(Query::FullRange(&ObjectKey::attribute(
                    cow_obj.object_id(),
                    AttributeId::DATA,
                    AttributeKey::Extent(Extent::search_key_from_offset(0)),
                )))
                .await
                .expect("query failed");
            let mut cow_extents = Vec::new();
            while let Some(item) = iter.get() {
                if item.key.object_id != cow_obj.object_id() {
                    break;
                }
                if let ObjectValue::Extent(ExtentValue::Some { extent, mode, .. }) = item.value {
                    assert_eq!(
                        mode,
                        &ExtentMode::Cow(Checksums::fletcher(Vec::new())),
                        "barriers_enabled={barriers_enabled}: Cow extent must carry empty checksums"
                    );
                    cow_extents.push(*extent);
                }
                iter.advance().await.expect("advance failed");
            }
            assert_eq!(cow_extents.len(), 3, "expected split [0..bs, bs..2bs, 2bs..3bs]");

            // Remove the underlying extents from the device: Cow must fail with `NoExtent`,
            // while Raw silently zero-fills.
            let raw_extent =
                raw_obj.device_extents().await.expect("raw extents")[0].device_range().extent;
            fs.device().free(cow_extents[0]).await.expect("free cow extent");
            fs.device().free(raw_extent).await.expect("free raw extent");

            let mut read_buf = cow_obj.allocate_buffer(bs as usize).await;
            read_buf.as_mut_slice().fill(0xff);
            let err = cow_obj
                .read_aligned(0, read_buf.as_mut())
                .await
                .expect_err("missing Cow extent must return error, not zeros");
            assert_eq!(
                err.downcast_ref::<NoExtent>(),
                Some(&NoExtent(cow_extents[0])),
                "barriers_enabled={barriers_enabled}: expected NoExtent, got {err:?}"
            );

            read_buf.as_mut_slice().fill(0xff);
            raw_obj
                .read_aligned(0, read_buf.as_mut())
                .await
                .expect("missing Raw extent should zero-fill");
            assert!(read_buf.as_slice().iter().all(|&b| b == 0));

            drop(read_buf);
            drop(patch);
            drop(write_buf);
            drop(iter);
            drop(merger);
            drop(layer_set);
            drop((cow_obj, raw_obj, root, store));
            fs.close().await.expect("close failed");
        }
    }

    /// cladefs: writes larger than the old 448-block (1.75 MiB) cap allocate in a single extent,
    /// survive remount and journal replay, and pass fsck both with and without barriers (board
    /// 10535).
    #[fuchsia_async::run_singlethreaded(test)]
    async fn test_large_write_allocates_single_extent_past_448_blocks() {
        use crate::filesystem::{FxFilesystemBuilder, SyncOptions};

        const OLD_CAP_BYTES: u64 = 448 * 4096;
        const WRITE_SIZE: usize = 4 * 1024 * 1024;
        assert!(WRITE_SIZE as u64 > OLD_CAP_BYTES);

        for barriers_enabled in [false, true] {
            let device = DeviceHolder::new(FakeDevice::new(8192, 4096));
            let fs = FxFilesystemBuilder::new()
                .format(true)
                .barriers_enabled(barriers_enabled)
                .open(device)
                .await
                .expect("open failed");
            let store = fs.root_store();
            let mut transaction = store
                .new_transaction(
                    lock_keys![LockKey::object(
                        store.store_object_id(),
                        store.root_directory_object_id(),
                    )],
                    Options::default(),
                )
                .await
                .expect("new_transaction failed");
            let object =
                ObjectStore::create_object(&store, &mut transaction, HandleOptions::default())
                    .await
                    .expect("create_object failed");
            let object_id = object.object_id();
            let root =
                Directory::open(&store, store.root_directory_object_id()).await.expect("open");
            root.add_child_file(&mut transaction, "large", &object).await.expect("add child");
            transaction.commit().await.expect("commit failed");

            let mut buf = object.allocate_buffer(WRITE_SIZE).await;
            for (i, byte) in buf.as_mut_slice().iter_mut().enumerate() {
                *byte = (i % 251) as u8;
            }
            let expected = buf.as_slice().to_vec();
            object.write_or_append(Some(0), buf.as_ref()).await.expect("large write failed");

            let extents = object.device_extents().await.expect("device_extents failed");
            assert_eq!(
                extents.len(),
                1,
                "barriers_enabled={barriers_enabled}: 4 MiB write should allocate a single extent, got {extents:?}"
            );
            assert_eq!(extents[0].length(), WRITE_SIZE as u64);

            // Sync journal and remount to verify journal replay (including split `DataChecksums`
            // when `!barriers_enabled`), fsck, and full readback.
            fs.sync(SyncOptions { flush_device: true, ..Default::default() })
                .await
                .expect("sync failed");
            drop(buf);
            drop((object, root, store));
            fs.close().await.expect("close failed");

            let device = fs.take_device().await;
            device.reopen(false);
            let fs = FxFilesystemBuilder::new()
                .barriers_enabled(barriers_enabled)
                .open(device)
                .await
                .expect("remount failed");
            crate::fsck::fsck(fs.clone()).await.expect("fsck failed");
            let store = fs.root_store();
            let reopened = ObjectStore::open_object(&store, object_id, HandleOptions::default())
                .await
                .expect("reopen failed");
            let mut read_buf = reopened.allocate_buffer(WRITE_SIZE).await;
            assert_eq!(
                reopened.read_aligned(0, read_buf.as_mut()).await.expect("read failed"),
                WRITE_SIZE
            );
            assert_eq!(read_buf.as_slice(), expected.as_slice());

            drop(read_buf);
            drop((reopened, store));
            fs.close().await.expect("close failed");
        }
    }

    #[ignore = "board 15180: multiple large xattrs in one transaction collide on AttributeId"]
    #[fuchsia_async::run_singlethreaded(test)]
    async fn test_multiple_large_xattrs_in_same_transaction_do_not_collide() {
        let (fs, object) = test_filesystem_and_empty_object().await;
        let basic = StoreObjectHandle::new(
            object.owner().clone(),
            object.object_id(),
            HandleOptions::default(),
        );
        let store = fs.root_store();
        let mut transaction = store
            .new_transaction(
                lock_keys![LockKey::object(store.store_object_id(), object.object_id())],
                Options::default(),
            )
            .await
            .expect("new_transaction failed");

        let first = vec![0xAA; 512];
        let second = vec![0xBB; 512];
        basic
            .set_extended_attribute_impl(
                b"user.first".to_vec(),
                first.clone(),
                SetExtendedAttributeMode::Create,
                &mut transaction,
            )
            .await
            .expect("set first xattr failed");
        basic
            .set_extended_attribute_impl(
                b"user.second".to_vec(),
                second.clone(),
                SetExtendedAttributeMode::Create,
                &mut transaction,
            )
            .await
            .expect("set second xattr failed");
        transaction.commit().await.expect("commit failed");

        assert_eq!(
            basic.get_extended_attribute(b"user.first".to_vec()).await.expect("get first"),
            first,
            "first large xattr was overwritten by second large xattr in same transaction"
        );
        assert_eq!(
            basic.get_extended_attribute(b"user.second".to_vec()).await.expect("get second"),
            second
        );
        crate::fsck::fsck(fs.clone()).await.expect("fsck failed");
        fs.close().await.expect("close failed");
    }

    #[ignore = "board 15183: read_aligned at final block of u64::MAX attribute overflows u64"]
    #[fuchsia_async::run_singlethreaded(test)]
    async fn test_read_aligned_at_final_block_of_u64_max_attribute_does_not_overflow() {
        let fs = FxFilesystem::new_empty(DeviceHolder::new(FakeDevice::new(16384, 4096)))
            .await
            .expect("new_empty failed");
        let store = fs.root_store();
        let mut transaction = store
            .new_transaction(lock_keys![], Options::default())
            .await
            .expect("new_transaction failed");
        let handle = ObjectStore::create_object(&store, &mut transaction, HandleOptions::default())
            .await
            .expect("create_object failed");
        let key =
            ObjectKey::attribute(handle.object_id(), AttributeId::DATA, AttributeKey::Attribute);
        transaction.add(
            store.store_object_id(),
            Mutation::replace_or_insert_object(key, ObjectValue::attribute(u64::MAX)),
        );
        transaction.commit().await.expect("commit failed");

        let basic =
            StoreObjectHandle::new(store.clone(), handle.object_id(), HandleOptions::default());
        let mut buf = basic.allocate_buffer(4096).await;
        // Offset 0xfffffffffffff000 is 4 KiB block-aligned and < u64::MAX.
        // Reading 4 KiB here must not panic on `offset + buf.len() as u64` overflow.
        let _ = basic.read_aligned(AttributeId::DATA, u64::MAX - 4095, buf.as_mut()).await;
        fs.close().await.expect("close failed");
    }

    #[fuchsia_async::run_singlethreaded(test)]
    async fn test_remove_extended_attribute_with_many_extents_does_not_panic() {
        let fs = FxFilesystem::new_empty(DeviceHolder::new(FakeDevice::new(65536, 4096)))
            .await
            .expect("new_empty failed");
        let store = fs.root_store();
        let bs = fs.block_size().get();
        let mut transaction = store
            .new_transaction(lock_keys![], Options::default())
            .await
            .expect("new_transaction failed");
        let handle = ObjectStore::create_object(&store, &mut transaction, HandleOptions::default())
            .await
            .expect("create_object failed");
        let attr_id = AttributeId::XATTR_RANGE_START;
        let num_extents: u64 = 1200;
        transaction.add(
            store.store_object_id(),
            Mutation::replace_or_insert_object(
                ObjectKey::extended_attribute(handle.object_id(), b"user.many".to_vec()),
                ObjectValue::extended_attribute(attr_id),
            ),
        );
        transaction.add(
            store.store_object_id(),
            Mutation::replace_or_insert_object(
                ObjectKey::attribute(handle.object_id(), attr_id, AttributeKey::Attribute),
                ObjectValue::attribute(2 * num_extents * bs),
            ),
        );
        transaction.commit().await.expect("commit failed");

        let basic =
            StoreObjectHandle::new(store.clone(), handle.object_id(), HandleOptions::default());
        let mut buf = basic.allocate_buffer(bs as usize).await;
        buf.as_mut_slice().fill(0x5a);
        // Attach 500 non-adjacent single-block extents to the xattr attribute so `trim_some` hits
        // `transaction.is_full()` and returns `TrimResult::Incomplete`.
        for i in 0..num_extents {
            let mut txn = store
                .new_transaction(
                    lock_keys![LockKey::object(store.store_object_id(), handle.object_id())],
                    Options::default(),
                )
                .await
                .expect("new_transaction failed");
            let off = 2 * i * bs;
            basic
                .multi_write(&mut txn, attr_id, &[off..off + bs], buf.as_mut())
                .await
                .expect("multi_write failed");
            txn.commit().await.expect("commit failed");
        }

        // Removing the xattr must handle `TrimResult::Incomplete` cleanly (multi-transaction or
        // error) instead of panicking on `assert_matches!(trim_result, TrimResult::Done(_))`.
        let _ = basic.remove_extended_attribute(b"user.many".to_vec()).await;
        fs.close().await.expect("close failed");
    }
}
