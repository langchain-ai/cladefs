// Copyright 2024 The Fuchsia Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

// PersistentLayer object format
//
// The layer is made up of 1 or more "blocks" whose size are some multiple of the block size used
// by the underlying handle.
//
// The persistent layer has 4 types of blocks:
//  - Header block
//  - Data block
//  - BloomFilter block
//  - Seek block (+LayerInfo)
//
// The structure of the file is as follows:
//
// blk#     contents
// 0        [Header]
// 1        [Data]
// 2        [Data]
// ...      [Data]
// L        [BloomFilter]
// L + 1    [BloomFilter]
// ...      [BloomFilter]
// M        [Seek]
// M + 1    [Seek]
// ...      [Seek]
// N        [Seek/LayerInfo]
//
// Generally, there will be an order of magnitude more Data blocks than Seek/BloomFilter blocks.
//
// Header contains a Version-prefixed LayerHeader struct.  This version is used for everything in
// the layer file.
//
// Data blocks contain a little endian encoded u16 item count at the start, then a series of
// serialized items, and a list of little endian u16 offsets within the block for where
// serialized items start, excluding the first item (since it is at a known offset). The list of
// offsets ends at the end of the block and since the items are of variable length, there may be
// space between the two sections if the next item and its offset cannot fit into the block.
//
// |item_count|item|item|item|item|item|item|dead space|offset|offset|offset|offset|offset|
//
// BloomFilter blocks contain a bitmap which is used to probabilistically determine if a given key
// might exist in the layer file.   See `BloomFilter` for details on this structure.  Note that this
// can be absent from the file for small layer files.
//
// Seek/LayerInfo blocks contain both the seek table, and a single LayerInfo struct at the tail of
// the last block, with the LayerInfo's length written as a little-endian u64 at the very end.  The
// padding between the two structs is ignored but nominally is zeroed. They share blocks to avoid
// wasting padding bytes.  Note that the seek table can be absent from the file for small layer
// files (but there will always be one block for the LayerInfo).
//
// The seek table contains a little-endian u64 for each data block, recording the leading u64 of
// that block's first key. Entries are in sorted order (duplicates are possible when an object
// spans multiple blocks).

use crate::drop_event::DropEvent;
use crate::errors::FxfsError;
use crate::filesystem::MAX_BLOCK_SIZE;
use crate::log::*;
use crate::lsm_tree::bloom_filter::{BloomFilterReader, BloomFilterWriter};
use crate::lsm_tree::types::{
    BoxedLayerIterator, Existence, FuzzyHash, Item, ItemRef, Key, Layer, LayerIterator, LayerValue,
    LayerWriter, MaybeContainsKey,
};
use crate::object_handle::{LayerObject, ObjectHandle, ReadObjectHandle, WriteBytes};
use crate::object_store::caching_object_handle::{CHUNK_SIZE, CachedChunk, CachingObjectHandle};
use crate::object_store::extent::MIN_BLOCK_SIZE;
use crate::object_store::{DataObjectHandle, HandleOptions, ObjectStore};
use crate::serialized_types::serialized_key::{KeyDeserializer, compare_keys};
use crate::serialized_types::{
    EARLIEST_SUPPORTED_VERSION, LATEST_VERSION, Version, Versioned, VersionedLatest,
};
use anyhow::{Context, Error, anyhow, ensure};
use async_trait::async_trait;
use byteorder::{ByteOrder, LittleEndian, ReadBytesExt, WriteBytesExt};
use fprint::TypeFingerprint;
use fuchsia_sync::Mutex;
use futures::future::BoxFuture;
use futures::stream::{FuturesUnordered, TryStreamExt};
use serde::{Deserialize, Serialize};
use static_assertions::const_assert;
use std::cmp::Ordering;
use std::io::{Read as _, Write as _};
use std::marker::PhantomData;
use std::ops::Bound;
use std::sync::Arc;
use storage_units::BlockSize;

const PERSISTENT_LAYER_MAGIC: &[u8; 8] = b"FxfsLayr";

/// LayerHeader is stored in the first block of the persistent layer.
pub type LayerHeader = LayerHeaderV39;

#[derive(Debug, Serialize, Deserialize, TypeFingerprint, Versioned)]
pub struct LayerHeaderV39 {
    /// 'FxfsLayr'
    magic: [u8; 8],
    /// The block size used within this layer file. This is typically set at compaction time to the
    /// same block size as the underlying object handle.
    ///
    /// (Each block starts with a 2 byte item count so there is a 64k item limit per block,
    /// regardless of block size).
    block_size: u64,
}

/// The last block of each layer contains metadata for the rest of the layer.
pub type LayerInfo = LayerInfoV39;

#[derive(Debug, Serialize, Deserialize, TypeFingerprint, Versioned)]
pub struct LayerInfoV39 {
    /// How many items are in the layer file.  Mainly used for sizing bloom filters during
    /// compaction.
    num_items: usize,
    /// The number of data blocks in the layer file.
    num_data_blocks: u64,
    /// The size of the bloom filter in the layer file.  Not necessarily block-aligned.
    bloom_filter_size_bytes: usize,
    /// The seed for the nonces used in the bloom filter.
    bloom_filter_seed: u64,
    /// How many nonces to use for bloom filter hashing.
    bloom_filter_num_hashes: usize,
}

struct LayerData<K> {
    object_id: u64,
    version: Version,
    block_size: BlockSize,
    data_size: u64,
    seek_table: Vec<u64>,
    num_items: usize,
    bloom_filter: Option<BloomFilterReader<K>>,
    close_event: Mutex<Option<Arc<DropEvent>>>,
}

impl<K> LayerData<K> {
    fn data_offset(&self) -> u64 {
        NUM_HEADER_BLOCKS * self.block_size
    }
}

/// A handle to an asynchronous, chunk-cached persistent layer.
pub struct PersistentLayer<K, V> {
    object_handle: CachingObjectHandle<Arc<dyn LayerObject>>,
    data: LayerData<K>,
    _value_type: PhantomData<V>,
}

/// A handle to a synchronous, slice-backed persistent layer.
pub struct SyncPersistentLayer<K, V> {
    object_handle: Arc<dyn LayerObject>,
    data: LayerData<K>,
    _value_type: PhantomData<V>,
}

struct BufferCursor<B> {
    buffer: B,
    pos: usize,
}

impl<B: LayerBuffer> BufferCursor<B> {
    fn as_bytes(&self) -> &[u8] {
        self.buffer.as_bytes_from(self.pos)
    }
}

impl<B: LayerBuffer> std::io::Read for BufferCursor<B> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let to_read = self.buffer.read_at(self.pos, buf);
        self.pos += to_read;
        Ok(to_read)
    }
}

trait LayerBuffer {
    fn read_at(&self, pos: usize, buf: &mut [u8]) -> usize;

    fn as_bytes_from(&self, pos: usize) -> &[u8];
}

struct ChunkBuffer<'iter> {
    handle: &'iter CachingObjectHandle<Arc<dyn LayerObject>>,
    chunk: Option<CachedChunk>,
}

impl LayerBuffer for ChunkBuffer<'_> {
    fn read_at(&self, pos: usize, buf: &mut [u8]) -> usize {
        let Some(chunk) = &self.chunk else {
            return 0;
        };
        let to_read = std::cmp::min(buf.len(), chunk.len().saturating_sub(pos));
        if to_read > 0 {
            buf[..to_read].copy_from_slice(&chunk[pos..pos + to_read]);
        }
        to_read
    }

    fn as_bytes_from(&self, pos: usize) -> &[u8] {
        self.chunk.as_ref().and_then(|c| c.get(pos..)).unwrap_or(&[])
    }
}

struct SliceBuffer<'iter> {
    slice: &'iter [u8],
}

impl LayerBuffer for SliceBuffer<'_> {
    fn read_at(&self, pos: usize, buf: &mut [u8]) -> usize {
        let to_read = std::cmp::min(buf.len(), self.slice.len().saturating_sub(pos));
        if to_read > 0 {
            buf[..to_read].copy_from_slice(&self.slice[pos..pos + to_read]);
        }
        to_read
    }

    fn as_bytes_from(&self, pos: usize) -> &[u8] {
        self.slice.get(pos..).unwrap_or(&[])
    }
}

// For small layer files, don't bother with the bloom filter.  Arbitrarily chosen.
const MINIMUM_DATA_BLOCKS_FOR_BLOOM_FILTER: usize = 4;

// How many blocks we reserve for the header.  Data blocks start at this offset.
const NUM_HEADER_BLOCKS: u64 = 1;

/// The smallest possible (empty) layer file is always 2 blocks, one for the header and one for
/// LayerInfo.
const MINIMUM_LAYER_FILE_BLOCKS: u64 = 2;

// Put safety rails on the size of the bloom filter and seek table to avoid OOMing the system.
// It's more likely that tampering has occurred in these cases.
const MAX_BLOOM_FILTER_SIZE: usize = 64 * 1024 * 1024;
const MAX_SEEK_TABLE_SIZE: usize = 64 * 1024 * 1024;

// The following constants refer to sizes of metadata in the data blocks.
const PER_DATA_BLOCK_HEADER_SIZE: usize = 2;
const PER_DATA_BLOCK_SEEK_ENTRY_SIZE: usize = 2;

enum KeyState {
    None,
    InPlace,
}

// A key-only iterator, used while seeking through the tree.
struct KeyOnlyIterator<'iter, K: Key, V: LayerValue, B> {
    // Allocated out of |layer|.
    buffer: BufferCursor<B>,

    layer: &'iter LayerData<K>,

    // The position of the _next_ block to be read.
    pos: u64,

    // The item index in the current block.
    item_index: u16,

    // The number of items in the current block.
    item_count: u16,

    // The current key state.
    key: KeyState,

    // The base value used for decoding keys in the current block.
    current_block_base_u64: u64,

    _value_type: PhantomData<V>,
}

impl<K: Key, V: LayerValue, B: LayerBuffer> KeyOnlyIterator<'_, K, V, B> {
    fn corruption_error(&self, err: impl std::fmt::Display + Send + Sync + 'static) -> Error {
        anyhow!(FxfsError::Inconsistent).context(err)
    }

    // Repositions the iterator to point to the `index`'th item in the current block.
    // Returns an error if the index is out of range or the resulting offset contains an obviously
    // invalid value.
    fn seek_to_block_item(&mut self, index: u16) -> Result<(), Error> {
        ensure!(index < self.item_count, FxfsError::OutOfRange);
        if index == self.item_index && matches!(self.key, KeyState::None) {
            // Fast-path when we are seeking in a linear manner, as is the case when advancing a
            // wrapping iterator that also deserializes the values.
            return Ok(());
        }
        let block_start =
            self.layer.block_size.align_down((self.buffer.pos as u64).saturating_sub(1)) as usize;
        let offset_in_block = if index == 0 {
            // First entry isn't actually recorded, it is at the start of the block after the item
            // count.
            PER_DATA_BLOCK_HEADER_SIZE
        } else {
            let old_buffer_pos = self.buffer.pos;
            let seek_entry_pos = (block_start + self.layer.block_size.get() as usize)
                .checked_sub(PER_DATA_BLOCK_SEEK_ENTRY_SIZE * usize::from(self.item_count - index))
                .ok_or_else(|| {
                    self.corruption_error(format!(
                        "Invalid item count {} for index {index}",
                        self.item_count
                    ))
                })?;
            if seek_entry_pos < block_start + PER_DATA_BLOCK_HEADER_SIZE {
                return Err(self.corruption_error(format!(
                    "Invalid item count {} for index {index}",
                    self.item_count
                )));
            }
            self.buffer.pos = seek_entry_pos;
            let res = self.buffer.read_u16::<LittleEndian>();
            self.buffer.pos = old_buffer_pos;
            let offset_in_block = res
                .map_err(|e| self.corruption_error(e))
                .context("Failed to read offset")? as usize;
            if offset_in_block >= self.layer.block_size.get() as usize
                || offset_in_block <= PER_DATA_BLOCK_HEADER_SIZE
            {
                return Err(self
                    .corruption_error(format!("Offset {offset_in_block} is out of valid range.")));
            }
            offset_in_block
        };
        self.item_index = index;
        self.key = KeyState::None;
        self.buffer.pos = block_start + offset_in_block;
        Ok(())
    }

    fn take_item(&mut self) -> Result<Option<Item<K, V>>, Error> {
        let key = match std::mem::replace(&mut self.key, KeyState::None) {
            KeyState::None => return Ok(None),
            KeyState::InPlace => {
                let (mut deserializer, key_len) =
                    KeyDeserializer::new(self.buffer.as_bytes(), Some(self.current_block_base_u64))
                        .map_err(|e| self.corruption_error(e))
                        .context("Corrupt layer (key format)")?;
                let key = K::deserialize_key_from(&mut deserializer)
                    .map_err(|e| self.corruption_error(e))
                    .context("Corrupt layer (key)")?;
                if !deserializer.is_empty() {
                    return Err(self.corruption_error("Trailing bytes in serialized key"));
                }
                self.buffer.pos += key_len;
                key
            }
        };
        let value = V::deserialize_from_version(self.buffer.by_ref(), self.layer.version)
            .map_err(|e| self.corruption_error(e))
            .context("Corrupt layer (value)")?;
        // cladefs: the trust boundary of what a layer holds, which is what an image says: an item
        // that couldn't be is refused here, as it's read, so that what reads it after needn't ask
        // (`LayerKey::is_valid_item`, TASK-153.12). The block size is the store's, which its
        // layers are written in.
        if !key.is_valid_item(&value, self.layer.block_size) {
            return Err(self.invalid_item(&key, &value));
        }
        Ok(Some(Item { key, value }))
    }

    /// cladefs: what refuses an item no layer may hold (`take_item`), out of the way of what reads
    /// one: no layer Fxfs writes holds one.
    #[cold]
    #[inline(never)]
    fn invalid_item(&self, key: &K, value: &V) -> Error {
        self.corruption_error(format!("{key:?} can't hold {value:?}"))
            .context("Corrupt layer (item)")
    }

    fn read_block_header(&mut self) -> Result<(), Error> {
        self.item_count =
            self.buffer.read_u16::<LittleEndian>().map_err(|e| self.corruption_error(e))?;
        if self.item_count == 0 {
            return Err(self.corruption_error(format!(
                "Read block with zero item count (object: {}, offset: {})",
                self.layer.object_id, self.pos
            )));
        }
        if PER_DATA_BLOCK_HEADER_SIZE
            + (usize::from(self.item_count) - 1) * PER_DATA_BLOCK_SEEK_ENTRY_SIZE
            >= self.layer.block_size.get() as usize
        {
            return Err(self.corruption_error("Block seek table overlaps header"));
        }
        debug!(
            pos = self.pos,
            object_size = self.layer.data_offset() + self.layer.data_size,
            oid = self.layer.object_id;
            ""
        );
        let block_index = (self.pos - self.layer.data_offset()) / self.layer.block_size;
        self.current_block_base_u64 = *self
            .layer
            .seek_table
            .get(block_index as usize)
            .ok_or_else(|| self.corruption_error("Block index out of bounds"))?;
        self.pos += self.layer.block_size;
        self.item_index = 0;
        self.key = KeyState::None;
        Ok(())
    }

    fn deserialize_current_key(&mut self) -> Result<(), Error> {
        self.seek_to_block_item(self.item_index)?;
        self.key = KeyState::InPlace;
        self.item_index += 1;
        Ok(())
    }
}

impl<'iter, K: Key, V: LayerValue> KeyOnlyIterator<'iter, K, V, ChunkBuffer<'iter>> {
    fn new_async(layer: &'iter PersistentLayer<K, V>, pos: u64) -> Self {
        assert!(layer.data.block_size.is_aligned(pos));
        Self {
            layer: &layer.data,
            buffer: BufferCursor {
                buffer: ChunkBuffer { handle: &layer.object_handle, chunk: None },
                pos: (pos % CHUNK_SIZE) as usize,
            },
            pos,
            item_index: 0,
            item_count: 0,
            key: KeyState::None,
            current_block_base_u64: 0,
            _value_type: PhantomData,
        }
    }

    async fn advance(&mut self) -> Result<(), Error> {
        if self.item_index >= self.item_count {
            if self.pos >= self.layer.data_offset() + self.layer.data_size {
                self.key = KeyState::None;
                return Ok(());
            }
            if self.buffer.buffer.chunk.is_none() || CHUNK_SIZE.is_aligned(self.pos) {
                self.buffer.buffer.chunk = Some(
                    self.buffer
                        .buffer
                        .handle
                        .read(self.pos as usize)
                        .await
                        .context("Reading during advance")?,
                );
            }
            self.buffer.pos = (self.pos % CHUNK_SIZE) as usize;
            self.read_block_header()?;
        }
        self.deserialize_current_key()
    }

    fn try_advance(&mut self) -> Result<bool, Error> {
        if self.item_index >= self.item_count {
            if self.pos >= self.layer.data_offset() + self.layer.data_size {
                self.key = KeyState::None;
                return Ok(true);
            }
            if self.buffer.buffer.chunk.is_none() || CHUNK_SIZE.is_aligned(self.pos) {
                self.buffer.buffer.chunk = self.buffer.buffer.handle.try_read(self.pos as usize);
                if self.buffer.buffer.chunk.is_none() {
                    return Ok(false);
                }
            }
            self.buffer.pos = (self.pos % CHUNK_SIZE) as usize;
            self.read_block_header()?;
        }
        self.deserialize_current_key()?;
        Ok(true)
    }
}

impl<'iter, K: Key, V: LayerValue> KeyOnlyIterator<'iter, K, V, SliceBuffer<'iter>> {
    fn new_sync(layer: &'iter SyncPersistentLayer<K, V>, pos: u64) -> Self {
        assert!(layer.data.block_size.is_aligned(pos));
        let slice = layer.object_handle.as_slice().expect("slice must be present");
        Self {
            layer: &layer.data,
            buffer: BufferCursor { buffer: SliceBuffer { slice }, pos: pos as usize },
            pos,
            item_index: 0,
            item_count: 0,
            key: KeyState::None,
            current_block_base_u64: 0,
            _value_type: PhantomData,
        }
    }

    fn advance(&mut self) -> Result<(), Error> {
        if self.item_index >= self.item_count {
            if self.pos >= self.layer.data_offset() + self.layer.data_size {
                self.key = KeyState::None;
                return Ok(());
            }
            self.buffer.pos = self.pos as usize;
            self.read_block_header()?;
        }
        self.deserialize_current_key()
    }
}

struct Iterator<'iter, K: Key, V: LayerValue, B> {
    inner: KeyOnlyIterator<'iter, K, V, B>,
    // The current item.
    item: Option<Item<K, V>>,
}

impl<'iter, K: Key, V: LayerValue, B: LayerBuffer> Iterator<'iter, K, V, B> {
    fn new(mut seek_iterator: KeyOnlyIterator<'iter, K, V, B>) -> Result<Self, Error> {
        let item = seek_iterator.take_item()?;
        Ok(Self { inner: seek_iterator, item })
    }

    /// cladefs: takes the item the inner iterator advanced to, which comes after the last
    /// (`follows`).
    fn take_next(&mut self) -> Result<(), Error> {
        let next = self.inner.take_item()?;
        if let (Some(last), Some(next)) = (&self.item, &next)
            && !follows(&next.key, &last.key)
        {
            return Err(self.out_of_order(&next.key, &last.key));
        }
        self.item = next;
        Ok(())
    }

    /// cladefs: what refuses a key out of order (`take_next`), out of the way of what reads one.
    #[cold]
    #[inline(never)]
    fn out_of_order(&self, next: &K, last: &K) -> Error {
        self.inner
            .corruption_error(format!("{next:?} follows {last:?}"))
            .context("Corrupt layer (key order)")
    }
}

impl<'iter, K: Key, V: LayerValue> LayerIterator<K, V>
    for Iterator<'iter, K, V, ChunkBuffer<'iter>>
{
    async fn advance(&mut self) -> Result<(), Error> {
        self.inner.advance().await?;
        self.take_next()
    }

    fn advance_dyn<'a>(&'a mut self) -> Result<Option<BoxFuture<'a, Result<(), Error>>>, Error> {
        if self.inner.try_advance()? {
            self.take_next()?;
            Ok(None)
        } else {
            Ok(Some(Box::pin(self.advance())))
        }
    }

    fn get(&self) -> Option<ItemRef<'_, K, V>> {
        self.item.as_ref().map(<&Item<K, V>>::into)
    }
}

impl<'iter, K: Key, V: LayerValue> LayerIterator<K, V>
    for Iterator<'iter, K, V, SliceBuffer<'iter>>
{
    async fn advance(&mut self) -> Result<(), Error> {
        self.inner.advance()?;
        self.take_next()
    }

    fn advance_dyn<'a>(&'a mut self) -> Result<Option<BoxFuture<'a, Result<(), Error>>>, Error> {
        self.inner.advance()?;
        self.take_next()?;
        Ok(None)
    }

    fn get(&self) -> Option<ItemRef<'_, K, V>> {
        self.item.as_ref().map(<&Item<K, V>>::into)
    }
}

/// cladefs: whether `next` may follow `last` in a layer, as a layer's keys do, each after the one
/// before and overlapping none of them: what merges a layer trusts that, and fsck checks it
/// (`check_layer_file_contents`). What a layer holds is what an image says, so they may not, which
/// is refused as it's read (TASK-153.12).
fn follows<K: Key>(next: &K, last: &K) -> bool {
    last.cmp_upper_bound(next).is_lt() && !last.overlaps(next)
}

async fn load_seek_table(
    object_handle: &(impl ReadObjectHandle + 'static),
    seek_table_offset: u64,
    num_data_blocks: u64,
) -> Result<Vec<u64>, Error> {
    if num_data_blocks == 0 {
        return Ok(Vec::new());
    }

    let seek_table_size = (num_data_blocks as usize) * std::mem::size_of::<u64>();
    if seek_table_size > MAX_SEEK_TABLE_SIZE {
        return Err(anyhow!(FxfsError::NotSupported)).context("Seek table too large");
    }
    let aligned_size =
        object_handle.block_size().align_up(seek_table_size as u64).ok_or(FxfsError::TooBig)?
            as usize;
    let mut buffer = object_handle.allocate_buffer(aligned_size).await;
    let bytes_read = object_handle
        .read_aligned(seek_table_offset, buffer.as_mut())
        .await
        .context("Reading seek table blocks")?;
    ensure!(bytes_read >= seek_table_size, "Short read");

    let mut seek_table = Vec::with_capacity(num_data_blocks as usize);
    let mut prev = 0;
    for chunk in buffer.subslice(0..seek_table_size).as_slice().chunks_exact(8) {
        let next = u64::from_le_bytes(chunk.try_into().unwrap());
        // Should be in strict ascending order, otherwise something's broken, or we've gone off
        // the end and we're reading zeroes.
        if prev > next {
            return Err(anyhow!(FxfsError::Inconsistent))
                .context(format!("Seek table entry out of order, {prev:?} > {next:?}"));
        }
        prev = next;
        seek_table.push(next);
    }
    Ok(seek_table)
}

const BLOOM_FILTER_READ_CHUNK_SIZE: usize = 1024 * 1024;

async fn load_bloom_filter<K: FuzzyHash>(
    handle: &(impl ReadObjectHandle + 'static),
    bloom_filter_offset: u64,
    layer_info: &LayerInfo,
) -> Result<Option<BloomFilterReader<K>>, Error> {
    if layer_info.bloom_filter_size_bytes == 0 {
        return Ok(None);
    }
    if layer_info.bloom_filter_size_bytes > MAX_BLOOM_FILTER_SIZE {
        return Err(anyhow!(FxfsError::NotSupported)).context("Bloom filter too large");
    }
    let aligned_size = handle
        .block_size()
        .align_up(layer_info.bloom_filter_size_bytes as u64)
        .ok_or(FxfsError::TooBig)? as usize;
    let mut buffer = handle.allocate_buffer(aligned_size).await;
    let reads = FuturesUnordered::new();
    let mut offset = bloom_filter_offset;
    for chunk in buffer.as_mut().chunks_mut(BLOOM_FILTER_READ_CHUNK_SIZE) {
        let chunk_len = chunk.len() as u64;
        reads.push(async move {
            handle.read_aligned(offset, chunk).await.context("Failed to read")?;
            Ok::<(), Error>(())
        });
        offset += chunk_len;
    }
    reads.try_collect::<()>().await?;
    Ok(Some(BloomFilterReader::read(
        buffer.subslice(0..layer_info.bloom_filter_size_bytes).as_slice(),
        layer_info.bloom_filter_seed,
        layer_info.bloom_filter_num_hashes,
    )?))
}

/// cladefs: where a layer's parts are, as its trailer and size say, which may be anything: the one
/// place that does sums with them, and so the one that has to check them.
struct LayerLayout {
    data_size: u64,
    bloom_filter_offset: u64,
    seek_table_offset: u64,
}

impl LayerLayout {
    fn new(layer_info: &LayerInfo, block_size: BlockSize, size: u64) -> Result<Self, Error> {
        let data_blocks = layer_info.num_data_blocks;
        if layer_info.num_items == 0 && data_blocks > 0 {
            return Err(anyhow!(FxfsError::Inconsistent))
                .context("Invalid num_items/num_data_blocks");
        }
        // A block counts its items in 16 bits. What compacts a layer sizes a bloom filter for this.
        if layer_info.num_items as u64 > data_blocks.saturating_mul(u16::MAX as u64 + 1) {
            return Err(anyhow!(FxfsError::Inconsistent)).context("Too many items");
        }
        let total_blocks = size / block_size;
        let bloom_filter_blocks =
            block_size.align_up_to_blocks(layer_info.bloom_filter_size_bytes as u64);
        let blocks = data_blocks.checked_add(bloom_filter_blocks);
        if blocks.is_none_or(|blocks| blocks > total_blocks - MINIMUM_LAYER_FILE_BLOCKS) {
            return Err(anyhow!(FxfsError::Inconsistent)).context("Invalid number of blocks");
        }

        // No longer than it says it holds, either: a caching handle keeps an entry for each of a
        // layer's chunks. A trailer may need a block of its own, and a seek table its last.
        let seek_blocks =
            block_size.align_up_to_blocks(data_blocks * std::mem::size_of::<u64>() as u64);
        if total_blocks > NUM_HEADER_BLOCKS + data_blocks + bloom_filter_blocks + seek_blocks + 2 {
            return Err(anyhow!(FxfsError::Inconsistent)).context("Layer file too long");
        }

        Ok(Self {
            data_size: block_size * data_blocks,
            bloom_filter_offset: block_size * (NUM_HEADER_BLOCKS + data_blocks),
            seek_table_offset: block_size * (NUM_HEADER_BLOCKS + data_blocks + bloom_filter_blocks),
        })
    }
}

struct SearchKey<'a, K: Key> {
    key: &'a K,
    buf: Vec<u8>,
    cached_base: Option<u64>,
}

impl<'a, K: Key> SearchKey<'a, K> {
    fn new(key: &'a K) -> Self {
        Self { key, buf: Vec::new(), cached_base: None }
    }

    fn compare<V: LayerValue, B: LayerBuffer>(
        &mut self,
        iter: &KeyOnlyIterator<'_, K, V, B>,
    ) -> Result<Option<Ordering>, Error> {
        match &iter.key {
            KeyState::None => Ok(None),
            KeyState::InPlace => {
                let base = iter.current_block_base_u64;
                if self.cached_base != Some(base) {
                    self.buf.clear();
                    if self.key.serialize_key_with_base_into(&mut self.buf, base).is_err() {
                        return Ok(Some(Ordering::Greater));
                    }
                    self.cached_base = Some(base);
                }
                Ok(Some(
                    compare_keys(iter.buffer.as_bytes(), &self.buf)
                        .map_err(|e| iter.corruption_error(e))?,
                ))
            }
        }
    }
}

impl<K: FuzzyHash> LayerData<K> {
    async fn open(handle: &Arc<dyn LayerObject>) -> Result<Self, Error> {
        let handle_block_size = handle.block_size();
        let mut buffer = handle.allocate_buffer(handle_block_size.get() as usize).await;
        handle.read_aligned(0, buffer.as_mut()).await.context("Failed to read first block")?;
        let mut reader = buffer.as_slice();
        let version = Version::deserialize_from(&mut reader)?;

        // cladefs: refuse every layer version outside `EARLIEST_SUPPORTED_VERSION..=LATEST_VERSION`
        // (board 10527, doc-28, board 10050).
        ensure!(
            (EARLIEST_SUPPORTED_VERSION..=LATEST_VERSION).contains(&version),
            anyhow!(FxfsError::InvalidVersion)
                .context(format!("Layer of unsupported version {version}"))
        );
        let header = LayerHeader::deserialize_from_version(&mut reader, version)
            .context("Failed to deserialize header")?;
        if &header.magic != PERSISTENT_LAYER_MAGIC {
            return Err(anyhow!(FxfsError::Inconsistent).context("Invalid layer file magic"));
        }
        let block_size = BlockSize::from_u64(header.block_size).ok_or_else(|| {
            anyhow!(FxfsError::Inconsistent)
                .context(format!("Invalid block size {}", header.block_size))
        })?;
        ensure!(block_size <= MAX_BLOCK_SIZE, FxfsError::NotSupported);
        ensure!(block_size >= MIN_BLOCK_SIZE, FxfsError::NotSupported);
        if !handle_block_size.is_aligned(block_size.get()) {
            return Err(anyhow!(FxfsError::Inconsistent)).context(format!(
                "{block_size} not a multiple of handle block size {handle_block_size}"
            ));
        }

        if handle.get_size() < MINIMUM_LAYER_FILE_BLOCKS * block_size {
            return Err(anyhow!(FxfsError::Inconsistent).context("Layer file too short"));
        }

        let bs = block_size.get() as usize;
        let layer_info = {
            let last_block_offset = handle
                .get_size()
                .checked_sub(block_size.get())
                .ok_or(FxfsError::Inconsistent)
                .context("Layer file unexpectedly short")?;
            handle
                .read_aligned(last_block_offset, buffer.subslice_mut(0..bs))
                .await
                .context("Failed to read layer info")?;
            let layer_info_len =
                u64::from_le_bytes(buffer.subslice(bs - 8..bs).as_slice().try_into().unwrap());
            // cladefs: the length is what the image says, which may be anything.
            let layer_info_offset = (layer_info_len as usize)
                .checked_add(std::mem::size_of::<u64>())
                .and_then(|len| bs.checked_sub(len))
                .ok_or(FxfsError::Inconsistent)
                .context("Invalid layer info length")?;
            let mut reader = buffer.subslice(layer_info_offset..).as_slice();
            LayerInfo::deserialize_from_version(&mut reader, version)
                .context("Failed to deserialize LayerInfo")?
        };
        std::mem::drop(buffer);
        let layout = LayerLayout::new(&layer_info, block_size, handle.get_size())?;
        let bloom_filter = load_bloom_filter(handle, layout.bloom_filter_offset, &layer_info)
            .await
            .context("Failed to load bloom filter")?;

        let seek_table =
            load_seek_table(handle, layout.seek_table_offset, layer_info.num_data_blocks)
                .await
                .context("Failed to load seek table")?;

        Ok(Self {
            object_id: handle.object_id(),
            version,
            block_size,
            data_size: layout.data_size,
            seek_table,
            num_items: layer_info.num_items,
            bloom_filter,
            close_event: Mutex::new(Some(Arc::new(DropEvent::new()))),
        })
    }
}

macro_rules! seek_impl {
    ($self:ident, $bound:ident $(, $await:tt)?) => {{
        let (key, excluded) = match $bound {
            Bound::Unbounded => {
                let mut iterator = $self.key_only_iterator($self.data_offset());
                iterator.advance()$(.$await)? .context("Unbounded seek advance")?;
                return Ok(Iterator::new(iterator)?);
            }
            Bound::Included(k) => (k, false),
            Bound::Excluded(k) => (k, true),
        };
        let first_data_block_index = $self.data_offset() / $self.data.block_size;

        let (mut left_offset, mut right_offset) = if $self.data.seek_table.is_empty() {
            ($self.data_offset(), $self.data_offset() + $self.data.data_size)
        } else {
            // We are searching for a range here, as multiple items can have the same value in
            // this approximate search. Since the values in the seek table represent the first
            // key in each block (ordered by cmp_upper_bound), if the value equals the target
            // we must also search the block before it. The goal is for
            // table[left] < target < table[right].
            let target = key.get_leading_u64();
            let right_index =
                $self.data.seek_table.as_slice().partition_point(|&x| x <= target) as u64;
            if right_index == 0 {
                let mut iterator = $self.key_only_iterator($self.data_offset());
                iterator.advance()$(.$await)? .context("Initial seek advance")?;
                return Ok(Iterator::new(iterator)?);
            }
            // Since partition_point will find the index of the first place where the predicate
            // is false, we subtract 1 to get the index where it was last true.
            let left_index = $self.data.seek_table.as_slice()[..right_index as usize]
                .partition_point(|&x| x < target)
                .saturating_sub(1) as u64;

            (
                (left_index + first_data_block_index) * $self.data.block_size,
                (right_index + first_data_block_index) * $self.data.block_size,
            )
        };
        let mut left = $self.key_only_iterator(left_offset);
        left.advance()$(.$await)? .context("Initial seek advance")?;
        let mut search_key = SearchKey::new(key);
        match search_key.compare(&left)? {
            Some(Ordering::Less) => {}
            Some(Ordering::Equal) if excluded => {
                left.advance()$(.$await)??;
                return Ok(Iterator::new(left)?);
            }
            _ => return Ok(Iterator::new(left)?),
        }
        let mut right = None;
        while right_offset - left_offset > $self.data.block_size {
            // Pick a block midway.
            let mid_offset =
                $self.data.block_size.align_down(left_offset + (right_offset - left_offset) / 2);
            let mut iterator = $self.key_only_iterator(mid_offset);
            iterator.advance()$(.$await)??;
            match search_key.compare(&iterator)?.context("Unexpected EOF")? {
                Ordering::Greater => {
                    right_offset = mid_offset;
                    right = Some(iterator);
                }
                Ordering::Equal => {
                    if excluded {
                        iterator.advance()$(.$await)??;
                    }
                    return Ok(Iterator::new(iterator)?);
                }
                Ordering::Less => {
                    left_offset = mid_offset;
                    left = iterator;
                }
            }
        }

        // Finish the binary search on the block pointed to by `left`.
        let mut left_index = 0;
        let mut right_index = left.item_count;
        // If the size is zero then we don't touch the iterator.
        while left_index < (right_index - 1) {
            let mid_index = left_index + ((right_index - left_index) / 2);
            left.seek_to_block_item(mid_index).context("Read index offset for binary search")?;
            left.advance()$(.$await)??;
            match search_key.compare(&left)?.context("Unexpected EOF")? {
                Ordering::Greater => {
                    right_index = mid_index;
                }
                Ordering::Equal => {
                    if excluded {
                        left.advance()$(.$await)??;
                    }
                    return Ok(Iterator::new(left)?);
                }
                Ordering::Less => {
                    left_index = mid_index;
                }
            }
        }
        // When we don't find an exact match, we need to return with the first entry *after* the the
        // target key which might be the first one in the next block, currently already pointed to
        // by the "right" buffer, but usually it's just the result of the right index within the
        // "left" buffer.
        if right_index < left.item_count {
            left.seek_to_block_item(right_index)
                .context("Read index for offset of right pointer")?;
        } else if let Some(right) = right {
            return Ok(Iterator::new(right)?);
        } else {
            // We want the end of the layer.  `right_index == left.item_count`, so `left_index ==
            // left.item_count - 1`, and the left iterator must be positioned on `left_index` since
            // we cannot have gone through the `Ordering::Greater` path above because `right_index`
            // would not be equal to `left.item_count` in that case, so all we need to do is advance
            // the iterator.
        }
        left.advance()$(.$await)??;
        Ok(Iterator::new(left)?)
    }};
}

fn page_size() -> BlockSize {
    BlockSize::SIZE_4KIB
}

impl<K: Key, V: LayerValue> PersistentLayer<K, V> {
    pub async fn open(handle: impl LayerObject + 'static) -> Result<Arc<dyn Layer<K, V>>, Error> {
        Self::open_layer(Arc::new(handle)).await
    }

    pub async fn open_layer(handle: Arc<dyn LayerObject>) -> Result<Arc<dyn Layer<K, V>>, Error> {
        Self::open_layer_with_contents(handle, None).await
    }

    /// cladefs: as `open_layer`, with `contents`, all of the layer's, if given, cached already.
    async fn open_layer_with_contents(
        handle: Arc<dyn LayerObject>,
        contents: Option<Vec<u8>>,
    ) -> Result<Arc<dyn Layer<K, V>>, Error> {
        let data = LayerData::open(&handle).await?;
        if handle.as_slice().is_some() && data.block_size <= page_size() {
            Ok(Arc::new(SyncPersistentLayer {
                object_handle: handle,
                data,
                _value_type: PhantomData,
            }) as Arc<dyn Layer<K, V>>)
        } else {
            let object_handle = match contents {
                Some(contents) if contents.len() as u64 == handle.get_size() => {
                    CachingObjectHandle::new_with_contents(handle, &contents)
                }
                _ => CachingObjectHandle::new(handle),
            };
            Ok(Arc::new(PersistentLayer { object_handle, data, _value_type: PhantomData })
                as Arc<dyn Layer<K, V>>)
        }
    }

    pub async fn open_async(handle: Arc<dyn LayerObject>) -> Result<Arc<Self>, Error> {
        let data = LayerData::open(&handle).await?;
        Ok(Arc::new(PersistentLayer {
            object_handle: CachingObjectHandle::new(handle),
            data,
            _value_type: PhantomData,
        }))
    }

    /// Opens a persistent layer backed by `handle`.
    pub async fn open_handle(
        handle: DataObjectHandle<ObjectStore>,
    ) -> Result<Arc<dyn Layer<K, V>>, Error> {
        Self::open_layer_with_contents(Arc::new(handle), None).await
    }

    fn data_offset(&self) -> u64 {
        self.data.data_offset()
    }

    fn key_only_iterator(&self, pos: u64) -> KeyOnlyIterator<'_, K, V, ChunkBuffer<'_>> {
        KeyOnlyIterator::new_async(self, pos)
    }

    async fn seek<'a>(
        &'a self,
        bound: Bound<&K>,
    ) -> Result<Iterator<'a, K, V, ChunkBuffer<'a>>, Error> {
        seek_impl!(self, bound, await)
    }
}

impl<K: Key, V: LayerValue> SyncPersistentLayer<K, V> {
    pub async fn open(handle: Arc<dyn LayerObject>) -> Result<Arc<Self>, Error> {
        ensure!(handle.as_slice().is_some(), FxfsError::InvalidArgs);
        let data = LayerData::open(&handle).await?;
        ensure!(data.block_size <= page_size(), FxfsError::NotSupported);
        Ok(Arc::new(Self { object_handle: handle, data, _value_type: PhantomData }))
    }

    fn data_offset(&self) -> u64 {
        self.data.data_offset()
    }

    fn key_only_iterator(&self, pos: u64) -> KeyOnlyIterator<'_, K, V, SliceBuffer<'_>> {
        KeyOnlyIterator::new_sync(self, pos)
    }

    fn seek<'a>(&'a self, bound: Bound<&K>) -> Result<Iterator<'a, K, V, SliceBuffer<'a>>, Error> {
        seek_impl!(self, bound)
    }
}

/// Opens a persistent layer from a newly created or existing `DataObjectHandle`.
pub async fn layer_from_handle<K: Key, V: LayerValue>(
    handle: DataObjectHandle<ObjectStore>,
) -> Result<Arc<dyn Layer<K, V>>, Error> {
    PersistentLayer::open_handle(handle).await
}

/// cladefs: as `layer_from_handle`, for a layer just written through `writer`, which kept what it
/// wrote: cached already, rather than read back as soon as the layer is used (as a compaction's
/// layer is: a directory listed after a compaction read the layer's chunks back one by one).
pub async fn layer_from_written_handle<K: Key, V: LayerValue>(
    handle: DataObjectHandle<ObjectStore>,
    kept: &KeptContents,
) -> Result<Arc<dyn Layer<K, V>>, Error> {
    PersistentLayer::open_layer_with_contents(Arc::new(handle), kept.take()).await
}

/// cladefs: what a `KeptWriter` wrote, once it completed, unless it wrote more than it keeps.
#[derive(Clone, Default)]
pub struct KeptContents(Arc<std::sync::Mutex<Option<Vec<u8>>>>);

impl KeptContents {
    fn take(&self) -> Option<Vec<u8>> {
        self.0.lock().unwrap().take()
    }
}

/// cladefs: a writer that keeps a copy of what it writes through `inner`, up to `limit` bytes,
/// which it leaves in `kept` as it completes.
pub struct KeptWriter<W> {
    inner: W,
    copy: Option<Vec<u8>>,
    limit: usize,
    kept: KeptContents,
}

impl<W> KeptWriter<W> {
    pub fn new(inner: W, limit: usize, kept: KeptContents) -> Self {
        Self { inner, copy: Some(Vec::new()), limit, kept }
    }

    fn keep(&mut self, bytes: impl FnOnce(&mut Vec<u8>), len: usize) {
        if let Some(copy) = &mut self.copy {
            if copy.len() + len <= self.limit {
                bytes(copy);
            } else {
                self.copy = None;
            }
        }
    }
}

impl<W: WriteBytes + Send> WriteBytes for KeptWriter<W> {
    fn block_size(&self) -> BlockSize {
        self.inner.block_size()
    }

    async fn write_bytes(&mut self, buf: &[u8]) -> Result<(), Error> {
        self.keep(|copy| copy.extend_from_slice(buf), buf.len());
        self.inner.write_bytes(buf).await
    }

    async fn complete(self) -> Result<u64, Error> {
        let written = self.inner.complete().await?;
        *self.kept.0.lock().unwrap() = self.copy;
        Ok(written)
    }

    async fn skip(&mut self, amount: u64) -> Result<(), Error> {
        let len = amount as usize;
        self.keep(|copy| copy.resize(copy.len() + len, 0), len);
        self.inner.skip(amount).await
    }
}

/// Opens persistent layers for `object_ids` from `store`.
///
/// Returns `(layers, total_size)` where `layers` is the vector of opened `Layer` trait objects and
/// `total_size` is the sum of the sizes in bytes of all opened layer objects.
pub async fn open_layers<K: Key, V: LayerValue>(
    store: &Arc<ObjectStore>,
    object_ids: impl IntoIterator<Item = u64>,
) -> Result<(Vec<Arc<dyn Layer<K, V>>>, u64), Error> {
    let mut layers = Vec::new();
    let mut total_size = 0;
    for object_id in object_ids {
        let handle = ObjectStore::open_object(store, object_id, HandleOptions::default())
            .await
            .with_context(|| format!("Failed to open layer file {object_id}"))?;
        total_size += handle.get_size();
        layers.push(PersistentLayer::open_handle(handle).await?);
    }
    Ok((layers, total_size))
}

#[async_trait]
impl<K: Key, V: LayerValue> Layer<K, V> for PersistentLayer<K, V> {
    fn handle(&self) -> Option<&dyn ReadObjectHandle> {
        Some(self.object_handle.source())
    }

    fn purge_cached_data(&self) {
        self.object_handle.purge();
    }

    fn clear_cached_data(&self) {
        self.object_handle.clear();
    }

    fn cached_bytes(&self) -> usize {
        self.object_handle.cached_bytes()
    }

    fn cached_chunks(&self) -> usize {
        self.object_handle.cached_chunks()
    }

    fn evict_cached_chunks(&self, max_chunks: usize) -> usize {
        self.object_handle.evict_chunks(max_chunks)
    }

    async fn seek<'a>(&'a self, bound: Bound<&K>) -> Result<BoxedLayerIterator<'a, K, V>, Error> {
        Ok(Box::new(PersistentLayer::seek(self, bound).await?))
    }

    fn len(&self) -> usize {
        self.data.num_items
    }

    fn maybe_contains_key(&self, key: &K) -> MaybeContainsKey {
        self.data.bloom_filter.as_ref().map_or(MaybeContainsKey::Maybe, |f| f.maybe_contains(key))
    }

    fn has_bloom_filter(&self) -> bool {
        self.data.bloom_filter.is_some()
    }

    async fn key_exists(&self, key: &K) -> Result<Existence, Error> {
        match &self.data.bloom_filter {
            Some(filter) => Ok(match filter.maybe_contains(key) {
                MaybeContainsKey::False => Existence::Missing,
                MaybeContainsKey::Maybe | MaybeContainsKey::RangeKeyTooLarge => {
                    Existence::MaybeExists
                }
            }),
            None => {
                let iter = self.seek(Bound::Included(key)).await?;
                Ok(iter.get().map_or(Existence::Missing, |i| {
                    if i.key.cmp_upper_bound(key).is_eq() {
                        Existence::Exists
                    } else {
                        Existence::Missing
                    }
                }))
            }
        }
    }

    fn lock(&self) -> Option<Arc<DropEvent>> {
        self.data.close_event.lock().clone()
    }

    async fn close(&self) {
        let listener = self.data.close_event.lock().take().expect("close already called").listen();
        listener.await;
        self.object_handle.source().close().await;
    }

    fn get_version(&self) -> Version {
        return self.data.version;
    }
}

#[async_trait]
impl<K: Key, V: LayerValue> Layer<K, V> for SyncPersistentLayer<K, V> {
    fn handle(&self) -> Option<&dyn ReadObjectHandle> {
        Some(&self.object_handle)
    }

    fn purge_cached_data(&self) {
        self.object_handle.purge_cached_data();
    }

    fn clear_cached_data(&self) {
        self.object_handle.purge_cached_data();
    }

    async fn seek<'a>(&'a self, bound: Bound<&K>) -> Result<BoxedLayerIterator<'a, K, V>, Error> {
        Ok(Box::new(SyncPersistentLayer::seek(self, bound)?))
    }

    fn len(&self) -> usize {
        self.data.num_items
    }

    fn maybe_contains_key(&self, key: &K) -> MaybeContainsKey {
        self.data.bloom_filter.as_ref().map_or(MaybeContainsKey::Maybe, |f| f.maybe_contains(key))
    }

    fn has_bloom_filter(&self) -> bool {
        self.data.bloom_filter.is_some()
    }

    async fn key_exists(&self, key: &K) -> Result<Existence, Error> {
        match &self.data.bloom_filter {
            Some(filter) => Ok(match filter.maybe_contains(key) {
                MaybeContainsKey::False => Existence::Missing,
                MaybeContainsKey::Maybe | MaybeContainsKey::RangeKeyTooLarge => {
                    Existence::MaybeExists
                }
            }),
            None => {
                let iter = self.seek(Bound::Included(key))?;
                Ok(iter.get().map_or(Existence::Missing, |i| {
                    if i.key.cmp_upper_bound(key).is_eq() {
                        Existence::Exists
                    } else {
                        Existence::Missing
                    }
                }))
            }
        }
    }

    fn lock(&self) -> Option<Arc<DropEvent>> {
        self.data.close_event.lock().clone()
    }

    async fn close(&self) {
        let listener = self.data.close_event.lock().take().expect("close already called").listen();
        listener.await;
        self.object_handle.close().await;
    }

    fn get_version(&self) -> Version {
        return self.data.version;
    }
}

// This ensures that item_count can't be overflowed below.
const_assert!(MAX_BLOCK_SIZE.size() <= u16::MAX as u64 + 1);

// -- Writer support --

pub struct PersistentLayerWriter<W: WriteBytes, K: Key, V: LayerValue> {
    writer: W,
    block_size: BlockSize,
    buf: Vec<u8>,
    buf_item_count: LayerWriterBufItemCount,
    item_count: usize,
    block_offsets: Vec<u16>,
    block_keys: Vec<u64>,
    bloom_filter: BloomFilterWriter<K>,
    _value: PhantomData<V>,
}

// cladefs: require `W: Send` so `write_bytes` calls can be boxed via `crate::boxed` in non-inlined
// frames to fit 16 KiB guest kernel stacks (TASK-26.9).
impl<W: WriteBytes + Send, K: Key, V: LayerValue> PersistentLayerWriter<W, K, V> {
    /// Creates a new writer that will serialize items to the object accessible via |object_handle|
    pub async fn new(writer: W, num_items: usize, block_size: BlockSize) -> Result<Self, Error> {
        Self::new_with_version(writer, num_items, block_size, LATEST_VERSION).await
    }

    pub(crate) async fn new_with_version(
        mut writer: W,
        num_items: usize,
        block_size: BlockSize,
        version: Version,
    ) -> Result<Self, Error> {
        ensure!(block_size <= MAX_BLOCK_SIZE, FxfsError::NotSupported);
        ensure!(block_size >= MIN_BLOCK_SIZE, FxfsError::NotSupported);

        // Write the header block.
        let header =
            LayerHeader { magic: PERSISTENT_LAYER_MAGIC.clone(), block_size: block_size.get() };
        let mut buf = vec![0u8; block_size.get() as usize];
        {
            let mut cursor = std::io::Cursor::new(&mut buf[..]);
            version.serialize_into(&mut cursor)?;
            header.serialize_into(&mut cursor)?;
        }
        // cladefs: box `write_bytes` / `complete` calls in non-inlined frames so
        // `PersistentLayerWriter`'s async frames stay small on 16 KiB guest kernel stacks
        // (TASK-26.9).
        crate::boxed(|| writer.write_bytes(&buf[..])).await?;

        // cladefs: use `getrandom` directly rather than `rand::random()` so the guest kernel needs
        // no thread-local RNG state (board 6929).
        let seed: u64 = getrandom::u64().expect("getrandom failed");
        Ok(Self {
            writer,
            block_size,
            buf: Vec::new(),
            buf_item_count: LayerWriterBufItemCount(0),
            item_count: 0,
            block_offsets: Vec::new(),
            block_keys: Vec::new(),
            bloom_filter: BloomFilterWriter::new(seed, num_items),
            _value: PhantomData,
        })
    }

    /// Writes `self.buf` out as a block.
    ///
    /// Blocks are fixed size, consisting of a 16-bit item count, data, zero padding
    /// and seek table at the end.
    async fn write_block(&mut self) -> Result<(), Error> {
        if *self.buf_item_count == 0 {
            return Ok(());
        }
        let seek_table_size = self.block_offsets.len() * PER_DATA_BLOCK_SEEK_ENTRY_SIZE;
        assert!(
            PER_DATA_BLOCK_HEADER_SIZE + seek_table_size + self.buf.len()
                <= self.block_size.get() as usize
        );
        let mut cursor = std::io::Cursor::new(vec![0u8; self.block_size.get() as usize]);
        cursor.write_u16::<LittleEndian>(*self.buf_item_count)?;
        cursor.write_all(&self.buf)?;
        cursor.set_position(self.block_size - seek_table_size as u64);
        // Write the seek table. Entries are 2 bytes each and items are always at least 10.
        for &offset in &self.block_offsets {
            cursor.write_u16::<LittleEndian>(offset)?;
        }
        // cladefs: box `write_bytes` in a non-inlined frame to keep `PersistentLayerWriter` small
        // on 16 KiB stacks (TASK-26.9).
        crate::boxed(|| self.writer.write_bytes(cursor.get_ref())).await?;
        debug!(item_count = *self.buf_item_count, byte_count = self.buf.len(); "wrote items");
        self.buf.clear();
        *self.buf_item_count = 0;
        self.block_offsets.clear();
        Ok(())
    }

    // Assumes the writer is positioned to a new block.
    // Returns the size, in bytes, of the seek table.
    // Note that the writer will be positioned to exactly the end of the seek table, not to the end
    // of a block.
    async fn write_seek_table(&mut self) -> Result<usize, Error> {
        let keys = &self.block_keys;
        if keys.len() == 0 {
            return Ok(0);
        }
        let size = keys.len() * std::mem::size_of::<u64>();
        self.buf.resize(size, 0);
        let mut len = 0;
        for key in keys {
            LittleEndian::write_u64(&mut self.buf[len..len + std::mem::size_of::<u64>()], *key);
            len += std::mem::size_of::<u64>();
        }
        // cladefs: box `write_bytes` in a non-inlined frame to keep `PersistentLayerWriter` small
        // on 16 KiB stacks (TASK-26.9).
        crate::boxed(|| self.writer.write_bytes(&self.buf)).await?;
        Ok(size)
    }

    // Assumes the writer is positioned to exactly the end of the seek table, which was
    // `seek_table_len` bytes.
    async fn write_info(
        &mut self,
        num_data_blocks: u64,
        bloom_filter_size_bytes: usize,
        seek_table_len: usize,
    ) -> Result<(), Error> {
        let block_size = self.writer.block_size().get() as usize;
        let layer_info = LayerInfo {
            num_items: self.item_count,
            num_data_blocks,
            bloom_filter_size_bytes,
            bloom_filter_seed: self.bloom_filter.seed(),
            bloom_filter_num_hashes: self.bloom_filter.num_hashes(),
        };
        self.buf.clear();
        layer_info.serialize_into(&mut self.buf)?;
        let layer_info_len = self.buf.len() as u64;
        self.buf.write_u64::<LittleEndian>(layer_info_len)?;
        let actual_len = self.buf.len();

        // We want the LayerInfo to be at the end of the last block.  That might require creating a
        // new block if we don't have enough room.
        let avail_in_block =
            block_size - (seek_table_len as u64 % self.writer.block_size()) as usize;
        let to_skip = if avail_in_block < actual_len {
            block_size + avail_in_block - actual_len
        } else {
            avail_in_block - actual_len
        };
        self.buf.resize(to_skip + actual_len, 0);
        self.buf.copy_within(0..actual_len, to_skip);
        self.buf[..to_skip].fill(0);
        // cladefs: box `write_bytes` in a non-inlined frame to keep `PersistentLayerWriter` small
        // on 16 KiB stacks (TASK-26.9).
        crate::boxed(|| self.writer.write_bytes(&self.buf)).await?;
        Ok(())
    }

    // Assumes the writer is positioned to a new block.
    // Returns the size of the bloom filter, in bytes.
    async fn write_bloom_filter(&mut self) -> Result<usize, Error> {
        if self.data_blocks() < MINIMUM_DATA_BLOCKS_FOR_BLOOM_FILTER {
            return Ok(0);
        }
        // TODO(https://fxbug.dev/323571978): Avoid bounce-buffering.
        let size =
            self.block_size.align_up(self.bloom_filter.serialized_size() as u64).unwrap() as usize;
        self.buf.resize(size, 0);
        let mut cursor = std::io::Cursor::new(&mut self.buf);
        self.bloom_filter.write(&mut cursor)?;
        // cladefs: box `write_bytes` in a non-inlined frame to keep `PersistentLayerWriter` small
        // on 16 KiB stacks (TASK-26.9).
        crate::boxed(|| self.writer.write_bytes(&self.buf)).await?;
        Ok(self.bloom_filter.serialized_size())
    }

    // Returns the bloom filter writer. Intended to be used for testing purposes, e.g., gain access
    // to the bloom filter to then corrupt it.
    #[cfg(test)]
    pub(crate) fn bloom_filter(&mut self) -> &mut BloomFilterWriter<K> {
        &mut self.bloom_filter
    }

    fn serialize_item(&mut self, item: ItemRef<'_, K, V>) -> Result<(), Error> {
        // cladefs: what's written comes from layers, in order only if they were: a key below its
        // block's base is what a compaction of a corrupt one meets.
        let base = *self.block_keys.last().unwrap();
        item.key
            .serialize_key_with_base_into(&mut self.buf, base)
            .map_err(|error| anyhow!(FxfsError::Inconsistent).context(error))?;
        item.value.serialize_into(&mut self.buf)?;
        Ok(())
    }

    fn data_blocks(&self) -> usize {
        self.block_keys.len()
    }
}

impl<W: WriteBytes + Send, K: Key, V: LayerValue> LayerWriter<K, V>
    for PersistentLayerWriter<W, K, V>
{
    async fn write(&mut self, item: ItemRef<'_, K, V>) -> Result<(), Error> {
        // Note the length before we write this item.
        let len = self.buf.len();
        // Each data block's keys are delta-encoded relative to the leading u64 of that block's
        // first key (stored in `block_keys`). Record the base key for the first block here before
        // serializing; for subsequent blocks, `block_keys` is updated below when a block overflows.
        if self.block_keys.is_empty() {
            self.block_keys.push(item.key.get_leading_u64());
        }
        self.serialize_item(item)?;

        let mut added_offset = false;
        // Never record the first item. The offset is always the same.
        if *self.buf_item_count > 0 {
            self.block_offsets.push(u16::try_from(len + PER_DATA_BLOCK_HEADER_SIZE).unwrap());
            added_offset = true;
        }

        // If writing the item took us over a block, flush the bytes in the buffer prior to this
        // item.
        if PER_DATA_BLOCK_HEADER_SIZE
            + self.buf.len()
            + (self.block_offsets.len() * PER_DATA_BLOCK_SEEK_ENTRY_SIZE)
            > self.block_size.get() as usize - 1
        {
            if added_offset {
                // Drop the recently added offset from the list. The latest item will be the first
                // on the next block and have a known offset there.
                self.block_offsets.pop();
            }
            self.buf.truncate(len);
            self.write_block().await?;

            // Start a new block with `item` as its first entry and re-serialize using the new base.
            self.block_keys.push(item.key.get_leading_u64());
            self.serialize_item(item)?;
        }

        self.bloom_filter.insert(&item.key);
        *self.buf_item_count += 1;
        self.item_count += 1;
        Ok(())
    }

    async fn complete(mut self) -> Result<u64, Error> {
        // cladefs: box each stage in a non-inlined frame so `complete` doesn't inline five
        // `DirectWriter` futures onto 16 KiB guest kernel stacks (TASK-26.9).
        crate::boxed(|| self.write_block()).await?;
        let data_blocks = self.data_blocks() as u64;
        let bloom_filter_len = crate::boxed(|| self.write_bloom_filter()).await?;
        let seek_table_len = crate::boxed(|| self.write_seek_table()).await?;
        crate::boxed(|| self.write_info(data_blocks, bloom_filter_len, seek_table_len)).await?;
        crate::boxed(|| self.writer.complete()).await
    }
}

/// Logs a warning if this object is dropped and the contained value isn't 0. cladefs: without
/// asserting, as upstream does: a compaction that fails, as one reading a corrupt layer does, drops
/// its writer with items in it.
#[repr(transparent)]
struct LayerWriterBufItemCount(u16);

impl Drop for LayerWriterBufItemCount {
    fn drop(&mut self) {
        if self.0 > 0 {
            warn!("Dropping unwritten items; did you forget to call complete?");
        }
    }
}

impl std::ops::Deref for LayerWriterBufItemCount {
    type Target = u16;
    fn deref(&self) -> &u16 {
        &self.0
    }
}

impl std::ops::DerefMut for LayerWriterBufItemCount {
    fn deref_mut(&mut self) -> &mut u16 {
        &mut self.0
    }
}

// cladefs: what the target of crates/fxfs/fuzz runs: a layer written as a writer would have written
// it, changed, then opened and read, as a mount and a compaction read it.
#[cfg(fuzz)]
pub mod fuzz {
    use super::{PersistentLayer, PersistentLayerWriter};
    use crate::lsm_tree::types::{Item, Key, LayerIterator, LayerValue, LayerWriter};
    use crate::object_handle::WriteBytes as _;
    use crate::object_store::allocator::{AllocatorKey, AllocatorValue};
    use crate::object_store::{ObjectKey, ObjectValue};
    use crate::testing::fake_object::{FakeObject, FakeObjectHandle};
    use crate::testing::fuzz::run;
    use crate::testing::writer::Writer;
    use arbitrary::Arbitrary;
    use std::ops::Bound;
    use std::sync::Arc;
    use storage_units::BlockSize;

    const BLOCK_SIZE: BlockSize = BlockSize::SIZE_4KIB;
    /// As many as a corrupt count may make of a layer: reading one is what's tested, not its end.
    const MOST_ITEMS: usize = 1 << 16;

    /// A layer of `items`, and what's changed in it: what's at an offset, modulo its size, and the
    /// bytes put there.
    #[derive(Arbitrary, Debug)]
    pub struct LayerChanges<K, V> {
        items: Vec<Item<K, V>>,
        finds: Vec<K>,
        changes: Vec<(u32, Vec<u8>)>,
    }

    /// Which layer it is: one of the object stores', or the allocator's.
    #[derive(Arbitrary, Debug)]
    pub enum AnyLayer {
        Object(LayerChanges<ObjectKey, ObjectValue>),
        Allocator(LayerChanges<AllocatorKey, AllocatorValue>),
    }

    pub fn fuzz_layer(layer: AnyLayer) {
        run(async move {
            match layer {
                AnyLayer::Object(layer) => written_and_changed(layer).await,
                AnyLayer::Allocator(layer) => written_and_changed(layer).await,
            }
        });
    }

    /// A layer file that is `input`, or a block-aligned part of it, whatever it holds.
    pub fn fuzz_layer_bytes(input: Vec<u8>) {
        run(async move {
            let object = Arc::new(FakeObject::new());
            let handle = FakeObjectHandle::new_with_block_size(object.clone(), BLOCK_SIZE);
            let mut writer = Writer::new(&handle).await;
            writer.write_bytes(&input).await.expect("writing");
            writer.complete().await.expect("completing");
            let (keys, values) = (Vec::new(), Vec::new());
            read_layer::<ObjectKey, ObjectValue>(&object, &keys, &values).await;
        });
    }

    async fn written_and_changed<K: Key + Ord, V: LayerValue>(layer: LayerChanges<K, V>) {
        let LayerChanges { mut items, finds, changes } = layer;
        items.sort_by(|a, b| a.key.cmp(&b.key));
        items.dedup_by(|a, b| a.key == b.key);
        let object = Arc::new(FakeObject::new());
        let handle = FakeObjectHandle::new_with_block_size(object.clone(), BLOCK_SIZE);
        let writer = Writer::new(&handle).await;
        let mut writer = PersistentLayerWriter::<_, K, V>::new(writer, items.len(), BLOCK_SIZE)
            .await
            .expect("the writer");
        for item in &items {
            writer.write(item.as_item_ref()).await.expect("writing");
        }
        writer.complete().await.expect("completing");
        object.change(|bytes| {
            for (offset, change) in changes {
                let at = offset as usize % bytes.len();
                let end = (at + change.len()).min(bytes.len());
                bytes[at..end].copy_from_slice(&change[..end - at]);
            }
        });
        read_layer(&object, &finds, &items).await;
    }

    /// Opens what `object` holds as a layer, and reads it, as far as it can be, then seeks to each
    /// of what's in `keys` and `items`.
    async fn read_layer<K: Key, V: LayerValue>(
        object: &Arc<FakeObject>,
        keys: &[K],
        items: &[Item<K, V>],
    ) {
        let handle = FakeObjectHandle::new_with_block_size(object.clone(), BLOCK_SIZE);
        let Ok(layer) = PersistentLayer::<K, V>::open(handle).await else { return };
        // As a compaction does, into another layer.
        if let Ok(mut iterator) = layer.seek(Bound::Unbounded).await {
            let handle =
                FakeObjectHandle::new_with_block_size(Arc::new(FakeObject::new()), BLOCK_SIZE);
            let writer = Writer::new(&handle).await;
            let writer = PersistentLayerWriter::<_, K, V>::new(writer, MOST_ITEMS, BLOCK_SIZE);
            let mut writer = writer.await.expect("the writer");
            let mut read = 0;
            while let Some(item) = iterator.get()
                && read < MOST_ITEMS
                && writer.write(item).await.is_ok()
                && iterator.advance().await.is_ok()
            {
                read += 1;
            }
            let _ = writer.complete().await;
        }
        let keys = keys.iter().chain(items.iter().map(|item| &item.key));
        for key in keys.take(MOST_ITEMS) {
            let _ = layer.maybe_contains_key(key);
            let _ = layer.key_exists(key).await;
            for bound in [Bound::Included(key), Bound::Excluded(key)] {
                if let Ok(mut iterator) = layer.seek(bound).await {
                    let _ = iterator.get();
                    let _ = iterator.advance().await;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        BlockSize, FxfsError, LayerInfo, PersistentLayer, PersistentLayerWriter,
        SyncPersistentLayer,
    };
    use crate::filesystem::MAX_BLOCK_SIZE;
    use crate::lsm_tree::LayerIterator;
    use crate::lsm_tree::testing::TestKey;
    use crate::lsm_tree::types::{
        Existence, Item, ItemRef, Key, Layer, LayerValue, LayerWriter, MaybeContainsKey,
        OrdUpperBound,
    };
    use crate::object_handle::{
        LayerObject, ObjectHandle, ReadObjectHandle, WriteBytes, WriteObjectHandle,
    };
    use crate::object_store::AttributeId;
    use crate::object_store::extent::MIN_BLOCK_SIZE;
    use crate::object_store::object_record::ObjectKey;
    use crate::round::round_up;
    use crate::serialized_types::{
        EARLIEST_SUPPORTED_VERSION, LATEST_VERSION, Version, Versioned as _,
    };
    use crate::testing::fake_object::{FakeObject, FakeObjectHandle};
    use crate::testing::writer::Writer;
    use anyhow::Error;
    use async_trait::async_trait;
    use std::fmt::Debug;
    use std::ops::{Bound, Range};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use storage_device::buffer::{BufferFuture, MutableBufferRef};

    impl<W: WriteBytes> Debug for PersistentLayerWriter<W, i32, i32> {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> Result<(), std::fmt::Error> {
            f.debug_struct("rPersistentLayerWriter")
                .field("block_size", &self.block_size)
                .field("item_count", &*self.buf_item_count)
                .finish()
        }
    }

    #[fuchsia_async::run_singlethreaded(test)]
    async fn test_iterate_after_write() {
        const BLOCK_SIZE: BlockSize = BlockSize::SIZE_512B;
        const ITEM_COUNT: i32 = 10000;

        let handle = FakeObjectHandle::new(Arc::new(FakeObject::new()));
        {
            let mut writer = PersistentLayerWriter::<_, i32, i32>::new(
                Writer::new(&handle).await,
                ITEM_COUNT as usize * 4,
                BLOCK_SIZE,
            )
            .await
            .expect("writer new");
            for i in 0..ITEM_COUNT {
                writer.write(Item::new(i, i).as_item_ref()).await.expect("write failed");
            }
            writer.complete().await.expect("flush failed");
        }
        let layer = PersistentLayer::<i32, i32>::open(handle).await.expect("new failed");
        let mut iterator = layer.seek(Bound::Unbounded).await.expect("seek failed");
        for i in 0..ITEM_COUNT {
            let ItemRef { key, value, .. } = iterator.get().expect("missing item");
            assert_eq!((key, value), (&i, &i));
            iterator.advance().await.expect("failed to advance");
        }
        assert!(iterator.get().is_none());
    }

    #[fuchsia_async::run_singlethreaded(test)]
    async fn test_seek_after_write() {
        const BLOCK_SIZE: BlockSize = BlockSize::SIZE_512B;
        const ITEM_COUNT: i32 = 5000;

        let handle = FakeObjectHandle::new(Arc::new(FakeObject::new()));
        {
            let mut writer = PersistentLayerWriter::<_, i32, i32>::new(
                Writer::new(&handle).await,
                ITEM_COUNT as usize * 18,
                BLOCK_SIZE,
            )
            .await
            .expect("writer new");
            for i in 0..ITEM_COUNT {
                // Populate every other value as an item.
                writer.write(Item::new(i * 2, i * 2).as_item_ref()).await.expect("write failed");
            }
            writer.complete().await.expect("flush failed");
        }
        let layer = PersistentLayer::<i32, i32>::open(handle).await.expect("new failed");
        // Search for all values to check the in-between values.
        for i in 0..ITEM_COUNT * 2 {
            // We've written every other value, we expect to get either the exact value searched
            // for, or the next one after it. So round up to the nearest multiple of 2.
            let expected = round_up(i, 2).unwrap();
            let mut iterator = layer.seek(Bound::Included(&i)).await.expect("failed to seek");
            // We've written values up to (N-1)*2=2*N-2, so when looking for 2*N-1 we'll go off the
            // end of the layer and get back no item.
            if i >= (ITEM_COUNT * 2) - 1 {
                assert!(iterator.get().is_none());
            } else {
                let ItemRef { key, value, .. } = iterator.get().expect("missing item");
                assert_eq!((key, value), (&expected, &expected));
            }

            // Check that we can advance to the next item.
            iterator.advance().await.expect("failed to advance");
            // The highest value is 2*N-2, searching for 2*N-3 will find the last value, and
            // advancing will go off the end of the layer and return no item. If there was
            // previously no item, then it will latch and always return no item.
            if i >= (ITEM_COUNT * 2) - 3 {
                assert!(iterator.get().is_none());
            } else {
                let ItemRef { key, value, .. } = iterator.get().expect("missing item");
                let next = expected + 2;
                assert_eq!((key, value), (&next, &next));
            }
        }
    }

    #[fuchsia_async::run_singlethreaded(test)]
    async fn test_seek_unbounded() {
        const BLOCK_SIZE: BlockSize = BlockSize::SIZE_512B;
        const ITEM_COUNT: i32 = 1000;

        let handle = FakeObjectHandle::new(Arc::new(FakeObject::new()));
        {
            let mut writer = PersistentLayerWriter::<_, i32, i32>::new(
                Writer::new(&handle).await,
                ITEM_COUNT as usize * 18,
                BLOCK_SIZE,
            )
            .await
            .expect("writer new");
            for i in 0..ITEM_COUNT {
                writer.write(Item::new(i, i).as_item_ref()).await.expect("write failed");
            }
            writer.complete().await.expect("flush failed");
        }
        let layer = PersistentLayer::<i32, i32>::open(handle).await.expect("new failed");
        let mut iterator = layer.seek(Bound::Unbounded).await.expect("failed to seek");
        let ItemRef { key, value, .. } = iterator.get().expect("missing item");
        assert_eq!((key, value), (&0, &0));

        // Check that we can advance to the next item.
        iterator.advance().await.expect("failed to advance");
        let ItemRef { key, value, .. } = iterator.get().expect("missing item");
        assert_eq!((key, value), (&1, &1));
    }

    #[fuchsia_async::run_singlethreaded(test)]
    async fn test_zero_items() {
        const BLOCK_SIZE: BlockSize = BlockSize::SIZE_512B;

        let handle = FakeObjectHandle::new(Arc::new(FakeObject::new()));
        {
            let writer = PersistentLayerWriter::<_, i32, i32>::new(
                Writer::new(&handle).await,
                0,
                BLOCK_SIZE,
            )
            .await
            .expect("writer new");
            writer.complete().await.expect("flush failed");
        }

        let layer = PersistentLayer::<i32, i32>::open(handle).await.expect("new failed");
        let iterator = (layer.as_ref() as &dyn Layer<i32, i32>)
            .seek(Bound::Unbounded)
            .await
            .expect("seek failed");
        assert!(iterator.get().is_none())
    }

    #[fuchsia_async::run_singlethreaded(test)]
    async fn test_one_item() {
        const BLOCK_SIZE: BlockSize = BlockSize::SIZE_512B;

        let handle = FakeObjectHandle::new(Arc::new(FakeObject::new()));
        {
            let mut writer = PersistentLayerWriter::<_, i32, i32>::new(
                Writer::new(&handle).await,
                1,
                BLOCK_SIZE,
            )
            .await
            .expect("writer new");
            writer.write(Item::new(42, 42).as_item_ref()).await.expect("write failed");
            writer.complete().await.expect("flush failed");
        }

        let layer = PersistentLayer::<i32, i32>::open(handle).await.expect("new failed");
        {
            let mut iterator = (layer.as_ref() as &dyn Layer<i32, i32>)
                .seek(Bound::Unbounded)
                .await
                .expect("seek failed");
            let ItemRef { key, value, .. } = iterator.get().expect("missing item");
            assert_eq!((key, value), (&42, &42));
            iterator.advance().await.expect("failed to advance");
            assert!(iterator.get().is_none())
        }
        {
            let mut iterator = (layer.as_ref() as &dyn Layer<i32, i32>)
                .seek(Bound::Included(&30))
                .await
                .expect("seek failed");
            let ItemRef { key, value, .. } = iterator.get().expect("missing item");
            assert_eq!((key, value), (&42, &42));
            iterator.advance().await.expect("failed to advance");
            assert!(iterator.get().is_none())
        }
        {
            let mut iterator = (layer.as_ref() as &dyn Layer<i32, i32>)
                .seek(Bound::Included(&42))
                .await
                .expect("seek failed");
            let ItemRef { key, value, .. } = iterator.get().expect("missing item");
            assert_eq!((key, value), (&42, &42));
            iterator.advance().await.expect("failed to advance");
            assert!(iterator.get().is_none())
        }
        {
            let iterator = (layer.as_ref() as &dyn Layer<i32, i32>)
                .seek(Bound::Included(&43))
                .await
                .expect("seek failed");
            assert!(iterator.get().is_none())
        }
    }

    #[fuchsia_async::run_singlethreaded(test)]
    async fn test_large_block_size() {
        // At the upper end of the supported size.
        const BLOCK_SIZE: BlockSize = MAX_BLOCK_SIZE;
        // Items will be 18 bytes, so fill up a few pages.
        let item_count: i32 = ((BLOCK_SIZE.get() as i32) / 18) * 3;

        let handle = FakeObjectHandle::new_with_block_size(Arc::new(FakeObject::new()), BLOCK_SIZE);
        {
            let mut writer = PersistentLayerWriter::<_, i32, i32>::new(
                Writer::new(&handle).await,
                item_count as usize * 18,
                BLOCK_SIZE,
            )
            .await
            .expect("writer new");
            // Use large values to force varint encoding to use consistent space.
            for i in 2000000000..(2000000000 + item_count) {
                writer.write(Item::new(i, i).as_item_ref()).await.expect("write failed");
            }
            writer.complete().await.expect("flush failed");
        }

        let layer = PersistentLayer::<i32, i32>::open(handle).await.expect("new failed");
        let mut iterator = layer.seek(Bound::Unbounded).await.expect("seek failed");
        for i in 2000000000..(2000000000 + item_count) {
            let ItemRef { key, value, .. } = iterator.get().expect("missing item");
            assert_eq!((key, value), (&i, &i));
            iterator.advance().await.expect("failed to advance");
        }
        assert!(iterator.get().is_none());
    }

    /// cladefs: a small layer, as an object to change.
    async fn written_layer() -> Arc<FakeObject> {
        let object = Arc::new(FakeObject::new());
        let handle = FakeObjectHandle::new_with_block_size(object.clone(), BlockSize::SIZE_4KIB);
        let writer = Writer::new(&handle).await;
        let mut writer =
            PersistentLayerWriter::<_, i32, i32>::new(writer, 16, BlockSize::SIZE_4KIB)
                .await
                .expect("writer new");
        for i in 0..16 {
            writer.write(Item::new(i, i).as_item_ref()).await.expect("write failed");
        }
        writer.complete().await.expect("flush failed");
        object
    }

    /// cladefs: the layer `object` holds, if it opens.
    async fn open_layer(object: &Arc<FakeObject>) -> Result<(), Error> {
        let handle = FakeObjectHandle::new_with_block_size(object.clone(), BlockSize::SIZE_4KIB);
        PersistentLayer::<i32, i32>::open(handle).await.map(drop)
    }

    /// cladefs: makes `layer_info` what `object` ends with.
    fn set_layer_info(object: &FakeObject, layer_info: &LayerInfo) {
        let mut serialized = Vec::new();
        layer_info.serialize_into(&mut serialized).expect("serializing");
        serialized.extend((serialized.len() as u64).to_le_bytes());
        object.change(|bytes| {
            let start = bytes.len() - serialized.len();
            bytes[start..].copy_from_slice(&serialized);
        });
    }

    /// cladefs: a layer's trailing length near the largest there is overflowed what it was added to.
    #[fuchsia_async::run_singlethreaded(test)]
    async fn test_layer_info_length_may_be_anything() {
        for length in [u64::MAX - 7, u64::MAX] {
            let object = written_layer().await;
            open_layer(&object).await.expect("the layer before it changes");
            object.change(|bytes| {
                let start = bytes.len() - 8;
                bytes[start..].copy_from_slice(&length.to_le_bytes());
            });
            let error = open_layer(&object).await.expect_err("opened");
            assert!(FxfsError::Inconsistent.matches(&error), "{error:?}");
        }
    }

    /// cladefs: a layer's counts of blocks overflowed their sum, whose check they then passed.
    #[fuchsia_async::run_singlethreaded(test)]
    async fn test_layer_block_counts_may_be_anything() {
        let object = written_layer().await;
        let layer_info = LayerInfo {
            num_items: 16,
            num_data_blocks: u64::MAX,
            bloom_filter_size_bytes: 8192,
            bloom_filter_seed: 0,
            bloom_filter_num_hashes: 1,
        };
        set_layer_info(&object, &layer_info);
        let error = open_layer(&object).await.expect_err("opened");
        assert!(FxfsError::Inconsistent.matches(&error), "{error:?}");
    }

    /// cladefs: a layer's count of items is what the bloom filter of what compacts it is sized for.
    #[fuchsia_async::run_singlethreaded(test)]
    async fn test_layer_item_count_may_be_anything() {
        let object = written_layer().await;
        let layer_info = LayerInfo {
            num_items: 1 << 60,
            num_data_blocks: 1,
            bloom_filter_size_bytes: 0,
            bloom_filter_seed: 0,
            bloom_filter_num_hashes: 0,
        };
        set_layer_info(&object, &layer_info);
        let error = open_layer(&object).await.expect_err("opened");
        assert!(FxfsError::Inconsistent.matches(&error), "{error:?}");
    }

    /// cladefs: a layer's size is how many chunks a caching handle has entries for: no more than
    /// the layer says it holds.
    #[fuchsia_async::run_singlethreaded(test)]
    async fn test_layer_no_longer_than_it_says() {
        let object = written_layer().await;
        let layer_info = LayerInfo {
            num_items: 16,
            num_data_blocks: 1,
            bloom_filter_size_bytes: 0,
            bloom_filter_seed: 0,
            bloom_filter_num_hashes: 0,
        };
        // Blocks for the seek table and the trailer, and one over.
        for _ in 0..2 {
            object.change(|bytes| bytes.resize(bytes.len() + 4096, 0));
        }
        set_layer_info(&object, &layer_info);
        open_layer(&object).await.expect("as long as a layer may be");
        object.change(|bytes| bytes.resize(bytes.len() + 4096, 0));
        set_layer_info(&object, &layer_info);
        let error = open_layer(&object).await.expect_err("opened");
        assert!(FxfsError::Inconsistent.matches(&error), "{error:?}");
    }

    /// cladefs: a bloom filter's count of hashes is how long each query takes.
    #[fuchsia_async::run_singlethreaded(test)]
    async fn test_layer_bloom_hashes_may_be_anything() {
        let object = written_layer().await;
        let layer_info = LayerInfo {
            num_items: 16,
            num_data_blocks: 1,
            bloom_filter_size_bytes: 512,
            bloom_filter_seed: 0,
            bloom_filter_num_hashes: usize::MAX,
        };
        // Room for a bloom filter.
        object.change(|bytes| bytes.resize(bytes.len() + 4096, 0));
        set_layer_info(&object, &layer_info);
        let error = open_layer(&object).await.expect_err("opened");
        let error = error.chain().find_map(|error| error.downcast_ref::<FxfsError>());
        assert_eq!(error, Some(&FxfsError::Inconsistent));
    }

    /// cladefs: a layer of `items`, as a writer would write them, in blocks of 4 KiB.
    async fn layer_of<K: Key, V: LayerValue>(items: &[Item<K, V>]) -> Arc<dyn Layer<K, V>> {
        let object = Arc::new(FakeObject::new());
        let handle = FakeObjectHandle::new_with_block_size(object.clone(), BlockSize::SIZE_4KIB);
        let writer = Writer::new(&handle).await;
        let mut writer =
            PersistentLayerWriter::<_, K, V>::new(writer, items.len(), BlockSize::SIZE_4KIB)
                .await
                .expect("writer new");
        for item in items {
            writer.write(item.as_item_ref()).await.expect("write failed");
        }
        writer.complete().await.expect("complete failed");
        let handle = FakeObjectHandle::new_with_block_size(object, BlockSize::SIZE_4KIB);
        PersistentLayer::open(handle).await.expect("open failed")
    }

    /// cladefs: a layer of `items` scans as far as `good` of them, then fails, Inconsistent: what a
    /// layer holds is what an image says, and what no layer may hold is refused as it's read.
    async fn scan_until_refused<K: Key + PartialEq, V: LayerValue + PartialEq>(
        items: &[Item<K, V>],
        good: usize,
    ) -> Arc<dyn Layer<K, V>> {
        let layer = layer_of(items).await;
        let mut iterator = layer.seek(Bound::Unbounded).await.expect("seek failed");
        for (index, item) in items[..good].iter().enumerate() {
            assert_eq!(iterator.get(), Some(item.as_item_ref()));
            if index + 1 < good {
                iterator.advance().await.expect("advance failed");
            }
        }
        let error = iterator.advance().await.expect_err("advanced past what no layer holds");
        assert!(FxfsError::Inconsistent.matches(&error), "{error:?}");
        drop(iterator);
        layer
    }

    /// cladefs: as `scan_until_refused`, of an item no layer may hold, `items[good]`, which a seek
    /// to it is refused too.
    async fn read_until_refused<K: Key + PartialEq, V: LayerValue + PartialEq>(
        items: &[Item<K, V>],
        good: usize,
    ) {
        let layer = scan_until_refused(items, good).await;
        let error = layer.seek(Bound::Included(&items[good].key)).await.err();
        let error = error.expect("sought what no layer holds");
        assert!(FxfsError::Inconsistent.matches(&error), "{error:?}");
    }

    /// cladefs: an item an object store's layer can't hold is refused as it's read: a layer's items
    /// are what `Journal::validate_mutation` lets by, as a mutation of the journal's.
    #[fuchsia_async::run_singlethreaded(test)]
    async fn test_layer_items_are_checked_as_they_are_read() {
        use crate::checksum::Checksums;
        use crate::object_store::{ExtentMode, ExtentValue, ObjectValue};
        use storage_device::ExtentId;

        let extent = ExtentId::new(1, 1);
        let before = Item::new(ObjectKey::object(1), ObjectValue::Some);
        let extent_item = |range: Range<u64>, offset, mode| {
            let key = ObjectKey::extent(2, AttributeId::DATA, range);
            Item::new(key, ObjectValue::Extent(ExtentValue::new(extent, offset, mode)))
        };
        let sums = |count| ExtentMode::Cow(Checksums::fletcher(vec![7; count]));
        let after = Item::new(ObjectKey::object(3), ObjectValue::Some);

        let valid = extent_item(0..8192, 4096, sums(2));
        let items = vec![before.clone(), valid, after.clone()];
        let layer = layer_of(&items).await;
        let mut iterator = layer.seek(Bound::Unbounded).await.expect("seek failed");
        for item in &items {
            assert_eq!(iterator.get(), Some(item.as_item_ref()));
            iterator.advance().await.expect("advance failed");
        }

        for invalid in [
            // Off the filesystem's blocks.
            extent_item(512..4096, 0, ExtentMode::Raw),
            extent_item(0..4096, 512, ExtentMode::Raw),
            // Past where any extent ends.
            extent_item(0..8192, u64::MAX - 4095, ExtentMode::Raw),
            // Checksums that don't divide it into blocks.
            extent_item(0..8192, 0, sums(3)),
            extent_item(0..8192, 0, sums(4)),
        ] {
            read_until_refused(&[before.clone(), invalid, after.clone()], 1).await;
        }
    }

    /// cladefs: an item an allocator's layer can't hold is refused as it's read, as of an object
    /// store's.
    #[fuchsia_async::run_singlethreaded(test)]
    async fn test_allocator_layer_items_are_checked_as_they_are_read() {
        use crate::object_store::allocator::{AllocatorKey, AllocatorValue};
        use storage_device::ExtentId;

        let extent = ExtentId::new(1, 1);
        let item = |range, owner_object_id| {
            let value = AllocatorValue::Abs { count: 1, owner_object_id };
            Item::new(AllocatorKey::new(extent, range), value)
        };
        let layer = layer_of(&[item(0..4096, 5), item(4096..8192, 5)]).await;
        let mut iterator = layer.seek(Bound::Unbounded).await.expect("seek failed");
        iterator.advance().await.expect("advance failed");
        assert_eq!(iterator.get().expect("an item").key, &AllocatorKey::new(extent, 4096..8192));
        read_until_refused(&[item(0..4096, 5), item(4096..4608, 5)], 1).await;
        read_until_refused(&[item(0..4096, 5), item(4096..8192, 0)], 1).await;
    }

    /// cladefs: a layer's keys come each after the one before, overlapping none: what merges it
    /// trusts that, so a layer that says otherwise is refused as it's read.
    #[fuchsia_async::run_singlethreaded(test)]
    async fn test_layer_keys_out_of_order_are_refused_as_they_are_read() {
        let items = [Item::new(1, 1), Item::new(3, 3), Item::new(2, 2)];
        scan_until_refused(&items, 2).await;
        scan_until_refused(&[Item::new(1, 1), Item::new(1, 2)], 1).await;
        let overlapping = [Item::new(TestKey(0..10), 1), Item::new(TestKey(5..15), 2)];
        scan_until_refused(&overlapping, 1).await;
        let touching = [Item::new(TestKey(0..10), 1), Item::new(TestKey(10..15), 2)];
        let layer = layer_of(&touching).await;
        let mut iterator = layer.seek(Bound::Unbounded).await.expect("seek failed");
        iterator.advance().await.expect("advance failed");
        assert_eq!(iterator.get(), Some(touching[1].as_item_ref()));
    }

    /// cladefs: a compaction of a corrupt layer may write a key below the first of its block, which
    /// the writer's delta encoding has no way to write.
    #[fuchsia_async::run_singlethreaded(test)]
    async fn test_writer_refuses_keys_below_their_block() {
        let handle = FakeObjectHandle::new(Arc::new(FakeObject::new()));
        let writer = Writer::new(&handle).await;
        let mut writer = PersistentLayerWriter::<_, i32, i32>::new(writer, 2, BlockSize::SIZE_4KIB)
            .await
            .expect("writer new");
        writer.write(Item::new(5, 5).as_item_ref()).await.expect("write failed");
        let error = writer.write(Item::new(3, 3).as_item_ref()).await.expect_err("wrote");
        assert!(FxfsError::Inconsistent.matches(&error), "{error:?}");
    }

    /// cladefs: a writer dropped with items in it is no panic: a compaction that failed drops one.
    #[fuchsia_async::run_singlethreaded(test)]
    async fn test_writer_dropped_with_items() {
        let handle = FakeObjectHandle::new(Arc::new(FakeObject::new()));
        let writer = Writer::new(&handle).await;
        let mut writer = PersistentLayerWriter::<_, i32, i32>::new(writer, 1, BlockSize::SIZE_4KIB)
            .await
            .expect("writer new");
        writer.write(Item::new(5, 5).as_item_ref()).await.expect("write failed");
        drop(writer);
    }

    #[fuchsia_async::run_singlethreaded(test)]
    async fn test_overlarge_block_size() {
        // At the upper end of the supported size.
        const BLOCK_SIZE: BlockSize = BlockSize::from_u64(MAX_BLOCK_SIZE.size() * 2).unwrap();

        let handle = FakeObjectHandle::new_with_block_size(Arc::new(FakeObject::new()), BLOCK_SIZE);
        PersistentLayerWriter::<_, i32, i32>::new(Writer::new(&handle).await, 0, BLOCK_SIZE)
            .await
            .expect_err("Creating writer with overlarge block size.");
    }

    #[fuchsia_async::run_singlethreaded(test)]
    async fn test_seek_bound_excluded() {
        const BLOCK_SIZE: BlockSize = BlockSize::SIZE_512B;
        const ITEM_COUNT: i32 = 10000;

        let handle = FakeObjectHandle::new(Arc::new(FakeObject::new()));
        {
            let mut writer = PersistentLayerWriter::<_, i32, i32>::new(
                Writer::new(&handle).await,
                ITEM_COUNT as usize * 18,
                BLOCK_SIZE,
            )
            .await
            .expect("writer new");
            for i in 0..ITEM_COUNT {
                writer.write(Item::new(i, i).as_item_ref()).await.expect("write failed");
            }
            writer.complete().await.expect("flush failed");
        }
        let layer = PersistentLayer::<i32, i32>::open(handle).await.expect("new failed");

        for i in 9982..ITEM_COUNT {
            let mut iterator = layer.seek(Bound::Excluded(&i)).await.expect("failed to seek");
            let i_plus_one = i + 1;
            if i_plus_one < ITEM_COUNT {
                let ItemRef { key, value, .. } = iterator.get().expect("missing item");

                assert_eq!((key, value), (&i_plus_one, &i_plus_one));

                // Check that we can advance to the next item.
                iterator.advance().await.expect("failed to advance");
                let i_plus_two = i + 2;
                if i_plus_two < ITEM_COUNT {
                    let ItemRef { key, value, .. } = iterator.get().expect("missing item");
                    assert_eq!((key, value), (&i_plus_two, &i_plus_two));
                } else {
                    assert!(iterator.get().is_none());
                }
            } else {
                assert!(iterator.get().is_none());
            }
        }
    }

    /// Generates extent records for a given object_id (of size 1).
    /// This produces a series of records with the same leading_u64.
    /// Returns the generated items and the next available object_id.
    fn generate_extents(
        object_id: u64,
        base_offset: u64,
        count: u64,
    ) -> (Vec<Item<ObjectKey, u64>>, u64) {
        let mut items = Vec::new();
        for i in 0..count {
            items.push(Item::new(
                ObjectKey::extent(
                    object_id,
                    AttributeId::TEST_ID,
                    (base_offset + i) * MIN_BLOCK_SIZE..(base_offset + i + 1) * MIN_BLOCK_SIZE,
                ),
                object_id,
            ));
        }
        (items, object_id + 1)
    }

    /// Generates objects object_ids over a range.
    /// This produced a series of records with unique leading_u64.
    /// Returns the generated items and the next available value for sequencing.
    fn generate_objects(object_id_range: Range<u64>) -> (Vec<Item<ObjectKey, u64>>, u64) {
        let mut items = Vec::new();
        let end = object_id_range.end;
        for object_id in object_id_range {
            items.push(Item::new(ObjectKey::object(object_id), object_id));
        }
        (items, end)
    }

    // Create a large spread of data across several blocks to ensure that no part of the range is
    // lost by the partial search using the layer seek table.
    #[fuchsia_async::run_singlethreaded(test)]
    async fn test_block_seek_duplicate_leading_u64() {
        // At the upper end of the supported size.
        const BLOCK_SIZE: BlockSize = BlockSize::SIZE_512B;
        const ITEMS_PER_PHASE: u64 = 50;

        let mut to_find = Vec::new();

        let handle = FakeObjectHandle::new_with_block_size(Arc::new(FakeObject::new()), BLOCK_SIZE);
        {
            let mut items = Vec::new();
            // Make all values take up maximum space for varint encoding.
            let mut object_id = u32::MAX as u64 + 1;

            // First fill the front with duplicate object IDs, then look at the start,
            // middle and end of the range.
            {
                let base_extent_offset = 0;
                let (mut generated, next_object_id) =
                    generate_extents(object_id, base_extent_offset, ITEMS_PER_PHASE * 3);
                items.append(&mut generated);
                let count = ITEMS_PER_PHASE * 3;
                to_find.push(ObjectKey::extent(
                    object_id,
                    AttributeId::TEST_ID,
                    base_extent_offset * MIN_BLOCK_SIZE..(base_extent_offset + 1) * MIN_BLOCK_SIZE,
                ));
                to_find.push(ObjectKey::extent(
                    object_id,
                    AttributeId::TEST_ID,
                    (base_extent_offset + count / 2) * MIN_BLOCK_SIZE
                        ..(base_extent_offset + count / 2 + 1) * MIN_BLOCK_SIZE,
                ));
                to_find.push(ObjectKey::extent(
                    object_id,
                    AttributeId::TEST_ID,
                    (base_extent_offset + count - 1) * MIN_BLOCK_SIZE
                        ..(base_extent_offset + count) * MIN_BLOCK_SIZE,
                ));
                object_id = next_object_id;
            }

            // Add some filler of all different leading u64.
            {
                let (mut generated, next_object_id) =
                    generate_objects(object_id..object_id + ITEMS_PER_PHASE * 3);
                items.append(&mut generated);
                object_id = next_object_id;
            }

            // Fill the middle with duplicate object IDs, then look at the start,
            // middle and end of the range.
            {
                let base_extent_offset = 1000;
                let (mut generated, next_object_id) =
                    generate_extents(object_id, base_extent_offset, ITEMS_PER_PHASE * 3);
                items.append(&mut generated);
                let count = ITEMS_PER_PHASE * 3;
                to_find.push(ObjectKey::extent(
                    object_id,
                    AttributeId::TEST_ID,
                    base_extent_offset * MIN_BLOCK_SIZE..(base_extent_offset + 1) * MIN_BLOCK_SIZE,
                ));
                to_find.push(ObjectKey::extent(
                    object_id,
                    AttributeId::TEST_ID,
                    (base_extent_offset + count / 2) * MIN_BLOCK_SIZE
                        ..(base_extent_offset + count / 2 + 1) * MIN_BLOCK_SIZE,
                ));
                to_find.push(ObjectKey::extent(
                    object_id,
                    AttributeId::TEST_ID,
                    (base_extent_offset + count - 1) * MIN_BLOCK_SIZE
                        ..(base_extent_offset + count) * MIN_BLOCK_SIZE,
                ));
                object_id = next_object_id;
            }

            // Add some filler of all different leading u64.
            {
                let (mut generated, next_object_id) =
                    generate_objects(object_id..object_id + ITEMS_PER_PHASE * 3);
                items.append(&mut generated);
                object_id = next_object_id;
            }

            // Fill the end with duplicate object IDs, then look at the start,
            // middle and end of the range.
            {
                let base_extent_offset = 2000;
                let (mut generated, _) =
                    generate_extents(object_id, base_extent_offset, ITEMS_PER_PHASE * 3);
                items.append(&mut generated);
                let count = ITEMS_PER_PHASE * 3;
                to_find.push(ObjectKey::extent(
                    object_id,
                    AttributeId::TEST_ID,
                    base_extent_offset * MIN_BLOCK_SIZE..(base_extent_offset + 1) * MIN_BLOCK_SIZE,
                ));
                to_find.push(ObjectKey::extent(
                    object_id,
                    AttributeId::TEST_ID,
                    (base_extent_offset + count / 2) * MIN_BLOCK_SIZE
                        ..(base_extent_offset + count / 2 + 1) * MIN_BLOCK_SIZE,
                ));
                to_find.push(ObjectKey::extent(
                    object_id,
                    AttributeId::TEST_ID,
                    (base_extent_offset + count - 1) * MIN_BLOCK_SIZE
                        ..(base_extent_offset + count) * MIN_BLOCK_SIZE,
                ));
            }

            // Sort items by cmp_upper_bound!
            items.sort_by(|a, b| a.key.cmp_upper_bound(&b.key));

            let mut writer = PersistentLayerWriter::<_, ObjectKey, u64>::new(
                Writer::new(&handle).await,
                (3 * BLOCK_SIZE) as usize,
                BLOCK_SIZE,
            )
            .await
            .expect("writer new");

            for item in items {
                writer.write(item.as_item_ref()).await.expect("write failed");
            }

            writer.complete().await.expect("flush failed");
        }

        let layer = PersistentLayer::<ObjectKey, u64>::open(handle).await.expect("new failed");
        for target in to_find {
            let iterator = layer.seek(Bound::Included(&target)).await.expect("failed to seek");
            let ItemRef { key, .. } = iterator.get().expect("missing item");
            assert_eq!(&target, key);
        }
    }

    #[fuchsia_async::run_singlethreaded(test)]
    async fn test_two_seek_blocks() {
        // At the upper end of the supported size.
        const BLOCK_SIZE: BlockSize = BlockSize::SIZE_512B;
        const ITEMS_PER_PHASE: u64 = 50;
        const ITEM_COUNT: u64 = ITEMS_PER_PHASE * ((BLOCK_SIZE.size() / 8) + 2);

        let mut to_find = Vec::new();

        let handle = FakeObjectHandle::new_with_block_size(Arc::new(FakeObject::new()), BLOCK_SIZE);
        {
            let mut writer = PersistentLayerWriter::<_, TestKey, u64>::new(
                Writer::new(&handle).await,
                ITEM_COUNT as usize * 18,
                BLOCK_SIZE,
            )
            .await
            .expect("writer new");

            // Make all values take up maximum space for varint encoding.
            let initial_value = u32::MAX as u64 + 1;
            for i in 0..ITEM_COUNT {
                writer
                    .write(
                        Item::new(TestKey(initial_value + i..initial_value + i), initial_value)
                            .as_item_ref(),
                    )
                    .await
                    .expect("write failed");
            }
            // Look at the start middle and end.
            to_find.push(TestKey(initial_value..initial_value));
            let middle = initial_value + ITEM_COUNT / 2;
            to_find.push(TestKey(middle..middle));
            let end = initial_value + ITEM_COUNT - 1;
            to_find.push(TestKey(end..end));

            writer.complete().await.expect("flush failed");
        }

        let layer = PersistentLayer::<TestKey, u64>::open(handle).await.expect("new failed");
        for target in to_find {
            let iterator = layer.seek(Bound::Included(&target)).await.expect("failed to seek");
            let ItemRef { key, .. } = iterator.get().expect("missing item");
            assert_eq!(&target, key);
        }
    }

    // Verifies behaviour around creating full seek blocks, to ensure that it is able to be opened
    // and parsed afterward.
    #[fuchsia_async::run_singlethreaded(test)]
    async fn test_full_seek_block() {
        const BLOCK_SIZE: BlockSize = BlockSize::SIZE_512B;
        const ITEMS_PER_PHASE: u64 = 50;

        // How many entries there are in a seek table block.
        const SEEK_TABLE_ENTRIES: u64 = BLOCK_SIZE.size() / 8;

        // Number of entries to fill a seek block would need one more block of entries, but we're
        // starting low here on purpose to do a range and make sure we hit the size we are
        // interested in.
        const START_ENTRIES_COUNT: u64 = ITEMS_PER_PHASE * SEEK_TABLE_ENTRIES;

        for entries in START_ENTRIES_COUNT..START_ENTRIES_COUNT + (ITEMS_PER_PHASE * 2) {
            let handle =
                FakeObjectHandle::new_with_block_size(Arc::new(FakeObject::new()), BLOCK_SIZE);
            {
                let mut writer = PersistentLayerWriter::<_, TestKey, u64>::new(
                    Writer::new(&handle).await,
                    entries as usize,
                    BLOCK_SIZE,
                )
                .await
                .expect("writer new");

                // Make all values take up maximum space for varint encoding.
                let initial_value = u32::MAX as u64 + 1;
                for i in 0..entries {
                    writer
                        .write(
                            Item::new(TestKey(initial_value + i..initial_value + i), initial_value)
                                .as_item_ref(),
                        )
                        .await
                        .expect("write failed");
                }

                writer.complete().await.expect("flush failed");
            }
            PersistentLayer::<TestKey, u64>::open(handle).await.expect("new failed");
        }
    }

    /// cladefs: opening a layer file whose version is outside
    /// `EARLIEST_SUPPORTED_VERSION..=LATEST_VERSION` (older or newer) is refused with
    /// `FxfsError::InvalidVersion` (board 10527).
    #[fuchsia_async::run_singlethreaded(test)]
    async fn test_refuses_non_latest_version_layer() {
        const BLOCK_SIZE: BlockSize = BlockSize::SIZE_4KIB;

        for version in [
            Version { major: 0, minor: 0 },
            Version { major: 57, minor: 0 },
            Version { major: EARLIEST_SUPPORTED_VERSION.major - 1, minor: 0 },
            Version { major: LATEST_VERSION.major, minor: LATEST_VERSION.minor + 1 },
            Version { major: LATEST_VERSION.major + 1, minor: 0 },
        ] {
            let handle =
                FakeObjectHandle::new_with_block_size(Arc::new(FakeObject::new()), BLOCK_SIZE);
            {
                let mut writer = PersistentLayerWriter::<_, TestKey, u64>::new_with_version(
                    Writer::new(&handle).await,
                    1,
                    BLOCK_SIZE,
                    version,
                )
                .await
                .expect("writer new");
                writer.write(Item::new(TestKey(0..1), 42).as_item_ref()).await.expect("write");
                writer.complete().await.expect("complete");
            }
            let err = PersistentLayer::<TestKey, u64>::open(handle)
                .await
                .err()
                .expect("layer of unsupported version should be refused");
            assert!(
                FxfsError::InvalidVersion.matches(&err),
                "version {version}: expected InvalidVersion, got {err:?}"
            );
        }
    }

    #[fuchsia_async::run_singlethreaded(test)]
    async fn test_key_exists_no_bloom_filter() {
        const BLOCK_SIZE: BlockSize = BlockSize::SIZE_8KIB;
        // Not enough items to trigger a bloom filter.
        const ITEM_COUNT: i32 = 100;

        let handle = FakeObjectHandle::new_with_block_size(Arc::new(FakeObject::new()), BLOCK_SIZE);
        {
            let mut writer = PersistentLayerWriter::<_, i32, i32>::new(
                Writer::new(&handle).await,
                ITEM_COUNT as usize,
                BLOCK_SIZE,
            )
            .await
            .expect("writer new");
            for i in 1..ITEM_COUNT {
                writer.write(Item::new(i * 2, i * 2).as_item_ref()).await.expect("write failed");
            }
            writer.complete().await.expect("flush failed");
        }
        let layer = PersistentLayer::<i32, i32>::open(handle).await.expect("new failed");
        assert!(!layer.has_bloom_filter());

        assert_eq!(layer.key_exists(&0).await.expect("key_exists failed"), Existence::Missing);
        assert_eq!(layer.key_exists(&1).await.expect("key_exists failed"), Existence::Missing);
        for i in 1..ITEM_COUNT {
            assert_eq!(
                layer.key_exists(&(i * 2)).await.expect("key_exists failed"),
                Existence::Exists
            );
            assert_eq!(
                layer.key_exists(&(i * 2 + 1)).await.expect("key_exists failed"),
                Existence::Missing
            );
        }
    }

    #[fuchsia_async::run_singlethreaded(test)]
    async fn test_key_exists_with_bloom_filter() {
        const BLOCK_SIZE: BlockSize = BlockSize::SIZE_512B;
        // Enough items to trigger a bloom filter.
        const ITEM_COUNT: i32 = 10000;

        let handle = FakeObjectHandle::new(Arc::new(FakeObject::new()));
        {
            let mut writer = PersistentLayerWriter::<_, i32, i32>::new(
                Writer::new(&handle).await,
                ITEM_COUNT as usize,
                BLOCK_SIZE,
            )
            .await
            .expect("writer new");
            for i in 0..ITEM_COUNT {
                writer.write(Item::new(i * 2, i * 2).as_item_ref()).await.expect("write failed");
            }
            writer.complete().await.expect("flush failed");
        }
        let layer = PersistentLayer::<i32, i32>::open(handle).await.expect("new failed");
        assert!(layer.has_bloom_filter());

        for i in 0..ITEM_COUNT {
            // With a bloom filter, we expect MaybeExists for present keys.
            assert_eq!(
                layer.key_exists(&(i * 2)).await.expect("key_exists failed"),
                Existence::MaybeExists
            );
        }

        // For missing keys, we expect Missing, but might get MaybeExists due to false positives.
        // We can at least assert it's NOT Exists.
        let mut missing_count = 0;
        for i in 0..ITEM_COUNT {
            let result = layer.key_exists(&(i * 2 + 1)).await.expect("key_exists failed");
            assert_ne!(result, Existence::Exists);
            if result == Existence::Missing {
                missing_count += 1;
            }
        }
        // We expect mostly Missing.
        assert!(missing_count > ITEM_COUNT / 2);
    }

    #[fuchsia_async::run_singlethreaded(test)]
    async fn test_load_large_bloom_filter_multi_chunk() {
        const BLOCK_SIZE: BlockSize = BlockSize::SIZE_512B;
        // Sizing for 600_000 items creates a 2 MiB bloom filter (exceeding 1 MiB chunk size).
        const ESTIMATED_ITEMS: usize = 600_000;
        const WRITTEN_ITEMS: i32 = 2000;

        let handle = FakeObjectHandle::new(Arc::new(FakeObject::new()));
        {
            let mut writer = PersistentLayerWriter::<_, i32, i32>::new(
                Writer::new(&handle).await,
                ESTIMATED_ITEMS,
                BLOCK_SIZE,
            )
            .await
            .expect("writer new");
            for i in 0..WRITTEN_ITEMS {
                writer.write(Item::new(i * 2, i * 2).as_item_ref()).await.expect("write failed");
            }
            writer.complete().await.expect("flush failed");
        }
        let layer = PersistentLayer::<i32, i32>::open(handle).await.expect("open failed");
        assert!(layer.has_bloom_filter());

        for i in 0..WRITTEN_ITEMS {
            assert_eq!(layer.maybe_contains_key(&(i * 2)), MaybeContainsKey::Maybe);
        }
        let mut false_count = 0;
        for i in 0..WRITTEN_ITEMS {
            if layer.maybe_contains_key(&(i * 2 + 1)) == MaybeContainsKey::False {
                false_count += 1;
            }
        }
        assert!(false_count > WRITTEN_ITEMS / 2);
    }

    #[fuchsia_async::run_singlethreaded(test)]
    async fn test_clear_cached_data() {
        const BLOCK_SIZE: BlockSize = BlockSize::SIZE_512B;
        let handle = FakeObjectHandle::new(Arc::new(FakeObject::new()));
        {
            let mut writer = PersistentLayerWriter::<_, i32, i32>::new(
                Writer::new(&handle).await,
                100,
                BLOCK_SIZE,
            )
            .await
            .expect("writer new");
            writer.write(Item::new(1, 1).as_item_ref()).await.expect("write failed");
            writer.complete().await.expect("flush failed");
        }
        let layer =
            PersistentLayer::<i32, i32>::open_async(Arc::new(handle)).await.expect("open failed");
        let iter = layer.seek(Bound::Unbounded).await.expect("seek failed");
        assert_eq!(iter.get().map(|i| (*i.key, *i.value)), Some((1, 1)));
        drop(iter);

        assert!(layer.object_handle.try_read(BLOCK_SIZE.get() as usize).is_some());

        layer.clear_cached_data();

        assert!(layer.object_handle.try_read(BLOCK_SIZE.get() as usize).is_none());
    }

    struct SliceLayerObject {
        handle: FakeObjectHandle,
        slice: Vec<u8>,
        purged: AtomicBool,
        closed: AtomicBool,
    }

    impl ObjectHandle for SliceLayerObject {
        fn object_id(&self) -> u64 {
            self.handle.object_id()
        }
        fn block_size(&self) -> BlockSize {
            self.handle.block_size()
        }
        fn allocate_buffer(&self, size: usize) -> BufferFuture<'_> {
            self.handle.allocate_buffer(size)
        }
    }

    #[async_trait]
    impl ReadObjectHandle for SliceLayerObject {
        async fn read_aligned(
            &self,
            offset: u64,
            buf: MutableBufferRef<'_>,
        ) -> Result<usize, Error> {
            self.handle.read_aligned(offset, buf).await
        }
        fn get_size(&self) -> u64 {
            self.handle.get_size()
        }
    }

    #[async_trait]
    impl LayerObject for SliceLayerObject {
        fn as_slice(&self) -> Option<&[u8]> {
            Some(&self.slice)
        }
        fn purge_cached_data(&self) {
            self.purged.store(true, Ordering::SeqCst);
        }
        async fn close(&self) {
            self.closed.store(true, Ordering::SeqCst);
        }
    }

    #[fuchsia_async::run_singlethreaded(test)]
    async fn test_sync_persistent_layer() {
        const BLOCK_SIZE: BlockSize = BlockSize::SIZE_512B;
        const ITEM_COUNT: i32 = 1000;

        let handle = FakeObjectHandle::new(Arc::new(FakeObject::new()));
        {
            let mut writer = PersistentLayerWriter::<_, i32, i32>::new(
                Writer::new(&handle).await,
                ITEM_COUNT as usize,
                BLOCK_SIZE,
            )
            .await
            .expect("writer new");
            for i in 0..ITEM_COUNT {
                writer.write(Item::new(i * 2, i * 2).as_item_ref()).await.expect("write failed");
            }
            writer.complete().await.expect("flush failed");
        }

        let size = handle.get_size() as usize;
        let mut buf = handle.allocate_buffer(size).await;
        handle.read_aligned(0, buf.as_mut()).await.expect("read failed");
        let slice = buf.subslice(..).to_vec();
        drop(buf);
        let slice_obj = Arc::new(SliceLayerObject {
            handle,
            slice: slice.clone(),
            purged: AtomicBool::new(false),
            closed: AtomicBool::new(false),
        });

        let layer =
            PersistentLayer::<i32, i32>::open_layer(slice_obj.clone()).await.expect("open failed");
        assert!(layer.has_bloom_filter());
        assert_eq!(layer.len(), ITEM_COUNT as usize);

        // Unbounded iteration should complete synchronously (advance_dyn returns Ok(None)).
        let mut iter = layer.seek(Bound::Unbounded).await.expect("seek failed");
        for i in 0..ITEM_COUNT {
            let item = iter.get().expect("expected item");
            assert_eq!(*item.key, i * 2);
            assert_eq!(*item.value, i * 2);
            let fut = iter.advance_dyn().expect("advance_dyn failed");
            assert!(fut.is_none(), "SyncPersistentLayer iterator must advance synchronously");
        }
        assert!(iter.get().is_none());

        // Seek Included and Excluded.
        let iter = layer.seek(Bound::Included(&500)).await.expect("seek included failed");
        assert_eq!(*iter.get().expect("expected item").key, 500);

        let iter = layer.seek(Bound::Excluded(&500)).await.expect("seek excluded failed");
        assert_eq!(*iter.get().expect("expected item").key, 502);

        let iter = layer.seek(Bound::Included(&501)).await.expect("seek non-existent failed");
        assert_eq!(*iter.get().expect("expected item").key, 502);

        // Verify purge_cached_data delegates to LayerObject::purge_cached_data.
        assert!(!slice_obj.purged.load(Ordering::SeqCst));
        layer.purge_cached_data();
        assert!(slice_obj.purged.load(Ordering::SeqCst));

        // Verify close delegates to LayerObject::close.
        assert!(!slice_obj.closed.load(Ordering::SeqCst));
        layer.close().await;
        assert!(slice_obj.closed.load(Ordering::SeqCst));

        // Simulate zero-filled data block on disk corruption vs pager I/O error.
        let mut zeroed_slice = slice;
        let bs = BLOCK_SIZE.get() as usize;
        zeroed_slice[bs..bs * 2].fill(0);
        let zeroed_obj = Arc::new(SliceLayerObject {
            handle: FakeObjectHandle::new(Arc::new(FakeObject::new())),
            slice: zeroed_slice,
            purged: AtomicBool::new(false),
            closed: AtomicBool::new(false),
        });
        // Write valid header/footer into the underlying FakeObjectHandle so LayerData::open
        // succeeds.
        let mut wbuf = zeroed_obj.handle.allocate_buffer(zeroed_obj.slice.len()).await;
        wbuf.as_mut_slice().copy_from_slice(&zeroed_obj.slice);
        zeroed_obj.handle.write_or_append(Some(0), wbuf.as_ref()).await.unwrap();
        drop(wbuf);
        let zeroed_layer =
            PersistentLayer::<i32, i32>::open_layer(zeroed_obj.clone()).await.expect("open failed");

        // Corruption returns `FxfsError::Inconsistent`.
        let err = zeroed_layer.seek(Bound::Unbounded).await.err().expect("seek should fail");
        assert!(FxfsError::Inconsistent.matches(&err), "expected Inconsistent, got {err:?}");
    }

    #[fuchsia_async::run_singlethreaded(test)]
    async fn test_layer_block_size_gt_4k_falls_back_to_async_persistent_layer() {
        const BLOCK_SIZE: BlockSize = BlockSize::SIZE_8KIB;
        let handle = FakeObjectHandle::new_with_block_size(Arc::new(FakeObject::new()), BLOCK_SIZE);
        {
            let mut writer = PersistentLayerWriter::<_, i32, i32>::new(
                Writer::new(&handle).await,
                10,
                BLOCK_SIZE,
            )
            .await
            .expect("writer new");
            for i in 0..10 {
                writer.write(Item::new(i, i).as_item_ref()).await.expect("write failed");
            }
            writer.complete().await.expect("flush failed");
        }

        let size = handle.get_size() as usize;
        let mut buf = handle.allocate_buffer(size).await;
        handle.read_aligned(0, buf.as_mut()).await.expect("read failed");
        let slice = buf.subslice(..).to_vec();
        drop(buf);
        let slice_obj = Arc::new(SliceLayerObject {
            handle,
            slice,
            purged: AtomicBool::new(false),
            closed: AtomicBool::new(false),
        });

        // SyncPersistentLayer::open must reject layers with block_size > 4KiB.
        assert!(SyncPersistentLayer::<i32, i32>::open(slice_obj.clone()).await.is_err());

        // PersistentLayer::open_layer must fall back to async PersistentLayer and succeed.
        let layer = PersistentLayer::<i32, i32>::open_layer(slice_obj).await.expect("open_layer");
        let mut iter = layer.seek(Bound::Unbounded).await.expect("seek");
        for i in 0..10 {
            assert_eq!(*iter.get().expect("item").key, i);
            iter.advance().await.expect("advance");
        }
        assert!(iter.get().is_none());
    }

    #[fuchsia_async::run_singlethreaded(test)]
    #[ignore = "board 15143: LayerData::open panics when untrusted header.block_size > handle.block_size"]
    async fn test_open_layer_with_header_block_size_gt_handle_block_size_does_not_panic() {
        let object = Arc::new(FakeObject::new());
        // Write a valid 8 KiB-block layer file.
        let write_handle =
            FakeObjectHandle::new_with_block_size(object.clone(), BlockSize::SIZE_8KIB);
        {
            let mut writer = PersistentLayerWriter::<_, i32, i32>::new(
                Writer::new(&write_handle).await,
                4,
                BlockSize::SIZE_8KIB,
            )
            .await
            .expect("writer new");
            for i in 0..4 {
                writer.write(Item::new(i, i).as_item_ref()).await.expect("write failed");
            }
            writer.complete().await.expect("complete failed");
        }

        // Open the same layer bytes through a 4 KiB handle (as on a normal 4 KiB Fxfs volume when
        // reading an untrusted layer whose `LayerHeader.block_size` is 8 KiB).
        // `LayerData::open` allocates `buffer` sized to `handle_block_size` (4096) and then slices
        // `buffer.subslice_mut(0..8192)`, panicking out-of-bounds.
        let read_handle = FakeObjectHandle::new_with_block_size(object, BlockSize::SIZE_4KIB);
        let result = PersistentLayer::<i32, i32>::open(read_handle).await;
        // Either clean support or a clean error is acceptable; panicking is a bug.
        if let Ok(layer) = result {
            let iter = layer.seek(Bound::Unbounded).await.expect("seek");
            assert_eq!(*iter.get().expect("first item").key, 0);
        }
    }
}

/// cladefs: a `KeptWriter` keeps what it writes, or nothing once that is more than it keeps.
#[cfg(test)]
mod kept_writer_tests {
    use super::{KeptContents, KeptWriter};
    use crate::object_handle::WriteBytes;
    use anyhow::Error;
    use storage_units::BlockSize;

    /// A writer that writes nowhere.
    struct NullWriter(u64);

    impl WriteBytes for NullWriter {
        fn block_size(&self) -> BlockSize {
            BlockSize::SIZE_4KIB
        }

        async fn write_bytes(&mut self, buf: &[u8]) -> Result<(), Error> {
            self.0 += buf.len() as u64;
            Ok(())
        }

        async fn complete(self) -> Result<u64, Error> {
            Ok(self.0)
        }

        async fn skip(&mut self, amount: u64) -> Result<(), Error> {
            self.0 += amount;
            Ok(())
        }
    }

    #[fuchsia_async::run_singlethreaded(test)]
    async fn test_keeps_what_it_writes() {
        let kept = KeptContents::default();
        let mut writer = KeptWriter::new(NullWriter(0), 16, kept.clone());
        writer.write_bytes(b"abc").await.unwrap();
        writer.skip(2).await.unwrap();
        writer.write_bytes(b"de").await.unwrap();
        assert_eq!(writer.complete().await.unwrap(), 7);
        assert_eq!(kept.take(), Some(b"abc\0\0de".to_vec()));
    }

    #[fuchsia_async::run_singlethreaded(test)]
    async fn test_keeps_nothing_past_its_limit() {
        let kept = KeptContents::default();
        let mut writer = KeptWriter::new(NullWriter(0), 4, kept.clone());
        writer.write_bytes(b"abc").await.unwrap();
        writer.write_bytes(b"de").await.unwrap();
        assert_eq!(writer.complete().await.unwrap(), 5);
        assert_eq!(kept.take(), None);
    }
}

/// cladefs: what reading a layer of an object store's items costs, an item at a time and a seek at a
/// time, to compare a change to the read path with: in release, alone (TASK-153.12).
/// `cargo nextest run --release -p fxfs --run-ignored only --no-capture layer_read_cost`
#[cfg(test)]
mod read_cost {
    use super::{PersistentLayer, PersistentLayerWriter, follows};
    use crate::checksum::Checksums;
    use crate::lsm_tree::types::{Item, LayerIterator as _, LayerKey, LayerWriter, OrdUpperBound};
    use crate::object_store::object_record::{ObjectKey, ObjectValue, Timestamp};
    use crate::object_store::{AttributeId, AttributeKey};
    use crate::testing::fake_object::{FakeObject, FakeObjectHandle};
    use crate::testing::writer::Writer;
    use std::hint::black_box;
    use std::ops::Bound;
    use std::sync::Arc;
    use std::time::{Duration, Instant};
    use storage_device::ExtentId;
    use storage_units::BlockSize;

    const BLOCK_SIZE: BlockSize = BlockSize::SIZE_4KIB;
    const OBJECTS: u64 = 20_000;
    const EXTENTS: u64 = 8;
    const ROUNDS: usize = 9;
    const SEEKS: usize = 50_000;

    /// A file's records: its object, its data attribute, and extents of 64 KiB, half with a
    /// checksum a block.
    fn items() -> Vec<Item<ObjectKey, ObjectValue>> {
        let mut items = Vec::new();
        let time = Timestamp::zero();
        for object_id in 1..=OBJECTS {
            let file = ObjectValue::file(1, EXTENTS << 16, time, time, time, time, None);
            items.push(Item::new(ObjectKey::object(object_id), file));
            let attribute =
                ObjectKey::attribute(object_id, AttributeId::DATA, AttributeKey::Attribute);
            items.push(Item::new(attribute, ObjectValue::attribute(EXTENTS << 16)));
            let extent = ExtentId::new(object_id, 1);
            for index in 0..EXTENTS {
                let range = index << 16..(index + 1) << 16;
                let key = ObjectKey::extent(object_id, AttributeId::DATA, range.clone());
                let value = if index % 2 == 0 {
                    ObjectValue::extent(extent, range.start)
                } else {
                    let sums = Checksums::fletcher((0..16).map(|sum| sum * object_id).collect());
                    ObjectValue::extent_with_checksum(extent, range.start, sums)
                };
                items.push(Item::new(key, value));
            }
        }
        items.sort_by(|a, b| a.key.cmp_upper_bound(&b.key));
        items
    }

    fn per(elapsed: Duration, count: usize) -> f64 {
        elapsed.as_nanos() as f64 / count as f64
    }

    #[fuchsia_async::run_singlethreaded(test)]
    #[ignore = "a benchmark (TASK-153.12): --run-ignored only, in release"]
    async fn layer_read_cost() {
        let items = items();
        let object = Arc::new(FakeObject::new());
        let handle = FakeObjectHandle::new_with_block_size(object.clone(), BLOCK_SIZE);
        let mut writer = PersistentLayerWriter::<_, ObjectKey, ObjectValue>::new(
            Writer::new(&handle).await,
            items.len(),
            BLOCK_SIZE,
        )
        .await
        .expect("writer");
        for item in &items {
            writer.write(item.as_item_ref()).await.expect("writing");
        }
        writer.complete().await.expect("completing");
        let handle = FakeObjectHandle::new_with_block_size(object, BLOCK_SIZE);
        let layer = PersistentLayer::<ObjectKey, ObjectValue>::open(handle).await.expect("opening");

        // Keys to seek to, spread across the layer, the same each run.
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let keys: Vec<_> = (0..SEEKS)
            .map(|_| {
                state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                &items[(state >> 33) as usize % items.len()].key
            })
            .collect();

        let (mut scans, mut seeks, mut checks) = (Vec::new(), Vec::new(), Vec::new());
        for _ in 0..ROUNDS {
            // What a scan checks of each item, alone.
            let start = Instant::now();
            let valid = items.windows(2).filter(|pair| {
                let [last, next] = black_box(pair) else { unreachable!() };
                next.key.is_valid_item(&next.value, BLOCK_SIZE) && follows(&next.key, &last.key)
            });
            assert_eq!(valid.count(), items.len() - 1);
            checks.push(per(start.elapsed(), items.len() - 1));

            let start = Instant::now();
            let mut iterator = layer.seek(Bound::Unbounded).await.expect("seeking");
            let mut read = 0;
            while iterator.get().is_some() {
                read += 1;
                iterator.advance().await.expect("advancing");
            }
            scans.push(per(start.elapsed(), read));
            assert_eq!(read, items.len());

            let start = Instant::now();
            for key in &keys {
                let iterator = layer.seek(Bound::Included(*key)).await.expect("seeking");
                assert_eq!(iterator.get().expect("an item").key, *key);
            }
            seeks.push(per(start.elapsed(), keys.len()));
        }
        for times in [&mut scans, &mut seeks, &mut checks] {
            times.sort_by(f64::total_cmp);
        }
        let median = ROUNDS / 2;
        println!(
            "{} items: scan {:.1} ns an item (min {:.1}), seek {:.1} ns (min {:.1}), \
             checks {:.1} ns an item (min {:.1})",
            items.len(),
            scans[median],
            scans[0],
            seeks[median],
            seeks[0],
            checks[median],
            checks[0]
        );
    }
}
