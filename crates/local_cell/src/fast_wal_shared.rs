// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Host-shared multi-cell fast WAL group commit (`fast wal` v2, `bucket layout` v38, `storage` v5).
//!
//! Multiplexes durable commits from all active fast-WAL cells on a compute host into a single
//! sequential appendable stream `hosts/<host_incarnation>/wal/<stream_epoch>/<segment>` so N
//! concurrent VMs amortize S3 Express One Zone's per-request fee (`$1.13 / 1M` appends) into one
//! `AppendObject` call per adaptive group-commit cycle while preserving strict per-cell DEK
//! encryption (`doc-16`) and independent per-cell takeover recovery (`doc-29`).

use crate::fast_wal::{
    AdaptiveBatcher, FastWalCommit, FastWalSink, MAX_BATCH_BYTES, MAX_BATCH_COMMITS,
    MAX_RECORD_PAYLOAD, StagedCommit, StagedLargeData, put_large,
};
use crate::hot_budget::Holding;
use crate::upload::{Clock, Failure};
use bucket_cell::any_bucket::AnyBucket;
use bucket_cell::bucket::{self, Appended, Bucket};
use bucket_cell::keys::Ring;
use bucket_cell::layout::{self, CellId, SharedWal};
use bucket_cell::{Bytes, Writer, rules};
use futures::future::BoxFuture;
use futures::future::{Either, FutureExt as _};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use storage_device::ExtentId;

/// Format version written in `CFWAL002` shared headers and tombstones.
pub const FORMAT_V2: u32 = 2;

/// Magic bytes starting every host-shared v2 fast WAL segment header.
pub const SHARED_HEADER_MAGIC: [u8; 8] = *b"CFWAL002";

/// Exact byte length of a v2 host-shared fast WAL segment header:
/// `magic(8) + version(4) + host_incarnation(8) + stream_epoch(8) + segment(8) + flags(4)`.
pub const SHARED_HEADER_LEN: usize = 40;

/// Exact byte length of a v2 host-shared tombstone (`0 < 24 < SHARED_HEADER_LEN`, permanently
/// blocking delayed writer appends at offset 0 or `>= SHARED_HEADER_LEN`):
/// `magic(4) + version(4) + host_incarnation(8) + value(8)`.
pub const SHARED_TOMBSTONE_LEN: usize = 24;

/// Maximum per-cell sub-records packed into a single `CFWB` shared batch record.
pub const MAX_SHARED_BATCH_ENTRIES: usize = 256;

const SHARED_BATCH_MAGIC: [u8; 4] = *b"CFWB";
const SHARED_ROLLED_MAGIC: [u8; 4] = *b"CFWS";
const SHARED_FENCE_MAGIC: [u8; 4] = *b"CFWX";
const SHARED_EMPTY_FENCE_MAGIC: [u8; 4] = *b"CFTX";
const SHARED_ROLLED_TOMBSTONE_MAGIC: [u8; 4] = *b"CFTT";

/// Decoded 40-byte v2 host-shared fast WAL segment header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SharedWalHeader {
    pub host_incarnation: u64,
    pub stream_epoch: u64,
    pub segment: u64,
}

/// Decoded 24-byte v2 host-shared fast WAL tombstone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SharedTombstone {
    /// Segment did not exist at takeover; fenced at offset 0 by a taker at `by_epoch`.
    EmptyFence { host_incarnation: u64, by_epoch: u64 },
    /// Rolled shared segment reclaimed after every referenced cell's cold head caught up.
    Rolled { host_incarnation: u64, segment: u64 },
}

/// Decoded summary of a v2 host-shared segment filtered for one target `(cell, epoch)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecodedSharedSegment {
    pub header: SharedWalHeader,
    pub commits: Vec<FastWalCommit>,
    pub ended_by_roll: bool,
    pub ended_by_fence: bool,
}

/// Type-erased per-cell cold-bucket uploader for `StagedLargeExtent`s (`largeBeforeWal`).
pub trait SharedLargeUploader: Send + Sync + 'static {
    fn upload_large(
        &self,
        uploads: Vec<(String, u64, bucket_cell::writer::Body)>,
    ) -> BoxFuture<'static, Result<(), Failure>>;

    /// cladefs: the keys of its cell's epochs (doc-33, Keys), its large extents' among them.
    fn paths(&self) -> layout::Paths;
}

impl<C: Bucket> SharedLargeUploader for Writer<C> {
    fn upload_large(
        &self,
        uploads: Vec<(String, u64, bucket_cell::writer::Body)>,
    ) -> BoxFuture<'static, Result<(), Failure>> {
        // Note: callers wrap `Arc<Writer<C>>`; see impl below.
        let _ = uploads;
        async { Ok(()) }.boxed()
    }

    fn paths(&self) -> layout::Paths {
        Writer::paths(self)
    }
}

/// Wraps an `Arc<Writer<C>>` to upload large extents directly to that cell's cold regional bucket.
pub struct WriterLargeUploader<C: Bucket>(pub Arc<Writer<C>>);

impl<C: Bucket> SharedLargeUploader for WriterLargeUploader<C> {
    fn upload_large(
        &self,
        uploads: Vec<(String, u64, bucket_cell::writer::Body)>,
    ) -> BoxFuture<'static, Result<(), Failure>> {
        let writer = self.0.clone();
        async move { put_large(&writer, uploads).await }.boxed()
    }

    fn paths(&self) -> layout::Paths {
        self.0.paths()
    }
}

/// Untrusted wire encoding and decoding for v2 host-shared fast WAL objects.
/// Enforces `#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]` per AGENTS.md.
pub(crate) mod wire {
    #![deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]

    use super::{
        DecodedSharedSegment, FORMAT_V2, MAX_SHARED_BATCH_ENTRIES, SHARED_BATCH_MAGIC,
        SHARED_EMPTY_FENCE_MAGIC, SHARED_FENCE_MAGIC, SHARED_HEADER_LEN, SHARED_HEADER_MAGIC,
        SHARED_ROLLED_MAGIC, SHARED_ROLLED_TOMBSTONE_MAGIC, SHARED_TOMBSTONE_LEN, SharedTombstone,
        SharedWalHeader,
    };
    use crate::fast_wal::{FORMAT, FastWalCommit, MAX_RECORD_PAYLOAD};
    use crate::untrusted::Cursor;
    use bincode::Options as _;
    use bucket_cell::Error;
    use bucket_cell::keys::Ring;
    use bucket_cell::layout::CellId;
    use extent_frame::Keys as _;
    use extent_keys::{Aead, KeyId, Salt, TAG_LEN};

    pub(crate) fn encode_shared_header(header: &SharedWalHeader) -> [u8; SHARED_HEADER_LEN] {
        let mut out = Vec::with_capacity(SHARED_HEADER_LEN);
        out.extend_from_slice(&SHARED_HEADER_MAGIC);
        out.extend_from_slice(&FORMAT_V2.to_le_bytes());
        out.extend_from_slice(&header.host_incarnation.to_le_bytes());
        out.extend_from_slice(&header.stream_epoch.to_le_bytes());
        out.extend_from_slice(&header.segment.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.try_into().expect("shared fast WAL header is exactly SHARED_HEADER_LEN bytes")
    }

    pub(crate) fn decode_shared_header(
        bytes: &[u8],
        expected_host: u64,
        expected_stream: u64,
        expected_seg: u64,
    ) -> Result<SharedWalHeader, Error> {
        let mut cursor = Cursor::new(bytes);
        let raw = cursor
            .array::<SHARED_HEADER_LEN>()
            .ok_or_else(|| Error::Corrupt("shared fast WAL shorter than header".into()))?;
        let mut hdr = Cursor::new(&raw);
        let magic = hdr
            .array::<8>()
            .ok_or_else(|| Error::Corrupt("shared fast WAL header magic".into()))?;
        if magic != SHARED_HEADER_MAGIC {
            return Err(Error::Corrupt("shared fast WAL bad header magic".into()));
        }
        let version =
            hdr.u32().ok_or_else(|| Error::Corrupt("shared fast WAL header version".into()))?;
        FORMAT
            .check(version)
            .map_err(|err| Error::Corrupt(format!("shared fast WAL header: {err}")))?;
        if version != FORMAT_V2 {
            return Err(Error::Corrupt(format!(
                "shared fast WAL header version {version}, expected {FORMAT_V2}"
            )));
        }
        let host_incarnation =
            hdr.u64().ok_or_else(|| Error::Corrupt("shared fast WAL host_incarnation".into()))?;
        let stream_epoch =
            hdr.u64().ok_or_else(|| Error::Corrupt("shared fast WAL stream_epoch".into()))?;
        let segment = hdr.u64().ok_or_else(|| Error::Corrupt("shared fast WAL segment".into()))?;
        let flags = hdr.u32().ok_or_else(|| Error::Corrupt("shared fast WAL flags".into()))?;
        if flags != 0 {
            return Err(Error::Corrupt(format!("shared fast WAL unknown header flags {flags:#x}")));
        }
        if host_incarnation == 0 || stream_epoch == 0 {
            return Err(Error::Corrupt(format!(
                "shared fast WAL invalid zero host/stream ({host_incarnation}, {stream_epoch})"
            )));
        }
        if host_incarnation != expected_host
            || stream_epoch != expected_stream
            || segment != expected_seg
        {
            return Err(Error::Corrupt(format!(
                "shared fast WAL header mismatch: got (host={host_incarnation}, stream={stream_epoch}, seg={segment}), \
                 expected (host={expected_host}, stream={expected_stream}, seg={expected_seg})"
            )));
        }
        Ok(SharedWalHeader { host_incarnation, stream_epoch, segment })
    }

    pub(crate) fn encode_shared_tombstone(
        tombstone: SharedTombstone,
    ) -> [u8; SHARED_TOMBSTONE_LEN] {
        let (magic, host_incarnation, value) = match tombstone {
            SharedTombstone::EmptyFence { host_incarnation, by_epoch } => {
                (SHARED_EMPTY_FENCE_MAGIC, host_incarnation, by_epoch)
            }
            SharedTombstone::Rolled { host_incarnation, segment } => {
                (SHARED_ROLLED_TOMBSTONE_MAGIC, host_incarnation, segment)
            }
        };
        let mut out = Vec::with_capacity(SHARED_TOMBSTONE_LEN);
        out.extend_from_slice(&magic);
        out.extend_from_slice(&FORMAT_V2.to_le_bytes());
        out.extend_from_slice(&host_incarnation.to_le_bytes());
        out.extend_from_slice(&value.to_le_bytes());
        out.try_into().expect("shared fast WAL tombstone is exactly SHARED_TOMBSTONE_LEN bytes")
    }

    pub(crate) fn decode_shared_tombstone(
        bytes: &[u8],
        expected_host: u64,
        expected_seg: u64,
    ) -> Result<SharedTombstone, Error> {
        if bytes.len() != SHARED_TOMBSTONE_LEN {
            return Err(Error::Corrupt(format!(
                "shared fast WAL tombstone length {}, expected {SHARED_TOMBSTONE_LEN}",
                bytes.len()
            )));
        }
        let mut cursor = Cursor::new(bytes);
        let magic = cursor
            .array::<4>()
            .ok_or_else(|| Error::Corrupt("shared fast WAL tombstone magic".into()))?;
        let version = cursor
            .u32()
            .ok_or_else(|| Error::Corrupt("shared fast WAL tombstone version".into()))?;
        FORMAT
            .check(version)
            .map_err(|err| Error::Corrupt(format!("shared fast WAL tombstone: {err}")))?;
        if version != FORMAT_V2 {
            return Err(Error::Corrupt(format!(
                "shared fast WAL tombstone version {version}, expected {FORMAT_V2}"
            )));
        }
        let host_incarnation =
            cursor.u64().ok_or_else(|| Error::Corrupt("shared fast WAL tombstone host".into()))?;
        let value =
            cursor.u64().ok_or_else(|| Error::Corrupt("shared fast WAL tombstone value".into()))?;
        if host_incarnation == 0 || host_incarnation != expected_host {
            return Err(Error::Corrupt(format!(
                "shared fast WAL tombstone host mismatch: got {host_incarnation}, expected {expected_host}"
            )));
        }
        match magic {
            SHARED_EMPTY_FENCE_MAGIC => {
                if value == 0 {
                    return Err(Error::Corrupt(
                        "shared fast WAL empty fence tombstone has zero epoch".into(),
                    ));
                }
                Ok(SharedTombstone::EmptyFence { host_incarnation, by_epoch: value })
            }
            SHARED_ROLLED_TOMBSTONE_MAGIC => {
                if value != expected_seg {
                    return Err(Error::Corrupt(format!(
                        "shared fast WAL rolled tombstone segment mismatch: got {value}, expected {expected_seg}"
                    )));
                }
                Ok(SharedTombstone::Rolled { host_incarnation, segment: value })
            }
            _ => Err(Error::Corrupt("shared fast WAL bad tombstone magic".into())),
        }
    }

    fn derive_cell_entry_aead(
        header: &SharedWalHeader,
        cell: CellId,
        cell_epoch: u64,
        key_generation: u32,
        salt: &Salt,
        keys: &Ring,
    ) -> Result<Aead, Error> {
        let key_id = KeyId { cell: cell.id, generation: key_generation };
        let cell_keys = keys.of(cell.id);
        let dek = cell_keys.dek(key_id).ok_or(Error::NoKey(key_id))?;
        let subkey = dek.derive(
            salt,
            &[
                b"cladefs-fast-wal-shared-v2".as_slice(),
                &header.host_incarnation.to_le_bytes(),
                &header.stream_epoch.to_le_bytes(),
                &header.segment.to_le_bytes(),
                &cell.tenant.to_le_bytes(),
                &cell.id.to_le_bytes(),
                &cell_epoch.to_le_bytes(),
            ],
        );
        Ok(Aead::new(&subkey))
    }

    #[allow(clippy::too_many_arguments)]
    fn entry_aad(
        header: &SharedWalHeader,
        cell: CellId,
        cell_epoch: u64,
        key_generation: u32,
        salt: &Salt,
        entry_offset: u64,
        ct_len: u32,
    ) -> [u8; 104] {
        let mut aad = Vec::with_capacity(104);
        aad.extend_from_slice(&SHARED_BATCH_MAGIC);
        aad.extend_from_slice(&FORMAT_V2.to_le_bytes());
        aad.extend_from_slice(&header.host_incarnation.to_le_bytes());
        aad.extend_from_slice(&header.stream_epoch.to_le_bytes());
        aad.extend_from_slice(&header.segment.to_le_bytes());
        aad.extend_from_slice(&cell.tenant.to_le_bytes());
        aad.extend_from_slice(&cell.id.to_le_bytes());
        aad.extend_from_slice(&cell_epoch.to_le_bytes());
        aad.extend_from_slice(&key_generation.to_le_bytes());
        aad.extend_from_slice(&salt.0);
        aad.extend_from_slice(&entry_offset.to_le_bytes());
        aad.extend_from_slice(&ct_len.to_le_bytes());
        aad.try_into().expect("shared fast WAL entry AAD is 104 bytes")
    }

    fn derive_shared_fence_aead(
        header: &SharedWalHeader,
        by_cell: CellId,
        by_epoch: u64,
        key_generation: u32,
        keys: &Ring,
    ) -> Result<Aead, Error> {
        let key_id = KeyId { cell: by_cell.id, generation: key_generation };
        let cell_keys = keys.of(by_cell.id);
        let dek = cell_keys.dek(key_id).ok_or(Error::NoKey(key_id))?;
        let mut salt = [0u8; 32];
        salt[..8].copy_from_slice(&header.host_incarnation.to_le_bytes());
        salt[8..16].copy_from_slice(&header.stream_epoch.to_le_bytes());
        salt[16..24].copy_from_slice(&header.segment.to_le_bytes());
        salt[24..32].copy_from_slice(&by_epoch.to_le_bytes());
        let subkey = dek.derive(
            &Salt(salt),
            &[
                b"cladefs-fast-wal-shared-fence-v2".as_slice(),
                &by_cell.tenant.to_le_bytes(),
                &by_cell.id.to_le_bytes(),
            ],
        );
        Ok(Aead::new(&subkey))
    }

    fn shared_fence_aad(
        header: &SharedWalHeader,
        rec_offset: u64,
        by_cell: CellId,
        by_epoch: u64,
        key_generation: u32,
    ) -> [u8; 68] {
        let mut aad = Vec::with_capacity(68);
        aad.extend_from_slice(&SHARED_FENCE_MAGIC);
        aad.extend_from_slice(&FORMAT_V2.to_le_bytes());
        aad.extend_from_slice(&header.host_incarnation.to_le_bytes());
        aad.extend_from_slice(&header.stream_epoch.to_le_bytes());
        aad.extend_from_slice(&header.segment.to_le_bytes());
        aad.extend_from_slice(&rec_offset.to_le_bytes());
        aad.extend_from_slice(&by_cell.tenant.to_le_bytes());
        aad.extend_from_slice(&by_cell.id.to_le_bytes());
        aad.extend_from_slice(&by_epoch.to_le_bytes());
        aad.extend_from_slice(&key_generation.to_le_bytes());
        aad.try_into().expect("shared fast WAL fence AAD is 68 bytes")
    }

    /// One cell's unencrypted commits ready to be sealed into a shared `CFWB` batch record.
    pub(crate) struct SharedBatchInput<'a> {
        pub(crate) cell: CellId,
        pub(crate) cell_epoch: u64,
        pub(crate) keys: &'a Ring,
        pub(crate) salt: Salt,
        pub(crate) commits: &'a [FastWalCommit],
    }

    /// Encodes a `CFWB` multi-cell batch record (optionally prepended with the 40-byte `CFWAL002`
    /// header when `start_offset == 0`), encrypting each cell's commits under its own DEK bound to
    /// its exact byte offset inside the shared segment.
    pub(crate) fn encode_shared_batch(
        header: &SharedWalHeader,
        start_offset: u64,
        entries: &[SharedBatchInput<'_>],
    ) -> Result<Vec<u8>, Error> {
        if entries.is_empty() || entries.len() > MAX_SHARED_BATCH_ENTRIES {
            return Err(Error::Corrupt(format!(
                "shared fast WAL batch entry count {} out of bounds (1..={MAX_SHARED_BATCH_ENTRIES})",
                entries.len()
            )));
        }
        let prepend_header = start_offset == 0;
        let mut out = Vec::new();
        if prepend_header {
            out.extend_from_slice(&encode_shared_header(header));
        }
        let entry_count = u32::try_from(entries.len())
            .map_err(|_| Error::Corrupt("shared fast WAL entry count overflow".into()))?;
        out.extend_from_slice(&SHARED_BATCH_MAGIC);
        out.extend_from_slice(&entry_count.to_le_bytes());

        for input in entries {
            let entry_offset = start_offset
                .checked_add(out.len() as u64)
                .ok_or_else(|| Error::Corrupt("shared fast WAL entry offset overflow".into()))?;
            let (_, key_id) = input.keys.try_encrypting()?;
            let aead = derive_cell_entry_aead(
                header,
                input.cell,
                input.cell_epoch,
                key_id.generation,
                &input.salt,
                input.keys,
            )?;
            let exact = bincode::DefaultOptions::new()
                .with_fixint_encoding()
                .serialized_size(input.commits)
                .map_err(|err| Error::Corrupt(format!("shared fast WAL size: {err}")))?;
            let exact = usize::try_from(exact).map_err(|_| {
                Error::Corrupt(format!("shared fast WAL entry exceeds limit: {exact} bytes"))
            })?;
            if exact > MAX_RECORD_PAYLOAD {
                return Err(Error::Corrupt(format!(
                    "shared fast WAL entry exceeds limit: {exact} bytes"
                )));
            }
            let ct_len = u32::try_from(exact).map_err(|_| {
                Error::Corrupt(format!("shared fast WAL entry exceeds limit: {exact} bytes"))
            })?;
            out.extend_from_slice(&input.cell.tenant.to_le_bytes());
            out.extend_from_slice(&input.cell.id.to_le_bytes());
            out.extend_from_slice(&input.cell_epoch.to_le_bytes());
            out.extend_from_slice(&key_id.generation.to_le_bytes());
            out.extend_from_slice(&input.salt.0);
            out.extend_from_slice(&ct_len.to_le_bytes());
            let body_start = out.len();
            bincode::DefaultOptions::new()
                .with_fixint_encoding()
                .serialize_into(&mut out, input.commits)
                .map_err(|err| Error::Corrupt(format!("shared fast WAL serialize: {err}")))?;
            let written = out
                .len()
                .checked_sub(body_start)
                .ok_or_else(|| Error::Corrupt("shared fast WAL body underflow".into()))?;
            if written != exact {
                return Err(Error::Corrupt(format!(
                    "shared fast WAL serialized length {written} != predicted {exact}"
                )));
            }
            let aad = entry_aad(
                header,
                input.cell,
                input.cell_epoch,
                key_id.generation,
                &input.salt,
                entry_offset,
                ct_len,
            );
            let body = out
                .get_mut(body_start..)
                .ok_or_else(|| Error::Corrupt("shared fast WAL body slice out of bounds".into()))?;
            let tag = aead.seal(entry_offset, &aad, body);
            out.extend_from_slice(&tag);
        }
        Ok(out)
    }

    /// Encodes a 36-byte terminal `CFWS` rollover marker for `header`.
    pub(crate) fn encode_shared_rolled(header: &SharedWalHeader) -> Result<Vec<u8>, Error> {
        let next_seg = header
            .segment
            .checked_add(1)
            .ok_or_else(|| Error::Corrupt("shared fast WAL segment counter overflow".into()))?;
        let mut out = Vec::with_capacity(36);
        out.extend_from_slice(&SHARED_ROLLED_MAGIC);
        out.extend_from_slice(&header.host_incarnation.to_le_bytes());
        out.extend_from_slice(&header.stream_epoch.to_le_bytes());
        out.extend_from_slice(&header.segment.to_le_bytes());
        out.extend_from_slice(&next_seg.to_le_bytes());
        Ok(out)
    }

    /// Encodes a 48-byte terminal `CFWX` fence marker at `rec_offset`, authenticated under
    /// `by_cell`'s DEK.
    pub(crate) fn encode_shared_fence(
        header: &SharedWalHeader,
        rec_offset: u64,
        by_cell: CellId,
        by_epoch: u64,
        keys: &Ring,
    ) -> Result<Vec<u8>, Error> {
        let (_, key_id) = keys.try_encrypting()?;
        let aead = derive_shared_fence_aead(header, by_cell, by_epoch, key_id.generation, keys)?;
        let aad = shared_fence_aad(header, rec_offset, by_cell, by_epoch, key_id.generation);
        let mut empty = [];
        let tag = aead.seal(rec_offset, &aad, &mut empty);
        let mut out = Vec::with_capacity(48);
        out.extend_from_slice(&SHARED_FENCE_MAGIC);
        out.extend_from_slice(&by_cell.tenant.to_le_bytes());
        out.extend_from_slice(&by_cell.id.to_le_bytes());
        out.extend_from_slice(&by_epoch.to_le_bytes());
        out.extend_from_slice(&key_id.generation.to_le_bytes());
        out.extend_from_slice(&tag);
        Ok(out)
    }

    /// Decodes a v2 host-shared fast WAL segment, filtering and decrypting ONLY entries belonging
    /// to `(target_cell, target_cell_epoch)` under `target_keys` while validating outer framing
    /// and terminal markers (`CFWS` rolled / `CFWX` fence).
    pub(crate) fn decode_shared_segment(
        bytes: &[u8],
        expected_host: u64,
        expected_stream: u64,
        expected_seg: u64,
        target_cell: CellId,
        target_cell_epoch: u64,
        target_keys: &Ring,
    ) -> Result<DecodedSharedSegment, Error> {
        let header = decode_shared_header(bytes, expected_host, expected_stream, expected_seg)?;
        let rest = bytes
            .get(SHARED_HEADER_LEN..)
            .ok_or_else(|| Error::Corrupt("shared fast WAL missing body".into()))?;
        let mut cursor = Cursor::new(rest);
        let mut consumed = SHARED_HEADER_LEN as u64;
        let mut commits = Vec::new();
        let mut ended_by_roll = false;
        let mut ended_by_fence = false;

        while let Some(magic) = cursor.array::<4>() {
            let rec_offset = consumed;
            if magic == SHARED_ROLLED_MAGIC {
                let host = cursor
                    .u64()
                    .ok_or_else(|| Error::Corrupt("shared fast WAL truncated roll host".into()))?;
                let stream = cursor.u64().ok_or_else(|| {
                    Error::Corrupt("shared fast WAL truncated roll stream".into())
                })?;
                let seg = cursor
                    .u64()
                    .ok_or_else(|| Error::Corrupt("shared fast WAL truncated roll seg".into()))?;
                let next_seg = cursor
                    .u64()
                    .ok_or_else(|| Error::Corrupt("shared fast WAL truncated roll next".into()))?;
                let expected_next = header
                    .segment
                    .checked_add(1)
                    .ok_or_else(|| Error::Corrupt("shared fast WAL roll seg overflow".into()))?;
                if host != header.host_incarnation
                    || stream != header.stream_epoch
                    || seg != header.segment
                    || next_seg != expected_next
                {
                    return Err(Error::Corrupt(format!(
                        "shared fast WAL rolled marker mismatch: ({host}, {stream}, {seg}->{next_seg})"
                    )));
                }
                ended_by_roll = true;
                break;
            }
            if magic == SHARED_FENCE_MAGIC {
                let tenant = cursor.u64().ok_or_else(|| {
                    Error::Corrupt("shared fast WAL truncated fence tenant".into())
                })?;
                let id = cursor
                    .u64()
                    .ok_or_else(|| Error::Corrupt("shared fast WAL truncated fence cell".into()))?;
                let by_epoch = cursor.u64().ok_or_else(|| {
                    Error::Corrupt("shared fast WAL truncated fence epoch".into())
                })?;
                let key_gen = cursor.u32().ok_or_else(|| {
                    Error::Corrupt("shared fast WAL truncated fence key_gen".into())
                })?;
                let tag = cursor
                    .array::<TAG_LEN>()
                    .ok_or_else(|| Error::Corrupt("shared fast WAL truncated fence tag".into()))?;
                let by_cell = CellId { tenant, id };
                if by_epoch == 0 {
                    return Err(Error::Corrupt(
                        "shared fast WAL fence record has zero epoch".into(),
                    ));
                }
                if by_cell == target_cell {
                    if by_epoch <= target_cell_epoch {
                        return Err(Error::Corrupt(format!(
                            "shared fast WAL fence epoch {by_epoch} <= target epoch {target_cell_epoch}"
                        )));
                    }
                    let fence_aead =
                        derive_shared_fence_aead(&header, by_cell, by_epoch, key_gen, target_keys)?;
                    let aad = shared_fence_aad(&header, rec_offset, by_cell, by_epoch, key_gen);
                    let mut empty = [];
                    fence_aead
                        .open(rec_offset, &aad, &mut empty, &tag)
                        .map_err(|err| Error::Corrupt(format!("shared fast WAL fence: {err}")))?;
                }
                ended_by_fence = true;
                break;
            }
            if magic != SHARED_BATCH_MAGIC {
                return Err(Error::Corrupt("shared fast WAL bad record magic".into()));
            }
            let entry_count = cursor
                .u32()
                .ok_or_else(|| Error::Corrupt("shared fast WAL truncated entry count".into()))?
                as usize;
            if entry_count == 0 || entry_count > MAX_SHARED_BATCH_ENTRIES {
                return Err(Error::Corrupt(format!(
                    "shared fast WAL entry count {entry_count} out of bounds"
                )));
            }
            consumed = consumed
                .checked_add(8)
                .ok_or_else(|| Error::Corrupt("shared fast WAL batch offset overflow".into()))?;

            for _ in 0..entry_count {
                let entry_offset = consumed;
                let tenant = cursor
                    .u64()
                    .ok_or_else(|| Error::Corrupt("shared fast WAL truncated tenant".into()))?;
                let id = cursor
                    .u64()
                    .ok_or_else(|| Error::Corrupt("shared fast WAL truncated cell id".into()))?;
                let cell_epoch = cursor
                    .u64()
                    .ok_or_else(|| Error::Corrupt("shared fast WAL truncated cell epoch".into()))?;
                let key_gen = cursor
                    .u32()
                    .ok_or_else(|| Error::Corrupt("shared fast WAL truncated key_gen".into()))?;
                let salt = Salt(
                    cursor
                        .array::<32>()
                        .ok_or_else(|| Error::Corrupt("shared fast WAL truncated salt".into()))?,
                );
                let ct_len = cursor
                    .u32()
                    .ok_or_else(|| Error::Corrupt("shared fast WAL truncated ct_len".into()))?;
                if (ct_len as usize) > MAX_RECORD_PAYLOAD {
                    return Err(Error::Corrupt(format!(
                        "shared fast WAL entry too large: {ct_len}"
                    )));
                }
                let ciphertext = cursor
                    .take(ct_len as usize)
                    .ok_or_else(|| Error::Corrupt("shared fast WAL truncated ciphertext".into()))?;
                let tag = cursor
                    .array::<TAG_LEN>()
                    .ok_or_else(|| Error::Corrupt("shared fast WAL truncated tag".into()))?;

                let entry_cell = CellId { tenant, id };
                if entry_cell == target_cell && cell_epoch == target_cell_epoch {
                    let aead = derive_cell_entry_aead(
                        &header,
                        entry_cell,
                        cell_epoch,
                        key_gen,
                        &salt,
                        target_keys,
                    )?;
                    let aad = entry_aad(
                        &header,
                        entry_cell,
                        cell_epoch,
                        key_gen,
                        &salt,
                        entry_offset,
                        ct_len,
                    );
                    let mut plaintext = ciphertext.to_vec();
                    aead.open(entry_offset, &aad, &mut plaintext, &tag).map_err(|err| {
                        Error::Corrupt(format!("shared fast WAL entry auth: {err}"))
                    })?;
                    let decoded: Vec<FastWalCommit> = bincode::DefaultOptions::new()
                        .with_fixint_encoding()
                        .with_limit(MAX_RECORD_PAYLOAD as u64)
                        .reject_trailing_bytes()
                        .deserialize(&plaintext)
                        .map_err(|err| {
                            Error::Corrupt(format!("shared fast WAL decode commits: {err}"))
                        })?;
                    commits.extend(decoded);
                }

                // 8+8+8+4+32+4 = 64 fixed bytes before ciphertext, plus ct_len + TAG_LEN.
                let entry_total = 64u64
                    .checked_add(u64::from(ct_len))
                    .and_then(|n| n.checked_add(TAG_LEN as u64))
                    .ok_or_else(|| Error::Corrupt("shared fast WAL entry size overflow".into()))?;
                consumed = consumed.checked_add(entry_total).ok_or_else(|| {
                    Error::Corrupt("shared fast WAL segment offset overflow".into())
                })?;
            }
        }
        if cursor.take(1).is_some() {
            return Err(Error::Corrupt(
                "shared fast WAL trailing bytes after terminal record".into(),
            ));
        }
        Ok(DecodedSharedSegment { header, commits, ended_by_roll, ended_by_fence })
    }
}

struct RegisteredCell {
    cell: CellId,
    wal_epoch: u64,
    stream_epoch: u64,
    keys: Arc<Ring>,
    sink: Arc<FastWalSink>,
    large_uploader: Arc<dyn SharedLargeUploader>,
}

struct HubState {
    stream_epoch: u64,
    cur_seg: u64,
    next_reg_id: u64,
    cells: BTreeMap<u64, RegisteredCell>,
    stopped: bool,
}

/// Host-wide coordinator multiplexing commits from multiple fast-WAL cells into one sequential
/// appendable stream (`hosts/<host_incarnation>/wal/<stream_epoch>/<segment>`).
pub struct SharedFastWalHub {
    host_incarnation: u64,
    bucket_url: String,
    max_writer_appends: u32,
    max_segment_bytes: u64,
    wake_writer: Arc<tokio::sync::Notify>,
    state: Mutex<HubState>,
}

impl std::fmt::Debug for SharedFastWalHub {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SharedFastWalHub")
            .field("host_incarnation", &self.host_incarnation)
            .field("bucket_url", &self.bucket_url)
            .finish_non_exhaustive()
    }
}

/// RAII handle keeping a cell registered with [`SharedFastWalHub`]; dropping unregisters the cell
/// and wakes the hub driver.
pub struct SharedCellRegistration {
    hub: Arc<SharedFastWalHub>,
    reg_id: u64,
}

impl Drop for SharedCellRegistration {
    fn drop(&mut self) {
        self.hub.unregister_cell(self.reg_id);
    }
}

impl SharedFastWalHub {
    /// Creates a new host-shared fast WAL hub and its single background [`SharedFastWalDriver`].
    /// `host_incarnation` must be non-zero.
    pub fn new(
        host_incarnation: u64,
        bucket_url: String,
        fast_bucket: Arc<AnyBucket>,
        max_writer_appends: u32,
        max_segment_bytes: u64,
        clock: Clock,
    ) -> (Arc<Self>, SharedFastWalDriver) {
        assert!(host_incarnation != 0, "shared fast WAL host_incarnation must be non-zero");
        let wake_writer = Arc::new(tokio::sync::Notify::new());
        let hub = Arc::new(Self {
            host_incarnation,
            bucket_url,
            max_writer_appends: max_writer_appends.max(1),
            max_segment_bytes: max_segment_bytes.max(SHARED_HEADER_LEN as u64 + 4096),
            wake_writer: wake_writer.clone(),
            state: Mutex::new(HubState {
                stream_epoch: 1,
                cur_seg: 0,
                next_reg_id: 1,
                cells: BTreeMap::new(),
                stopped: false,
            }),
        });
        let driver = SharedFastWalDriver {
            hub: hub.clone(),
            fast_bucket,
            active_stream_epoch: 1,
            open: None,
            next_segment: 0,
            rolled: VecDeque::new(),
            reclaim_failures: 0,
            reclaim_wait: None,
            batcher: AdaptiveBatcher::new(),
            clock,
            rr_cursor: 0,
        };
        (hub, driver)
    }

    /// Returns this host's unique non-zero incarnation ID.
    pub fn host_incarnation(&self) -> u64 {
        self.host_incarnation
    }

    /// Returns the shared stream coordinates to record in a cell's cold `<C>head.fast_wal.active`
    /// before attaching the cell to this hub.
    pub fn current_stream(&self) -> SharedWal {
        let s = self.state.lock().unwrap();
        SharedWal {
            host_incarnation: self.host_incarnation,
            stream_epoch: s.stream_epoch,
            start_seg: s.cur_seg,
        }
    }

    /// Advances the hub past `fenced_stream_epoch` before same-host takeover/reopen fences that
    /// stream in `fence_and_recover`, so the reopened cell records a fresh unfenced `stream_epoch`
    /// in its cold head and never self-fences on its first append. Any surviving cells still
    /// attached to `<= fenced_stream_epoch` degrade safely to cold upload.
    pub fn advance_past_fenced(&self, fenced_stream_epoch: u64) {
        let affected: Vec<Arc<FastWalSink>> = {
            let mut s = self.state.lock().unwrap();
            if s.stream_epoch > fenced_stream_epoch {
                return;
            }
            let next_stream = fenced_stream_epoch.saturating_add(1);
            s.stream_epoch = next_stream;
            s.cur_seg = 0;
            s.cells
                .values()
                .filter(|r| r.stream_epoch <= fenced_stream_epoch)
                .map(|r| r.sink.clone())
                .collect()
        };
        for sink in affected {
            sink.set_degraded(true);
        }
        self.wake_writer.notify_one();
    }

    /// Returns the shared wakeup handle so each cell's [`FastWalSink`] wakes this hub directly
    /// whenever commits are staged or cold heads advance.
    pub fn wake_handle(&self) -> Arc<tokio::sync::Notify> {
        self.wake_writer.clone()
    }

    /// Registers an active cell on `stream_epoch` to multiplex its staged commits through this hub.
    pub fn register_cell(
        self: &Arc<Self>,
        cell: CellId,
        wal_epoch: u64,
        stream_epoch: u64,
        keys: Arc<Ring>,
        sink: Arc<FastWalSink>,
        large_uploader: Arc<dyn SharedLargeUploader>,
    ) -> SharedCellRegistration {
        let reg_id = {
            let mut s = self.state.lock().unwrap();
            let id = s.next_reg_id;
            s.next_reg_id = s.next_reg_id.wrapping_add(1);
            s.cells.insert(
                id,
                RegisteredCell { cell, wal_epoch, stream_epoch, keys, sink, large_uploader },
            );
            id
        };
        self.wake_writer.notify_one();
        SharedCellRegistration { hub: self.clone(), reg_id }
    }

    fn unregister_cell(&self, reg_id: u64) {
        let mut s = self.state.lock().unwrap();
        s.cells.remove(&reg_id);
        drop(s);
        self.wake_writer.notify_one();
    }

    /// Stops the background [`SharedFastWalDriver`] cleanly.
    pub fn stop(&self) {
        self.state.lock().unwrap().stopped = true;
        self.wake_writer.notify_one();
    }
}

struct OpenSharedSegment {
    stream_epoch: u64,
    segment: u64,
    offset: u64,
    appends: u32,
    /// Per-cell highest commit epoch appended into this shared segment, paired with its sink so
    /// rolled segments are reclaimed only after EVERY referenced cell's cold head catches up
    /// (`sharedReclaimAllCells`).
    cell_max_epochs: HashMap<CellId, (u64, Arc<FastWalSink>)>,
}

struct RolledSharedSegment {
    stream_epoch: u64,
    segment: u64,
    deps: Vec<(u64, Arc<FastWalSink>)>,
}

struct CellBatch {
    cell: CellId,
    wal_epoch: u64,
    keys: Arc<Ring>,
    sink: Arc<FastWalSink>,
    large_uploader: Arc<dyn SharedLargeUploader>,
    commits: Vec<StagedCommit>,
    _holdings: Vec<Holding>,
}

/// Single background writer task driving one host's [`SharedFastWalHub`].
pub struct SharedFastWalDriver {
    hub: Arc<SharedFastWalHub>,
    fast_bucket: Arc<AnyBucket>,
    active_stream_epoch: u64,
    open: Option<OpenSharedSegment>,
    next_segment: u64,
    rolled: VecDeque<RolledSharedSegment>,
    reclaim_failures: u32,
    reclaim_wait: Option<BoxFuture<'static, ()>>,
    batcher: AdaptiveBatcher,
    clock: Clock,
    rr_cursor: u64,
}

impl SharedFastWalDriver {
    /// Runs the shared fast WAL writer loop until [`SharedFastWalHub::stop`] is called.
    pub async fn run(mut self) {
        loop {
            self.reclaim_rolled().await;
            let (batches, stopped) = self.take_batch().await;
            if batches.is_empty() {
                if stopped {
                    break;
                }
                continue;
            }
            self.flush_batches(batches).await;
        }
        self.reclaim_rolled().await;
    }

    fn rolled_ready(&self) -> bool {
        self.rolled
            .front()
            .is_some_and(|seg| seg.deps.iter().all(|(max_ep, sink)| sink.head_acked() >= *max_ep))
    }

    fn reclaim_backing_off(&mut self) -> bool {
        let Some(wait) = self.reclaim_wait.as_mut() else { return false };
        if wait.as_mut().now_or_never().is_none() {
            return true;
        }
        self.reclaim_wait = None;
        false
    }

    fn has_reclaimable_rolled(&mut self) -> bool {
        self.rolled_ready() && !self.reclaim_backing_off()
    }

    async fn reclaim_rolled(&mut self) {
        while self.has_reclaimable_rolled() {
            let Some(front) = self.rolled.front() else { break };
            let key =
                layout::shared_wal(self.hub.host_incarnation, front.stream_epoch, front.segment);
            let tomb = wire::encode_shared_tombstone(SharedTombstone::Rolled {
                host_incarnation: self.hub.host_incarnation,
                segment: front.segment,
            });
            match bucket::overwrite(&*self.fast_bucket, &key, Bytes::from(tomb.to_vec())).await {
                Ok(_) => {
                    self.rolled.pop_front();
                    self.reclaim_failures = 0;
                }
                Err(err) => {
                    self.reclaim_failures = self.reclaim_failures.saturating_add(1);
                    let delay =
                        Duration::from_millis((50u64 << self.reclaim_failures.min(7)).min(5_000));
                    log::warn!(
                        "cladefs: reclaiming rolled shared fast WAL {key} failed ({err}); \
                         retrying after {delay:?}"
                    );
                    self.reclaim_wait = Some((self.clock)(delay));
                    break;
                }
            }
        }
    }

    fn sync_stream_epoch(&mut self) {
        let cur = self.hub.state.lock().unwrap().stream_epoch;
        if cur > self.active_stream_epoch {
            self.open = None;
            self.active_stream_epoch = cur;
            self.next_segment = 0;
        }
    }

    fn scan_ready_totals(&mut self) -> (usize, usize, usize, usize, bool) {
        self.sync_stream_epoch();
        let state = self.hub.state.lock().unwrap();
        let mut total_commits = 0usize;
        let mut total_bytes = 0usize;
        let mut ready_cells = 0usize;
        let mut active_cells = 0usize;
        for reg in state.cells.values() {
            if reg.stream_epoch != self.active_stream_epoch {
                continue;
            }
            active_cells = active_cells.saturating_add(1);
            let (c, b) = reg.sink.drain_covered_and_count();
            if c > 0 {
                ready_cells = ready_cells.saturating_add(1);
            }
            total_commits = total_commits.saturating_add(c);
            total_bytes = total_bytes.saturating_add(b);
        }
        (total_commits, total_bytes, ready_cells, active_cells, state.stopped)
    }

    async fn take_batch(&mut self) -> (Vec<CellBatch>, bool) {
        loop {
            let hub = self.hub.clone();
            let notified = hub.wake_writer.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let (count, bytes, ready_cells, active_cells, stopped) = self.scan_ready_totals();
            if count == 0 {
                if stopped {
                    return (Vec::new(), true);
                }
                if self.has_reclaimable_rolled() {
                    return (Vec::new(), false);
                }
                if self.rolled_ready()
                    && let Some(wait) = self.reclaim_wait.as_mut()
                {
                    if let Either::Right(_) = futures::future::select(notified, wait.as_mut()).await
                    {
                        self.reclaim_wait = None;
                    }
                    continue;
                }
                notified.await;
                continue;
            }
            self.batcher.note_queued(count);
            let all_cells_ready = active_cells >= 2 && ready_cells >= active_cells;
            let linger = if stopped || all_cells_ready {
                Duration::ZERO
            } else {
                self.batcher.linger(count, bytes)
            };
            if !linger.is_zero() {
                let mut sleep = (self.clock)(linger);
                loop {
                    let wake = hub.wake_writer.notified();
                    tokio::pin!(wake);
                    wake.as_mut().enable();
                    let (cur_c, cur_b, cur_ready, cur_active, cur_stopped) =
                        self.scan_ready_totals();
                    if cur_stopped
                        || cur_c >= MAX_BATCH_COMMITS
                        || cur_b >= MAX_BATCH_BYTES
                        || (cur_active >= 2 && cur_ready >= cur_active)
                    {
                        break;
                    }
                    match futures::future::select(wake, sleep.as_mut()).await {
                        Either::Left(_) => continue,
                        Either::Right(_) => break,
                    }
                }
            }

            // Pop commits fairly across all ready cells attached to `active_stream_epoch`.
            let snapshot: Vec<(
                u64,
                CellId,
                u64,
                Arc<Ring>,
                Arc<FastWalSink>,
                Arc<dyn SharedLargeUploader>,
            )> = {
                let s = self.hub.state.lock().unwrap();
                let mut list: Vec<_> = s
                    .cells
                    .iter()
                    .filter(|(_, reg)| reg.stream_epoch == self.active_stream_epoch)
                    .map(|(&id, reg)| {
                        (
                            id,
                            reg.cell,
                            reg.wal_epoch,
                            reg.keys.clone(),
                            reg.sink.clone(),
                            reg.large_uploader.clone(),
                        )
                    })
                    .collect();
                if !list.is_empty() {
                    let pos = list.partition_point(|(id, ..)| *id <= self.rr_cursor);
                    let mid = pos % list.len();
                    list.rotate_left(mid);
                }
                list
            };

            let mut out = Vec::new();
            let mut batch_commits = 0usize;
            let mut batch_bytes = 0usize;
            let mut last_id = self.rr_cursor;
            for (reg_id, cell, wal_epoch, keys, sink, large_uploader) in snapshot {
                if batch_commits >= MAX_BATCH_COMMITS
                    || (batch_commits > 0 && batch_bytes >= MAX_BATCH_BYTES)
                {
                    break;
                }
                let rem_commits = MAX_BATCH_COMMITS.saturating_sub(batch_commits);
                let rem_bytes = if batch_commits == 0 {
                    usize::MAX
                } else {
                    MAX_BATCH_BYTES.saturating_sub(batch_bytes)
                };
                let (popped, used_bytes) = sink.pop_up_to(rem_commits, rem_bytes);
                if popped.is_empty() {
                    continue;
                }
                batch_commits = batch_commits.saturating_add(popped.len());
                batch_bytes = batch_bytes.saturating_add(used_bytes);
                last_id = reg_id;
                let (commits, holdings): (Vec<_>, Vec<_>) = popped.into_iter().unzip();
                out.push(CellBatch {
                    cell,
                    wal_epoch,
                    keys,
                    sink,
                    large_uploader,
                    commits,
                    _holdings: holdings,
                });
            }
            self.rr_cursor = last_id;
            let stopped_now = self.hub.state.lock().unwrap().stopped;
            return (out, stopped_now);
        }
    }

    async fn flush_batches(&mut self, mut batches: Vec<CellBatch>) {
        // Drop any commits already covered by cold heads.
        batches.retain_mut(|cb| {
            let acked = cb.sink.head_acked();
            cb.commits.retain(|c| c.epoch > acked);
            !cb.commits.is_empty()
        });
        if batches.is_empty() {
            return;
        }

        // Step 1 (`largeBeforeWal`): upload each cell's large extents to its cold regional bucket
        // concurrently before appending the shared WAL batch.
        if rules().wal_after_large {
            let mut failed_cells = Vec::new();
            for (idx, cb) in batches.iter_mut().enumerate() {
                let mut uploads = Vec::new();
                for commit in &mut cb.commits {
                    for large in &mut commit.large_extents {
                        let key = cb.large_uploader.paths().extent(
                            cb.cell,
                            cb.wal_epoch,
                            large.bucket_segment,
                            ExtentId::new(cb.cell.id, large.sequence),
                        );
                        let data =
                            std::mem::replace(&mut large.data, StagedLargeData::Bytes(Vec::new()));
                        uploads.push((key, large.bucket_segment, data.into_body()));
                    }
                }
                if !uploads.is_empty()
                    && let Err(err) = cb.large_uploader.upload_large(uploads).await
                {
                    log::warn!(
                        "cladefs: shared fast WAL large extent upload failed for {}: {err}; \
                         degrading cell to cold upload",
                        cb.cell
                    );
                    cb.sink.set_degraded(true);
                    failed_cells.push(idx);
                }
            }
            for idx in failed_cells.into_iter().rev() {
                batches.remove(idx);
            }
            batches.retain_mut(|cb| {
                let acked = cb.sink.head_acked();
                cb.commits.retain(|c| c.epoch > acked);
                !cb.commits.is_empty()
            });
            if batches.is_empty() {
                return;
            }
        }

        let total_commits: usize = batches.iter().map(|cb| cb.commits.len()).sum();
        let mut encoded_cells: Vec<(
            CellId,
            u64,
            Arc<Ring>,
            Arc<FastWalSink>,
            u64,
            Vec<FastWalCommit>,
        )> = Vec::with_capacity(batches.len());
        let mut approx_bytes = 64usize;
        for cb in batches {
            let last_ep = cb.commits.last().map_or(0, |c| c.epoch);
            let wire_commits: Vec<FastWalCommit> =
                cb.commits.into_iter().map(StagedCommit::into_wire_commit).collect();
            let sz = bincode::serialized_size(&wire_commits).unwrap_or(u64::MAX);
            if sz > MAX_RECORD_PAYLOAD as u64 {
                log::warn!(
                    "cladefs: shared fast WAL batch for {} ({sz} bytes) exceeds limit; \
                     degrading to cold upload",
                    cb.cell
                );
                cb.sink.set_degraded(true);
                continue;
            }
            approx_bytes = approx_bytes.saturating_add(sz as usize).saturating_add(128);
            encoded_cells.push((cb.cell, cb.wal_epoch, cb.keys, cb.sink, last_ep, wire_commits));
        }
        if encoded_cells.is_empty() {
            return;
        }

        if self.hub.state.lock().unwrap().stream_epoch > self.active_stream_epoch {
            // Same-host reopen already rotated past this stream while our batch was being staged;
            // surviving cells on `self.active_stream_epoch` were already marked degraded.
            self.sync_stream_epoch();
            return;
        }

        // Step 2: proactive segment rollover (`rollBeforeLimit`, `rollBeforeNext`).
        if let Some(open) = &self.open {
            let hit_parts =
                rules().wal_rolls_before_limit && open.appends >= self.hub.max_writer_appends;
            let hit_bytes = open.offset > 0
                && open.offset.saturating_add(approx_bytes as u64) > self.hub.max_segment_bytes;
            if hit_parts || hit_bytes {
                if !self.roll_current_segment().await {
                    // Stream was fenced while rolling; cells on this stream were degraded.
                    return;
                }
            }
        }

        if self.open.is_none() {
            let seg = self.next_segment;
            self.next_segment = self.next_segment.saturating_add(1);
            {
                let mut s = self.hub.state.lock().unwrap();
                if s.stream_epoch == self.active_stream_epoch {
                    s.cur_seg = seg;
                }
            }
            self.open = Some(OpenSharedSegment {
                stream_epoch: self.active_stream_epoch,
                segment: seg,
                offset: 0,
                appends: 0,
                cell_max_epochs: HashMap::new(),
            });
        }

        let open = self.open.as_ref().expect("open shared segment");
        let header = SharedWalHeader {
            host_incarnation: self.hub.host_incarnation,
            stream_epoch: open.stream_epoch,
            segment: open.segment,
        };
        let start_offset = open.offset;
        let salts: Vec<extent_keys::Salt> =
            (0..encoded_cells.len()).map(|_| extent_keys::Salt::random()).collect();
        let inputs: Vec<wire::SharedBatchInput<'_>> = encoded_cells
            .iter()
            .zip(&salts)
            .map(|((cell, wal_epoch, keys, _, _, commits), salt)| wire::SharedBatchInput {
                cell: *cell,
                cell_epoch: *wal_epoch,
                keys,
                salt: *salt,
                commits,
            })
            .collect();
        let payload = match wire::encode_shared_batch(&header, start_offset, &inputs) {
            Ok(bytes) => Bytes::from(bytes),
            Err(err) => {
                log::error!("cladefs: encoding shared fast WAL batch failed: {err}");
                for (_, _, _, sink, _, _) in &encoded_cells {
                    sink.set_degraded(true);
                }
                return;
            }
        };
        let payload_len = payload.len() as u64;
        let key = layout::shared_wal(header.host_incarnation, header.stream_epoch, header.segment);

        let started = Instant::now();
        let mut transient_failures = 0u32;
        loop {
            match bucket::append(&*self.fast_bucket, &key, start_offset, payload.clone()).await {
                Ok(Appended::Appended(_)) => {
                    let rtt = started.elapsed();
                    let open = self.open.as_mut().expect("open shared segment");
                    open.offset = open.offset.saturating_add(payload_len);
                    open.appends = open.appends.saturating_add(1);
                    for (cell, _, _, sink, last_ep, _) in &encoded_cells {
                        open.cell_max_epochs
                            .entry(*cell)
                            .and_modify(|(ep, _)| *ep = (*ep).max(*last_ep))
                            .or_insert((*last_ep, sink.clone()));
                        sink.set_degraded(false);
                        sink.mark_durable(*last_ep);
                    }
                    self.batcher.observe(total_commits, rtt);
                    return;
                }
                Ok(Appended::Precondition) => {
                    // Shared segment was fenced by a taker recovering some cell on this host.
                    // Degrade all cells attached to this stream_epoch so each swaps its cold head
                    // safely (taken-over cells fail CAS and halt; surviving cells lose zero
                    // commits) and advance the hub to `stream_epoch + 1` for future activations.
                    log::warn!(
                        "cladefs: shared fast WAL {key} fenced at offset {start_offset}; \
                         rotating host stream epoch"
                    );
                    self.handle_stream_fenced();
                    return;
                }
                Err(err) => {
                    for (_, _, _, sink, _, _) in &encoded_cells {
                        sink.set_degraded(true);
                    }
                    let all_covered = encoded_cells
                        .iter()
                        .all(|(_, _, _, sink, last_ep, _)| sink.head_acked() >= *last_ep);
                    if all_covered || self.hub.state.lock().unwrap().stopped {
                        return;
                    }
                    transient_failures = transient_failures.saturating_add(1);
                    let delay =
                        Duration::from_millis((50u64 << transient_failures.min(7)).min(5_000));
                    log::warn!(
                        "cladefs: shared fast WAL append {key} failed ({err}); retrying after {delay:?}"
                    );
                    (self.clock)(delay).await;
                }
            }
        }
    }

    async fn roll_current_segment(&mut self) -> bool {
        let Some(open) = self.open.as_ref() else { return true };
        let header = SharedWalHeader {
            host_incarnation: self.hub.host_incarnation,
            stream_epoch: open.stream_epoch,
            segment: open.segment,
        };
        let offset = open.offset;
        let key = layout::shared_wal(header.host_incarnation, header.stream_epoch, header.segment);
        let rolled_bytes = match wire::encode_shared_rolled(&header) {
            Ok(b) => Bytes::from(b),
            Err(err) => {
                log::error!("cladefs: encoding shared fast WAL roll failed: {err}");
                self.handle_stream_fenced();
                return false;
            }
        };
        if rules().wal_rolls_before_next {
            let mut failures = 0u32;
            loop {
                match bucket::append(&*self.fast_bucket, &key, offset, rolled_bytes.clone()).await {
                    Ok(Appended::Appended(_)) => break,
                    Ok(Appended::Precondition) => {
                        self.handle_stream_fenced();
                        return false;
                    }
                    Err(err) => {
                        failures = failures.saturating_add(1);
                        let delay = Duration::from_millis((50u64 << failures.min(7)).min(5_000));
                        log::warn!(
                            "cladefs: shared fast WAL roll {key} failed ({err}); retrying after {delay:?}"
                        );
                        if self.hub.state.lock().unwrap().stopped {
                            return false;
                        }
                        (self.clock)(delay).await;
                    }
                }
            }
        }
        let closed = self.open.take().expect("open segment checked above");
        let deps: Vec<(u64, Arc<FastWalSink>)> = closed.cell_max_epochs.into_values().collect();
        self.rolled.push_back(RolledSharedSegment {
            stream_epoch: closed.stream_epoch,
            segment: closed.segment,
            deps,
        });
        true
    }

    fn handle_stream_fenced(&mut self) {
        let old_stream = self.active_stream_epoch;
        let next_stream = old_stream.saturating_add(1);
        let (target_stream, affected): (u64, Vec<Arc<FastWalSink>>) = {
            let mut s = self.hub.state.lock().unwrap();
            let target = s.stream_epoch.max(next_stream);
            if target > s.stream_epoch {
                s.stream_epoch = target;
                s.cur_seg = 0;
            }
            let affected = s
                .cells
                .values()
                .filter(|r| r.stream_epoch <= old_stream)
                .map(|r| r.sink.clone())
                .collect();
            (target, affected)
        };
        for sink in affected {
            sink.set_degraded(true);
        }
        self.open = None;
        self.active_stream_epoch = target_stream;
        self.next_segment = 0;
    }
}

/// Helper invoked from `FastWalSink` to drop covered commits and inspect queue depth.
impl FastWalSink {
    pub(crate) fn drain_covered_and_count(&self) -> (usize, usize) {
        let acked = self.head_acked.load(Ordering::Acquire);
        let mut state = self.state.lock().unwrap();
        while state.queue.front().is_some_and(|(c, _)| c.epoch <= acked) {
            if let Some((dropped, _slot)) = state.queue.pop_front() {
                state.queued_bytes =
                    state.queued_bytes.saturating_sub(dropped.estimated_wal_bytes());
            }
        }
        (state.queue.len(), state.queued_bytes)
    }

    pub(crate) fn pop_up_to(
        &self,
        max_commits: usize,
        max_bytes: usize,
    ) -> (Vec<(StagedCommit, Holding)>, usize) {
        let acked = self.head_acked.load(Ordering::Acquire);
        let mut state = self.state.lock().unwrap();
        while state.queue.front().is_some_and(|(c, _)| c.epoch <= acked) {
            if let Some((dropped, _slot)) = state.queue.pop_front() {
                state.queued_bytes =
                    state.queued_bytes.saturating_sub(dropped.estimated_wal_bytes());
            }
        }
        let mut out = Vec::new();
        let mut bytes = 0usize;
        while out.len() < max_commits
            && let Some((front, _)) = state.queue.front()
        {
            let est = front.estimated_wal_bytes();
            if !out.is_empty() && bytes.saturating_add(est) > max_bytes {
                break;
            }
            let item = state.queue.pop_front().unwrap();
            state.queued_bytes = state.queued_bytes.saturating_sub(est);
            bytes = bytes.saturating_add(est);
            out.push(item);
        }
        (out, bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fast_wal::{
        FastWalCommit, FastWalConfig, FastWalOpener, FastWalWriter, fence_and_recover,
    };
    use bucket_cell::layout::{ActiveWal, FastWal, Fsync};
    use bucket_cell::lifecycle;
    use bucket_cell::object_bucket::ObjectBucket;
    use event_listener::Event;
    use extent_keys::Salt;
    use object_store::memory::InMemory;

    fn mem_bucket() -> Arc<ObjectBucket> {
        Arc::new(ObjectBucket::new(Arc::new(InMemory::new()), ""))
    }

    fn test_clock() -> Clock {
        Arc::new(|d| Box::pin(tokio::time::sleep(d)))
    }

    struct UnusedOpener;
    impl FastWalOpener for UnusedOpener {
        fn open(&self, url: &str) -> BoxFuture<'static, Result<Arc<AnyBucket>, String>> {
            let msg = format!("unexpected cross-bucket open for {url}");
            async move { Err(msg) }.boxed()
        }
    }

    fn make_commit(cell: CellId, wal_epoch: u64, seq: u64, payload: &[u8]) -> StagedCommit {
        StagedCommit {
            epoch: seq,
            tag: layout::tag(wal_epoch, seq),
            inline_extents: vec![(ExtentId::new(cell.id, seq), payload.to_vec())],
            large_extents: Vec::new(),
            frees: Vec::new(),
            root: Some(format!("root-{}-{}", cell.id, seq).into_bytes()),
            capacity: None,
            next_sequence: seq + 1,
            versions: Vec::new(),
        }
    }

    async fn wait_durable(sink: &FastWalSink, changed: &Event, target: u64) {
        loop {
            let listener = changed.listen();
            if sink.durable() >= target {
                return;
            }
            assert!(sink.failed().is_none(), "fast WAL sink failed: {:?}", sink.failed());
            listener.await;
        }
    }

    #[test]
    fn shared_fast_wal_multiplexes_cells_and_recovers_independently_on_crash() {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(async {
            let cold = mem_bucket();
            let fast_raw = mem_bucket();
            let fast = Arc::new(AnyBucket::new(fast_raw.clone()));
            let host_incarnation = 0x77u64;

            let (hub, driver) = SharedFastWalHub::new(
                host_incarnation,
                "memory:///fast".into(),
                fast.clone(),
                64,
                32 << 20,
                test_clock(),
            );
            let driver_task = tokio::spawn(driver.run());

            let cells: Vec<CellId> =
                (1u64..=4).map(|i| CellId { tenant: i * 10, id: (1 << 48) | i }).collect();
            let mut active_wals = Vec::new();
            let mut writers = Vec::new();
            let mut sinks = Vec::new();
            let mut events = Vec::new();
            let mut regs = Vec::new();

            for &cell in &cells {
                lifecycle::create(&*cold, cell, 1).await.unwrap();
                let w = Arc::new(Writer::open(cold.clone(), cell, 10, 1).await.unwrap());
                let shared_coords = hub.current_stream();
                let active = ActiveWal {
                    epoch: w.epoch(),
                    bucket: "memory:///fast".into(),
                    shared: Some(shared_coords),
                };
                w.activate_fast_wal(Some(FastWal {
                    fsync: Fsync::FastWal,
                    active: Some(active.clone()),
                }))
                .await
                .unwrap();
                let changed = Arc::new(Event::new());
                let sink = FastWalSink::new_with_wake(
                    "memory:///fast".into(),
                    0,
                    changed.clone(),
                    Arc::new(|| {}),
                    None,
                    hub.wake_handle(),
                );
                let reg = hub.register_cell(
                    cell,
                    w.epoch(),
                    shared_coords.stream_epoch,
                    w.keys().clone(),
                    sink.clone(),
                    Arc::new(WriterLargeUploader(w.clone())),
                );
                active_wals.push(active);
                writers.push(w);
                sinks.push(sink);
                events.push(changed);
                regs.push(reg);
            }

            // Stage commits across all 4 cells concurrently before waiting, exercising multi-cell
            // multiplexing into one shared append.
            for (idx, &cell) in cells.iter().enumerate() {
                for seq in 1u64..=3 {
                    let payload = format!("cell-{idx}-commit-{seq}");
                    sinks[idx].push(
                        vec![make_commit(cell, writers[idx].epoch(), seq, payload.as_bytes())],
                        seq,
                    );
                }
            }
            for idx in 0..cells.len() {
                wait_durable(&sinks[idx], &events[idx], 3).await;
            }

            // Simulate host crash: stop hub without cold-uploading any cell!
            drop(regs);
            hub.stop();
            driver_task.await.unwrap();

            // Verify shared objects live under `hosts/<incarnation>/wal/...`.
            let listed = bucket::list(&*fast_raw, &layout::shared_wal_prefix(host_incarnation, 1))
                .await
                .unwrap();
            assert!(!listed.is_empty(), "expected shared WAL objects under hosts/ prefix");

            // Independently take over and recover each cell using ONLY its own DEK.
            for (idx, &cell) in cells.iter().enumerate() {
                let w2 = Arc::new(Writer::open(cold.clone(), cell, 20, 2).await.unwrap());
                let target = Some(FastWal {
                    fsync: Fsync::FastWal,
                    active: Some(ActiveWal {
                        epoch: w2.epoch(),
                        bucket: "memory:///fast".into(),
                        shared: None,
                    }),
                });
                let recovered =
                    fence_and_recover(&w2, &cold, &fast, &active_wals[idx], target).await.unwrap();
                assert_eq!(recovered, 3, "cell {idx} must recover all 3 commits");
                let state = w2.state();
                assert_eq!(
                    state.root.as_deref(),
                    Some(format!("root-{}-3", cell.id).as_bytes()),
                    "cell {idx} recovered root mismatch"
                );
                assert!(state.next_sequence >= 4);
            }
        });
    }

    #[test]
    fn shared_fast_wal_rolled_segment_reclaimed_only_after_all_cells_ack() {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(async {
            let cold = mem_bucket();
            let fast_raw = mem_bucket();
            let fast = Arc::new(AnyBucket::new(fast_raw.clone()));
            let host_incarnation = 0x88u64;

            // Roll after 1 append so segment 0 holds both cells' batch 1 and segment 1 holds batch 2.
            let (hub, driver) = SharedFastWalHub::new(
                host_incarnation,
                "memory:///fast".into(),
                fast.clone(),
                1,
                32 << 20,
                test_clock(),
            );
            let driver_task = tokio::spawn(driver.run());

            let c1 = CellId { tenant: 1, id: (1 << 48) | 10 };
            let c2 = CellId { tenant: 2, id: (1 << 48) | 20 };
            lifecycle::create(&*cold, c1, 1).await.unwrap();
            lifecycle::create(&*cold, c2, 1).await.unwrap();
            let w1 = Arc::new(Writer::open(cold.clone(), c1, 10, 1).await.unwrap());
            let w2 = Arc::new(Writer::open(cold.clone(), c2, 10, 1).await.unwrap());
            let coords = hub.current_stream();
            let active1 = ActiveWal {
                epoch: w1.epoch(),
                bucket: "memory:///fast".into(),
                shared: Some(coords),
            };
            let active2 = ActiveWal {
                epoch: w2.epoch(),
                bucket: "memory:///fast".into(),
                shared: Some(coords),
            };
            w1.activate_fast_wal(Some(FastWal { fsync: Fsync::FastWal, active: Some(active1) }))
                .await
                .unwrap();
            w2.activate_fast_wal(Some(FastWal {
                fsync: Fsync::FastWal,
                active: Some(active2.clone()),
            }))
            .await
            .unwrap();

            let ev1 = Arc::new(Event::new());
            let ev2 = Arc::new(Event::new());
            let s1 = FastWalSink::new_with_wake(
                "memory:///fast".into(),
                0,
                ev1.clone(),
                Arc::new(|| {}),
                None,
                hub.wake_handle(),
            );
            let s2 = FastWalSink::new_with_wake(
                "memory:///fast".into(),
                0,
                ev2.clone(),
                Arc::new(|| {}),
                None,
                hub.wake_handle(),
            );
            let _r1 = hub.register_cell(
                c1,
                w1.epoch(),
                coords.stream_epoch,
                w1.keys().clone(),
                s1.clone(),
                Arc::new(WriterLargeUploader(w1.clone())),
            );
            let _r2 = hub.register_cell(
                c2,
                w2.epoch(),
                coords.stream_epoch,
                w2.keys().clone(),
                s2.clone(),
                Arc::new(WriterLargeUploader(w2.clone())),
            );

            // Batch 1 lands both c1 and c2 in seg 0.
            s1.push(vec![make_commit(c1, w1.epoch(), 1, b"c1-1")], 1);
            s2.push(vec![make_commit(c2, w2.epoch(), 1, b"c2-1")], 1);
            wait_durable(&s1, &ev1, 1).await;
            wait_durable(&s2, &ev2, 1).await;

            // Batch 2 forces seg 0 to roll (`CFWS`) and opens seg 1.
            s2.push(vec![make_commit(c2, w2.epoch(), 2, b"c2-2")], 2);
            wait_durable(&s2, &ev2, 2).await;

            let seg0_key = layout::shared_wal(host_incarnation, 1, 0);
            let before_ack = bucket::get(&*fast_raw, &seg0_key).await.unwrap().unwrap();
            assert!(before_ack.bytes.len() > SHARED_TOMBSTONE_LEN);

            // Acknowledge ONLY c1's cold head: seg 0 MUST NOT be reclaimed yet (`sharedReclaimAllCells`).
            s1.head_acknowledged(1);
            tokio::time::sleep(Duration::from_millis(20)).await;
            let after_c1_only = bucket::get(&*fast_raw, &seg0_key).await.unwrap().unwrap();
            assert!(
                after_c1_only.bytes.len() > SHARED_TOMBSTONE_LEN,
                "rolled shared segment must not be reclaimed while c2 is still unacked"
            );

            // Acknowledge c2's cold head through epoch 1: seg 0 MUST now become a 24-byte `CFTT` tombstone!
            s2.head_acknowledged(1);
            let mut reclaimed = false;
            for _ in 0..50 {
                let obj = bucket::get(&*fast_raw, &seg0_key).await.unwrap().unwrap();
                if obj.bytes.len() == SHARED_TOMBSTONE_LEN {
                    let tomb =
                        wire::decode_shared_tombstone(&obj.bytes, host_incarnation, 0).unwrap();
                    assert_eq!(tomb, SharedTombstone::Rolled { host_incarnation, segment: 0 });
                    reclaimed = true;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            assert!(reclaimed, "rolled shared segment must be reclaimed once all cells ack");

            drop(_r1);
            drop(_r2);
            hub.stop();
            driver_task.await.unwrap();

            // Takeover of c2 starting from seg 0 must walk past `CFTT` and recover commit 2 from seg 1!
            let w2_next = Arc::new(Writer::open(cold.clone(), c2, 20, 2).await.unwrap());
            let recovered =
                fence_and_recover(&w2_next, &cold, &fast, &active2, None).await.unwrap();
            assert!(recovered >= 1);
            assert_eq!(
                w2_next.state().root.as_deref(),
                Some(format!("root-{}-2", c2.id).as_bytes())
            );
        });
    }

    #[test]
    fn shared_fast_wal_rejects_corrupt_and_hostile_wire_inputs() {
        let cell = CellId { tenant: 7, id: (1 << 48) | 9 };
        let ring = bucket_cell::testing::ring([cell]);
        let hdr = SharedWalHeader { host_incarnation: 42, stream_epoch: 3, segment: 1 };
        let commit = FastWalCommit {
            epoch: 1,
            tag: layout::tag(2, 1),
            inline_extents: vec![(ExtentId::new(cell.id, 1), b"data".to_vec())],
            large_refs: Vec::new(),
            frees: Vec::new(),
            root: Some(b"r".to_vec()),
            capacity: None,
            next_sequence: 2,
            versions: Vec::new(),
        };

        // Valid header & batch.
        let raw_hdr = wire::encode_shared_header(&hdr);
        assert_eq!(wire::decode_shared_header(&raw_hdr, 42, 3, 1).unwrap(), hdr);

        // Bad magic, bad version, non-zero flags, mismatched host/stream/seg.
        let mut bad = raw_hdr;
        bad[0] ^= 0xff;
        assert!(wire::decode_shared_header(&bad, 42, 3, 1).is_err());

        let mut bad_ver = raw_hdr;
        bad_ver[8..12].copy_from_slice(&1u32.to_le_bytes());
        assert!(wire::decode_shared_header(&bad_ver, 42, 3, 1).is_err());

        let mut bad_flags = raw_hdr;
        bad_flags[36..40].copy_from_slice(&1u32.to_le_bytes());
        assert!(wire::decode_shared_header(&bad_flags, 42, 3, 1).is_err());

        assert!(wire::decode_shared_header(&raw_hdr, 99, 3, 1).is_err());
        assert!(wire::decode_shared_header(&raw_hdr, 42, 4, 1).is_err());
        assert!(wire::decode_shared_header(&raw_hdr, 42, 3, 2).is_err());

        // Tampered ciphertext byte must fail AEAD auth.
        let mut seg = wire::encode_shared_batch(
            &hdr,
            0,
            &[wire::SharedBatchInput {
                cell,
                cell_epoch: 2,
                keys: &ring,
                salt: Salt([0x33; 32]),
                commits: &[commit],
            }],
        )
        .unwrap();
        let last = seg.len() - 1;
        seg[last] ^= 0x01;
        assert!(wire::decode_shared_segment(&seg, 42, 3, 1, cell, 2, &ring).is_err());
        seg[last] ^= 0x01;

        // Trailing byte after `CFWS` rolled marker must be rejected.
        let rolled = wire::encode_shared_rolled(&hdr).unwrap();
        seg.extend_from_slice(&rolled);
        assert!(wire::decode_shared_segment(&seg, 42, 3, 1, cell, 2, &ring).unwrap().ended_by_roll);
        seg.push(0x00);
        assert!(wire::decode_shared_segment(&seg, 42, 3, 1, cell, 2, &ring).is_err());

        // Tombstone validation.
        let t_empty = wire::encode_shared_tombstone(SharedTombstone::EmptyFence {
            host_incarnation: 42,
            by_epoch: 5,
        });
        assert!(wire::decode_shared_tombstone(&t_empty, 42, 1).is_ok());
        assert!(wire::decode_shared_tombstone(&t_empty, 99, 1).is_err());
        let t_rolled = wire::encode_shared_tombstone(SharedTombstone::Rolled {
            host_incarnation: 42,
            segment: 1,
        });
        assert!(wire::decode_shared_tombstone(&t_rolled, 42, 1).is_ok());
        assert!(wire::decode_shared_tombstone(&t_rolled, 42, 2).is_err());
    }

    #[test]
    fn shared_fast_wal_mixed_version_storage_v4_stays_per_cell() {
        use crate::{Description, LocalCell, MemDir, upload};
        use bucket_cell::fetch::{Budget, Limits};

        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let host = upload::Runtime {
                handle: tokio::runtime::Handle::current(),
                uploads: Budget::new(Limits::UNBOUNDED),
                keys: bucket_cell::keys::testing::host(),
            };
            for (storage, expect_shared) in [(4u32, false), (5u32, true)] {
                let ratchet = Arc::new(
                    formats::Ratchet::from_gates(formats::Gates {
                        storage,
                        removed_fxfs: formats::gates::CURRENT_REMOVED_FXFS,
                    })
                    .unwrap(),
                );
                let cold = Arc::new(
                    ObjectBucket::new(Arc::new(InMemory::new()), "cold")
                        .with_ratchet(ratchet)
                        .unrouted(),
                );
                let fast = Arc::new(AnyBucket::new(mem_bucket()));
                let (hub, driver) = SharedFastWalHub::new(
                    0x55,
                    "memory:///fast".into(),
                    fast.clone(),
                    64,
                    32 << 20,
                    test_clock(),
                );
                let drv = tokio::spawn(driver.run());
                let cfg = FastWalConfig::new(
                    "memory:///fast".into(),
                    fast.clone(),
                    Arc::new(UnusedOpener),
                )
                .with_shared(hub.clone());

                let cell = layout::test_cell(50 + storage as u64);
                lifecycle::create(&*cold, cell, 1).await.unwrap();
                let desc = Description { block_size: 4096, capacity: 1 << 30, cell };
                let dir = MemDir::new();
                LocalCell::make(
                    &dir,
                    desc,
                    Some("memory:///cold"),
                    Some(bucket_cell::cell::Kind::Disk),
                )
                .unwrap();
                let opts = upload::Options {
                    interval: Duration::MAX,
                    upload_closed: false,
                    token: 1,
                    fast_wal: Some(Some(Fsync::FastWal)),
                    fast_wal_config: Some(cfg),
                    ..upload::Options::default()
                };
                let (_open_cell, up) = upload::open(
                    LocalCell::recover_unmade(dir).unwrap(),
                    crate::Options::default(),
                    cold.clone(),
                    (10, opts),
                    &host,
                )
                .await
                .unwrap();
                let head = bucket_cell::head::get(&*cold, cell).await.unwrap().unwrap();
                let active = head.fast_wal.unwrap().active.unwrap();
                assert_eq!(
                    active.shared.is_some(),
                    expect_shared,
                    "storage={storage} expected shared={expect_shared}"
                );
                assert_eq!(
                    head.format,
                    layout::format_for_storage(storage),
                    "storage={storage} wrote wrong head format"
                );
                up.stop().await;
                hub.stop();
                drv.await.unwrap();
            }
        });
    }

    #[test]
    fn shared_fast_wal_reopen_same_host_advances_stream_without_self_fencing() {
        use crate::{Description, LocalCell, MemDir, upload};
        use bucket_cell::fetch::{Budget, Limits};

        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let cold = Arc::new(ObjectBucket::new(Arc::new(InMemory::new()), "cold").unrouted());
            let fast = Arc::new(AnyBucket::new(mem_bucket()));
            let (hub, driver) = SharedFastWalHub::new(
                0x55AA,
                "memory:///fast".to_owned(),
                fast.clone(),
                64,
                1 << 20,
                test_clock(),
            );
            let drv = tokio::spawn(driver.run());

            let cell = layout::test_cell(0x42);
            lifecycle::create(&*cold, cell, 1).await.unwrap();
            let cfg = FastWalConfig::new(
                "memory:///fast".to_owned(),
                fast.clone(),
                Arc::new(UnusedOpener),
            )
            .with_shared(hub.clone());
            let host = upload::Runtime {
                handle: tokio::runtime::Handle::current(),
                uploads: Budget::new(Limits::UNBOUNDED),
                keys: bucket_cell::keys::testing::host(),
            };
            let desc = Description { block_size: 4096, capacity: 1 << 30, cell };

            // 1. First open (e.g. `create_cell`) records `stream_epoch = 1` on `head`, then closes
            //    without appending to the shared WAL.
            let dir1 = MemDir::new();
            LocalCell::make(
                &dir1,
                desc,
                Some("memory:///cold"),
                Some(bucket_cell::cell::Kind::Disk),
            )
            .unwrap();
            let opts1 = upload::Options {
                interval: Duration::MAX,
                upload_closed: false,
                token: 1,
                fast_wal: Some(Some(Fsync::FastWal)),
                fast_wal_config: Some(cfg.clone()),
                ..upload::Options::default()
            };
            let (c1, up1) = upload::open(
                LocalCell::recover_unmade(dir1).unwrap(),
                crate::Options::default(),
                cold.clone(),
                (10, opts1),
                &host,
            )
            .await
            .unwrap();
            c1.made().unwrap();
            drop(c1);
            up1.close().await;

            // 2. Reopen on the SAME host/hub (e.g. VM `embed_at`): `fence_and_recover` fences
            //    stream 1, so the hub must advance to stream 2 BEFORE registering the cell.
            let dir2 = MemDir::new();
            LocalCell::make(
                &dir2,
                desc,
                Some("memory:///cold"),
                Some(bucket_cell::cell::Kind::Disk),
            )
            .unwrap();
            let opts2 = upload::Options {
                interval: Duration::MAX,
                upload_closed: false,
                token: 2,
                fast_wal: Some(Some(Fsync::FastWal)),
                fast_wal_config: Some(cfg),
                ..upload::Options::default()
            };
            let (c2, up2) = upload::open(
                LocalCell::recover_unmade(dir2).unwrap(),
                crate::Options::default(),
                cold.clone(),
                (10, opts2),
                &host,
            )
            .await
            .unwrap();
            c2.made().unwrap();
            let head = bucket_cell::head::get(&*cold, cell).await.unwrap().unwrap();
            assert_eq!(head.fast_wal.unwrap().active.unwrap().shared.unwrap().stream_epoch, 2);

            // Committing on the reopened cell must land cleanly in stream 2 without degrading.
            let ext = ExtentId::new(cell.id, up2.next_sequence());
            c2.write(ext, 0, &vec![0x5Au8; 4096]).await.unwrap();
            c2.commit_ordered(Some(b"root-2")).await.unwrap();
            c2.flush().await.unwrap();
            let ep = c2.last_commit().unwrap();
            up2.fast_wal(ep).await.unwrap();
            assert_eq!(up2.status().unwrap().fast_wal.as_ref().map(|fw| fw.degraded), Some(false));

            drop(c2);
            up2.close().await;
            hub.stop();
            drv.await.unwrap();
        });
    }

    /// Multi-cell Amazon S3 Express One Zone benchmark (`2 ms` RTT + `100 MB/s` single-stream cap):
    /// compares N concurrent independent cells doing sequential `4 KiB` commit+fsync loops over
    /// Per-Cell Fast WAL (v1, N independent append streams) vs Host-Shared Fast WAL (v2, 1
    /// multiplexed append stream).
    #[cfg(not(madsim))]
    #[test]
    fn shared_fast_wal_multicell_s3_express_benchmark() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(4)
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            const PAYLOAD_BYTES: usize = 4096;
            const COMMITS_PER_CELL: u64 = 25;
            const WAL_RTT: Duration = Duration::from_millis(2);
            const WAL_BPS: u64 = 100_000_000; // 100 MB/s S3 Express single-stream cap

            async fn run_mode(
                num_cells: usize,
                use_shared: bool,
            ) -> (Duration, u64, u64, u64, Duration, Duration) {
                let server = bucket_cell::s3_server::S3Server::start(None);
                server.set_prefix_network("fast-wal/", WAL_RTT, Some(WAL_BPS));
                let fast_url = "s3://cladefs/fast-wal".to_owned();
                let fast_obj = server.bucket("fast-wal");
                let fast = Arc::new(AnyBucket::new(fast_obj));
                let cold = mem_bucket();

                let (hub_opt, drv_opt) = if use_shared {
                    let (h, d) = SharedFastWalHub::new(
                        0x9001,
                        fast_url.clone(),
                        fast.clone(),
                        5_000,
                        32 << 20,
                        test_clock(),
                    );
                    let handle = tokio::spawn(d.run());
                    (Some(h), Some(handle))
                } else {
                    (None, None)
                };

                let mut handles = Vec::with_capacity(num_cells);
                let mut per_cell_drivers = Vec::new();
                let mut regs = Vec::new();
                let mut sinks_to_stop = Vec::new();
                let barrier = Arc::new(tokio::sync::Barrier::new(num_cells));

                for i in 0..num_cells {
                    let cell = CellId { tenant: (i as u64) + 1, id: (1 << 48) | ((i as u64) + 1) };
                    lifecycle::create(&*cold, cell, 1).await.unwrap();
                    let w = Arc::new(Writer::open(cold.clone(), cell, 10, 1).await.unwrap());
                    let changed = Arc::new(Event::new());
                    let sink = if let Some(ref hub) = hub_opt {
                        let coords = hub.current_stream();
                        let s = FastWalSink::new_with_wake(
                            fast_url.clone(),
                            0,
                            changed.clone(),
                            Arc::new(|| {}),
                            None,
                            hub.wake_handle(),
                        );
                        let reg = hub.register_cell(
                            cell,
                            w.epoch(),
                            coords.stream_epoch,
                            w.keys().clone(),
                            s.clone(),
                            Arc::new(WriterLargeUploader(w.clone())),
                        );
                        regs.push(reg);
                        s
                    } else {
                        let s = FastWalSink::new(
                            fast_url.clone(),
                            0,
                            changed.clone(),
                            Arc::new(|| {}),
                            None,
                        );
                        let fw = FastWalWriter::new(
                            w.clone(),
                            fast.clone(),
                            s.clone(),
                            5_000,
                            32 << 20,
                            test_clock(),
                        );
                        per_cell_drivers.push(tokio::spawn(fw.run()));
                        s
                    };
                    sinks_to_stop.push(sink.clone());

                    let bar = barrier.clone();
                    let wal_epoch = w.epoch();
                    handles.push(tokio::spawn(async move {
                        let payload = vec![(i as u8).wrapping_add(1); PAYLOAD_BYTES];
                        bar.wait().await;
                        let mut lats = Vec::with_capacity(COMMITS_PER_CELL as usize);
                        for seq in 1..=COMMITS_PER_CELL {
                            let t0 = Instant::now();
                            sink.push(vec![make_commit(cell, wal_epoch, seq, &payload)], seq);
                            wait_durable(&sink, &changed, seq).await;
                            lats.push(t0.elapsed());
                        }
                        lats
                    }));
                }

                let t_all = Instant::now();
                let mut all_lats = Vec::with_capacity(num_cells * COMMITS_PER_CELL as usize);
                for h in handles {
                    all_lats.extend(h.await.unwrap());
                }
                let elapsed = t_all.elapsed();
                all_lats.sort_unstable();
                let p50 = all_lats[all_lats.len() / 2];
                let p99 = all_lats[(all_lats.len() * 99) / 100];

                for s in sinks_to_stop {
                    s.stop();
                }
                drop(regs);
                for d in per_cell_drivers {
                    d.await.unwrap();
                }
                if let Some(hub) = hub_opt {
                    hub.stop();
                }
                if let Some(drv) = drv_opt {
                    drv.await.unwrap();
                }

                let reqs = server.requests();
                let bytes = server.request_bytes();
                let write_reqs = reqs.get("put").copied().unwrap_or(0)
                    + reqs.get("append").copied().unwrap_or(0);
                let write_bytes = bytes.get("put").copied().unwrap_or(0)
                    + bytes.get("append").copied().unwrap_or(0);
                let total_commits = (num_cells as u64) * COMMITS_PER_CELL;
                (elapsed, total_commits, write_reqs, write_bytes, p50, p99)
            }

            for num_cells in [8usize, 16usize] {
                let (t_pc, commits, req_pc, bytes_pc, p50_pc, p99_pc) =
                    run_mode(num_cells, false).await;
                let (t_sh, _, req_sh, bytes_sh, p50_sh, p99_sh) =
                    run_mode(num_cells, true).await;

                let cost_1m = |reqs: u64, bytes: u64, commits: u64| -> f64 {
                    let r = (reqs as f64 / 1000.0) * 0.00113;
                    let b = (bytes as f64 / (1024.0 * 1024.0 * 1024.0)) * 0.0032;
                    (r + b) / (commits as f64) * 1_000_000.0
                };
                let c_pc = cost_1m(req_pc, bytes_pc, commits);
                let c_sh = cost_1m(req_sh, bytes_sh, commits);
                let ratio = req_pc as f64 / req_sh.max(1) as f64;
                eprintln!(
                    "S3-EXPRESS MULTICELL N={num_cells:2} (2ms + 100MB/s, {commits} commits):\n  \
                     per-cell: reqs={req_pc:4} bytes={bytes_pc:8} ({:.1} commits/s) p50={:.2}ms p99={:.2}ms $/1M=${c_pc:.3}\n  \
                     shared:   reqs={req_sh:4} bytes={bytes_sh:8} ({:.1} commits/s) p50={:.2}ms p99={:.2}ms $/1M=${c_sh:.3} ({ratio:.2}x fewer reqs, {:.1}x cheaper)",
                    commits as f64 / t_pc.as_secs_f64(),
                    p50_pc.as_secs_f64() * 1e3,
                    p99_pc.as_secs_f64() * 1e3,
                    commits as f64 / t_sh.as_secs_f64(),
                    p50_sh.as_secs_f64() * 1e3,
                    p99_sh.as_secs_f64() * 1e3,
                    c_pc / c_sh.max(1e-9),
                );
                assert!(
                    req_sh * 3 <= req_pc,
                    "N={num_cells}: expected host-shared fast WAL to cut S3 Express write requests by >= 3x \
                     (per-cell={req_pc}, shared={req_sh})"
                );
            }
        });
    }
}
