// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs: the host-shared fast WAL stream of `fast wal` v3 (doc-33, "Fast WAL v3", board 16189):
//! every record a recovery trusts authenticated under the stream's key.
//!
//! A host draws 32 random bytes, K ([`StreamKey`]), for each `(host_incarnation, stream_epoch)` it
//! opens; each cell activated on the stream names K wrapped under its DEK
//! ([`bucket_cell::layout::SharedWalKey`]), so that its taker unwraps it. Each record ends in a MAC,
//! HMAC-SHA-256 truncated to 16 bytes under `K_mac = HKDF-SHA-256(K, no salt, "cladefs fast-wal v3
//! mac")`, whose input begins with [`MAC_DOMAIN`], the record's magic, `host_incarnation`,
//! `stream_epoch`, `segment` and the record's byte offset, then the record's bytes before its MAC:
//! a record copied to another stream, segment or offset fails.
//!
//! | Record | Bytes |
//! |---|---|
//! | Header | `CFWAL003`, version 3, incarnation, stream epoch, segment, flags 0, MAC: 56 |
//! | Batch `CFWB` | count; per entry: tenant, cell, cell epoch, offset, length, AEAD tag (52 each); MAC; then the entries, each its DEK's generation, its salt and its commits encrypted under its cell's DEK |
//! | Rolled `CFWS` | the next segment, MAC: 28 |
//! | Fence `CFWX` | the taker's tenant, cell and epoch, MAC: 44 |
//! | Tombstones `CFTX`, `CFTT` | version 3, incarnation, stream epoch, value, MAC: 48, shorter than the header |
//!
//! Recovery ([`decode_segment`]) verifies the header, then each record's MAC, in order, before it
//! reads anything of one; a MAC that fails is corruption, never a record skipped nor the stream's
//! end. A batch's MAC covers every entry's tag, so an entry missing, altered or misrouted fails the
//! whole batch; its own entries are then decrypted under its cell's DEK, each entry's AEAD binding
//! the same coordinates.

#![deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]

use super::{
    DecodedSharedSegment, MAX_SHARED_BATCH_ENTRIES, SHARED_BATCH_MAGIC, SHARED_EMPTY_FENCE_MAGIC,
    SHARED_FENCE_MAGIC, SHARED_ROLLED_MAGIC, SHARED_ROLLED_TOMBSTONE_MAGIC, SegmentInspection,
    SharedBatchInput, SharedTombstone, SharedWalHeader,
};
use crate::fast_wal::{FORMAT, FastWalCommit, MAX_RECORD_PAYLOAD};
use crate::untrusted::Cursor;
use bincode::Options as _;
use bucket_cell::Error;
use bucket_cell::keys::Ring;
use bucket_cell::layout::{CellId, SharedWalKey};
use extent_frame::Keys as _;
use extent_keys::{Aead, KeyId, Salt, Secret, TAG_LEN, WRAPPED_LEN, Wrapped};

/// Format version written in `CFWAL003` headers and tombstones.
pub const FORMAT_V3: u32 = 3;

/// Magic bytes starting every v3 host-shared fast WAL segment.
pub const HEADER_MAGIC: [u8; 8] = *b"CFWAL003";

/// Exact byte length of a v3 header: `magic(8) + version(4) + host_incarnation(8) +
/// stream_epoch(8) + segment(8) + flags(4) + mac(16)`.
pub const HEADER_LEN: usize = 56;

/// Exact byte length of a v3 tombstone: `magic(4) + version(4) + host_incarnation(8) +
/// stream_epoch(8) + value(8) + mac(16)`; shorter than [`HEADER_LEN`], so that every writer append
/// at offset 0 or past the header stays refused once one is there.
pub const TOMBSTONE_LEN: usize = 48;

/// The bytes of a record's MAC: HMAC-SHA-256's first 16 ([`Secret::tag`]).
pub const MAC_LEN: usize = TAG_LEN;

/// HKDF-SHA-256's info deriving `K_mac` from K.
pub const MAC_INFO: &[u8] = b"cladefs fast-wal v3 mac";

/// What every record's MAC input begins with.
pub const MAC_DOMAIN: &[u8] = b"cladefs fast-wal v3 record";

/// What derives a cell's entry key from its DEK, as v2's did with its own.
const ENTRY_DOMAIN: &[u8] = b"cladefs-fast-wal-shared-v3";

/// A batch's directory entry: `tenant(8) + cell(8) + cell_epoch(8) + offset(8) + length(4) +
/// tag(16)`.
const DIRECTORY_ENTRY_LEN: usize = 52;

/// An entry's bytes before its ciphertext: `dek_generation(4) + salt(32)`.
const ENTRY_PREFIX_LEN: usize = 36;

/// A batch's bytes besides its entries': `magic(4) + count(4)` and its directory's MAC.
const BATCH_FIXED_LEN: usize = 8 + MAC_LEN;

/// An entry's bytes besides its ciphertext: its directory entry and its prefix.
const ENTRY_FIXED_LEN: usize = DIRECTORY_ENTRY_LEN + ENTRY_PREFIX_LEN;

/// A rolled marker: `magic(4) + next_segment(8) + mac(16)`.
pub(crate) const ROLLED_LEN: usize = 28;

/// A fence: `magic(4) + tenant(8) + cell(8) + by_epoch(8) + mac(16)`.
pub(crate) const FENCE_LEN: usize = 44;

/// What of each record its MAC follows.
const HEADER_SIGNED: usize = 40;
const TOMBSTONE_SIGNED: usize = 32;
const ROLLED_SIGNED: usize = 12;
const FENCE_SIGNED: usize = 28;
const _: () = assert!(
    HEADER_SIGNED + MAC_LEN == HEADER_LEN
        && TOMBSTONE_SIGNED + MAC_LEN == TOMBSTONE_LEN
        && ROLLED_SIGNED + MAC_LEN == ROLLED_LEN
        && FENCE_SIGNED + MAC_LEN == FENCE_LEN
        && TOMBSTONE_LEN < HEADER_LEN
);

/// A stream's key K, and its MAC key derived from it.
pub struct StreamKey {
    key: Secret,
    mac: Secret,
}

impl std::fmt::Debug for StreamKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("StreamKey(..)")
    }
}

impl StreamKey {
    /// A new stream's key, from the system's random generator.
    pub fn random() -> Self {
        Self::of(Secret::random())
    }

    /// The stream key `key` is: its MAC key `HKDF-SHA-256(K, no salt, MAC_INFO)`. HKDF without a
    /// salt extracts under a hash's length of zeros (RFC 5869, 2.2): [`Secret::derive`]'s all-zero
    /// salt.
    pub fn of(key: Secret) -> Self {
        let mac = key.derive(&Salt([0; extent_keys::SALT_LEN]), &[MAC_INFO]);
        Self { key, mac }
    }

    /// K wrapped under `keys`' encrypting DEK, as a cell activated on the stream names it.
    pub fn wrap(&self, keys: &Ring) -> Result<SharedWalKey, Error> {
        let (dek, id) = keys.try_encrypting()?;
        let wrapped = dek.wrap(&self.key);
        let wrapped: [u8; WRAPPED_LEN] =
            wrapped.0.as_slice().try_into().map_err(|_| {
                Error::Corrupt("a stream key wrapped to other than 40 bytes".into())
            })?;
        Ok(SharedWalKey { dek_generation: id.generation, wrapped })
    }

    /// The key `key` holds, unwrapped under `cell`'s DEK of its generation, which `keys` holds:
    /// refused as corrupt if that DEK did not wrap it.
    pub fn unwrap(key: &SharedWalKey, cell: CellId, keys: &Ring) -> Result<Self, Error> {
        let id = KeyId { cell: cell.id, generation: key.dek_generation };
        let cell_keys = keys.of(cell.id);
        let dek = cell_keys.dek(id).ok_or(Error::NoKey(id))?;
        let unwrapped = dek
            .unwrap(&Wrapped(key.wrapped.to_vec()))
            .map_err(|err| Error::Corrupt(format!("{cell}'s fast WAL stream key: {err}")))?;
        Ok(Self::of(unwrapped))
    }

    /// The MAC of `record`, the bytes before its MAC of a record of `magic` at `offset` of the
    /// segment `at` names.
    fn mac(&self, magic: &[u8], at: &SharedWalHeader, offset: u64, record: &[u8]) -> [u8; MAC_LEN] {
        self.mac.tag(&[
            MAC_DOMAIN,
            magic,
            &at.host_incarnation.to_le_bytes(),
            &at.stream_epoch.to_le_bytes(),
            &at.segment.to_le_bytes(),
            &offset.to_le_bytes(),
            record,
        ])
    }

    /// Checks `mac` is `record`'s ([`Self::mac`]), in constant time: corruption otherwise.
    fn verify(
        &self,
        (magic, what): (&[u8], &str),
        at: &SharedWalHeader,
        offset: u64,
        record: &[u8],
        mac: &[u8; MAC_LEN],
    ) -> Result<(), Error> {
        let pieces = [
            MAC_DOMAIN,
            magic,
            &at.host_incarnation.to_le_bytes(),
            &at.stream_epoch.to_le_bytes(),
            &at.segment.to_le_bytes(),
            &offset.to_le_bytes(),
            record,
        ];
        self.mac.verify_tag(&pieces, mac).map_err(|_| {
            Error::Corrupt(format!(
                "shared fast WAL v3 {what} at {offset} of segment {} of stream ({}, {}) fails its MAC",
                at.segment, at.host_incarnation, at.stream_epoch
            ))
        })
    }
}

fn corrupt(what: &str) -> Error {
    Error::Corrupt(format!("shared fast WAL v3: {what}"))
}

/// The 56-byte header of the segment `header` names.
pub(crate) fn encode_header(header: &SharedWalHeader, key: &StreamKey) -> [u8; HEADER_LEN] {
    let mut out = Vec::with_capacity(HEADER_LEN);
    out.extend_from_slice(&HEADER_MAGIC);
    out.extend_from_slice(&FORMAT_V3.to_le_bytes());
    out.extend_from_slice(&header.host_incarnation.to_le_bytes());
    out.extend_from_slice(&header.stream_epoch.to_le_bytes());
    out.extend_from_slice(&header.segment.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    let mac = key.mac(&HEADER_MAGIC, header, 0, &out);
    out.extend_from_slice(&mac);
    out.try_into().expect("a v3 header is HEADER_LEN bytes")
}

/// The header `bytes` begin with, of the segment `expected` names: its MAC verified before any of
/// its fields is read.
pub(crate) fn decode_header(
    bytes: &[u8],
    expected: &SharedWalHeader,
    key: &StreamKey,
) -> Result<SharedWalHeader, Error> {
    let mut cursor = Cursor::new(bytes);
    let signed = cursor.take(HEADER_SIGNED).ok_or_else(|| corrupt("shorter than header"))?;
    let mac = cursor.array::<MAC_LEN>().ok_or_else(|| corrupt("header's MAC"))?;
    key.verify((&HEADER_MAGIC, "header"), expected, 0, signed, &mac)?;
    let mut fields = Cursor::new(signed);
    let magic = fields.array::<8>().ok_or_else(|| corrupt("header magic"))?;
    if magic != HEADER_MAGIC {
        return Err(corrupt("bad header magic"));
    }
    let version = fields.u32().ok_or_else(|| corrupt("header version"))?;
    FORMAT.check(version).map_err(|err| corrupt(&format!("header: {err}")))?;
    if version != FORMAT_V3 {
        return Err(corrupt(&format!("header version {version}, expected {FORMAT_V3}")));
    }
    let host_incarnation = fields.u64().ok_or_else(|| corrupt("host_incarnation"))?;
    let stream_epoch = fields.u64().ok_or_else(|| corrupt("stream_epoch"))?;
    let segment = fields.u64().ok_or_else(|| corrupt("segment"))?;
    let flags = fields.u32().ok_or_else(|| corrupt("flags"))?;
    if flags != 0 {
        return Err(corrupt(&format!("unknown header flags {flags:#x}")));
    }
    let header = SharedWalHeader { host_incarnation, stream_epoch, segment };
    if header != *expected || host_incarnation == 0 || stream_epoch == 0 {
        return Err(corrupt(&format!("header {header:?}, expected {expected:?}")));
    }
    Ok(header)
}

/// The 48-byte tombstone `tombstone` of segment `segment` of stream `stream_epoch`.
pub(crate) fn encode_tombstone(
    tombstone: SharedTombstone,
    stream_epoch: u64,
    segment: u64,
    key: &StreamKey,
) -> [u8; TOMBSTONE_LEN] {
    let (magic, host_incarnation, value) = match tombstone {
        SharedTombstone::EmptyFence { host_incarnation, by_epoch } => {
            (SHARED_EMPTY_FENCE_MAGIC, host_incarnation, by_epoch)
        }
        SharedTombstone::Rolled { host_incarnation, segment } => {
            (SHARED_ROLLED_TOMBSTONE_MAGIC, host_incarnation, segment)
        }
    };
    let at = SharedWalHeader { host_incarnation, stream_epoch, segment };
    let mut out = Vec::with_capacity(TOMBSTONE_LEN);
    out.extend_from_slice(&magic);
    out.extend_from_slice(&FORMAT_V3.to_le_bytes());
    out.extend_from_slice(&host_incarnation.to_le_bytes());
    out.extend_from_slice(&stream_epoch.to_le_bytes());
    out.extend_from_slice(&value.to_le_bytes());
    let mac = key.mac(&magic, &at, 0, &out);
    out.extend_from_slice(&mac);
    out.try_into().expect("a v3 tombstone is TOMBSTONE_LEN bytes")
}

/// The tombstone `bytes` hold, of the segment `at` names: its MAC verified before any of its fields
/// is read.
pub(crate) fn decode_tombstone(
    bytes: &[u8],
    at: &SharedWalHeader,
    key: &StreamKey,
) -> Result<SharedTombstone, Error> {
    if bytes.len() != TOMBSTONE_LEN {
        return Err(corrupt(&format!("tombstone of {} bytes", bytes.len())));
    }
    let mut cursor = Cursor::new(bytes);
    let signed = cursor.take(TOMBSTONE_SIGNED).ok_or_else(|| corrupt("tombstone"))?;
    let mac = cursor.array::<MAC_LEN>().ok_or_else(|| corrupt("tombstone's MAC"))?;
    let magic = signed.get(..4).ok_or_else(|| corrupt("tombstone magic"))?;
    if magic != SHARED_EMPTY_FENCE_MAGIC && magic != SHARED_ROLLED_TOMBSTONE_MAGIC {
        return Err(corrupt("bad tombstone magic"));
    }
    key.verify((magic, "tombstone"), at, 0, signed, &mac)?;
    let mut fields = Cursor::new(signed);
    let magic = fields.array::<4>().ok_or_else(|| corrupt("tombstone magic"))?;
    let version = fields.u32().ok_or_else(|| corrupt("tombstone version"))?;
    if version != FORMAT_V3 {
        return Err(corrupt(&format!("tombstone version {version}, expected {FORMAT_V3}")));
    }
    let host_incarnation = fields.u64().ok_or_else(|| corrupt("tombstone host"))?;
    let stream_epoch = fields.u64().ok_or_else(|| corrupt("tombstone stream"))?;
    let value = fields.u64().ok_or_else(|| corrupt("tombstone value"))?;
    if host_incarnation != at.host_incarnation || stream_epoch != at.stream_epoch {
        return Err(corrupt(&format!(
            "tombstone of stream ({host_incarnation}, {stream_epoch}), expected ({}, {})",
            at.host_incarnation, at.stream_epoch
        )));
    }
    match magic {
        SHARED_EMPTY_FENCE_MAGIC if value != 0 => {
            Ok(SharedTombstone::EmptyFence { host_incarnation, by_epoch: value })
        }
        SHARED_ROLLED_TOMBSTONE_MAGIC if value == at.segment => {
            Ok(SharedTombstone::Rolled { host_incarnation, segment: value })
        }
        _ => Err(corrupt(&format!("tombstone {magic:?} of value {value}"))),
    }
}

/// The key an entry of `cell`'s at `cell_epoch` is encrypted under: its DEK of `generation`'s
/// subkey for `salt` and the entry's coordinates.
fn entry_aead(
    header: &SharedWalHeader,
    (cell, cell_epoch): (CellId, u64),
    generation: u32,
    salt: &Salt,
    keys: &Ring,
) -> Result<Aead, Error> {
    let key_id = KeyId { cell: cell.id, generation };
    let cell_keys = keys.of(cell.id);
    let dek = cell_keys.dek(key_id).ok_or(Error::NoKey(key_id))?;
    let subkey = dek.derive(
        salt,
        &[
            ENTRY_DOMAIN,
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

/// What an entry's AEAD authenticates beside its ciphertext: its stream, segment, cell, epoch,
/// key, salt, offset and length.
fn entry_aad(
    header: &SharedWalHeader,
    (cell, cell_epoch): (CellId, u64),
    generation: u32,
    salt: &Salt,
    (offset, ct_len): (u64, u32),
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(104);
    aad.extend_from_slice(&SHARED_BATCH_MAGIC);
    aad.extend_from_slice(&FORMAT_V3.to_le_bytes());
    aad.extend_from_slice(&header.host_incarnation.to_le_bytes());
    aad.extend_from_slice(&header.stream_epoch.to_le_bytes());
    aad.extend_from_slice(&header.segment.to_le_bytes());
    aad.extend_from_slice(&cell.tenant.to_le_bytes());
    aad.extend_from_slice(&cell.id.to_le_bytes());
    aad.extend_from_slice(&cell_epoch.to_le_bytes());
    aad.extend_from_slice(&generation.to_le_bytes());
    aad.extend_from_slice(&salt.0);
    aad.extend_from_slice(&offset.to_le_bytes());
    aad.extend_from_slice(&ct_len.to_le_bytes());
    aad
}

/// One cell's commits, sealed: its directory entry's fields and its bytes.
struct Sealed {
    cell: CellId,
    cell_epoch: u64,
    offset: u64,
    bytes: Vec<u8>,
    tag: [u8; TAG_LEN],
}

/// A `CFWB` batch record at `start_offset` of the segment `header` names, the 56-byte header before
/// it when `start_offset` is 0: its directory, MAC'd, then each cell's commits encrypted under that
/// cell's DEK.
pub(crate) fn encode_batch(
    header: &SharedWalHeader,
    start_offset: u64,
    entries: &[SharedBatchInput<'_>],
    key: &StreamKey,
) -> Result<Vec<u8>, Error> {
    if entries.is_empty() || entries.len() > MAX_SHARED_BATCH_ENTRIES {
        return Err(corrupt(&format!("batch of {} entries", entries.len())));
    }
    let overflow = || corrupt("batch offset overflow");
    let mut out = Vec::new();
    if start_offset == 0 {
        out.extend_from_slice(&encode_header(header, key));
    }
    let rec_offset = start_offset.checked_add(out.len() as u64).ok_or_else(overflow)?;
    let directory_len = entries.len().checked_mul(DIRECTORY_ENTRY_LEN).ok_or_else(overflow)?;
    let before_entries = 8usize
        .checked_add(directory_len)
        .and_then(|len| len.checked_add(MAC_LEN))
        .ok_or_else(overflow)?;
    let mut offset = rec_offset.checked_add(before_entries as u64).ok_or_else(overflow)?;
    let mut sealed = Vec::with_capacity(entries.len());
    for input in entries {
        let (_, key_id) = input.keys.try_encrypting()?;
        let owner = (input.cell, input.cell_epoch);
        let aead = entry_aead(header, owner, key_id.generation, &input.salt, input.keys)?;
        let mut plaintext = bincode::DefaultOptions::new()
            .with_fixint_encoding()
            .serialize(input.commits)
            .map_err(|err| corrupt(&format!("serializing commits: {err}")))?;
        if plaintext.len() > MAX_RECORD_PAYLOAD {
            return Err(corrupt(&format!("entry of {} bytes", plaintext.len())));
        }
        let ct_len = u32::try_from(plaintext.len()).map_err(|_| overflow())?;
        let entry_offset = offset;
        let aad = entry_aad(header, owner, key_id.generation, &input.salt, (entry_offset, ct_len));
        let tag = aead.seal(entry_offset, &aad, &mut plaintext);
        let mut bytes = Vec::with_capacity(ENTRY_PREFIX_LEN.saturating_add(plaintext.len()));
        bytes.extend_from_slice(&key_id.generation.to_le_bytes());
        bytes.extend_from_slice(&input.salt.0);
        bytes.extend_from_slice(&plaintext);
        offset = offset.checked_add(bytes.len() as u64).ok_or_else(overflow)?;
        let (cell, cell_epoch) = owner;
        sealed.push(Sealed { cell, cell_epoch, offset: entry_offset, bytes, tag });
    }
    let record_start = out.len();
    out.extend_from_slice(&SHARED_BATCH_MAGIC);
    let count = u32::try_from(entries.len()).map_err(|_| overflow())?;
    out.extend_from_slice(&count.to_le_bytes());
    for entry in &sealed {
        let length = u32::try_from(entry.bytes.len()).map_err(|_| overflow())?;
        out.extend_from_slice(&entry.cell.tenant.to_le_bytes());
        out.extend_from_slice(&entry.cell.id.to_le_bytes());
        out.extend_from_slice(&entry.cell_epoch.to_le_bytes());
        out.extend_from_slice(&entry.offset.to_le_bytes());
        out.extend_from_slice(&length.to_le_bytes());
        out.extend_from_slice(&entry.tag);
    }
    let signed = out.get(record_start..).ok_or_else(overflow)?;
    let mac = key.mac(&SHARED_BATCH_MAGIC, header, rec_offset, signed);
    out.extend_from_slice(&mac);
    for entry in sealed {
        out.extend_from_slice(&entry.bytes);
    }
    Ok(out)
}

/// The 28-byte `CFWS` marker at `offset` ending the segment `header` names, rolled to the next.
pub(crate) fn encode_rolled(
    header: &SharedWalHeader,
    offset: u64,
    key: &StreamKey,
) -> Result<Vec<u8>, Error> {
    let next = header.segment.checked_add(1).ok_or_else(|| corrupt("segment counter overflow"))?;
    let mut out = Vec::with_capacity(ROLLED_LEN);
    out.extend_from_slice(&SHARED_ROLLED_MAGIC);
    out.extend_from_slice(&next.to_le_bytes());
    let mac = key.mac(&SHARED_ROLLED_MAGIC, header, offset, &out);
    out.extend_from_slice(&mac);
    Ok(out)
}

/// The 44-byte `CFWX` fence at `offset` of the segment `header` names, by `by_cell`'s taker at
/// `by_epoch`, which unwrapped the stream's key.
pub(crate) fn encode_fence(
    header: &SharedWalHeader,
    offset: u64,
    by_cell: CellId,
    by_epoch: u64,
    key: &StreamKey,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(FENCE_LEN);
    out.extend_from_slice(&SHARED_FENCE_MAGIC);
    out.extend_from_slice(&by_cell.tenant.to_le_bytes());
    out.extend_from_slice(&by_cell.id.to_le_bytes());
    out.extend_from_slice(&by_epoch.to_le_bytes());
    let mac = key.mac(&SHARED_FENCE_MAGIC, header, offset, &out);
    out.extend_from_slice(&mac);
    out
}

/// A batch's directory entry, as its MAC vouches for it.
struct Entry {
    cell: CellId,
    cell_epoch: u64,
    offset: u64,
    length: u32,
    tag: [u8; TAG_LEN],
}

/// What a walk of a segment's records found: every record's MAC verified, in order.
struct Walked {
    header: SharedWalHeader,
    batches: u32,
    ended_by_roll: bool,
    /// The taker that fenced it, and at what epoch.
    fence: Option<(CellId, u64)>,
}

/// Walks the segment `bytes` hold, of the segment `expected` names: its header, then each record,
/// its MAC verified before anything of it is read, giving each batch's entries to `entry` with
/// their bytes; any record failing, or bytes past its terminal record, is corruption.
fn walk(
    bytes: &[u8],
    expected: &SharedWalHeader,
    key: &StreamKey,
    mut entry: impl FnMut(&SharedWalHeader, &Entry, &[u8]) -> Result<(), Error>,
) -> Result<Walked, Error> {
    let header = decode_header(bytes, expected, key)?;
    let rest = bytes.get(HEADER_LEN..).ok_or_else(|| corrupt("missing body"))?;
    let mut cursor = Cursor::new(rest);
    let mut consumed = HEADER_LEN as u64;
    let mut walked = Walked { header, batches: 0, ended_by_roll: false, fence: None };
    let overflow = || corrupt("segment offset overflow");
    while !cursor.rest().is_empty() {
        let rec_offset = consumed;
        let record = cursor.rest();
        let magic = record.get(..4).ok_or_else(|| corrupt("truncated record magic"))?;
        if magic == SHARED_ROLLED_MAGIC {
            let signed = cursor.take(ROLLED_SIGNED).ok_or_else(|| corrupt("short roll"))?;
            let mac = cursor.array::<MAC_LEN>().ok_or_else(|| corrupt("roll's MAC"))?;
            key.verify((magic, "rolled marker"), &header, rec_offset, signed, &mac)?;
            // A roll too short to name its next segment names none: refused just below.
            let next =
                signed.get(4..).and_then(|next| next.try_into().ok()).map(u64::from_le_bytes);
            if next != header.segment.checked_add(1) {
                return Err(corrupt(&format!("rolled to {next:?} from {}", header.segment)));
            }
            walked.ended_by_roll = true;
            break;
        }
        if magic == SHARED_FENCE_MAGIC {
            let signed = cursor.take(FENCE_SIGNED).ok_or_else(|| corrupt("short fence"))?;
            let mac = cursor.array::<MAC_LEN>().ok_or_else(|| corrupt("fence's MAC"))?;
            key.verify((magic, "fence"), &header, rec_offset, signed, &mac)?;
            let mut fields = Cursor::new(signed.get(4..).ok_or_else(|| corrupt("fence"))?);
            let tenant = fields.u64().ok_or_else(|| corrupt("fence tenant"))?;
            let id = fields.u64().ok_or_else(|| corrupt("fence cell"))?;
            let by_epoch = fields.u64().ok_or_else(|| corrupt("fence epoch"))?;
            if by_epoch == 0 {
                return Err(corrupt("fence of epoch 0"));
            }
            walked.fence = Some((CellId { tenant, id }, by_epoch));
            break;
        }
        if magic != SHARED_BATCH_MAGIC {
            return Err(corrupt(&format!("bad record magic at {rec_offset}")));
        }
        // A batch too short to hold its count holds none: refused on the next line.
        let count =
            record.get(4..8).and_then(|count| count.try_into().ok()).map(u32::from_le_bytes);
        let count = count.ok_or_else(|| corrupt("truncated entry count"))? as usize;
        if count == 0 || count > MAX_SHARED_BATCH_ENTRIES {
            return Err(corrupt(&format!("batch of {count} entries")));
        }
        let signed_len = count
            .checked_mul(DIRECTORY_ENTRY_LEN)
            .and_then(|len| len.checked_add(8))
            .ok_or_else(overflow)?;
        let signed = cursor.take(signed_len).ok_or_else(|| corrupt("truncated directory"))?;
        let mac = cursor.array::<MAC_LEN>().ok_or_else(|| corrupt("directory's MAC"))?;
        key.verify((magic, "batch directory"), &header, rec_offset, signed, &mac)?;
        let mut directory = Cursor::new(signed.get(8..).ok_or_else(|| corrupt("directory"))?);
        let mut entries = Vec::with_capacity(count);
        let mut next = rec_offset
            .checked_add(signed_len as u64)
            .and_then(|offset| offset.checked_add(MAC_LEN as u64))
            .ok_or_else(overflow)?;
        for _ in 0..count {
            let tenant = directory.u64().ok_or_else(|| corrupt("entry tenant"))?;
            let id = directory.u64().ok_or_else(|| corrupt("entry cell"))?;
            let cell_epoch = directory.u64().ok_or_else(|| corrupt("entry epoch"))?;
            let offset = directory.u64().ok_or_else(|| corrupt("entry offset"))?;
            let length = directory.u32().ok_or_else(|| corrupt("entry length"))?;
            let tag = directory.array::<TAG_LEN>().ok_or_else(|| corrupt("entry tag"))?;
            let ct_len = (length as usize).checked_sub(ENTRY_PREFIX_LEN);
            if offset != next || ct_len.is_none_or(|ct_len| ct_len > MAX_RECORD_PAYLOAD) {
                return Err(corrupt(&format!(
                    "entry at {offset} of {length} bytes, expected one at {next}"
                )));
            }
            next = next.checked_add(u64::from(length)).ok_or_else(overflow)?;
            entries.push(Entry { cell: CellId { tenant, id }, cell_epoch, offset, length, tag });
        }
        for each in &entries {
            let bytes = cursor.take(each.length as usize).ok_or_else(|| corrupt("short entry"))?;
            entry(&header, each, bytes)?;
        }
        walked.batches = walked.batches.saturating_add(1);
        consumed = next;
    }
    if !cursor.rest().is_empty() {
        return Err(corrupt("trailing bytes after its terminal record"));
    }
    Ok(walked)
}

/// The segment `bytes` hold, of the segment `expected` names, its commits of
/// `(target_cell, target_epoch)` decrypted under `target_keys`: every record's MAC verified, in
/// order, before anything of it is read; any record failing is corruption.
pub(crate) fn decode_segment(
    bytes: &[u8],
    expected: &SharedWalHeader,
    (target_cell, target_epoch): (CellId, u64),
    target_keys: &Ring,
    key: &StreamKey,
) -> Result<DecodedSharedSegment, Error> {
    let mut commits = Vec::new();
    let walked = walk(bytes, expected, key, |header, entry, bytes| {
        if (entry.cell, entry.cell_epoch) != (target_cell, target_epoch) {
            return Ok(());
        }
        let mut fields = Cursor::new(bytes);
        let generation = fields.u32().ok_or_else(|| corrupt("entry generation"))?;
        let salt = Salt(fields.array::<32>().ok_or_else(|| corrupt("entry salt"))?);
        let mut plaintext = fields.rest().to_vec();
        let ct_len =
            u32::try_from(plaintext.len()).map_err(|_| corrupt("segment offset overflow"))?;
        let owner = (entry.cell, entry.cell_epoch);
        let aead = entry_aead(header, owner, generation, &salt, target_keys)?;
        let aad = entry_aad(header, owner, generation, &salt, (entry.offset, ct_len));
        aead.open(entry.offset, &aad, &mut plaintext, &entry.tag)
            .map_err(|err| corrupt(&format!("entry at {}: {err}", entry.offset)))?;
        let decoded: Vec<FastWalCommit> = bincode::DefaultOptions::new()
            .with_fixint_encoding()
            .with_limit(MAX_RECORD_PAYLOAD as u64)
            .reject_trailing_bytes()
            .deserialize(&plaintext)
            .map_err(|err| corrupt(&format!("decoding commits: {err}")))?;
        commits.extend(decoded);
        Ok(())
    })?;
    if let Some((cell, by_epoch)) = walked.fence
        && cell == target_cell
        && by_epoch <= target_epoch
    {
        return Err(corrupt(&format!("fence of epoch {by_epoch} <= target epoch {target_epoch}")));
    }
    Ok(DecodedSharedSegment {
        header: walked.header,
        commits,
        ended_by_roll: walked.ended_by_roll,
        ended_by_fence: walked.fence.is_some(),
    })
}

/// The segment `bytes` hold, of the segment `expected` names, inspected for a writer reconciling
/// a refused append (`#3937`): every record's MAC verified under the stream's key, as
/// [`decode_segment`] does, but no entry decrypted, as the writer holds no cell's DEK but its
/// own; and whether `expected_payload` lies at `start_offset`, a reply lost after it landed.
pub(crate) fn inspect_segment(
    bytes: &[u8],
    expected: &SharedWalHeader,
    start_offset: u64,
    expected_payload: &[u8],
    key: &StreamKey,
) -> Result<SegmentInspection, Error> {
    let walked = walk(bytes, expected, key, |_, _, _| Ok(()))?;
    Ok(SegmentInspection {
        batch_count: walked.batches,
        ended_by_roll: walked.ended_by_roll,
        ended_by_fence: walked.fence.is_some(),
        matches_at_offset: super::lies_at(bytes, start_offset, expected_payload),
    })
}

/// The exact length of a batch record whose entries' commits serialize to `payload_lens` bytes,
/// the header before it when `include_header`: [`encode_batch`]'s, byte for byte (`#3938`).
pub(crate) fn batch_len(include_header: bool, payload_lens: &[u64]) -> Option<u64> {
    let header = if include_header { HEADER_LEN as u64 } else { 0 };
    let mut total = header.checked_add(BATCH_FIXED_LEN as u64)?;
    for &len in payload_lens {
        total = total.checked_add(ENTRY_FIXED_LEN as u64)?.checked_add(len)?;
    }
    Some(total)
}
