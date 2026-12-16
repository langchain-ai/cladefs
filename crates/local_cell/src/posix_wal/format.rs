// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Frozen on-disk binary format for the host-shared POSIX WAL (`formats/local-wal/1/`, board
//! 16717).
//!
//! Layout on a POSIX directory (local NVMe or attached zonal block storage / StatefulSet PVC):
//! - `wal.lock`: non-blocking exclusive `flock` sentinel preventing concurrent writers on the same
//!   volume.
//! - `wal.sb`: 4 KiB sector superblock storing the persistent RFC 9562 UUIDv7 (`wal_id`), format
//!   version, sector size (4096), segment size, and CRC32C.
//! - `seg-<20-digit-seq>.wal`: pre-extended fixed-size segment files (`segment_seq >= 1`).
//!   - Sector 0 (`[0..4096)`): [`SegmentHeader`] with `wal_id`, `segment_seq`, and RocksDB-style
//!     [`PredecessorInfo`] (`pred_seq`, `pred_end_sector`, `pred_last_crc`) proving continuity
//!     across segment rolls.
//!   - Sectors `1..`: 4 KiB-aligned sector-advancing [`BatchFrame`]s, each carrying `(wal_id,
//!     segment_seq, batch_seq)` plus independent header and payload CRC32Cs so torn tails and stale
//!     recycled-segment bytes are unambiguously rejected.
//!   - Each frame's payload holds one or more [`EntryWire`] records, each encrypted and
//!     authenticated with AES-256-GCM under a per-entry HKDF subkey of the cell's own bucket DEK
//!     (AAD bound to `(wal_id, cell_id, head_epoch, commit_seq, kind, part_idx)`). Large commits
//!     span chunks via `FIRST / MIDDLE* / LAST` records.

use crate::untrusted::Cursor;
use bincode::Options as _;
use bucket_cell::layout::{CellId, NewVersion, format_wal_uuid, is_valid_wal_uuid};
use extent_device::ExtentId;
use extent_keys::{Aead, KeyId, SALT_LEN, Salt, Secret, TAG_LEN};
use formats::TypeFingerprint;
use serde::{Deserialize, Serialize};

/// Frozen format family of the POSIX WAL (`formats/local-wal/1/`).
pub const FORMAT: formats::Format = formats::Format::new("local wal", 1, 1);

/// Legacy POSIX WAL superblock filename (`<disk>/wal/wal.sb`), read on startup upgrade into
/// `WalVolume` (`volume.sb`) so `Record::wal` UUIDv7 continuity is preserved (board 17308).
pub const SUPERBLOCK_FILE: &str = "wal.sb";

/// On-disk alignment unit matching `bucket_cell::direct::DIRECT_BLOCK`.
pub const SECTOR_SIZE: usize = 4096;

/// Default pre-extended segment file size (64 MiB).
pub const DEFAULT_SEGMENT_BYTES: u64 = 64 << 20;

/// Minimum segment file size (64 KiB; supports compact tests and small scratch volumes).
pub const MIN_SEGMENT_BYTES: u64 = 64 << 10;

/// Maximum segment file size (1 GiB).
pub const MAX_SEGMENT_BYTES: u64 = 1 << 30;

/// Maximum decoded plaintext commit payload accepted from untrusted WAL bytes (64 MiB).
pub const MAX_COMMIT_PAYLOAD_BYTES: usize = 64 << 20;

/// Maximum plaintext length of a single encrypted WAL entry chunk (2 MiB, review 916 #5354).
pub const MAX_CHUNK_PLAINTEXT_BYTES: usize = 2 << 20;

/// Maximum 4 KiB-aligned byte length of a single batch frame on disk (4 MiB, review 916 #5354).
/// Bounds both group-commit frame assembly and startup frame reads even on 1 GiB segments.
pub const MAX_BATCH_FRAME_BYTES: usize = 4 << 20;

/// Maximum entries allowed in a single batch frame.
pub const MAX_BATCH_RECORDS: u32 = 16_384;

/// Fixed byte size of [`BatchHeader`].
pub const BATCH_HEADER_LEN: usize = 64;
/// Where a batch header's CRC32C sits: it covers every byte before it.
const BATCH_HEADER_CRC_AT: usize = 60;
/// Where a batch header's WAL UUID sits, after its magic, version and flags.
const BATCH_HEADER_WAL_ID: std::ops::Range<usize> = 16..32;

/// Fixed byte size of [`EntryWire`] header before ciphertext.
pub const ENTRY_HEADER_LEN: usize = 104;

/// Superblock sector magic (`wal.sb`).
pub const SUPERBLOCK_MAGIC: [u8; 8] = *b"CLDWAL01";

/// Segment header sector magic (`seg-*.wal` sector 0).
pub const SEGMENT_MAGIC: [u8; 8] = *b"CLDSEG01";

/// Batch frame header magic (`seg-*.wal` sectors 1..).
pub const BATCH_MAGIC: [u8; 8] = *b"CLDFRM01";

/// HKDF info domain separator for POSIX WAL entry encryption subkeys.
const WAL_KEY_INFO: &[u8] = b"cladefs-local-wal-v1";

/// AAD prefix authenticating every encrypted entry part.
const WAL_AAD_PREFIX: &[u8; 8] = b"CLDWAL01";

/// Errors decoding or validating POSIX WAL format structures.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum FormatError {
    #[error("local wal: {0}")]
    UnsupportedVersion(#[from] formats::Refused),
    #[error("local wal: corrupt: {0}")]
    Corrupt(String),
    #[error("local wal: authentication failed: {0}")]
    Unauthentic(String),
}

/// Persistent volume superblock stored in `wal.sb` (one 4 KiB sector).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Superblock {
    pub version: u32,
    pub sector_size: u32,
    pub wal_id: [u8; 16],
    pub segment_bytes: u64,
    pub flags: u32,
}

impl Superblock {
    /// Builds a valid v1 superblock for `wal_id` and `segment_bytes`.
    pub fn new(wal_id: [u8; 16], segment_bytes: u64) -> Result<Self, FormatError> {
        if !is_valid_wal_uuid(wal_id) {
            return Err(FormatError::Corrupt(format!(
                "invalid WAL UUIDv7 {}",
                format_wal_uuid(wal_id)
            )));
        }
        validate_segment_bytes(segment_bytes)?;
        Ok(Self {
            version: FORMAT.current,
            sector_size: SECTOR_SIZE as u32,
            wal_id,
            segment_bytes,
            flags: 0,
        })
    }

    /// Encodes `self` into an exact 4096-byte sector with trailing zero padding and CRC32C.
    #[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
    pub fn encode(&self) -> [u8; SECTOR_SIZE] {
        let mut buf = [0u8; SECTOR_SIZE];
        if let Some(head) = buf.get_mut(..48) {
            if let Some(s) = head.get_mut(0..8) {
                s.copy_from_slice(&SUPERBLOCK_MAGIC);
            }
            if let Some(s) = head.get_mut(8..12) {
                s.copy_from_slice(&self.version.to_le_bytes());
            }
            if let Some(s) = head.get_mut(12..16) {
                s.copy_from_slice(&self.sector_size.to_le_bytes());
            }
            if let Some(s) = head.get_mut(16..32) {
                s.copy_from_slice(&self.wal_id);
            }
            if let Some(s) = head.get_mut(32..40) {
                s.copy_from_slice(&self.segment_bytes.to_le_bytes());
            }
            if let Some(s) = head.get_mut(40..44) {
                s.copy_from_slice(&self.flags.to_le_bytes());
            }
            let crc = head.get(0..44).map(extent_frame::crc).unwrap_or(0);
            if let Some(s) = head.get_mut(44..48) {
                s.copy_from_slice(&crc.to_le_bytes());
            }
        }
        buf
    }

    /// Decodes and verifies an untrusted 4096-byte `wal.sb` sector.
    #[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
    pub fn decode(bytes: &[u8]) -> Result<Self, FormatError> {
        if bytes.len() != SECTOR_SIZE {
            return Err(FormatError::Corrupt(format!(
                "superblock length {} != {SECTOR_SIZE}",
                bytes.len()
            )));
        }
        let mut cur = Cursor::new(bytes);
        let magic =
            cur.array::<8>().ok_or_else(|| FormatError::Corrupt("truncated magic".into()))?;
        if magic != SUPERBLOCK_MAGIC {
            return Err(FormatError::Corrupt(format!("bad superblock magic {magic:?}")));
        }
        let version = cur.u32().ok_or_else(|| FormatError::Corrupt("truncated version".into()))?;
        let version = FORMAT.check(version)?;
        let sector_size =
            cur.u32().ok_or_else(|| FormatError::Corrupt("truncated sector_size".into()))?;
        if sector_size != SECTOR_SIZE as u32 {
            return Err(FormatError::Corrupt(format!(
                "unsupported sector size {sector_size}, expected {SECTOR_SIZE}"
            )));
        }
        let wal_id =
            cur.array::<16>().ok_or_else(|| FormatError::Corrupt("truncated wal_id".into()))?;
        if !is_valid_wal_uuid(wal_id) {
            return Err(FormatError::Corrupt(format!(
                "invalid WAL UUIDv7 {}",
                format_wal_uuid(wal_id)
            )));
        }
        let segment_bytes =
            cur.u64().ok_or_else(|| FormatError::Corrupt("truncated segment_bytes".into()))?;
        validate_segment_bytes(segment_bytes)?;
        let flags = cur.u32().ok_or_else(|| FormatError::Corrupt("truncated flags".into()))?;
        if flags != 0 {
            return Err(FormatError::Corrupt(format!("unknown superblock flags {flags:#x}")));
        }
        let stored_crc = cur.u32().ok_or_else(|| FormatError::Corrupt("truncated crc".into()))?;
        let expected_crc = bytes
            .get(0..44)
            .map(extent_frame::crc)
            .ok_or_else(|| FormatError::Corrupt("truncated crc slice".into()))?;
        if stored_crc != expected_crc {
            return Err(FormatError::Corrupt(format!(
                "superblock crc mismatch: stored {stored_crc:#x} != computed {expected_crc:#x}"
            )));
        }
        if cur.rest().iter().any(|&b| b != 0) {
            return Err(FormatError::Corrupt("non-zero superblock padding".into()));
        }
        Ok(Self { version, sector_size, wal_id, segment_bytes, flags })
    }
}

/// RocksDB-inspired predecessor continuity metadata recorded in every segment header.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PredecessorInfo {
    /// Predecessor segment sequence number (0 for the first segment in a WAL).
    pub seq: u64,
    /// Sector offset (1-based) immediately past the last valid batch frame in the predecessor.
    pub end_sector: u64,
    /// Header CRC32C of the predecessor's last batch frame (0 if predecessor had no batches).
    pub last_crc: u32,
}

/// Sector 0 of every `seg-<20d>.wal` segment file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SegmentHeader {
    pub version: u32,
    pub sector_size: u32,
    pub wal_id: [u8; 16],
    pub segment_seq: u64,
    pub segment_bytes: u64,
    pub predecessor: PredecessorInfo,
    pub flags: u32,
}

impl SegmentHeader {
    /// Encodes `self` into an exact 4096-byte sector with trailing zero padding and CRC32C.
    #[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
    pub fn encode(&self) -> [u8; SECTOR_SIZE] {
        let mut buf = [0u8; SECTOR_SIZE];
        if let Some(head) = buf.get_mut(..76) {
            if let Some(s) = head.get_mut(0..8) {
                s.copy_from_slice(&SEGMENT_MAGIC);
            }
            if let Some(s) = head.get_mut(8..12) {
                s.copy_from_slice(&self.version.to_le_bytes());
            }
            if let Some(s) = head.get_mut(12..16) {
                s.copy_from_slice(&self.sector_size.to_le_bytes());
            }
            if let Some(s) = head.get_mut(16..32) {
                s.copy_from_slice(&self.wal_id);
            }
            if let Some(s) = head.get_mut(32..40) {
                s.copy_from_slice(&self.segment_seq.to_le_bytes());
            }
            if let Some(s) = head.get_mut(40..48) {
                s.copy_from_slice(&self.segment_bytes.to_le_bytes());
            }
            if let Some(s) = head.get_mut(48..56) {
                s.copy_from_slice(&self.predecessor.seq.to_le_bytes());
            }
            if let Some(s) = head.get_mut(56..64) {
                s.copy_from_slice(&self.predecessor.end_sector.to_le_bytes());
            }
            if let Some(s) = head.get_mut(64..68) {
                s.copy_from_slice(&self.predecessor.last_crc.to_le_bytes());
            }
            if let Some(s) = head.get_mut(68..72) {
                s.copy_from_slice(&self.flags.to_le_bytes());
            }
            let crc = head.get(0..72).map(extent_frame::crc).unwrap_or(0);
            if let Some(s) = head.get_mut(72..76) {
                s.copy_from_slice(&crc.to_le_bytes());
            }
        }
        buf
    }

    /// Decodes and verifies an untrusted 4096-byte segment header sector.
    #[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
    pub fn decode(bytes: &[u8]) -> Result<Self, FormatError> {
        if bytes.len() != SECTOR_SIZE {
            return Err(FormatError::Corrupt(format!(
                "segment header length {} != {SECTOR_SIZE}",
                bytes.len()
            )));
        }
        let mut cur = Cursor::new(bytes);
        let magic = cur
            .array::<8>()
            .ok_or_else(|| FormatError::Corrupt("truncated segment magic".into()))?;
        if magic != SEGMENT_MAGIC {
            return Err(FormatError::Corrupt(format!("bad segment magic {magic:?}")));
        }
        let version =
            cur.u32().ok_or_else(|| FormatError::Corrupt("truncated segment version".into()))?;
        let version = FORMAT.check(version)?;
        let sector_size =
            cur.u32().ok_or_else(|| FormatError::Corrupt("truncated sector_size".into()))?;
        if sector_size != SECTOR_SIZE as u32 {
            return Err(FormatError::Corrupt(format!(
                "unsupported segment sector size {sector_size}"
            )));
        }
        let wal_id =
            cur.array::<16>().ok_or_else(|| FormatError::Corrupt("truncated wal_id".into()))?;
        if !is_valid_wal_uuid(wal_id) {
            return Err(FormatError::Corrupt(format!(
                "invalid WAL UUIDv7 {}",
                format_wal_uuid(wal_id)
            )));
        }
        let segment_seq =
            cur.u64().ok_or_else(|| FormatError::Corrupt("truncated segment_seq".into()))?;
        if segment_seq == 0 || segment_seq == u64::MAX {
            return Err(FormatError::Corrupt(format!("invalid segment_seq {segment_seq}")));
        }
        let segment_bytes =
            cur.u64().ok_or_else(|| FormatError::Corrupt("truncated segment_bytes".into()))?;
        validate_segment_bytes(segment_bytes)?;
        let pred_seq =
            cur.u64().ok_or_else(|| FormatError::Corrupt("truncated pred_seq".into()))?;
        let pred_end_sector =
            cur.u64().ok_or_else(|| FormatError::Corrupt("truncated pred_end_sector".into()))?;
        let pred_last_crc =
            cur.u32().ok_or_else(|| FormatError::Corrupt("truncated pred_last_crc".into()))?;
        if pred_seq == 0 && (pred_end_sector != 0 || pred_last_crc != 0) {
            return Err(FormatError::Corrupt(
                "predecessor seq 0 with non-zero predecessor fields".into(),
            ));
        }
        if pred_seq != 0 && pred_seq >= segment_seq {
            return Err(FormatError::Corrupt(format!(
                "predecessor seq {pred_seq} >= segment_seq {segment_seq}"
            )));
        }
        let flags =
            cur.u32().ok_or_else(|| FormatError::Corrupt("truncated segment flags".into()))?;
        if flags != 0 {
            return Err(FormatError::Corrupt(format!("unknown segment flags {flags:#x}")));
        }
        let stored_crc =
            cur.u32().ok_or_else(|| FormatError::Corrupt("truncated segment crc".into()))?;
        let expected_crc = bytes
            .get(0..72)
            .map(extent_frame::crc)
            .ok_or_else(|| FormatError::Corrupt("truncated segment crc slice".into()))?;
        if stored_crc != expected_crc {
            return Err(FormatError::Corrupt(format!(
                "segment header crc mismatch: stored {stored_crc:#x} != computed {expected_crc:#x}"
            )));
        }
        if cur.rest().iter().any(|&b| b != 0) {
            return Err(FormatError::Corrupt("non-zero segment header padding".into()));
        }
        Ok(Self {
            version,
            sector_size,
            wal_id,
            segment_seq,
            segment_bytes,
            predecessor: PredecessorInfo {
                seq: pred_seq,
                end_sector: pred_end_sector,
                last_crc: pred_last_crc,
            },
            flags,
        })
    }
}

/// Chunking kind of an [`EntryWire`] record (allows commits larger than a segment's remaining
/// space to span seamlessly across frames and segment rolls, plus attachment reset boundaries and
/// bounded streaming commits).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum ChunkKind {
    Full = 1,
    First = 2,
    Middle = 3,
    Last = 4,
    /// Authenticated empty attachment boundary written before the first commit of a fresh
    /// attachment (`head.wal == None` or after detach), instructing recovery to discard any
    /// earlier entries for `cell` still pinned in older shared segments (review 899 #5289).
    Reset = 5,
    /// One bounded encrypted [`WalCommitPayload::ExtentSlice`] part of a streamed large commit
    /// (`part_idx = 0, 1, ...`; review 899 #5299).
    StreamPart = 6,
    /// Atomic end-of-commit [`WalCommitPayload::CommitTail`] finalizing a streamed large commit
    /// (`part_idx` equals the count of preceding `StreamPart` records; review 899 #5299).
    StreamEnd = 7,
}

impl ChunkKind {
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            1 => Some(Self::Full),
            2 => Some(Self::First),
            3 => Some(Self::Middle),
            4 => Some(Self::Last),
            5 => Some(Self::Reset),
            6 => Some(Self::StreamPart),
            7 => Some(Self::StreamEnd),
            _ => None,
        }
    }
}

/// Decoded header of a 4 KiB-aligned batch frame written inside a WAL segment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BatchHeader {
    pub version: u32,
    pub flags: u32,
    pub wal_id: [u8; 16],
    pub segment_seq: u64,
    pub batch_seq: u64,
    pub record_count: u32,
    pub payload_len: u32,
    pub payload_crc: u32,
    pub header_crc: u32,
}

impl BatchHeader {
    /// Total 4 KiB-aligned byte length occupied by this batch frame on disk.
    #[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
    pub fn frame_bytes(&self) -> Result<usize, FormatError> {
        let raw = BATCH_HEADER_LEN
            .checked_add(usize::try_from(self.payload_len).map_err(|_| {
                FormatError::Corrupt(format!("payload_len overflow: {}", self.payload_len))
            })?)
            .ok_or_else(|| FormatError::Corrupt("batch frame length overflow".into()))?;
        let aligned = align_up_sector(raw)?;
        if aligned > MAX_BATCH_FRAME_BYTES {
            return Err(FormatError::Corrupt(format!(
                "batch frame {aligned} bytes exceeds MAX_BATCH_FRAME_BYTES ({MAX_BATCH_FRAME_BYTES})"
            )));
        }
        Ok(aligned)
    }

    /// Number of 4 KiB sectors occupied by this batch frame.
    #[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
    pub fn frame_sectors(&self) -> Result<u64, FormatError> {
        let bytes = self.frame_bytes()?;
        Ok((bytes / SECTOR_SIZE) as u64)
    }

    /// Whether `bytes` begin with a batch header the WAL `wal_id` wrote whole, whatever its
    /// other fields say: the magic, `wal_id`, and a CRC32C over the header that matches. Stale
    /// payload can spell the magic (a tenant ID), and even match the CRC by chance (a random
    /// salt, 2^-32), but not also name the WAL's UUIDv7 as well. So a header of the WAL that this
    /// build cannot [`decode`](Self::decode) (an unknown version or flag) is told from stale
    /// bytes and refused by name.
    #[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
    pub fn written_by(bytes: &[u8], wal_id: [u8; 16]) -> bool {
        let (Some(covered), Some(stored), Some(id)) = (
            bytes.get(..BATCH_HEADER_CRC_AT),
            bytes.get(BATCH_HEADER_CRC_AT..BATCH_HEADER_LEN),
            bytes.get(BATCH_HEADER_WAL_ID),
        ) else {
            return false;
        };
        bytes.starts_with(&BATCH_MAGIC)
            && id == wal_id
            && stored == extent_frame::crc(covered).to_le_bytes()
    }

    /// Decodes and validates a 64-byte batch frame header (checking magic, version, flags,
    /// UUIDv7, record count, and header CRC32C).
    #[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
    pub fn decode(bytes: &[u8]) -> Result<Self, FormatError> {
        if bytes.len() < BATCH_HEADER_LEN {
            return Err(FormatError::Corrupt("truncated batch header".into()));
        }
        let mut cur = Cursor::new(bytes);
        let magic =
            cur.array::<8>().ok_or_else(|| FormatError::Corrupt("truncated batch magic".into()))?;
        if magic != BATCH_MAGIC {
            return Err(FormatError::Corrupt(format!("bad batch magic {magic:?}")));
        }
        let version =
            cur.u32().ok_or_else(|| FormatError::Corrupt("truncated batch version".into()))?;
        let version = FORMAT.check(version)?;
        let flags =
            cur.u32().ok_or_else(|| FormatError::Corrupt("truncated batch flags".into()))?;
        if flags != 0 {
            return Err(FormatError::Corrupt(format!("unknown batch flags {flags:#x}")));
        }
        let wal_id = cur
            .array::<16>()
            .ok_or_else(|| FormatError::Corrupt("truncated batch wal_id".into()))?;
        if !is_valid_wal_uuid(wal_id) {
            return Err(FormatError::Corrupt("invalid batch WAL UUIDv7".into()));
        }
        let segment_seq =
            cur.u64().ok_or_else(|| FormatError::Corrupt("truncated batch segment_seq".into()))?;
        if segment_seq == 0 || segment_seq == u64::MAX {
            return Err(FormatError::Corrupt(format!("invalid batch segment_seq {segment_seq}")));
        }
        let batch_seq =
            cur.u64().ok_or_else(|| FormatError::Corrupt("truncated batch_seq".into()))?;
        if batch_seq == 0 || batch_seq == u64::MAX {
            return Err(FormatError::Corrupt(format!("invalid batch_seq {batch_seq}")));
        }
        let record_count =
            cur.u32().ok_or_else(|| FormatError::Corrupt("truncated record_count".into()))?;
        if record_count == 0 || record_count > MAX_BATCH_RECORDS {
            return Err(FormatError::Corrupt(format!("invalid record_count {record_count}")));
        }
        let payload_len =
            cur.u32().ok_or_else(|| FormatError::Corrupt("truncated payload_len".into()))?;
        let payload_crc =
            cur.u32().ok_or_else(|| FormatError::Corrupt("truncated payload_crc".into()))?;
        let header_crc =
            cur.u32().ok_or_else(|| FormatError::Corrupt("truncated header_crc".into()))?;
        let expected_crc = bytes
            .get(..BATCH_HEADER_CRC_AT)
            .map(extent_frame::crc)
            .ok_or_else(|| FormatError::Corrupt("truncated batch header crc slice".into()))?;
        if header_crc != expected_crc {
            return Err(FormatError::Corrupt(format!(
                "batch header crc mismatch: stored {header_crc:#x} != computed {expected_crc:#x}"
            )));
        }
        Ok(Self {
            version,
            flags,
            wal_id,
            segment_seq,
            batch_seq,
            record_count,
            payload_len,
            payload_crc,
            header_crc,
        })
    }
}

/// Encrypted entry record stored inside a [`BatchFrame`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EntryWire {
    pub cell: CellId,
    pub head_epoch: u64,
    pub commit_seq: u64,
    pub key_id: KeyId,
    pub kind: ChunkKind,
    pub part_idx: u32,
    pub salt: Salt,
    pub tag: [u8; TAG_LEN],
    pub ciphertext: Vec<u8>,
}

impl EntryWire {
    /// Total encoded byte length of this entry inside a batch payload.
    #[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
    pub fn encoded_len(&self) -> Result<usize, FormatError> {
        ENTRY_HEADER_LEN
            .checked_add(self.ciphertext.len())
            .ok_or_else(|| FormatError::Corrupt("entry length overflow".into()))
    }

    /// Appends the wire encoding of `self` to `out`.
    pub fn encode_into(&self, out: &mut Vec<u8>) -> Result<(), FormatError> {
        let len = self.encoded_len()?;
        let start = out.len();
        out.resize(start + len, 0);
        let written = self.encode_into_slice(&mut out[start..])?;
        debug_assert_eq!(written, len);
        Ok(())
    }

    /// Writes the wire encoding of `self` directly into `dst`, returning bytes written.
    #[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
    pub fn encode_into_slice(&self, dst: &mut [u8]) -> Result<usize, FormatError> {
        let cipher_len = u32::try_from(self.ciphertext.len())
            .map_err(|_| FormatError::Corrupt("entry ciphertext exceeds u32".into()))?;
        let total = self.encoded_len()?;
        let out = dst
            .get_mut(..total)
            .ok_or_else(|| FormatError::Corrupt("entry destination buffer too short".into()))?;
        let (hdr, body) = out
            .split_at_mut_checked(ENTRY_HEADER_LEN)
            .ok_or_else(|| FormatError::Corrupt("entry header slice too short".into()))?;
        if let Some(s) = hdr.get_mut(0..8) {
            s.copy_from_slice(&self.cell.tenant.to_le_bytes());
        }
        if let Some(s) = hdr.get_mut(8..16) {
            s.copy_from_slice(&self.cell.id.to_le_bytes());
        }
        if let Some(s) = hdr.get_mut(16..24) {
            s.copy_from_slice(&self.head_epoch.to_le_bytes());
        }
        if let Some(s) = hdr.get_mut(24..32) {
            s.copy_from_slice(&self.commit_seq.to_le_bytes());
        }
        if let Some(s) = hdr.get_mut(32..40) {
            s.copy_from_slice(&self.key_id.cell.to_le_bytes());
        }
        if let Some(s) = hdr.get_mut(40..44) {
            s.copy_from_slice(&self.key_id.generation.to_le_bytes());
        }
        if let Some(b) = hdr.get_mut(44) {
            *b = self.kind as u8;
        }
        if let Some(s) = hdr.get_mut(45..48) {
            s.fill(0);
        }
        if let Some(s) = hdr.get_mut(48..52) {
            s.copy_from_slice(&self.part_idx.to_le_bytes());
        }
        if let Some(s) = hdr.get_mut(52..56) {
            s.copy_from_slice(&cipher_len.to_le_bytes());
        }
        if let Some(s) = hdr.get_mut(56..56 + SALT_LEN) {
            s.copy_from_slice(&self.salt.0);
        }
        if let Some(s) = hdr.get_mut(56 + SALT_LEN..ENTRY_HEADER_LEN) {
            s.copy_from_slice(&self.tag);
        }
        body.copy_from_slice(&self.ciphertext);
        Ok(total)
    }

    /// Decodes one [`EntryWire`] from `cur` with strict bounds and invariant checks.
    #[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
    pub fn decode_from(cur: &mut Cursor<'_>) -> Result<Self, FormatError> {
        let tenant =
            cur.u64().ok_or_else(|| FormatError::Corrupt("truncated cell tenant".into()))?;
        let id = cur.u64().ok_or_else(|| FormatError::Corrupt("truncated cell id".into()))?;
        let head_epoch =
            cur.u64().ok_or_else(|| FormatError::Corrupt("truncated head_epoch".into()))?;
        if head_epoch == 0 {
            return Err(FormatError::Corrupt("entry head_epoch is 0".into()));
        }
        let commit_seq =
            cur.u64().ok_or_else(|| FormatError::Corrupt("truncated commit_seq".into()))?;
        if commit_seq == 0 {
            return Err(FormatError::Corrupt("entry commit_seq is 0".into()));
        }
        let key_cell =
            cur.u64().ok_or_else(|| FormatError::Corrupt("truncated key_id.cell".into()))?;
        let key_generation =
            cur.u32().ok_or_else(|| FormatError::Corrupt("truncated key_id.generation".into()))?;
        let raw_kind =
            cur.u8().ok_or_else(|| FormatError::Corrupt("truncated chunk kind".into()))?;
        let kind = ChunkKind::from_u8(raw_kind)
            .ok_or_else(|| FormatError::Corrupt(format!("invalid chunk kind {raw_kind}")))?;
        let reserved = cur
            .array::<3>()
            .ok_or_else(|| FormatError::Corrupt("truncated reserved bytes".into()))?;
        if reserved != [0u8; 3] {
            return Err(FormatError::Corrupt(format!(
                "non-zero entry reserved bytes {reserved:?}"
            )));
        }
        let part_idx =
            cur.u32().ok_or_else(|| FormatError::Corrupt("truncated part_idx".into()))?;
        match kind {
            ChunkKind::Full | ChunkKind::First | ChunkKind::Reset if part_idx != 0 => {
                return Err(FormatError::Corrupt(format!(
                    "{kind:?} chunk must have part_idx 0, found {part_idx}"
                )));
            }
            ChunkKind::Middle | ChunkKind::Last if part_idx == 0 => {
                return Err(FormatError::Corrupt(format!(
                    "{kind:?} chunk must have part_idx >= 1"
                )));
            }
            _ => {}
        }
        let cipher_len =
            cur.u32().ok_or_else(|| FormatError::Corrupt("truncated cipher_len".into()))?;
        let cipher_len = usize::try_from(cipher_len)
            .map_err(|_| FormatError::Corrupt("cipher_len exceeds usize".into()))?;
        if kind == ChunkKind::Reset && cipher_len != 0 {
            return Err(FormatError::Corrupt(format!(
                "Reset chunk must have empty ciphertext, found {cipher_len}"
            )));
        }
        if cipher_len > MAX_COMMIT_PAYLOAD_BYTES {
            return Err(FormatError::Corrupt(format!(
                "entry ciphertext length {cipher_len} exceeds limit {MAX_COMMIT_PAYLOAD_BYTES}"
            )));
        }
        let salt = Salt(
            cur.array::<SALT_LEN>().ok_or_else(|| FormatError::Corrupt("truncated salt".into()))?,
        );
        let tag = cur
            .array::<TAG_LEN>()
            .ok_or_else(|| FormatError::Corrupt("truncated aead tag".into()))?;
        let ciphertext = cur
            .take(cipher_len)
            .ok_or_else(|| FormatError::Corrupt("truncated ciphertext".into()))?
            .to_vec();
        Ok(Self {
            cell: CellId { tenant, id },
            head_epoch,
            commit_seq,
            key_id: KeyId { cell: key_cell, generation: key_generation },
            kind,
            part_idx,
            salt,
            tag,
            ciphertext,
        })
    }
}

/// Encodes a batch frame directly into a 4 KiB-aligned thread-local pooled `direct::Buffer`
/// without cloning `EntryWire`s or needing an `O_DIRECT` bounce copy.
#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
pub fn encode_batch_frame_aligned(
    wal_id: [u8; 16],
    segment_seq: u64,
    batch_seq: u64,
    entries: &[&EntryWire],
) -> Result<(bucket_cell::direct::Buffer, u32), FormatError> {
    if entries.is_empty() {
        return Err(FormatError::Corrupt("empty batch frame".into()));
    }
    let record_count = u32::try_from(entries.len())
        .ok()
        .filter(|&n| n <= MAX_BATCH_RECORDS)
        .ok_or_else(|| FormatError::Corrupt("too many entries in batch frame".into()))?;
    let mut payload_len: usize = 0;
    for entry in entries {
        payload_len = payload_len
            .checked_add(entry.encoded_len()?)
            .ok_or_else(|| FormatError::Corrupt("batch payload length overflow".into()))?;
    }
    let payload_len_u32 = u32::try_from(payload_len)
        .map_err(|_| FormatError::Corrupt("batch payload exceeds u32".into()))?;
    let total_raw = BATCH_HEADER_LEN
        .checked_add(payload_len)
        .ok_or_else(|| FormatError::Corrupt("batch frame raw length overflow".into()))?;
    let aligned_len = align_up_sector(total_raw)?;
    if aligned_len > MAX_BATCH_FRAME_BYTES {
        return Err(FormatError::Corrupt(format!(
            "batch frame {aligned_len} bytes exceeds MAX_BATCH_FRAME_BYTES ({MAX_BATCH_FRAME_BYTES})"
        )));
    }
    let mut buf = bucket_cell::direct::Buffer::new(aligned_len);
    let out = buf.bytes_mut();
    let mut pos = BATCH_HEADER_LEN;
    for entry in entries {
        let rest = out
            .get_mut(pos..total_raw)
            .ok_or_else(|| FormatError::Corrupt("batch payload cursor out of bounds".into()))?;
        let n = entry.encode_into_slice(rest)?;
        pos = pos
            .checked_add(n)
            .ok_or_else(|| FormatError::Corrupt("batch payload cursor overflow".into()))?;
    }
    if let Some(pad) = out.get_mut(total_raw..aligned_len) {
        pad.fill(0);
    }
    let payload_crc = out
        .get(BATCH_HEADER_LEN..total_raw)
        .map(extent_frame::crc)
        .ok_or_else(|| FormatError::Corrupt("batch payload slice invalid".into()))?;
    if let Some(hdr) = out.get_mut(0..BATCH_HEADER_LEN) {
        if let Some(s) = hdr.get_mut(0..8) {
            s.copy_from_slice(&BATCH_MAGIC);
        }
        if let Some(s) = hdr.get_mut(8..12) {
            s.copy_from_slice(&FORMAT.current.to_le_bytes());
        }
        if let Some(s) = hdr.get_mut(12..16) {
            s.copy_from_slice(&0u32.to_le_bytes());
        }
        if let Some(s) = hdr.get_mut(16..32) {
            s.copy_from_slice(&wal_id);
        }
        if let Some(s) = hdr.get_mut(32..40) {
            s.copy_from_slice(&segment_seq.to_le_bytes());
        }
        if let Some(s) = hdr.get_mut(40..48) {
            s.copy_from_slice(&batch_seq.to_le_bytes());
        }
        if let Some(s) = hdr.get_mut(48..52) {
            s.copy_from_slice(&record_count.to_le_bytes());
        }
        if let Some(s) = hdr.get_mut(52..56) {
            s.copy_from_slice(&payload_len_u32.to_le_bytes());
        }
        if let Some(s) = hdr.get_mut(56..60) {
            s.copy_from_slice(&payload_crc.to_le_bytes());
        }
    }
    let header_crc = out
        .get(0..60)
        .map(extent_frame::crc)
        .ok_or_else(|| FormatError::Corrupt("batch header crc slice invalid".into()))?;
    if let Some(s) = out.get_mut(60..64) {
        s.copy_from_slice(&header_crc.to_le_bytes());
    }
    Ok((buf, header_crc))
}

/// Encodes a batch frame into a 4 KiB-aligned buffer and returns `(frame_bytes, header_crc)`.
#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
pub fn encode_batch_frame(
    wal_id: [u8; 16],
    segment_seq: u64,
    batch_seq: u64,
    entries: &[EntryWire],
) -> Result<(Vec<u8>, u32), FormatError> {
    let refs: Vec<&EntryWire> = entries.iter().collect();
    let (buf, crc) = encode_batch_frame_aligned(wal_id, segment_seq, batch_seq, &refs)?;
    Ok((buf.bytes().to_vec(), crc))
}

/// Decodes and validates a full 4 KiB-aligned batch frame starting at `bytes[0..]`, returning
/// `(header, entries, frame_bytes_consumed)`.
#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
pub fn decode_batch_frame(
    bytes: &[u8],
) -> Result<(BatchHeader, Vec<EntryWire>, usize), FormatError> {
    let header = BatchHeader::decode(bytes)?;
    let frame_bytes = header.frame_bytes()?;
    let frame = bytes.get(..frame_bytes).ok_or_else(|| {
        FormatError::Corrupt(format!(
            "truncated batch frame: need {frame_bytes} bytes, have {}",
            bytes.len()
        ))
    })?;
    let payload_len = usize::try_from(header.payload_len)
        .map_err(|_| FormatError::Corrupt("payload_len overflow".into()))?;
    let payload_end = BATCH_HEADER_LEN
        .checked_add(payload_len)
        .ok_or_else(|| FormatError::Corrupt("payload end overflow".into()))?;
    let payload = frame
        .get(BATCH_HEADER_LEN..payload_end)
        .ok_or_else(|| FormatError::Corrupt("batch payload out of bounds".into()))?;
    let computed_crc = extent_frame::crc(payload);
    if computed_crc != header.payload_crc {
        return Err(FormatError::Corrupt(format!(
            "batch payload crc mismatch: stored {:#x} != computed {computed_crc:#x}",
            header.payload_crc
        )));
    }
    let padding = frame
        .get(payload_end..frame_bytes)
        .ok_or_else(|| FormatError::Corrupt("batch padding out of bounds".into()))?;
    if padding.iter().any(|&b| b != 0) {
        return Err(FormatError::Corrupt("non-zero batch frame padding".into()));
    }
    let mut cur = Cursor::new(payload);
    let mut entries = Vec::with_capacity(usize::try_from(header.record_count).unwrap_or(0));
    for _ in 0..header.record_count {
        entries.push(EntryWire::decode_from(&mut cur)?);
    }
    if !cur.is_empty() {
        return Err(FormatError::Corrupt(format!(
            "trailing {} bytes in batch payload",
            cur.rest().len()
        )));
    }
    Ok((header, entries, frame_bytes))
}

/// Lightweight entry header metadata returned by [`scan_batch_frame_meta`] without allocating or
/// copying entry ciphertext bytes (review 916 #5354).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScannedEntryMeta {
    pub cell: CellId,
    pub head_epoch: u64,
    pub commit_seq: u64,
    pub key_id: KeyId,
    pub kind: ChunkKind,
    pub part_idx: u32,
    pub salt: Salt,
    /// Byte offset of this [`EntryWire`] record relative to the start of its batch frame.
    pub rel_offset: u64,
    /// Total wire byte length of this [`EntryWire`] record (`ENTRY_HEADER_LEN + cipher_len`).
    pub entry_len: usize,
}

impl EntryWire {
    /// Parses and validates one [`EntryWire`] header from `cur`, advancing past its ciphertext
    /// WITHOUT copying ciphertext bytes (review 916 #5354).
    #[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
    pub fn decode_meta_from(
        cur: &mut Cursor<'_>,
        rel_offset: u64,
    ) -> Result<ScannedEntryMeta, FormatError> {
        let tenant =
            cur.u64().ok_or_else(|| FormatError::Corrupt("truncated cell tenant".into()))?;
        let id = cur.u64().ok_or_else(|| FormatError::Corrupt("truncated cell id".into()))?;
        let head_epoch =
            cur.u64().ok_or_else(|| FormatError::Corrupt("truncated head_epoch".into()))?;
        if head_epoch == 0 {
            return Err(FormatError::Corrupt("entry head_epoch is 0".into()));
        }
        let commit_seq =
            cur.u64().ok_or_else(|| FormatError::Corrupt("truncated commit_seq".into()))?;
        if commit_seq == 0 {
            return Err(FormatError::Corrupt("entry commit_seq is 0".into()));
        }
        let key_cell =
            cur.u64().ok_or_else(|| FormatError::Corrupt("truncated key_id.cell".into()))?;
        let key_generation =
            cur.u32().ok_or_else(|| FormatError::Corrupt("truncated key_id.generation".into()))?;
        let raw_kind =
            cur.u8().ok_or_else(|| FormatError::Corrupt("truncated chunk kind".into()))?;
        let kind = ChunkKind::from_u8(raw_kind)
            .ok_or_else(|| FormatError::Corrupt(format!("invalid chunk kind {raw_kind}")))?;
        let reserved = cur
            .array::<3>()
            .ok_or_else(|| FormatError::Corrupt("truncated reserved bytes".into()))?;
        if reserved != [0u8; 3] {
            return Err(FormatError::Corrupt(format!(
                "non-zero entry reserved bytes {reserved:?}"
            )));
        }
        let part_idx =
            cur.u32().ok_or_else(|| FormatError::Corrupt("truncated part_idx".into()))?;
        match kind {
            ChunkKind::Full | ChunkKind::First | ChunkKind::Reset if part_idx != 0 => {
                return Err(FormatError::Corrupt(format!(
                    "{kind:?} chunk must have part_idx 0, found {part_idx}"
                )));
            }
            ChunkKind::Middle | ChunkKind::Last if part_idx == 0 => {
                return Err(FormatError::Corrupt(format!(
                    "{kind:?} chunk must have part_idx >= 1"
                )));
            }
            _ => {}
        }
        let cipher_len =
            cur.u32().ok_or_else(|| FormatError::Corrupt("truncated cipher_len".into()))?;
        let cipher_len = usize::try_from(cipher_len)
            .map_err(|_| FormatError::Corrupt("cipher_len exceeds usize".into()))?;
        if kind == ChunkKind::Reset && cipher_len != 0 {
            return Err(FormatError::Corrupt(format!(
                "Reset chunk must have empty ciphertext, found {cipher_len}"
            )));
        }
        if cipher_len > MAX_COMMIT_PAYLOAD_BYTES {
            return Err(FormatError::Corrupt(format!(
                "entry ciphertext length {cipher_len} exceeds limit {MAX_COMMIT_PAYLOAD_BYTES}"
            )));
        }
        let salt = Salt(
            cur.array::<SALT_LEN>().ok_or_else(|| FormatError::Corrupt("truncated salt".into()))?,
        );
        let _tag = cur
            .array::<TAG_LEN>()
            .ok_or_else(|| FormatError::Corrupt("truncated aead tag".into()))?;
        let _ciphertext = cur
            .take(cipher_len)
            .ok_or_else(|| FormatError::Corrupt("truncated ciphertext".into()))?;
        let entry_len = ENTRY_HEADER_LEN
            .checked_add(cipher_len)
            .ok_or_else(|| FormatError::Corrupt("entry length overflow".into()))?;
        Ok(ScannedEntryMeta {
            cell: CellId { tenant, id },
            head_epoch,
            commit_seq,
            key_id: KeyId { cell: key_cell, generation: key_generation },
            kind,
            part_idx,
            salt,
            rel_offset,
            entry_len,
        })
    }
}

/// Validates a full 4 KiB-aligned batch frame (header CRC, payload CRC, zero padding, and all
/// entry wire headers) and returns lightweight [`ScannedEntryMeta`] locators WITHOUT copying any
/// ciphertext bytes (review 916 #5354).
#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
pub fn scan_batch_frame_meta(
    bytes: &[u8],
) -> Result<(BatchHeader, Vec<ScannedEntryMeta>, usize), FormatError> {
    let header = BatchHeader::decode(bytes)?;
    let frame_bytes = header.frame_bytes()?;
    let frame = bytes.get(..frame_bytes).ok_or_else(|| {
        FormatError::Corrupt(format!(
            "truncated batch frame: need {frame_bytes} bytes, have {}",
            bytes.len()
        ))
    })?;
    let payload_len = usize::try_from(header.payload_len)
        .map_err(|_| FormatError::Corrupt("payload_len overflow".into()))?;
    let payload_end = BATCH_HEADER_LEN
        .checked_add(payload_len)
        .ok_or_else(|| FormatError::Corrupt("payload end overflow".into()))?;
    let payload = frame
        .get(BATCH_HEADER_LEN..payload_end)
        .ok_or_else(|| FormatError::Corrupt("batch payload out of bounds".into()))?;
    let computed_crc = extent_frame::crc(payload);
    if computed_crc != header.payload_crc {
        return Err(FormatError::Corrupt(format!(
            "batch payload crc mismatch: stored {:#x} != computed {computed_crc:#x}",
            header.payload_crc
        )));
    }
    let padding = frame
        .get(payload_end..frame_bytes)
        .ok_or_else(|| FormatError::Corrupt("batch padding out of bounds".into()))?;
    if padding.iter().any(|&b| b != 0) {
        return Err(FormatError::Corrupt("non-zero batch frame padding".into()));
    }
    let mut cur = Cursor::new(payload);
    let mut metas = Vec::with_capacity(usize::try_from(header.record_count).unwrap_or(0));
    let mut rel_offset = BATCH_HEADER_LEN as u64;
    for _ in 0..header.record_count {
        let meta = EntryWire::decode_meta_from(&mut cur, rel_offset)?;
        rel_offset = rel_offset
            .checked_add(meta.entry_len as u64)
            .ok_or_else(|| FormatError::Corrupt("WAL relative offset overflow".into()))?;
        metas.push(meta);
    }
    if !cur.is_empty() {
        return Err(FormatError::Corrupt(format!(
            "trailing {} bytes in batch payload",
            cur.rest().len()
        )));
    }
    Ok((header, metas, frame_bytes))
}

/// Plaintext commit payload serialized with `bincode` inside encrypted [`EntryWire`] chunk(s).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TypeFingerprint)]
pub enum WalCommitPayload {
    /// A regular cell data commit: sealed extents written, extents freed, optional new root,
    /// optional capacity change, and `next_sequence`.
    Data {
        extents: Vec<(ExtentId, Vec<u8>)>,
        frees: Vec<ExtentId>,
        root: Option<Vec<u8>>,
        capacity: Option<u64>,
        next_sequence: u64,
    },
    /// A version cut commit (`LocalCell::commit_version`).
    Version { cut: NewVersion, capacity: Option<u64>, next_sequence: u64 },
    /// One bounded extent slice inside a streamed large commit (`ChunkKind::StreamPart`,
    /// review 899 #5299).
    ExtentSlice { extent: ExtentId, offset: u64, data: Vec<u8> },
    /// Atomic end-of-commit metadata finalizing a streamed large commit (`ChunkKind::StreamEnd`,
    /// review 899 #5299).
    CommitTail {
        frees: Vec<ExtentId>,
        root: Option<Vec<u8>>,
        capacity: Option<u64>,
        next_sequence: u64,
    },
    /// One bounded slice of freed extent IDs inside a streamed commit (`ChunkKind::StreamPart`,
    /// emitted BEFORE `ExtentSlice` parts so replacement writes on a full cell see freed space
    /// immediately; review 916 #5347, #5353).
    FreeSlice { frees: Vec<ExtentId> },
}

impl WalCommitPayload {
    /// Serializes `self` with deterministic fixint `bincode`.
    pub fn encode(&self) -> Result<Vec<u8>, FormatError> {
        let bytes = bincode::DefaultOptions::new()
            .with_fixint_encoding()
            .serialize(self)
            .map_err(|err| FormatError::Corrupt(err.to_string()))?;
        if bytes.len() > MAX_COMMIT_PAYLOAD_BYTES {
            return Err(FormatError::Corrupt(format!(
                "commit payload {} bytes exceeds limit {MAX_COMMIT_PAYLOAD_BYTES}",
                bytes.len()
            )));
        }
        Ok(bytes)
    }

    /// Deserializes untrusted decrypted commit payload bytes with a strict size bound and
    /// trailing-byte rejection.
    pub fn decode(bytes: &[u8]) -> Result<Self, FormatError> {
        if bytes.len() > MAX_COMMIT_PAYLOAD_BYTES {
            return Err(FormatError::Corrupt(format!(
                "commit payload {} bytes exceeds limit {MAX_COMMIT_PAYLOAD_BYTES}",
                bytes.len()
            )));
        }
        bincode::DefaultOptions::new()
            .with_fixint_encoding()
            .with_limit(MAX_COMMIT_PAYLOAD_BYTES as u64)
            .reject_trailing_bytes()
            .deserialize(bytes)
            .map_err(|err| FormatError::Corrupt(err.to_string()))
    }
}

/// Error returned by [`encode_data_payload_direct`], separating format limit errors from caller
/// extent-read failures.
pub enum DirectEncodeError<E> {
    Format(FormatError),
    Read(E),
}

/// Computes the exact fixint `bincode` encoded byte length of a [`WalCommitPayload::Data`] commit.
#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
pub fn data_payload_encoded_len(
    extents: &[(ExtentId, u64)],
    frees: &[ExtentId],
    root: Option<&[u8]>,
    capacity: Option<u64>,
) -> Result<usize, FormatError> {
    let mut total: usize = 4 + 8 + 8 + 1 + 1 + 8;
    for &(_, len) in extents {
        let len_usize = usize::try_from(len)
            .map_err(|_| FormatError::Corrupt(format!("extent length {len} exceeds usize")))?;
        total = total
            .checked_add(24)
            .and_then(|v| v.checked_add(len_usize))
            .ok_or_else(|| FormatError::Corrupt("payload overflow".into()))?;
    }
    let frees_bytes =
        frees.len().checked_mul(16).ok_or_else(|| FormatError::Corrupt("frees overflow".into()))?;
    total = total
        .checked_add(frees_bytes)
        .ok_or_else(|| FormatError::Corrupt("payload overflow".into()))?;
    if let Some(r) = root {
        total = total
            .checked_add(8)
            .and_then(|v| v.checked_add(r.len()))
            .ok_or_else(|| FormatError::Corrupt("payload overflow".into()))?;
    }
    if capacity.is_some() {
        total =
            total.checked_add(8).ok_or_else(|| FormatError::Corrupt("payload overflow".into()))?;
    }
    if total > MAX_COMMIT_PAYLOAD_BYTES {
        return Err(FormatError::Corrupt(format!(
            "commit payload {total} bytes exceeds limit {MAX_COMMIT_PAYLOAD_BYTES}"
        )));
    }
    Ok(total)
}

#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
fn write_data_payload_into<E>(
    out: &mut [u8],
    extents: &[(ExtentId, u64)],
    frees: &[ExtentId],
    root: Option<&[u8]>,
    capacity: Option<u64>,
    next_sequence: u64,
    mut read_extent: impl FnMut(ExtentId, &mut [u8]) -> Result<(), E>,
) -> Result<(), DirectEncodeError<E>> {
    let mut pos: usize = 0;
    let put = |out: &mut [u8], pos: &mut usize, src: &[u8]| -> Result<(), DirectEncodeError<E>> {
        let end = pos.checked_add(src.len()).ok_or_else(|| {
            DirectEncodeError::Format(FormatError::Corrupt("cursor overflow".into()))
        })?;
        let dst = out.get_mut(*pos..end).ok_or_else(|| {
            DirectEncodeError::Format(FormatError::Corrupt("buffer overrun".into()))
        })?;
        dst.copy_from_slice(src);
        *pos = end;
        Ok(())
    };

    put(out, &mut pos, &0u32.to_le_bytes())?; // WalCommitPayload::Data variant 0
    put(out, &mut pos, &(extents.len() as u64).to_le_bytes())?;
    for &(extent, len) in extents {
        put(out, &mut pos, &extent.cell.to_le_bytes())?;
        put(out, &mut pos, &extent.sequence.to_le_bytes())?;
        put(out, &mut pos, &len.to_le_bytes())?;
        let len_usize = usize::try_from(len).map_err(|_| {
            DirectEncodeError::Format(FormatError::Corrupt("extent len exceeds usize".into()))
        })?;
        let end = pos.checked_add(len_usize).ok_or_else(|| {
            DirectEncodeError::Format(FormatError::Corrupt("cursor overflow".into()))
        })?;
        let dst = out.get_mut(pos..end).ok_or_else(|| {
            DirectEncodeError::Format(FormatError::Corrupt("buffer overrun".into()))
        })?;
        read_extent(extent, dst).map_err(DirectEncodeError::Read)?;
        pos = end;
    }
    put(out, &mut pos, &(frees.len() as u64).to_le_bytes())?;
    for &free in frees {
        put(out, &mut pos, &free.cell.to_le_bytes())?;
        put(out, &mut pos, &free.sequence.to_le_bytes())?;
    }
    match root {
        None => put(out, &mut pos, &[0u8])?,
        Some(r) => {
            put(out, &mut pos, &[1u8])?;
            put(out, &mut pos, &(r.len() as u64).to_le_bytes())?;
            put(out, &mut pos, r)?;
        }
    }
    match capacity {
        None => put(out, &mut pos, &[0u8])?,
        Some(cap) => {
            put(out, &mut pos, &[1u8])?;
            put(out, &mut pos, &cap.to_le_bytes())?;
        }
    }
    put(out, &mut pos, &next_sequence.to_le_bytes())?;
    debug_assert_eq!(pos, out.len());
    Ok(())
}

/// Directly encodes a [`WalCommitPayload::Data`] commit in exact deterministic fixint `bincode`
/// wire format into a single pre-sized `Vec<u8>`, letting `read_extent` fill each extent's slice
/// in place without intermediate per-extent `Vec<u8>` allocations or a second serialization copy.
#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
pub fn encode_data_payload_direct<E>(
    extents: &[(ExtentId, u64)],
    frees: &[ExtentId],
    root: Option<&[u8]>,
    capacity: Option<u64>,
    next_sequence: u64,
    read_extent: impl FnMut(ExtentId, &mut [u8]) -> Result<(), E>,
) -> Result<Vec<u8>, DirectEncodeError<E>> {
    let total = data_payload_encoded_len(extents, frees, root, capacity)
        .map_err(DirectEncodeError::Format)?;
    let mut out = vec![0u8; total];
    write_data_payload_into(&mut out, extents, frees, root, capacity, next_sequence, read_extent)?;
    Ok(out)
}

/// One single-entry [`ChunkKind::Full`] batch frame encoded, AES-256-GCM sealed in place, and
/// CRC32C-summed directly inside a single pooled 4 KiB-aligned [`bucket_cell::direct::Buffer`].
///
/// Eliminates the intermediate plaintext `Vec<u8>` zero-fill/allocation and the `EntryWire` ->
/// `direct::Buffer` copy on the uncontended single-commit hot path while remaining byte-for-byte
/// identical to [`encode_batch_frame_aligned`] on wire format v1.
pub struct PrebuiltFullFrame {
    pub buf: bucket_cell::direct::Buffer,
    pub cell: CellId,
    pub head_epoch: u64,
    pub commit_seq: u64,
    pub key_id: KeyId,
    pub salt: Salt,
    pub tag: [u8; TAG_LEN],
    pub entry_len: usize,
    pub payload_crc: u32,
}

impl PrebuiltFullFrame {
    /// Encodes `WalCommitPayload::Data`, encrypts it in place under `(dek, salt)`, writes the
    /// [`EntryWire`] header, pads the trailing sector bytes, and computes `payload_crc` all inside
    /// one pooled `direct::Buffer`. Returns `Ok(None)` if the payload exceeds `max_chunk_bytes` or
    /// `max_frame_bytes` (so the caller falls back to multi-chunk sealing).
    #[allow(clippy::too_many_arguments)]
    #[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
    pub fn build_data<E>(
        wal_id: [u8; 16],
        cell: CellId,
        head_epoch: u64,
        commit_seq: u64,
        (dek, key_id): (&Secret, KeyId),
        salt: Salt,
        max_chunk_bytes: usize,
        max_frame_bytes: usize,
        extents: &[(ExtentId, u64)],
        frees: &[ExtentId],
        root: Option<&[u8]>,
        capacity: Option<u64>,
        next_sequence: u64,
        read_extent: impl FnMut(ExtentId, &mut [u8]) -> Result<(), E>,
    ) -> Result<Option<Self>, DirectEncodeError<E>> {
        if head_epoch == 0 || commit_seq == 0 {
            return Err(DirectEncodeError::Format(FormatError::Corrupt(
                "head_epoch and commit_seq must be >= 1".into(),
            )));
        }
        let plain_len = data_payload_encoded_len(extents, frees, root, capacity)
            .map_err(DirectEncodeError::Format)?;
        if plain_len > max_chunk_bytes {
            return Ok(None);
        }
        let cipher_len_u32 = u32::try_from(plain_len).map_err(|_| {
            DirectEncodeError::Format(FormatError::Corrupt("entry ciphertext exceeds u32".into()))
        })?;
        let entry_len = ENTRY_HEADER_LEN.checked_add(plain_len).ok_or_else(|| {
            DirectEncodeError::Format(FormatError::Corrupt("entry length overflow".into()))
        })?;
        let total_raw = BATCH_HEADER_LEN.checked_add(entry_len).ok_or_else(|| {
            DirectEncodeError::Format(FormatError::Corrupt(
                "batch frame raw length overflow".into(),
            ))
        })?;
        let aligned_len = align_up_sector(total_raw).map_err(DirectEncodeError::Format)?;
        if aligned_len > max_frame_bytes || aligned_len > MAX_BATCH_FRAME_BYTES {
            return Ok(None);
        }
        let payload_start = BATCH_HEADER_LEN.checked_add(ENTRY_HEADER_LEN).ok_or_else(|| {
            DirectEncodeError::Format(FormatError::Corrupt("payload offset overflow".into()))
        })?;
        let mut buf = bucket_cell::direct::Buffer::new(aligned_len);
        let out = buf.bytes_mut();
        {
            let payload = out.get_mut(payload_start..total_raw).ok_or_else(|| {
                DirectEncodeError::Format(FormatError::Corrupt("prebuilt payload slice".into()))
            })?;
            write_data_payload_into(
                payload,
                extents,
                frees,
                root,
                capacity,
                next_sequence,
                read_extent,
            )?;
            let aead = derive_entry_key(dek, &salt);
            let aad = entry_aad(wal_id, cell, head_epoch, commit_seq, ChunkKind::Full, 0);
            let tag = aead.seal(0, &aad, payload);
            if let Some(hdr) = out.get_mut(BATCH_HEADER_LEN..payload_start) {
                if let Some(s) = hdr.get_mut(0..8) {
                    s.copy_from_slice(&cell.tenant.to_le_bytes());
                }
                if let Some(s) = hdr.get_mut(8..16) {
                    s.copy_from_slice(&cell.id.to_le_bytes());
                }
                if let Some(s) = hdr.get_mut(16..24) {
                    s.copy_from_slice(&head_epoch.to_le_bytes());
                }
                if let Some(s) = hdr.get_mut(24..32) {
                    s.copy_from_slice(&commit_seq.to_le_bytes());
                }
                if let Some(s) = hdr.get_mut(32..40) {
                    s.copy_from_slice(&key_id.cell.to_le_bytes());
                }
                if let Some(s) = hdr.get_mut(40..44) {
                    s.copy_from_slice(&key_id.generation.to_le_bytes());
                }
                if let Some(b) = hdr.get_mut(44) {
                    *b = ChunkKind::Full as u8;
                }
                if let Some(s) = hdr.get_mut(45..48) {
                    s.fill(0);
                }
                if let Some(s) = hdr.get_mut(48..52) {
                    s.copy_from_slice(&0u32.to_le_bytes());
                }
                if let Some(s) = hdr.get_mut(52..56) {
                    s.copy_from_slice(&cipher_len_u32.to_le_bytes());
                }
                if let Some(s) = hdr.get_mut(56..56 + SALT_LEN) {
                    s.copy_from_slice(&salt.0);
                }
                if let Some(s) = hdr.get_mut(56 + SALT_LEN..ENTRY_HEADER_LEN) {
                    s.copy_from_slice(&tag);
                }
            }
            if let Some(pad) = out.get_mut(total_raw..aligned_len) {
                pad.fill(0);
            }
            let payload_crc =
                out.get(BATCH_HEADER_LEN..total_raw).map(extent_frame::crc).ok_or_else(|| {
                    DirectEncodeError::Format(FormatError::Corrupt(
                        "prebuilt payload crc slice".into(),
                    ))
                })?;
            return Ok(Some(Self {
                buf,
                cell,
                head_epoch,
                commit_seq,
                key_id,
                salt,
                tag,
                entry_len,
                payload_crc,
            }));
        }
    }

    /// Stamps the 64-byte batch header for `(wal_id, segment_seq, batch_seq)` and returns
    /// `header_crc`.
    #[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
    pub fn stamp_batch_header(
        &mut self,
        wal_id: [u8; 16],
        segment_seq: u64,
        batch_seq: u64,
    ) -> Result<u32, FormatError> {
        let payload_len_u32 = u32::try_from(self.entry_len)
            .map_err(|_| FormatError::Corrupt("batch payload exceeds u32".into()))?;
        let out = self.buf.bytes_mut();
        if let Some(hdr) = out.get_mut(0..BATCH_HEADER_LEN) {
            if let Some(s) = hdr.get_mut(0..8) {
                s.copy_from_slice(&BATCH_MAGIC);
            }
            if let Some(s) = hdr.get_mut(8..12) {
                s.copy_from_slice(&FORMAT.current.to_le_bytes());
            }
            if let Some(s) = hdr.get_mut(12..16) {
                s.copy_from_slice(&0u32.to_le_bytes());
            }
            if let Some(s) = hdr.get_mut(16..32) {
                s.copy_from_slice(&wal_id);
            }
            if let Some(s) = hdr.get_mut(32..40) {
                s.copy_from_slice(&segment_seq.to_le_bytes());
            }
            if let Some(s) = hdr.get_mut(40..48) {
                s.copy_from_slice(&batch_seq.to_le_bytes());
            }
            if let Some(s) = hdr.get_mut(48..52) {
                s.copy_from_slice(&1u32.to_le_bytes());
            }
            if let Some(s) = hdr.get_mut(52..56) {
                s.copy_from_slice(&payload_len_u32.to_le_bytes());
            }
            if let Some(s) = hdr.get_mut(56..60) {
                s.copy_from_slice(&self.payload_crc.to_le_bytes());
            }
        }
        let header_crc = out
            .get(0..60)
            .map(extent_frame::crc)
            .ok_or_else(|| FormatError::Corrupt("batch header crc slice invalid".into()))?;
        if let Some(s) = out.get_mut(60..64) {
            s.copy_from_slice(&header_crc.to_le_bytes());
        }
        Ok(header_crc)
    }

    /// Extracts the sealed [`EntryWire`] when group-commit contention requires enqueueing into a
    /// shared multi-entry batch.
    #[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
    pub fn into_entry_wire(self) -> Result<EntryWire, FormatError> {
        let payload_start = BATCH_HEADER_LEN
            .checked_add(ENTRY_HEADER_LEN)
            .ok_or_else(|| FormatError::Corrupt("payload offset overflow".into()))?;
        let total_raw = BATCH_HEADER_LEN
            .checked_add(self.entry_len)
            .ok_or_else(|| FormatError::Corrupt("batch raw length overflow".into()))?;
        let ciphertext = self
            .buf
            .bytes()
            .get(payload_start..total_raw)
            .ok_or_else(|| FormatError::Corrupt("prebuilt ciphertext slice invalid".into()))?
            .to_vec();
        Ok(EntryWire {
            cell: self.cell,
            head_epoch: self.head_epoch,
            commit_seq: self.commit_seq,
            key_id: self.key_id,
            kind: ChunkKind::Full,
            part_idx: 0,
            salt: self.salt,
            tag: self.tag,
            ciphertext,
        })
    }
}

/// Builds the 61-byte AAD authenticating one encrypted [`EntryWire`] chunk.
pub fn entry_aad(
    wal_id: [u8; 16],
    cell: CellId,
    head_epoch: u64,
    commit_seq: u64,
    kind: ChunkKind,
    part_idx: u32,
) -> [u8; 61] {
    let mut aad = [0u8; 61];
    aad[0..8].copy_from_slice(WAL_AAD_PREFIX);
    aad[8..24].copy_from_slice(&wal_id);
    aad[24..32].copy_from_slice(&cell.tenant.to_le_bytes());
    aad[32..40].copy_from_slice(&cell.id.to_le_bytes());
    aad[40..48].copy_from_slice(&head_epoch.to_le_bytes());
    aad[48..56].copy_from_slice(&commit_seq.to_le_bytes());
    aad[56] = kind as u8;
    aad[57..61].copy_from_slice(&part_idx.to_le_bytes());
    aad
}

/// Derives the per-entry AES-256-GCM subkey from the cell's DEK and entry salt.
fn derive_entry_key(dek: &Secret, salt: &Salt) -> Aead {
    let subkey = dek.derive(salt, &[WAL_KEY_INFO]);
    Aead::new(&subkey)
}

/// Encrypts owned `plaintext` into one (`Full`, encrypted in place with zero copy) or more
/// (`First`, `Middle*`, `Last`) [`EntryWire`] chunks, each with ciphertext length `<= max_chunk_bytes`.
#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
pub fn seal_entry_chunks_owned(
    wal_id: [u8; 16],
    cell: CellId,
    head_epoch: u64,
    commit_seq: u64,
    (dek, key_id): (&Secret, KeyId),
    salt: Salt,
    mut plaintext: Vec<u8>,
    max_chunk_bytes: usize,
) -> Result<Vec<EntryWire>, FormatError> {
    if head_epoch == 0 || commit_seq == 0 {
        return Err(FormatError::Corrupt("head_epoch and commit_seq must be >= 1".into()));
    }
    if max_chunk_bytes == 0 {
        return Err(FormatError::Corrupt("max_chunk_bytes must be >= 1".into()));
    }
    if plaintext.len() > MAX_COMMIT_PAYLOAD_BYTES {
        return Err(FormatError::Corrupt(format!(
            "plaintext {} bytes exceeds limit {MAX_COMMIT_PAYLOAD_BYTES}",
            plaintext.len()
        )));
    }
    if plaintext.len() <= max_chunk_bytes {
        let aead = derive_entry_key(dek, &salt);
        let aad = entry_aad(wal_id, cell, head_epoch, commit_seq, ChunkKind::Full, 0);
        let tag = aead.seal(0, &aad, &mut plaintext);
        return Ok(vec![EntryWire {
            cell,
            head_epoch,
            commit_seq,
            key_id,
            kind: ChunkKind::Full,
            part_idx: 0,
            salt,
            tag,
            ciphertext: plaintext,
        }]);
    }
    seal_entry_chunks(
        wal_id,
        cell,
        head_epoch,
        commit_seq,
        (dek, key_id),
        salt,
        &plaintext,
        max_chunk_bytes,
    )
}

/// Encrypts `plaintext` into one (`Full`) or more (`First`, `Middle*`, `Last`) [`EntryWire`]
/// chunks, each with ciphertext length `<= max_chunk_bytes`.
#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
pub fn seal_entry_chunks(
    wal_id: [u8; 16],
    cell: CellId,
    head_epoch: u64,
    commit_seq: u64,
    (dek, key_id): (&Secret, KeyId),
    salt: Salt,
    plaintext: &[u8],
    max_chunk_bytes: usize,
) -> Result<Vec<EntryWire>, FormatError> {
    if head_epoch == 0 || commit_seq == 0 {
        return Err(FormatError::Corrupt("head_epoch and commit_seq must be >= 1".into()));
    }
    if max_chunk_bytes == 0 {
        return Err(FormatError::Corrupt("max_chunk_bytes must be >= 1".into()));
    }
    if plaintext.len() > MAX_COMMIT_PAYLOAD_BYTES {
        return Err(FormatError::Corrupt(format!(
            "plaintext {} bytes exceeds limit {MAX_COMMIT_PAYLOAD_BYTES}",
            plaintext.len()
        )));
    }
    let aead = derive_entry_key(dek, &salt);
    if plaintext.len() <= max_chunk_bytes {
        let mut buf = plaintext.to_vec();
        let aad = entry_aad(wal_id, cell, head_epoch, commit_seq, ChunkKind::Full, 0);
        let tag = aead.seal(0, &aad, &mut buf);
        return Ok(vec![EntryWire {
            cell,
            head_epoch,
            commit_seq,
            key_id,
            kind: ChunkKind::Full,
            part_idx: 0,
            salt,
            tag,
            ciphertext: buf,
        }]);
    }
    let total_parts = plaintext.len().div_ceil(max_chunk_bytes);
    let last_idx =
        total_parts.checked_sub(1).ok_or_else(|| FormatError::Corrupt("zero parts".into()))?;
    let mut out = Vec::with_capacity(total_parts);
    for (idx, chunk) in plaintext.chunks(max_chunk_bytes).enumerate() {
        let part_idx =
            u32::try_from(idx).map_err(|_| FormatError::Corrupt("too many entry chunks".into()))?;
        let kind = if idx == 0 {
            ChunkKind::First
        } else if idx == last_idx {
            ChunkKind::Last
        } else {
            ChunkKind::Middle
        };
        let mut buf = chunk.to_vec();
        let aad = entry_aad(wal_id, cell, head_epoch, commit_seq, kind, part_idx);
        let tag = aead.seal(u64::from(part_idx), &aad, &mut buf);
        out.push(EntryWire {
            cell,
            head_epoch,
            commit_seq,
            key_id,
            kind,
            part_idx,
            salt,
            tag,
            ciphertext: buf,
        });
    }
    Ok(out)
}

/// Seals an authenticated empty [`ChunkKind::Reset`] attachment boundary record for `cell`
/// (review 899 #5289).
#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
pub fn seal_reset_entry(
    wal_id: [u8; 16],
    cell: CellId,
    head_epoch: u64,
    commit_seq: u64,
    (dek, key_id): (&Secret, KeyId),
    salt: Salt,
) -> Result<EntryWire, FormatError> {
    if head_epoch == 0 || commit_seq == 0 {
        return Err(FormatError::Corrupt("head_epoch and commit_seq must be >= 1".into()));
    }
    let aead = derive_entry_key(dek, &salt);
    let aad = entry_aad(wal_id, cell, head_epoch, commit_seq, ChunkKind::Reset, 0);
    let mut empty = Vec::new();
    let tag = aead.seal(0, &aad, &mut empty);
    Ok(EntryWire {
        cell,
        head_epoch,
        commit_seq,
        key_id,
        kind: ChunkKind::Reset,
        part_idx: 0,
        salt,
        tag,
        ciphertext: empty,
    })
}

/// Directly writes the fixint `bincode` wire encoding of `WalCommitPayload::ExtentSlice` into a
/// single pre-sized `Vec<u8>` via `read_slice`, avoiding `serde`'s byte-by-byte `Vec<u8>`
/// `collect_seq` loop and intermediate buffer allocations.
#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
pub fn encode_extent_slice_direct<E>(
    extent: ExtentId,
    offset: u64,
    len: usize,
    read_slice: impl FnOnce(&mut [u8]) -> Result<(), E>,
) -> Result<Vec<u8>, DirectEncodeError<E>> {
    const HEADER_LEN: usize = 4 + 8 + 8 + 8 + 8;
    let total = HEADER_LEN.checked_add(len).ok_or_else(|| {
        DirectEncodeError::Format(FormatError::Corrupt("extent slice payload overflow".into()))
    })?;
    if total > MAX_COMMIT_PAYLOAD_BYTES {
        return Err(DirectEncodeError::Format(FormatError::Corrupt(format!(
            "commit payload {total} bytes exceeds limit {MAX_COMMIT_PAYLOAD_BYTES}"
        ))));
    }
    let mut out = vec![0u8; total];
    if let Some(hdr) = out.get_mut(..HEADER_LEN) {
        // Variant index 2 = `WalCommitPayload::ExtentSlice`.
        if let Some(s) = hdr.get_mut(0..4) {
            s.copy_from_slice(&2u32.to_le_bytes());
        }
        if let Some(s) = hdr.get_mut(4..12) {
            s.copy_from_slice(&extent.cell.to_le_bytes());
        }
        if let Some(s) = hdr.get_mut(12..20) {
            s.copy_from_slice(&extent.sequence.to_le_bytes());
        }
        if let Some(s) = hdr.get_mut(20..28) {
            s.copy_from_slice(&offset.to_le_bytes());
        }
        if let Some(s) = hdr.get_mut(28..36) {
            s.copy_from_slice(&(len as u64).to_le_bytes());
        }
    }
    let data_dst = out.get_mut(HEADER_LEN..).ok_or_else(|| {
        DirectEncodeError::Format(FormatError::Corrupt("extent slice body out of bounds".into()))
    })?;
    read_slice(data_dst).map_err(DirectEncodeError::Read)?;
    Ok(out)
}

/// Seals one owned [`ChunkKind::StreamPart`] or [`ChunkKind::StreamEnd`] record in place without
/// copying the plaintext buffer (review 899 #5299).
#[allow(clippy::too_many_arguments)]
#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
pub fn seal_stream_entry_owned(
    wal_id: [u8; 16],
    cell: CellId,
    head_epoch: u64,
    commit_seq: u64,
    (dek, key_id): (&Secret, KeyId),
    salt: Salt,
    kind: ChunkKind,
    part_idx: u32,
    mut plaintext: Vec<u8>,
    max_chunk_bytes: usize,
) -> Result<EntryWire, FormatError> {
    if head_epoch == 0 || commit_seq == 0 {
        return Err(FormatError::Corrupt("head_epoch and commit_seq must be >= 1".into()));
    }
    if !matches!(kind, ChunkKind::StreamPart | ChunkKind::StreamEnd) {
        return Err(FormatError::Corrupt(format!("seal_stream_entry called with {kind:?}")));
    }
    if plaintext.len() > max_chunk_bytes || plaintext.len() > MAX_COMMIT_PAYLOAD_BYTES {
        return Err(FormatError::Corrupt(format!(
            "stream entry {} bytes exceeds limit ({max_chunk_bytes} / {MAX_COMMIT_PAYLOAD_BYTES})",
            plaintext.len()
        )));
    }
    let aead = derive_entry_key(dek, &salt);
    let aad = entry_aad(wal_id, cell, head_epoch, commit_seq, kind, part_idx);
    let tag = aead.seal(u64::from(part_idx), &aad, &mut plaintext);
    Ok(EntryWire {
        cell,
        head_epoch,
        commit_seq,
        key_id,
        kind,
        part_idx,
        salt,
        tag,
        ciphertext: plaintext,
    })
}

/// Seals one bounded [`ChunkKind::StreamPart`] or [`ChunkKind::StreamEnd`] record of a large
/// streamed commit (review 899 #5299).
#[allow(clippy::too_many_arguments)]
#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
pub fn seal_stream_entry(
    wal_id: [u8; 16],
    cell: CellId,
    head_epoch: u64,
    commit_seq: u64,
    (dek, key_id): (&Secret, KeyId),
    salt: Salt,
    kind: ChunkKind,
    part_idx: u32,
    plaintext: &[u8],
    max_chunk_bytes: usize,
) -> Result<EntryWire, FormatError> {
    seal_stream_entry_owned(
        wal_id,
        cell,
        head_epoch,
        commit_seq,
        (dek, key_id),
        salt,
        kind,
        part_idx,
        plaintext.to_vec(),
        max_chunk_bytes,
    )
}

/// Decrypts and authenticates a single [`EntryWire`] chunk under `dek` and `wal_id`.
pub fn open_entry_chunk(
    wal_id: [u8; 16],
    entry: &EntryWire,
    dek: &Secret,
) -> Result<Vec<u8>, FormatError> {
    let aead = derive_entry_key(dek, &entry.salt);
    let aad = entry_aad(
        wal_id,
        entry.cell,
        entry.head_epoch,
        entry.commit_seq,
        entry.kind,
        entry.part_idx,
    );
    let mut buf = entry.ciphertext.clone();
    aead.open(u64::from(entry.part_idx), &aad, &mut buf, &entry.tag)
        .map_err(|err| FormatError::Unauthentic(err.to_string()))?;
    Ok(buf)
}

/// Validates that `segment_bytes` is a multiple of [`SECTOR_SIZE`] within `[MIN_SEGMENT_BYTES,
/// MAX_SEGMENT_BYTES]`.
#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
pub fn validate_segment_bytes(segment_bytes: u64) -> Result<(), FormatError> {
    if !(MIN_SEGMENT_BYTES..=MAX_SEGMENT_BYTES).contains(&segment_bytes) {
        return Err(FormatError::Corrupt(format!(
            "segment_bytes {segment_bytes} outside {MIN_SEGMENT_BYTES}..={MAX_SEGMENT_BYTES}"
        )));
    }
    if !segment_bytes.is_multiple_of(SECTOR_SIZE as u64) {
        return Err(FormatError::Corrupt(format!(
            "segment_bytes {segment_bytes} is not a multiple of {SECTOR_SIZE}"
        )));
    }
    Ok(())
}

/// Rounds `len` up to the next multiple of [`SECTOR_SIZE`] (at least one sector).
#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
pub fn align_up_sector(len: usize) -> Result<usize, FormatError> {
    let sectors = len.div_ceil(SECTOR_SIZE).max(1);
    sectors
        .checked_mul(SECTOR_SIZE)
        .ok_or_else(|| FormatError::Corrupt("sector alignment overflow".into()))
}

/// Formats a segment filename (`seg-00000000000000000001.wal`).
pub fn segment_filename(seq: u64) -> String {
    format!("seg-{seq:020}.wal")
}

/// Parses a segment filename (`seg-<20-digits>.wal`) into its 1-based sequence number.
#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
pub fn parse_segment_filename(name: &str) -> Option<u64> {
    let digits = name.strip_prefix("seg-")?.strip_suffix(".wal")?;
    if digits.len() != 20 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let seq: u64 = digits.parse().ok()?; // None: non-u64 segment number
    (seq > 0 && seq < u64::MAX).then_some(seq)
}

#[cfg(test)]
mod tests {
    use super::*;

    const GOLDEN_UUID: [u8; 16] = [
        0x01, 0x95, 0xa3, 0xb2, 0xc4, 0xd5, 0x7a, 0xbc, 0x91, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd,
        0xef,
    ];
    const GOLDEN_CELL: CellId = CellId { tenant: 0x2f, id: (3 << 48) | 7 };
    const GOLDEN_DEK: [u8; 32] = [0x42; 32];
    const GOLDEN_SALT: [u8; 32] = [0x11; 32];

    struct LocalWalCorpus;

    impl formats::golden::Family for LocalWalCorpus {
        const FORMAT: formats::Format = FORMAT;

        fn write() -> Vec<(&'static str, Vec<u8>)> {
            let sb = Superblock::new(GOLDEN_UUID, MIN_SEGMENT_BYTES).unwrap();
            let seg_hdr = SegmentHeader {
                version: FORMAT.current,
                sector_size: SECTOR_SIZE as u32,
                wal_id: GOLDEN_UUID,
                segment_seq: 2,
                segment_bytes: MIN_SEGMENT_BYTES,
                predecessor: PredecessorInfo { seq: 1, end_sector: 5, last_crc: 0x1234_5678 },
                flags: 0,
            };
            let dek = Secret::from_bytes(&GOLDEN_DEK);
            let key_id = KeyId { cell: GOLDEN_CELL.id, generation: 1 };
            let data_payload = WalCommitPayload::Data {
                extents: vec![(ExtentId::new(GOLDEN_CELL.id, 5), vec![0xaa; 16])],
                frees: vec![ExtentId::new(GOLDEN_CELL.id, 1)],
                root: Some(b"root-v1".to_vec()),
                capacity: Some(1 << 30),
                next_sequence: 6,
            };
            let ver_payload = WalCommitPayload::Version {
                cut: NewVersion { id: 99, keep_last: Some(3) },
                capacity: None,
                next_sequence: 7,
            };
            let data_bytes = data_payload.encode().unwrap();
            let ver_bytes = ver_payload.encode().unwrap();
            let full_entries = seal_entry_chunks(
                GOLDEN_UUID,
                GOLDEN_CELL,
                4,
                10,
                (&dek, key_id),
                Salt(GOLDEN_SALT),
                &data_bytes,
                4096,
            )
            .unwrap();
            let (batch_full, _) = encode_batch_frame(GOLDEN_UUID, 2, 1, &full_entries).unwrap();
            let multi_entries = seal_entry_chunks(
                GOLDEN_UUID,
                GOLDEN_CELL,
                4,
                11,
                (&dek, key_id),
                Salt([0x22; 32]),
                &data_bytes,
                32,
            )
            .unwrap();
            assert!(multi_entries.len() >= 3);
            let (batch_multi, _) = encode_batch_frame(GOLDEN_UUID, 2, 2, &multi_entries).unwrap();
            let reset_entry =
                seal_reset_entry(GOLDEN_UUID, GOLDEN_CELL, 5, 1, (&dek, key_id), Salt([0x33; 32]))
                    .unwrap();
            let (batch_reset, _) = encode_batch_frame(GOLDEN_UUID, 2, 3, &[reset_entry]).unwrap();
            let free_slice_payload = WalCommitPayload::FreeSlice {
                frees: vec![ExtentId::new(GOLDEN_CELL.id, 1), ExtentId::new(GOLDEN_CELL.id, 3)],
            };
            let free_slice_bytes = free_slice_payload.encode().unwrap();
            let slice_payload = WalCommitPayload::ExtentSlice {
                extent: ExtentId::new(GOLDEN_CELL.id, 9),
                offset: 4096,
                data: vec![0xbb; 16],
            };
            let tail_payload = WalCommitPayload::CommitTail {
                frees: vec![ExtentId::new(GOLDEN_CELL.id, 2)],
                root: Some(b"root-stream".to_vec()),
                capacity: Some(2 << 30),
                next_sequence: 10,
            };
            let slice_bytes = slice_payload.encode().unwrap();
            let tail_bytes = tail_payload.encode().unwrap();
            let stream_salt = Salt([0x44; 32]);
            let stream_part = seal_stream_entry(
                GOLDEN_UUID,
                GOLDEN_CELL,
                5,
                2,
                (&dek, key_id),
                stream_salt,
                ChunkKind::StreamPart,
                0,
                &slice_bytes,
                4096,
            )
            .unwrap();
            let stream_end = seal_stream_entry(
                GOLDEN_UUID,
                GOLDEN_CELL,
                5,
                2,
                (&dek, key_id),
                stream_salt,
                ChunkKind::StreamEnd,
                1,
                &tail_bytes,
                4096,
            )
            .unwrap();
            let (batch_stream, _) =
                encode_batch_frame(GOLDEN_UUID, 2, 4, &[stream_part, stream_end]).unwrap();
            vec![
                ("superblock", sb.encode().to_vec()),
                ("segment-header", seg_hdr.encode().to_vec()),
                ("batch-full", batch_full),
                ("batch-multipart", batch_multi),
                ("batch-reset", batch_reset),
                ("batch-stream", batch_stream),
                ("payload-data", data_bytes),
                ("payload-version", ver_bytes),
                ("payload-extent-slice", slice_bytes),
                ("payload-free-slice", free_slice_bytes),
                ("payload-commit-tail", tail_bytes),
            ]
        }

        fn written(version: u32, case: &str, bytes: &[u8]) -> Result<String, String> {
            if version != 1 {
                return Err(format!("no decoder of version {version}"));
            }
            Self::read_case(case, bytes)
        }

        fn read(case: &str, bytes: &[u8]) -> Result<(), String> {
            Self::read_case(case, bytes).map(drop)
        }

        fn fingerprint(version: u32) -> Option<String> {
            (version == 1)
                .then(|| format!("WalCommitPayload = {}\n", WalCommitPayload::fingerprint()))
        }
    }

    impl LocalWalCorpus {
        fn read_case(case: &str, bytes: &[u8]) -> Result<String, String> {
            let dek = Secret::from_bytes(&GOLDEN_DEK);
            match case {
                "superblock" => {
                    let sb = Superblock::decode(bytes).map_err(|e| e.to_string())?;
                    Ok(format!("{sb:#?}"))
                }
                "segment-header" => {
                    let hdr = SegmentHeader::decode(bytes).map_err(|e| e.to_string())?;
                    Ok(format!("{hdr:#?}"))
                }
                "batch-full" | "batch-multipart" => {
                    let (hdr, entries, consumed) =
                        decode_batch_frame(bytes).map_err(|e| e.to_string())?;
                    if consumed != bytes.len() {
                        return Err(format!("consumed {consumed} != {}", bytes.len()));
                    }
                    let mut plain = Vec::new();
                    for entry in &entries {
                        let part = open_entry_chunk(GOLDEN_UUID, entry, &dek)
                            .map_err(|e| e.to_string())?;
                        plain.extend_from_slice(&part);
                    }
                    let payload = WalCommitPayload::decode(&plain).map_err(|e| e.to_string())?;
                    Ok(format!("{hdr:#?}\n{payload:#?}"))
                }
                "batch-reset" => {
                    let (hdr, entries, consumed) =
                        decode_batch_frame(bytes).map_err(|e| e.to_string())?;
                    if consumed != bytes.len() || entries.len() != 1 {
                        return Err(format!(
                            "unexpected reset frame ({consumed}/{})",
                            entries.len()
                        ));
                    }
                    let plain = open_entry_chunk(GOLDEN_UUID, &entries[0], &dek)
                        .map_err(|e| e.to_string())?;
                    if !plain.is_empty() {
                        return Err("non-empty reset payload".into());
                    }
                    Ok(format!("{hdr:#?}\n{:?}", entries[0].kind))
                }
                "batch-stream" => {
                    let (hdr, entries, consumed) =
                        decode_batch_frame(bytes).map_err(|e| e.to_string())?;
                    if consumed != bytes.len() {
                        return Err(format!("consumed {consumed} != {}", bytes.len()));
                    }
                    let mut decoded = Vec::new();
                    for entry in &entries {
                        let plain = open_entry_chunk(GOLDEN_UUID, entry, &dek)
                            .map_err(|e| e.to_string())?;
                        let payload =
                            WalCommitPayload::decode(&plain).map_err(|e| e.to_string())?;
                        decoded.push((entry.kind, entry.part_idx, payload));
                    }
                    Ok(format!("{hdr:#?}\n{decoded:#?}"))
                }
                "payload-data"
                | "payload-version"
                | "payload-extent-slice"
                | "payload-free-slice"
                | "payload-commit-tail" => {
                    let payload = WalCommitPayload::decode(bytes).map_err(|e| e.to_string())?;
                    Ok(format!("{payload:#?}"))
                }
                _ => Err(format!("unknown case {case}")),
            }
        }
    }

    #[test]
    fn every_frozen_version_is_read() {
        formats::golden::check::<LocalWalCorpus>(env!("CARGO_MANIFEST_DIR"));
    }

    #[test]
    fn rejects_tampered_superblock_segment_batch_and_aad() {
        let sb = Superblock::new(GOLDEN_UUID, MIN_SEGMENT_BYTES).unwrap().encode();
        for bad_idx in [0, 8, 12, 16, 32, 40, 44, 48, 4095] {
            let mut tampered = sb;
            tampered[bad_idx] ^= 0x01;
            assert!(Superblock::decode(&tampered).is_err(), "byte {bad_idx} must fail");
        }
        assert!(Superblock::decode(&sb[..SECTOR_SIZE - 1]).is_err());

        let hdr = SegmentHeader {
            version: 1,
            sector_size: SECTOR_SIZE as u32,
            wal_id: GOLDEN_UUID,
            segment_seq: 1,
            segment_bytes: MIN_SEGMENT_BYTES,
            predecessor: PredecessorInfo::default(),
            flags: 0,
        }
        .encode();
        for bad_idx in [0, 8, 16, 32, 40, 48, 68, 72, 76, 4095] {
            let mut tampered = hdr;
            tampered[bad_idx] ^= 0x01;
            assert!(SegmentHeader::decode(&tampered).is_err(), "seg byte {bad_idx} must fail");
        }

        // Cross-WAL or cross-cell AAD tampering fails AES-256-GCM verification.
        let dek = Secret::from_bytes(&GOLDEN_DEK);
        let key_id = KeyId { cell: GOLDEN_CELL.id, generation: 1 };
        let payload = WalCommitPayload::Version {
            cut: NewVersion { id: 1, keep_last: None },
            capacity: None,
            next_sequence: 2,
        }
        .encode()
        .unwrap();
        let entries = seal_entry_chunks(
            GOLDEN_UUID,
            GOLDEN_CELL,
            1,
            1,
            (&dek, key_id),
            Salt(GOLDEN_SALT),
            &payload,
            4096,
        )
        .unwrap();
        let mut other_wal = GOLDEN_UUID;
        other_wal[0] ^= 0xff;
        assert!(matches!(
            open_entry_chunk(other_wal, &entries[0], &dek),
            Err(FormatError::Unauthentic(_))
        ));
        let mut swapped_cell = entries[0].clone();
        swapped_cell.cell.id += 1;
        assert!(matches!(
            open_entry_chunk(GOLDEN_UUID, &swapped_cell, &dek),
            Err(FormatError::Unauthentic(_))
        ));
        let (frame, _) = encode_batch_frame(GOLDEN_UUID, 1, 1, &entries).unwrap();
        for bad_idx in [0, 8, 12, 16, 32, 40, 48, 52, 56, 60, 64, frame.len() - 1] {
            let mut tampered = frame.clone();
            tampered[bad_idx] ^= 0x01;
            assert!(
                decode_batch_frame(&tampered).is_err(),
                "frame byte {bad_idx} must fail decode"
            );
        }

        // Segment filename parsing edge cases.
        assert_eq!(parse_segment_filename(&segment_filename(1)), Some(1));
        assert_eq!(parse_segment_filename(&segment_filename(42)), Some(42));
        for bad in
            ["seg-00000000000000000000.wal", "seg-1.wal", "wal.sb", "seg-0000000000000000000a.wal"]
        {
            assert_eq!(parse_segment_filename(bad), None, "{bad}");
        }
    }

    #[test]
    fn direct_data_payload_encoding_matches_bincode_exactly() {
        let cases: Vec<(
            Vec<(ExtentId, Vec<u8>)>,
            Vec<ExtentId>,
            Option<Vec<u8>>,
            Option<u64>,
            u64,
        )> = vec![
            (vec![], vec![], None, None, 1),
            (
                vec![(ExtentId::new(7, 1), vec![0xAB; 4096])],
                vec![ExtentId::new(7, 0)],
                Some(b"root-bytes".to_vec()),
                Some(64 << 20),
                42,
            ),
            (
                vec![
                    (ExtentId::new(3, 10), vec![1, 2, 3]),
                    (ExtentId::new(3, 11), vec![4, 5, 6, 7]),
                ],
                vec![],
                None,
                Some(1 << 30),
                99,
            ),
        ];
        for (extents, frees, root, capacity, next_sequence) in cases {
            let expected = WalCommitPayload::Data {
                extents: extents.clone(),
                frees: frees.clone(),
                root: root.clone(),
                capacity,
                next_sequence,
            }
            .encode()
            .unwrap();
            let meta: Vec<(ExtentId, u64)> =
                extents.iter().map(|(e, d)| (*e, d.len() as u64)).collect();
            let direct = encode_data_payload_direct::<()>(
                &meta,
                &frees,
                root.as_deref(),
                capacity,
                next_sequence,
                |ext, dst| {
                    let src = extents.iter().find(|(e, _)| *e == ext).unwrap();
                    dst.copy_from_slice(&src.1);
                    Ok(())
                },
            )
            .ok()
            .unwrap();
            assert_eq!(direct, expected);
        }
    }

    #[test]
    fn prebuilt_full_frame_and_direct_extent_slice_match_reference_encoders() {
        let dek = Secret::random();
        let key_id = KeyId { cell: 123, generation: 1 };
        let salt = Salt::random();
        let cell = CellId { tenant: 9, id: 123 };
        let extents = vec![(ExtentId::new(123, 7), vec![0xCD; 8192])];
        let frees = vec![ExtentId::new(123, 3), ExtentId::new(123, 4)];
        let root = Some(b"root-v3".to_vec());
        let meta: Vec<(ExtentId, u64)> =
            extents.iter().map(|(e, d)| (*e, d.len() as u64)).collect();

        // PrebuiltFullFrame matches `seal_entry_chunks` + `encode_batch_frame` byte-for-byte.
        let mut prebuilt = PrebuiltFullFrame::build_data::<()>(
            GOLDEN_UUID,
            cell,
            5,
            11,
            (&dek, key_id),
            salt,
            MAX_CHUNK_PLAINTEXT_BYTES,
            MAX_BATCH_FRAME_BYTES,
            &meta,
            &frees,
            root.as_deref(),
            Some(1 << 20),
            99,
            |_ext, dst| {
                dst.copy_from_slice(&extents[0].1);
                Ok(())
            },
        )
        .ok()
        .unwrap()
        .expect("fits single frame");
        let prebuilt_crc = prebuilt.stamp_batch_header(GOLDEN_UUID, 3, 17).unwrap();

        let ref_payload = WalCommitPayload::Data {
            extents: extents.clone(),
            frees: frees.clone(),
            root: root.clone(),
            capacity: Some(1 << 20),
            next_sequence: 99,
        }
        .encode()
        .unwrap();
        let ref_entries = seal_entry_chunks(
            GOLDEN_UUID,
            cell,
            5,
            11,
            (&dek, key_id),
            salt,
            &ref_payload,
            MAX_CHUNK_PLAINTEXT_BYTES,
        )
        .unwrap();
        let (ref_frame, ref_crc) = encode_batch_frame(GOLDEN_UUID, 3, 17, &ref_entries).unwrap();
        assert_eq!(prebuilt_crc, ref_crc);
        assert_eq!(prebuilt.buf.bytes(), &ref_frame[..]);

        // `into_entry_wire` extracts the exact EntryWire decodable by `open_entry_chunk`.
        let wire = prebuilt.into_entry_wire().unwrap();
        assert_eq!(wire, ref_entries[0]);
        let opened = open_entry_chunk(GOLDEN_UUID, &wire, &dek).unwrap();
        assert_eq!(opened, ref_payload);

        // Returns `Ok(None)` when payload exceeds `max_chunk` or `max_frame`.
        let too_small_chunk = PrebuiltFullFrame::build_data::<()>(
            GOLDEN_UUID,
            cell,
            5,
            11,
            (&dek, key_id),
            salt,
            1024,
            MAX_BATCH_FRAME_BYTES,
            &meta,
            &frees,
            root.as_deref(),
            None,
            99,
            |_, dst| {
                dst.copy_from_slice(&extents[0].1);
                Ok(())
            },
        )
        .ok()
        .unwrap();
        assert!(too_small_chunk.is_none());

        let too_small_frame = PrebuiltFullFrame::build_data::<()>(
            GOLDEN_UUID,
            cell,
            5,
            11,
            (&dek, key_id),
            salt,
            MAX_CHUNK_PLAINTEXT_BYTES,
            SECTOR_SIZE,
            &meta,
            &frees,
            root.as_deref(),
            None,
            99,
            |_, dst| {
                dst.copy_from_slice(&extents[0].1);
                Ok(())
            },
        )
        .ok()
        .unwrap();
        assert!(too_small_frame.is_none());

        // `encode_extent_slice_direct` matches `WalCommitPayload::ExtentSlice::encode()`.
        for data in [vec![], vec![0x5A; 4096], vec![0x11; 12_288]] {
            let ext = ExtentId::new(123, 55);
            let expected =
                WalCommitPayload::ExtentSlice { extent: ext, offset: 4096, data: data.clone() }
                    .encode()
                    .unwrap();
            let got = encode_extent_slice_direct::<()>(ext, 4096, data.len(), |dst| {
                dst.copy_from_slice(&data);
                Ok(())
            })
            .ok()
            .unwrap();
            assert_eq!(got, expected);
        }
        let read_err =
            encode_extent_slice_direct::<&str>(ExtentId::new(1, 2), 0, 16, |_| Err("boom"));
        assert!(matches!(read_err, Err(DirectEncodeError::Read("boom"))));
    }
}
