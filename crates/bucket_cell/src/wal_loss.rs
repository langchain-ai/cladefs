// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Permanent, operator-authorized loss of a durable volume. One create-only object per
//! UUID in the root bucket.

use crate::{
    Error,
    bucket::{self, Bucket, ByteRange, PutMode},
    layout,
};
use serde::{Deserialize, Serialize};

const FORMAT: formats::Format = formats::Format::new("wal loss", 1, 2);
const MAX_REASON: usize = 512;
const MAX_BYTES: usize = 64 << 10;
const LEGACY_MAC_LEN: usize = 32;

pub(crate) const PREFIX: &str = "lost-wal-volumes/";

fn path(id: [u8; 16]) -> String {
    format!("{PREFIX}{}", layout::format_wal_uuid(id))
}

/// Parses the WAL UUIDv7 from a `lost-wal-volumes/<uuid>` key.
pub(crate) fn uuid_of(key: &str) -> Option<[u8; 16]> {
    let raw = key.strip_prefix(PREFIX)?;
    layout::parse_wal_uuid(raw)
}

/// Decodes a `lost-wal-volumes/<uuid>` declaration, returning its on-disk format version and, if
/// older than `FORMAT.current`, the re-encoded current-format JSON bytes preserving `at`, `reason`,
/// and any unknown fields.
pub(crate) fn inspect_and_reencode(
    id: [u8; 16],
    bytes: &[u8],
) -> Result<(u32, Option<Vec<u8>>), Error> {
    let decl = decode(id, bytes)?;
    let format = decl.format;
    if format >= FORMAT.current {
        return Ok((format, None));
    }
    let upgraded = Declaration { format: FORMAT.current, ..decl };
    let mut out = serde_json::to_vec_pretty(&upgraded)
        .map_err(|e| Error::Corrupt(format!("encoding WAL loss declaration: {e}")))?;
    out.push(b'\n');
    // Round-trip self-check before returning.
    decode(id, &out)?;
    Ok((format, Some(out)))
}

/// A volume-loss declaration stored at `lost-wal-volumes/<uuid>` in the root bucket.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
struct Declaration {
    format: u32,
    volume: String,
    at: u64,
    reason: String,
    /// Fields written by newer builds are read past and preserved.
    #[serde(flatten)]
    unknown: serde_json::Map<String, serde_json::Value>,
}

fn encode(id: [u8; 16], at: u64, reason: &str) -> Result<Vec<u8>, Error> {
    if !layout::is_valid_wal_uuid(id)
        || reason.len() > MAX_REASON
        || reason.chars().any(char::is_control)
    {
        return Err(Error::Corrupt(
            "expected a WAL UUIDv7 and at most 512 bytes of printable reason".into(),
        ));
    }
    let decl = Declaration {
        format: FORMAT.current,
        volume: layout::format_wal_uuid(id),
        at,
        reason: reason.to_owned(),
        unknown: serde_json::Map::new(),
    };
    let mut bytes = serde_json::to_vec_pretty(&decl)
        .map_err(|e| Error::Corrupt(format!("encoding WAL loss declaration: {e}")))?;
    bytes.push(b'\n');
    Ok(bytes)
}

#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
fn decode(id: [u8; 16], bytes: &[u8]) -> Result<Declaration, Error> {
    let invalid = || {
        Error::Corrupt(format!("invalid WAL loss declaration for {}", layout::format_wal_uuid(id)))
    };
    if !layout::is_valid_wal_uuid(id) || bytes.len() > MAX_BYTES {
        return Err(invalid());
    }
    if bytes.iter().find(|b| !b.is_ascii_whitespace()) == Some(&b'{') {
        let decl: Declaration = serde_json::from_slice(bytes).map_err(|_| invalid())?;
        FORMAT.check(decl.format).map_err(|e| Error::Corrupt(e.to_string()))?;
        if decl.format != 2
            || decl.volume != layout::format_wal_uuid(id)
            || decl.reason.len() > MAX_REASON
            || decl.reason.chars().any(char::is_control)
        {
            return Err(invalid());
        }
        return Ok(decl);
    }

    // Frozen v1 binary format (trailing 32-byte legacy MAC ignored).
    let (body, _legacy_mac) = bytes
        .split_at_checked(bytes.len().checked_sub(LEGACY_MAC_LEN).ok_or_else(invalid)?)
        .ok_or_else(invalid)?;
    if body.len() > 28 + MAX_REASON {
        return Err(invalid());
    }
    let (version, rest) = body.split_first_chunk::<4>().ok_or_else(invalid)?;
    let version = u32::from_le_bytes(*version);
    FORMAT.check(version).map_err(|e| Error::Corrupt(e.to_string()))?;
    if version != 1 {
        return Err(invalid());
    }
    let (volume, rest) = rest.split_first_chunk::<16>().ok_or_else(invalid)?;
    let (at, reason) = rest.split_first_chunk::<8>().ok_or_else(invalid)?;
    let reason = std::str::from_utf8(reason).map_err(|_| invalid())?;
    if *volume != id || reason.chars().any(char::is_control) {
        return Err(invalid());
    }
    Ok(Declaration {
        format: 1,
        volume: layout::format_wal_uuid(id),
        at: u64::from_le_bytes(*at),
        reason: reason.to_owned(),
        unknown: serde_json::Map::new(),
    })
}

/// The first declaration wins, including its timestamp and reason.
pub async fn declare(root: &impl Bucket, id: [u8; 16], reason: &str) -> Result<(), Error> {
    formats::gates::check_writable_storage(root.ratchet().storage())?;
    let bytes = bytes::Bytes::from(encode(id, root.now(), reason)?);
    let name = path(id);
    let mut failures = 0;
    loop {
        match root.put(&name, bytes.clone(), PutMode::Create).await {
            Ok(_) => return Ok(()),
            Err(bucket::Error::AlreadyExists) => {
                // A lost reply can mean our own declaration is already present.
                if declared(root, id).await? {
                    return Ok(());
                }
                return Err(Error::Lost(name));
            }
            Err(err) => bucket::failed(root, &mut failures, err, &name).await?,
        }
    }
}

pub(crate) async fn declared(root: &impl Bucket, id: [u8; 16]) -> Result<bool, Error> {
    // One byte beyond MAX_BYTES distinguishes oversized objects without buffering the rest.
    let name = path(id);
    let range = ByteRange::Bounded(0..(MAX_BYTES + 1) as u64);
    let bytes = match root.get_range(&name, range).await {
        Ok(bytes) => bytes,
        Err(bucket::Error::NotFound) => return Ok(false),
        Err(bucket::Error::Refused(reason)) => {
            return Err(bucket::Refused::of(&name, reason).into());
        }
        Err(err) => return Err(Error::Read(format!("{name}: {err}"))),
    };
    decode(id, &bytes)?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    const ID: [u8; 16] = [1, 2, 3, 4, 5, 6, 0x70, 8, 0x80, 10, 11, 12, 13, 14, 15, 16];
    struct Loss;
    impl formats::golden::Family for Loss {
        const FORMAT: formats::Format = FORMAT;
        fn write() -> Vec<(&'static str, Vec<u8>)> {
            vec![("lost", encode(ID, 123, "volume destroyed").unwrap())]
        }
        fn written(version: u32, _: &str, bytes: &[u8]) -> Result<String, String> {
            let decl = decode(ID, bytes).map_err(|e| e.to_string())?;
            if version == 1 {
                Ok(format!("{:?}", (decl.at, decl.reason.as_str())))
            } else {
                Ok(format!("{decl:#?}"))
            }
        }
        fn read(_case: &str, bytes: &[u8]) -> Result<(), String> {
            decode(ID, bytes).map(drop).map_err(|e| e.to_string())
        }
    }
    #[test]
    fn frozen_loss_declarations() {
        formats::golden::check::<Loss>(env!("CARGO_MANIFEST_DIR"));
    }

    #[test]
    fn unknown_json_fields_are_preserved() {
        let newer = format!(
            r#"{{"format":2,"volume":"{}","at":123,"reason":"destroyed","operator":"ops","ticket":42}}"#,
            layout::format_wal_uuid(ID)
        );
        let decl = decode(ID, newer.as_bytes()).unwrap();
        assert_eq!(decl.at, 123);
        assert_eq!(decl.reason, "destroyed");
        assert_eq!(decl.unknown.len(), 2);
    }

    #[test]
    fn only_an_intact_declaration_for_this_volume_authorizes_loss() {
        let mut other = ID;
        other[15] ^= 1;
        for n in [0, 1, MAX_REASON - 1, MAX_REASON, MAX_REASON + 1] {
            let bytes = encode(ID, u64::MAX, &"x".repeat(n));
            if n > MAX_REASON {
                assert!(bytes.is_err());
                continue;
            }
            let bytes = bytes.unwrap();
            let decl = decode(ID, &bytes).unwrap();
            assert_eq!(decl.at, u64::MAX);
            assert_eq!(decl.reason.len(), n);
            assert!(decode(other, &bytes).is_err());
        }
        let uuid = layout::format_wal_uuid(ID);
        for bad in [
            String::new(),
            "not json".to_owned(),
            "[]".to_owned(),
            format!(r#"{{"format":0,"volume":"{uuid}","at":1,"reason":""}}"#),
            format!(r#"{{"format":1,"volume":"{uuid}","at":1,"reason":""}}"#),
            format!(r#"{{"format":3,"volume":"{uuid}","at":1,"reason":""}}"#),
            format!(r#"{{"format":2,"volume":"{uuid}","at":1,"reason":"bad\nline"}}"#),
            format!(
                r#"{{"format":2,"volume":"{uuid}","at":1,"reason":"{}"}}"#,
                "x".repeat(MAX_REASON + 1)
            ),
            format!(r#"{{"format":2,"volume":"not-a-uuid","at":1,"reason":""}}"#),
        ] {
            assert!(decode(ID, bad.as_bytes()).is_err(), "should refuse {bad:?}");
        }
        let oversized = vec![b' '; MAX_BYTES + 1];
        assert!(decode(ID, &oversized).is_err());
        formats::adversarial::assert_decoder_survives(
            "wal loss",
            &encode(ID, 123, "volume destroyed").unwrap(),
            |bytes| decode(ID, bytes),
        );
    }
}
