// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Permanent, operator-authorized loss of a WAL volume. One create-only object per
//! UUID in the root bucket. The key is dedicated to this cluster and purpose.

use crate::{
    Error,
    bucket::{self, Bucket, ByteRange, PutMode},
    layout,
};
use extent_keys::{MAC_LEN, Secret};

const FORMAT: formats::Format = formats::Format::new("wal loss", 1, 1);
const DOMAIN: &[u8] = b"cladefs/lost-wal-volumes/";
const MAX_REASON: usize = 512;

fn path(id: [u8; 16]) -> String {
    format!("lost-wal-volumes/{}", layout::format_wal_uuid(id))
}

/// Read a dedicated binary key, never a tenant or KMS key.
pub fn load_key(path: &std::path::Path) -> std::io::Result<Secret> {
    use std::io::Read;
    // sync host_fs: bounded key read on the CLI thread or boot’s blocking worker.
    let mut file = host_fs::File::open(path)?;
    let mut bytes = [0; extent_keys::KEY_LEN];
    file.read_exact(&mut bytes)?;
    if file.read(&mut [0])? != 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "WAL loss key must be exactly 32 bytes",
        ));
    }
    let key = Secret::from_bytes(&bytes);
    bytes.fill(0);
    Ok(key)
}

fn encode(
    version: u32,
    key: &Secret,
    id: [u8; 16],
    at: u64,
    reason: &str,
) -> Result<Vec<u8>, Error> {
    if !layout::is_valid_wal_uuid(id)
        || reason.len() > MAX_REASON
        || reason.chars().any(char::is_control)
    {
        return Err(Error::Corrupt(
            "expected a WAL UUIDv7 and at most 512 bytes of printable reason".into(),
        ));
    }
    FORMAT.check(version).map_err(|e| Error::Corrupt(e.to_string()))?;
    let mut bytes = version.to_le_bytes().to_vec();
    bytes.extend(id);
    bytes.extend(at.to_le_bytes());
    bytes.extend(reason.as_bytes());
    bytes.extend(key.mac_of(&[DOMAIN, &bytes]));
    Ok(bytes)
}

#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
fn verify<'a>(key: &Secret, id: [u8; 16], bytes: &'a [u8]) -> Result<(u64, &'a str), Error> {
    let invalid = || {
        Error::Corrupt(format!("invalid WAL loss declaration for {}", layout::format_wal_uuid(id)))
    };
    let (body, mac) = bytes
        .split_at_checked(bytes.len().checked_sub(MAC_LEN).ok_or_else(invalid)?)
        .ok_or_else(invalid)?;
    if body.len() > 28 + MAX_REASON {
        return Err(invalid());
    }
    key.verify_of(&[DOMAIN, body], mac.try_into().map_err(|_| invalid())?)
        .map_err(|_| invalid())?;
    let (version, rest) = body.split_first_chunk::<4>().ok_or_else(invalid)?;
    FORMAT.check(u32::from_le_bytes(*version)).map_err(|e| Error::Corrupt(e.to_string()))?;
    let (volume, rest) = rest.split_first_chunk::<16>().ok_or_else(invalid)?;
    let (at, reason) = rest.split_first_chunk::<8>().ok_or_else(invalid)?;
    let reason = std::str::from_utf8(reason).map_err(|_| invalid())?;
    if *volume != id || !layout::is_valid_wal_uuid(id) || reason.chars().any(char::is_control) {
        return Err(invalid());
    }
    Ok((u64::from_le_bytes(*at), reason))
}

/// The first declaration wins, including its timestamp and reason.
pub async fn declare(
    root: &impl Bucket,
    key: &Secret,
    id: [u8; 16],
    reason: &str,
) -> Result<(), Error> {
    let bytes = bytes::Bytes::from(encode(1, key, id, root.now(), reason)?);
    let name = path(id);
    let mut failures = 0;
    loop {
        match root.put(&name, bytes.clone(), PutMode::Create).await {
            Ok(_) => return Ok(()),
            Err(bucket::Error::AlreadyExists) => {
                // A lost reply can mean our own declaration is already present.
                if declared(root, Some(key), id).await? {
                    return Ok(());
                }
                return Err(Error::Lost(name));
            }
            Err(err) => bucket::failed(root, &mut failures, err, &name).await?,
        }
    }
}

pub(crate) async fn declared(
    root: &impl Bucket,
    key: Option<&Secret>,
    id: [u8; 16],
) -> Result<bool, Error> {
    // One byte beyond the largest valid declaration distinguishes oversized
    // objects from a valid signed prefix without buffering the rest.
    let name = path(id);
    let range = ByteRange::Bounded(0..(28 + MAX_REASON + MAC_LEN + 1) as u64);
    let bytes = match root.get_range(&name, range).await {
        Ok(bytes) => bytes,
        Err(bucket::Error::NotFound) => return Ok(false),
        Err(bucket::Error::Refused(reason)) => {
            return Err(bucket::Refused::of(&name, reason).into());
        }
        Err(err) => return Err(Error::Read(format!("{name}: {err}"))),
    };
    let key = key.ok_or_else(|| {
        Error::Corrupt("WAL loss declaration requires [wal].loss_key_file".into())
    })?;
    verify(key, id, &bytes)?;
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
            vec![(
                "lost",
                encode(1, &Secret::from_bytes(&[7; 32]), ID, 123, "volume destroyed").unwrap(),
            )]
        }
        fn written(_: u32, _: &str, bytes: &[u8]) -> Result<String, String> {
            verify(&Secret::from_bytes(&[7; 32]), ID, bytes)
                .map(|v| format!("{v:?}"))
                .map_err(|e| e.to_string())
        }
        fn read(case: &str, bytes: &[u8]) -> Result<(), String> {
            Self::written(1, case, bytes).map(drop)
        }
    }
    #[test]
    fn frozen_loss_declarations() {
        formats::golden::check::<Loss>(env!("CARGO_MANIFEST_DIR"));
    }

    #[test]
    fn only_an_intact_declaration_for_this_volume_authorizes_loss() {
        let key = Secret::from_bytes(&[7; 32]);
        let mut other = ID;
        other[15] ^= 1;
        for n in [0, 1, MAX_REASON - 1, MAX_REASON, MAX_REASON + 1] {
            let bytes = encode(1, &key, ID, u64::MAX, &"x".repeat(n));
            if n > MAX_REASON {
                assert!(bytes.is_err());
                continue;
            }
            let mut bytes = bytes.unwrap();
            assert!(verify(&key, other, &bytes).is_err());
            assert!(verify(&Secret::from_bytes(&[8; 32]), ID, &bytes).is_err());
            for i in 0..bytes.len() {
                assert!(verify(&key, ID, &bytes[..i]).is_err());
                bytes[i] ^= 1;
                assert!(verify(&key, ID, &bytes).is_err());
                bytes[i] ^= 1;
            }
        }
    }
}
