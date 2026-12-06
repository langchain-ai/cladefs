// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Minimal on-disk `bucket_cell::bucket::Bucket` shared by the separately compiled
//! `pure_interop_bin` (pure-crypto + `wasm-client`) and `native_interop_bin` (`aws-lc-rs` +
//! `bucket_cell/full`) binaries so they exchange real bucket objects on disk without any shared
//! crypto or `bucket_cell` feature unification (review 514 #3290).

use bucket_cell::bucket::{
    Bucket, ByteRange, Error as BucketError, Listing, Meta, Object, Page, PutMode, Version,
};
use bucket_cell::gates;
use bytes::Bytes;
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

/// The gates both sides run at: storage 5 (bucket layout 38), the newest whose cells the browser
/// client writes; from 6 on it refuses them by name (board 16378) until board 16391.
pub fn interop_gates() -> gates::Gates {
    let storage = bucket_cell::layout::STORAGE_SHARED_FAST_WAL;
    gates::Gates { storage, ..gates::Gates::current() }
}

/// A bucket over `root`, read by a host gated at [`interop_gates`].
pub fn interop_bucket(root: PathBuf) -> DirBucket {
    DirBucket::open(root, gates::Ratchet::from_gates(interop_gates()).expect("gates this reads"))
}

pub struct DirBucket {
    root: PathBuf,
    ratchet: gates::Ratchet,
    rng: AtomicU64,
}

impl DirBucket {
    pub fn open(root: PathBuf, ratchet: gates::Ratchet) -> Self {
        fs::create_dir_all(&root).expect("create bucket root dir");
        Self { root, ratchet, rng: AtomicU64::new(0x9e37_79b9_7f4a_7c15) }
    }

    fn path(&self, key: &str) -> PathBuf {
        self.root.join(key)
    }

    fn etag_of(bytes: &[u8]) -> String {
        let crc = extent_frame::crc(bytes);
        format!("etag-{}-{crc:08x}", bytes.len())
    }

    fn collect_keys(base: &Path, dir: &Path, out: &mut Vec<Meta>) {
        let Ok(rd) = fs::read_dir(dir) else { return };
        for entry in rd.flatten() {
            let p = entry.path();
            if p.is_dir() {
                Self::collect_keys(base, &p, out);
            } else if p.is_file() {
                let rel = p.strip_prefix(base).unwrap().to_string_lossy().replace('\\', "/");
                if rel.ends_with(".tmp") {
                    continue;
                }
                let bytes = fs::read(&p).unwrap_or_default();
                let etag = Self::etag_of(&bytes);
                out.push(Meta {
                    key: rel,
                    version: Version { e_tag: Some(etag), version: None },
                    size: bytes.len() as u64,
                    modified: 1_700_000_000_000,
                });
            }
        }
    }
}

impl Bucket for DirBucket {
    async fn get(&self, key: &str) -> Result<Object, BucketError> {
        let bytes = fs::read(self.path(key)).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                BucketError::NotFound
            } else {
                BucketError::Unavailable
            }
        })?;
        let etag = Self::etag_of(&bytes);
        let size = bytes.len() as u64;
        Ok(Object {
            bytes,
            meta: Meta {
                key: key.to_owned(),
                version: Version { e_tag: Some(etag), version: None },
                size,
                modified: 1_700_000_000_000,
            },
        })
    }

    async fn get_range(&self, key: &str, range: ByteRange) -> Result<Vec<u8>, BucketError> {
        let obj = self.get(key).await?;
        let len = obj.bytes.len();
        let slice = match range {
            ByteRange::Bounded(r) => {
                let s = (r.start as usize).min(len);
                let e = (r.end as usize).min(len);
                &obj.bytes[s..e]
            }
            ByteRange::Suffix(n) => {
                let take = (n as usize).min(len);
                &obj.bytes[len - take..]
            }
        };
        Ok(slice.to_vec())
    }

    async fn head(&self, key: &str) -> Result<Meta, BucketError> {
        Ok(self.get(key).await?.meta)
    }

    async fn list(&self, prefix: &str) -> Result<Vec<Meta>, BucketError> {
        let mut all = Vec::new();
        Self::collect_keys(&self.root, &self.root, &mut all);
        all.retain(|m| m.key.starts_with(prefix));
        all.sort_by(|a, b| a.key.cmp(&b.key));
        Ok(all)
    }

    async fn list_delimited(&self, prefix: &str, page: Page<'_>) -> Result<Listing, BucketError> {
        let all = self.list(prefix).await?;
        let mut prefixes = BTreeSet::new();
        let mut objects = Vec::new();
        for m in all {
            if let Some(after) = page.after
                && m.key.as_str() <= after
            {
                continue;
            }
            let rest = &m.key[prefix.len()..];
            if let Some(slash) = rest.find('/') {
                prefixes.insert(format!("{}{}", prefix, &rest[..=slash]));
            } else {
                objects.push(m);
            }
        }
        Ok(Listing { prefixes: prefixes.into_iter().collect(), objects, next: None })
    }

    async fn put(&self, key: &str, bytes: Bytes, mode: PutMode) -> Result<Version, BucketError> {
        let path = self.path(key);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|_| BucketError::Unavailable)?;
        }
        match &mode {
            PutMode::Create => {
                if path.exists() {
                    return Err(BucketError::AlreadyExists);
                }
            }
            PutMode::Update(expected) => {
                let cur = fs::read(&path).map_err(|_| BucketError::Precondition)?;
                let cur_etag = Self::etag_of(&cur);
                if expected.e_tag.as_deref() != Some(cur_etag.as_str()) {
                    return Err(BucketError::Precondition);
                }
            }
            PutMode::Overwrite => {}
        }
        let tmp = path.with_extension("tmp");
        fs::write(&tmp, &bytes).map_err(|_| BucketError::Unavailable)?;
        fs::rename(&tmp, &path).map_err(|_| BucketError::Unavailable)?;
        Ok(Version { e_tag: Some(Self::etag_of(&bytes)), version: None })
    }

    async fn delete(&self, key: &str) -> Result<(), BucketError> {
        let _ = fs::remove_file(self.path(key));
        Ok(())
    }

    async fn delete_batch(&self, keys: &[&str]) -> Result<(), BucketError> {
        for k in keys {
            let _ = fs::remove_file(self.path(k));
        }
        Ok(())
    }

    fn now(&self) -> u64 {
        1_700_000_000_000
    }

    async fn pause(&self, _failures: u32) {}

    fn random_u64(&self) -> u64 {
        let prev = self.rng.fetch_add(0x9e37_79b9_7f4a_7c15, Ordering::Relaxed);
        let mut x = prev ^ (prev >> 30);
        x = x.wrapping_mul(0xbf58_476d_1ce4_e5b9);
        x ^= x >> 27;
        x = x.wrapping_mul(0x94d0_49bb_1331_11eb);
        (x ^ (x >> 31)).max(1)
    }

    fn ratchet(&self) -> &gates::Ratchet {
        &self.ratchet
    }
}
