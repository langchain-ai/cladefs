// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Immutable tail and 1 MiB part cache abstraction (L1 in-memory LRU + L2 OPFS bridge in browser
//! tabs; board 15939).

use bucket_cell::bucket::{BucketFuture, BucketSend, BucketSync};
use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;

/// Cache for immutable `cladefs` object tails and verified, decompressed 1 MiB parts.
///
/// Write-once object keys (`segments/*`, `extents/*`, `checkpoints/*`) never mutate once created,
/// so entries require no invalidation — only bounded LRU eviction.
pub trait PartCache: BucketSend + BucketSync {
    /// Returns the cached raw tail bytes for `key`, if present.
    fn get_tail<'a>(&'a self, key: &'a str) -> BucketFuture<'a, Option<Vec<u8>>>;

    /// Inserts immutable raw tail bytes for `key`.
    fn put_tail<'a>(&'a self, key: &'a str, bytes: Vec<u8>) -> BucketFuture<'a, ()>;

    /// Returns verified, unpacked data bytes for part `part_index` of `key`, if present.
    fn get_part<'a>(&'a self, key: &'a str, part_index: u64) -> BucketFuture<'a, Option<Vec<u8>>>;

    /// Inserts verified, unpacked data bytes for part `part_index` of `key`.
    fn put_part<'a>(
        &'a self,
        key: &'a str,
        part_index: u64,
        bytes: Vec<u8>,
    ) -> BucketFuture<'a, ()>;

    /// Cheap synchronous check for whether `(key, part_index)` is known to be cached locally
    /// (used to skip already-warm parts when planning boot-order prefetch batches).
    fn has_part<'a>(&'a self, key: &'a str, part_index: u64) -> BucketFuture<'a, bool> {
        Box::pin(async move { self.get_part(key, part_index).await.is_some() })
    }
}

#[derive(Default)]
struct LruState {
    tails: HashMap<String, Vec<u8>>,
    tail_order: VecDeque<String>,
    tail_bytes: usize,
    parts: HashMap<(String, u64), Vec<u8>>,
    part_order: VecDeque<(String, u64)>,
    part_bytes: usize,
}

/// Bounded in-memory LRU cache for immutable tails and unpacked 1 MiB parts.
pub struct MemoryPartCache {
    max_tail_bytes: usize,
    max_part_bytes: usize,
    state: Mutex<LruState>,
}

impl MemoryPartCache {
    /// Creates a cache holding at most `max_part_bytes` of unpacked parts (and up to `max_part_bytes / 4`
    /// clamped to `[1 MiB, 16 MiB]` of tails).
    pub fn new(max_part_bytes: usize) -> Self {
        let max_tail_bytes = (max_part_bytes / 4).clamp(1 << 20, 16 << 20);
        Self { max_tail_bytes, max_part_bytes, state: Mutex::new(LruState::default()) }
    }

    pub fn part_count(&self) -> usize {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).parts.len()
    }

    pub fn tail_count(&self) -> usize {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).tails.len()
    }

    pub fn part_bytes(&self) -> usize {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).part_bytes
    }
}

impl Default for MemoryPartCache {
    fn default() -> Self {
        Self::new(64 << 20)
    }
}

impl PartCache for MemoryPartCache {
    fn get_tail<'a>(&'a self, key: &'a str) -> BucketFuture<'a, Option<Vec<u8>>> {
        let found = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let bytes = st.tails.get(key).cloned();
            if bytes.is_some() {
                if let Some(pos) = st.tail_order.iter().position(|k| k == key) {
                    st.tail_order.remove(pos);
                }
                st.tail_order.push_back(key.to_owned());
            }
            bytes
        };
        Box::pin(async move { found })
    }

    fn put_tail<'a>(&'a self, key: &'a str, bytes: Vec<u8>) -> BucketFuture<'a, ()> {
        {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if bytes.len() <= self.max_tail_bytes {
                if let Some(old) = st.tails.remove(key) {
                    st.tail_bytes = st.tail_bytes.saturating_sub(old.len());
                    if let Some(pos) = st.tail_order.iter().position(|k| k == key) {
                        st.tail_order.remove(pos);
                    }
                }
                while st.tail_bytes + bytes.len() > self.max_tail_bytes {
                    let Some(evict) = st.tail_order.pop_front() else { break };
                    if let Some(removed) = st.tails.remove(&evict) {
                        st.tail_bytes = st.tail_bytes.saturating_sub(removed.len());
                    }
                }
                st.tail_bytes += bytes.len();
                st.tails.insert(key.to_owned(), bytes);
                st.tail_order.push_back(key.to_owned());
            }
        }
        Box::pin(async {})
    }

    fn get_part<'a>(&'a self, key: &'a str, part_index: u64) -> BucketFuture<'a, Option<Vec<u8>>> {
        let lookup = (key.to_owned(), part_index);
        let found = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let bytes = st.parts.get(&lookup).cloned();
            if bytes.is_some() {
                if let Some(pos) = st.part_order.iter().position(|k| k == &lookup) {
                    st.part_order.remove(pos);
                }
                st.part_order.push_back(lookup);
            }
            bytes
        };
        Box::pin(async move { found })
    }

    fn put_part<'a>(
        &'a self,
        key: &'a str,
        part_index: u64,
        bytes: Vec<u8>,
    ) -> BucketFuture<'a, ()> {
        {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if bytes.len() <= self.max_part_bytes {
                let lookup = (key.to_owned(), part_index);
                if let Some(old) = st.parts.remove(&lookup) {
                    st.part_bytes = st.part_bytes.saturating_sub(old.len());
                    if let Some(pos) = st.part_order.iter().position(|k| k == &lookup) {
                        st.part_order.remove(pos);
                    }
                }
                while st.part_bytes + bytes.len() > self.max_part_bytes {
                    let Some(evict) = st.part_order.pop_front() else { break };
                    if let Some(removed) = st.parts.remove(&evict) {
                        st.part_bytes = st.part_bytes.saturating_sub(removed.len());
                    }
                }
                st.part_bytes += bytes.len();
                st.parts.insert(lookup.clone(), bytes);
                st.part_order.push_back(lookup);
            }
        }
        Box::pin(async {})
    }

    fn has_part<'a>(&'a self, key: &'a str, part_index: u64) -> BucketFuture<'a, bool> {
        let lookup = (key.to_owned(), part_index);
        let present =
            self.state.lock().unwrap_or_else(|e| e.into_inner()).parts.contains_key(&lookup);
        Box::pin(async move { present })
    }
}
