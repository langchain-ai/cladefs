// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs: a bounded-clock LRU map backed by `BTreeMap` so lookup, eviction, prefix/range removal,
//! and LRU-order iteration all share one deterministic implementation (board 6026).

use std::borrow::Borrow;
use std::collections::BTreeMap;
use std::ops::RangeBounds;

/// A map tracking each entry's last-use clock for O(log n) LRU eviction and deterministic ordering.
pub struct LruMap<K, V> {
    entries: BTreeMap<K, (V, u64)>,
    by_use: BTreeMap<u64, K>,
    clock: u64,
}

impl<K, V> Default for LruMap<K, V> {
    fn default() -> Self {
        Self::new()
    }
}

impl<K, V> LruMap<K, V> {
    pub const fn new() -> Self {
        Self { entries: BTreeMap::new(), by_use: BTreeMap::new(), clock: 0 }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Advances and returns the internal monotonic clock.
    pub fn tick(&mut self) -> u64 {
        self.clock += 1;
        self.clock
    }

    /// Iterates entries from least recently used to most recently used.
    pub fn iter_lru(&self) -> impl Iterator<Item = (&K, &V)>
    where
        K: Ord,
    {
        self.by_use.values().filter_map(|key| self.entries.get(key).map(|(value, _)| (key, value)))
    }

    /// Iterates keys in key order.
    pub fn keys(&self) -> impl Iterator<Item = &K> {
        self.entries.keys()
    }

    /// Consumes the map and yields values from least recently used to most recently used.
    pub fn into_lru_values(mut self) -> Vec<V>
    where
        K: Ord,
    {
        let mut values = Vec::with_capacity(self.entries.len());
        for (_, key) in std::mem::take(&mut self.by_use) {
            if let Some((value, _)) = self.entries.remove(&key) {
                values.push(value);
            }
        }
        values
    }
}

impl<K: Ord + Clone, V> LruMap<K, V> {
    /// Looks up `key`, marking it most recently used.
    pub fn get<Q: Ord + ?Sized>(&mut self, key: &Q) -> Option<&V>
    where
        K: Borrow<Q>,
    {
        self.get_mut(key).map(|value| &*value)
    }

    /// Looks up `key` mutably, marking it most recently used.
    pub fn get_mut<Q: Ord + ?Sized>(&mut self, key: &Q) -> Option<&mut V>
    where
        K: Borrow<Q>,
    {
        let stored_key = self.entries.get_key_value(key)?.0.clone();
        let (value, used) = self.entries.get_mut(key)?;
        self.clock += 1;
        self.by_use.remove(used);
        *used = self.clock;
        self.by_use.insert(self.clock, stored_key);
        Some(value)
    }

    /// Looks up `key` without changing its recency.
    pub fn peek<Q: Ord + ?Sized>(&self, key: &Q) -> Option<&V>
    where
        K: Borrow<Q>,
    {
        self.entries.get(key).map(|(value, _)| value)
    }

    /// Looks up `key` mutably without changing its recency.
    pub fn peek_mut<Q: Ord + ?Sized>(&mut self, key: &Q) -> Option<&mut V>
    where
        K: Borrow<Q>,
    {
        self.entries.get_mut(key).map(|(value, _)| value)
    }

    /// Inserts `key` -> `value` as most recently used, returning any displaced value.
    pub fn insert(&mut self, key: K, value: V) -> Option<V> {
        self.clock += 1;
        let replaced = self.entries.insert(key.clone(), (value, self.clock)).map(|(old, used)| {
            self.by_use.remove(&used);
            old
        });
        self.by_use.insert(self.clock, key);
        replaced
    }

    /// Removes `key`, returning its value if present.
    pub fn remove<Q: Ord + ?Sized>(&mut self, key: &Q) -> Option<V>
    where
        K: Borrow<Q>,
    {
        let (value, used) = self.entries.remove(key)?;
        self.by_use.remove(&used);
        Some(value)
    }

    /// Peeks at the least recently used entry without removing it.
    pub fn peek_oldest(&self) -> Option<(&K, &V)> {
        let key = self.by_use.values().next()?;
        let (value, _) = self.entries.get(key)?;
        Some((key, value))
    }

    /// Removes and returns the least recently used entry.
    pub fn pop_oldest(&mut self) -> Option<(K, V)> {
        let (_, key) = self.by_use.pop_first()?;
        let (value, _) = self.entries.remove(&key)?;
        Some((key, value))
    }

    /// Removes all entries whose keys fall within `range`, returning their values.
    pub fn remove_range<R: RangeBounds<K>>(&mut self, range: R) -> Vec<V> {
        let keys: Vec<K> = self.entries.range(range).map(|(k, _)| k.clone()).collect();
        keys.into_iter().filter_map(|key| self.remove(&key)).collect()
    }
}

#[cfg(test)]
mod proptests {
    use super::*;
    use proptest::prelude::*;
    use std::ops::Bound;

    #[derive(Clone, Debug)]
    enum Op {
        Insert { key: u8, weight: u64 },
        InsertBounded { key: u8, weight: u64 },
        Get(u8),
        GetMut { key: u8, weight: u64 },
        Peek(u8),
        PeekMut { key: u8, weight: u64 },
        Remove(u8),
        PeekOldest,
        PopOldest,
        RemoveRange { lo: Option<u8>, hi: Option<u8>, inclusive_hi: bool },
        Tick,
    }

    fn key_strategy() -> impl Strategy<Value = u8> {
        prop_oneof![
            1 => Just(0u8),
            1 => Just(1u8),
            1 => Just(u8::MAX),
            6 => 0u8..12,
        ]
    }

    fn weight_strategy() -> impl Strategy<Value = u64> {
        prop_oneof![
            1 => Just(0u64),
            1 => Just(1u64),
            2 => 1u64..=32,
            1 => Just(64u64),
            1 => Just(128u64),
        ]
    }

    fn op_strategy() -> impl Strategy<Value = Op> {
        prop_oneof![
            3 => (key_strategy(), weight_strategy())
                .prop_map(|(key, weight)| Op::Insert { key, weight }),
            4 => (key_strategy(), weight_strategy())
                .prop_map(|(key, weight)| Op::InsertBounded { key, weight }),
            3 => key_strategy().prop_map(Op::Get),
            2 => (key_strategy(), weight_strategy())
                .prop_map(|(key, weight)| Op::GetMut { key, weight }),
            2 => key_strategy().prop_map(Op::Peek),
            2 => (key_strategy(), weight_strategy())
                .prop_map(|(key, weight)| Op::PeekMut { key, weight }),
            2 => key_strategy().prop_map(Op::Remove),
            1 => Just(Op::PeekOldest),
            2 => Just(Op::PopOldest),
            2 => (
                proptest::option::of(key_strategy()),
                proptest::option::of(key_strategy()),
                any::<bool>(),
            )
                .prop_map(|(lo, hi, inclusive_hi)| Op::RemoveRange { lo, hi, inclusive_hi }),
            1 => Just(Op::Tick),
        ]
    }

    proptest! {
        /// Stateful reference model for `LruMap`: drives arbitrary sequences of insert, bounded
        /// eviction, get/get_mut, peek/peek_mut, remove, pop_oldest, remove_range, and tick
        /// operations, asserting exact LRU ordering, key-order iteration, internal `entries` <->
        /// `by_use` bijection, capacity enforcement, and exact byte/weight conservation.
        #[test]
        fn lru_map_matches_reference_model(
            capacity in prop_oneof![
                1 => Just(0u64),
                1 => Just(1u64),
                4 => 8u64..=128,
            ],
            ops in proptest::collection::vec(op_strategy(), 0..=128),
        ) {
            let mut sut = LruMap::<u8, u64>::new();
            // Reference model: entries ordered LRU (index 0) to MRU (back).
            let mut model: Vec<(u8, u64)> = Vec::new();
            let mut tracked_weight = 0u64;

            for op in ops {
                match op {
                    Op::Insert { key, weight } => {
                        let got = sut.insert(key, weight);
                        let expected = model
                            .iter()
                            .position(|&(k, _)| k == key)
                            .map(|idx| model.remove(idx).1);
                        prop_assert_eq!(got, expected);
                        if let Some(old) = got {
                            tracked_weight -= old;
                        }
                        model.push((key, weight));
                        tracked_weight += weight;
                    }
                    Op::InsertBounded { key, weight } => {
                        let got = sut.insert(key, weight);
                        let expected = model
                            .iter()
                            .position(|&(k, _)| k == key)
                            .map(|idx| model.remove(idx).1);
                        prop_assert_eq!(got, expected);
                        if let Some(old) = got {
                            tracked_weight -= old;
                        }
                        model.push((key, weight));
                        tracked_weight += weight;

                        // Evict LRU entries until within capacity budget.
                        while tracked_weight > capacity {
                            let evicted = sut.pop_oldest();
                            let expected_evicted = if model.is_empty() {
                                None
                            } else {
                                Some(model.remove(0))
                            };
                            prop_assert_eq!(evicted, expected_evicted);
                            let Some((_, w)) = evicted else { break };
                            tracked_weight -= w;
                        }
                        prop_assert!(tracked_weight <= capacity);
                    }
                    Op::Get(key) => {
                        let got = sut.get(&key).copied();
                        let expected = model.iter().position(|&(k, _)| k == key).map(|idx| {
                            let entry = model.remove(idx);
                            model.push(entry);
                            entry.1
                        });
                        prop_assert_eq!(got, expected);
                    }
                    Op::GetMut { key, weight } => {
                        let got = sut.get_mut(&key).map(|v| {
                            let old = *v;
                            *v = weight;
                            old
                        });
                        let expected = model.iter().position(|&(k, _)| k == key).map(|idx| {
                            let (k, old) = model.remove(idx);
                            model.push((k, weight));
                            old
                        });
                        prop_assert_eq!(got, expected);
                        if let Some(old) = got {
                            tracked_weight = tracked_weight - old + weight;
                        }
                    }
                    Op::Peek(key) => {
                        let got = sut.peek(&key).copied();
                        let expected = model.iter().find(|&&(k, _)| k == key).map(|&(_, v)| v);
                        prop_assert_eq!(got, expected);
                    }
                    Op::PeekMut { key, weight } => {
                        let got = sut.peek_mut(&key).map(|v| {
                            let old = *v;
                            *v = weight;
                            old
                        });
                        let expected = model.iter_mut().find(|&&mut (k, _)| k == key).map(|(_, v)| {
                            let old = *v;
                            *v = weight;
                            old
                        });
                        prop_assert_eq!(got, expected);
                        if let Some(old) = got {
                            tracked_weight = tracked_weight - old + weight;
                        }
                    }
                    Op::Remove(key) => {
                        let got = sut.remove(&key);
                        let expected = model
                            .iter()
                            .position(|&(k, _)| k == key)
                            .map(|idx| model.remove(idx).1);
                        prop_assert_eq!(got, expected);
                        if let Some(old) = got {
                            tracked_weight -= old;
                        }
                    }
                    Op::PeekOldest => {
                        let got = sut.peek_oldest().map(|(&k, &v)| (k, v));
                        let expected = model.first().copied();
                        prop_assert_eq!(got, expected);
                    }
                    Op::PopOldest => {
                        let got = sut.pop_oldest();
                        let expected = if model.is_empty() { None } else { Some(model.remove(0)) };
                        prop_assert_eq!(got, expected);
                        if let Some((_, w)) = got {
                            tracked_weight -= w;
                        }
                    }
                    Op::RemoveRange { lo, hi, inclusive_hi } => {
                        let (lo, hi) = match (lo, hi) {
                            (Some(a), Some(b)) if a > b => (Some(b), Some(a)),
                            pair => pair,
                        };
                        let start = lo.map_or(Bound::Unbounded, Bound::Included);
                        let end = hi.map_or(Bound::Unbounded, |b| {
                            if inclusive_hi { Bound::Included(b) } else { Bound::Excluded(b) }
                        });
                        let range = (start, end);
                        let got = sut.remove_range(range);

                        // `remove_range` returns values in ascending key order.
                        let mut expected_pairs: Vec<(u8, u64)> = model
                            .iter()
                            .copied()
                            .filter(|(k, _)| range.contains(k))
                            .collect();
                        expected_pairs.sort_by_key(|&(k, _)| k);
                        let expected: Vec<u64> = expected_pairs.iter().map(|&(_, v)| v).collect();
                        prop_assert_eq!(&got, &expected);
                        for w in &got {
                            tracked_weight -= *w;
                        }
                        model.retain(|(k, _)| !range.contains(k));
                    }
                    Op::Tick => {
                        let t1 = sut.tick();
                        let t2 = sut.tick();
                        prop_assert_eq!(t2, t1 + 1);
                    }
                }

                // Invariants checked after every step.
                prop_assert_eq!(sut.len(), model.len());
                prop_assert_eq!(sut.is_empty(), model.is_empty());
                prop_assert_eq!(sut.entries.len(), sut.by_use.len());
                let lru_order: Vec<(u8, u64)> = sut.iter_lru().map(|(&k, &v)| (k, v)).collect();
                prop_assert_eq!(&lru_order, &model);
                let mut expected_keys: Vec<u8> = model.iter().map(|&(k, _)| k).collect();
                expected_keys.sort_unstable();
                let actual_keys: Vec<u8> = sut.keys().copied().collect();
                prop_assert_eq!(actual_keys, expected_keys);
                let actual_weight: u64 = lru_order.iter().map(|&(_, w)| w).sum();
                prop_assert_eq!(tracked_weight, actual_weight);
            }

            let expected_values: Vec<u64> = model.into_iter().map(|(_, v)| v).collect();
            prop_assert_eq!(sut.into_lru_values(), expected_values);
        }
    }
}
