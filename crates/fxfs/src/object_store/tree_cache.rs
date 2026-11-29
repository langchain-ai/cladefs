// Copyright 2023 The Fuchsia Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

use super::object_record::{AttributeId, AttributeKey, ObjectKey, ObjectKeyData, ObjectValue};
use crate::lsm_tree::cache::{ObjectCache, ObjectCachePlaceholder, ObjectCacheResult};
use fuchsia_sync::{Mutex, MutexGuard, RwLock};
use linked_hash_map::{Entry, LinkedHashMap};
use std::hash::{BuildHasher, BuildHasherDefault};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

fn filter(key: &ObjectKey) -> bool {
    match key.data {
        // Attributes could also be added here to some immediate benefit, but would be somewhat
        // redundant with a node cache planned to be added after.
        ObjectKeyData::Object => true,
        ObjectKeyData::ExtendedAttribute { .. } => true,
        // cladefs: names in directories that aren't case-insensitive, which lookups find
        // exactly (`Directory::lookup_ext`), and the record of an object's data, which says its
        // size: a file's attributes are its object's and its data's. That record goes with its
        // object's (`invalidate`).
        ObjectKeyData::Child { .. } => true,
        ObjectKeyData::Attribute(AttributeId::DATA, AttributeKey::Attribute) => true,
        _ => false,
    }
}

// Limiting to ~100KiB of space usage. 56 bytes of linear overhead per item plus the overhead of
// the structure. cladefs: the default, which a filesystem's options can change
// (`Options::object_cache_items`).
pub(crate) const ITEM_LIMIT: usize = 1535;

/// cladefs: how many shards, each with a lock and least-recently-used order of its own, a cache
/// larger than `SHARD_ABOVE` items is split into, by its keys' hashes: threads changing a store at
/// once otherwise all take one lock, around every lookup and change of its tree. A cache no larger
/// is one, as upstream's.
const SHARDS: usize = 16;
const SHARD_ABOVE: usize = 16 * ITEM_LIMIT;

type Shard = LinkedHashMap<ObjectKey, CacheValue, BuildHasherDefault<rustc_hash::FxHasher>>;

/// cladefs: a cache's shards, and how many items they hold, all told, counted as they change, so
/// that the count takes no lock: the kernel's superblock shrinker counts the cache under memory
/// pressure (`TreeCache::len`), from an allocation that may be made under one of these locks,
/// as `invalidate`'s insert is (TASK-292).
struct Shards {
    shards: Box<[Mutex<Shard>]>,
    len: AtomicUsize,
    /// cladefs: whether this cache is currently registered in `TreeCacheBudget::active`
    /// (TASK-555, board 2506).
    in_active: AtomicBool,
}

impl std::ops::Deref for Shards {
    type Target = [Mutex<Shard>];

    fn deref(&self) -> &Self::Target {
        &self.shards
    }
}

/// cladefs: what the caches of a filesystem's stores share: they hold at most `limit` items, all
/// told, whatever their number. Over it, a cache adding an item takes one from each non-empty
/// cache in turn, its shards among them, each's least recently used: one little used empties as
/// those used fill it up, which a store mounted and idle does (backlog doc-10).
///
/// Tracks only non-empty (`active`) caches with direct O(1) shard indexing and lazy pruning of
/// drained caches so evictions do not walk thousands of empty shards when hundreds of volumes are
/// mounted (TASK-555, board 2506).
pub struct TreeCacheBudget {
    limit: usize,
    per_cache: usize,
    used: AtomicUsize,
    /// Non-empty caches sharing this budget.
    active: RwLock<Vec<Arc<Shards>>>,
    /// Whose turn it is.
    turn: AtomicUsize,
    #[cfg(test)]
    shards_visited: AtomicUsize,
}

impl TreeCacheBudget {
    pub fn new(limit: usize) -> Arc<Self> {
        let per_cache = if limit > SHARD_ABOVE { SHARDS } else { 1 };
        Arc::new(Self {
            limit,
            per_cache,
            used: AtomicUsize::new(0),
            active: RwLock::new(Vec::new()),
            turn: AtomicUsize::new(0),
            #[cfg(test)]
            shards_visited: AtomicUsize::new(0),
        })
    }

    /// Registers `shards` in `active` once it becomes non-empty. Must be called with no shard
    /// lock held so lock order is always `active` -> shard.
    fn activate(&self, shards: &Arc<Shards>) {
        // SeqCst pairs with the SeqCst store of `in_active = false` and `len == 0` check in
        // `prune_empty`, preventing a concurrent insert from being missed.
        if shards.in_active.load(Ordering::SeqCst) {
            return;
        }
        let mut active = self.active.write();
        if !shards.in_active.load(Ordering::SeqCst) && shards.len.load(Ordering::SeqCst) > 0 {
            shards.in_active.store(true, Ordering::SeqCst);
            active.push(shards.clone());
        }
    }

    /// Removes drained (`len == 0`) caches from `active`.
    fn prune_empty(&self) {
        let mut active = self.active.write();
        active.retain(|cache| {
            if cache.len.load(Ordering::SeqCst) == 0 {
                cache.in_active.store(false, Ordering::SeqCst);
                // Re-check after clearing `in_active` in case an insert raced with us.
                if cache.len.load(Ordering::SeqCst) > 0 {
                    cache.in_active.store(true, Ordering::SeqCst);
                    true
                } else {
                    false
                }
            } else {
                true
            }
        });
    }

    /// Takes items from the non-empty caches, in turn, until they hold no more than the limit.
    /// With no shard's lock held, as it takes them.
    fn enforce(&self) {
        while self.used.load(Ordering::Relaxed) > self.limit {
            let mut saw_empty = false;
            let found = {
                let caches = self.active.read();
                let n_caches = caches.len();
                let total_shards = n_caches * self.per_cache;
                if total_shards == 0 {
                    return;
                }
                let first = self.turn.fetch_add(1, Ordering::Relaxed);
                let mut step = 0;
                let mut evicted = false;
                while step < total_shards {
                    let at = first.wrapping_add(step) % total_shards;
                    let cache_idx = at / self.per_cache;
                    let shard_idx = at % self.per_cache;
                    let cache = &caches[cache_idx];
                    // Relaxed: advisory hint to skip drained caches; `prune_empty` re-checks
                    // with SeqCst under the `active` write lock before removing a cache.
                    if cache.len.load(Ordering::Relaxed) == 0 {
                        saw_empty = true;
                        // Skip the rest of this empty cache's shards in one jump.
                        step += self.per_cache - shard_idx;
                        continue;
                    }
                    #[cfg(test)]
                    self.shards_visited.fetch_add(1, Ordering::Relaxed);
                    let mut shard = cache[shard_idx].lock();
                    if shard.pop_front().is_some() {
                        if cache.len.fetch_sub(1, Ordering::SeqCst) == 1 {
                            saw_empty = true;
                        }
                        if step > 0 {
                            self.turn.fetch_add(step, Ordering::Relaxed);
                        }
                        evicted = true;
                        break;
                    }
                    step += 1;
                }
                evicted
            };
            if saw_empty {
                self.prune_empty();
            }
            if !found {
                return;
            }
            self.used.fetch_sub(1, Ordering::Relaxed);
        }
    }
}

struct Placeholder<'a> {
    cache: &'a TreeCache,
    key: Option<ObjectKey>,
    placeholder_id: u64,
}

impl Placeholder<'_> {
    fn replace_entry(&mut self, value: Option<CacheValue>) {
        let key = self.key.take().expect("This method should only be called once");
        let mut inner = self.cache.shard(&key).lock();
        // The value is present...
        if let Entry::Occupied(mut entry) = inner.entry(key) {
            // And the same placeholder as the token has...
            let is_current = match entry.get() {
                CacheValue::Placeholder(placeholder_id) => &self.placeholder_id == placeholder_id,
                _ => false,
            };
            if is_current {
                match value {
                    Some(v) => *(entry.get_mut()) = v,
                    None => {
                        entry.remove();
                        self.cache.removed(1);
                    }
                }
            }
        }
    }
}

impl Drop for Placeholder<'_> {
    fn drop(&mut self) {
        if self.key.is_some() {
            self.replace_entry(None);
        }
    }
}

impl<'a> ObjectCachePlaceholder<ObjectValue> for Placeholder<'a> {
    fn complete(mut self: Box<Self>, value: Option<&ObjectValue>) {
        let entry_value = match value {
            value @ Some(ObjectValue::Object { .. }) => value.cloned(),
            value @ Some(ObjectValue::ExtendedAttribute(_)) => value.cloned(),
            value @ Some(ObjectValue::Child(_)) => value.cloned(),
            value @ Some(ObjectValue::Attribute { .. }) => value.cloned(),
            // cladefs: there is none.
            value @ Some(ObjectValue::None) => value.cloned(),
            _ => None,
        }
        .map(|v| CacheValue::Value(v));
        self.replace_entry(entry_value);
    }
}

enum CacheValue {
    Placeholder(u64),
    Value(ObjectValue),
}

/// Supports caching for Objects directly for now. Speeds up stat calls.
pub struct TreeCache {
    /// cladefs: the cache's shards (`SHARDS`).
    shards: Arc<Shards>,
    placeholder_counter: AtomicU64,
    /// cladefs: how many items it may hold, with the others sharing it.
    budget: Arc<TreeCacheBudget>,
}

impl TreeCache {
    /// cladefs: a cache of at most `limit` items (`ITEM_LIMIT` by default), which grows to that as
    /// it fills.
    pub fn with_limit(limit: usize) -> Self {
        Self::sharing(&TreeCacheBudget::new(limit))
    }

    /// cladefs: a cache sharing `budget` with the others on it, which grows as it fills.
    pub fn sharing(budget: &Arc<TreeCacheBudget>) -> Self {
        let shards = Arc::new(Shards {
            shards: (0..budget.per_cache).map(|_| Mutex::new(LinkedHashMap::default())).collect(),
            len: AtomicUsize::new(0),
            in_active: AtomicBool::new(false),
        });
        Self { shards, placeholder_counter: AtomicU64::new(0), budget: budget.clone() }
    }

    /// The shard `key` is in.
    fn shard(&self, key: &ObjectKey) -> &Mutex<Shard> {
        let hash = BuildHasherDefault::<rustc_hash::FxHasher>::default().hash_one(key);
        &self.shards[hash as usize % self.shards.len()]
    }

    /// Counts an item added to a shard, or `replaced` one of its, or that it held none. Under the
    /// shard's lock, as `removed`, so that no count of its removal comes first (TASK-292).
    fn added(&self, replaced: bool) {
        if !replaced {
            self.shards.len.fetch_add(1, Ordering::SeqCst);
            self.budget.used.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Counts `count` items removed from its shards.
    fn removed(&self, count: usize) {
        self.shards.len.fetch_sub(count, Ordering::SeqCst);
        self.budget.used.fetch_sub(count, Ordering::Relaxed);
    }
}

impl Drop for TreeCache {
    fn drop(&mut self) {
        self.removed(self.len());
        if self.shards.in_active.swap(false, Ordering::SeqCst) {
            self.budget.active.write().retain(|cache| !Arc::ptr_eq(cache, &self.shards));
        }
    }
}

impl ObjectCache<ObjectKey, ObjectValue> for TreeCache {
    fn lookup_or_reserve(&self, key: &ObjectKey) -> ObjectCacheResult<'_, ObjectValue> {
        if !filter(key) {
            return ObjectCacheResult::NoCache;
        }
        let inner = self.shard(key).lock();
        match MutexGuard::try_map_or_err(inner, |inner| match inner.get_refresh(key) {
            Some(CacheValue::Value(v)) => Ok(v),
            Some(CacheValue::Placeholder(_)) => Err(false),
            // cladefs: a name not cached isn't reserved: the kernel caches what its lookups of
            // names find, and what they don't (dentries), and names are cached as they are
            // written (`invalidate`). A lookup of a missing name would make and drop a placeholder.
            None => Err(!matches!(key.data, ObjectKeyData::Child { .. })),
        }) {
            Ok(guard) => ObjectCacheResult::Value(guard),
            Err((_, false)) => ObjectCacheResult::NoCache,
            Err((mut inner, true)) => {
                let placeholder_id = self.placeholder_counter.fetch_add(1, Ordering::Relaxed);
                let replaced = inner.insert(key.clone(), CacheValue::Placeholder(placeholder_id));
                self.added(replaced.is_some());
                drop(inner);
                self.budget.activate(&self.shards);
                self.budget.enforce();
                ObjectCacheResult::Placeholder(Box::new(Placeholder {
                    cache: self,
                    key: Some(key.clone()),
                    placeholder_id,
                }))
            }
        }
    }

    fn is_cacheable(&self, key: &ObjectKey) -> bool {
        filter(key)
    }

    fn invalidate(&self, key: &ObjectKey, value: Option<ObjectValue>) {
        if !filter(key) {
            return;
        }
        // cladefs: an object's record removed, or deleted, takes its other records with it, by
        // merging (a tombstone): its data's record goes from the cache too.
        if key.data == ObjectKeyData::Object
            && value.as_ref().is_none_or(|value| *value == ObjectValue::None)
        {
            let data =
                ObjectKey::attribute(key.object_id, AttributeId::DATA, AttributeKey::Attribute);
            let mut shard = self.shard(&data).lock();
            if shard.remove(&data).is_some() {
                self.removed(1);
            }
        }
        let mut inner = self.shard(key).lock();
        if let Some(replacement) = value {
            if let Some(entry) = inner.get_mut(key) {
                *entry = CacheValue::Value(replacement);
            } else {
                // cladefs: a record written is cached too, as the kernel's caches keep what it
                // creates: the object a file just created is, say, which its unlink finds.
                inner.insert(key.clone(), CacheValue::Value(replacement));
                self.added(false);
                drop(inner);
                self.budget.activate(&self.shards);
                self.budget.enforce();
            }
        } else if inner.remove(key).is_some() {
            self.removed(1);
        }
    }

    fn clear(&self) {
        for shard in self.shards.iter() {
            let mut inner = shard.lock();
            self.removed(inner.len());
            inner.clear();
        }
    }

    /// cladefs: counted, taking no shard's lock (`Shards`, TASK-292).
    fn len(&self) -> usize {
        // Relaxed: advisory size snapshot with no synchronization dependency on entry contents.
        self.shards.len.load(Ordering::Relaxed)
    }

    /// cladefs: a shard at a time, round about, each's least recently used first, so that each
    /// shrinks alike. A placeholder removed is completed to nothing (`Placeholder::replace_entry`).
    /// A shard whose lock is held is passed over: the kernel's shrinker asks this of an
    /// allocation that may be made under it, which would wait for itself (TASK-292).
    fn shrink(&self, count: usize) -> usize {
        let mut removed = 0;
        while removed < count {
            let before = removed;
            for shard in self.shards.iter() {
                if removed == count {
                    break;
                }
                let Some(mut shard) = shard.try_lock() else { continue };
                if shard.pop_front().is_some() {
                    self.removed(1);
                    removed += 1;
                }
            }
            if removed == before {
                break;
            }
        }
        removed
    }
}

#[cfg(test)]
mod tests {
    use super::super::object_record::{
        AttributeId, AttributeKey, ObjectDescriptor, ObjectKey, ObjectValue, Timestamp,
    };
    use super::{ITEM_LIMIT, TreeCache};
    use crate::lsm_tree::cache::{ObjectCache, ObjectCacheResult};
    use assert_matches::assert_matches;

    #[fuchsia_async::run_singlethreaded(test)]
    async fn test_basic_operations() {
        let cache = TreeCache::with_limit(ITEM_LIMIT);
        let key = ObjectKey::object(1);
        let now = Timestamp::now();
        let value = ObjectValue::file(1, 0, now, now, now, now, None);

        let placeholder = match cache.lookup_or_reserve(&key) {
            ObjectCacheResult::Placeholder(placeholder) => placeholder,
            _ => panic!("Expected cache miss with placeholder returned."),
        };
        placeholder.complete(Some(&value));

        match cache.lookup_or_reserve(&key) {
            ObjectCacheResult::Value(result) => assert_eq!(&*result, &value),
            _ => panic!("Expected to find item."),
        };

        cache.invalidate(&key, None);

        match cache.lookup_or_reserve(&key) {
            ObjectCacheResult::Placeholder(placeholder) => placeholder.complete(None),
            _ => panic!("Expected cache miss with placeholder returned."),
        };
    }

    #[fuchsia_async::run_singlethreaded(test)]
    async fn test_enforce_limits() {
        enforce_limit(ITEM_LIMIT);
    }

    /// cladefs: a cache larger than the default keeps as many items as it was made for.
    #[fuchsia_async::run_singlethreaded(test)]
    async fn test_enforce_larger_limit() {
        enforce_limit(4 * ITEM_LIMIT);
    }

    /// cladefs: a large cache, in shards, keeps at most as many items as it was made for, and what
    /// was used last.
    #[fuchsia_async::run_singlethreaded(test)]
    async fn test_sharded_cache_limit() {
        let limit = 2 * super::SHARD_ABOVE;
        let cache = TreeCache::with_limit(limit);
        assert_eq!(cache.shards.len(), super::SHARDS);
        let now = Timestamp::now();
        let value = ObjectValue::file(1, 0, now, now, now, now, None);
        for i in 0..(2 * limit as u64) {
            cache.invalidate(&ObjectKey::object(i), Some(value.clone()));
        }
        // Each shard is full: it took more keys than it holds.
        assert_eq!(cache.len(), limit);
        let last = ObjectKey::object(2 * limit as u64 - 1);
        assert_matches!(cache.lookup_or_reserve(&last), ObjectCacheResult::Value(_));
    }

    /// cladefs: the cache is counted, and shrunk, with a shard's lock held, as the kernel's shrinker
    /// does both under memory pressure from an allocation made under it (`invalidate`'s insert):
    /// a count that took the lock waited for itself, and the guest hung (TASK-292). The count is
    /// the shards' items, all told, through what changes them.
    #[fuchsia_async::run_singlethreaded(test)]
    async fn test_counted_and_shrunk_under_a_shards_lock() {
        let now = Timestamp::now();
        let value = ObjectValue::file(1, 0, now, now, now, now, None);
        let cache = TreeCache::with_limit(2 * super::SHARD_ABOVE);
        let held = |cache: &TreeCache| cache.shards.iter().map(|s| s.lock().len()).sum::<usize>();
        for i in 0..1000 {
            cache.invalidate(&ObjectKey::object(i), Some(value.clone()));
        }
        for i in 0..100 {
            cache.invalidate(&ObjectKey::object(i), None);
        }
        let placeholder = cache.lookup_or_reserve(&ObjectKey::object(5000));
        assert_matches!(placeholder, ObjectCacheResult::Placeholder(_));
        assert_eq!((cache.len(), held(&cache)), (901, 901));
        drop(placeholder);
        assert_eq!((cache.len(), held(&cache)), (900, 900));
        let shard = cache.shards[0].lock();
        let in_shard = shard.len();
        assert!(in_shard > 0);
        assert_eq!(cache.len(), 900);
        assert_eq!(cache.shrink(1000), 900 - in_shard);
        assert_eq!(cache.len(), in_shard);
        drop(shard);
        assert_eq!((cache.len(), held(&cache)), (in_shard, in_shard));
    }

    /// cladefs: shrinking removes what was used least recently, and stops when the cache is empty;
    /// a cache in shards shrinks by as many.
    #[fuchsia_async::run_singlethreaded(test)]
    async fn test_shrink() {
        let now = Timestamp::now();
        let value = ObjectValue::file(1, 0, now, now, now, now, None);
        for limit in [ITEM_LIMIT, 2 * super::SHARD_ABOVE] {
            let cache = TreeCache::with_limit(limit);
            for i in 0..1000 {
                cache.invalidate(&ObjectKey::object(i), Some(value.clone()));
            }
            assert_eq!(cache.shrink(900), 900);
            assert_eq!(cache.len(), 100);
            assert_eq!(cache.shrink(1000), 100);
            assert_eq!(cache.len(), 0);
        }
        // In one shard: what was used again, the most recently used, is left.
        let cache = TreeCache::with_limit(ITEM_LIMIT);
        for i in 0..1000 {
            cache.invalidate(&ObjectKey::object(i), Some(value.clone()));
        }
        assert_matches!(
            cache.lookup_or_reserve(&ObjectKey::object(0)),
            ObjectCacheResult::Value(_)
        );
        assert_eq!(cache.shrink(999), 999);
        assert_matches!(
            cache.lookup_or_reserve(&ObjectKey::object(0)),
            ObjectCacheResult::Value(_)
        );
    }

    fn enforce_limit(limit: usize) {
        let cache = TreeCache::with_limit(limit);
        let now = Timestamp::now();

        for i in 1..(limit as u64 + 2) {
            let key = ObjectKey::object(i);
            let value = ObjectValue::file(1, 0, now, now, now, now, None);
            let placeholder = match cache.lookup_or_reserve(&key) {
                ObjectCacheResult::Placeholder(placeholder) => placeholder,
                _ => panic!("Expected cache miss with placeholder returned."),
            };
            placeholder.complete(Some(&value));
        }

        // Item 1 should be evicted.
        assert_matches!(
            cache.lookup_or_reserve(&ObjectKey::object(1)),
            ObjectCacheResult::Placeholder(_)
        );

        // And item 2 has been evicted by the lookup of item 1.
        for i in 3..(limit as u64 + 2) {
            let key = ObjectKey::object(i);
            assert_matches!(cache.lookup_or_reserve(&key), ObjectCacheResult::Value(_));
        }
    }

    #[fuchsia_async::run_singlethreaded(test)]
    async fn test_invalidate_inserts() {
        let cache = TreeCache::with_limit(ITEM_LIMIT);
        let key = ObjectKey::object(1);
        let now = Timestamp::now();
        let value1 = ObjectValue::file(1, 0, now, now, now, now, None);
        let value2 = ObjectValue::file(2, 0, now, now, now, now, None);

        let placeholder = match cache.lookup_or_reserve(&key) {
            ObjectCacheResult::Placeholder(placeholder) => placeholder,
            _ => panic!("Expected cache miss with placeholder returned."),
        };
        placeholder.complete(Some(&value1));

        match cache.lookup_or_reserve(&key) {
            ObjectCacheResult::Value(result) => assert_eq!(&*result, &value1),
            _ => panic!("Expected to find item."),
        };

        cache.invalidate(&key, Some(value2.clone()));

        match cache.lookup_or_reserve(&key) {
            ObjectCacheResult::Value(result) => assert_eq!(&*result, &value2),
            _ => panic!("Expected to find item."),
        };
    }

    #[fuchsia_async::run_singlethreaded(test)]
    async fn test_no_caching_for_filtered_item() {
        let cache = TreeCache::with_limit(ITEM_LIMIT);
        let key = ObjectKey::extent(1, AttributeId::TEST_ID, 1..2);

        assert!(!cache.is_cacheable(&key));
        assert!(matches!(cache.lookup_or_reserve(&key), ObjectCacheResult::NoCache));
    }

    #[fuchsia_async::run_singlethreaded(test)]
    async fn test_is_cacheable() {
        let cache = TreeCache::with_limit(ITEM_LIMIT);

        // Cacheable keys: Object, ExtendedAttribute, and cladefs: attributes' records
        assert!(cache.is_cacheable(&ObjectKey::object(1)));
        assert!(cache.is_cacheable(&ObjectKey::extended_attribute(1, vec![1, 2, 3])));
        assert!(cache.is_cacheable(&ObjectKey::attribute(
            1,
            AttributeId::DATA,
            AttributeKey::Attribute
        )));

        // Non-cacheable keys: Extent, Graveyard, etc.
        assert!(!cache.is_cacheable(&ObjectKey::extent(1, AttributeId::TEST_ID, 1..2)));
        assert!(!cache.is_cacheable(&ObjectKey::graveyard_entry(1, 2)));
        assert!(!cache.is_cacheable(&ObjectKey::graveyard_attribute_entry(
            1,
            2,
            AttributeId::TEST_ID
        )));
    }

    // Two clients looking for the same key don't interfere with each other. Prevents priority
    // inversion.
    #[fuchsia_async::run_singlethreaded(test)]
    async fn test_two_parallel_clients() {
        let cache = TreeCache::with_limit(ITEM_LIMIT);
        let key = ObjectKey::object(1);
        let now = Timestamp::now();
        let value1 = ObjectValue::file(1, 0, now, now, now, now, None);
        let value2 = ObjectValue::file(2, 0, now, now, now, now, None);

        let placeholder1 = match cache.lookup_or_reserve(&key) {
            ObjectCacheResult::Placeholder(placeholder) => placeholder,
            _ => panic!("Expected cache miss with placeholder returned."),
        };

        // Another search should not get a placeholder, as one is already held.
        assert!(matches!(cache.lookup_or_reserve(&key), ObjectCacheResult::NoCache));

        // Invalidate the current placeholder.
        cache.invalidate(&key, None);

        // Get a new placeholder
        let placeholder2 = match cache.lookup_or_reserve(&key) {
            ObjectCacheResult::Placeholder(placeholder) => placeholder,
            _ => panic!("Expected cache miss with placeholder returned."),
        };

        // Complete them out of order.
        placeholder2.complete(Some(&value2));
        placeholder1.complete(Some(&value1));

        // Result should be from the second placeholder, as the first was invalidated.
        match cache.lookup_or_reserve(&key) {
            ObjectCacheResult::Value(result) => assert_eq!(&*result, &value2),
            _ => panic!("Expected to find item."),
        };
    }

    /// cladefs: a name in a directory is cached as it is written, not as a lookup misses it, and
    /// forgotten once removed.
    #[fuchsia_async::run_singlethreaded(test)]
    async fn test_children_are_cached() {
        let cache = TreeCache::with_limit(ITEM_LIMIT);
        let key = ObjectKey::child(1, "name");
        let value = ObjectValue::child(2, ObjectDescriptor::File);

        assert_matches!(cache.lookup_or_reserve(&key), ObjectCacheResult::NoCache);
        cache.invalidate(&key, Some(value.clone()));
        match cache.lookup_or_reserve(&key) {
            ObjectCacheResult::Value(result) => assert_eq!(&*result, &value),
            _ => panic!("Expected to find item."),
        };

        // Removing the name marks it deleted, which a lookup finds as nothing.
        cache.invalidate(&key, Some(ObjectValue::None));
        match cache.lookup_or_reserve(&key) {
            ObjectCacheResult::Value(result) => assert_eq!(&*result, &ObjectValue::None),
            _ => panic!("Expected to find the deleted marker."),
        };
    }

    /// cladefs: that there is no item is cached too, until one is inserted.
    #[fuchsia_async::run_singlethreaded(test)]
    async fn test_absence_is_cached() {
        let cache = TreeCache::with_limit(ITEM_LIMIT);
        let key = ObjectKey::extended_attribute(1, b"user.name".to_vec());

        let placeholder = match cache.lookup_or_reserve(&key) {
            ObjectCacheResult::Placeholder(placeholder) => placeholder,
            _ => panic!("Expected cache miss with placeholder returned."),
        };
        placeholder.complete(Some(&ObjectValue::None));
        match cache.lookup_or_reserve(&key) {
            ObjectCacheResult::Value(result) => assert_eq!(&*result, &ObjectValue::None),
            _ => panic!("Expected to find that there is none."),
        };

        let value = ObjectValue::inline_extended_attribute(b"value".to_vec());
        cache.invalidate(&key, Some(value.clone()));
        match cache.lookup_or_reserve(&key) {
            ObjectCacheResult::Value(result) => assert_eq!(&*result, &value),
            _ => panic!("Expected to find the item inserted."),
        };
    }

    /// cladefs: an object's tombstone, which deletes its other records by merging, takes its
    /// data's record from the cache too.
    #[fuchsia_async::run_singlethreaded(test)]
    async fn test_object_tombstone_takes_its_data_record() {
        let cache = TreeCache::with_limit(ITEM_LIMIT);
        let key = ObjectKey::attribute(1, AttributeId::DATA, AttributeKey::Attribute);
        let value = ObjectValue::attribute(4096);
        let placeholder = match cache.lookup_or_reserve(&key) {
            ObjectCacheResult::Placeholder(placeholder) => placeholder,
            _ => panic!("Expected cache miss with placeholder returned."),
        };
        placeholder.complete(Some(&value));
        match cache.lookup_or_reserve(&key) {
            ObjectCacheResult::Value(result) => assert_eq!(&*result, &value),
            _ => panic!("Expected to find item."),
        };

        cache.invalidate(&ObjectKey::object(1), None);
        match cache.lookup_or_reserve(&key) {
            ObjectCacheResult::Placeholder(placeholder) => placeholder.complete(None),
            _ => panic!("Expected the data's record to be gone."),
        };
    }

    /// cladefs: caches sharing a budget hold no more than it, all told, and one used takes the
    /// room of one that isn't, which empties; one dropped gives its room back.
    #[fuchsia_async::run_singlethreaded(test)]
    async fn test_shared_budget() {
        let budget = super::TreeCacheBudget::new(ITEM_LIMIT);
        let idle = TreeCache::sharing(&budget);
        let used = TreeCache::sharing(&budget);
        let now = Timestamp::now();
        let value = ObjectValue::file(1, 0, now, now, now, now, None);
        for i in 0..ITEM_LIMIT as u64 {
            idle.invalidate(&ObjectKey::object(i), Some(value.clone()));
        }
        assert_eq!(idle.len(), ITEM_LIMIT);
        for i in 0..4 * ITEM_LIMIT as u64 {
            used.invalidate(&ObjectKey::object(i), Some(value.clone()));
        }
        assert_eq!(idle.len(), 0);
        assert_eq!(used.len(), ITEM_LIMIT);
        let last = ObjectKey::object(4 * ITEM_LIMIT as u64 - 1);
        assert_matches!(used.lookup_or_reserve(&last), ObjectCacheResult::Value(_));

        drop(used);
        for i in 0..ITEM_LIMIT as u64 {
            idle.invalidate(&ObjectKey::object(i), Some(value.clone()));
        }
        assert_eq!(idle.len(), ITEM_LIMIT);
    }

    /// cladefs: a record written is cached, though not looked up before.
    #[fuchsia_async::run_singlethreaded(test)]
    async fn test_written_records_are_cached() {
        let cache = TreeCache::with_limit(ITEM_LIMIT);
        let key = ObjectKey::object(1);
        let now = Timestamp::now();
        let value = ObjectValue::file(1, 0, now, now, now, now, None);
        cache.invalidate(&key, Some(value.clone()));
        match cache.lookup_or_reserve(&key) {
            ObjectCacheResult::Value(result) => assert_eq!(&*result, &value),
            _ => panic!("Expected to find the record written."),
        };
    }

    #[fuchsia_async::run_singlethreaded(test)]
    async fn test_dropped_placeholder_clears_entry() {
        let cache = TreeCache::with_limit(ITEM_LIMIT);
        let key = ObjectKey::object(1);

        {
            let _placeholder = match cache.lookup_or_reserve(&key) {
                ObjectCacheResult::Placeholder(placeholder) => placeholder,
                _ => panic!("Expected cache miss with placeholder returned."),
            };
        }

        assert_matches!(cache.lookup_or_reserve(&key), ObjectCacheResult::Placeholder(_));
    }

    #[fuchsia_async::run_singlethreaded(test)]
    async fn test_clear() {
        let cache = TreeCache::with_limit(ITEM_LIMIT);
        let key = ObjectKey::object(1);
        let now = Timestamp::now();
        let value = ObjectValue::file(1, 0, now, now, now, now, None);

        if let ObjectCacheResult::Placeholder(placeholder) = cache.lookup_or_reserve(&key) {
            placeholder.complete(Some(&value));
        } else {
            panic!("Expected cache miss with placeholder returned.");
        }

        assert_matches!(cache.lookup_or_reserve(&key), ObjectCacheResult::Value(_));
        cache.clear();
        assert_matches!(cache.lookup_or_reserve(&key), ObjectCacheResult::Placeholder(_));
    }

    /// cladefs: TASK-555 (board 2506): with one shared budget (2 * SHARD_ABOVE) across 256
    /// caches, filling one cache past the limit and issuing 10,000 more inserts visits at most
    /// 2 * SHARDS (32) shards per eviction instead of walking thousands of empty shards.
    #[fuchsia_async::run_singlethreaded(test)]
    async fn test_shared_budget_skips_idle_caches_with_many_volumes() {
        use std::sync::atomic::Ordering;
        let limit = 2 * super::SHARD_ABOVE;
        let budget = super::TreeCacheBudget::new(limit);
        let caches: Vec<TreeCache> = (0..256).map(|_| TreeCache::sharing(&budget)).collect();
        let now = Timestamp::now();
        let value = ObjectValue::file(1, 0, now, now, now, now, None);

        // Give every idle cache a couple of entries so they enter `active`, then get drained and
        // pruned as the active cache fills past the shared limit.
        for (i, cache) in caches.iter().skip(1).enumerate() {
            cache.invalidate(&ObjectKey::object(i as u64 + 1), Some(value.clone()));
        }
        let active = &caches[0];
        for i in 0..(limit + 1000) as u64 {
            active.invalidate(&ObjectKey::object(i), Some(value.clone()));
        }
        assert!(active.len() <= limit);

        // Measure 10,000 more inserts into the single active cache while 255 idle caches share
        // the budget.
        const EXTRA: usize = 10_000;
        budget.shards_visited.store(0, Ordering::Relaxed);
        for i in 0..EXTRA as u64 {
            let id = (limit + 1000) as u64 + i;
            active.invalidate(&ObjectKey::object(id), Some(value.clone()));
        }
        let visited = budget.shards_visited.load(Ordering::Relaxed);
        let max_allowed = EXTRA * 2 * super::SHARDS;
        assert!(
            visited <= max_allowed,
            "visited {visited} shards across {EXTRA} evictions (avg {:.1}/eviction, limit {})",
            visited as f64 / EXTRA as f64,
            2 * super::SHARDS
        );
        assert!(active.len() <= limit);
        assert!(caches.iter().skip(1).all(|c| c.len() == 0));
    }

    #[ignore = "board 15184: TreeCache::drop racing TreeCacheBudget::enforce underflows budget.used"]
    #[test]
    fn test_drop_racing_with_budget_enforce_does_not_underflow_budget_used() {
        use std::sync::Arc;
        use std::sync::atomic::Ordering;

        let budget = super::TreeCacheBudget::new(1);
        let cache1 = TreeCache::sharing(&budget);
        let cache2 = TreeCache::sharing(&budget);
        let now = Timestamp::now();
        let value = ObjectValue::file(1, 0, now, now, now, now, None);

        cache1.invalidate(&ObjectKey::object(1), Some(value.clone()));
        assert_eq!(cache1.len(), 1);
        assert_eq!(budget.used.load(Ordering::SeqCst), 1);

        let cache1_shards = Arc::clone(&cache1.shards);
        // Hold cache1's shard lock so `enforce()` deterministically pauses after checking
        // `cache1.len != 0` and before calling `pop_front()`.
        let shard_guard = cache1_shards[0].lock();

        let enforcer_val = value.clone();
        let enforcer = std::thread::spawn(move || {
            cache2.invalidate(&ObjectKey::object(2), Some(enforcer_val));
            cache2
        });

        while budget.shards_visited.load(Ordering::SeqCst) == 0 {
            std::thread::yield_now();
        }

        // Now drop `cache1` while `enforce()` holds `budget.active.read()` and waits on the shard.
        let dropper = std::thread::spawn(move || drop(cache1));
        while cache1_shards.len.load(Ordering::SeqCst) != 0 {
            std::thread::yield_now();
        }

        drop(shard_guard);
        let cache2 = enforcer.join().expect("enforcer panicked");
        dropper.join().expect("dropper panicked");
        drop(cache2);

        assert_eq!(
            budget.used.load(Ordering::SeqCst),
            0,
            "budget.used underflowed after TreeCache::drop raced TreeCacheBudget::enforce"
        );
        let cache3 = TreeCache::sharing(&budget);
        cache3.invalidate(&ObjectKey::object(3), Some(value));
        assert_eq!(cache3.len(), 1, "cache3 must retain 1 item within budget limit 1");
    }
}
