// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Extent lookup, eviction order and trimming idle entries.

use super::*;

/// Ordering key for a resident cached extent in [`EvictionIndex`] (board 12315): unmapped extents
/// before mapped (`CachedExtent::eviction_order`), then least-recently-used (`CachedExtent::used`),
/// tie-broken by each `CachedExtent`'s unique `eviction_id`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct EvictionKey {
    pub(super) mapped: bool,
    pub(super) used: u64,
    pub(super) id: u64,
}

pub(super) struct EvictionEntry {
    pub(super) key: EvictionKey,
    pub(super) arena: ArenaId,
    /// Held weakly so [`ExtentCache::entries`] and [`let_go_least_used`] still observe
    /// `Arc::strong_count == 1` for idle cached extents.
    pub(super) extent: Weak<CachedExtent>,
}

/// Ordered index of resident (`present > 0`) cached extents for O(log N) relief eviction
/// (board 12315). Protected by a pure leaf lock (`ExtentCache::eviction`) that never acquires any
/// other lock and never drops an `Arc<CachedExtent>` while held.
///
/// `CachedExtent::used()` stays lock-free (two relaxed atomics); `pop_next` lazily re-keys an
/// extent if its `used` timestamp advanced since it was indexed (bounded to at most one re-key per
/// extent per pop via the entry `cutoff` clock).
#[derive(Default)]
pub(super) struct EvictionIndex {
    pub(super) global: BTreeSet<EvictionKey>,
    pub(super) by_arena: HashMap<ArenaId, BTreeSet<EvictionKey>>,
    pub(super) entries: HashMap<u64, EvictionEntry>,
}

impl EvictionIndex {
    pub(super) fn link(&mut self, key: EvictionKey, arena: ArenaId) {
        self.global.insert(key);
        self.by_arena.entry(arena).or_default().insert(key);
    }

    pub(super) fn unlink(&mut self, key: EvictionKey, arena: Option<ArenaId>) {
        self.global.remove(&key);
        if let Some(arena) = arena
            && let Some(set) = self.by_arena.get_mut(&arena)
        {
            set.remove(&key);
            if set.is_empty() {
                self.by_arena.remove(&arena);
            }
        }
    }

    // Keep the arena's set allocated when only the ordering changes.
    pub(super) fn rekey(&mut self, old: EvictionKey, new: EvictionKey, arena: ArenaId) {
        self.global.remove(&old);
        if let Some(set) = self.by_arena.get_mut(&arena) {
            set.remove(&old);
            set.insert(new);
        }
        self.global.insert(new);
    }

    pub(super) fn upsert(
        &mut self,
        id: u64,
        arena: ArenaId,
        mapped: bool,
        used: u64,
        extent: Weak<CachedExtent>,
    ) {
        let key = EvictionKey { mapped, used, id };
        if let Some(old) = self.entries.insert(id, EvictionEntry { key, arena, extent }) {
            if old.key == key && old.arena == arena {
                return;
            }
            self.unlink(old.key, Some(old.arena));
        }
        self.link(key, arena);
    }

    pub(super) fn set_mapped(&mut self, id: u64, mapped: bool, used: u64) {
        let Some(entry) = self.entries.get_mut(&id) else { return };
        let key = EvictionKey { mapped, used, id };
        if entry.key == key {
            return;
        }
        let arena = entry.arena;
        let old = std::mem::replace(&mut entry.key, key);
        self.rekey(old, key, arena);
    }

    pub(super) fn remove(&mut self, id: u64) {
        let Some(entry) = self.entries.remove(&id) else { return };
        self.unlink(entry.key, Some(entry.arena));
    }

    /// Pops the next eviction candidate in `(mapped, used)` order for `arena` (or any arena when
    /// `None`). Any upgraded `Arc<CachedExtent>` that is discarded (already evicted or lazily
    /// re-keyed) is pushed to `deferred_drops` so the caller drops it *after* releasing the
    /// index lock, preserving leaf-lock ordering and preventing `CachedExtent::drop` recursion.
    pub(super) fn pop_next(
        &mut self,
        arena: Option<ArenaId>,
        idle_only: bool,
        cutoff: u64,
        deferred_drops: &mut Vec<Arc<CachedExtent>>,
    ) -> Option<Arc<CachedExtent>> {
        loop {
            let key = match arena {
                Some(arena) => *self.by_arena.get(&arena)?.first()?,
                None => *self.global.first()?,
            };
            if idle_only && key.mapped {
                return None;
            }
            let Some(entry) = self.entries.get(&key.id) else {
                self.unlink(key, arena);
                continue;
            };
            let entry_arena = entry.arena;
            let Some(extent) = entry.extent.upgrade() else {
                self.remove(key.id);
                continue;
            };
            // Relaxed: a hint; an extent that becomes resident again registers anew.
            if extent.present.load(Ordering::Relaxed) == 0 {
                self.remove(key.id);
                deferred_drops.push(extent);
                continue;
            }
            let actual_mapped = extent.mapped.load(Ordering::Relaxed);
            let actual_used = extent.used.load(Ordering::Relaxed);
            let needs_rekey = (!key.mapped && actual_mapped)
                || (actual_mapped == key.mapped && actual_used > key.used && key.used < cutoff);
            if needs_rekey {
                let new_key = EvictionKey { mapped: actual_mapped, used: actual_used, id: key.id };
                self.rekey(key, new_key, entry_arena);
                if let Some(entry) = self.entries.get_mut(&key.id) {
                    entry.key = new_key;
                }
                deferred_drops.push(extent);
                continue;
            }
            self.remove(key.id);
            return Some(extent);
        }
    }
}

/// Indexed table of cached extents by `(ArenaId, ExtentId)`, paired with a secondary index of
/// non-default (tenant) arenas currently holding each `ExtentId` so public-hit checks are O(1)
/// and public promotion visits only arenas that actually hold a copy (board 14750, hotbed review
/// 409 #2505).
#[derive(Default)]
pub(super) struct ExtentsIndex {
    pub(super) entries: HashMap<(ArenaId, ExtentId), Cached>,
    /// For every `ExtentId` currently cached in at least one non-default (tenant) arena, the exact
    /// set of tenant arenas holding it. Always kept in sync with `entries`.
    pub(super) tenant_copies: HashMap<ExtentId, BTreeSet<ArenaId>>,
}

impl ExtentsIndex {
    pub(super) fn len(&self) -> usize {
        self.entries.len()
    }

    pub(super) fn contains_key(&self, key: &(ArenaId, ExtentId)) -> bool {
        self.entries.contains_key(key)
    }

    pub(super) fn get(&self, key: &(ArenaId, ExtentId)) -> Option<&Cached> {
        self.entries.get(key)
    }

    pub(super) fn get_mut(&mut self, key: &(ArenaId, ExtentId)) -> Option<&mut Cached> {
        self.entries.get_mut(key)
    }

    pub(super) fn iter(&self) -> std::collections::hash_map::Iter<'_, (ArenaId, ExtentId), Cached> {
        self.entries.iter()
    }

    pub(super) fn values(
        &self,
    ) -> std::collections::hash_map::Values<'_, (ArenaId, ExtentId), Cached> {
        self.entries.values()
    }

    pub(super) fn insert(&mut self, key: (ArenaId, ExtentId), value: Cached) -> Option<Cached> {
        let prev = self.entries.insert(key, value);
        if key.0 != ArenaId::DEFAULT && prev.is_none() {
            self.tenant_copies.entry(key.1).or_default().insert(key.0);
        }
        prev
    }

    pub(super) fn remove(&mut self, key: &(ArenaId, ExtentId)) -> Option<Cached> {
        let removed = self.entries.remove(key)?;
        if key.0 != ArenaId::DEFAULT
            && let Some(arenas) = self.tenant_copies.get_mut(&key.1)
        {
            arenas.remove(&key.0);
            if arenas.is_empty() {
                self.tenant_copies.remove(&key.1);
            }
        }
        Some(removed)
    }

    /// Removes and returns every entry belonging to `arena`.
    pub(super) fn remove_arena(&mut self, arena: ArenaId) -> Vec<Cached> {
        let mut removed = Vec::new();
        for ((of, extent), cached) in self.entries.extract_if(|(of, _), _| *of == arena) {
            if of != ArenaId::DEFAULT
                && let Some(arenas) = self.tenant_copies.get_mut(&extent)
            {
                arenas.remove(&of);
                if arenas.is_empty() {
                    self.tenant_copies.remove(&extent);
                }
            }
            removed.push(cached);
        }
        removed
    }

    /// O(1) check for whether any non-default (tenant) arena currently holds `extent`.
    pub(super) fn has_tenant_copies(&self, extent: ExtentId) -> bool {
        self.tenant_copies.contains_key(&extent)
    }

    /// Removes and returns all non-default (tenant) arena copies of `extent` in O(copies).
    pub(super) fn take_tenant_copies(&mut self, extent: ExtentId) -> Vec<Cached> {
        let Some(arenas) = self.tenant_copies.remove(&extent) else {
            return Vec::new();
        };
        arenas.into_iter().filter_map(|arena| self.entries.remove(&(arena, extent))).collect()
    }
}

/// The key `extent` of `arena` is cached by: the default arena's, if it holds it, as every VM
/// process may read it, a tenant's too: one copy (TASK-234).
pub(super) fn held_key(
    extents: &ExtentsIndex,
    arena: ArenaId,
    extent: ExtentId,
) -> (ArenaId, ExtentId) {
    let public = (ArenaId::DEFAULT, extent);
    if arena != ArenaId::DEFAULT && extents.contains_key(&public) {
        public
    } else {
        (arena, extent)
    }
}

/// Takes out of the cache `extents` those asked for longest ago that nothing else holds, down to
/// seven eighths of `most`, and returns them, for the caller to let go of past the cache's lock
/// (TASK-104).
pub(super) fn let_go_least_used(extents: &mut ExtentsIndex, most: usize) -> Vec<Cached> {
    // Those no cell open reads first, which none asks for but to cache them anew. Keep a public
    // wrapper indexed while its `Promoted::from` tenant source still has external owners so later
    // `forget()` calls can still reach and revoke it (review 295 finding 1720).
    let mut idle: Vec<((bool, u64), (ArenaId, ExtentId))> = (extents.iter())
        .filter(|(_, cached)| cached.extent.is_trim_idle())
        .map(|(key, cached)| {
            let open = cached.holders.any_open();
            ((open, cached.extent.used.load(Ordering::Relaxed)), *key)
        })
        .collect();
    idle.sort_unstable_by_key(|(order, _)| *order);
    let excess = extents.len().saturating_sub(most - most / 8);
    idle.into_iter().take(excess).filter_map(|(_, key)| extents.remove(&key)).collect()
}
