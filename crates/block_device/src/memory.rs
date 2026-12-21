// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Daemon-scoped heap buffer accounting and governor relief for [`BlockDevice`] (`dirty_buf`,
//! `plan_data`, `plan_owners`).

use crate::BlockDevice;
use std::ops::{Deref, DerefMut};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError, Weak};

/// Default maximum idle capacity retained per reusable buffer (`dirty_buf`, `plan_data`,
/// `plan_owners`) after a flush completes when the host has ample memory.
pub const DEFAULT_RETAIN_CAP: usize = 16 << 20;

/// Minimum per-buffer retained capacity worth keeping under a tight budget; below this, idle
/// buffers drop straight back to the allocator (`0`) after each flush.
const MIN_RETAIN_CAP: u64 = 64 << 10;

/// Shared heap-buffer tracker and relief handle for a group of [`BlockDevice`] instances (one per
/// daemon in `cladefsd`, avoiding process-wide statics under `madsim`).
pub struct MemoryTracker {
    held: AtomicU64,
    peak: AtomicU64,
    retain_cap: AtomicU64,
    last_target: AtomicU64,
    dirty_limit: AtomicU64,
    on_release: OnceLock<Arc<dyn Fn() + Send + Sync>>,
    devices: Mutex<Vec<Weak<BlockDevice>>>,
}

impl Default for MemoryTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl MemoryTracker {
    /// Creates an unconstrained tracker retaining up to [`DEFAULT_RETAIN_CAP`] per idle buffer.
    pub fn new() -> Self {
        Self {
            held: AtomicU64::new(0),
            peak: AtomicU64::new(0),
            retain_cap: AtomicU64::new(DEFAULT_RETAIN_CAP as u64),
            last_target: AtomicU64::new(u64::MAX),
            dirty_limit: AtomicU64::new(u64::MAX),
            on_release: OnceLock::new(),
            devices: Mutex::new(Vec::new()),
        }
    }

    /// Registers a one-time callback invoked whenever tracked bytes decrease (used by the daemon to
    /// wake tasks waiting on the shared disk-commit memory budget).
    pub fn set_on_release(&self, cb: Arc<dyn Fn() + Send + Sync>) {
        // Ignore repeat registration if already set.
        let _ = self.on_release.set(cb);
    }

    /// Bytes currently held across all tracked [`BlockDevice`] `dirty_buf`, `plan_data`, and
    /// `plan_owners` buffers.
    pub fn held(&self) -> u64 {
        self.held.load(Ordering::Relaxed)
    }

    /// Peak tracked bytes observed so far.
    pub fn peak(&self) -> u64 {
        self.peak.load(Ordering::Relaxed)
    }

    /// Current per-buffer idle capacity cap applied after a flush completes.
    pub fn retain_cap(&self) -> usize {
        self.retain_cap.load(Ordering::Relaxed).min(usize::MAX as u64) as usize
    }

    /// Governed dirty-buffer ceiling advised to writers (such as FUSE), or `u64::MAX` when
    /// ungoverned.
    pub fn dirty_limit(&self) -> u64 {
        self.dirty_limit.load(Ordering::Relaxed)
    }

    /// Updates the governed dirty-buffer ceiling advised to writers.
    pub fn set_dirty_limit(&self, limit: u64) {
        self.dirty_limit.store(limit, Ordering::Relaxed);
    }

    pub(crate) fn add(&self, bytes: usize) {
        if bytes == 0 {
            return;
        }
        let now = self.held.fetch_add(bytes as u64, Ordering::Relaxed).saturating_add(bytes as u64);
        self.peak.fetch_max(now, Ordering::Relaxed);
    }

    pub(crate) fn sub(&self, bytes: usize) {
        if bytes == 0 {
            return;
        }
        let prev = self.held.fetch_sub(bytes as u64, Ordering::Relaxed);
        debug_assert!(
            prev >= bytes as u64,
            "block_device::MemoryTracker underflow: held {prev} < sub {bytes}"
        );
        if let Some(cb) = self.on_release.get() {
            cb();
        }
    }

    fn recompute_retain_cap(&self, target: u64, live_count: u64) {
        let new_retain = if target == 0 || self.held() > target {
            0
        } else if target == u64::MAX {
            DEFAULT_RETAIN_CAP as u64
        } else {
            // Each BlockDevice can retain up to three reusable buffers (`dirty_buf`, `plan_data`,
            // `plan_owners`), so divide `target` across `4 * live_count` and drop straight to 0
            // whenever the per-buffer share falls below `MIN_RETAIN_CAP`.
            let share = (target / (4 * live_count.max(1))).min(DEFAULT_RETAIN_CAP as u64);
            if share < MIN_RETAIN_CAP { 0 } else { share }
        };
        self.retain_cap.store(new_retain, Ordering::Relaxed);
    }

    pub(crate) fn register(&self, device: &Arc<BlockDevice>) {
        let live_count = {
            let mut devices = self.devices.lock().unwrap_or_else(PoisonError::into_inner);
            devices.retain(|w| w.strong_count() > 0);
            if !devices.iter().any(|w| w.ptr_eq(&Arc::downgrade(device))) {
                devices.push(Arc::downgrade(device));
            }
            devices.len() as u64
        };
        self.recompute_retain_cap(self.last_target.load(Ordering::Relaxed), live_count);
    }

    /// Trims idle reusable buffers (`dirty_buf`, `plan_data`, `plan_owners`) on registered
    /// [`BlockDevice`] instances toward `target` and scales [`Self::retain_cap`] so busy devices
    /// also release their buffers as soon as their in-flight flush completes.
    ///
    /// Uses non-blocking `try_lock` on each device so governor relief never stalls behind a slow
    /// flush.
    pub fn evict_to(&self, target: u64) {
        self.last_target.store(target, Ordering::Relaxed);
        let (live_count, candidates) = {
            let mut devices = self.devices.lock().unwrap_or_else(PoisonError::into_inner);
            let mut live = Vec::new();
            devices.retain(|w| match w.upgrade() {
                Some(dev) => {
                    live.push(dev);
                    true
                }
                None => false,
            });
            let count = live.len() as u64;
            if self.held() > target { (count, live) } else { (count, Vec::new()) }
        };

        self.recompute_retain_cap(target, live_count);

        for device in candidates {
            if self.held() <= target {
                break;
            }
            device.shrink_idle_buffers();
        }
    }
}

/// A `Vec<T>` whose allocated heap capacity (`capacity() * size_of::<T>()`) is tracked against an
/// optional [`MemoryTracker`] across moves, resizes, shrinks, and drops.
pub(crate) struct TrackedBuf<T> {
    vec: Vec<T>,
    tracked_bytes: usize,
    tracker: Option<Arc<MemoryTracker>>,
}

impl<T> TrackedBuf<T> {
    pub(crate) fn new(tracker: Option<Arc<MemoryTracker>>) -> Self {
        Self { vec: Vec::new(), tracked_bytes: 0, tracker }
    }

    pub(crate) fn attach(&mut self, tracker: Option<Arc<MemoryTracker>>) {
        if let Some(old) = self.tracker.take()
            && self.tracked_bytes > 0
        {
            old.sub(self.tracked_bytes);
            self.tracked_bytes = 0;
        }
        self.tracker = tracker;
        self.sync();
    }

    pub(crate) fn sync(&mut self) {
        let Some(tracker) = &self.tracker else {
            self.tracked_bytes = 0;
            return;
        };
        let now = self.vec.capacity().saturating_mul(std::mem::size_of::<T>());
        if now > self.tracked_bytes {
            tracker.add(now - self.tracked_bytes);
        } else if self.tracked_bytes > now {
            tracker.sub(self.tracked_bytes - now);
        }
        self.tracked_bytes = now;
    }

    pub(crate) fn len(&self) -> usize {
        self.vec.len()
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.vec.is_empty()
    }

    pub(crate) fn clear(&mut self) {
        self.vec.clear();
    }

    pub(crate) fn reserve(&mut self, additional: usize) {
        self.vec.reserve(additional);
        self.sync();
    }

    pub(crate) fn push(&mut self, value: T) {
        self.vec.push(value);
        self.sync();
    }

    pub(crate) fn with_vec<R>(&mut self, f: impl FnOnce(&mut Vec<T>) -> R) -> R {
        let out = f(&mut self.vec);
        self.sync();
        out
    }

    /// Clears `self` and trims its allocated heap capacity down to at most `max_bytes` (or frees
    /// the allocation completely when `max_bytes == 0`).
    pub(crate) fn clear_and_trim_bytes(&mut self, max_bytes: usize) {
        self.vec.clear();
        let elem = std::mem::size_of::<T>().max(1);
        let max_elems = max_bytes / elem;
        if max_elems == 0 {
            if self.vec.capacity() > 0 {
                self.vec = Vec::new();
                self.sync();
            }
        } else if self.vec.capacity() > max_elems {
            self.vec.shrink_to(max_elems);
            self.sync();
        }
    }

    /// Moves the backing allocation and its accounted byte charge out, leaving an empty buffer
    /// attached to the same tracker with zero charge.
    pub(crate) fn take(&mut self) -> Self {
        let vec = std::mem::take(&mut self.vec);
        let tracked_bytes = std::mem::take(&mut self.tracked_bytes);
        Self { vec, tracked_bytes, tracker: self.tracker.clone() }
    }
}

impl TrackedBuf<u8> {
    pub(crate) fn resize(&mut self, new_len: usize, value: u8) {
        self.vec.resize(new_len, value);
        self.sync();
    }

    pub(crate) fn extend_from_slice(&mut self, slice: &[u8]) {
        self.vec.extend_from_slice(slice);
        self.sync();
    }
}

impl<T> Deref for TrackedBuf<T> {
    type Target = [T];

    fn deref(&self) -> &[T] {
        &self.vec
    }
}

impl<T> DerefMut for TrackedBuf<T> {
    fn deref_mut(&mut self) -> &mut [T] {
        &mut self.vec
    }
}

impl<T> Drop for TrackedBuf<T> {
    fn drop(&mut self) {
        if self.tracked_bytes > 0
            && let Some(tracker) = &self.tracker
        {
            tracker.sub(self.tracked_bytes);
        }
    }
}
