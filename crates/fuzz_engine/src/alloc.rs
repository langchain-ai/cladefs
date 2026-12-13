// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Zero-dependency bounded global allocator for fuzz targets.
//!
//! Installing [`BoundedAlloc`] as `#[global_allocator]` in a fuzz target lets [`HeapGuard`] cap
//! live heap bytes during each target invocation. An untrusted input that triggers an allocation
//! past the configured budget aborts immediately (or panics when configured to panic) rather than
//! OOM-killing the test runner.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};

/// Process-wide live bytes currently allocated through [`BoundedAlloc`].
static LIVE: AtomicUsize = AtomicUsize::new(0);
/// Process-wide maximum live bytes allowed, or `0` when unbounded.
static LIMIT: AtomicUsize = AtomicUsize::new(0);

/// Global allocator that enforces a per-input live heap budget while [`HeapGuard`] is active.
pub struct BoundedAlloc;

impl BoundedAlloc {
    /// Returns the number of live bytes currently accounted for by [`BoundedAlloc`].
    #[inline]
    pub fn live() -> usize {
        LIVE.load(Ordering::Relaxed)
    }

    #[inline]
    fn reserve(size: usize) {
        let held = LIVE.fetch_add(size, Ordering::Relaxed).saturating_add(size);
        let limit = LIMIT.load(Ordering::Relaxed);
        if limit != 0 && held > limit {
            // Disable the limit before formatting diagnostics so stderr writes cannot re-trigger.
            LIMIT.store(0, Ordering::Relaxed);
            eprintln!(
                "fuzz_engine: heap limit exceeded ({held} bytes live, limit {limit} bytes) — \
                 untrusted input triggered excessive allocation"
            );
            std::process::abort();
        }
    }
}

// SAFETY: delegates every allocation operation directly to `std::alloc::System` with identical
// `Layout` and pointer arguments, adding only lock-free atomic accounting.
unsafe impl GlobalAlloc for BoundedAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        Self::reserve(layout.size());
        // SAFETY: forwarded directly to `System::alloc` with caller's valid `layout`.
        let ptr = unsafe { System.alloc(layout) };
        if ptr.is_null() {
            LIVE.fetch_sub(layout.size(), Ordering::Relaxed);
        }
        ptr
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        Self::reserve(layout.size());
        // SAFETY: forwarded directly to `System::alloc_zeroed` with caller's valid `layout`.
        let ptr = unsafe { System.alloc_zeroed(layout) };
        if ptr.is_null() {
            LIVE.fetch_sub(layout.size(), Ordering::Relaxed);
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        LIVE.fetch_sub(layout.size(), Ordering::Relaxed);
        // SAFETY: forwarded directly to `System::dealloc` with caller's pointer and `layout`.
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        Self::reserve(new_size);
        // SAFETY: forwarded directly to `System::realloc` with caller's pointer, `layout`, size.
        let grown = unsafe { System.realloc(ptr, layout, new_size) };
        if grown.is_null() {
            LIVE.fetch_sub(new_size, Ordering::Relaxed);
        } else {
            LIVE.fetch_sub(layout.size(), Ordering::Relaxed);
        }
        grown
    }
}

/// RAII guard that activates a relative heap budget (`current_live + budget_bytes`) for the
/// duration of a single fuzz target invocation and restores the previous limit on drop.
pub struct HeapGuard {
    prev_limit: usize,
}

impl HeapGuard {
    /// Activates a budget of `budget_bytes` above the current live heap size.
    /// Passing `0` disables heap limiting for this scope.
    pub fn enter(budget_bytes: usize) -> Self {
        let next =
            if budget_bytes == 0 { 0 } else { BoundedAlloc::live().saturating_add(budget_bytes) };
        let prev_limit = LIMIT.swap(next, Ordering::Relaxed);
        Self { prev_limit }
    }
}

impl Drop for HeapGuard {
    fn drop(&mut self) {
        LIMIT.store(self.prev_limit, Ordering::Relaxed);
    }
}
