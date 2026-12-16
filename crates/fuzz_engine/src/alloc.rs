// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Zero-dependency bounded global allocator for fuzz targets.
//!
//! Installing [`BoundedAlloc`] as `#[global_allocator]` in a fuzz target lets [`HeapGuard`] cap
//! live heap bytes during each target invocation. An untrusted input that triggers an allocation
//! past the configured budget aborts the process at once rather than OOM-killing the test runner,
//! and says so on the process's own stderr with the input to replay (an allocator can't unwind,
//! and libtest's capture of a test's `eprintln!` dies with the process: board 17731's abort said
//! nothing).

use std::alloc::{GlobalAlloc, Layout, System};
use std::io::Write;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, PoisonError, TryLockError};

/// Process-wide live bytes currently allocated through [`BoundedAlloc`].
static LIVE: AtomicUsize = AtomicUsize::new(0);
/// Process-wide maximum live bytes allowed, or `0` when unbounded.
static LIMIT: AtomicUsize = AtomicUsize::new(0);
/// Process-wide copy of the input the target runs on while a [`HeapGuard`] is held, for the
/// heap-limit abort to print. A copy, not a borrow: an allocation past the limit on another thread
/// may race the guard's drop, and a copy outlives it.
static INPUT: Mutex<Vec<u8>> = Mutex::new(Vec::new());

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
            over_limit(held, limit);
        }
    }
}

/// Says on the process's stderr that the input went past its heap budget, and which input, then
/// aborts. It writes to the stream itself, not through `eprintln!`, whose output libtest captures
/// for a test and loses when the process dies.
#[cold]
fn over_limit(held: usize, limit: usize) -> ! {
    // Lift the limit first, so that what the report allocates can't come back here.
    LIMIT.store(0, Ordering::Relaxed);
    // A report that fails to write has nowhere else to go, and the abort follows either way.
    let _ = report_over_limit(&mut std::io::stderr().lock(), held, limit);
    std::process::abort();
}

fn report_over_limit(err: &mut impl Write, held: usize, limit: usize) -> std::io::Result<()> {
    writeln!(
        err,
        "\nfuzz_engine: heap limit exceeded ({held} bytes live, limit {limit} bytes): \
         untrusted input triggered excessive allocation"
    )?;
    // A poisoned lock still holds the input. One held elsewhere is being copied into, maybe by
    // this very thread (whose copy then went past a budget), so it is skipped, not waited on.
    let input = match INPUT.try_lock() {
        Ok(input) => input,
        Err(TryLockError::Poisoned(poisoned)) => poisoned.into_inner(),
        Err(TryLockError::WouldBlock) => {
            return writeln!(err, "fuzz_engine: the input was being copied in; not printed");
        }
    };
    // An empty `CLADEFS_FUZZ_REPLAY_HEX` reads as unset, so an empty input replays from a file.
    if input.is_empty() {
        return writeln!(err, "fuzz_engine: replay with CLADEFS_FUZZ_REPLAY_FILE=/dev/null");
    }
    write!(err, "fuzz_engine: replay with CLADEFS_FUZZ_REPLAY_HEX=")?;
    // In chunks from the stack: the heap is what just ran out.
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut buf = [0u8; 512];
    for chunk in input.chunks(buf.len() / 2) {
        for (pair, &b) in buf.chunks_exact_mut(2).zip(chunk) {
            pair.copy_from_slice(&[HEX[usize::from(b >> 4)], HEX[usize::from(b & 0x0f)]]);
        }
        err.write_all(&buf[..chunk.len() * 2])?;
    }
    writeln!(err)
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
/// duration of a single fuzz target invocation and restores the previous limit, and the previous
/// input an abort prints, on drop: a guard entered inside another leaves the outer one's as it was.
pub struct HeapGuard {
    prev_limit: usize,
    prev_input: Vec<u8>,
}

impl HeapGuard {
    /// Activates a budget of `budget_bytes` above the current live heap size for a run of the
    /// target on `input`, which an abort past the budget prints. Passing `0` disables heap
    /// limiting for this scope.
    pub fn enter(budget_bytes: usize, input: &[u8]) -> Self {
        // Copied before the budget is set, so that the copy can't go past it.
        let copy = input.to_vec();
        let prev_input =
            std::mem::replace(&mut *INPUT.lock().unwrap_or_else(PoisonError::into_inner), copy);
        let next =
            if budget_bytes == 0 { 0 } else { BoundedAlloc::live().saturating_add(budget_bytes) };
        let prev_limit = LIMIT.swap(next, Ordering::Relaxed);
        Self { prev_limit, prev_input }
    }
}

impl Drop for HeapGuard {
    fn drop(&mut self) {
        LIMIT.store(self.prev_limit, Ordering::Relaxed);
        *INPUT.lock().unwrap_or_else(PoisonError::into_inner) =
            std::mem::take(&mut self.prev_input);
    }
}
