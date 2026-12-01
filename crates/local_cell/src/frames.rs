// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs: the frames a page cache's pages are held in ([`crate::pages`], TASK-433.9), as Linux's
//! page allocator gives its page cache pages (mm/page_alloc.c): memory the process allocates in
//! slabs of [`SLAB`], aligned to them, advised to be transparent huge pages where the host has
//! them; from its global allocator, which counts them as it counted pages boxed (a test's heap
//! budget, cladefs's `heap`). Each page boxed on its own, as before, was memory the process had
//! never touched, which faulted in a 4 KiB page at a time: 81 µs of a 256 KiB write's 237 to copy
//! it into the cache, on the test host, against 20 with malloc's heap in huge pages, and 25 with
//! these frames.
//!
//! A frame is taken from the slab lowest in memory that has one free, a frame used before first,
//! so that the frames in use stay packed in few slabs, as a slab allocator packs them. Slabs are
//! freed whole, once every frame of theirs is free, but for [`SPARE_SLABS`] of them kept to hold
//! the next pages: never a frame given to the host alone (`MADV_DONTNEED`), which is less than a
//! page of a host with pages of 16 or 64 KiB, and which khugepaged would make resident again, its
//! huge page whole.
//! What a cache holds, what the extent daemon's governor counts, is its pages, as it was with
//! malloc's: the free frames of slabs with pages in use, as malloc's free chunks, and the spare
//! slabs, are the process's, outside it.
//!
//! A slab the allocator refuses aborts the process, as its failure did a page boxed: a panic would
//! unwind a write half done (TASK-433.10).

use std::alloc::Layout;
use std::collections::{BTreeMap, BTreeSet};
use std::ptr::NonNull;
use std::sync::Arc;

use crate::pages::PAGE;

/// What the frames are allocated in, a transparent huge page's worth on x86-64 and ARM64 Linux with
/// 4 KiB pages, and aligned to it.
pub const SLAB: usize = 2 << 20;

/// The slabs whose every frame is free a cache keeps, allocated, for the next pages: what a burst of
/// writes after its pages went takes before it allocates more.
pub const SPARE_SLABS: usize = 8;

const PER_SLAB: usize = SLAB / PAGE as usize;

const SLAB_LAYOUT: Layout = match Layout::from_size_align(SLAB, SLAB) {
    Ok(layout) => layout,
    Err(_) => panic!("a slab's layout"),
};

/// A page's memory, [`PAGE`] bytes, its frames' own until dropped, when they have it back.
pub struct Frame {
    bytes: NonNull<[u8; PAGE as usize]>,
    frames: Option<Arc<Frames>>,
}

const _: () = assert!(std::mem::size_of::<Frame>() == 2 * std::mem::size_of::<usize>());

// SAFETY: A frame is the one owner of its bytes, which it hands out as `&` and `&mut` as a box
// does; its frames' slabs are behind a lock.
unsafe impl Send for Frame {}
// SAFETY: as Send's: `&Frame` gives only `&[u8]`.
unsafe impl Sync for Frame {}

impl std::ops::Deref for Frame {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        // SAFETY: the bytes are this frame's alone while it lives, and allocated while their slab
        // has a frame in use, as this one is.
        unsafe { self.bytes.as_ref() }
    }
}

impl std::ops::DerefMut for Frame {
    fn deref_mut(&mut self) -> &mut [u8] {
        // SAFETY: as Deref's, and `&mut self` is the one way to them.
        unsafe { self.bytes.as_mut() }
    }
}

impl Drop for Frame {
    fn drop(&mut self) {
        if let Some(frames) = self.frames.take() {
            frames.put(self.bytes);
        }
    }
}

impl std::fmt::Debug for Frame {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Frame").field("at", &self.bytes).finish()
    }
}

/// A cache's frames: its slabs, and the frames of each in use and free. Its lock is std's under
/// Shuttle too: no thread waits holding it, nor yields, so no schedule is one of its
/// interleavings.
#[derive(Default)]
pub struct Frames {
    slabs: std::sync::Mutex<Slabs>,
}

struct Slabs {
    /// Each slab by its address.
    slabs: BTreeMap<usize, Slab>,
    /// The slabs with a frame to hand out, used before or not.
    with_free: BTreeSet<usize>,
    /// The slabs whose every frame is free.
    idle: BTreeSet<usize>,
    /// Maximum idle slabs kept allocated before freeing back to the allocator.
    spare_cap: usize,
}

impl Default for Slabs {
    fn default() -> Self {
        Self {
            slabs: BTreeMap::new(),
            with_free: BTreeSet::new(),
            idle: BTreeSet::new(),
            spare_cap: SPARE_SLABS,
        }
    }
}

/// A slab's frames: those it handed out, the first `handed` of it, some of them free again.
#[derive(Default)]
struct Slab {
    /// Its frames handed out, some of them since given back.
    handed: usize,
    /// Its frames given back, by their places in it: handed out again first, the last given
    /// back first.
    free: Vec<usize>,
}

impl Slab {
    fn has_free(&self) -> bool {
        !self.free.is_empty() || self.handed < PER_SLAB
    }

    /// Whether every frame it handed out is back.
    fn idle(&self) -> bool {
        self.free.len() == self.handed
    }
}

impl Frames {
    pub fn new() -> Arc<Self> {
        Arc::default()
    }

    /// Sets the number of idle slabs retained before returning memory to the allocator, freeing
    /// any excess idle slabs outside the slab lock (board 15436).
    pub(crate) fn set_spare_cap(&self, cap: usize) {
        let to_free = {
            let mut slabs = self.lock();
            slabs.spare_cap = cap;
            slabs.take_excess_idle()
        };
        for base in to_free {
            free_slab(base);
        }
    }

    /// A frame holding `bytes`, [`PAGE`] of them.
    pub fn copied(self: &Arc<Self>, bytes: &[u8]) -> Frame {
        assert_eq!(bytes.len(), PAGE as usize, "a frame holds one page");
        let raw = self.take_raw();
        // SAFETY: `raw` points to an exclusively owned `PAGE`-byte slab slot and `bytes` is
        // `PAGE` bytes long; initializing through raw pointers avoids forming `&mut [u8]` over
        // uninitialized memory from a fresh slab (review 299 #3).
        unsafe {
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), raw.as_ptr().cast::<u8>(), PAGE as usize);
        }
        Frame { bytes: raw, frames: Some(self.clone()) }
    }

    /// Allocates one frame per [`PAGE`] slice in `bytes` under a single slab lock and copies each
    /// page in after releasing the lock (board 15436).
    pub fn copied_many(self: &Arc<Self>, bytes: &[u8]) -> Vec<Frame> {
        assert!(bytes.len().is_multiple_of(PAGE as usize), "copied_many requires whole pages");
        let count = bytes.len() / PAGE as usize;
        let raws = self.take_many_raw(count);
        let mut frames = Vec::with_capacity(count);
        for (raw, chunk) in raws.into_iter().zip(bytes.chunks_exact(PAGE as usize)) {
            // SAFETY: each `raw` points to an exclusively owned `PAGE`-byte slab slot and `chunk`
            // is `PAGE` bytes long; writing through raw pointers initializes fresh slabs before
            // constructing `Frame` (review 299 #3).
            unsafe {
                std::ptr::copy_nonoverlapping(
                    chunk.as_ptr(),
                    raw.as_ptr().cast::<u8>(),
                    PAGE as usize,
                );
            }
            frames.push(Frame { bytes: raw, frames: Some(self.clone()) });
        }
        frames
    }

    /// A frame of zeros.
    pub fn zeroed(self: &Arc<Self>) -> Frame {
        let raw = self.take_raw();
        // SAFETY: `raw` points to an exclusively owned `PAGE`-byte slab slot; zeroing through raw
        // pointers initializes fresh slabs before constructing `Frame` (review 299 #3).
        unsafe {
            std::ptr::write_bytes(raw.as_ptr().cast::<u8>(), 0, PAGE as usize);
        }
        Frame { bytes: raw, frames: Some(self.clone()) }
    }

    /// Allocates one uninitialized frame slot; caller must initialize all [`PAGE`] bytes through
    /// raw pointers before constructing a [`Frame`].
    fn take_raw(&self) -> NonNull<[u8; PAGE as usize]> {
        let mut redundant = None;
        let raw = {
            let mut slabs = self.lock();
            let base = match slabs.with_free.first() {
                Some(&base) => base,
                None => {
                    drop(slabs);
                    let fresh = allocate_slab();
                    slabs = self.lock();
                    if let Some(&existing) = slabs.with_free.first() {
                        // Another thread allocated or returned frames while unlocked; drop the
                        // redundant slab outside the lock to avoid stranding nearly empty slabs
                        // (review 299).
                        redundant = Some(fresh);
                        existing
                    } else {
                        slabs.slabs.insert(fresh, Slab::default());
                        slabs.with_free.insert(fresh);
                        fresh
                    }
                }
            };
            slabs.idle.remove(&base);
            let slab = slabs.slabs.get_mut(&base).expect("a slab with a free frame");
            let at = slab.free.pop().unwrap_or_else(|| {
                slab.handed += 1;
                slab.handed - 1
            });
            if !slab.has_free() {
                slabs.with_free.remove(&base);
            }
            frame_at(base, at)
        };
        if let Some(base) = redundant {
            free_slab(base);
        }
        raw
    }

    /// Allocates `count` uninitialized frame slots under a single slab lock, performing any OS
    /// slab allocation outside the lock (board 15436).
    fn take_many_raw(&self, count: usize) -> Vec<NonNull<[u8; PAGE as usize]>> {
        let mut out = Vec::with_capacity(count);
        if count == 0 {
            return out;
        }
        let mut redundant = Vec::new();
        {
            let mut slabs = self.lock();
            while out.len() < count {
                let base = match slabs.with_free.first() {
                    Some(&base) => base,
                    None => {
                        drop(slabs);
                        let fresh = allocate_slab();
                        slabs = self.lock();
                        if let Some(&existing) = slabs.with_free.first() {
                            redundant.push(fresh);
                            existing
                        } else {
                            slabs.slabs.insert(fresh, Slab::default());
                            slabs.with_free.insert(fresh);
                            fresh
                        }
                    }
                };
                slabs.idle.remove(&base);
                let slab = slabs.slabs.get_mut(&base).expect("a slab with a free frame");
                while out.len() < count {
                    let at = match slab.free.pop() {
                        Some(at) => at,
                        None if slab.handed < PER_SLAB => {
                            let at = slab.handed;
                            slab.handed += 1;
                            at
                        }
                        None => break,
                    };
                    out.push(frame_at(base, at));
                }
                if !slab.has_free() {
                    slabs.with_free.remove(&base);
                }
            }
        }
        for base in redundant {
            free_slab(base);
        }
        out
    }

    fn put(&self, bytes: NonNull<[u8; PAGE as usize]>) {
        let to_free = {
            let mut slabs = self.lock();
            let address = bytes.as_ptr() as usize;
            let base = address & !(SLAB - 1);
            let slab = slabs.slabs.get_mut(&base).expect("a frame's slab");
            slab.free.push((address - base) / PAGE as usize);
            let idle = slab.idle();
            slabs.with_free.insert(base);
            if idle {
                slabs.idle.insert(base);
                slabs.take_excess_idle()
            } else {
                Vec::new()
            }
        };
        for base in to_free {
            free_slab(base);
        }
    }

    /// Returns all frames in `iter` belonging to `self` under a single slab lock, batching
    /// consecutive frames from the same slab and freeing excess idle slabs outside the lock
    /// (board 15436).
    pub(crate) fn put_many(&self, iter: impl IntoIterator<Item = Frame>) {
        let mut iter = iter.into_iter().peekable();
        if iter.peek().is_none() {
            return;
        }
        let to_free = {
            let mut slabs = self.lock();
            let mut touched_idle = false;
            let mut cur_base: Option<usize> = None;
            let mut batch = [0usize; 64];
            let mut batch_len = 0usize;
            let flush_batch =
                |slabs: &mut Slabs, base: usize, offsets: &[usize], touched_idle: &mut bool| {
                    let slab = slabs.slabs.get_mut(&base).expect("a frame's slab");
                    slab.free.extend_from_slice(offsets);
                    let idle = slab.idle();
                    slabs.with_free.insert(base);
                    if idle {
                        slabs.idle.insert(base);
                        *touched_idle = true;
                    }
                };
            for mut frame in iter {
                debug_assert!(frame.frames.as_ref().is_some_and(|f| std::ptr::eq(&**f, self)));
                let _ = frame.frames.take();
                let address = frame.bytes.as_ptr() as usize;
                let base = address & !(SLAB - 1);
                let offset = (address - base) / PAGE as usize;
                if cur_base != Some(base) || batch_len == batch.len() {
                    if let Some(prev) = cur_base
                        && batch_len > 0
                    {
                        flush_batch(&mut slabs, prev, &batch[..batch_len], &mut touched_idle);
                        batch_len = 0;
                    }
                    cur_base = Some(base);
                }
                batch[batch_len] = offset;
                batch_len += 1;
            }
            if let Some(prev) = cur_base
                && batch_len > 0
            {
                flush_batch(&mut slabs, prev, &batch[..batch_len], &mut touched_idle);
            }
            if touched_idle { slabs.take_excess_idle() } else { Vec::new() }
        };
        for base in to_free {
            free_slab(base);
        }
    }

    /// Its slabs, allocated.
    #[cfg(test)]
    fn slabs(&self) -> usize {
        self.lock().slabs.len()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Slabs> {
        self.slabs.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

impl Slabs {
    /// Detaches idle slabs past `spare_cap`, highest in memory first, returning their base
    /// addresses so the caller can deallocate them after dropping the lock.
    fn take_excess_idle(&mut self) -> Vec<usize> {
        let mut out = Vec::new();
        while self.idle.len() > self.spare_cap {
            let highest = self.idle.pop_last().expect("an idle slab");
            let slab = self.slabs.remove(&highest).expect("a slab to free");
            debug_assert!(slab.idle());
            self.with_free.remove(&highest);
            out.push(highest);
        }
        out
    }
}

fn free_slab(base: usize) {
    // SAFETY: a slab these frames allocated, whose every frame is free: no frame holds a
    // pointer into it.
    unsafe { std::alloc::dealloc(base as *mut u8, SLAB_LAYOUT) };
}

impl Drop for Frames {
    fn drop(&mut self) {
        // Every frame holds its frames, so none is in use once they are dropped.
        let slabs = self.slabs.get_mut().unwrap_or_else(std::sync::PoisonError::into_inner);
        for &base in slabs.slabs.keys() {
            // SAFETY: a slab these frames allocated, which no frame uses any more.
            unsafe { std::alloc::dealloc(base as *mut u8, SLAB_LAYOUT) };
        }
    }
}

fn frame_at(base: usize, at: usize) -> NonNull<[u8; PAGE as usize]> {
    NonNull::new((base + at * PAGE as usize) as *mut [u8; PAGE as usize]).expect("a slab's frame")
}

/// A slab of [`SLAB`] bytes, aligned to them, advised to be huge pages where the host has them.
fn allocate_slab() -> usize {
    // SAFETY: a layout of a size other than zero.
    let base = unsafe { std::alloc::alloc(SLAB_LAYOUT) };
    if base.is_null() {
        std::alloc::handle_alloc_error(SLAB_LAYOUT);
    }
    #[cfg(target_os = "linux")]
    // SAFETY: advice on memory just allocated, aligned to a huge page and as long. Refused, as a
    // host without transparent huge pages refuses it, the slab is in small pages, as malloc's
    // memory was.
    unsafe {
        libc::madvise(base.cast(), SLAB, libc::MADV_HUGEPAGE);
    }
    base as usize
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frames_freed_hold_the_next() {
        let frames = Frames::new();
        let first = frames.copied(&[7; PAGE as usize]);
        let at = first.as_ptr();
        drop(first);
        let second = frames.zeroed();
        assert_eq!(second.as_ptr(), at, "the frame freed is used first");
        assert_eq!(&second[..], &[0; PAGE as usize][..], "zeroed, not what it held");
    }

    #[test]
    fn frames_are_pages_of_aligned_slabs() {
        let frames = Frames::new();
        let held: Vec<Frame> = (0..PER_SLAB + 1).map(|_| frames.zeroed()).collect();
        assert!((held[0].as_ptr() as usize).is_multiple_of(SLAB), "a slab's first frame first");
        for (at, frame) in held[..PER_SLAB].iter().enumerate() {
            assert_eq!(frame.as_ptr() as usize, held[0].as_ptr() as usize + at * PAGE as usize);
        }
        assert!((held[PER_SLAB].as_ptr() as usize).is_multiple_of(SLAB), "a second slab's");
        assert_eq!(frames.slabs(), 2);
    }

    /// Frames come from the slab lowest in memory with one free, so that those in use stay packed.
    #[test]
    fn frames_are_taken_from_the_lowest_slab_with_one_free() {
        let frames = Frames::new();
        let mut held: Vec<Frame> = (0..3 * PER_SLAB).map(|_| frames.zeroed()).collect();
        held.sort_by_key(|frame| frame.as_ptr() as usize);
        let lowest = held[0].as_ptr() as usize;
        // A frame freed in the highest slab, then one in the lowest: the lowest's is used again.
        drop(held.remove(3 * PER_SLAB - 1));
        let low = held.remove(5);
        let low_at = low.as_ptr();
        drop(low);
        let again = frames.zeroed();
        assert_eq!(again.as_ptr(), low_at);
        assert!((again.as_ptr() as usize) < lowest + SLAB);
    }

    /// Slabs go whole, once every frame of theirs is free, past the spares kept: those highest in
    /// memory first; never one with a frame in use, whatever is free of it.
    #[test]
    fn idle_slabs_past_the_spares_are_freed() {
        let frames = Frames::new();
        let slabs = SPARE_SLABS + 3;
        let mut held: Vec<Frame> = (0..slabs * PER_SLAB).map(|_| frames.zeroed()).collect();
        held.sort_by_key(|frame| frame.as_ptr() as usize);
        let lowest = held[0].as_ptr() as usize;
        // A frame of the lowest slab kept: it stays, its other frames free.
        let survivor = held.remove(PER_SLAB - 1);
        drop(held);
        assert_eq!(frames.slabs(), SPARE_SLABS + 1, "the spares and the one with a frame in use");
        drop(survivor);
        assert_eq!(frames.slabs(), SPARE_SLABS);
        let next = frames.zeroed();
        assert!((next.as_ptr() as usize) < lowest + SLAB, "the lowest slab kept, used first");
    }

    #[test]
    fn copied_many_and_put_many_span_slabs_and_reclaim_spares() {
        let frames = Frames::new();
        let count = (SPARE_SLABS + 2) * PER_SLAB + 17;
        let mut data = vec![0u8; count * PAGE as usize];
        for i in 0..count {
            data[i * PAGE as usize..(i + 1) * PAGE as usize].fill((i % 251) as u8);
        }
        let batch = frames.copied_many(&data);
        assert_eq!(batch.len(), count);
        for (i, frame) in batch.iter().enumerate() {
            assert_eq!(&frame[..], &data[i * PAGE as usize..(i + 1) * PAGE as usize]);
        }
        assert_eq!(frames.slabs(), SPARE_SLABS + 3);
        frames.put_many(batch);
        assert_eq!(frames.slabs(), SPARE_SLABS);
        // Subsequent allocation reuses the kept spare slabs.
        let again = frames.copied_many(&data[..8 * PAGE as usize]);
        assert_eq!(again.len(), 8);
        assert_eq!(frames.slabs(), SPARE_SLABS);
        frames.put_many(again);
    }
}
