// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Minimal guest RAM slice and console sink types shared by `unkernel_host` drivers.

#![deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]

use std::sync::Arc;

/// Callback invoked with bytes written by the guest kernel to `hvc0` / console.
pub type ConsoleSink = Arc<dyn Fn(&[u8]) + Send + Sync>;

/// Checked view of a guest linear-memory RAM prefix (`[0, len)`).
pub struct RamSlice {
    ptr: *mut u8,
    len: usize,
}

impl RamSlice {
    /// Creates a checked RAM slice view.
    ///
    /// # Safety
    /// `ptr` must point to a mapped readable/writable region of at least `len` bytes
    /// for the entire time this `RamSlice` is accessed.
    pub unsafe fn new(ptr: *mut u8, len: usize) -> Self {
        Self { ptr, len }
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn get(&self, offset: usize, len: usize) -> Option<&[u8]> {
        let end = offset.checked_add(len)?;
        if end > self.len {
            return None;
        }
        // SAFETY: `[offset..end]` is within `self.len` of the mapped RAM prefix.
        Some(unsafe { std::slice::from_raw_parts(self.ptr.add(offset), len) })
    }

    pub fn get_mut(&mut self, offset: usize, len: usize) -> Option<&mut [u8]> {
        let end = offset.checked_add(len)?;
        if end > self.len {
            return None;
        }
        // SAFETY: `[offset..end]` is within `self.len` of the mapped RAM prefix and `&mut self`
        // ensures no other Rust reference aliases this view.
        Some(unsafe { std::slice::from_raw_parts_mut(self.ptr.add(offset), len) })
    }

    pub fn checked_ptr(&self, offset: usize, len: usize) -> Option<*mut u8> {
        let end = offset.checked_add(len)?;
        if end > self.len {
            return None;
        }
        // SAFETY: `[offset..end]` is within `self.len` of the mapped RAM prefix.
        Some(unsafe { self.ptr.add(offset) })
    }

    pub fn write_bytes(&self, offset: usize, src: &[u8]) -> Option<()> {
        let dst = self.checked_ptr(offset, src.len())?;
        if !src.is_empty() {
            // SAFETY: `[offset..offset+src.len()]` is within guest RAM and does not overlap `src`.
            unsafe {
                std::ptr::copy_nonoverlapping(src.as_ptr(), dst, src.len());
            }
        }
        Some(())
    }

    pub fn read_u8(&self, offset: usize) -> Option<u8> {
        self.get(offset, 1)?.first().copied()
    }

    pub fn read_u32(&self, offset: usize) -> Option<u32> {
        let b = self.get(offset, 4)?;
        // `self.get(offset, 4)` guarantees a 4-byte slice.
        let arr: [u8; 4] = b.try_into().ok()?;
        Some(u32::from_le_bytes(arr))
    }

    pub fn read_u64(&self, offset: usize) -> Option<u64> {
        let b = self.get(offset, 8)?;
        // `self.get(offset, 8)` guarantees an 8-byte slice.
        let arr: [u8; 8] = b.try_into().ok()?;
        Some(u64::from_le_bytes(arr))
    }

    pub fn write_u16(&self, offset: usize, val: u16) -> Option<()> {
        self.write_bytes(offset, &val.to_le_bytes())
    }

    pub fn write_u32(&self, offset: usize, val: u32) -> Option<()> {
        self.write_bytes(offset, &val.to_le_bytes())
    }

    pub fn write_u64(&self, offset: usize, val: u64) -> Option<()> {
        self.write_bytes(offset, &val.to_le_bytes())
    }
}
