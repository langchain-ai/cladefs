// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Memory cladefs copies into and out of, which something else may change while it does, such as a
//! guest's memory.
//!
//! A guest may write to its buffers while the device reads them, so a Rust reference to them
//! would be unsound. cladefs refers to such memory only by address and length, as the kernel's user
//! copies do, and only ever copies into or out of it, as `vm-memory`'s volatile slices do.

use std::marker::PhantomData;

/// `len` bytes of memory that cladefs copies out of, such as a request's buffer in guest memory.
#[derive(Clone, Copy, Debug)]
pub struct VolatileSlice<'a> {
    addr: usize,
    len: usize,
    memory: PhantomData<&'a [u8]>,
}

/// `len` bytes of memory that cladefs copies into, such as a reply's buffer in guest memory.
#[derive(Debug)]
pub struct VolatileSliceMut<'a> {
    addr: usize,
    len: usize,
    memory: PhantomData<&'a mut [u8]>,
}

// SAFETY: The slices are addresses and lengths, through which memory is only copied, from any
// thread, as their creators guarantee it may be for their lifetimes. A `VolatileSliceMut` is
// copied into only through `&mut`, as it may be memory Rust owns (`From<&mut [u8]>`), so it is not
// `Sync`: shared, it could be written from two threads at once.
unsafe impl Send for VolatileSlice<'_> {}
// SAFETY: as Send's, above: a VolatileSlice only reads, volatile, memory that may be shared.
unsafe impl Sync for VolatileSlice<'_> {}
// SAFETY: as VolatileSlice's Send, above: it may go to another thread; written only through `&mut`.
unsafe impl Send for VolatileSliceMut<'_> {}

impl<'a> VolatileSlice<'a> {
    /// The `len` bytes at `ptr`.
    ///
    /// # Safety
    ///
    /// The memory must be mapped, and readable, for `'a`. Others may write to it concurrently.
    pub unsafe fn from_raw_parts(ptr: *const u8, len: usize) -> Self {
        Self { addr: ptr as usize, len, memory: PhantomData }
    }

    /// The length in bytes.
    pub fn len(&self) -> usize {
        self.len
    }

    /// Whether the slice is empty.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// The `len` bytes at `offset` into the slice, if they are within it.
    pub fn subslice(&self, offset: usize, len: usize) -> Option<Self> {
        let end = offset.checked_add(len)?;
        (end <= self.len).then(|| Self { addr: self.addr + offset, len, memory: PhantomData })
    }

    /// Copies the slice's first bytes into `dst`, as many as fit, and returns how many.
    pub fn copy_to(&self, dst: &mut [u8]) -> usize {
        let len = self.len.min(dst.len());
        // SAFETY: The slice's memory is readable for `len` bytes, and `dst` is another's.
        unsafe { std::ptr::copy_nonoverlapping(self.addr as *const u8, dst.as_mut_ptr(), len) };
        len
    }
}

impl<'a> From<&'a [u8]> for VolatileSlice<'a> {
    fn from(slice: &'a [u8]) -> Self {
        // SAFETY: The slice is readable for `'a`.
        unsafe { Self::from_raw_parts(slice.as_ptr(), slice.len()) }
    }
}

impl<'a> VolatileSliceMut<'a> {
    /// The `len` bytes at `ptr`.
    ///
    /// # Safety
    ///
    /// The memory must be mapped, and readable and writable, for `'a`. Others may read and write
    /// it concurrently.
    pub unsafe fn from_raw_parts(ptr: *mut u8, len: usize) -> Self {
        Self { addr: ptr as usize, len, memory: PhantomData }
    }

    /// The length in bytes.
    pub fn len(&self) -> usize {
        self.len
    }

    /// Whether the slice is empty.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// The `len` bytes at `offset` into the slice, if they are within it.
    pub fn subslice(&mut self, offset: usize, len: usize) -> Option<VolatileSliceMut<'_>> {
        let end = offset.checked_add(len)?;
        (end <= self.len).then(|| VolatileSliceMut {
            addr: self.addr + offset,
            len,
            memory: PhantomData,
        })
    }

    /// Splits the slice in two at `mid`, which must be within it.
    pub fn split_at(self, mid: usize) -> (Self, Self) {
        assert!(mid <= self.len, "{mid} is past the end of the slice");
        let tail = Self { addr: self.addr + mid, len: self.len - mid, memory: PhantomData };
        (Self { len: mid, ..self }, tail)
    }

    /// Copies `src` into the slice's first bytes, as many as fit, and returns how many.
    pub fn copy_from(&mut self, src: &[u8]) -> usize {
        let len = self.len.min(src.len());
        // SAFETY: The slice's memory is writable for `len` bytes, and `src` is another's.
        unsafe { std::ptr::copy_nonoverlapping(src.as_ptr(), self.addr as *mut u8, len) };
        len
    }
}

impl<'a> From<&'a mut [u8]> for VolatileSliceMut<'a> {
    fn from(slice: &'a mut [u8]) -> Self {
        // SAFETY: The slice is readable and writable for `'a`.
        unsafe { Self::from_raw_parts(slice.as_mut_ptr(), slice.len()) }
    }
}

/// cladefs: copies `data` into `buffers`, taken as one run of bytes, from byte `at` of it, as far
/// as they go: how many bytes it copied. What a read copies out a piece at a time (TASK-149.17).
pub fn scatter(buffers: &mut [VolatileSliceMut], mut at: usize, mut data: &[u8]) -> usize {
    let mut copied = 0;
    for buffer in buffers {
        if data.is_empty() {
            break;
        }
        if at >= buffer.len() {
            at -= buffer.len();
            continue;
        }
        let len = (buffer.len() - at).min(data.len());
        buffer.subslice(at, len).expect("within the buffer").copy_from(&data[..len]);
        (data, copied, at) = (&data[len..], copied + len, 0);
    }
    copied
}

/// cladefs: copies the bytes of `buffers`, taken as one run, from byte `at` of it, into `dst`, as
/// many as fit: how many bytes it copied. What a write copies in a piece at a time (TASK-149.17).
pub fn gather(buffers: &[VolatileSlice], mut at: usize, mut dst: &mut [u8]) -> usize {
    let mut copied = 0;
    for buffer in buffers {
        if dst.is_empty() {
            break;
        }
        if at >= buffer.len() {
            at -= buffer.len();
            continue;
        }
        let len = (buffer.len() - at).min(dst.len());
        buffer.subslice(at, len).expect("within the buffer").copy_to(&mut dst[..len]);
        (dst, copied, at) = (&mut dst[len..], copied + len, 0);
    }
    copied
}

#[cfg(test)]
mod tests {
    use super::*;

    /// cladefs TASK-149.17: buffers are copied into and out of as one run of their bytes, from any
    /// byte of it, a piece at a time, as many as there are.
    #[test]
    fn buffers_are_one_run_of_bytes() {
        let (first, second, third) = (*b"abc", *b"", *b"defgh");
        let buffers = [&first[..], &second[..], &third[..]].map(VolatileSlice::from);
        let mut out = [0u8; 4];
        assert_eq!(gather(&buffers, 2, &mut out), 4);
        assert_eq!(&out, b"cdef");
        assert_eq!(gather(&buffers, 6, &mut out), 2);
        assert_eq!(&out[..2], b"gh");
        assert_eq!(gather(&buffers, 8, &mut out), 0);

        let (mut first, mut second) = ([0u8; 3], [0u8; 5]);
        let mut buffers =
            [VolatileSliceMut::from(&mut first[..]), VolatileSliceMut::from(&mut second[..])];
        assert_eq!(scatter(&mut buffers, 1, b"wxyz"), 4);
        assert_eq!(scatter(&mut buffers, 6, b"0123"), 2);
        assert_eq!(scatter(&mut buffers, 8, b"!"), 0);
        assert_eq!((&first, &second), (b"\0wx", b"yz\x0001"));
    }

    #[test]
    fn copies_and_subslices() {
        let source = *b"hello, world";
        let slice = VolatileSlice::from(&source[..]);
        assert_eq!(slice.len(), 12);
        let mut out = [0u8; 5];
        assert_eq!(slice.subslice(7, 5).unwrap().copy_to(&mut out), 5);
        assert_eq!(&out, b"world");
        assert!(slice.subslice(8, 5).is_none());
        assert!(slice.subslice(usize::MAX, 2).is_none());

        let mut target = [0u8; 8];
        let (mut head, mut tail) = VolatileSliceMut::from(&mut target[..]).split_at(3);
        assert_eq!(head.copy_from(b"abcdef"), 3);
        assert_eq!(tail.copy_from(b"xy"), 2);
        assert_eq!(&target, b"abcxy\0\0\0");
    }

    /// Slices are empty of no bytes; a mutable one's subslices and halves are its bytes.
    #[test]
    fn mutable_slices_are_their_bytes() {
        assert!(VolatileSlice::from(&[][..]).is_empty());
        assert!(!VolatileSlice::from(&[1][..]).is_empty());
        let mut target = *b"0123456789";
        let mut slice = VolatileSliceMut::from(&mut target[..]);
        assert!(!slice.is_empty());
        assert!(slice.subslice(4, 7).is_none());
        assert!(slice.subslice(usize::MAX, 2).is_none());
        assert_eq!(slice.subslice(4, 6).unwrap().copy_from(b"abcdef"), 6);
        let (mut head, mut tail) = slice.split_at(3);
        assert_eq!((head.len(), tail.len()), (3, 7));
        head.copy_from(b"xyz");
        tail.copy_from(b"!");
        assert!(VolatileSliceMut::from(&mut [][..]).is_empty());
        assert_eq!(&target, b"xyz!abcdef");
    }
}

/// The bytes `import_memory` reads of a memory file at once.
pub const MEMORY_IMPORT_BYTES: usize = 16 << 20;

/// The cell capacity a memory of `size` bytes takes at most: two full copies of its pages, the
/// tree naming them (a node of 170 refs a page) and their owners (8 bytes a page), plus 64 MiB
/// for compactions and trailing window records so an atomic copy-on-write commit or dense diff
/// overlay replacing the entire image fits before replaced extents are freed (review 265
/// finding 1457).
pub fn memory_capacity(size: u64) -> u64 {
    let image = size.saturating_add(size / 128).saturating_add(size / 512);
    image.saturating_mul(2).saturating_add(64 << 20)
}

/// Logical `OpenCell` capacity for a `Kind::Disk` `BlockDevice` of `disk_size` bytes: provides
/// copy-on-write, partial-overwrite (`sparse_denom = 8`), and B-tree metadata headroom above
/// `disk_size` so a guest filesystem hits its own `ENOSPC` before `LocalCell`'s quota triggers
/// asynchronous disk writeback `ENOSPC` (board 15833, review 473 #2978). With `F_DISK`'s
/// `sparse_denom = 8` (board 15418), partially overwritten extents remain uncompacted while at
/// least 1/8 live (up to 8x `disk_size`), plus up to 1x in-flight CoW replacement, B-tree/owner
/// metadata, and 320 MiB for the 256 MiB deferred-dead cap plus 64 MiB journal/compaction
/// headroom. Rounded up to 64 KiB so it is always whole host pages on 4 KiB and 16 KiB hosts.
pub fn disk_cell_capacity(disk_size: u64) -> u64 {
    const ALIGN: u64 = 64 << 10;
    let retained = disk_size.saturating_mul(9);
    let meta = disk_size
        .saturating_div(128)
        .saturating_add(disk_size.saturating_div(512))
        .saturating_mul(2);
    let cap = retained.saturating_add(meta).saturating_add(320 << 20);
    cap.checked_next_multiple_of(ALIGN).unwrap_or(u64::MAX - (u64::MAX % ALIGN))
}

/// A run of pages of a buffer: all zeros, so many bytes of them, or not, these bytes.
pub enum PageRun<'a> {
    /// `len` bytes of zeros.
    Zeros(usize),
    /// Non-zero page bytes.
    Data(&'a [u8]),
}

/// The runs of `page`-byte pages of `bytes`, whole pages, by their offsets in it.
pub fn runs_of_zeros(bytes: &[u8], page: usize) -> Vec<(usize, PageRun<'_>)> {
    let mut runs: Vec<(usize, PageRun<'_>)> = Vec::new();
    for (index, chunk) in bytes.chunks(page).enumerate() {
        let at = index * page;
        let zeros = chunk.iter().all(|byte| *byte == 0);
        match (runs.last_mut(), zeros) {
            (Some((_, PageRun::Zeros(len))), true) => *len += chunk.len(),
            (Some((start, PageRun::Data(data))), false) => *data = &bytes[*start..at + chunk.len()],
            (_, true) => runs.push((at, PageRun::Zeros(chunk.len()))),
            (_, false) => runs.push((at, PageRun::Data(chunk))),
        }
    }
    runs
}
