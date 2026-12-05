// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! What a block device's flushes hold in memory, counted by an allocator that counts: a flush
//! copies its data once (TASK-583), and discards cost what holds data alone (TASK-584).

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use block_device::{BlockDevice, Options};
use futures::executor::block_on;
use storage_device::DeviceHolder;
use storage_device::fake_device::FakeDevice;

/// Serialize every test body in this binary so parallel runners (e.g. `bazel test` or `cargo test`)
/// never overlap allocations against the process-global [`HELD`]/[`PEAK`] counters (review 498
/// #3126).
static SERIAL: Mutex<()> = Mutex::new(());

/// The heap's bytes now, and the most since [`measure`] last began.
static HELD: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

struct Counting;

// SAFETY: the system's allocator's, counted.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: as the caller promises.
        let memory = unsafe { System.alloc(layout) };
        if !memory.is_null() {
            let held = HELD.fetch_add(layout.size(), Ordering::Relaxed) + layout.size();
            PEAK.fetch_max(held, Ordering::Relaxed);
        }
        memory
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // SAFETY: as the caller promises.
        let memory = unsafe { System.alloc_zeroed(layout) };
        if !memory.is_null() {
            let held = HELD.fetch_add(layout.size(), Ordering::Relaxed) + layout.size();
            PEAK.fetch_max(held, Ordering::Relaxed);
        }
        memory
    }

    unsafe fn dealloc(&self, memory: *mut u8, layout: Layout) {
        HELD.fetch_sub(layout.size(), Ordering::Relaxed);
        // SAFETY: as the caller promises.
        unsafe { System.dealloc(memory, layout) }
    }

    unsafe fn realloc(&self, memory: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        // SAFETY: as the caller promises.
        let moved = unsafe { System.realloc(memory, layout, size) };
        if !moved.is_null() {
            HELD.fetch_sub(layout.size(), Ordering::Relaxed);
            let held = HELD.fetch_add(size, Ordering::Relaxed) + size;
            PEAK.fetch_max(held, Ordering::Relaxed);
        }
        moved
    }
}

#[global_allocator]
static COUNTING: Counting = Counting;

const PAGE: usize = 4096;
const MIB: usize = 1 << 20;

/// What `f` held at most beyond what was held when it began, and what it left held beyond that.
fn measure(f: impl FnOnce()) -> (usize, isize) {
    let before = HELD.load(Ordering::Relaxed);
    PEAK.store(before, Ordering::Relaxed);
    f();
    let (peak, after) = (PEAK.load(Ordering::Relaxed), HELD.load(Ordering::Relaxed));
    (peak - before, after as isize - before as isize)
}

fn blocks() -> std::sync::Arc<BlockDevice> {
    let device = FakeDevice::new(1 << 19, PAGE as u32).calm();
    BlockDevice::open(DeviceHolder::new(device), Options::default()).unwrap()
}

/// TASK-583: a flush of 64 MiB written holds, besides the data written and what the device keeps
/// of it, the data once more at most: the plan's copy. It held three copies: the written chunks
/// cloned, the plan's, and each extent's copy to write.
#[test]
fn a_flush_copies_its_data_once() {
    let _serial = SERIAL.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let blocks = blocks();
    let dirty = 64 * MIB;
    let data: Vec<u8> = (0..dirty).map(|i| (i / PAGE) as u8 ^ i as u8).collect();
    blocks.write(0, &data).unwrap();
    drop(data);
    let (peak, left) = measure(|| blocks.flush().unwrap());
    // The device keeps what it was written, and the written chunks are gone: what is left beyond
    // the written chunks' bytes is the device's.
    let device = (left + dirty as isize) as usize;
    let beyond = peak - device;
    assert!(beyond < dirty + dirty / 10, "a flush of {dirty} held {beyond} beyond the device's");
    let mut read = vec![0; PAGE];
    blocks.read(5 * PAGE as u64, &mut read).unwrap();
    assert_eq!(read[1], 5 ^ 1);
}

/// TASK-584 (board 2564): discarding 1 GiB of holes, whole, holds nothing and leaves nothing to
/// flush; discarding 64 MiB of committed data notes it as one range AND flushes in O(tree nodes)
/// rather than O(chunks), keeping peak heap well below per-page expansion (~10+ MiB for 64 MiB),
/// and reads as zeros once flushed.
#[test]
fn discarding_holds_what_holds_data_alone() {
    let _serial = SERIAL.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let blocks = blocks();
    let size = 1u64 << 30;
    blocks.resize(size).unwrap();
    blocks.flush().unwrap();
    let (peak, _) = measure(|| {
        blocks.discard(0, size).unwrap();
        blocks.flush().unwrap();
    });
    assert!(peak < 64 << 10, "discarding holes held {peak} bytes");

    let data = 64 * MIB;
    blocks.write(0, &vec![7; data]).unwrap();
    blocks.flush().unwrap();
    let (peak, _) = measure(|| blocks.discard(0, size).unwrap());
    // The nodes naming its 16384 pages, read already, and the range: not 16384 entries.
    assert!(peak < 64 << 10, "discarding 64 MiB of data held {peak} bytes");
    // AC2: flushing the 64 MiB discard (16,384 chunks across 97 leaf nodes) stays O(tree nodes),
    // not O(chunks) (previously >2 MiB of per-chunk arrays for 64 MiB and >32 MiB for 1 GiB).
    let (flush_peak, _) = measure(|| blocks.flush().unwrap());
    assert!(
        flush_peak < 256 << 10,
        "flushing 64 MiB discard held {flush_peak} bytes (expected O(tree nodes) < 256 KiB)"
    );
    let mut read = vec![1; PAGE];
    blocks.read(4096 * PAGE as u64, &mut read).unwrap();
    assert_eq!(read, vec![0; PAGE]);
}

/// Review 498 #3124 (board 2564 / TASK-584 AC2): a cold (reopened) discard over 128 MiB of
/// committed data starts with empty `live_counts` and empty `owners` and must still flush within
/// a bounded owner-scan batch rather than loading all 32,768 owner records (~768 KiB with raw +
/// decoded buffers) into memory at once.
#[test]
fn cold_discard_flushes_in_bounded_memory() {
    let _serial = SERIAL.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let blocks = blocks();
    let chunk = 64 * MIB;
    let total = 2 * chunk;
    let buf = vec![7u8; chunk];
    blocks.write(0, &buf).unwrap();
    blocks.flush().unwrap();
    blocks.write(chunk as u64, &buf).unwrap();
    blocks.flush().unwrap();
    drop(buf);

    // Reopen cold on the same backing device so `Tree.nodes`, `live_counts`, and `owners` are all
    // empty.
    let taken = blocks.device().take_when_dropped();
    drop(blocks);
    let blocks = BlockDevice::open(block_on(taken), Options::default()).unwrap();

    // Discard loads only the ~193 leaf nodes + ancestors (~800 KiB, O(tree nodes)).
    let (discard_peak, _) = measure(|| blocks.discard(0, total as u64).unwrap());
    assert!(
        discard_peak < 2 * MIB,
        "cold discard of 128 MiB held {discard_peak} bytes (expected O(tree nodes))"
    );

    // Flushing scans uncached owner trailers in bounded batches without pinning dead extents in
    // `OwnerCache`, keeping peak well under 256 KiB (unbatched 128 MiB cold discard exceeded
    // ~768 KiB and 1 GiB exceeded 2+ MiB).
    let (flush_peak, _) = measure(|| blocks.flush().unwrap());
    assert!(
        flush_peak < 256 << 10,
        "cold flush of 128 MiB discard held {flush_peak} bytes (expected bounded batch < 256 KiB)"
    );
    let mut read = vec![1; PAGE];
    blocks.read(20_000 * PAGE as u64, &mut read).unwrap();
    assert_eq!(read, vec![0; PAGE]);
}

/// Review 499 #3128 (board 2564): when a single extent exceeds the 4,096-block owner-read budget
/// (e.g. `max_extent_blocks = 32768`, 128 MiB in one extent), cold discards — full, partial (with
/// 16,384 surviving blocks), and final — must stream its owner trailer in bounded chunks rather
/// than reading and decoding all 32,768 owners (256 KiB raw + 256 KiB decoded + survivor buffers)
/// at once.
#[test]
fn cold_discard_oversized_extent_flushes_in_bounded_memory() {
    let _serial = SERIAL.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let opts = Options { max_extent_blocks: 32_768 };
    let total = 32_768 * PAGE; // 128 MiB packed into a single 32,768-block extent.
    let half = (total / 2) as u64;

    // 1. Fresh cold full discard of a single 32,768-block extent: all leaves are already cached by
    //    `discard`, and unstreamed owner reading alone requires > 512 KiB (256 KiB raw + 256 KiB
    //    decoded). Streaming keeps peak strictly below even the 256 KiB raw trailer size.
    let device = FakeDevice::new(1 << 19, PAGE as u32).calm();
    let blocks = BlockDevice::open(DeviceHolder::new(device), opts).unwrap();
    blocks.write(0, &vec![9u8; total]).unwrap();
    blocks.flush().unwrap();
    let taken = blocks.device().take_when_dropped();
    drop(blocks);
    let blocks = BlockDevice::open(block_on(taken), opts).unwrap();
    blocks.discard(0, total as u64).unwrap();
    let (full_peak, _) = measure(|| blocks.flush().unwrap());
    assert!(
        full_peak < 192 << 10,
        "cold full flush of 32,768-block extent held {full_peak} bytes (expected streamed < 192 KiB)"
    );
    let mut read = vec![1; PAGE];
    blocks.read(0, &mut read).unwrap();
    assert_eq!(read, vec![0; PAGE]);

    // 2. Cold partial discard (second half discarded, 16,384 surviving blocks in the first half):
    //    survivor verification loads the ~97 first-half leaf nodes (~400 KiB) while streamed owner
    //    chunks + 512-entry survivor batches keep total peak < 640 KiB (vs > 1.5 MiB unstreamed).
    blocks.write(0, &vec![9u8; total]).unwrap();
    blocks.flush().unwrap();
    let taken = blocks.device().take_when_dropped();
    drop(blocks);
    let blocks = BlockDevice::open(block_on(taken), opts).unwrap();
    blocks.discard(half, half).unwrap();
    let (partial_peak, _) = measure(|| blocks.flush().unwrap());
    assert!(
        partial_peak < 640 << 10,
        "cold partial flush of 32,768-block extent held {partial_peak} bytes (expected streamed < 640 KiB)"
    );
    blocks.read(0, &mut read).unwrap();
    assert_eq!(read, vec![9; PAGE]);
    blocks.read(half, &mut read).unwrap();
    assert_eq!(read, vec![0; PAGE]);

    // 3. Reopen cold again and discard the remaining first half so the extent dies cleanly;
    //    re-checking the already-hole second half caches its ~97 empty leaf nodes (~400 KiB) while
    //    keeping peak < 640 KiB.
    let taken = blocks.device().take_when_dropped();
    drop(blocks);
    let blocks = BlockDevice::open(block_on(taken), opts).unwrap();
    blocks.discard(0, half).unwrap();
    let (final_peak, _) = measure(|| blocks.flush().unwrap());
    assert!(
        final_peak < 640 << 10,
        "cold final flush of 32,768-block extent held {final_peak} bytes (expected streamed < 640 KiB)"
    );
    blocks.read(0, &mut read).unwrap();
    assert_eq!(read, vec![0; PAGE]);
}
