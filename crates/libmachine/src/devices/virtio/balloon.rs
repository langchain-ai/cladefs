// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! virtio-balloon (virtio 1.2, section 5.5): guest memory given back to the host, so that a
//! long-lived machine keeps only the pages its guest uses (board 13490), as hotbed's Firecracker
//! VMs do.
//!
//! - **Free page reporting** (`VIRTIO_BALLOON_F_REPORTING`): the guest's kernel tells, now and
//!   then, of the large runs of its memory it has free, which the host discards ([`discard`]): the
//!   host's memory again, the guest reading zeros there (or, of memory restored from a snapshot,
//!   the snapshot's pages) when it uses them next, with no word to the host. What frees most:
//!   what a build freed goes back without anyone asking.
//! - **Inflation**: the host sets a target ([`Balloon::set_target`], `num_pages`), and the guest's
//!   driver takes pages out of its use up to it, telling which (the inflate queue), which the
//!   host discards, and hands them back (the deflate queue) as the target falls, or as it runs
//!   short of memory (`VIRTIO_BALLOON_F_DEFLATE_ON_OOM`). The driver says how many it holds
//!   (`actual`, [`Balloon::actual`]).
//!
//! No page poisoning is offered: a page given back promises no contents, so discarding it is
//! enough. Discards are of whole host pages: on a host of larger pages than the guest's 4 KiB (16
//! KiB arm64), a run's edges that are not whole host pages stay.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use vm_memory::{
    Bytes as _, GuestAddress, GuestMemoryBackend as _, GuestMemoryMmap, GuestMemoryRegion as _,
};

use super::queue::DeviceQueue;
use super::{DeviceState, VirtioDevice, other_version};
use crate::sys::{EFD_NONBLOCK, EventFd};

const VIRTIO_ID_BALLOON: u16 = 5;
/// The guest deflates the balloon itself as it runs short of memory.
const F_DEFLATE_ON_OOM: u32 = 2;
/// The guest reports its free pages (the reporting queue).
const F_REPORTING: u32 = 5;
/// The inflate, deflate and reporting queues: dense, as the driver numbers the queues of the
/// features offered (no stats, no free page hints).
const QUEUE_SIZES: [u16; 3] = [256, 256, 32];
const INFLATE: usize = 0;
const DEFLATE: usize = 1;
const REPORTING: usize = 2;
/// The balloon's pages, whatever the guest's: 4 KiB (VIRTIO_BALLOON_PFN_SHIFT).
const PFN_SHIFT: u32 = 12;
const BALLOON_PAGE: u64 = 1 << PFN_SHIFT;
/// Its configuration: num_pages, actual, free_page_hint_cmd_id, poison_val.
const CONFIG_SIZE: usize = 16;
/// The version of the state it saves: the target and what the driver holds.
const STATE_VERSION: u32 = 1;

/// What the balloon device and its handles share.
#[derive(Debug)]
struct Shared {
    /// The pages the host wants in the balloon (`num_pages`).
    target: AtomicU32,
    /// The pages the driver says it holds (`actual`).
    actual: AtomicU32,
    /// The target changed: the driver is to be told.
    changed: AtomicBool,
    /// Bytes of guest memory discarded, all told.
    discarded: AtomicU64,
    /// Woken as the target changes, for the device thread to tell the driver.
    wake: EventFd,
}

/// A machine's balloon, from the host's side ([`Machine::balloon`](crate::Machine::balloon)):
/// cheap to clone, usable from any thread.
#[derive(Debug, Clone)]
pub struct Balloon(Arc<Shared>);

impl Balloon {
    /// Asks the guest to hold `bytes` of its memory in the balloon, given back to the host: in
    /// 4 KiB pages, rounded down (at most 2^32 - 1 of them). 0 asks for all of it back.
    pub fn set_target(&self, bytes: u64) {
        let pages = u32::try_from(bytes >> PFN_SHIFT).unwrap_or(u32::MAX);
        self.0.target.store(pages, Ordering::Release);
        self.0.changed.store(true, Ordering::Release);
        // A full eventfd is woken already; the device thread then reads the new target.
        let _ = self.0.wake.write(1);
    }

    /// The target, in bytes.
    pub fn target(&self) -> u64 {
        u64::from(self.0.target.load(Ordering::Acquire)) << PFN_SHIFT
    }

    /// What the guest's driver says it holds in the balloon, in bytes.
    pub fn actual(&self) -> u64 {
        u64::from(self.0.actual.load(Ordering::Acquire)) << PFN_SHIFT
    }

    /// Bytes of guest memory the host discarded since the machine was made: inflated and
    /// reported free.
    pub fn discarded(&self) -> u64 {
        self.0.discarded.load(Ordering::Relaxed)
    }
}

/// How guest RAM given back goes back to the host: its guest address, its host address in this
/// process, its length, whole host pages; returns the bytes actually discarded (excluding any
/// holes skipped under the RAM lock; review 370 #2198).
pub(crate) type FreeRam =
    Box<dyn Fn(u64, std::ptr::NonNull<u8>, u64) -> std::io::Result<u64> + Send>;

/// The balloon pages the guest holds in the balloon, by host page: a host page goes back to the
/// host once every balloon page of it is held (a 16 KiB host page, four 4 KiB balloon pages,
/// which the guest's driver takes one at a time, from anywhere). The guest's own to take back
/// (deflated), which it then has, fault by fault.
struct Held {
    host_page: u64,
    /// Each host page's balloon pages held, a bit each.
    pages: std::collections::HashMap<u64, u64>,
}

impl Held {
    fn new(host_page: u64) -> Self {
        Self { host_page, pages: std::collections::HashMap::new() }
    }

    /// Holds balloon page `page` (a guest address): its host page, if now all of it is held.
    fn hold(&mut self, page: u64) -> Option<u64> {
        let host = page - page % self.host_page;
        let per_host = self.host_page >> PFN_SHIFT;
        let held = self.pages.entry(host).or_insert(0);
        *held |= 1 << ((page - host) >> PFN_SHIFT);
        (u64::from(held.count_ones()) == per_host).then_some(host)
    }

    /// Releases balloon page `page`, deflated.
    fn release(&mut self, page: u64) {
        let host = page - page % self.host_page;
        if let Some(held) = self.pages.get_mut(&host) {
            *held &= !(1 << ((page - host) >> PFN_SHIFT));
            if *held == 0 {
                self.pages.remove(&host);
            }
        }
    }
}

/// Whether the 4 KiB balloon page at `page` lies entirely within a region of `mem` (board 14777).
fn is_guest_balloon_page(mem: &GuestMemoryMmap, page: u64) -> bool {
    let Some(end) = page.checked_add(BALLOON_PAGE) else { return false };
    let Some(region) = mem.find_region(GuestAddress(page)) else { return false };
    region.start_addr().0.checked_add(region.len()).is_some_and(|r_end| end <= r_end)
}

/// The balloon device.
pub(crate) struct Device {
    shared: Arc<Shared>,
    free: FreeRam,
    held: Held,
}

impl Device {
    /// A balloon, empty, giving back RAM through `free`, and its host handle.
    pub(crate) fn new(free: FreeRam) -> crate::error::Result<(Self, Balloon)> {
        let wake = EventFd::new(EFD_NONBLOCK).map_err(|source| {
            crate::error::Error::Hypervisor { op: "create the balloon's eventfd", source }
        })?;
        let shared = Arc::new(Shared {
            target: AtomicU32::new(0),
            actual: AtomicU32::new(0),
            changed: AtomicBool::new(false),
            discarded: AtomicU64::new(0),
            wake,
        });
        let held = Held::new(host_page().max(1 << PFN_SHIFT));
        Ok((Self { shared: shared.clone(), free, held }, Balloon(shared)))
    }

    /// Discards `len` bytes of guest memory at `addr`, counted.
    fn give_back(&self, mem: &GuestMemoryMmap, addr: u64, len: u64) {
        let freed = discard(mem, addr, len, &self.free);
        self.shared.discarded.fetch_add(freed, Ordering::Relaxed);
    }

    fn flush_discards(&self, discards: &mut Vec<(u64, std::ptr::NonNull<u8>, u64)>) {
        for (guest_addr, host, len) in discards.drain(..) {
            match (self.free)(guest_addr, host, len) {
                Ok(freed) => {
                    self.shared.discarded.fetch_add(freed, Ordering::Relaxed);
                }
                Err(e) => {
                    eprintln!(
                        "libmachine: the balloon giving back {len} bytes at guest {guest_addr:#x}: {e}"
                    );
                }
            }
        }
    }
}

impl VirtioDevice for Device {
    fn device_type(&self) -> u16 {
        VIRTIO_ID_BALLOON
    }

    fn queue_max_sizes(&self) -> &[u16] {
        &QUEUE_SIZES
    }

    fn features(&self) -> u64 {
        1 << F_DEFLATE_ON_OOM | 1 << F_REPORTING
    }

    fn config_size(&self) -> usize {
        CONFIG_SIZE
    }

    fn read_config(&self, offset: usize, data: &mut [u8]) {
        let mut config = [0u8; CONFIG_SIZE];
        config[..4].copy_from_slice(&self.shared.target.load(Ordering::Acquire).to_le_bytes());
        config[4..8].copy_from_slice(&self.shared.actual.load(Ordering::Acquire).to_le_bytes());
        data.fill(0);
        if let Some(from) = config.get(offset..) {
            let n = data.len().min(from.len());
            data[..n].copy_from_slice(&from[..n]);
        }
    }

    /// The driver writes `actual` alone (offset 4); the rest is the device's.
    fn write_config(&mut self, offset: usize, data: &[u8]) {
        if offset == 4 && data.len() == 4 {
            let actual = u32::from_le_bytes(data.try_into().expect("4 bytes"));
            self.shared.actual.store(actual, Ordering::Release);
        }
    }

    fn wake_fd(&self) -> Option<&EventFd> {
        Some(&self.shared.wake)
    }

    fn woken(&mut self, _queues: &mut [DeviceQueue], _mem: &GuestMemoryMmap) {
        // Read until empty: the target is in `shared`, the wake only says it changed.
        while self.shared.wake.read().is_ok() {}
    }

    fn take_config_change(&mut self) -> bool {
        self.shared.changed.swap(false, Ordering::AcqRel)
    }

    fn reset(&mut self) {
        self.shared.actual.store(0, Ordering::Release);
        self.held.pages.clear();
    }

    fn process_queue(&mut self, index: usize, queues: &mut [DeviceQueue], mem: &GuestMemoryMmap) {
        let Some(queue) = queues.get_mut(index) else { return };
        queue.quiet(mem);
        while let Some(chain) = queue.pop(mem) {
            let head = chain.head_index();
            match index {
                // Each buffer an array of little-endian u32 page numbers, streamed in bounded
                // chunks (board 14778): only pages within guest memory are held (board 14777), and
                // each host page all of whose balloon pages are held is given back.
                INFLATE | DEFLATE => {
                    let mut pfn_buf = [0u8; PFN_CHUNK_BYTES];
                    for desc in chain.readable() {
                        let total = u64::from(desc.len()) & !3;
                        let mut off = 0u64;
                        while off < total {
                            let take = ((total - off) as usize).min(pfn_buf.len()) & !3;
                            let Some(at) = desc.addr().0.checked_add(off) else { break };
                            if mem.read_slice(&mut pfn_buf[..take], GuestAddress(at)).is_err() {
                                break;
                            }
                            for word in pfn_buf[..take].as_chunks::<4>().0 {
                                let pfn = u32::from_le_bytes(*word);
                                let page = u64::from(pfn) << PFN_SHIFT;
                                if index == DEFLATE {
                                    self.held.release(page);
                                } else if is_guest_balloon_page(mem, page)
                                    && let Some(host_page) = self.held.hold(page)
                                {
                                    self.give_back(mem, host_page, self.held.host_page);
                                }
                            }
                            off += take as u64;
                        }
                    }
                }
                // Each buffer is a free run of guest memory itself, its address and length.
                REPORTING => {
                    for desc in chain.writable() {
                        self.give_back(mem, desc.addr().0, u64::from(desc.len()));
                    }
                }
                _ => {}
            }
            if !queue.add_used(mem, head, 0) {
                return;
            }
        }
    }

    /// Runs `self.free` (`Shared::discard_ram`) outside `GuestRam`'s read lock in bounded
    /// batches using range-local lookup, avoiding both write-lock self-deadlock and O(N*M)
    /// fragmentation blowup while still completing every discard before returning the descriptor
    /// chain to the used ring (review 366 #2153/#2154, review 367 #2170).
    fn process_queue_with_mem(
        &mut self,
        index: usize,
        queues: &mut [DeviceQueue],
        mem: &crate::backend::GuestMem,
    ) {
        if queues.get(index).is_none() {
            return;
        }
        let page = host_page();
        let _ = mem.with_mapped(|m| queues[index].quiet(m));
        let mut discards: Vec<(u64, std::ptr::NonNull<u8>, u64)> =
            Vec::with_capacity(DISCARD_BATCH);
        let mut pfn_buf = [0u8; PFN_CHUNK_BYTES];
        let mut valid_pfns = [false; PFN_CHUNK_BYTES / 4];
        loop {
            // Pop the chain and record only its descriptor addresses/lengths (at most
            // `queue_size` entries: <= 256 for inflate/deflate, <= 32 for reporting), then
            // release `GuestRam`'s lock before streaming/discarding in bounded batches.
            let popped = mem.with_mapped(|m| {
                let queue = &mut queues[index];
                let chain = queue.pop(m)?;
                let head = chain.head_index();
                let descs: Vec<(u64, u32)> = match index {
                    INFLATE | DEFLATE => chain.readable().map(|d| (d.addr().0, d.len())).collect(),
                    REPORTING => chain.writable().map(|d| (d.addr().0, d.len())).collect(),
                    _ => Vec::new(),
                };
                Some((head, descs))
            });
            let Ok(Some((head, descs))) = popped else {
                return;
            };
            match index {
                INFLATE | DEFLATE => {
                    for (desc_addr, desc_len) in descs {
                        let total = u64::from(desc_len) & !3;
                        let mut off = 0u64;
                        while off < total {
                            let take = ((total - off) as usize).min(pfn_buf.len()) & !3;
                            let Some(at) = desc_addr.checked_add(off) else { break };
                            // Read this PFN chunk AND validate each inflated PFN against the live
                            // mapped memory view (which excludes `Backing::None` revoked holes on
                            // dynamic `GuestRam`), then release the RAM lock before discarding
                            // (board 14777, review 381 #2290).
                            let read_ok = mem
                                .with_mapped(|m| {
                                    if m.read_slice(&mut pfn_buf[..take], GuestAddress(at)).is_err()
                                    {
                                        return false;
                                    }
                                    if index == INFLATE {
                                        for (slot, word) in valid_pfns
                                            .iter_mut()
                                            .zip(pfn_buf[..take].as_chunks::<4>().0)
                                        {
                                            let guest_page =
                                                u64::from(u32::from_le_bytes(*word)) << PFN_SHIFT;
                                            *slot = is_guest_balloon_page(m, guest_page);
                                        }
                                    }
                                    true
                                })
                                .unwrap_or(false);
                            if !read_ok {
                                break;
                            }
                            for (i, word) in pfn_buf[..take].as_chunks::<4>().0.iter().enumerate() {
                                let pfn = u32::from_le_bytes(*word);
                                let guest_page = u64::from(pfn) << PFN_SHIFT;
                                if index == DEFLATE {
                                    self.held.release(guest_page);
                                } else if valid_pfns[i]
                                    && let Some(hp) = self.held.hold(guest_page)
                                    && let Some(hp_end) = hp.checked_add(self.held.host_page)
                                {
                                    let mut cur = hp;
                                    let mut region_cursor = 0;
                                    while cur < hp_end {
                                        let room = DISCARD_BATCH - discards.len();
                                        cur = mem.collect_discards_batch(
                                            cur,
                                            hp_end,
                                            page,
                                            room,
                                            &mut region_cursor,
                                            &mut discards,
                                        );
                                        if discards.len() >= DISCARD_BATCH {
                                            self.flush_discards(&mut discards);
                                        }
                                    }
                                }
                            }
                            off += take as u64;
                        }
                    }
                    self.flush_discards(&mut discards);
                }
                REPORTING => {
                    for (desc_addr, desc_len) in descs {
                        let Some(end) = desc_addr.checked_add(u64::from(desc_len)) else {
                            continue;
                        };
                        let mut cur = desc_addr;
                        let mut region_cursor = 0;
                        while cur < end {
                            cur = mem.collect_discards_batch(
                                cur,
                                end,
                                page,
                                DISCARD_BATCH,
                                &mut region_cursor,
                                &mut discards,
                            );
                            self.flush_discards(&mut discards);
                        }
                    }
                }
                _ => {}
            }
            let Ok(true) = mem.with_mapped(|m| queues[index].add_used(m, head, 0)) else {
                return;
            };
        }
    }

    fn save(&self) -> crate::error::Result<DeviceState> {
        let mut data = Vec::with_capacity(8);
        data.extend_from_slice(&self.shared.target.load(Ordering::Acquire).to_le_bytes());
        data.extend_from_slice(&self.shared.actual.load(Ordering::Acquire).to_le_bytes());
        Ok(DeviceState { version: STATE_VERSION, data })
    }

    fn restore(&mut self, state: &DeviceState) -> crate::error::Result<()> {
        let (Some(target), Some(actual)) = (state.data.get(..4), state.data.get(4..8)) else {
            return Err(other_version(VIRTIO_ID_BALLOON, state.version, STATE_VERSION));
        };
        if state.version != STATE_VERSION || state.data.len() != 8 {
            return Err(other_version(VIRTIO_ID_BALLOON, state.version, STATE_VERSION));
        }
        let word = |b: &[u8]| u32::from_le_bytes(b.try_into().expect("4 bytes"));
        self.shared.target.store(word(target), Ordering::Release);
        self.shared.actual.store(word(actual), Ordering::Release);
        Ok(())
    }
}

/// Maximum pending discard subranges buffered before flushing `self.free` (review 367 #2170).
const DISCARD_BATCH: usize = 64;
/// Stack buffer size for streaming PFN arrays (1024 PFNs per chunk).
const PFN_CHUNK_BYTES: usize = 4096;

/// The host's page size.
fn host_page() -> u64 {
    // SAFETY: a plain system call.
    u64::try_from(unsafe { libc::sysconf(libc::_SC_PAGESIZE) }).unwrap_or(4096)
}

fn push_coalesced_discard(
    out: &mut Vec<(u64, std::ptr::NonNull<u8>, u64)>,
    from: u64,
    host: std::ptr::NonNull<u8>,
    len: u64,
) {
    if let Some(last) = out.last_mut()
        && last.0.checked_add(last.2) == Some(from)
        && (last.1.as_ptr() as usize).checked_add(last.2 as usize) == Some(host.as_ptr() as usize)
    {
        last.2 += len;
    } else {
        out.push((from, host, len));
    }
}

/// Collects up to `limit` whole-host-page subranges of `addr..end` that lie inside `mem`'s mapped
/// regions without dereferencing any unmapped holes, using O(log R) `find_region` when `addr`
/// falls in a single region and advancing `region_cursor` across batches so multi-region maps are
/// never rescanned from index zero (board 15119, review 367 #2170, review 370 #2197).
/// Returns the guest address to resume from (`end` when done).
pub(crate) fn collect_discards_batch_mmap(
    mem: &GuestMemoryMmap,
    addr: u64,
    end: u64,
    page: u64,
    limit: usize,
    region_cursor: &mut usize,
    out: &mut Vec<(u64, std::ptr::NonNull<u8>, u64)>,
) -> u64 {
    if addr >= end || limit == 0 {
        return addr.min(end);
    }
    // Fast O(log R) path when `addr..end` is contained in a single region (covers all INFLATE
    // single-host-page discards and contiguous REPORTING ranges).
    if *region_cursor == 0
        && let Some(region) = mem.find_region(GuestAddress(addr))
    {
        let start = region.start_addr().0;
        if let Some(region_end) = start.checked_add(region.len())
            && region_end >= end
        {
            if let Some(from) = addr.checked_next_multiple_of(page) {
                let to = end - end % page;
                if from < to
                    && let Some(host) = mem
                        .get_host_address(GuestAddress(from))
                        .ok()
                        .and_then(std::ptr::NonNull::new)
                {
                    push_coalesced_discard(out, from, host, to - from);
                }
            }
            return end;
        }
    }
    let start_len = out.len();
    for (idx, region) in mem.iter().enumerate().skip(*region_cursor) {
        let start = region.start_addr().0;
        if start >= end {
            *region_cursor = idx;
            break;
        }
        let Some(region_end) = start.checked_add(region.len()) else {
            *region_cursor = idx + 1;
            continue;
        };
        if region_end <= addr {
            *region_cursor = idx + 1;
            continue;
        }
        if out.len() - start_len >= limit {
            *region_cursor = idx;
            return start.max(addr);
        }
        *region_cursor = idx + 1;
        let (from, to) = (addr.max(start), end.min(region_end));
        // Whole host pages of the range, within the region (board 15119: checked rounding).
        let Some(from) = from.checked_next_multiple_of(page) else {
            continue;
        };
        let to = to - to % page;
        if from >= to {
            continue;
        }
        let Some(host) =
            mem.get_host_address(GuestAddress(from)).ok().and_then(std::ptr::NonNull::new)
        else {
            continue;
        };
        push_coalesced_discard(out, from, host, to - from);
    }
    end
}

/// Gives the host back the whole host pages of `len` bytes of guest memory at `addr`, which the
/// guest promised not to need the contents of, through `free`. The bytes given back; ranges
/// outside guest memory are passed over, as the guest's to get right.
pub(crate) fn discard(mem: &GuestMemoryMmap, addr: u64, len: u64, free: &FreeRam) -> u64 {
    let Some(end) = addr.checked_add(len) else { return 0 };
    let page = host_page();
    let mut discards = Vec::with_capacity(DISCARD_BATCH);
    let mut freed = 0;
    let mut cur = addr;
    let mut region_cursor = 0;
    while cur < end {
        discards.clear();
        cur = collect_discards_batch_mmap(
            mem,
            cur,
            end,
            page,
            DISCARD_BATCH,
            &mut region_cursor,
            &mut discards,
        );
        for (from, host, len) in discards.drain(..) {
            match free(from, host, len) {
                Ok(actual) => freed += actual,
                // libmachine has no logger: as its extent device says what it can't undo.
                Err(e) => {
                    eprintln!(
                        "libmachine: the balloon giving back {len} bytes at guest {from:#x}: {e}"
                    )
                }
            }
        }
    }
    freed
}

#[cfg(test)]
mod hostile_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::devices::virtio::test_driver::Driver;

    /// On a host of 16 KiB pages, a host page goes back once its four balloon pages are all
    /// held, however they come, and again once one deflated is held again.
    #[test]
    fn a_host_page_goes_back_once_all_of_it_is_held() {
        let mut held = Held::new(16 << 10);
        let base = 7 * (16 << 10);
        for (i, part) in [3u64, 0, 2].into_iter().enumerate() {
            assert_eq!(held.hold(base + (part << 12)), None, "{i}");
        }
        assert_eq!(held.hold(base + (1 << 12)), Some(base));
        held.release(base + (2 << 12));
        assert_eq!(held.hold(base + (2 << 12)), Some(base));
        for part in 0..4 {
            held.release(base + (part << 12));
        }
        assert!(held.pages.is_empty(), "forgotten once none of it is held");
        let mut one = Held::new(4 << 10);
        assert_eq!(one.hold(5 << 12), Some(5 << 12), "a 4 KiB host page, at once");
    }

    /// Inflated page numbers and reported runs are used, the driver's `actual` read back, and a
    /// new target is a configuration change.
    #[test]
    fn queues_and_config() {
        let free: FreeRam = Box::new(|_, _, len| Ok(len));
        let (mut device, balloon) = Device::new(free).unwrap();
        assert_eq!(device.features(), 1 << 2 | 1 << 5);
        balloon.set_target(64 << 20);
        assert!(device.take_config_change());
        assert!(!device.take_config_change(), "told once");
        let mut config = [0u8; 8];
        device.read_config(0, &mut config);
        assert_eq!(u32::from_le_bytes(config[..4].try_into().unwrap()), 16384);
        device.write_config(4, &7u32.to_le_bytes());
        assert_eq!(balloon.actual(), 7 << 12);
        // A write of what the device owns changes nothing.
        device.write_config(0, &9u32.to_le_bytes());
        assert_eq!(balloon.target(), 64 << 20);

        let mut d = Driver::new(3, true);
        let pfns: Vec<u8> = [1u32, 2, 3, 9].iter().flat_map(|p| p.to_le_bytes()).collect();
        d.post(INFLATE, &[(pfns, false)]);
        d.post(REPORTING, &[(vec![0; 8192], true)]);
        device.process_queue(INFLATE, &mut d.queues, &d.mem);
        device.process_queue(REPORTING, &mut d.queues, &d.mem);
        assert_eq!(d.used(INFLATE).len(), 1);
        assert_eq!(d.used(REPORTING).iter().map(|u| u.1).collect::<Vec<_>>(), [0]);
        let saved = device.save().unwrap();
        let (mut other, restored) = Device::new(Box::new(|_, _, len| Ok(len))).unwrap();
        other.restore(&saved).unwrap();
        assert_eq!((restored.target(), restored.actual()), (64 << 20, 7 << 12));
        let bad = DeviceState { version: 2, data: saved.data.clone() };
        assert!(other.restore(&bad).is_err());
    }

    /// Fragmented `GuestRam` reporting collects discards in bounded batches using range-local
    /// lookup without scanning unrelated regions or buffering unbounded entries (review 367 #2170).
    #[test]
    fn fragmented_guest_ram_discards_in_bounded_batches() {
        use crate::arch::aarch64::layout::RAM_ADDR;
        use crate::backend::{Backing, GuestMem, GuestRam};

        let page = host_page();
        let total_pages: u64 = 200;
        let ram = GuestRam::reserve((total_pages * page) as usize).unwrap();
        // Map every odd page as Backing::None -> 100 mapped pages (> DISCARD_BATCH = 64).
        for i in (1..total_pages).step_by(2) {
            // SAFETY: Test-owned pre-bind GuestRam.
            unsafe {
                ram.map(i * page, page, Backing::None).unwrap();
            }
        }
        let mem = GuestMem::Dynamic(ram);
        let start = RAM_ADDR;
        let end = RAM_ADDR + total_pages * page;
        let mut cur = start;
        let mut region_cursor = 0;
        let mut batches = 0usize;
        let mut seen = Vec::new();
        while cur < end {
            let mut batch = Vec::new();
            let next = mem.collect_discards_batch(
                cur,
                end,
                page,
                DISCARD_BATCH,
                &mut region_cursor,
                &mut batch,
            );
            assert!(next > cur, "cursor must advance monotonically");
            assert!(batch.len() <= DISCARD_BATCH, "batch must respect DISCARD_BATCH");
            batches += 1;
            seen.extend(batch.into_iter().map(|(g, _, l)| (g, l)));
            cur = next;
        }
        assert!(batches >= 2, "100 fragments must split into at least 2 batches of 64");
        let expected: Vec<(u64, u64)> =
            (0..total_pages).step_by(2).map(|i| (RAM_ADDR + i * page, page)).collect();
        assert_eq!(seen, expected);
    }

    /// When a backend skips revoked holes during `self.free`, `Balloon::discarded` counts only
    /// the bytes actually discarded (review 370 #2198).
    #[test]
    fn balloon_accounting_counts_only_actually_discarded_bytes() {
        let page = host_page();
        let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), (page * 4) as usize)]).unwrap();
        let free: FreeRam = Box::new(move |_, _, _| Ok(page));
        let (device, balloon) = Device::new(free).unwrap();
        device.give_back(&mem, 0, page * 4);
        assert_eq!(balloon.discarded(), page);
    }
}
