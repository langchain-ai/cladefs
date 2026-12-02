// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! A hostile guest's balloon chains: page numbers that are no guest memory, and inflate chains
//! naming far more page numbers than a guest's driver sends (Linux: 256 a buffer). What the device
//! holds stays bounded by the guest's memory and a buffer, not by what a u32 holds.

use vm_memory::{Bytes, GuestAddress};

use super::*;
use crate::devices::virtio::test_driver::Driver;

/// This process's peak resident memory, in bytes (`ru_maxrss`: bytes on macOS, KiB on Linux).
fn peak_resident() -> u64 {
    // SAFETY: Fills a struct of this frame's.
    let usage = unsafe {
        let mut usage = std::mem::zeroed::<libc::rusage>();
        assert_eq!(libc::getrusage(libc::RUSAGE_SELF, &mut usage), 0);
        usage
    };
    let unit = if cfg!(target_os = "macos") { 1 } else { 1024 };
    usage.ru_maxrss as u64 * unit
}

/// A guest of 8 MiB inflates 1024 page numbers that are no guest memory (4 GiB and up, one per
/// 16 KiB): the device holds none of them. Holding them, its map grows by an entry per page
/// number, up to the 2^32 a guest can name, whatever its RAM.
#[test]
fn inflated_pages_outside_guest_memory_are_not_held() {
    let (mut device, _balloon) = Device::new(Box::new(|_, _, len| Ok(len))).unwrap();
    let mut d = Driver::new(3, false);
    let pfns: Vec<u8> = (0..1024u32).flat_map(|i| ((1 << 20) + 4 * i).to_le_bytes()).collect();
    d.post(INFLATE, &[(pfns, false)]);
    device.process_queue(INFLATE, &mut d.queues, &d.mem);
    assert_eq!(d.used(INFLATE).len(), 1);
    assert_eq!(device.held.pages.len(), 0);
}

/// One inflate chain of the queue's 16 descriptors, each naming the same 7 MiB of guest memory:
/// the device takes its page numbers a buffer at a time, and the process grows by less than 16
/// MiB. Gathering every page number of the chain first, it holds 4 bytes of host memory for every
/// 4 the chain names, up to 4 GiB a chain (112 MiB here, from a guest of 8 MiB).
#[test]
fn an_inflate_chain_is_not_gathered_whole() {
    const DESC_F_NEXT: u16 = 1;
    const DATA: u64 = 1 << 20;
    const LEN: u32 = 7 << 20;
    let (mut device, _balloon) = Device::new(Box::new(|_, _, len| Ok(len))).unwrap();
    let mut d = Driver::new(3, false);
    // The guest's memory resident before measuring: page number 0 throughout.
    d.mem.write_slice(&vec![0u8; LEN as usize], GuestAddress(DATA)).unwrap();
    let table = Driver::ring_base(INFLATE);
    for i in 0..Driver::SIZE {
        let last = i + 1 == Driver::SIZE;
        let mut desc = Vec::new();
        desc.extend_from_slice(&DATA.to_le_bytes());
        desc.extend_from_slice(&LEN.to_le_bytes());
        desc.extend_from_slice(&(if last { 0 } else { DESC_F_NEXT }).to_le_bytes());
        desc.extend_from_slice(&(i + 1).to_le_bytes());
        d.mem.write_slice(&desc, GuestAddress(table + 16 * u64::from(i))).unwrap();
    }
    // The avail ring: its head, descriptor 0, and its index, 1.
    d.mem.write_obj(0u16, GuestAddress(table + 0x1000 + 4)).unwrap();
    d.mem.write_obj(1u16, GuestAddress(table + 0x1000 + 2)).unwrap();
    let before = peak_resident();
    device.process_queue(INFLATE, &mut d.queues, &d.mem);
    let grew_mib = (peak_resident() - before) >> 20;
    assert_eq!(d.used(INFLATE).len(), 1);
    assert!(grew_mib < 16, "grew by {grew_mib} MiB");
}

/// A hostile guest reporting a free-page descriptor at `u64::MAX` with length 0 causes
/// `discard()` to call `from.next_multiple_of(page)` before checking `from >= to`, panicking on
/// overflow in debug builds and wrapping `from` to 0 in release builds (discarding the entire RAM
/// region if it starts at 0).
#[test]
fn reporting_descriptor_near_u64_max_does_not_panic_or_discard_ram() {
    const DESC_F_WRITE: u16 = 2;
    let (mut device, balloon) = Device::new(Box::new(|_, _, len| Ok(len))).unwrap();
    let mut d = Driver::new(3, false);
    let table = Driver::ring_base(REPORTING);
    let mut desc = Vec::new();
    desc.extend_from_slice(&u64::MAX.to_le_bytes());
    desc.extend_from_slice(&0u32.to_le_bytes());
    desc.extend_from_slice(&DESC_F_WRITE.to_le_bytes());
    desc.extend_from_slice(&0u16.to_le_bytes());
    d.mem.write_slice(&desc, GuestAddress(table)).unwrap();
    d.mem.write_obj(0u16, GuestAddress(table + 0x1000 + 4)).unwrap();
    d.mem.write_obj(1u16, GuestAddress(table + 0x1000 + 2)).unwrap();
    device.process_queue(REPORTING, &mut d.queues, &d.mem);
    assert_eq!(d.used(REPORTING).len(), 1);
    assert_eq!(balloon.discarded(), 0);
}

/// `process_queue_with_mem` (used by the live PCI device thread) also refuses inflated PFNs outside
/// guest RAM, including `u32::MAX` and addresses adjacent to the RAM boundary (board 14777).
#[test]
fn process_queue_with_mem_refuses_out_of_range_pfns() {
    let (mut device, _balloon) = Device::new(Box::new(|_, _, len| Ok(len))).unwrap();
    let mut d = Driver::new(3, false);
    // Driver::new has 8 MiB at 0..0x80_0000 (PFNs 0..2048).
    let bad_pfns: Vec<u8> =
        [2048u32, 2049, 1 << 20, u32::MAX].iter().flat_map(|p| p.to_le_bytes()).collect();
    d.post(INFLATE, &[(bad_pfns, false)]);
    let guest_mem = crate::backend::GuestMem::Fixed(d.mem.clone());
    device.process_queue_with_mem(INFLATE, &mut d.queues, &guest_mem);
    assert_eq!(d.used(INFLATE).len(), 1);
    assert!(device.held.pages.is_empty(), "out-of-range PFNs must not be held");
}

/// On dynamic `GuestRam`, PFNs inside a revoked `Backing::None` hole must not be recorded in
/// `Held` (otherwise stale bits can survive a remap and trigger a spurious discard; review 381
/// #2290), while PFNs inside a mapped host page are still held and discarded.
#[test]
fn dynamic_guest_ram_refuses_revoked_backing_none_pfns_in_held() {
    use crate::arch::aarch64::layout::RAM_ADDR;
    use crate::backend::{Backing, GuestMem, GuestRam};

    let page = host_page();
    let ram = GuestRam::reserve((page * 32) as usize).unwrap();
    // Place the virtio ring and descriptor buffers in the first few host pages, revoke host page
    // 16 (`Backing::None`), and keep host page 17 mapped.
    let revoked_addr = RAM_ADDR + page * 16;
    let mapped_addr = RAM_ADDR + page * 17;
    // SAFETY: Test-owned pre-bind GuestRam; `page * 16..page * 17` is page-aligned within `page * 32`.
    unsafe {
        ram.map(page * 16, page, Backing::None).unwrap();
    }
    let guest_mem = GuestMem::Dynamic(ram);
    let (mut device, balloon) = Device::new(Box::new(|_, _, len| Ok(len))).unwrap();

    // Build a single ready INFLATE queue at RAM_ADDR + 0x10000 with ring size 16.
    let desc_table = RAM_ADDR + 0x10000;
    let avail_ring = desc_table + 0x1000;
    let used_ring = desc_table + 0x2000;
    let data_addr = desc_table + 0x4000;
    let mut queue = DeviceQueue::new(16).unwrap();
    assert!(queue.try_set_size(16));
    queue.set_desc_table_address(Some(desc_table as u32), Some((desc_table >> 32) as u32));
    queue.set_avail_ring_address(Some(avail_ring as u32), Some((avail_ring >> 32) as u32));
    queue.set_used_ring_address(Some(used_ring as u32), Some((used_ring >> 32) as u32));
    queue.set_ready(true);
    let mut queues = vec![queue];

    // Inflate every 4 KiB balloon PFN of the revoked host page: must not enter `device.held`.
    let per_host = (page >> PFN_SHIFT) as u32;
    let revoked_base_pfn = (revoked_addr >> PFN_SHIFT) as u32;
    let revoked_pfns: Vec<u8> =
        (0..per_host).flat_map(|i| (revoked_base_pfn + i).to_le_bytes()).collect();
    guest_mem
        .with_mapped(|m| {
            m.write_slice(&revoked_pfns, GuestAddress(data_addr)).unwrap();
            let mut desc = Vec::with_capacity(16);
            desc.extend_from_slice(&data_addr.to_le_bytes());
            desc.extend_from_slice(&(revoked_pfns.len() as u32).to_le_bytes());
            desc.extend_from_slice(&0u16.to_le_bytes());
            desc.extend_from_slice(&0u16.to_le_bytes());
            m.write_slice(&desc, GuestAddress(desc_table)).unwrap();
            m.write_obj(0u16, GuestAddress(avail_ring + 4)).unwrap();
            m.write_obj(1u16, GuestAddress(avail_ring + 2)).unwrap();
        })
        .unwrap();
    device.process_queue_with_mem(INFLATE, &mut queues, &guest_mem);
    assert!(
        device.held.pages.is_empty(),
        "revoked Backing::None PFNs must not be held: {:?}",
        device.held.pages
    );
    assert_eq!(balloon.discarded(), 0);

    // Inflating the adjacent mapped host page must still hold all its balloon pages and discard it.
    let mapped_base_pfn = (mapped_addr >> PFN_SHIFT) as u32;
    let mapped_pfns: Vec<u8> =
        (0..per_host).flat_map(|i| (mapped_base_pfn + i).to_le_bytes()).collect();
    guest_mem
        .with_mapped(|m| {
            m.write_slice(&mapped_pfns, GuestAddress(data_addr)).unwrap();
            m.write_obj(0u16, GuestAddress(avail_ring + 6)).unwrap();
            m.write_obj(2u16, GuestAddress(avail_ring + 2)).unwrap();
        })
        .unwrap();
    device.process_queue_with_mem(INFLATE, &mut queues, &guest_mem);
    assert_eq!(device.held.pages.len(), 1);
    assert_eq!(balloon.discarded(), page);
}
