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
