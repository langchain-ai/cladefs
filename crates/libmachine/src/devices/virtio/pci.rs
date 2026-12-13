// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! The modern virtio-PCI transport (virtio 1.2, section 4.1).
//!
//! BAR 0 (32-bit, 64 KiB) holds the transport's structures, each in a page
//! of its own:
//!
//! ```text
//! 0x0000  common configuration (64 bytes)
//! 0x1000  ISR status (1 byte)
//! 0x2000  device-specific configuration (up to 4 KiB)
//! 0x3000  queue notifications, a dword per queue, each an ioeventfd
//! 0x4000  MSI-X table (up to 2048 vectors)
//! 0xc000  MSI-X pending bit array
//! ```
//!
//! BAR 2 (64-bit, prefetchable), present only if the device has shared
//! memory regions, maps them: one VIRTIO_PCI_CAP_SHARED_MEMORY_CFG
//! capability each, the memory mapped straight into the guest.
//!
//! Interrupts are MSI-X only: the driver picks a vector for configuration
//! changes and one per queue (each queue can have its own). With MSI-X
//! disabled the ISR still records interrupts, but no line is raised: there
//! is no INTx on this platform.

use std::ops::Range;

use crate::backend::GuestMem;
use crate::sys::{EFD_NONBLOCK, EventFd};

use super::queue::DeviceQueue;
use super::{DeviceState, VIRTIO_F_VERSION_1, VIRTIO_RING_F_EVENT_IDX, VirtioDevice};
use crate::devices::pci::config::{Bar, ConfigSpace, Header, overlaps};
use crate::devices::pci::msix::{self, Msix};
use crate::devices::pci::{BarAllocator, PciFunction, PciHost};
use crate::error::{Error, Result};
use crate::snapshot::codec::{Decoder, Encoder};

const VIRTIO_PCI_VENDOR_ID: u16 = 0x1af4;
/// A modern device's PCI device ID is this plus its type, for types 0-63.
const MODERN_DEVICE_ID_BASE: u16 = 0x1040;
const LAST_MODERN_DEVICE_ID: u16 = 0x107f;
/// The last transitional device ID, which types past 63 use (pci_ids).
const LAST_TRANSITIONAL_DEVICE_ID: u16 = 0x103f;

const CAPABILITY_BAR: u8 = 0;
const COMMON_CFG: Range<u64> = 0x0000..0x0040;
const ISR: Range<u64> = 0x1000..0x1001;
const DEVICE_CFG_OFFSET: u64 = 0x2000;
const DEVICE_CFG_MAX: usize = 0x1000;
const NOTIFY_OFFSET: u64 = 0x3000;
const NOTIFY_OFF_MULTIPLIER: u32 = 4;
const MAX_QUEUES: usize = 0x1000 / NOTIFY_OFF_MULTIPLIER as usize;
const MSIX_TABLE_OFFSET: u64 = 0x4000;
const MSIX_PBA_OFFSET: u64 = 0xc000;
const CAPABILITY_BAR_SIZE: u64 = 0x1_0000;
const SHM_BAR: u8 = 2;
/// As many shared memory capabilities as fit after the transport's own in
/// the 256-byte configuration space.
pub(crate) const MAX_SHM_REGIONS: usize = 3;

// Virtio PCI capability structure types (cfg_type).
const VIRTIO_PCI_CAP_VENDOR: u8 = 0x09;
pub(crate) const CAP_COMMON_CFG: u8 = 1;
pub(crate) const CAP_NOTIFY_CFG: u8 = 2;
pub(crate) const CAP_ISR_CFG: u8 = 3;
pub(crate) const CAP_DEVICE_CFG: u8 = 4;
pub(crate) const CAP_PCI_CFG: u8 = 5;
pub(crate) const CAP_SHARED_MEMORY_CFG: u8 = 8;
/// In VIRTIO_PCI_CAP_PCI_CFG: where the access window's data is.
const PCI_CFG_DATA: usize = 16;

/// No MSI-X vector.
pub(crate) const NO_VECTOR: u16 = 0xffff;

// Device status bits (virtio 1.2, section 2.1).
pub(crate) const STATUS_DRIVER_OK: u8 = 4;
pub(crate) const STATUS_FEATURES_OK: u8 = 8;
pub(crate) const STATUS_DEVICE_NEEDS_RESET: u8 = 0x40;

/// The guest-writable fields of the common configuration, as (offset,
/// size); the 64-bit queue addresses are two dwords each.
const COMMON_WRITABLE: [(usize, usize); 15] = [
    (0, 4),  // device_feature_select
    (8, 4),  // driver_feature_select
    (12, 4), // driver_feature
    (16, 2), // config_msix_vector
    (20, 1), // device_status
    (22, 2), // queue_select
    (24, 2), // queue_size
    (26, 2), // queue_msix_vector
    (28, 2), // queue_enable
    (32, 4), // queue_desc, low
    (36, 4), // queue_desc, high
    (40, 4), // queue_driver, low
    (44, 4), // queue_driver, high
    (48, 4), // queue_device, low
    (52, 4), // queue_device, high
];

/// A virtio device type's PCI device ID, subsystem ID and revision ID.
///
/// Types 0-63 take their modern ID, 0x1040 plus the type. A type past 63,
/// such as cladefs's extent device (0x4658), takes the last transitional ID,
/// 0x103f, with its type as the subsystem ID, as virtio 1.2 section 4.1.2.1
/// has transitional devices say theirs: the modern formula would give an ID
/// past 0x107f, which Linux's virtio_pci never binds, and 0x107f itself
/// means type 63 to it (vp_modern_probe). The device is still modern-only:
/// Linux finds its capabilities and binds it modern. Revision ID 0 for the
/// transitional ID, as section 4.1.2.1 requires; 1 for modern ones.
/// The subsystem ID is the type in both cases.
pub(crate) fn pci_ids(device_type: u16) -> (u16, u16, u8) {
    match MODERN_DEVICE_ID_BASE.checked_add(device_type) {
        Some(id) if id <= LAST_MODERN_DEVICE_ID => (id, device_type, 1),
        _ => (LAST_TRANSITIONAL_DEVICE_ID, device_type, 0),
    }
}

/// The PCI class of a virtio device type: what it does, for tools that
/// list devices (drivers match on the IDs).
fn class_code(device_type: u16) -> u32 {
    match device_type {
        1 => 0x02_00_00, // network controller, Ethernet
        2 => 0x01_80_00, // mass storage, other
        3 => 0x07_80_00, // communication controller, other
        _ => 0xff_00_00, // unassigned class
    }
}

/// Where each shared memory region goes in BAR 2, and the BAR's size: in
/// order, each at an offset aligned to its size rounded up to a power of two
/// (at most 1 GiB, so the guest can map it with huge pages), the BAR the
/// power of two that covers them all.
pub(crate) fn shm_layout(sizes: &[u64]) -> (Vec<u64>, u64) {
    let mut end = 0u64;
    let offsets = sizes
        .iter()
        .map(|&size| {
            let offset = end.next_multiple_of(size.next_power_of_two().min(1 << 30));
            end = offset + size;
            offset
        })
        .collect();
    (offsets, end.next_power_of_two().max(0x1000))
}

/// A `struct virtio_pci_cap` (or `virtio_pci_cap64`, with `extra`).
fn virtio_cap(cfg_type: u8, bar: u8, id: u8, offset: u32, length: u32, extra: &[u8]) -> Vec<u8> {
    let mut cap = vec![VIRTIO_PCI_CAP_VENDOR, 0, 0, cfg_type, bar, id, 0, 0];
    cap.extend_from_slice(&offset.to_le_bytes());
    cap.extend_from_slice(&length.to_le_bytes());
    cap.extend_from_slice(extra);
    cap[2] = cap.len() as u8;
    cap
}

/// A virtio device on the PCI bus.
pub(crate) struct VirtioPci {
    config: ConfigSpace,
    msix: Msix,
    msix_cap: usize,
    pci_cfg_cap: usize,
    device: Box<dyn VirtioDevice>,
    mem: GuestMem,
    device_features: u64,

    // The common configuration.
    device_feature_select: u32,
    driver_feature_select: u32,
    driver_features: u64,
    status: u8,
    config_vector: u16,
    queue_select: u16,
    queues: Vec<DeviceQueue>,
    queue_vectors: Vec<u16>,
    isr: u8,
    activated: bool,
    /// The device took something of its own for the snapshot being taken, which a failed one
    /// drops.
    took_snapshot: bool,
    /// Whether its device let go of what it serves the guest from, the machine paused: an extent
    /// store device's cell, for a live migration's hand-over ([`Self::release_cell`]).
    released: bool,
    /// Bumped each time the device's configuration changes on its own (the balloon's target), so
    /// that a driver reading it reads it whole (virtio 1.2, section 4.1.4.3).
    config_generation: u8,

    /// Each queue's notification eventfd.
    notify: Vec<EventFd>,
    /// Where the notify ioeventfds are registered (BAR 0's address).
    notify_registered: Option<u64>,
    /// Each shared memory region's offset in BAR 2.
    shm_offsets: Vec<u64>,
    /// Where the regions are mapped (BAR 2's address), and their slots.
    shm_mapped: Option<u64>,
    shm_slots: Vec<u32>,
}

impl VirtioPci {
    /// The transport for `device`, its BARs allocated from `bars` and live,
    /// its MSI-X vectors on GSIs from `first_gsi`.
    pub(crate) fn new(
        device: Box<dyn VirtioDevice>,
        mem: impl Into<GuestMem>,
        bars: &mut BarAllocator,
        first_gsi: u32,
        host: &dyn PciHost,
    ) -> Result<Self> {
        let mem = mem.into();
        let device_type = device.device_type();
        let invalid = |what: String| {
            Error::InvalidConfig(format!("virtio device type {device_type:#x}: {what}"))
        };
        let queue_count = device.queue_max_sizes().len();
        if queue_count > MAX_QUEUES || queue_count >= usize::from(msix::MAX_VECTORS) {
            return Err(invalid(format!("{queue_count} queues")));
        }
        let queues = device
            .queue_max_sizes()
            .iter()
            .map(|&max| {
                DeviceQueue::new(max).map_err(|e| invalid(format!("queue size {max}: {e}")))
            })
            .collect::<Result<Vec<_>>>()?;
        if device.config_size() > DEVICE_CFG_MAX {
            return Err(invalid(format!("{} bytes of configuration", device.config_size())));
        }
        let regions = device.shm_regions();
        if regions.len() > MAX_SHM_REGIONS {
            return Err(invalid(format!("{} shared memory regions", regions.len())));
        }
        let shm_sizes: Vec<u64> = regions.iter().map(|r| r.memory.size() as u64).collect();
        if shm_sizes.iter().any(|&s| s == 0 || s % 4096 != 0) {
            return Err(invalid("a shared memory region is not a whole number of pages".into()));
        }
        let placed = device.placed_shm();
        if let Some(placed) = placed {
            let window = BarAllocator::window64();
            let fits = placed.bar_size.is_power_of_two()
                && placed.len.is_multiple_of(4096)
                && (4096..=placed.bar_size).contains(&placed.len)
                && placed.guest_addr.is_multiple_of(placed.bar_size)
                && window.start <= placed.guest_addr
                && placed
                    .guest_addr
                    .checked_add(placed.bar_size)
                    .is_some_and(|end| end <= window.end);
            if !regions.is_empty() || !fits {
                return Err(invalid(format!("a placed shared memory region {placed:x?}")));
            }
        }

        // A vector for configuration changes, and one per queue.
        let msix = Msix::new(queue_count as u16 + 1, first_gsi)?;
        let (device_id, subsystem_id, revision_id) = pci_ids(device_type);
        let mut config = ConfigSpace::new(Header {
            vendor_id: VIRTIO_PCI_VENDOR_ID,
            device_id,
            revision_id,
            class_code: class_code(device_type),
            subsystem_vendor_id: VIRTIO_PCI_VENDOR_ID,
            subsystem_id,
        });

        let bar0 = Bar {
            size: CAPABILITY_BAR_SIZE,
            is_64bit: false,
            prefetchable: false,
            window: BarAllocator::window32(),
        };
        let bar0_addr = bars.allocate(CAPABILITY_BAR_SIZE, false)?;
        config.add_bar(usize::from(CAPABILITY_BAR), bar0, bar0_addr);
        let (shm_offsets, shm_bar_size) = shm_layout(&shm_sizes);
        let shm_bar = match placed {
            Some(placed) => Some((placed.bar_size, placed.guest_addr)),
            None if !regions.is_empty() => Some((shm_bar_size, bars.allocate(shm_bar_size, true)?)),
            None => None,
        };
        if let Some((size, addr)) = shm_bar {
            let bar2 =
                Bar { size, is_64bit: true, prefetchable: true, window: BarAllocator::window64() };
            config.add_bar(usize::from(SHM_BAR), bar2, addr);
        }

        let cap = |cfg_type, range: Range<u64>| {
            let len = (range.end - range.start) as u32;
            virtio_cap(cfg_type, CAPABILITY_BAR, 0, range.start as u32, len, &[])
        };
        config.add_capability(&cap(CAP_COMMON_CFG, COMMON_CFG), &[]);
        config.add_capability(&cap(CAP_ISR_CFG, ISR), &[]);
        if device.config_size() > 0 {
            let range = DEVICE_CFG_OFFSET..DEVICE_CFG_OFFSET + device.config_size() as u64;
            config.add_capability(&cap(CAP_DEVICE_CFG, range), &[]);
        }
        let notify = virtio_cap(
            CAP_NOTIFY_CFG,
            CAPABILITY_BAR,
            0,
            NOTIFY_OFFSET as u32,
            // Linux's virtio-pci driver refuses a NOTIFY_CFG capability of length 0 even for a
            // device with zero virtqueues (board 15014).
            queue_count.max(1) as u32 * NOTIFY_OFF_MULTIPLIER,
            &NOTIFY_OFF_MULTIPLIER.to_le_bytes(),
        );
        config.add_capability(&notify, &[]);
        // The access window through configuration space, which the spec
        // requires: the driver writes bar, offset and length (bytes 4,
        // 8-15), then accesses the data (16-19).
        let pci_cfg = virtio_cap(CAP_PCI_CFG, 0, 0, 0, 0, &[0; 4]);
        let mut writable = vec![0; pci_cfg.len()];
        writable[4] = 0xff;
        writable[8..20].fill(0xff);
        let pci_cfg_cap = config.add_capability(&pci_cfg, &writable);
        let (msix_body, msix_writable) =
            msix.capability(CAPABILITY_BAR, MSIX_TABLE_OFFSET as u32, MSIX_PBA_OFFSET as u32);
        let msix_cap = config.add_capability(&msix_body, &msix_writable);
        let described = regions
            .iter()
            .map(|region| (region.id, region.memory.size() as u64))
            .zip(shm_offsets.iter().copied())
            .chain(placed.map(|placed| ((placed.id, placed.len), 0)));
        for ((id, len), offset) in described {
            let mut high = ((offset >> 32) as u32).to_le_bytes().to_vec();
            high.extend_from_slice(&((len >> 32) as u32).to_le_bytes());
            let cap =
                virtio_cap(CAP_SHARED_MEMORY_CFG, SHM_BAR, id, offset as u32, len as u32, &high);
            config.add_capability(&cap, &[]);
        }
        // Firmware leaves the device decoding its BARs.
        config.set_memory_decode(true);

        let notify = (0..queue_count)
            .map(|_| {
                EventFd::new(EFD_NONBLOCK).map_err(|source| Error::Hypervisor {
                    op: "create a queue's notification eventfd",
                    source,
                })
            })
            .collect::<Result<_>>()?;
        let event_idx = if queue_count > 0 { 1 << VIRTIO_RING_F_EVENT_IDX } else { 0 };
        let device_features = device.features() | 1 << VIRTIO_F_VERSION_1 | event_idx;
        let mut this = Self {
            config,
            msix,
            msix_cap,
            pci_cfg_cap,
            device,
            mem,
            device_features,
            device_feature_select: 0,
            driver_feature_select: 0,
            driver_features: 0,
            status: 0,
            config_vector: NO_VECTOR,
            queue_select: 0,
            queues,
            queue_vectors: vec![NO_VECTOR; queue_count],
            isr: 0,
            config_generation: 0,
            activated: false,
            took_snapshot: false,
            released: false,
            notify,
            notify_registered: None,
            shm_offsets,
            shm_mapped: None,
            shm_slots: Vec::new(),
        };
        this.sync_bars(host)?;
        Ok(this)
    }

    /// How many MSI-X vectors (and so GSIs) the transport uses.
    pub(crate) fn vector_count(&self) -> u16 {
        self.msix.count()
    }

    /// Each queue's notification eventfd, for the device thread to wait on.
    pub(crate) fn notify_fds(&self) -> Result<Vec<EventFd>> {
        self.notify
            .iter()
            .map(|evt| {
                evt.try_clone().map_err(|source| Error::Hypervisor {
                    op: "duplicate a queue's notification eventfd",
                    source,
                })
            })
            .collect()
    }

    /// The device's wake eventfd, if it has one, for the device thread to
    /// wait on.
    pub(crate) fn wake_fd(&self) -> Result<Option<EventFd>> {
        self.device
            .wake_fd()
            .map(|evt| {
                evt.try_clone().map_err(|source| Error::Hypervisor {
                    op: "duplicate a device's wake eventfd",
                    source,
                })
            })
            .transpose()
    }

    /// The driver notified queue `index` (through its ioeventfd).
    pub(crate) fn notified(&mut self, index: usize) {
        self.process_queue(index);
    }

    /// Lets the device take what the driver made available on queue
    /// `index`, and interrupts the driver for each queue the device used,
    /// if the driver wants to hear of it.
    pub(crate) fn process_queue(&mut self, index: usize) {
        if !self.activated || !self.queues.get(index).is_some_and(|q| q.ready()) {
            return;
        }
        let before = self.used_positions();
        self.device.process_queue_with_mem(index, &mut self.queues, &self.mem);
        self.signal_moved(&before);
    }

    /// The device's host side has work for the guest, or changed its configuration.
    pub(crate) fn woken(&mut self) {
        if !self.activated {
            return;
        }
        let before = self.used_positions();
        // Queue processing ends when guest memory is no longer mapped.
        let _ = self.mem.with_mapped(|m| self.device.woken(&mut self.queues, m));
        self.signal_moved(&before);
        if self.device.take_config_change() {
            self.config_generation = self.config_generation.wrapping_add(1);
            self.signal_config();
        }
    }

    /// Interrupts the driver for a configuration change: its MSI-X vector, or the ISR's second
    /// bit (virtio 1.2, section 4.1.4.5).
    fn signal_config(&mut self) {
        if self.msix.enabled() {
            if self.config_vector != NO_VECTOR {
                self.msix.trigger(self.config_vector);
            }
        } else {
            self.isr |= 2;
        }
    }

    /// Where each queue's used ring is now.
    fn used_positions(&self) -> Vec<u16> {
        self.queues.iter().map(|q| q.next_used()).collect()
    }

    /// Interrupts for each queue whose used ring moved since `before`.
    fn signal_moved(&mut self, before: &[u16]) {
        let notify: Vec<usize> = self
            .mem
            .with_mapped(|m| {
                before
                    .iter()
                    .enumerate()
                    .filter_map(|(index, &was)| {
                        (self.queues[index].next_used() != was
                            && self.queues[index].needs_notification(m))
                        .then_some(index)
                    })
                    .collect()
            })
            .unwrap_or_default();
        for index in notify {
            self.signal_used(index);
        }
    }

    fn signal_used(&mut self, index: usize) {
        if self.msix.enabled() {
            let vector = self.queue_vectors[index];
            if vector != NO_VECTOR {
                self.msix.trigger(vector);
            }
        } else {
            self.isr |= 1;
        }
    }

    /// Brings what the hypervisor maps in line with where the BARs are
    /// decoded: queue notification ioeventfds in BAR 0, the shared memory
    /// regions in BAR 2.
    fn sync_bars(&mut self, host: &dyn PciHost) -> Result<()> {
        let decoded = self.config.decoded_bars();
        let stride = u64::from(NOTIFY_OFF_MULTIPLIER);
        let notify_at = decoded[usize::from(CAPABILITY_BAR)].map(|bar| bar + NOTIFY_OFFSET);
        if notify_at != self.notify_registered {
            if let Some(old) = self.notify_registered.take() {
                for (q, evt) in self.notify.iter().enumerate() {
                    host.unregister_ioeventfd(evt, old + q as u64 * stride)?;
                }
            }
            if let Some(new) = notify_at {
                for (q, evt) in self.notify.iter().enumerate() {
                    host.register_ioeventfd(evt, new + q as u64 * stride)?;
                }
                self.notify_registered = Some(new);
            }
        }

        let shm_at = decoded[usize::from(SHM_BAR)].filter(|_| !self.shm_offsets.is_empty());
        if shm_at != self.shm_mapped {
            for slot in self.shm_slots.drain(..) {
                host.unmap_memory(slot)?;
            }
            self.shm_mapped = None;
            if let Some(base) = shm_at {
                for (region, &offset) in self.device.shm_regions().iter().zip(&self.shm_offsets) {
                    let (ptr, len) = (region.memory.as_ptr(), region.memory.size() as u64);
                    // SAFETY: the region's memory belongs to the device, which
                    // this transport owns; the transport lives as long as the
                    // VM, whose machine destroys the VM before its devices.
                    let slot = unsafe { host.map_memory(base + offset, ptr, len, true) }?;
                    self.shm_slots.push(slot);
                }
                self.shm_mapped = Some(base);
            }
        }
        Ok(())
    }

    fn valid_vector(&self, vector: u16) -> u16 {
        // A vector the table lacks reads back as NO_VECTOR, which tells the
        // driver it was refused (virtio 1.2, section 4.1.4.3.1).
        if vector < self.msix.count() { vector } else { NO_VECTOR }
    }

    fn selected_queue(&self) -> Option<&DeviceQueue> {
        self.queues.get(usize::from(self.queue_select))
    }

    /// The common configuration as the guest reads it now.
    fn common_cfg(&self) -> [u8; 64] {
        let mut b = [0; 64];
        let mut put = |off: usize, bytes: &[u8]| b[off..off + bytes.len()].copy_from_slice(bytes);
        let word = |features: u64, select: u32| match select {
            0 => features as u32,
            1 => (features >> 32) as u32,
            _ => 0,
        };
        put(0, &self.device_feature_select.to_le_bytes());
        put(4, &word(self.device_features, self.device_feature_select).to_le_bytes());
        put(8, &self.driver_feature_select.to_le_bytes());
        put(12, &word(self.driver_features, self.driver_feature_select).to_le_bytes());
        put(16, &self.config_vector.to_le_bytes());
        put(18, &(self.queues.len() as u16).to_le_bytes());
        put(20, &[self.status, self.config_generation]);
        put(22, &self.queue_select.to_le_bytes());
        if let Some(q) = self.selected_queue() {
            let index = usize::from(self.queue_select);
            put(24, &q.size().to_le_bytes());
            put(26, &self.queue_vectors[index].to_le_bytes());
            put(28, &u16::from(q.ready()).to_le_bytes());
            put(30, &self.queue_select.to_le_bytes()); // queue_notify_off
            put(32, &q.desc_table().to_le_bytes());
            put(40, &q.avail_ring().to_le_bytes());
            put(48, &q.used_ring().to_le_bytes());
        }
        b
    }

    fn common_read(&self, offset: usize, data: &mut [u8]) {
        let cfg = self.common_cfg();
        for (i, b) in data.iter_mut().enumerate() {
            *b = cfg.get(offset + i).copied().unwrap_or(0);
        }
    }

    /// A guest write to the common configuration: each field it touches
    /// takes the bytes written over its current value.
    fn common_write(&mut self, offset: usize, data: &[u8]) {
        let mut cfg = self.common_cfg();
        for (i, &b) in data.iter().enumerate() {
            if let Some(byte) = cfg.get_mut(offset + i) {
                *byte = b;
            }
        }
        for (field, size) in COMMON_WRITABLE {
            if overlaps(offset, data.len(), field, size) {
                let mut value = [0; 4];
                value[..size].copy_from_slice(&cfg[field..field + size]);
                self.write_common_field(field, u32::from_le_bytes(value));
            }
        }
    }

    fn write_common_field(&mut self, field: usize, value: u32) {
        let index = usize::from(self.queue_select);
        // Queue fields change only before the queue is enabled.
        let unready = self.queues.get(index).is_some_and(|q| !q.ready());
        match field {
            0 => self.device_feature_select = value,
            8 => self.driver_feature_select = value,
            12 if self.status & STATUS_FEATURES_OK == 0 => match self.driver_feature_select {
                0 => {
                    self.driver_features = (self.driver_features & !0xffff_ffff) | u64::from(value)
                }
                1 => {
                    self.driver_features =
                        (self.driver_features & 0xffff_ffff) | u64::from(value) << 32
                }
                _ => {}
            },
            16 => self.config_vector = self.valid_vector(value as u16),
            20 => self.set_status(value as u8),
            22 => self.queue_select = value as u16,
            24 if unready => {
                // An invalid size (not a power of two, too big) is ignored.
                self.queues[index].try_set_size(value as u16);
            }
            26 if index < self.queues.len() => {
                self.queue_vectors[index] = self.valid_vector(value as u16)
            }
            28 if unready && value == 1 => self.queues[index].set_ready(true),
            32 if unready => self.queues[index].set_desc_table_address(Some(value), None),
            36 if unready => self.queues[index].set_desc_table_address(None, Some(value)),
            40 if unready => self.queues[index].set_avail_ring_address(Some(value), None),
            44 if unready => self.queues[index].set_avail_ring_address(None, Some(value)),
            48 if unready => self.queues[index].set_used_ring_address(Some(value), None),
            52 if unready => self.queues[index].set_used_ring_address(None, Some(value)),
            _ => {}
        }
    }

    fn set_status(&mut self, status: u8) {
        if status == 0 {
            self.reset();
            return;
        }
        let mut status = status;
        if status & STATUS_FEATURES_OK != 0 && self.status & STATUS_FEATURES_OK == 0 {
            // Refuse features not offered, and a driver that is not modern:
            // FEATURES_OK reads back clear (virtio 1.2, section 3.1.1).
            let offered = self.driver_features & !self.device_features == 0;
            let modern = self.driver_features & 1 << VIRTIO_F_VERSION_1 != 0;
            if !(offered && modern) {
                status &= !STATUS_FEATURES_OK;
            }
        }
        // Once until a reset: a driver that clears DRIVER_OK without one and sets it again does not
        // activate the device again over the running one (board 13067's review: the extent store
        // device's workers would have served its queues twice, from where it started).
        let newly_ok = status & STATUS_DRIVER_OK != 0 && !self.activated;
        if newly_ok && !self.activate() {
            status |= STATUS_DEVICE_NEEDS_RESET;
        }
        self.status = status;
    }

    /// DRIVER_OK: checks the enabled queues and starts the device.
    fn activate(&mut self) -> bool {
        if self.status & STATUS_FEATURES_OK == 0 {
            return false;
        }
        let event_idx = self.driver_features & 1 << VIRTIO_RING_F_EVENT_IDX != 0;
        let valid = self
            .mem
            .with_mapped(|m| {
                for q in &mut self.queues {
                    if q.ready() {
                        if !q.is_valid(m) {
                            return false;
                        }
                        q.set_event_idx(event_idx);
                    }
                }
                true
            })
            .unwrap_or(false);
        if !valid {
            return false;
        }
        if !self.start_device() {
            return false;
        }
        self.activated = true;
        // Buffers the driver made available before DRIVER_OK.
        for i in 0..self.queues.len() {
            self.process_queue(i);
        }
        true
    }

    /// Activates the device with the features the driver accepted and its configuration change
    /// MSI-X vector eventfd (if any).
    fn start_device(&mut self) -> bool {
        let config_vector = match self.config_vector {
            NO_VECTOR => Ok(None),
            v => self.msix.vector_event(v).transpose(),
        };
        let Ok(config_vector) = config_vector else {
            return false;
        };
        self.device.activate_with_config(self.driver_features, config_vector).is_ok()
    }

    /// Resumes an already-active device after `device.restore()` loaded its
    /// saved state, without discarding restored state such as held RX buffers.
    fn resume_device(&mut self) -> bool {
        let config_vector = match self.config_vector {
            NO_VECTOR => Ok(None),
            v => self.msix.vector_event(v).transpose(),
        };
        let Ok(config_vector) = config_vector else {
            return false;
        };
        self.device.resume(self.driver_features, config_vector).is_ok()
    }

    fn reset(&mut self) {
        self.status = 0;
        self.device_feature_select = 0;
        self.driver_feature_select = 0;
        self.driver_features = 0;
        self.config_vector = NO_VECTOR;
        self.queue_select = 0;
        for q in &mut self.queues {
            q.reset();
        }
        self.queue_vectors.fill(NO_VECTOR);
        self.isr = 0;
        self.activated = false;
        self.device.reset();
    }

    fn bar0_read(&mut self, offset: u64, data: &mut [u8]) {
        data.fill(0);
        let len = data.len() as u64;
        let within = |r: Range<u64>| offset >= r.start && offset + len <= r.end;
        let device_cfg = DEVICE_CFG_OFFSET..DEVICE_CFG_OFFSET + self.device.config_size() as u64;
        let table = MSIX_TABLE_OFFSET..MSIX_TABLE_OFFSET + self.msix.table_len() as u64;
        let pba = MSIX_PBA_OFFSET..MSIX_PBA_OFFSET + self.msix.pba_len() as u64;
        if within(COMMON_CFG) {
            self.common_read((offset - COMMON_CFG.start) as usize, data);
        } else if offset == ISR.start {
            // Reading the ISR clears it.
            data[0] = std::mem::take(&mut self.isr);
        } else if within(device_cfg) {
            self.device.read_config((offset - DEVICE_CFG_OFFSET) as usize, data);
        } else if within(table) {
            self.msix.table_read((offset - MSIX_TABLE_OFFSET) as usize, data);
        } else if within(pba) {
            self.msix.pba_read((offset - MSIX_PBA_OFFSET) as usize, data);
        }
    }

    fn bar0_write(&mut self, offset: u64, data: &[u8], host: &dyn PciHost) -> Result<()> {
        let len = data.len() as u64;
        let within = |r: Range<u64>| offset >= r.start && offset + len <= r.end;
        let device_cfg = DEVICE_CFG_OFFSET..DEVICE_CFG_OFFSET + self.device.config_size() as u64;
        let stride = u64::from(NOTIFY_OFF_MULTIPLIER);
        let notify = NOTIFY_OFFSET..NOTIFY_OFFSET + self.queues.len() as u64 * stride;
        let table = MSIX_TABLE_OFFSET..MSIX_TABLE_OFFSET + self.msix.table_len() as u64;
        if within(COMMON_CFG) {
            self.common_write((offset - COMMON_CFG.start) as usize, data);
        } else if within(device_cfg) {
            self.device.write_config((offset - DEVICE_CFG_OFFSET) as usize, data);
        } else if within(notify) {
            // A notification no ioeventfd caught: hand it to the device
            // thread the same way.
            let q = ((offset - NOTIFY_OFFSET) / stride) as usize;
            // Wakeups coalesce. The consumer rechecks the shared state.
            let _ = self.notify[q].write(1);
        } else if within(table) {
            self.msix.table_write((offset - MSIX_TABLE_OFFSET) as usize, data, host)?;
        }
        Ok(())
    }

    /// Readies the device for a snapshot of the machine, as `mode` says: what it takes of its own
    /// ([`VirtioDevice::take_snapshot`]). [`snapshot_done`](Self::snapshot_done) follows, whether
    /// or not this succeeded.
    pub(crate) fn prepare_snapshot(
        &mut self,
        mode: virtio_extent::SnapshotMode,
    ) -> Result<Option<virtio_extent::persist::State>> {
        let taken = self.device.take_snapshot(mode);
        self.took_snapshot = matches!(taken, Ok(Some(_)));
        taken
    }

    /// After a snapshot of the machine, `kept` or failed: what the device took for it dropped if
    /// it failed.
    pub(crate) fn snapshot_done(&mut self, kept: bool) {
        // Only what this snapshot took: an earlier one's, kept, is its file's.
        if std::mem::take(&mut self.took_snapshot) && !kept {
            self.device.drop_snapshot();
        }
    }

    /// Has the device let go of what it serves the guest from, the machine paused: an extent store
    /// device's cell, for a live migration's hand-over (`virtio_extent::Device::release_cell`).
    pub(crate) fn release_cell(&mut self) -> Result<()> {
        if self.released {
            return Ok(());
        }
        self.device.release_cell()?;
        self.released = true;
        Ok(())
    }

    /// Takes back what [`release_cell`](Self::release_cell) let go of: a live migration aborted.
    /// Refused, the device still released, if it can't.
    pub(crate) fn reopen_cell(&mut self) -> Result<()> {
        if !self.released {
            return Ok(());
        }
        self.device.reopen_cell()?;
        self.released = false;
        Ok(())
    }

    /// The function's state for a snapshot, its device's included: the
    /// configuration space, MSI-X, the common configuration and the
    /// queues. Taken with the device thread held off (the caller holds
    /// this transport's lock).
    pub(crate) fn save(&self, e: &mut Encoder) -> Result<()> {
        let device = self.device.save()?;
        self.encode(&device, e);
        Ok(())
    }

    fn encode(&self, device: &DeviceState, e: &mut Encoder) {
        e.u16(self.device.device_type());
        e.bytes(self.config.regs());
        self.msix.save(e);
        e.u32(self.device_feature_select);
        e.u32(self.driver_feature_select);
        e.u64(self.driver_features);
        e.u8(self.status);
        e.u16(self.config_vector);
        e.u16(self.queue_select);
        e.u8(self.isr);
        e.bool(self.activated);
        e.u8(self.config_generation);
        e.count(self.queues.len());
        for (queue, &vector) in self.queues.iter().zip(&self.queue_vectors) {
            queue.save(e);
            e.u16(vector);
        }
        e.u32(device.version);
        e.bytes(&device.data);
    }

    /// Puts back what [`save`](Self::save) wrote into this transport, built
    /// as the one saved was, and redoes what the hypervisor holds for it:
    /// the queue ioeventfds and shared memory at the guest's BARs, the
    /// MSI-X routes and irqfds. An active device is activated again with
    /// the features the driver had, then given its own state.
    pub(crate) fn restore(&mut self, d: &mut Decoder<'_>, host: &dyn PciHost) -> Result<()> {
        let device_type = d.u16()?;
        if device_type != self.device.device_type() {
            return Err(Error::Snapshot(format!(
                "the snapshot has virtio device type {device_type} where this machine has {}",
                self.device.device_type()
            )));
        }
        self.config.restore_regs(d.bytes()?)?;
        self.msix.restore(d, host)?;
        self.device_feature_select = d.u32()?;
        self.driver_feature_select = d.u32()?;
        self.driver_features = d.u64()?;
        self.status = d.u8()?;
        self.config_vector = d.u16()?;
        self.queue_select = d.u16()?;
        self.isr = d.u8()?;
        let activated = d.bool()?;
        self.activated = false;
        self.config_generation = d.u8()?;
        let n = d.count(1)?;
        if n != self.queues.len() {
            return Err(Error::Snapshot(format!(
                "the snapshot's virtio device type {device_type} has {n} queues, this one {}",
                self.queues.len()
            )));
        }
        for i in 0..n {
            self.queues[i].restore(d)?;
            self.queue_vectors[i] = d.u16()?;
        }
        let state = DeviceState { version: d.u32()?, data: d.bytes()?.to_vec() };
        if self.driver_features & !self.device_features != 0 {
            return Err(Error::Snapshot(format!(
                "the snapshot's driver of virtio device type {device_type} accepted features \
                 {:#x} this device does not offer",
                self.driver_features & !self.device_features
            )));
        }
        // Validate restored MSI-X vectors before activation (board 15101).
        let msix_count = self.msix.count();
        if self.config_vector != NO_VECTOR && self.config_vector >= msix_count {
            return Err(Error::Snapshot(format!(
                "the snapshot's virtio device type {device_type} has out-of-range config vector \
                 {} (table size {msix_count})",
                self.config_vector
            )));
        }
        for (i, &vector) in self.queue_vectors.iter().enumerate() {
            if vector != NO_VECTOR && vector >= msix_count {
                return Err(Error::Snapshot(format!(
                    "the snapshot's virtio device type {device_type} queue {i} has out-of-range \
                     vector {vector} (table size {msix_count})"
                )));
            }
        }
        // Enforce VIRTIO_F_VERSION_1 whenever FEATURES_OK is claimed, even if not yet activated
        // (review 366 #2157), and validate ready queues when activated (board 15101).
        if self.status & STATUS_FEATURES_OK != 0
            && self.driver_features & (1 << VIRTIO_F_VERSION_1) == 0
        {
            return Err(Error::Snapshot(format!(
                "the snapshot's virtio device type {device_type} has STATUS_FEATURES_OK without \
                 VIRTIO_F_VERSION_1"
            )));
        }
        if activated {
            if self.status & STATUS_FEATURES_OK == 0 {
                return Err(Error::Snapshot(format!(
                    "the snapshot's virtio device type {device_type} is activated without \
                     STATUS_FEATURES_OK"
                )));
            }
            let event_idx = self.driver_features & (1 << VIRTIO_RING_F_EVENT_IDX) != 0;
            let invalid_queue = self.mem.with_mapped(|m| {
                for (i, q) in self.queues.iter_mut().enumerate() {
                    if q.ready() {
                        if !q.is_valid(m) {
                            return Some(i);
                        }
                        q.set_event_idx(event_idx);
                    }
                }
                None
            })?;
            if let Some(i) = invalid_queue {
                return Err(Error::Snapshot(format!(
                    "the snapshot's virtio device type {device_type} queue {i} is ready \
                     but invalid for guest memory"
                )));
            }
        }
        // Validate and restore device-specific state BEFORE resuming workers (board 15101),
        // passing the restored queues so held RX buffers are validated against the negotiated
        // ring size (review 381 #2286), then resume active devices without clearing restored held
        // RX buffers or losing vsock transport reset (review 366 #2147, #2148).
        self.device.restore_with_queues(&state, &self.queues)?;
        if activated {
            if !self.resume_device() {
                return Err(Error::Snapshot(format!(
                    "virtio device type {device_type} refused its activation as it was restored"
                )));
            }
            self.activated = true;
        }
        self.sync_bars(host)
    }

    /// Interrupts the driver on every queue of an active device: after a
    /// restore, so that an interrupt that was on its way when the snapshot
    /// was taken is not lost (a spare one only makes the driver look).
    pub(crate) fn signal_all_queues(&mut self) {
        if !self.activated {
            return;
        }
        for index in 0..self.queues.len() {
            if self.queues[index].ready() {
                self.signal_used(index);
            }
        }
    }

    /// The VIRTIO_PCI_CAP_PCI_CFG window: its BAR, offset and length.
    fn pci_cfg_window(&self) -> (u8, u64, usize) {
        let cap = self.pci_cfg_cap;
        let mut bar = [0];
        self.config.read(cap + 4, &mut bar);
        let offset = u64::from(self.config.u32_at(cap + 8));
        (bar[0], offset, self.config.u32_at(cap + 12) as usize)
    }
}

impl PciFunction for VirtioPci {
    fn config_read(&mut self, offset: usize, data: &mut [u8]) {
        if offset == self.pci_cfg_cap + PCI_CFG_DATA {
            let (bar, bar_offset, len) = self.pci_cfg_window();
            data.fill(0);
            if bar == CAPABILITY_BAR && matches!(len, 1 | 2 | 4) && len <= data.len() {
                self.bar0_read(bar_offset, &mut data[..len]);
            }
            return;
        }
        self.config.read(offset, data);
    }

    fn config_write(&mut self, offset: usize, data: &[u8], host: &dyn PciHost) -> Result<()> {
        if offset == self.pci_cfg_cap + PCI_CFG_DATA {
            let (bar, bar_offset, len) = self.pci_cfg_window();
            if bar == CAPABILITY_BAR && matches!(len, 1 | 2 | 4) && len <= data.len() {
                self.bar0_write(bar_offset, &data[..len], host)?;
            }
            return Ok(());
        }
        self.config.write(offset, data);
        let control = self.msix_cap + msix::CONTROL_OFFSET;
        if overlaps(offset, data.len(), control, 2) {
            self.msix.set_control(self.config.u16_at(control), host)?;
        }
        self.sync_bars(host)
    }

    fn trapped_bars(&self) -> Vec<(usize, u64, u64)> {
        let bar = usize::from(CAPABILITY_BAR);
        self.config.decoded_bars()[bar]
            .map(|addr| (bar, addr, CAPABILITY_BAR_SIZE))
            .into_iter()
            .collect()
    }

    fn bar_read(&mut self, bar: usize, offset: u64, data: &mut [u8]) {
        if bar == usize::from(CAPABILITY_BAR) {
            self.bar0_read(offset, data);
        } else {
            data.fill(0);
        }
    }

    fn bar_write(
        &mut self,
        bar: usize,
        offset: u64,
        data: &[u8],
        host: &dyn PciHost,
    ) -> Result<()> {
        if bar == usize::from(CAPABILITY_BAR) {
            self.bar0_write(offset, data, host)?;
        }
        Ok(())
    }
}
