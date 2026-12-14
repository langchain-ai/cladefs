// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! virtio-net (virtio 1.2, section 5.1): the guest's network card, whose
//! other end is the VMM's network stack ([`crate::net`]).
//!
//! Two queues, receive and transmit; no control queue, no multiqueue, no
//! offloads. Features offered:
//! - VIRTIO_NET_F_MAC: the guest's MAC address is in the configuration.
//! - VIRTIO_NET_F_MTU: a 65520-byte MTU. Large frames give the throughput
//!   checksum and segmentation offloads would, without the guest handing
//!   the VMM partial checksums and oversized segments to complete.
//! - VIRTIO_NET_F_MRG_RXBUF: a received frame may span several of the
//!   driver's buffers, so a large MTU does not make the driver post
//!   64 KiB buffers (Linux would otherwise post them, 17 pages each).
//!
//! The device only moves frames: between the virtqueues and the [`Link`]
//! to the network thread, which runs the stack. Both directions are
//! bounded: a full link leaves the guest's frames on its transmit queue,
//! and a guest that posts no receive buffers makes the stack wait.
//!
//!
//! A machine with a network may be snapshotted and restored: only the virtio-net transport and
//! any held receive buffers are saved. On restore, a fresh host userspace TCP/IP stack is attached
//! with the caller's egress policy, so pre-snapshot host TCP sockets are dropped and new guest
//! connections work immediately.

use std::sync::Arc;

use crate::sys::EventFd;
use virtio_queue::DescriptorChain;
use vm_memory::{Bytes, GuestMemoryMmap};

use super::queue::{DeviceQueue, WritableBuffer};
use super::{DeviceState, VirtioDevice, other_version};
use crate::error::Result;
use crate::net::host::{LINK_FRAMES, Link, NetThread};
use crate::net::stack::{GUEST_MAC, MAX_FRAME};
use crate::net::{MTU, Shared};
use crate::snapshot::codec::{Decoder, Encoder};

const VIRTIO_ID_NET: u16 = 1;
const STATE_VERSION: u32 = 1;
const VIRTIO_NET_F_MTU: u32 = 3;
const VIRTIO_NET_F_MAC: u32 = 5;
const VIRTIO_NET_F_MRG_RXBUF: u32 = 15;
const RX: usize = 0;
const TX: usize = 1;
const QUEUE_SIZES: [u16; 2] = [256, 256];
/// `struct virtio_net_hdr` with `num_buffers`: 12 bytes for a modern
/// device whatever the features (virtio 1.2, section 5.1.6).
const HEADER_LEN: usize = 12;
/// The configuration: mac (6), status (2), max_virtqueue_pairs (2), mtu
/// (2). Status and the queue pairs are only valid with features this
/// device does not offer, and read as 0.
const CONFIG_LEN: usize = 12;
/// The device, owned by its transport on the device thread. It owns the
/// network thread, which stops when the device goes.
pub(crate) struct NetDevice {
    // Field order: the thread stops before the link it uses is released.
    _thread: NetThread,
    link: Arc<Link>,
    mrg_rxbuf: bool,
    /// Receive buffers taken off the queue but not yet used: too few for
    /// the next frame. Holding them (rather than handing them back to the
    /// queue) leaves the queue's next position at the driver's index, so
    /// that the driver notifies when it posts the next buffer.
    held: std::collections::VecDeque<WritableBuffer>,
}

impl NetDevice {
    /// The device, with its network thread applying `shared`'s policy.
    pub(crate) fn new(shared: Arc<Shared>) -> Result<Self> {
        let link = Link::new()?;
        let thread = NetThread::spawn(link.clone(), shared)?;
        Ok(Self { _thread: thread, link, mrg_rxbuf: false, held: Default::default() })
    }

    fn serve(&mut self, queues: &mut [DeviceQueue], mem: &GuestMemoryMmap) {
        if queues[TX].ready() {
            self.take_tx(&mut queues[TX], mem);
        }
        if queues[RX].ready() {
            self.fill_rx(&mut queues[RX], mem);
        }
    }

    /// Moves the guest's frames from the transmit queue to the link.
    fn take_tx(&self, queue: &mut DeviceQueue, mem: &GuestMemoryMmap) {
        let mut frames = self.link.lock();
        let mut pushed = false;
        queue.quiet(mem);
        loop {
            if frames.to_stack.len() >= LINK_FRAMES {
                // The rest waits on the queue until the stack has room and
                // wakes the device.
                frames.device_waiting = true;
                break;
            }
            let Some(chain) = queue.pop(mem) else {
                break;
            };
            let head = chain.head_index();
            if let Some(frame) = read_frame(chain, mem) {
                frames.to_stack.push_back(frame);
                pushed = true;
            }
            if !queue.add_used(mem, head, 0) {
                break;
            }
        }
        drop(frames);
        if pushed {
            self.link.wake_stack();
        }
    }

    /// Moves frames from the link into the receive buffers the driver
    /// posted. Out of buffers, it has asked the driver to notify when it
    /// posts more (DeviceQueue::pop).
    fn fill_rx(&mut self, queue: &mut DeviceQueue, mem: &GuestMemoryMmap) {
        let link = self.link.clone();
        let mut frames = link.lock();
        while let Some(frame) = frames.to_guest.front() {
            match self.place(frame, queue, mem) {
                Placed::Done | Placed::Dropped => {
                    frames.to_guest.pop_front();
                }
                Placed::NoRoom => break,
            }
        }
        let wake = frames.stack_waiting && frames.to_guest.len() < LINK_FRAMES;
        if wake {
            frames.stack_waiting = false;
        }
        drop(frames);
        if wake {
            self.link.wake_stack();
        }
    }

    /// Writes `frame` into receive buffers: as many as it takes with
    /// MRG_RXBUF, else one, which must hold it all.
    fn place(&mut self, frame: &[u8], queue: &mut DeviceQueue, mem: &GuestMemoryMmap) -> Placed {
        const MIN_ETH_FRAME: usize = 14;
        let need = HEADER_LEN + frame.len();
        // A zero-capacity buffer can never carry bytes in any mode; in non-mergeable mode a buffer
        // smaller than the virtio-net header plus the 14-byte Ethernet header can never carry any
        // Ethernet frame (review 382 #2313, review 383 #2315, review 384 #2318).
        let min_buf = if self.mrg_rxbuf { 1 } else { HEADER_LEN + MIN_ETH_FRAME };
        loop {
            // Reconcile any unusable buffers (e.g. restored from older snapshots) so they cannot
            // wedge non-mergeable RX delivery or consume ring slots.
            let mut i = 0;
            while i < self.held.len() {
                if self.held[i].room < min_buf {
                    let unusable = self.held.remove(i).unwrap();
                    if !queue.add_used(mem, unusable.head, 0) {
                        return Placed::Dropped;
                    }
                } else {
                    i += 1;
                }
            }
            let room: usize = self.held.iter().map(|b| b.room).sum();
            if room >= need || (!self.mrg_rxbuf && !self.held.is_empty()) {
                break;
            }
            if self.held.len() >= usize::from(queue.size()) {
                // A whole ring of buffers cannot hold it: it never will.
                return Placed::Dropped;
            }
            let Some(chain) = queue.pop(mem) else {
                return Placed::NoRoom;
            };
            let head = chain.head_index();
            // Refuse an out-of-range head (cannot be returned via `add_used` or restored) and
            // refuse a duplicate head we already hold (review 381 #2288, review 382 #2311).
            if head >= queue.size() || self.held.iter().any(|b| b.head == head) {
                return Placed::Dropped;
            }
            let Some(buffer) = WritableBuffer::from_chain(chain) else {
                // Structurally invalid chain: return empty without holding what restore would
                // reject (review 381 #2289, review 382 #2312).
                if !queue.add_used(mem, head, 0) {
                    return Placed::Dropped;
                }
                continue;
            };
            if buffer.room < min_buf {
                // An unusable buffer can never carry a frame; return it empty rather than holding
                // it and wedging non-mergeable RX (review 382 #2313, review 383 #2315).
                if !queue.add_used(mem, buffer.head, 0) {
                    return Placed::Dropped;
                }
                continue;
            }
            self.held.push_back(buffer);
        }
        if !self.mrg_rxbuf && self.held[0].room < need {
            // One buffer, too small: the driver posts buffers for its MTU,
            // so this frame is not one it can take. The buffer waits for
            // the next frame.
            return Placed::Dropped;
        }
        // The fewest held buffers, in order, that hold the frame.
        let mut count = 0;
        let mut room = 0;
        while room < need {
            room += self.held[count].room;
            count += 1;
        }
        let mut header = [0u8; HEADER_LEN];
        header[10..12].copy_from_slice(&(count as u16).to_le_bytes());
        let mut parts = [&header[..], frame];
        for buffer in self.held.drain(..count) {
            let written = buffer.write(mem, &mut parts);
            if !queue.add_used(mem, buffer.head, written) {
                return Placed::Dropped;
            }
        }
        Placed::Done
    }
}

enum Placed {
    Done,
    /// The frame cannot be delivered and is dropped.
    Dropped,
    /// Not enough buffers yet.
    NoRoom,
}

/// A frame from the device-readable descriptors of `chain`, without its
/// virtio-net header: None if shorter than a header and an Ethernet
/// header, or longer than the MTU allows.
fn read_frame(chain: DescriptorChain<&GuestMemoryMmap>, mem: &GuestMemoryMmap) -> Option<Vec<u8>> {
    let limit = HEADER_LEN + MAX_FRAME;
    let mut bytes = Vec::new();
    for desc in chain.readable() {
        let len = desc.len() as usize;
        if bytes.len() + len > limit {
            return None;
        }
        let start = bytes.len();
        bytes.resize(start + len, 0);
        // An invalid descriptor or unavailable ring yields no packet.
        mem.read_slice(&mut bytes[start..], desc.addr()).ok()?;
    }
    if bytes.len() < HEADER_LEN + 14 {
        return None;
    }
    bytes.drain(..HEADER_LEN);
    Some(bytes)
}

impl VirtioDevice for NetDevice {
    fn device_type(&self) -> u16 {
        VIRTIO_ID_NET
    }

    fn queue_max_sizes(&self) -> &[u16] {
        &QUEUE_SIZES
    }

    fn features(&self) -> u64 {
        1 << VIRTIO_NET_F_MTU | 1 << VIRTIO_NET_F_MAC | 1 << VIRTIO_NET_F_MRG_RXBUF
    }

    fn config_size(&self) -> usize {
        CONFIG_LEN
    }

    fn read_config(&self, offset: usize, data: &mut [u8]) {
        let mut config = [0u8; CONFIG_LEN];
        config[..6].copy_from_slice(&GUEST_MAC);
        config[10..12].copy_from_slice(&MTU.to_le_bytes());
        for (i, b) in data.iter_mut().enumerate() {
            *b = config.get(offset + i).copied().unwrap_or(0);
        }
    }

    fn activate(&mut self, features: u64) {
        self.mrg_rxbuf = features & (1 << VIRTIO_NET_F_MRG_RXBUF) != 0;
        self.held.clear();
    }

    /// Resumes an active net device after `restore()` loaded `self.held`
    /// without discarding the restored RX buffers (review 366 #2148).
    fn resume(&mut self, features: u64, _config_vector: Option<EventFd>) -> Result<()> {
        self.mrg_rxbuf = features & (1 << VIRTIO_NET_F_MRG_RXBUF) != 0;
        Ok(())
    }

    fn reset(&mut self) {
        self.held.clear();
        // Frames for a driver that is gone; the stack may send again.
        let mut frames = self.link.lock();
        frames.to_guest.clear();
        frames.to_stack.clear();
        frames.device_waiting = false;
        let wake = std::mem::take(&mut frames.stack_waiting);
        drop(frames);
        if wake {
            self.link.wake_stack();
        }
    }

    fn process_queue(&mut self, _index: usize, queues: &mut [DeviceQueue], mem: &GuestMemoryMmap) {
        self.serve(queues, mem);
    }

    fn wake_fd(&self) -> Option<&EventFd> {
        Some(self.link.device_wake())
    }

    fn woken(&mut self, queues: &mut [DeviceQueue], mem: &GuestMemoryMmap) {
        self.serve(queues, mem);
    }

    fn save(&self) -> Result<DeviceState> {
        let mut e = Encoder::default();
        e.count(self.held.len());
        for buffer in &self.held {
            buffer.save(&mut e);
        }
        Ok(DeviceState { version: STATE_VERSION, data: e.finish() })
    }

    fn restore(&mut self, state: &DeviceState) -> Result<()> {
        self.restore_inner(state, QUEUE_SIZES[RX])
    }

    fn restore_with_queues(&mut self, state: &DeviceState, queues: &[DeviceQueue]) -> Result<()> {
        let rx_limit = queues.get(RX).filter(|q| q.ready()).map_or(0, DeviceQueue::size);
        self.restore_inner(state, rx_limit)
    }
}

impl NetDevice {
    fn restore_inner(&mut self, state: &DeviceState, max_rx_size: u16) -> Result<()> {
        if state.version != STATE_VERSION {
            return Err(other_version(VIRTIO_ID_NET, state.version, STATE_VERSION));
        }
        let mut d = Decoder::new(&state.data);
        let held = WritableBuffer::restore_held(&mut d, max_rx_size)?;
        d.end()?;
        self.held = held;
        Ok(())
    }
}
