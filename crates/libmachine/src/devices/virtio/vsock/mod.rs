// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! virtio-vsock (virtio 1.2, section 5.10): stream sockets between the guest
//! and the host, whose end is in this process ([`Vsock`]).
//!
//! Every board machine has one, guest CID 3. The host side lives in-process,
//! so CIDs are per machine: every machine's guest is 3 and its host is 2,
//! with no host kernel module (vhost-vsock), no system-wide CID to
//! allocate and no Unix socket files to name, secure and clean up (the
//! hybrid vsock of Firecracker). Callers that want a socket can bridge one
//! to a [`VsockStream`].
//!
//! Three queues: rx (packets for the guest, in buffers the driver posts),
//! tx (the guest's packets) and event (the transport reset event). Only
//! stream sockets, so the device offers no feature bits (virtio 1.2,
//! section 5.10.3: without VIRTIO_VSOCK_F_STREAM or SEQPACKET negotiated,
//! stream is implied).

mod host;
pub(crate) mod packet;
mod state;

use std::collections::VecDeque;
use std::sync::Arc;

use crate::sys::{EFD_NONBLOCK, EventFd};
use virtio_queue::DescriptorChain;
use vm_memory::{Bytes, GuestMemoryMmap};

use host::Shared;
pub use host::{Vsock, VsockListener, VsockStream};
use packet::{HEADER_LEN, Header, MAX_PAYLOAD};
pub use state::{GuestStopped, is_guest_stopped};
use state::{State, payload_room};

use super::queue::{DeviceQueue, WritableBuffer};
use super::{DeviceState, VirtioDevice, other_version};
use crate::error::{Error, Result};
use crate::snapshot::codec::{Decoder, Encoder};

const VIRTIO_ID_VSOCK: u16 = 19;
/// The guest's CID: the first a guest may have (0-2 are reserved).
pub(crate) const GUEST_CID: u64 = 3;
const RX: usize = 0;
const TX: usize = 1;
const EVENT: usize = 2;
const QUEUE_SIZES: [u16; 3] = [256, 256, 64];
/// VIRTIO_VSOCK_EVENT_TRANSPORT_RESET, the only event.
const EVENT_TRANSPORT_RESET: u32 = 0;
/// The version of the state it saves: the rx buffers it holds and the host
/// port its next connect takes.
const STATE_VERSION: u32 = 4;

/// The device, owned by its transport on the device thread.
pub(crate) struct VsockDevice {
    shared: Arc<Shared>,
    /// The eventfd the device thread waits on.
    wake: EventFd,
    /// Receive buffers taken off the queue that no packet owed fits: room
    /// for a header and no data, while only data is owed. Each waits for a
    /// packet without data; data goes in the buffers after it.
    held: VecDeque<WritableBuffer>,
    /// The driver has started the device (and not reset it since).
    active: bool,
}

/// A random number other than 0.
fn nonzero_random() -> u64 {
    loop {
        let mut b = [0; 8];
        crate::sys::getrandom(&mut b);
        let n = u64::from_le_bytes(b);
        if n != 0 {
            break n;
        }
    }
}

impl VsockDevice {
    /// The device, and the host's handle to it: a new host end, which the
    /// device serves.
    pub(crate) fn new(guest_cid: u64) -> Result<(Self, Vsock)> {
        let wake = EventFd::new(EFD_NONBLOCK).map_err(|source| Error::Hypervisor {
            op: "create the vsock device's wake eventfd",
            source,
        })?;
        let ours = wake.try_clone().map_err(|source| Error::Hypervisor {
            op: "duplicate the vsock device's wake eventfd",
            source,
        })?;
        let shared = Arc::new(Shared::new(guest_cid, wake));
        let vsock = Vsock::new(shared.clone());
        let device = Self { shared, wake: ours, held: VecDeque::new(), active: false };
        Ok((device, vsock))
    }

    /// Uses the ready queues for whatever is owed to the guest, then wakes
    /// the host's waiters.
    fn serve(&mut self, queues: &mut [DeviceQueue], mem: &GuestMemoryMmap, tx: bool) {
        let mut state = self.shared.lock();
        // First whether the guest has taken a reset, so that its new
        // connections are not refused on a stale view.
        if queues[EVENT].ready() {
            look_at_events(&mut state, &mut queues[EVENT], mem);
        }
        if tx && queues[TX].ready() {
            take_tx(&mut state, &mut queues[TX], mem);
        }
        if queues[RX].ready() {
            fill_rx(&mut state, &mut self.held, &mut queues[RX], mem);
        }
        if queues[EVENT].ready() {
            fill_event(&mut state, &mut queues[EVENT], mem);
            look_at_events(&mut state, &mut queues[EVENT], mem);
        }
        // Whatever could go out has; the rest waits for the driver's
        // buffers, which it was asked to notify (DeviceQueue::pop).
        state.wake = false;
        drop(state);
        self.shared.notify();
    }
}

/// Takes the guest's packets off the tx queue.
fn take_tx(state: &mut State, queue: &mut DeviceQueue, mem: &GuestMemoryMmap) {
    queue.quiet(mem);
    while let Some(chain) = queue.pop(mem) {
        let head = chain.head_index();
        if let Some((hdr, payload)) = read_packet(chain, mem) {
            state.guest_packet(&hdr, &payload);
        }
        if !queue.add_used(mem, head, 0) {
            return;
        }
    }
}

/// A packet from the device-readable descriptors of `chain`: None if it is
/// shorter than its header says, or says it is longer than a packet may be.
fn read_packet(
    chain: DescriptorChain<&GuestMemoryMmap>,
    mem: &GuestMemoryMmap,
) -> Option<(Header, Vec<u8>)> {
    let limit = HEADER_LEN + MAX_PAYLOAD;
    let mut bytes = Vec::with_capacity(HEADER_LEN);
    for desc in chain.readable() {
        let take = (desc.len() as usize).min(limit - bytes.len());
        let start = bytes.len();
        bytes.resize(start + take, 0);
        // An invalid descriptor or unavailable ring yields no packet.
        mem.read_slice(&mut bytes[start..], desc.addr()).ok()?;
        if bytes.len() == limit {
            break;
        }
    }
    let hdr = Header::decode(bytes.get(..HEADER_LEN)?.try_into().unwrap());
    let len = hdr.len as usize;
    if len > MAX_PAYLOAD || bytes.len() < HEADER_LEN + len {
        return None;
    }
    bytes.truncate(HEADER_LEN + len);
    Some((hdr, bytes.split_off(HEADER_LEN)))
}

/// Puts the packets owed to the guest into the buffers its driver posted
/// on the rx queue: first the held buffers, for packets that fit them, then
/// buffers off the queue. A buffer that no packet owed fits is held, never
/// handed back to the ring, where it would come up first again (board 13149).
fn fill_rx(
    state: &mut State,
    held: &mut VecDeque<WritableBuffer>,
    queue: &mut DeviceQueue,
    mem: &GuestMemoryMmap,
) {
    let max_held = usize::from(queue.size());
    while state.has_packet() {
        if let Some(buffer) = held.front() {
            // Held buffers always have room for a header.
            let room = payload_room(buffer.room).unwrap_or(0);
            if let Some((hdr, payload)) = state.next_packet(room) {
                let buffer = held.pop_front().unwrap();
                if !put_packet(queue, mem, &buffer, &hdr, &payload) {
                    return;
                }
                continue;
            }
        }
        // A valid driver has at most `queue.size()` descriptors in flight on the ring at once;
        // stop holding more once a full ring's worth are already held (board 14779).
        if held.len() >= max_held {
            return;
        }
        // Out of buffers, the driver was asked to notify on its next one.
        let Some(chain) = queue.pop(mem) else {
            return;
        };
        let head = chain.head_index();
        // An out-of-range head cannot be returned via `add_used` or restored; a duplicate head we
        // still hold must not be completed or retained (review 381 #2287, review 382 #2311).
        if head >= queue.size() || held.iter().any(|b| b.head == head) {
            return;
        }
        let Some(buffer) = WritableBuffer::from_chain(chain) else {
            // Structurally invalid chain (e.g. addr+len overflow or total > u32::MAX): give it
            // back empty without retaining a buffer that restore would reject (review 381 #2289).
            if !queue.add_used(mem, head, 0) {
                return;
            }
            continue;
        };
        let Some(room) = payload_room(buffer.room) else {
            // A buffer too small for a header: give it back empty.
            if !queue.add_used(mem, buffer.head, 0) {
                return;
            }
            continue;
        };
        match state.next_packet(room) {
            Some((hdr, payload)) => {
                if !put_packet(queue, mem, &buffer, &hdr, &payload) {
                    return;
                }
            }
            None => held.push_back(buffer),
        }
    }
}

/// Writes a packet into `buffer` and returns it to the driver; false if
/// guest memory refused the used ring.
fn put_packet(
    queue: &mut DeviceQueue,
    mem: &GuestMemoryMmap,
    buffer: &WritableBuffer,
    hdr: &Header,
    payload: &[u8],
) -> bool {
    let header = hdr.encode();
    let written = buffer.write(mem, &mut [&header[..], payload]);
    queue.add_used(mem, buffer.head, written)
}

/// Tells the state where the event queue is: how many buffers the guest
/// has posted, and whether it has reposted those the events used. While a
/// reset is under way, asks the guest to notify on its next buffer: its
/// repost ends the reset, and with EVENT_IDX it would otherwise notify
/// nobody (Linux keeps its 8 event buffers posted, so the avail event
/// index at the device's next buffer is never crossed), leaving the host's
/// connects to wait until something else woke the device (board 13177).
fn look_at_events(state: &mut State, queue: &mut DeviceQueue, mem: &GuestMemoryMmap) {
    // Looking once more if the guest posted meanwhile; not forever, which
    // a guest moving its index all the time could make it.
    for _ in 0..2 {
        let Some(avail) = queue.avail_idx(mem) else {
            return;
        };
        state.event_queue_at(avail, queue.next_avail());
        // While the event waits for a buffer, the empty ring already asks
        // for the next one (DeviceQueue::pop).
        if !state.resetting || state.event_pending || !queue.notify_past(mem, avail) {
            return;
        }
    }
}

/// Sends the transport reset event, if one is owed, in a buffer the driver
/// posted on the event queue.
fn fill_event(state: &mut State, queue: &mut DeviceQueue, mem: &GuestMemoryMmap) {
    while state.event_pending {
        // How many buffers the guest keeps posted, before taking one.
        look_at_events(state, queue, mem);
        // None: the driver was asked to notify when it posts a buffer.
        let Some(chain) = queue.pop(mem) else {
            return;
        };
        let head = chain.head_index();
        let event = EVENT_TRANSPORT_RESET.to_le_bytes();
        let desc = chain.writable().find(|d| d.len() as usize >= event.len());
        let len = match desc {
            Some(d) if mem.write_slice(&event, d.addr()).is_ok() => event.len() as u32,
            _ => 0,
        };
        if !queue.add_used(mem, head, len) {
            return;
        }
        if len > 0 {
            state.event_sent(queue.next_avail());
        }
    }
}

impl VirtioDevice for VsockDevice {
    fn device_type(&self) -> u16 {
        VIRTIO_ID_VSOCK
    }

    fn queue_max_sizes(&self) -> &[u16] {
        &QUEUE_SIZES
    }

    /// `struct virtio_vsock_config { le64 guest_cid; }`
    fn config_size(&self) -> usize {
        8
    }

    fn read_config(&self, offset: usize, data: &mut [u8]) {
        let config = self.shared.lock().guest_cid().to_le_bytes();
        for (i, b) in data.iter_mut().enumerate() {
            *b = config.get(offset + i).copied().unwrap_or(0);
        }
    }

    fn activate(&mut self, _features: u64) {
        self.held.clear();
        self.active = true;
        self.shared.lock().activate();
        self.shared.notify();
    }

    /// Resumes an active vsock device after `restore()` loaded `self.held`:
    /// activates the state without clearing restored RX buffers, then schedules
    /// the post-restore `EVENT_TRANSPORT_RESET` now that `driver_ready` is true
    /// (review 366 #2147, #2148).
    fn resume(&mut self, _features: u64, _config_vector: Option<EventFd>) -> Result<()> {
        self.active = true;
        let mut s = self.shared.lock();
        s.activate();
        s.transport_reset();
        drop(s);
        self.shared.notify();
        // Wakeups coalesce. The consumer rechecks the shared state.
        let _ = self.wake.write(1);
        Ok(())
    }

    fn reset(&mut self) {
        self.held.clear();
        self.active = false;
        self.shared.lock().driver_reset();
        self.shared.notify();
    }

    /// The rx buffers it holds (the queues are the transport's), and the host
    /// port its next connect takes. The connections are the host end's, which
    /// no restored machine has.
    fn save(&self) -> Result<DeviceState> {
        let mut e = Encoder::default();
        e.count(self.held.len());
        for buffer in &self.held {
            buffer.save(&mut e);
        }
        e.u32(self.shared.lock().next_port());
        Ok(DeviceState { version: STATE_VERSION, data: e.finish() })
    }

    /// A restored device takes back the buffers it held, and starts with a
    /// transport reset (virtio 1.2, section 5.10.6.7: what a device sends
    /// after a migration), so that the guest drops the connections it had at
    /// the snapshot, whose other ends are not in this machine. It gets a new
    /// random generation, so that the agent client has the guest's agent
    /// reseed its RNG before anything else.
    fn restore(&mut self, state: &DeviceState) -> Result<()> {
        self.restore_inner(state, QUEUE_SIZES[RX])
    }

    fn restore_with_queues(&mut self, state: &DeviceState, queues: &[DeviceQueue]) -> Result<()> {
        let rx_limit = queues.get(RX).filter(|q| q.ready()).map_or(0, DeviceQueue::size);
        self.restore_inner(state, rx_limit)
    }

    fn process_queue(&mut self, index: usize, queues: &mut [DeviceQueue], mem: &GuestMemoryMmap) {
        self.serve(queues, mem, index == TX);
    }

    fn wake_fd(&self) -> Option<&EventFd> {
        Some(&self.wake)
    }

    fn woken(&mut self, queues: &mut [DeviceQueue], mem: &GuestMemoryMmap) {
        self.serve(queues, mem, false);
    }
}

impl VsockDevice {
    fn restore_inner(&mut self, state: &DeviceState, max_rx_size: u16) -> Result<()> {
        if state.version != STATE_VERSION {
            return Err(other_version(VIRTIO_ID_VSOCK, state.version, STATE_VERSION));
        }
        let mut d = Decoder::new(&state.data);
        let held = WritableBuffer::restore_held(&mut d, max_rx_size)?;
        // Live `fill_rx` completes undersized buffers immediately and never holds them; uphold the
        // same invariant on restore so a held buffer never drops/truncates a control packet
        // (review 381 #2291).
        if let Some(bad) = held.iter().find(|b| payload_room(b.room).is_none()) {
            return Err(Error::Snapshot(format!(
                "the vsock snapshot holds an rx buffer of {} bytes, smaller than the \
                 {HEADER_LEN}-byte header",
                bad.room
            )));
        }
        let next_port = d.u32()?;
        d.end()?;
        let mut s = self.shared.lock();
        if !s.set_next_port(next_port) {
            return Err(Error::Snapshot(format!(
                "the vsock's next host port {next_port:#x} is not an ephemeral port"
            )));
        }
        self.held = held;
        s.generation = nonzero_random();
        if self.active {
            s.transport_reset();
        }
        drop(s);
        if self.active {
            self.shared.notify();
            // Wakeups coalesce. The consumer rechecks the shared state.
            let _ = self.wake.write(1);
        }
        Ok(())
    }
}

/// The machine is gone, and with it the host end.
impl Drop for VsockDevice {
    fn drop(&mut self) {
        self.shared.lock().machine_gone();
        self.shared.notify();
    }
}

#[cfg(test)]
mod hostile_tests;
