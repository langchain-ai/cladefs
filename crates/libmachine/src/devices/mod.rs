// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Emulated devices.

pub(crate) mod bus;
pub(crate) mod pci;
pub(crate) mod rtc;
pub(crate) mod serial;
pub(crate) mod virtio;

pub(crate) use pc::Pci;

mod pc {
    use std::sync::{Arc, Mutex};

    use super::pci::{BarAllocator, PciBus, PciHost};
    use super::virtio::VirtioDevice;
    use super::virtio::pci::VirtioPci;
    use super::virtio::worker::DeviceThread;
    use crate::arch::layout::PCI_MSI_GSI_BASE;
    use crate::error::{Error, Result};

    /// The PCI bus with its virtio devices, and the thread that runs
    /// their queues.
    pub(crate) struct Pci {
        // Field order: the thread stops before the devices it uses drop.
        _thread: DeviceThread,
        bus: PciBus,
        transports: Vec<Arc<Mutex<VirtioPci>>>,
    }

    /// Every transport of a bus, held ([`Pci::quiesce`]).
    pub(crate) struct Quiesced<'a> {
        transports: Vec<std::sync::MutexGuard<'a, VirtioPci>>,
    }

    impl Quiesced<'_> {
        /// Every function's state, in bus order.
        pub(crate) fn save(&self, e: &mut crate::snapshot::codec::Encoder) -> Result<()> {
            e.count(self.transports.len());
            self.transports.iter().try_for_each(|t| t.save(e))
        }

        /// Readies every device for a snapshot of the machine, as `mode` says
        /// (`VirtioPci::prepare_snapshot`): the extent store devices' state, in bus order.
        /// [`snapshots_done`](Self::snapshots_done) follows, whether or not this succeeded.
        pub(crate) fn take_snapshots(
            &mut self,
            mode: virtio_extent::SnapshotMode,
        ) -> Result<Vec<virtio_extent::persist::State>> {
            let mut states = Vec::new();
            for t in &mut self.transports {
                states.extend(t.prepare_snapshot(mode)?);
            }
            Ok(states)
        }

        /// Has every device let go of what it serves the guest from (`VirtioPci::release_cell`):
        /// a live migration's hand-over of the extent store devices' cells. The first that can't
        /// refuses, those before it released.
        pub(crate) fn release_cells(&mut self) -> Result<()> {
            self.transports.iter_mut().try_for_each(|t| t.release_cell())
        }

        /// Has every device take back what [`release_cells`](Self::release_cells) let go of: the
        /// migration aborted. The first that can't refuses, those before it reopened.
        pub(crate) fn reopen_cells(&mut self) -> Result<()> {
            self.transports.iter_mut().try_for_each(|t| t.reopen_cell())
        }

        /// After a snapshot of the machine, `kept` or failed: every device carries on, what
        /// they took for a failed one dropped.
        pub(crate) fn snapshots_done(&mut self, kept: bool) {
            for t in &mut self.transports {
                t.snapshot_done(kept);
            }
        }
    }

    impl Pci {
        /// Puts `devices` on bus 0 at device numbers 1, 2, ... with their
        /// BARs assigned from `bars` and live, and starts the device thread.
        /// `bars` may have handed out addresses already: those of the
        /// shared memory devices placed themselves (`VirtioDevice::placed_shm`).
        pub(crate) fn new(
            devices: Vec<Box<dyn VirtioDevice>>,
            mem: &crate::backend::GuestMem,
            host: &dyn PciHost,
            mut bars: BarAllocator,
        ) -> Result<Self> {
            if devices.len() > 31 {
                return Err(Error::InvalidConfig(format!(
                    "{} PCI devices; bus 0 holds 31",
                    devices.len()
                )));
            }
            let mut gsi = PCI_MSI_GSI_BASE;
            let mut bus = PciBus::default();
            let mut transports = Vec::new();
            for (i, device) in devices.into_iter().enumerate() {
                let transport = VirtioPci::new(device, mem.clone(), &mut bars, gsi, host)?;
                gsi += u32::from(transport.vector_count());
                let transport = Arc::new(Mutex::new(transport));
                bus.add(i as u8 + 1, transport.clone());
                transports.push(transport);
            }
            let thread = DeviceThread::spawn(transports.clone())?;
            Ok(Self { _thread: thread, bus, transports })
        }

        /// A guest read; false if the address is not PCI's.
        pub(crate) fn mmio_read(&self, addr: u64, data: &mut [u8]) -> bool {
            self.bus.mmio_read(addr, data)
        }

        /// A guest write; false if the address is not PCI's.
        pub(crate) fn mmio_write(
            &self,
            addr: u64,
            data: &[u8],
            host: &dyn PciHost,
        ) -> Result<bool> {
            self.bus.mmio_write(addr, data, host)
        }

        /// Parks the device thread until [`Pci::resume`] is called (review 541 #3507).
        pub(crate) fn pause(&self) {
            self._thread.pause();
        }

        /// Resumes the device thread after [`Pci::pause`] (review 541 #3507).
        pub(crate) fn resume(&self) {
            self._thread.resume();
        }

        /// Holds every transport's lock until the returned value drops:
        /// the device thread waits, so nothing writes guest memory or
        /// changes a device meanwhile (with every vCPU stopped, nothing
        /// else does), and a snapshot sees one moment.
        pub(crate) fn quiesce(&self) -> Quiesced<'_> {
            Quiesced {
                transports: self
                    .transports
                    .iter()
                    .map(|t| t.lock().unwrap_or_else(|e| e.into_inner()))
                    .collect(),
            }
        }

        /// Puts back every function's state [`Quiesced::save`] wrote, into
        /// a bus built with the same devices, then has the bus decode the
        /// BARs where the guest had them.
        pub(crate) fn restore(
            &self,
            d: &mut crate::snapshot::codec::Decoder<'_>,
            host: &dyn PciHost,
        ) -> Result<()> {
            let n = d.count(1)?;
            if n != self.transports.len() {
                return Err(Error::Snapshot(format!(
                    "the snapshot has {n} PCI devices, this machine {}",
                    self.transports.len()
                )));
            }
            for t in &self.transports {
                t.lock().unwrap_or_else(|e| e.into_inner()).restore(d, host)?;
            }
            self.bus.refresh_bars();
            Ok(())
        }

        /// Interrupts every active queue's driver once: after a restore.
        pub(crate) fn signal_all_queues(&self) {
            for t in &self.transports {
                t.lock().unwrap_or_else(|e| e.into_inner()).signal_all_queues();
            }
        }
    }
}
