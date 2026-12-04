// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs's extent store device (doc-4, virtio device type 0x4658) on libmachine's virtio-PCI
//! transport: libmachine's adapter of `virtio_extent`, which holds the device itself (its
//! protocol, notices, DAX window and snapshots) once for every VMM hosting it
//! (`crates/virtio_extent/README.md` lists what an adapter does; Firecracker's,
//! `vendor/firecracker/src/vmm/src/devices/virtio/extent`, is the other).
//!
//! - **Stream transport:** the device has no request queues (board 15014). Every guest request
//!   (data, window, and device state) goes over a vsock stream to the device's port
//!   (`ExtentStore::stream_port`, or an automatically assigned port), which the extent daemon
//!   serves itself, listening at a socket of the machine's own, to which the machine passes the
//!   guest's connections (`ExtentStreams`).
//! - **The DAX window:** a 64-bit BAR of the device's own, allocated before the transports' BARs
//!   and placed by the device (`PlacedShm`), which virtio_extent reserves ([`ExtentVm`]).
//!   libmachine maps the pages into the guest at the BAR itself (`hv_vm_map`) as cladefs's stage
//!   says, and the vCPUs hand it the guest's aborts on the window
//!   (`virtio_extent::window_fault`, board 13069). The BAR never moves (hotbed question 571).
//! - **Stopping the machine:** as the extent daemon goes, the machine stops for good with
//!   `Error::ExtentDaemonLost`, or, as the device can't be activated, `Error::ExtentStore`
//!   (`StopShared::fail`); the vCPUs stop it with
//!   `Error::AccessRefused` when a guest's access to the window is refused for good
//!   (`HvfSecondStage::fault`; hotbed question 573).
//! - **Snapshots** (board 13139), as doc-4 has them and Firecracker's adapter takes them:
//!   virtio_extent takes the device's snapshot (`Device::take_snapshot_with`): versioned, refused
//!   unless the guest's filesystem is frozen, a version of the cell made and the window's mappings
//!   recorded, not its memory; or for a migration, the cell handed over whole, refused while it
//!   has uncommitted open extents. Either refuses while the window holds private pages. Its state
//!   goes into the snapshot's header, so that a restore makes the device from it
//!   ([`ExtentDevice::new`] given it): its cell forked from the version (or reopened), its window
//!   at the same BAR, mapped again as the driver activates it as it was. The transport's state
//!   holds the device's protocol version, which a restore checks. A snapshot that fails after the
//!   device's drops its version.

use std::sync::{Arc, Weak};

use virtio_extent::BoxError;
use virtio_extent::protocol::{
    ConfigSpace, VIRTIO_EXTENT_VERSION, VIRTIO_ID_EXTENT, check_acked, check_version,
};
use vm_memory::GuestMemoryMmap;

use super::queue::DeviceQueue;
use super::{DeviceState, PlacedShm, VIRTIO_F_VERSION_1, VirtioDevice};
use crate::devices::pci::BarAllocator;
use crate::error::{Error, Result};
use crate::extent::{ExtentCache, ExtentDaemon, ExtentStore};
use crate::stop::{Failure, StopShared};
use crate::sys::EventFd;

/// The device's type, as its PCI IDs say it (`pci_ids`).
const DEVICE_TYPE: u16 = VIRTIO_ID_EXTENT as u16;
const _: () = assert!(VIRTIO_ID_EXTENT == DEVICE_TYPE as u32);

/// What stops the machine for good, saying why: its [`StopShared`], held weakly, as the machine
/// owns its devices.
#[derive(Clone)]
pub(crate) struct Failing(Weak<StopShared>);

impl Failing {
    pub(crate) fn new(stop: &Arc<StopShared>) -> Self {
        Self(Arc::downgrade(stop))
    }

    fn fail(&self, why: Failure) {
        if let Some(stop) = self.0.upgrade() {
            stop.fail(why);
        }
    }

    /// Why the machine was stopped for good, if it was.
    fn failure(&self) -> Option<Error> {
        self.0.upgrade().and_then(|stop| stop.failure())
    }
}

/// An extent store device on libmachine's transport.
pub(crate) struct ExtentDevice {
    device: virtio_extent::Device,
    /// The DAX window, if the device has one.
    placed: Option<PlacedShm>,
    failing: Failing,
}

impl ExtentDevice {
    /// The device `store` describes, its cell opened on `daemon`, its DAX window (if it has one)
    /// placed from `bars`' 64-bit window and mapped by `window_vm`, given the window's BAR,
    /// prefaulted by `prefault` if given; `failing` stops the machine. Restored from a snapshot,
    /// the device is made from what it `saved` of itself, its cell then `store`'s (forked from the
    /// snapshot's version, or reopened), the rest of `store` as the snapshot's (`Snapshot::check`),
    /// its window where its BAR was. Its guest's requests go over `stream`, the extent daemon
    /// listening where it says, to which its machine passes the guest's connections to its port.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        store: &ExtentStore,
        daemon: &ExtentDaemon,
        bars: &mut BarAllocator,
        window_vm: impl FnOnce(Option<u64>) -> Arc<dyn virtio_extent::WindowVm>,
        prefault: Option<Arc<dyn virtio_extent::PrefaultGuestMemory>>,
        failing: Failing,
        saved: Option<&virtio_extent::persist::State>,
        stream: virtio_extent::StreamConfig,
    ) -> Result<Self> {
        let id = store.id.clone();
        let invalid =
            |why: String| Error::InvalidConfig(format!("extent store device {id}: {why}"));
        let config = virtio_extent::Config {
            id: id.clone(),
            tag: store.tag.clone(),
            path_on_host: store.cell.path_on_host().map_err(invalid)?,
            capacity: store.capacity,
            dax_window_size: store.dax_window_size,
            dax_private_max_bytes: store.dax_private_max_bytes,
            // The connection is the daemon's (`ExtentDaemon::connect`); its socket, if it listens
            // at one, is where a cell let go of is opened again (`release_cell`): a daemon in
            // this process has none, and its devices' cells are never let go of.
            cladefsd_socket: (daemon.socket())
                .map(|socket| socket.display().to_string())
                .unwrap_or_default(),
            cache_type: match store.cache {
                ExtentCache::Writeback => virtio_extent::CacheType::Writeback,
                ExtentCache::Unsafe => virtio_extent::CacheType::Unsafe,
            },
            stream: Some(stream),
            disk: store.disk,
        };
        config
            .validate()
            .map_err(|err| Error::InvalidConfig(format!("extent store device {id}: {err}")))?;
        // The window's BAR, a power of two as BARs are, before any transport's.
        let window = match store.dax_window_size {
            Some(len) => {
                let bar_size = len.checked_next_power_of_two().ok_or_else(|| {
                    Error::InvalidConfig(format!(
                        "extent store device {id}: dax_window_size {len:#x} overflows BAR alignment"
                    ))
                })?;
                Some((bars.allocate(bar_size, true)?, bar_size))
            }
            None => None,
        };
        let vm = window_vm(window.map(|(at, _)| at));
        let connection = daemon.connect().map_err(|err| {
            Error::ExtentStore(format!("{id}: connecting to the extent daemon: {err:#}"))
        })?;
        let on_lost: virtio_extent::OnLost = {
            let (id, failing) = (id.clone(), failing.clone());
            Arc::new(move || {
                failing.fail(Failure::DaemonLost(format!("{id}: the extent daemon went")))
            })
        };
        let device = match saved {
            None => virtio_extent::Device::connected(config, connection, vm, on_lost),
            Some(saved) => {
                if saved.window_addr != window.map(|(at, _)| at) {
                    return Err(Error::Snapshot(format!(
                        "extent store device {id}: the snapshot's DAX window was at {:x?}, this \
                         machine's BAR for it at {:x?}",
                        saved.window_addr,
                        window.map(|(at, _)| at)
                    )));
                }
                let mut state = saved.clone();
                state.config = virtio_extent::persist::ConfigState::from(&config);
                virtio_extent::Device::restore_connected(&state, connection, vm, on_lost)
            }
        };
        // A daemon going as the cell opened stopped the machine first (`on_lost`): that is the
        // failure, not the open's, as Firecracker's is (`CladefsdLost`, TASK-232).
        let mut device = device.map_err(|err| {
            failing.failure().unwrap_or_else(|| Error::ExtentStore(format!("{id}: {err}")))
        })?;
        if let Some(prefault) = prefault {
            device.set_prefault(prefault);
        }
        let placed = match (device.shm_region(), window) {
            (Some(region), Some((at, bar_size))) => {
                debug_assert_eq!(region.guest_addr, at, "the window where its BAR was allocated");
                Some(PlacedShm { id: region.id, guest_addr: at, len: region.len, bar_size })
            }
            (None, None) => None,
            _ => unreachable!("a device has a window as its configuration says"),
        };
        Ok(Self { device, placed, failing })
    }

    /// The features the transport offers, its own among them, as a driver must take every one.
    fn offered(&self) -> u64 {
        self.device.features() | 1 << VIRTIO_F_VERSION_1
    }

    /// Activates the device with the configuration change MSI-X vector `config_vector`.
    fn start(
        &mut self,
        features: u64,
        config_vector: Option<EventFd>,
    ) -> std::result::Result<(), String> {
        check_acked(self.offered(), features).map_err(|refused| refused.to_string())?;
        let config = Arc::new(Vector(config_vector));
        // As README.md asks, the work of the VMM's on a thread of cladefs's spawner (which
        // libmachine sets none of), not on the vCPU's whose write activates the device.
        let device = &mut self.device;
        let activated = cladefs::thread::run("lm_extent_activate", || {
            device.activate(features, config).map_err(|err| err.to_string())
        });
        activated.map_err(|err| format!("starting its activation: {err}"))?
    }
}

impl VirtioDevice for ExtentDevice {
    fn device_type(&self) -> u16 {
        DEVICE_TYPE
    }

    fn queue_max_sizes(&self) -> &[u16] {
        &[]
    }

    fn features(&self) -> u64 {
        self.device.features()
    }

    fn config_size(&self) -> usize {
        size_of::<ConfigSpace>()
    }

    fn read_config(&self, offset: usize, data: &mut [u8]) {
        self.device.read_config(offset as u64, data);
    }

    // The driver writes nothing of the configuration space: what it would is ignored.

    fn placed_shm(&self) -> Option<PlacedShm> {
        self.placed
    }

    fn activate_with_config(
        &mut self,
        features: u64,
        config_vector: Option<EventFd>,
    ) -> Result<()> {
        self.start(features, config_vector).map_err(|why| {
            let why = format!("{}: activating it: {why}", self.device.config().id);
            // The guest's disk is gone: the machine stops, saying why, rather than run on
            // without it.
            self.failing.fail(Failure::Other(why.clone()));
            Error::ExtentStore(why)
        })
    }

    fn reset(&mut self) {
        // As activation, on a thread of cladefs's spawner, not the vCPU's whose write resets it.
        let device = &mut self.device;
        let reset = cladefs::thread::run("lm_extent_reset", || {
            device.reset();
        });
        if let Err(err) = reset {
            let id = &self.device.config().id;
            self.failing.fail(Failure::Other(format!("{id}: starting its reset: {err}")));
        }
    }

    // The device has no request queues.
    fn process_queue(&mut self, _: usize, _: &mut [DeviceQueue], _: &GuestMemoryMmap) {}

    fn take_snapshot(
        &mut self,
        mode: virtio_extent::SnapshotMode,
    ) -> Result<Option<virtio_extent::persist::State>> {
        self.device.take_snapshot_with(mode).map_err(|err| Error::Snapshot(err.to_string()))?;
        Ok(Some(self.device.state()))
    }

    fn drop_snapshot(&mut self) {
        self.device.drop_snapshot();
    }

    fn release_cell(&mut self) -> Result<()> {
        self.device.release_cell().map_err(|err| Error::ExtentStore(err.to_string()))
    }

    fn reopen_cell(&mut self) -> Result<()> {
        self.device.reopen_cell().map_err(|err| Error::ExtentStore(err.to_string()))
    }

    /// The device's protocol version, which its guest's driver checked as it probed it: the rest
    /// of its state is in the snapshot's header (`take_snapshot`), as a restore makes the device
    /// from it.
    fn save(&self) -> Result<DeviceState> {
        Ok(DeviceState { version: VIRTIO_EXTENT_VERSION, data: Vec::new() })
    }

    fn restore(&mut self, state: &DeviceState) -> Result<()> {
        check_version(state.version).map_err(|err| Error::Snapshot(err.to_string()))?;
        if !state.data.is_empty() {
            return Err(Error::Snapshot(format!(
                "the snapshot's extent store device {} has state of its own, which this one \
                 does not know",
                self.device.config().id
            )));
        }
        Ok(())
    }
}

/// An MSI-X vector's eventfd (`Msix::vector_event`) for configuration changes; none for one the
/// driver gave no vector, which interrupts nothing.
struct Vector(Option<EventFd>);

impl virtio_extent::ConfigInterrupt for Vector {
    fn config_changed(&self) -> std::result::Result<(), BoxError> {
        match &self.0 {
            Some(event) => Ok(event.write(1)?),
            None => Ok(()),
        }
    }
}

/// What only libmachine can do for the device's DAX window (`virtio_extent::WindowVm`): its guest
/// physical addresses, the 64-bit BAR allocated for it ([`ExtentDevice::new`]), into which the
/// window's pages are mapped as cladefs's stage says (`hv_vm_map`, board 13069).
pub(crate) struct ExtentVm {
    /// The VM, which maps the window's pages.
    pub(crate) vm: Arc<crate::backend::hvf::Shared>,
    /// The window's BAR's address.
    pub(crate) at: Option<u64>,
}

impl virtio_extent::WindowVm for ExtentVm {
    fn reserve(&self, _len: u64, at: Option<u64>) -> std::result::Result<u64, BoxError> {
        match (at, self.at) {
            // A snapshot's window, where its BAR was, as it is again (`ExtentDevice::new`).
            (Some(at), Some(bar)) if at == bar => Ok(bar),
            (Some(at), bar) => {
                Err(format!("the snapshot's window at {at:#x}, its BAR at {bar:x?}").into())
            }
            (None, Some(bar)) => Ok(bar),
            (None, None) => Err("a window the device's configuration has none of".into()),
        }
    }

    // The BAR is the machine's for its life, as every BAR is: nothing to release.
    fn release(&self, _start: u64, _len: u64) {}

    unsafe fn map(
        &self,
        guest_addr: u64,
        host: std::ptr::NonNull<u8>,
        len: u64,
        write: bool,
    ) -> std::io::Result<()> {
        // SAFETY: As the stage promises: the memory stays mapped until it unmaps it.
        unsafe { self.vm.map_window(guest_addr, host, len, write) }
    }

    fn unmap(&self, guest_addr: u64, len: u64) -> std::io::Result<()> {
        self.vm.unmap_window(guest_addr, len)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::extent::ExtentCell;

    struct DummyWindowVm;

    impl virtio_extent::WindowVm for DummyWindowVm {
        fn reserve(&self, _len: u64, _at: Option<u64>) -> std::result::Result<u64, BoxError> {
            Err("unused".into())
        }
        fn release(&self, _start: u64, _len: u64) {}
        unsafe fn map(
            &self,
            _guest_addr: u64,
            _host: std::ptr::NonNull<u8>,
            _len: u64,
            _w: bool,
        ) -> std::io::Result<()> {
            Ok(())
        }
        fn unmap(&self, _guest_addr: u64, _len: u64) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn dax_window_size_past_half_u64_is_rejected_without_panic() {
        let mut store = ExtentStore::new("root", ExtentCell::New { tenant: 1 }, 0);
        store.dax_window_size = Some((1u64 << 63) + (2 << 20));
        let daemon = ExtentDaemon::at_socket("/nonexistent-cladefsd.sock");
        let mut bars = BarAllocator::new();
        let stop = Arc::new(StopShared::default());
        let res = ExtentDevice::new(
            &store,
            &daemon,
            &mut bars,
            |_| Arc::new(DummyWindowVm),
            None,
            Failing::new(&stop),
            None,
            virtio_extent::StreamConfig { port: 5000, listener: "/nonexistent.sock_5000".into() },
        );
        assert!(matches!(res, Err(Error::InvalidConfig(_))), "expected InvalidConfig");
    }
}
