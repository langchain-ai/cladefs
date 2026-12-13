// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

use super::*;
use crate::mounted::Backend as _;
use shuttle::{sync::Mutex as Scheduled, thread};
use std::collections::BTreeMap;

const OWN: OwnerId = OwnerId { shared_ino: Some(1), token: 1 };

#[derive(Default)]
struct Host {
    lock: Scheduled<()>,
    devices: Scheduled<BTreeMap<u32, sys::DevInfo>>,
    leftovers: Arc<Leftovers>,
    unsupported: bool,
}

impl Kernel for Host {
    fn leftovers(&self) -> &Arc<Leftovers> {
        &self.leftovers
    }
    fn owner(&self) -> OwnerId {
        OWN
    }
    fn exclusive(&self) -> Result<impl Sized + '_, Errno> {
        Ok(self.lock.lock().unwrap())
    }
    fn add(&self, mut info: sys::DevInfo) -> Result<sys::DevInfo, Errno> {
        info.dev_id = 1;
        assert!(self.devices.lock().unwrap().insert(1, info).is_none());
        thread::yield_now();
        Ok(info)
    }
    fn info(&self, id: u32) -> Result<sys::DevInfo, Errno> {
        self.devices.lock().unwrap().get(&id).copied().ok_or(Errno::ENODEV)
    }
    fn info2(&self, id: u32) -> Result<sys::DevInfo, Errno> {
        self.info(id)
    }
    fn devices(&self) -> Result<Vec<u32>, Errno> {
        Ok(self.devices.lock().unwrap().keys().copied().collect())
    }
    fn stop(&self, id: u32) -> Result<(), Errno> {
        self.info(id).map(drop)
    }
    fn delete_async(&self, id: u32) -> Result<(), Errno> {
        if self.unsupported {
            return Err(Errno::EINVAL);
        }
        self.devices.lock().unwrap().remove(&id).map(drop).ok_or(Errno::ENODEV)
    }
    fn claim(&self, _: u32) -> Result<Option<File>, Errno> {
        Ok(None)
    }
    fn release(&self) -> Option<(u32, u32)> {
        Some(MIN_ASYNC_DELETE_KERNEL)
    }
    fn set_params(&self, _: u32, _: sys::Params) -> Result<(), Errno> {
        unreachable!()
    }
    fn open_char(&self, _: u32) -> Result<File, Errno> {
        unreachable!()
    }
    fn start(&self, _: u32) -> Result<(), Errno> {
        unreachable!()
    }
}

fn orphan(host: &Host) {
    host.devices.lock().unwrap().insert(
        2,
        sys::DevInfo {
            dev_id: 2,
            ublksrv_flags: owner_flags(OwnerId { token: 2, ..OWN }),
            ..Default::default()
        },
    );
}

#[test]
fn recycled_id_survives_sweep_and_drain_stops_even_late_registrations() {
    shuttle::check_random(
        || {
            let host = Arc::new(Host::default());
            orphan(&host);
            host.leftovers.insert(1);
            let backend = Arc::new(Ublk::default());
            let sweep = {
                let host = host.clone();
                thread::spawn(move || sweep_on(&*host, Some(OWN), 0, |_| Ok(false)))
            };
            let drain = {
                let backend = backend.clone();
                thread::spawn(move || backend.stop_reads())
            };
            let info = add_device(
                &*host,
                sys::DevInfo { ublksrv_flags: owner_flags(OWN), ..Default::default() },
            )
            .unwrap();
            // No kernel queue is needed after ADD_DEV. Use the real read-stop latch and detach.
            let shared = Shared::new().unwrap();
            backend.register(&shared);
            let mut device = Device {
                id: info.dev_id,
                shared: shared.clone(),
                served: Arc::default(),
                queue: None,
                stopped: false,
                deleted: false,
                abandoned: false,
                leftovers: host.leftovers.clone(),
            };
            if !shared.stopping.load(Ordering::Acquire) {
                assert_eq!(device.detach_on(&*host, false), Err(Errno::EBUSY));
            }
            drain.join().unwrap();
            assert!(shared.stopping.load(Ordering::Acquire));
            assert!(host.info(info.dev_id).is_ok());
            device.detach_on(&*host, false).unwrap();
            assert_eq!(sweep.join().unwrap(), Ok(1));
            assert!(host.devices.lock().unwrap().is_empty());
            assert!(host.leftovers.is_empty());
        },
        128,
    );
}

#[test]
fn concurrent_sweeps_cache_unsupported_delete_before_any_probe() {
    shuttle::check_random(
        || {
            let host = Arc::new(Host { unsupported: true, ..Host::default() });
            orphan(&host);
            let backend = Arc::new(Ublk::default());
            let other = {
                let host = host.clone();
                let backend = backend.clone();
                thread::spawn(move || backend.sweep_on_kernel(&*host, Some(OWN), 0, |_| Ok(false)))
            };
            assert_eq!(
                backend.sweep_on_kernel(&*host, Some(OWN), 0, |_| Ok(false)),
                Err(Errno::ENOTSUP)
            );
            assert_eq!(other.join().unwrap(), Err(Errno::ENOTSUP));
            assert_eq!(backend.probed.check(&*host), Err(Errno::ENOTSUP));
            assert_eq!(host.devices().unwrap(), [2]);
        },
        32,
    );
}
