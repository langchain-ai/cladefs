// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! A ublk device's lifecycle decided against a [`Scripted`] host's ublk, which says what it was
//! asked, in order, and fails what a test has it fail: what the kernel's ublk can't be made to do
//! on purpose (hotbed review 507). The kernel's side itself is `crates/cladefs/tests/mounted.rs`'s.

use super::*;
use std::collections::{BTreeMap, VecDeque};

/// A host's ublk as a test scripts it.
#[derive(Default)]
struct Scripted {
    /// What it was asked, in order: `"<command> <id>"`.
    asked: Mutex<Vec<String>>,
    /// What each command fails with next, by its name, in turn: then it succeeds.
    failing: Mutex<BTreeMap<&'static str, VecDeque<Errno>>>,
    /// Its devices, by ID, and their info.
    devices: Mutex<BTreeMap<u32, sys::DevInfo>>,
    /// Whether something claims each device's block device.
    claimed: Mutex<BTreeSet<u32>>,
    leftovers: Arc<Leftovers>,
    /// A device's queue's, whose reads stopping or not each `stop` says, as it is asked.
    watching: Mutex<Option<Arc<Shared>>>,
}

impl Scripted {
    /// Has `command` fail with `errnos`, in turn, before it succeeds again.
    fn fail(&self, command: &'static str, errnos: impl IntoIterator<Item = Errno>) {
        self.failing.lock().unwrap().entry(command).or_default().extend(errnos);
    }

    /// What it was asked since it was last asked this.
    fn asked(&self) -> Vec<String> {
        std::mem::take(&mut *self.asked.lock().unwrap())
    }

    /// Notes `command` of `id` asked, and what it answers.
    fn ask(&self, command: &'static str, id: u32) -> Result<(), Errno> {
        let mut asked = format!("{command} {id}");
        if let (Some(shared), "stop") = (&*self.watching.lock().unwrap(), command) {
            asked += match shared.stopping.load(Ordering::SeqCst) {
                true => ", its reads stopped",
                false => ", its reads going",
            };
        }
        self.asked.lock().unwrap().push(asked);
        let next = self.failing.lock().unwrap().get_mut(command).and_then(VecDeque::pop_front);
        next.map_or(Ok(()), Err)
    }

    /// The device `id`'s info, as it holds it.
    fn device(&self, id: u32) -> Result<sys::DevInfo, Errno> {
        self.devices.lock().unwrap().get(&id).copied().ok_or(Errno::ENODEV)
    }

    /// Holds a device `id` whose server's flags are `ublksrv_flags`.
    fn hold(&self, id: u32, ublksrv_flags: u64) {
        let info = sys::DevInfo { dev_id: id, ublksrv_flags, ..Default::default() };
        self.devices.lock().unwrap().insert(id, info);
    }
}

impl Kernel for Scripted {
    fn leftovers(&self) -> &Arc<Leftovers> {
        &self.leftovers
    }

    fn exclusive(&self) -> Result<impl Sized + '_, Errno> {
        self.ask("exclusive", 0)
    }

    fn add(&self, info: sys::DevInfo) -> Result<sys::DevInfo, Errno> {
        let id = 7 + self.devices.lock().unwrap().len() as u32;
        self.ask("add", id)?;
        let made = sys::DevInfo { dev_id: id, ..info };
        self.devices.lock().unwrap().insert(id, made);
        Ok(made)
    }

    fn info(&self, id: u32) -> Result<sys::DevInfo, Errno> {
        self.ask("info", id)?;
        self.device(id)
    }

    fn info2(&self, id: u32) -> Result<sys::DevInfo, Errno> {
        self.ask("info2", id)?;
        self.device(id)
    }

    fn set_params(&self, id: u32, _: sys::Params) -> Result<(), Errno> {
        self.ask("set_params", id)
    }

    fn open_char(&self, id: u32) -> Result<File, Errno> {
        self.ask("open_char", id)?;
        File::open("/dev/null").map_err(|err| errno_of(&err))
    }

    fn start(&self, id: u32) -> Result<(), Errno> {
        self.ask("start", id)
    }

    fn stop(&self, id: u32) -> Result<(), Errno> {
        self.ask("stop", id)
    }

    fn delete_async(&self, id: u32) -> Result<(), Errno> {
        self.ask("delete_async", id)?;
        self.devices.lock().unwrap().remove(&id);
        Ok(())
    }

    fn delete_unopened(&self, id: u32) -> Result<(), Errno> {
        self.ask("delete_unopened", id)?;
        self.devices.lock().unwrap().remove(&id);
        Ok(())
    }

    fn claim(&self, id: u32) -> Result<Option<File>, Errno> {
        self.ask("claim", id)?;
        match self.claimed.lock().unwrap().contains(&id) {
            true => Ok(None),
            false => File::open("/dev/null").map(Some).map_err(|err| errno_of(&err)),
        }
    }

    fn devices(&self) -> Result<Vec<u32>, Errno> {
        self.ask("devices", 0)?;
        Ok(self.devices.lock().unwrap().keys().copied().collect())
    }
}

/// A device `id` of `kernel`'s, started: no queue's thread, its reads watched by `kernel`'s stops.
fn started(kernel: &Scripted, id: u32) -> Device {
    let shared = Shared::new().unwrap();
    *kernel.watching.lock().unwrap() = Some(Arc::clone(&shared));
    kernel.hold(id, owner_flags(std::process::id()));
    Device {
        id,
        shared,
        queue: None,
        served: Arc::default(),
        stopped: false,
        deleted: false,
        abandoned: false,
        leftovers: Arc::clone(&kernel.leftovers),
    }
}

/// An image of so many bytes, never read.
struct Image(u64);

impl Source for Image {
    fn size(&self) -> u64 {
        self.0
    }

    fn read(
        self: Arc<Self>,
        _: u64,
        _: u32,
    ) -> std::pin::Pin<Box<dyn Future<Output = Result<ReadData, Errno>> + Send>> {
        unreachable!("a device of the tests reads nothing")
    }
}

/// `f`'s, run where a device starts: on a runtime.
fn on_runtime<R>(f: impl FnOnce() -> R) -> R {
    let runtime = tokio::runtime::Builder::new_current_thread().build().unwrap();
    let _entered = runtime.enter();
    f()
}

/// A device a cladefs daemon added says so, and its process, from its adding on: never taken
/// for a daemon gone's while that daemon is alive, nor another server's device taken for one.
#[test]
fn only_devices_of_daemons_gone_are_orphans() {
    let alive_pids = [1, 4242, u32::MAX];
    let alive = |pid: u32| alive_pids.contains(&pid);
    for pid in [0, 1, 2, 4242, i32::MAX as u32, u32::MAX - 1, u32::MAX] {
        let flags = owner_flags(pid);
        assert_eq!(owner_of(flags), Some(pid), "{pid}'s flags {flags:#x}");
        assert_eq!(orphaned(flags, alive), (!alive(pid)).then_some(pid), "{pid}");
    }
    // Other servers' flags, cladefs's of before among them: never a daemon gone's.
    for flags in [0, 1, u64::MAX, u64::from_le_bytes(*b"CLADEUBL"), u64::from(u32::MAX)] {
        assert_eq!(orphaned(flags, |_| false), None, "{flags:#x}");
    }
    assert_eq!(orphaned((OWNER_TAG + 1) << 32, |_| false), None);
}

/// This process is alive; one never started (0), and pids past the kernel's, are not.
#[test]
fn alive_says_which_processes_are() {
    assert!(alive(std::process::id()));
    assert!(!alive(0));
    assert!(!alive(u32::MAX));
    assert!(!alive(i32::MAX as u32));
}

/// A kernel that doesn't take `DEL_DEV_ASYNC` (6.9 and 6.10 answer `ENOTSUPP`, 524) mounts
/// nothing, `ENOTSUP`, as a probe finds before any mount is published: the probe's device, never
/// started, deleted with `DEL_DEV`, which waits for no opener, as it never had one, or left to the
/// sweeps. A kernel that takes it is probed once; a probe failing otherwise is tried again. No
/// deletion waits, nor is left to a thread (#3202, review 516 #3304, #3305).
#[test]
fn a_kernel_without_unwaited_deletes_mounts_nothing() {
    let enotsupp = Errno::from_raw(sys::ENOTSUPP);
    for errno in [enotsupp, Errno::ENOTSUP, Errno::EINVAL] {
        assert!(unsupported(errno), "{errno}");
    }
    for errno in [Errno::ENODEV, Errno::EINTR, Errno::EPERM, Errno::EBUSY, Errno::EMFILE] {
        assert!(!unsupported(errno), "{errno}");
    }

    for refusal in [enotsupp, Errno::ENOTSUP, Errno::EINVAL] {
        let (kernel, probed) = (Scripted::default(), Probed::default());
        kernel.fail("delete_async", [refusal]);
        assert_eq!(probed.check(&kernel), Err(Errno::ENOTSUP), "{refusal}");
        let probing = ["exclusive 0", "add 7", "delete_async 7", "delete_unopened 7"];
        assert_eq!(kernel.asked(), probing, "{refusal}");
        assert_eq!(kernel.device(7).err(), Some(Errno::ENODEV), "the probe's device left");
        assert_eq!(kernel.leftovers.ids(), BTreeSet::new());
        assert_eq!(probed.check(&kernel), Err(Errno::ENOTSUP), "{refusal}");
        assert_eq!(kernel.asked(), Vec::<String>::new(), "probed again");
    }

    let (kernel, probed) = (Scripted::default(), Probed::default());
    kernel.fail("delete_async", [enotsupp]);
    kernel.fail("delete_unopened", [Errno::EMFILE]);
    assert_eq!(probed.check(&kernel), Err(Errno::ENOTSUP));
    assert_eq!(kernel.leftovers.ids(), BTreeSet::from([7]), "the probe's device not left");

    let (kernel, probed) = (Scripted::default(), Probed::default());
    kernel.fail("add", [Errno::EMFILE]);
    assert_eq!(probed.check(&kernel), Err(Errno::EMFILE));
    assert_eq!(kernel.asked(), ["exclusive 0", "add 7"]);
    for _ in 0..2 {
        assert_eq!(probed.check(&kernel), Ok(()));
    }
    assert_eq!(kernel.asked(), ["exclusive 0", "add 7", "delete_async 7"]);

    kernel.fail("delete_async", [enotsupp]);
    assert_eq!(delete(&kernel, 7), Err(Errno::ENOTSUP));
    assert_eq!(kernel.asked(), ["delete_async 7"]);
}

/// A detach stops a device's reads before anything else: forced, it asks nothing of its block
/// device, which an open may wait on (#3205); unforced, its claim comes first, and something
/// claiming it refuses the detach (`EBUSY`) with nothing done.
#[test]
fn a_forced_detach_stops_reads_and_asks_nothing() {
    let kernel = Scripted::default();
    let mut device = started(&kernel, 7);
    assert_eq!(device.detach_on(&kernel, true), Ok(()));
    assert_eq!(kernel.asked(), ["stop 7, its reads stopped", "delete_async 7"]);

    let mut device = started(&kernel, 8);
    kernel.claimed.lock().unwrap().insert(8);
    assert_eq!(device.detach_on(&kernel, false), Err(Errno::EBUSY));
    assert_eq!(kernel.asked(), ["claim 8"]);
    assert_eq!(mounted::Device::failed(&device), None, "a refused detach takes nothing away");

    kernel.claimed.lock().unwrap().remove(&8);
    assert_eq!(device.detach_on(&kernel, false), Ok(()));
    assert_eq!(kernel.asked(), ["claim 8", "stop 8, its reads stopped", "delete_async 8"]);
}

/// A detach that fails once it began taking a device away (its reads stopped, its disk gone)
/// leaves the device failed, never serving again, and is tried again from where it failed,
/// asking nothing of the block device (#3203).
#[test]
fn a_device_partly_detached_serves_no_more() {
    let kernel = Scripted::default();
    let mut device = started(&kernel, 7);
    assert_eq!(mounted::Device::failed(&device), None);
    kernel.fail("stop", [Errno::EMFILE]);
    assert_eq!(device.detach_on(&kernel, false), Err(Errno::EMFILE));
    assert_eq!(kernel.asked(), ["claim 7", "stop 7, its reads stopped"]);
    assert_eq!(mounted::Device::failed(&device), Some(Errno::ENODEV));

    kernel.claimed.lock().unwrap().insert(7);
    kernel.fail("delete_async", [Errno::EMFILE]);
    assert_eq!(device.detach_on(&kernel, false), Err(Errno::EMFILE));
    assert_eq!(kernel.asked(), ["stop 7, its reads stopped", "delete_async 7"]);
    assert_eq!(mounted::Device::failed(&device), Some(Errno::ENODEV));

    assert_eq!(device.detach_on(&kernel, false), Ok(()));
    assert_eq!(kernel.asked(), ["delete_async 7"]);

    // A queue's failure says its own errno.
    let mut device = started(&kernel, 8);
    device.shared.failed.store(libc::EIO, Ordering::SeqCst);
    assert_eq!(mounted::Device::failed(&device), Some(Errno::EIO));
    // Its drop asks the host's ublk nothing.
    device.abandoned = true;
}

/// A device added whose start fails, its deleting failing too, is given up to the sweeps, which
/// delete it though its process, this one, is alive; a device left another's since is let be
/// (#3207). Images no disk holds are refused before anything is added (#3211).
#[test]
fn a_start_undone_undeleted_leaves_its_device_to_the_sweeps() {
    let kernel = Scripted::default();
    let own = std::process::id();
    let starting = Starting::default();
    for size in [mounted::MAX_SIZE + SECTOR, 0, SECTOR + 1] {
        let refused = on_runtime(|| Device::start_on(&kernel, Arc::new(Image(size)), &starting));
        assert_eq!(refused.err(), Some(Errno::EINVAL), "{size}");
        assert_eq!(kernel.asked(), Vec::<String>::new(), "{size}");
    }

    kernel.fail("set_params", [Errno::EMFILE]);
    kernel.fail("delete_async", [Errno::EMFILE]);
    let source = Arc::new(Image(mounted::MAX_SIZE));
    let failed = on_runtime(|| Device::start_on(&kernel, source, &starting));
    assert_eq!(failed.err(), Some(Errno::EMFILE));
    assert_eq!(kernel.asked(), ["exclusive 0", "add 7", "set_params 7", "delete_async 7"]);
    assert_eq!(kernel.leftovers.ids(), BTreeSet::from([7]));

    // Left, then deleted as it was, its ID another daemon's now: let be.
    kernel.leftovers.insert(9);
    kernel.hold(9, owner_flags(own + 1));
    assert_eq!(sweep_on(&kernel, own, |_| true), Ok(1));
    assert_eq!(
        kernel.asked(),
        ["exclusive 0", "info2 7", "stop 7", "delete_async 7", "info2 9", "devices 0", "info2 9"]
    );
    assert_eq!(kernel.leftovers.ids(), BTreeSet::new());
    assert_eq!(kernel.device(7).err(), Some(Errno::ENODEV), "its device deleted");
    assert!(kernel.device(9).is_ok(), "another daemon's device deleted");
}

/// The sweep asks each device's info with its character device's path, as an unprivileged
/// device's, any server's, must be (#3214): it finds those not cladefs's and lets them be; a
/// kernel that doesn't take that query (before 6.5), or a path not there, is asked without.
#[test]
fn the_sweep_asks_with_the_character_devices_path() {
    let kernel = Scripted::default();
    kernel.hold(3, 0);
    assert_eq!(sweep_on(&kernel, std::process::id(), |_| false), Ok(0));
    assert_eq!(kernel.asked(), ["exclusive 0", "devices 0", "info2 3"]);

    for errno in [Errno::from_raw(sys::ENOTSUPP), Errno::ENOTSUP, Errno::EINVAL, Errno::ENOENT] {
        kernel.fail("info2", [errno]);
        assert!(inspect(&kernel, 3).is_ok(), "{errno}");
        assert_eq!(kernel.asked(), ["info2 3", "info 3"], "{errno}");
    }
    kernel.fail("info2", [Errno::EPERM]);
    assert_eq!(inspect(&kernel, 3).err(), Some(Errno::EPERM));
    assert_eq!(kernel.asked(), ["info2 3"]);

    // A daemon gone's, found so: deleted.
    kernel.hold(4, owner_flags(4242));
    assert_eq!(sweep_on(&kernel, std::process::id(), |_| false), Ok(1));
    assert_eq!(
        kernel.asked(),
        ["exclusive 0", "devices 0", "info2 3", "info2 4", "stop 4", "delete_async 4"]
    );
}

/// What a tag's command completing says: a request; its fetch taken back as its queue stops; and
/// anything else, the kernel's refusal of a commit among them, a failure of its queue (#3210).
#[test]
fn a_command_refused_fails_its_queue() {
    for stopping in [false, true] {
        assert_eq!(completion(sys::IO_RES_OK, stopping), Completion::Request);
        for (result, errno) in [
            (-libc::EINVAL, Errno::EINVAL),
            (-libc::EBUSY, Errno::EBUSY),
            (-libc::EIO, Errno::EIO),
            (1, Errno::EPROTO),
            (i32::MAX, Errno::EPROTO),
            (i32::MIN, Errno::from_raw(i32::MAX)),
        ] {
            assert_eq!(completion(result, stopping), Completion::Failed(errno), "{result}");
        }
    }
    assert_eq!(completion(sys::IO_RES_ABORT, true), Completion::Gone);
    assert_eq!(completion(sys::IO_RES_ABORT, false), Completion::Failed(Errno::ENODEV));
}
