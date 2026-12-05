// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! A ublk device's lifecycle decided against a [`Scripted`] host's ublk, which says what it was
//! asked, in order, and fails what a test has it fail: what the kernel's ublk can't be made to do
//! on purpose (hotbed review 507). The kernel's side itself is `crates/cladefs/tests/mounted.rs`'s.

use super::*;
use std::collections::{BTreeMap, VecDeque};

/// A host's ublk as a test scripts it.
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
    /// Optional scripted kernel `(major, minor)` release (defaults to 6.11+).
    release: Mutex<Option<(u32, u32)>>,
    /// Optional `ublks_max` slot cap; `add` fails with `EACCES` when `devices.len() >= cap`.
    max_devices: Mutex<Option<usize>>,
    /// Optional flag mask cleared from `DevInfo::flags` when `add` creates a device.
    drop_add_flags: Mutex<u64>,
    /// Snapshot of `leftovers` observed when `set_params` is called.
    leftovers_at_set_params: Mutex<Option<BTreeSet<u32>>>,
}

impl Default for Scripted {
    fn default() -> Self {
        Self {
            asked: Mutex::default(),
            failing: Mutex::default(),
            devices: Mutex::default(),
            claimed: Mutex::default(),
            leftovers: Arc::default(),
            watching: Mutex::default(),
            release: Mutex::new(Some(MIN_ASYNC_DELETE_KERNEL)),
            max_devices: Mutex::default(),
            drop_add_flags: Mutex::default(),
            leftovers_at_set_params: Mutex::default(),
        }
    }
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

    /// Holds a device `id` with explicit kernel `state` (`DEV_STATE_DEAD` / `DEV_STATE_LIVE`).
    fn hold_with_state(&self, id: u32, ublksrv_flags: u64, state: u16) {
        let info = sys::DevInfo { dev_id: id, ublksrv_flags, state, ..Default::default() };
        self.devices.lock().unwrap().insert(id, info);
    }
}

impl Kernel for Scripted {
    fn leftovers(&self) -> &Arc<Leftovers> {
        &self.leftovers
    }

    fn owner(&self) -> u32 {
        std::process::id()
    }

    fn exclusive(&self) -> Result<impl Sized + '_, Errno> {
        self.ask("exclusive", 0)
    }

    fn add(&self, info: sys::DevInfo) -> Result<sys::DevInfo, Errno> {
        let (id, full) = {
            let devices = self.devices.lock().unwrap();
            let id = 7 + devices.len() as u32;
            let full = self.max_devices.lock().unwrap().is_some_and(|cap| devices.len() >= cap);
            (id, full)
        };
        self.ask("add", id)?;
        if full {
            return Err(Errno::EACCES);
        }
        let drop_flags = *self.drop_add_flags.lock().unwrap();
        let made = sys::DevInfo { dev_id: id, flags: info.flags & !drop_flags, ..info };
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
        *self.leftovers_at_set_params.lock().unwrap() = Some(self.leftovers.ids());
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

    fn release(&self) -> Option<(u32, u32)> {
        *self.release.lock().unwrap()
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
    let alive_ids = [1, 4242, u32::MAX];
    let is_alive = |owner: Owner| {
        let id = match owner {
            Owner::Token(t) | Owner::LegacyPid(t) => t,
        };
        Ok(alive_ids.contains(&id))
    };
    for id in [0, 1, 2, 4242, i32::MAX as u32, u32::MAX - 1, u32::MAX] {
        let flags = owner_flags(id);
        assert_eq!(owner_of(flags), Some(Owner::Token(id)), "{id}'s flags {flags:#x}");
        let dead_info =
            sys::DevInfo { ublksrv_flags: flags, state: sys::DEV_STATE_DEAD, ..Default::default() };
        assert_eq!(
            orphaned(&dead_info, None, 0, is_alive),
            Ok((!alive_ids.contains(&id)).then_some(Owner::Token(id))),
            "{id}"
        );
        let live_info =
            sys::DevInfo { ublksrv_flags: flags, state: sys::DEV_STATE_LIVE, ..Default::default() };
        assert_eq!(orphaned(&live_info, None, 0, |_| Ok(false)), Ok(None), "live device {id}");

        let legacy = legacy_owner_flags(id);
        assert_eq!(owner_of(legacy), Some(Owner::LegacyPid(id)), "legacy {id}'s flags {legacy:#x}");
        let legacy_dead = sys::DevInfo {
            ublksrv_flags: legacy,
            state: sys::DEV_STATE_DEAD,
            ..Default::default()
        };
        assert_eq!(
            orphaned(&legacy_dead, None, 0, is_alive),
            Ok((!alive_ids.contains(&id)).then_some(Owner::LegacyPid(id))),
            "legacy {id}"
        );
    }
    // Other servers' flags, cladefs's of before among them: never a daemon gone's.
    for flags in [0, 1, u64::MAX, u64::from_le_bytes(*b"CLADEUBL"), u64::from(u32::MAX)] {
        let info = sys::DevInfo { ublksrv_flags: flags, ..Default::default() };
        assert_eq!(orphaned(&info, None, 0, |_| Ok(false)), Ok(None), "{flags:#x}");
    }
    let unknown = sys::DevInfo { ublksrv_flags: (OWNER_TAG + 1) << 32, ..Default::default() };
    assert_eq!(orphaned(&unknown, None, 0, |_| Ok(false)), Ok(None));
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
/// nothing, `ENOTSUP`, without ever issuing a waiting `DEL_DEV` (board 15973): pre-6.11 releases
/// are rejected via `uname` before adding any probe device, and an unexpected `DEL_DEV_ASYNC`
/// refusal on a >= 6.11 or unknown kernel leaves the probe device in `leftovers` and caches
/// `ENOTSUP` without blocking. A kernel that takes `DEL_DEV_ASYNC` is probed once; a probe
/// failing otherwise is tried again.
#[test]
fn a_kernel_without_unwaited_deletes_mounts_nothing() {
    let enotsupp = Errno::from_raw(sys::ENOTSUPP);
    for errno in [enotsupp, Errno::ENOTSUP, Errno::EINVAL] {
        assert!(unsupported(errno), "{errno}");
    }
    for errno in [Errno::ENODEV, Errno::EINTR, Errno::EPERM, Errno::EBUSY, Errno::EMFILE] {
        assert!(!unsupported(errno), "{errno}");
    }

    // Kernel release parser handles standard, rc, distro-suffixed, and invalid strings.
    assert_eq!(parse_kernel_release("6.9.0"), Some((6, 9)));
    assert_eq!(parse_kernel_release("6.10-rc3"), Some((6, 10)));
    assert_eq!(parse_kernel_release("6.11.0-14-generic"), Some((6, 11)));
    assert_eq!(parse_kernel_release("6.18.2-cladefs"), Some((6, 18)));
    assert_eq!(parse_kernel_release("7.0"), Some((7, 0)));
    assert_eq!(parse_kernel_release("6.x"), None);
    assert_eq!(parse_kernel_release("not-a-release"), None);
    assert_eq!(parse_kernel_release(""), None);

    // Pre-6.11 or unknown kernel releases fail immediately without calling ADD_DEV or waiting
    // DEL_DEV (board 15973, review 547 #3539).
    for old in [None, Some((5, 15)), Some((6, 8)), Some((6, 9)), Some((6, 10))] {
        let (kernel, probed) = (Scripted::default(), Probed::default());
        *kernel.release.lock().unwrap() = old;
        assert_eq!(probed.check(&kernel), Err(Errno::ENOTSUP), "{old:?}");
        assert_eq!(
            kernel.asked(),
            Vec::<String>::new(),
            "pre-6.11/unknown must not add/delete a probe"
        );
        assert_eq!(kernel.leftovers.ids(), BTreeSet::new());
        assert_eq!(probed.check(&kernel), Err(Errno::ENOTSUP), "{old:?}");
        assert_eq!(kernel.asked(), Vec::<String>::new());
    }

    // Even on a downstream >= 6.11 kernel lacking `DEL_DEV_ASYNC`, a `delete_async` refusal
    // never issues a waiting `DEL_DEV` and does not record an un-deletable leftover; it caches
    // `ENOTSUP`.
    for refusal in [enotsupp, Errno::ENOTSUP, Errno::EINVAL] {
        let (kernel, probed) = (Scripted::default(), Probed::default());
        *kernel.release.lock().unwrap() = Some((6, 11));
        kernel.fail("delete_async", [refusal]);
        assert_eq!(probed.check(&kernel), Err(Errno::ENOTSUP), "{refusal}");
        let probing = ["exclusive 0", "add 7", "delete_async 7"];
        assert_eq!(kernel.asked(), probing, "{refusal}");
        assert_eq!(kernel.leftovers.ids(), BTreeSet::new(), "no un-deletable leftover recorded");
        assert_eq!(probed.check(&kernel), Err(Errno::ENOTSUP), "{refusal}");
        assert_eq!(kernel.asked(), Vec::<String>::new(), "probed again");
    }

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
    assert_eq!(sweep_on(&kernel, Some(own), own, |_| Ok(true)), Ok(1));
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
    assert_eq!(
        sweep_on(&kernel, Some(std::process::id()), std::process::id(), |_| Ok(false)),
        Ok(0)
    );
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
    assert_eq!(
        sweep_on(&kernel, Some(std::process::id()), std::process::id(), |_| Ok(false)),
        Ok(1)
    );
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

/// A full ublk host (`ublks_max` slots occupied by dead daemons' orphans) reclaims orphans via
/// `DEL_DEV_ASYNC` before probing allocates a device slot (board 15971).
#[test]
fn a_full_ublk_host_reclaims_orphans_before_probing() {
    let kernel = Scripted::default();
    *kernel.release.lock().unwrap() = Some((6, 11));
    *kernel.max_devices.lock().unwrap() = Some(1);
    let own = std::process::id();
    let dead = own.wrapping_add(1).max(2);
    kernel.hold(0, owner_flags(dead));

    let ublk = Ublk::default();
    // Before sweeping, the full host refuses ADD_DEV with EACCES.
    assert_eq!(ublk.probed.check(&kernel), Err(Errno::EACCES));
    assert_eq!(kernel.asked(), ["exclusive 0", "add 8"]);

    // Sweeping issues no ADD_DEV, reclaims the orphan slot, and unblocks probing.
    assert_eq!(
        ublk.sweep_on_kernel(&kernel, Some(own), own, |owner| Ok(owner == Owner::Token(own))),
        Ok(1)
    );
    assert_eq!(kernel.asked(), ["exclusive 0", "devices 0", "info2 0", "stop 0", "delete_async 0"]);
    assert_eq!(kernel.device(0).err(), Some(Errno::ENODEV));

    assert_eq!(ublk.probed.check(&kernel), Ok(()));
    assert_eq!(kernel.asked(), ["exclusive 0", "add 7", "delete_async 7"]);

    // Pre-6.11 or unknown kernels are rejected on sweep too without inspecting or deleting devices.
    for old in [None, Some((6, 9))] {
        let old_kernel = Scripted::default();
        *old_kernel.release.lock().unwrap() = old;
        old_kernel.hold(0, owner_flags(dead));
        let old_ublk = Ublk::default();
        assert_eq!(
            old_ublk.sweep_on_kernel(&old_kernel, Some(own), own, |owner| {
                Ok(owner == Owner::Token(own))
            }),
            Err(Errno::ENOTSUP)
        );
        assert_eq!(old_kernel.asked(), Vec::<String>::new());
    }

    // On a downstream >= 6.11 kernel lacking `DEL_DEV_ASYNC`, restarting with an existing orphan
    // observes `ENOTSUP` during sweep and caches it so `probed.check` never leaks another probe
    // device (review 547 #3539).
    for refusal in [Errno::from_raw(sys::ENOTSUPP), Errno::ENOTSUP, Errno::EINVAL] {
        let kernel = Scripted::default();
        kernel.hold(0, owner_flags(dead));
        kernel.fail("delete_async", [refusal]);
        let ublk = Ublk::default();
        assert_eq!(
            ublk.sweep_on_kernel(&kernel, Some(own), own, |owner| Ok(owner == Owner::Token(own))),
            Err(Errno::ENOTSUP)
        );
        assert_eq!(
            kernel.asked(),
            ["exclusive 0", "devices 0", "info2 0", "stop 0", "delete_async 0"]
        );
        assert_eq!(ublk.probed.check(&kernel), Err(Errno::ENOTSUP));
        assert_eq!(kernel.asked(), Vec::<String>::new(), "must not allocate another probe");
    }

    // Even when an earlier device fails inspection (e.g. EACCES) before an orphan's
    // `delete_async` returns ENOTSUPP/EINVAL, `sweep_on_kernel` still caches `ENOTSUP` so
    // `probed.check` never leaks another probe on restart (review 549 #3545).
    for refusal in [Errno::from_raw(sys::ENOTSUPP), Errno::EINVAL] {
        let kernel = Scripted::default();
        kernel.hold(0, 0);
        kernel.hold(1, owner_flags(dead));
        kernel.fail("info2", [Errno::EACCES]);
        kernel.fail("delete_async", [refusal]);
        let ublk = Ublk::default();
        assert_eq!(
            ublk.sweep_on_kernel(&kernel, Some(own), own, |owner| Ok(owner == Owner::Token(own))),
            Err(Errno::EACCES)
        );
        assert_eq!(
            kernel.asked(),
            ["exclusive 0", "devices 0", "info2 0", "info2 1", "stop 1", "delete_async 1"]
        );
        assert_eq!(ublk.probed.check(&kernel), Err(Errno::ENOTSUP));
        assert_eq!(kernel.asked(), Vec::<String>::new(), "earlier EACCES must not hide ENOTSUP");
    }
}

/// A queue whose start finishes after drain's `stop_reads` pass stops its reads immediately on
/// registration so a queued unmount cannot block behind it (board 15972, board 16011).
#[test]
fn a_queue_registered_after_stop_reads_stops_immediately() {
    let ublk = Ublk::default();
    let before = Shared::new().unwrap();
    let after = Shared::new().unwrap();

    ublk.register(&before);
    assert!(!before.stopping.load(Ordering::Acquire));

    mounted::Backend::stop_reads(&ublk);
    assert!(before.stopping.load(Ordering::Acquire));

    ublk.register(&after);
    assert!(after.stopping.load(Ordering::Acquire));
}

/// Board 16008: when the kernel reallocates a device ID that was previously recorded in
/// `Leftovers`, `Device::start_on` and `probe` clear that ID from `Leftovers` before releasing
/// `exclusive`, so a subsequent `sweep_on` cannot mistake the daemon's own live device for the
/// old leftover and delete it.
#[test]
fn reusing_a_leftover_device_id_is_not_deleted_by_sweep() {
    let kernel = Scripted::default();
    let own = std::process::id();
    let starting = Starting::default();

    // Seed leftover ID 7 (the ID `Scripted::add` will reallocate next) and let `start_on` reach
    // `set_params`, which records `leftovers` right after `add` released `exclusive`.
    kernel.leftovers.insert(7);
    kernel.fail("set_params", [Errno::EIO]);
    let source = Arc::new(Image(4096));
    let res = on_runtime(|| Device::start_on(&kernel, source, &starting));
    assert_eq!(res.err(), Some(Errno::EIO));
    assert_eq!(
        *kernel.leftovers_at_set_params.lock().unwrap(),
        Some(BTreeSet::new()),
        "start_on must clear reused ID from leftovers inside exclusive"
    );
    assert_eq!(kernel.leftovers.ids(), BTreeSet::new());

    // Simulate the live device 7 staying attached after `add` cleared it from `leftovers`, and
    // verify `sweep_on` does not touch it.
    kernel.hold(7, owner_flags(own));
    assert_eq!(sweep_on(&kernel, Some(own), own, |_| Ok(true)), Ok(0));
    assert!(kernel.device(7).is_ok(), "live device reusing ID 7 must not be deleted by sweep");

    // `probe` must also clear a reused leftover ID on `add`.
    let kernel = Scripted::default();
    kernel.leftovers.insert(7);
    assert_eq!(probe(&kernel), Ok(()));
    assert_eq!(kernel.leftovers.ids(), BTreeSet::new());
}

/// Board 16009: if the kernel reports `ENODEV`/`ENOENT` during `detach_on` (because the device was
/// already deleted externally or asynchronously), `detach_on` joins the queue thread, marks the
/// device stopped/deleted, and returns `Ok(())` rather than permanently wedging the version slot.
#[test]
fn detaching_an_already_gone_device_succeeds_and_joins_queue() {
    // Case 1: `stop` returns `ENODEV` — queue thread is joined and `delete_async` is skipped.
    let kernel = Scripted::default();
    let mut device = started(&kernel, 7);
    let shared_for_thread = Arc::clone(&device.shared);
    let joined = Arc::new(AtomicBool::new(false));
    let joined_flag = Arc::clone(&joined);
    device.queue = Some(std::thread::spawn(move || {
        while !shared_for_thread.leaving.load(Ordering::Acquire) {
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        joined_flag.store(true, Ordering::Release);
    }));
    kernel.fail("stop", [Errno::ENODEV]);
    assert_eq!(device.detach_on(&kernel, true), Ok(()));
    assert!(joined.load(Ordering::Acquire), "queue thread must be joined when stop returns ENODEV");
    assert!(device.stopped && device.deleted);
    assert_eq!(kernel.asked(), ["stop 7, its reads stopped"]);

    // Case 2: `stop` succeeds and `delete_async` returns `ENODEV`.
    let kernel = Scripted::default();
    let mut device = started(&kernel, 8);
    kernel.fail("delete_async", [Errno::ENODEV]);
    assert_eq!(device.detach_on(&kernel, true), Ok(()));
    assert!(device.stopped && device.deleted);
    assert_eq!(kernel.asked(), ["stop 8, its reads stopped", "delete_async 8"]);

    // Case 3: `start_on` rollback seeing `ENODEV` from `delete_async` must not pollute `leftovers`.
    let kernel = Scripted::default();
    let starting = Starting::default();
    kernel.fail("set_params", [Errno::EIO]);
    kernel.fail("delete_async", [Errno::ENODEV]);
    let failed = on_runtime(|| Device::start_on(&kernel, Arc::new(Image(4096)), &starting));
    assert_eq!(failed.err(), Some(Errno::EIO));
    assert_eq!(kernel.leftovers.ids(), BTreeSet::new());
}

/// Board 16010: `Shared::stop_reads` drains buffered `ReadData` immediately and `Shared::finish_read`
/// drops late-completing `ReadData` without pushing, releasing `InFlight` memory reservations so a
/// failed or stopped device cannot leak daemon budget.
#[test]
fn stop_reads_drains_buffered_and_late_read_data_releasing_in_flight_budget() {
    let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(2).build().unwrap();
    let budget = Arc::new(crate::memory::InFlight::made(
        crate::memory::DefaultBudget::Fixed(64 << 10),
        None,
    ));
    let shared = Shared::new().unwrap();

    // Buffered ReadData before stop_reads is drained and its reservation released immediately.
    let data = runtime.block_on(ReadData::reserved(Arc::clone(&budget), vec![0u8; 4096]));
    assert_eq!(budget.held(), 4096);
    shared.finish_read(0, 1, Ok(data));
    assert_eq!(shared.done.lock().unwrap().len(), 1);
    assert_eq!(budget.held(), 4096);

    shared.stop_reads();
    assert!(shared.done.lock().unwrap().is_empty());
    assert_eq!(budget.held(), 0, "stop_reads must release buffered ReadData budget immediately");

    // Late ReadData completing after stop_reads is dropped immediately without entering `done`.
    let late = runtime.block_on(ReadData::reserved(Arc::clone(&budget), vec![0u8; 8192]));
    assert_eq!(budget.held(), 8192);
    shared.finish_read(1, 2, Ok(late));
    assert!(shared.done.lock().unwrap().is_empty());
    assert_eq!(
        budget.held(),
        0,
        "late finish_read after stop_reads must drop ReadData immediately"
    );
}

/// Board 16010: a panicking `Source::read` task still completes its tag with `EIO` instead of
/// leaving the kernel block request hung forever, a short read maps to `EIO`, and concurrent reads
/// racing with `stop_reads` release 100% of their `InFlight` budget.
#[test]
fn spawn_read_handles_panic_short_read_and_concurrent_stop_without_budget_leak() {
    struct PanickingSource;
    impl Source for PanickingSource {
        fn size(&self) -> u64 {
            4096
        }
        fn read(
            self: Arc<Self>,
            _: u64,
            _: u32,
        ) -> std::pin::Pin<Box<dyn Future<Output = Result<ReadData, Errno>> + Send>> {
            Box::pin(async move {
                panic!("simulated panic in mounted disk read");
            })
        }
    }

    struct ReservedSource {
        budget: Arc<crate::memory::InFlight>,
        reply_len: usize,
    }
    impl Source for ReservedSource {
        fn size(&self) -> u64 {
            64 << 10
        }
        fn read(
            self: Arc<Self>,
            _: u64,
            _: u32,
        ) -> std::pin::Pin<Box<dyn Future<Output = Result<ReadData, Errno>> + Send>> {
            let budget = Arc::clone(&self.budget);
            let len = self.reply_len;
            Box::pin(async move {
                tokio::task::yield_now().await;
                Ok(ReadData::reserved(budget, vec![0xab; len]).await)
            })
        }
    }

    let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(4).build().unwrap();
    let handle = runtime.handle();

    // 1. Panicking read completes tag with EIO via CompleteOnDrop.
    let shared = Shared::new().unwrap();
    let _abort = spawn_read(handle, Arc::new(PanickingSource), Arc::clone(&shared), 5, 99, 0, 4096);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    let result = loop {
        if let Some(entry) = shared.done.lock().unwrap().pop() {
            break entry;
        }
        assert!(std::time::Instant::now() < deadline, "panicking read hung tag");
        std::thread::sleep(std::time::Duration::from_millis(1));
    };
    assert_eq!((result.0, result.1, result.2.unwrap_err()), (5, 99, Errno::EIO));

    // 2. Short read maps to EIO and releases its reservation.
    let budget = Arc::new(crate::memory::InFlight::made(
        crate::memory::DefaultBudget::Fixed(64 << 10),
        None,
    ));
    let shared = Shared::new().unwrap();
    let short = Arc::new(ReservedSource { budget: Arc::clone(&budget), reply_len: 512 });
    let _abort = spawn_read(handle, short, Arc::clone(&shared), 2, 7, 0, 4096);
    let result = loop {
        if let Some(entry) = shared.done.lock().unwrap().pop() {
            break entry;
        }
        assert!(std::time::Instant::now() < deadline, "short read timed out");
        std::thread::sleep(std::time::Duration::from_millis(1));
    };
    assert_eq!((result.0, result.1, result.2.unwrap_err()), (2, 7, Errno::EIO));
    assert_eq!(budget.held(), 0);

    // 3. Concurrent reads racing with `stop_reads` leak zero bytes of budget.
    for round in 0..16u64 {
        let shared = Shared::new().unwrap();
        let src: Arc<dyn Source> =
            Arc::new(ReservedSource { budget: Arc::clone(&budget), reply_len: 4096 });
        let mut aborts = Vec::new();
        for tag in 0..32u16 {
            aborts.push(spawn_read(
                handle,
                Arc::clone(&src),
                Arc::clone(&shared),
                tag,
                round * 100 + u64::from(tag),
                0,
                4096,
            ));
        }
        if round % 2 == 0 {
            std::thread::yield_now();
        }
        shared.stop_reads();
        for abort in aborts {
            abort.abort();
        }
        // Wait for all spawned tasks to finish unwinding/dropping their guards.
        let settle = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while budget.held() != 0 {
            assert!(
                std::time::Instant::now() < settle,
                "round {round}: leaked {} bytes in InFlight budget",
                budget.held()
            );
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        assert!(shared.done.lock().unwrap().is_empty());
    }
}

/// Adding a device on a kernel without `F_USER_COPY` (flag dropped by kernel) fails with `ENOTSUP`
/// and deletes the device cleanly; `io_buf` offsets for all tags are disjoint and non-negative.
#[test]
fn user_copy_unsupported_cleans_up_and_io_buf_offsets_are_valid() {
    let kernel = Scripted::default();
    *kernel.drop_add_flags.lock().unwrap() = sys::F_USER_COPY;
    let starting = Starting::default();
    let res = on_runtime(|| Device::start_on(&kernel, Arc::new(Image(4096)), &starting));
    assert_eq!(res.err(), Some(Errno::ENOTSUP));
    assert_eq!(kernel.asked(), ["exclusive 0", "add 7", "delete_async 7"]);
    assert_eq!(kernel.leftovers.ids(), BTreeSet::new());

    let stride = 1u64 << sys::IO_BUF_BITS;
    let mut prev = None;
    for tag in 0..DEPTH {
        let off = sys::io_buf(0, tag);
        assert!(off < i64::MAX as u64, "offset for tag {tag} overflows off_t");
        if let Some(p) = prev {
            assert_eq!(off - p, stride);
        }
        prev = Some(off);
    }
}

/// Board 15966 / review 558 #3591: owner liveness is proven by an `F_OFD_SETLK` byte-range lock
/// directly on the control device inode (independent of network/PID namespaces and independent of
/// BSD `flock(2)`), so dropping the previous daemon's claim (even while the same PID stays alive)
/// immediately allows the sweeper to delete its dead device, while live devices and live owner
/// claims are preserved and transient probe errors fail the sweep cleanly.
#[test]
fn owner_claim_detects_dead_daemon_despite_pid_reuse() {
    // Verify `F_OFD_SETLK` + `F_OFD_GETLK` works on a real Linux character device (`/dev/null`),
    // matching `/dev/ublk-control`'s character device inode semantics.
    let dev_null = std::fs::OpenOptions::new().read(true).write(true).open("/dev/null").unwrap();
    let chardev_claim = OwnerClaim::acquire_on(Path::new("/dev/null")).unwrap();
    assert_eq!(token_alive_on(&dev_null, chardev_claim.token), Ok(true));
    let chardev_token = chardev_claim.token;
    drop(chardev_claim);
    assert_eq!(token_alive_on(&dev_null, chardev_token), Ok(false));

    // Also verify OFD owner locks coexist independently with BSD `flock(LOCK_EX)` (`exclusive`)
    // on the same control inode.
    let dir = tempfile::tempdir().unwrap();
    let ctrl_path = dir.path().join("ublk-control");
    let ctrl_file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(&ctrl_path)
        .unwrap();

    let claim_old = OwnerClaim::acquire_on(&ctrl_path).unwrap();
    let old_token = claim_old.token;
    assert_eq!(token_alive_on(&ctrl_file, old_token), Ok(true));

    let claim_new = OwnerClaim::acquire_on(&ctrl_path).unwrap();
    let new_token = claim_new.token;
    assert_ne!(old_token, new_token);
    assert_eq!(token_alive_on(&ctrl_file, new_token), Ok(true));

    // Holding BSD `exclusive(&ctrl_file)` must not conflict with probing or acquiring OFD locks.
    let _excl = exclusive(&ctrl_file).unwrap();
    assert_eq!(token_alive_on(&ctrl_file, old_token), Ok(true));
    assert_eq!(token_alive_on(&ctrl_file, new_token), Ok(true));

    // Drop `claim_old` while the current process (`std::process::id()`) remains alive: this is
    // identical to an old daemon dying and its PID being reused by a live process.
    drop(claim_old);
    assert_eq!(token_alive_on(&ctrl_file, old_token), Ok(false));
    assert_eq!(token_alive_on(&ctrl_file, new_token), Ok(true));

    let kernel = Scripted::default();
    // Device 1: dead daemon's orphan (`DEV_STATE_DEAD`, dropped token).
    kernel.hold_with_state(1, owner_flags(old_token), sys::DEV_STATE_DEAD);
    // Device 2: live daemon mid-creation (`DEV_STATE_DEAD`, live token).
    kernel.hold_with_state(2, owner_flags(new_token), sys::DEV_STATE_DEAD);
    // Device 3: kernel reports `DEV_STATE_LIVE` — must never be swept even with dead token.
    kernel.hold_with_state(3, owner_flags(old_token), sys::DEV_STATE_LIVE);

    // Sweeping from a brand-new daemon (different token, same live PID) deletes ONLY device 1.
    let claim_sweeper = OwnerClaim::acquire_on(&ctrl_path).unwrap();
    assert_eq!(
        sweep_on(&kernel, Some(claim_sweeper.token), std::process::id(), |owner| {
            owner_alive_on(&ctrl_file, owner)
        }),
        Ok(1)
    );
    assert_eq!(kernel.device(1).err(), Some(Errno::ENODEV), "dead daemon orphan must be swept");
    assert!(kernel.device(2).is_ok(), "live daemon's in-progress device must stay");
    assert!(kernel.device(3).is_ok(), "DEV_STATE_LIVE device must stay");

    // Transient error checking owner liveness must fail the sweep rather than deleting or
    // reporting success.
    kernel.hold_with_state(4, owner_flags(old_token), sys::DEV_STATE_DEAD);
    assert_eq!(
        sweep_on(&kernel, Some(claim_sweeper.token), std::process::id(), |_| Err(Errno::EMFILE)),
        Err(Errno::EMFILE)
    );
    assert!(kernel.device(4).is_ok(), "device must not be deleted on transient liveness error");
}

/// Board 15970 / review 558 #3588/#3592: payload-bearing control commands drop their ring and
/// payload immediately when `io_uring_enter` fails before consuming the SQE, enforce a hard cap
/// on `parked + in_flight` permits across concurrent callers, park bounded ownership and reclaim
/// both once the CQE arrives if the SQE was already consumed, reconcile late successful `ADD_DEV`
/// allocations into `Leftovers`, and return immediately if the CQE is already ready.
#[test]
fn payload_control_commands_reclaim_and_bound_rings_on_enter_errors() {
    use std::sync::atomic::AtomicUsize;

    struct FakeRingState {
        sq_pending: usize,
        cqe: Option<i32>,
        enter_err: Option<i32>,
        consume_sq_on_err: bool,
        deliver_cqe_on_err: Option<i32>,
    }

    struct FakeControlRing {
        state: Arc<Mutex<FakeRingState>>,
        drops: Arc<AtomicUsize>,
    }

    impl Drop for FakeControlRing {
        fn drop(&mut self) {
            self.drops.fetch_add(1, Ordering::SeqCst);
        }
    }

    impl control::ControlRing for FakeControlRing {
        fn next_cqe(&mut self) -> Option<i32> {
            self.state.lock().unwrap().cqe.take()
        }

        fn sq_pending(&mut self) -> usize {
            self.state.lock().unwrap().sq_pending
        }

        fn submit_and_wait(&mut self, want: usize) -> std::io::Result<usize> {
            let mut st = self.state.lock().unwrap();
            if want == 0 {
                return Ok(0);
            }
            if let Some(raw) = st.enter_err.take() {
                if st.consume_sq_on_err {
                    st.sq_pending = 0;
                }
                if let Some(cqe) = st.deliver_cqe_on_err.take() {
                    st.cqe = Some(cqe);
                }
                return Err(std::io::Error::from_raw_os_error(raw));
            }
            st.sq_pending = 0;
            Ok(1)
        }
    }

    let abandoned = control::AbandonedRings::default();
    let drops = Arc::new(AtomicUsize::new(0));

    // 0. Concurrent cap (review 558 #3588): even with 0 parked rings, at most `MAX_ABANDONED`
    //    concurrent payload-bearing permits can be held at once so 17 concurrent failures can
    //    never exceed `MAX_ABANDONED`.
    {
        let mut concurrent = Vec::new();
        for _ in 0..control::MAX_ABANDONED {
            concurrent.push(abandoned.acquire_lent().unwrap());
        }
        assert_eq!(abandoned.acquire_lent().err(), Some(Errno::EBUSY));
        drop(concurrent);
    }

    // 1. Unsubmitted `EIO` (`sq_pending == 1`): ring and payload drop immediately, 0 parked.
    for _ in 0..32 {
        let permit = abandoned.acquire_lent().unwrap();
        let ring = FakeControlRing {
            state: Arc::new(Mutex::new(FakeRingState {
                sq_pending: 1,
                cqe: None,
                enter_err: Some(libc::EIO),
                consume_sq_on_err: false,
                deliver_cqe_on_err: None,
            })),
            drops: Arc::clone(&drops),
        };
        let res = control::run_on_ring(
            &abandoned,
            Some(permit),
            ring,
            sys::U_CMD_GET_DEV_INFO2,
            vec![0u8; 64].into_boxed_slice(),
            None,
        );
        assert_eq!(res, Err(Errno::EIO));
    }
    assert_eq!(abandoned.len(), 0, "unsubmitted enter errors must not park rings");
    assert_eq!(drops.load(Ordering::SeqCst), 32, "every unsubmitted ring must drop immediately");

    // 2. `EIO` after kernel already posted CQE: returns CQE answer and drops ring immediately.
    let permit = abandoned.acquire_lent().unwrap();
    let ring = FakeControlRing {
        state: Arc::new(Mutex::new(FakeRingState {
            sq_pending: 1,
            cqe: None,
            enter_err: Some(libc::EIO),
            consume_sq_on_err: true,
            deliver_cqe_on_err: Some(0),
        })),
        drops: Arc::clone(&drops),
    };
    let res = control::run_on_ring(
        &abandoned,
        Some(permit),
        ring,
        sys::U_CMD_GET_DEV_INFO2,
        vec![7u8; 16].into_boxed_slice(),
        None,
    );
    assert_eq!(res, Ok((0, vec![7u8; 16])));
    assert_eq!(abandoned.len(), 0);
    assert_eq!(drops.load(Ordering::SeqCst), 33);

    // 3. `EIO` after SQE consumed with no CQE yet: parked until CQE arrives, then reaped, and a
    //    late successful `ADD_DEV` reconciles its assigned `dev_id` into `Leftovers` (#3592).
    let leftovers = Arc::new(Leftovers::default());
    let mut parked_states = Vec::new();
    for i in 0..control::MAX_ABANDONED {
        let permit = abandoned.acquire_lent().unwrap();
        let state = Arc::new(Mutex::new(FakeRingState {
            sq_pending: 1,
            cqe: None,
            enter_err: Some(libc::EIO),
            consume_sq_on_err: true,
            deliver_cqe_on_err: None,
        }));
        parked_states.push(Arc::clone(&state));
        let ring = FakeControlRing { state, drops: Arc::clone(&drops) };
        let info = sys::DevInfo { dev_id: 40 + i as u32, ..Default::default() };
        let res = control::run_on_ring(
            &abandoned,
            Some(permit),
            ring,
            sys::U_CMD_ADD_DEV,
            info.as_bytes().to_vec().into_boxed_slice(),
            Some(Arc::clone(&leftovers)),
        );
        assert_eq!(res, Err(Errno::EIO));
    }
    assert_eq!(abandoned.len(), control::MAX_ABANDONED);
    assert_eq!(drops.load(Ordering::SeqCst), 33, "parked rings must stay alive until CQE arrives");
    assert!(leftovers.is_empty(), "uncompleted ADD_DEV must not be recorded yet");

    // Bound reached: further payload-bearing commands fail fast with `EBUSY`.
    assert_eq!(abandoned.acquire_lent().err(), Some(Errno::EBUSY));

    // Once the kernel completes parked ADD_DEV #0 with result 0, `acquire_lent` reaps it, frees
    // the slot, and records its assigned `dev_id` (40) into `leftovers` for the next sweep.
    parked_states[0].lock().unwrap().cqe = Some(0);
    let reclaimed_permit = abandoned.acquire_lent().unwrap();
    assert_eq!(abandoned.len(), control::MAX_ABANDONED - 1);
    assert_eq!(drops.load(Ordering::SeqCst), 34);
    assert_eq!(leftovers.ids(), BTreeSet::from([40]));
    drop(reclaimed_permit);

    // Completing remaining parked ADD_DEV commands with errors reclaims every ring without
    // adding failed allocations to `leftovers`.
    for st in &parked_states[1..] {
        st.lock().unwrap().cqe = Some(-libc::ECANCELED);
    }
    assert_eq!(abandoned.reap(), 0);
    assert_eq!(abandoned.len(), 0);
    assert_eq!(leftovers.ids(), BTreeSet::from([40]));
    assert_eq!(drops.load(Ordering::SeqCst), 33 + control::MAX_ABANDONED);
}
