// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! The VM an cladefs test boots: cladefs's Firecracker (vendor/firecracker, with its cladefs
//! feature), as CLADEFS_FIRECRACKER names it, booting cladefs's guest kernel, which this process
//! runs until it exits.
//!
//! The root filesystem is an ext4 image of the root directory, on the first virtio-blk disk, and
//! the guest agent is the guest's init (`guest_init`), which gets its environment and the test's
//! name on the kernel's command line. The guest's console, its serial port, goes to console.txt in
//! the test's directory, and once the VM is done, the guest agent's standard output, framed there,
//! to this process's standard output, and the rest, the agent's standard error and what the kernel
//! says, to its standard error. Firecracker logs to its own file there too.

use crate::loop_device::{LoopDevice, LoopIo};
use anyhow::{Context, ensure};
use std::ffi::{CStr, CString, OsStr};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Whether the VMM, cladefs's Firecracker, which CLADEFS_FIRECRACKER names, is there to boot.
pub fn has_vmm() -> bool {
    std::env::var_os("CLADEFS_FIRECRACKER").is_some()
}

/// cladefs: what a virtio-blk disk does with the guest's flushes, Firecracker's `cache_type`
/// (TASK-91.8).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiskCache {
    /// Each flush a host fsync of the image: durable.
    Writeback,
    /// Flushes dropped: the sandbox team's runtime, which a host crash loses writes of.
    Unsafe,
}

impl DiskCache {
    /// Its name in Firecracker's configuration.
    fn name(self) -> &'static str {
        match self {
            DiskCache::Writeback => "Writeback",
            DiskCache::Unsafe => "Unsafe",
        }
    }
}

/// Optional cgroup v2 memory limits applied to a spawned Firecracker process on Linux.
#[derive(Clone, Copy, Debug, Default)]
struct CgroupMemory {
    high: Option<u64>,
    max: Option<u64>,
    disable_swap: bool,
}

/// A VM, as it is configured, until it boots: Firecracker's configuration.
pub struct Vm {
    config: serde_json::Value,
    /// The kernel's arguments the test adds: the guest agent's environment (`NAME=value`), and
    /// module parameters (`module.name=value`).
    args: Vec<CString>,
    /// The disks and pmem devices added.
    disks: usize,
    pmems: usize,
    /// Whether the root filesystem is read-only.
    read_only_root: bool,
    /// The root filesystem's image's name, in the root's parent directory.
    root_image: String,
    /// The host's CPUs its Firecracker runs on, if not any.
    cpus: Vec<usize>,
    /// cladefs: a line of the guest agent's output at which the VM process is killed
    /// ([`Vm::kill_on`]).
    kill_on: Option<String>,
    /// cladefs: how the VM process is to exit ([`Vm::stops_with`]).
    stops_with: Option<i32>,
    /// cladefs: a process killed at that line in place of the VM process.
    kill_instead: Option<u32>,
    /// cladefs: the loop devices its disks are on, held until the VM is done ([`Vm::loop_disk`]).
    loops: Vec<LoopDevice>,
    /// cladefs: the extent daemon whose memory backend its memory is, and whether the new memory
    /// cell is ephemeral ([`Vm::memory_backend`], [`Vm::memory_backend_ephemeral`]).
    memory_backend: Option<(PathBuf, bool)>,
    /// Boot directly from an uncompressed `newc` initramfs (`initrd_path`) with zero virtio-blk
    /// drives.
    initrd_root: bool,
    /// Boot directly from `/dev/vext0` (`F_DISK` XFS with `-o dax=always`) with zero virtio-blk
    /// drives.
    xfs_dax_root: bool,
    /// Optional cgroup v2 memory limits for the Firecracker process on Linux.
    cgroup_memory: CgroupMemory,
}

/// The guest kernel's command line, before the guest's environment and the test's name: the console
/// on the serial port, saying what is a warning or worse (to the test's standard error:
/// `split_console`); a reset on a panic, which ends the VM; and the guest agent as init. cladefs: a
/// task blocked for 10 s says so, with its stack, on the console, before the runner's timeout kills
/// a hung test (TASK-44.13); a soft lockup panics, printing every task's state first (panic_print's
/// bit 0), runnable ones too: two vCPUs looping in the kernel starve the task they wait on, which
/// no guest watchdog then runs to name, and the test waited for its timeout (TASK-113). It says
/// what every CPU is doing before that, as the task holding what the stuck CPU waits for is on
/// another, whose state the tasks' dump doesn't show (TASK-133). An oops panics too, as cladefs's
/// kernel is configured to (cladefs.config), rather than leave the locks its task held held, and
/// every CPU locked up on them (TASK-311).
const CMDLINE: &str = "console=ttyS0 loglevel=5 reboot=k panic=-1 8250.nr_uarts=1 i8042.noaux i8042.nomux \
     i8042.dumbkbd sysctl.kernel.hung_task_timeout_secs=10 softlockup_panic=1 panic_print=0x1 \
     sysctl.kernel.softlockup_all_cpu_backtrace=1 init=/guest-agent";

/// cladefs: whether a VM has a balloon of nothing, its free page reporting on, so that the pages
/// its guest frees go back to the host, as a sandbox idle after a build gives back what the build
/// took (board 5649; the user's call: on by default). The guest reports free blocks of
/// `page_reporting.page_reporting_order` (the kernel's pageblock order unless CLADEFS_GUEST_CMDLINE
/// says another), and the VMM discards them. CLADEFS_GUEST_BALLOON=0 leaves it out: the baseline it
/// is measured against.
fn balloon() -> anyhow::Result<bool> {
    match std::env::var("CLADEFS_GUEST_BALLOON").as_deref() {
        Ok("1") | Err(_) => Ok(true),
        Ok("0") => Ok(false),
        Ok(other) => anyhow::bail!("CLADEFS_GUEST_BALLOON is 0, 1 or unset, not {other:?}"),
    }
}

/// cladefs: the vsock port of the first extent-store device's stream, the others' after it:
/// "FX", clear of the ports the tests' guests connect to.
const STREAM_PORT: u32 = 0x4658_0000;

impl Vm {
    /// A VM of `cpus` vCPUs and `ram_mib` MiB of memory: served by the extent daemon at CLADEFSD
    /// as a `Mappings` memory backend if CLADEFSD is set ([`Vm::memory_backend`]).
    pub fn new(cpus: u8, ram_mib: u32) -> anyhow::Result<Self> {
        let mut config = serde_json::json!({
            "machine-config": {
                "vcpu_count": cpus,
                "mem_size_mib": ram_mib,
            },
            "drives": [],
            "pmem": [],
            "cladefs": [],
        });
        if balloon()? {
            config["balloon"] = serde_json::json!({
                "amount_mib": 0,
                "deflate_on_oom": true,
                "stats_polling_interval_s": 0,
                "free_page_reporting": true,
            });
        }
        let mut vm = Self {
            config,
            args: Vec::new(),
            disks: 0,
            pmems: 0,
            read_only_root: false,
            root_image: "rootfs.ext4".into(),
            cpus: Vec::new(),
            kill_on: None,
            stops_with: None,
            kill_instead: None,
            loops: Vec::new(),
            memory_backend: None,
            initrd_root: false,
            xfs_dax_root: false,
            cgroup_memory: CgroupMemory::default(),
        };
        if let Some(cladefsd) = std::env::var_os("CLADEFSD") {
            vm.memory_backend(Path::new(&cladefsd));
        }
        Ok(vm)
    }

    /// cladefs: makes the VM's memory a new memory cell of the extent daemon at `cladefsd`, which
    /// serves it as Firecracker's `Mappings` memory backend (board 14698, board 14631): the cell
    /// made as it boots, and served then.
    pub fn memory_backend(&mut self, cladefsd: &Path) {
        self.memory_backend = Some((cladefsd.to_owned(), false));
    }

    /// cladefs: makes the VM's memory a new ephemeral memory cell of the extent daemon at
    /// `cladefsd`, served as Firecracker's `Mappings` memory backend (board 14631).
    pub fn memory_backend_ephemeral(&mut self, cladefsd: &Path) {
        self.memory_backend = Some((cladefsd.to_owned(), true));
    }

    /// Caps this VM's Firecracker cgroup to `bytes` of RAM (with swap disabled) on Linux.
    pub fn cgroup_memory_max(&mut self, bytes: u64) -> &mut Self {
        self.cgroup_memory = CgroupMemory { high: None, max: Some(bytes), disable_swap: true };
        self
    }

    /// Applies real cgroup v2 `memory.high` throttling and `memory.max` watermark pressure to
    /// this VM's Firecracker cgroup on Linux without disabling host swap, driving both kernel
    /// direct reclaim and `cladefsd`'s `pid_cgroup_pressured` background `F_DISK` reclaim.
    pub fn cgroup_memory_pressure(&mut self, high: u64, max: u64) -> &mut Self {
        self.cgroup_memory =
            CgroupMemory { high: Some(high), max: Some(max), disable_swap: false };
        self
    }

    /// cladefs: its memory cell made and served, as VM `name`'s memory backend, if its memory is
    /// one ([`Vm::memory_backend`]): the cell.
    fn serve_memory(&mut self, name: &str) -> anyhow::Result<Option<cladefs::CellId>> {
        let Some((cladefsd, ephemeral)) = self.memory_backend.clone() else { return Ok(None) };
        let mib = self.config["machine-config"]["mem_size_mib"].as_u64();
        let size = mib.context("its memory's size")? << 20;
        let socket = crate::common::memory_socket(name);
        let cell = if ephemeral {
            crate::common::serve_new_ephemeral_memory(&cladefsd, size, &socket)?
        } else {
            crate::common::serve_new_memory(&cladefsd, size, &socket)?
        };
        self.config["memory-backend"] =
            serde_json::json!({ "backend_type": "Mappings", "backend_path": socket });
        Ok(Some(cell))
    }

    /// Boots the kernel cladefs's scripts/build-guest-kernel.sh builds, which CLADEFS_GUEST_KERNEL
    /// names.
    pub fn guest_kernel(&mut self) -> anyhow::Result<()> {
        let kernel =
            std::env::var("CLADEFS_GUEST_KERNEL").context("CLADEFS_GUEST_KERNEL not set")?;
        self.config["boot-source"]["kernel_image_path"] = kernel.into();
        Ok(())
    }

    /// Adds an extent-store device tagged `tag`, on the cell at `path`, which it makes, holding
    /// at most `capacity` bytes, if it doesn't exist; with a DAX window of `window` bytes if not
    /// 0. The extent daemon at CLADEFSD serves the cell.
    pub fn cell(
        &mut self,
        tag: &str,
        path: &Path,
        capacity: u64,
        window: u64,
    ) -> anyhow::Result<()> {
        let cladefsd = std::env::var_os("CLADEFSD").context("CLADEFSD not set")?;
        self.cell_served(tag, path, capacity, window, Path::new(&cladefsd));
        Ok(())
    }

    /// Adds an extent-store device tagged `tag` on the daemon-managed cell `cell` (or a new
    /// daemon-placed cell when `cell.id == 0`), served by the extent daemon at `CLADEFSD`.
    pub fn cell_id(
        &mut self,
        tag: &str,
        cell: cladefs::CellId,
        capacity: u64,
        window: u64,
    ) -> anyhow::Result<()> {
        let cladefsd = std::env::var_os("CLADEFSD").context("CLADEFSD not set")?;
        self.cell_id_served(tag, cell, capacity, window, Path::new(&cladefsd));
        Ok(())
    }

    /// Adds an extent-store device tagged `tag` on a fresh daemon-placed cell of the default
    /// tenant, served by `CLADEFSD`.
    pub fn new_cell(&mut self, tag: &str, capacity: u64, window: u64) -> anyhow::Result<()> {
        self.cell_id(tag, cladefs::CellId { tenant: 0, id: 0 }, capacity, window)
    }

    /// Adds an extent-store device tagged `tag` on the daemon-managed cell `cell` (or a new
    /// daemon-placed cell when `cell.id == 0`), served by the extent daemon at `cladefsd`.
    pub fn cell_id_served(
        &mut self,
        tag: &str,
        cell: cladefs::CellId,
        capacity: u64,
        window: u64,
        cladefsd: &Path,
    ) {
        let spec = cell.to_string();
        self.cell_served(tag, Path::new(&spec), capacity, window, cladefsd);
    }

    /// Adds an extent-store device tagged `tag` on a fresh daemon-placed cell of the default
    /// tenant, served by `cladefsd`.
    pub fn new_cell_served(&mut self, tag: &str, capacity: u64, window: u64, cladefsd: &Path) {
        self.cell_id_served(tag, cladefs::CellId { tenant: 0, id: 0 }, capacity, window, cladefsd);
    }

    /// cladefs: has the extent-store device added last answer the guest's asks for durability once
    /// ordered (`cache_type` Unsafe, TASK-363), as a drive whose flushes the host drops does.
    pub fn cell_unsafe(&mut self) {
        let devices = self.config["cladefs"].as_array_mut().expect("an array");
        devices.last_mut().expect("a device added")["cache_type"] = "Unsafe".into();
    }

    /// Adds an extent-store device as [`Vm::cell`] does, served by the extent daemon at
    /// `cladefsd`.
    pub fn cell_served(
        &mut self,
        tag: &str,
        path: &Path,
        capacity: u64,
        window: u64,
        cladefsd: &Path,
    ) {
        let mut device = serde_json::json!({
            "id": tag,
            "tag": tag,
            "path_on_host": path,
            "capacity": capacity,
            "cladefsd_socket": cladefsd,
        });
        if window != 0 {
            #[cfg(target_os = "macos")]
            {
                device["dax_window_size"] = window.into();
            }
            // cladefs: the window's private pages' bytes at most, CLADEFS_DAX_PRIVATE_MAX_BYTES if
            // set, as the device takes them (TASK-502); the device's default otherwise, 1 GiB
            // (TASK-227). The page count it was, CLADEFS_DAX_PRIVATE_MAX, refused, not read as
            // bytes.
            assert!(
                std::env::var_os("CLADEFS_DAX_PRIVATE_MAX").is_none(),
                "CLADEFS_DAX_PRIVATE_MAX, a page count, is CLADEFS_DAX_PRIVATE_MAX_BYTES now"
            );
            if let Some(most) =
                std::env::var("CLADEFS_DAX_PRIVATE_MAX_BYTES").ok().filter(|m| !m.is_empty())
            {
                let most: u64 = most.parse().expect("CLADEFS_DAX_PRIVATE_MAX_BYTES is a count");
                device["dax_private_max_bytes"] = most.into();
            }
        }
        push(&mut self.config["cladefs"], device);
        #[cfg(target_os = "linux")]
        if window != 0 {
            // Firecracker serves DAX windows as memory-backed virtio-pmem devices (`F_PMEM_WINDOW`,
            // board 15204), so the VM's memory backend must run on the same daemon as the extent
            // device (preserving `ephemeral` if already configured for that daemon).
            let ephemeral = matches!(
                &self.memory_backend,
                Some((existing, true)) if existing == cladefsd
            );
            self.memory_backend = Some((cladefsd.to_owned(), ephemeral));
            self.pmem_window(window);
        }
    }

    /// cladefs: makes the DAX window of the extent-store device added last, which has none of its
    /// own, a pmem device of its ID, of `window` bytes, whose memory the VM's memory backend serves
    /// (doc-4's `F_PMEM_WINDOW`, board 14666): the VM's memory is one ([`Vm::memory_backend`]).
    pub fn pmem_window(&mut self, window: u64) {
        let devices = self.config["cladefs"].as_array_mut().expect("an array");
        let device = devices.last_mut().expect("a device added");
        assert!(device.get("dax_window_size").is_none(), "it has a window of its own");
        let id = device["id"].clone();
        push(&mut self.config["pmem"], serde_json::json!({ "id": id, "size_mib": window >> 20 }));
    }

    /// cladefs: makes the extent-store device added last a disk, its window, a pmem device's of
    /// `window` bytes ([`Vm::pmem_window`]), its cell's block device byte for byte, which its
    /// guest's driver makes `/dev/vextN` of (doc-4's `F_DISK`, board 14870).
    pub fn disk_window(&mut self, window: u64) {
        self.pmem_window(window);
        let devices = self.config["cladefs"].as_array_mut().expect("an array");
        devices.last_mut().expect("a device added")["disk"] = true.into();
    }
    /// Adds a writable virtio-pmem device on `image`, and returns its device in the guest.
    pub fn pmem(&mut self, id: &str, image: &Path) -> anyhow::Result<String> {
        let device = format!("/dev/pmem{}", self.pmems);
        self.pmems += 1;
        push(&mut self.config["pmem"], serde_json::json!({ "id": id, "path_on_host": image }));
        Ok(device)
    }

    /// Adds a writable virtio-blk disk on the raw `image`, which the host's page cache caches and
    /// whose flushes reach the host's disk, and returns its device in the guest.
    pub fn disk(&mut self, id: &str, image: &Path) -> anyhow::Result<String> {
        self.disk_cached(id, image, DiskCache::Writeback)
    }

    /// cladefs: as [`Vm::disk`], its flushes as `cache` has them (TASK-91.8).
    pub fn disk_cached(
        &mut self,
        id: &str,
        image: &Path,
        cache: DiskCache,
    ) -> anyhow::Result<String> {
        // The root's disk is the first.
        let device = format!("/dev/vd{}", disk_letter(self.disks + 1));
        self.disks += 1;
        push(
            &mut self.config["drives"],
            serde_json::json!({
                "drive_id": id,
                "path_on_host": image,
                "is_root_device": false,
                "is_read_only": false,
                "cache_type": cache.name(),
            }),
        );
        Ok(device)
    }

    /// cladefs: as [`Vm::disk_cached`], on a loop device over the raw `image`, attached as `io`
    /// says, as a VM host's local disk images are (TASK-350.1). Says on standard error how: the
    /// device, whether it bypasses the page cache, the image's filesystem, and the cache mode.
    /// The device, which the VM holds, clears itself once the VM and this process are done.
    pub fn loop_disk(
        &mut self,
        id: &str,
        image: &Path,
        cache: DiskCache,
        io: LoopIo,
    ) -> anyhow::Result<String> {
        let device = LoopDevice::attach(image, io)?;
        eprintln!(
            "cladefs: disk {id} on {} over {} on {}, direct I/O {}, cache_type {}",
            device.path().display(),
            image.display(),
            crate::loop_device::filesystem_type(image)?,
            device.direct_io()?,
            cache.name(),
        );
        let guest = self.disk_cached(id, device.path(), cache)?;
        self.loops.push(device);
        Ok(guest)
    }

    /// Adds a virtio-vsock device, of which the guest is CID 3, and whose connections from the
    /// guest to the host (CID 2) on port P reach the Unix socket `uds_P` on the host, as
    /// Firecracker has them. `uds` must be short: Unix sockets' paths are at most 107 bytes.
    pub fn vsock(&mut self, uds: &Path) {
        self.config["vsock"] = serde_json::json!({ "guest_cid": 3, "uds_path": uds });
    }

    /// cladefs: gives the VM a balloon of nothing, deflated as the guest needs, and its free page
    /// reporting on if `free_page_reporting`, whatever CLADEFS_GUEST_BALLOON says ([`balloon`]):
    /// a test that inflates it, measuring what the host gets back of its guest's memory then.
    pub fn balloon(&mut self, free_page_reporting: bool) {
        self.config["balloon"] = serde_json::json!({
            "amount_mib": 0,
            "deflate_on_oom": true,
            "stats_polling_interval_s": 0,
            "free_page_reporting": free_page_reporting,
        });
    }

    /// Has Firecracker write its metrics to `path`, a line each time a `FlushMetrics` action asks
    /// and every minute, each line what changed since the line before.
    pub fn metrics(&mut self, path: &Path) {
        self.config["metrics"] = serde_json::json!({ "metrics_path": path });
    }

    /// Has the root filesystem's disk read-only: as VMs restored from one snapshot share it.
    pub fn read_only_root(&mut self) {
        self.read_only_root = true;
    }

    /// Names the root filesystem's image, in the root's parent directory: one of its own for each
    /// of a test's VMs that run at once.
    pub fn root_image(&mut self, name: &str) {
        self.root_image = name.into();
    }

    /// Packs `root` into an uncompressed `newc` initramfs (`boot-source.initrd_path`) and boots
    /// with `rdinit=/guest-agent` and zero virtio-blk drives.
    pub fn initrd_root(&mut self) {
        self.initrd_root = true;
    }

    /// Boots directly from `/dev/vext0` (`F_DISK` XFS with `-o dax=always`) with zero virtio-blk
    /// drives (`root=/dev/vext0 rootfstype=xfs rootflags=dax=always rootwait`).
    pub fn xfs_dax_root(&mut self) {
        self.xfs_dax_root = true;
    }

    /// Sets Firecracker's `machine-config.cpu_template` (e.g. `"T2A"`).
    /// Note: Firecracker's static `"T2A"` template checks an exact Milan FMS allowlist
    /// (`0x00a00f11`); for non-Milan AMD hosts (such as Zen 4/5 EPYC or Ryzen), use
    /// [`Vm::cpu_config`] with a custom CPU template instead.
    pub fn cpu_template(&mut self, template: &str) {
        self.config["machine-config"]["cpu_template"] = template.into();
    }

    /// Sets Firecracker's custom `"cpu-config"` JSON template (same schema as `PUT /cpu-config`,
    /// e.g. `T2A.json` modifiers without Firecracker's static CPU-model allowlist).
    pub fn cpu_config(&mut self, template: serde_json::Value) {
        self.config["cpu-config"] = template;
    }

    /// Adds a virtio-net interface backed by host TAP device `host_dev_name`.
    pub fn network_interface(&mut self, iface_id: &str, host_dev_name: &str, guest_mac: &str) {
        if !self.config["network-interfaces"].is_array() {
            self.config["network-interfaces"] = serde_json::json!([]);
        }
        push(
            &mut self.config["network-interfaces"],
            serde_json::json!({
                "iface_id": iface_id,
                "host_dev_name": host_dev_name,
                "guest_mac": guest_mac,
            }),
        );
    }
    /// Runs its Firecracker, every thread of it, on the host's CPUs `cpus` only.
    pub fn cpus(&mut self, cpus: &[usize]) {
        self.cpus = cpus.to_owned();
    }

    /// cladefs: kills the VM process (SIGKILL) at once as `line` comes on its console, a line of
    /// the guest agent's output, as a host's crash would end it, wherever its guest's writes and
    /// its own requests were (TASK-119.6): [`Vm::enter`] returns as if it had exited of itself.
    pub fn kill_on(&mut self, line: &str) {
        self.kill_on = Some(line.to_owned());
    }

    /// cladefs: the VM stops itself, its VM process exiting with `code`, which [`Vm::enter`] takes
    /// as an exit of its own, and any other as a failure.
    pub fn stops_with(&mut self, code: i32) {
        self.stops_with = Some(code);
    }

    /// cladefs: kills the process `daemon`, the VM's extent daemon, at `line`, rather than the VM
    /// process, which exits as it finds its daemon gone: status 158, or [`Vm::enter`] fails.
    pub fn kill_daemon_on(&mut self, line: &str, daemon: u32) {
        self.kill_on = Some(line.to_owned());
        self.kill_instead = Some(daemon);
    }

    /// Sets `var`, `NAME=value`, in the guest agent's environment.
    pub fn env(&mut self, var: &CStr) {
        self.args.push(var.to_owned());
    }

    /// Sets the kernel's module parameter `param`, `module.name=value`, as it boots.
    pub fn module_param(&mut self, param: &CStr) {
        self.args.push(param.to_owned());
    }

    /// Boots the guest, with `root` as its root filesystem, running the guest agent there
    /// (`common::setup_rootfs` copies it) for `test_case`. It returns only if the VM cannot boot.
    pub fn enter(mut self, root: &Path, test_case: &str) -> anyhow::Result<()> {
        let dir = root.parent().context("the root has no parent")?.to_owned();
        let cpus = self.cpus.clone();
        let cgroup_memory = self.cgroup_memory;
        let (kill_on, kill_instead) = (self.kill_on.clone(), self.kill_instead);
        let stops_with = self.stops_with;
        let loops = std::mem::take(&mut self.loops);
        self.serve_memory("firecracker")?;
        let config = self.prepare(root, test_case)?;
        let config_path = dir.join("firecracker.json");
        std::fs::write(&config_path, serde_json::to_vec_pretty(&config)?)?;
        let mut args = vec!["--no-api".into(), "--config-file".into(), config_path.into()];
        args.extend(log_args(&dir.join("firecracker.log")));
        let console_path = dir.join("console.txt");
        let (mut child, jail_devices) =
            spawn(&args, &console_path, &cpus, &written_by(&config), cgroup_memory)?;
        let code = match kill_on {
            Some(line) => {
                kill_on_line(&mut child, &console_path, &line, kill_instead)?.map_or(0, exit_code)
            }
            None => exit_code(child.wait()?),
        };
        split_console(std::fs::File::open(&console_path)?)?;
        // Firecracker's done with them: they clear themselves, the jail's nodes first.
        drop(jail_devices);
        drop(loops);
        match stops_with {
            Some(expected) if code == expected => std::process::exit(0),
            Some(expected) => panic!("the VM process exited with {code}, not {expected}"),
            None => std::process::exit(code),
        }
    }

    /// A unique path for the API socket of the VM `name` of this process: in the temporary
    /// directory, as a socket's path is short (SUN_LEN), and qualified by PID, per-process run
    /// token, and monotonic call sequence so PID reuse across runs or repeated spawns in one test
    /// never collide with a stale socket (board 14649).
    pub fn api_socket(name: &str) -> PathBuf {
        use std::sync::OnceLock;
        use std::sync::atomic::{AtomicU32, Ordering};
        static RUN: OnceLock<u32> = OnceLock::new();
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let run = *RUN.get_or_init(|| {
            let nanos =
                SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_nanos());
            (nanos as u32) ^ ((nanos >> 32) as u32) ^ std::process::id().rotate_left(13)
        });
        let seq = NEXT.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir()
            .join(format!("cladefs-{}-{run:08x}-{seq}-{name}.api", std::process::id()))
    }

    /// Boots the guest as [`Vm::enter`] does, but in a Firecracker the test drives through its
    /// API, at `api`, whose files in the root's parent directory are named after `name`.
    pub fn spawn_api(
        mut self,
        root: &Path,
        test_case: &str,
        name: &str,
        api: &Path,
    ) -> anyhow::Result<Firecracker> {
        let dir = root.parent().context("the root has no parent")?.to_owned();
        let cpus = self.cpus.clone();
        let cgroup_memory = self.cgroup_memory;
        let loops = std::mem::take(&mut self.loops);
        let memory = self.serve_memory(name)?;
        let config = self.prepare(root, test_case)?;
        let config_path = dir.join(format!("{name}.json"));
        std::fs::write(&config_path, serde_json::to_vec_pretty(&config)?)?;
        let mut firecracker = Firecracker::spawn_with_cgroup_memory(
            &dir,
            name,
            api,
            Some(&config_path),
            &cpus,
            cgroup_memory,
        )?;
        firecracker.loops = loops;
        firecracker.memory = memory;
        Ok(firecracker)
    }

    /// Makes an ext4 image of `root`, and returns Firecracker's configuration, booting from it.
    fn prepare(mut self, root: &Path, test_case: &str) -> anyhow::Result<serde_json::Value> {
        ensure!(
            self.config["boot-source"]["kernel_image_path"].is_string(),
            "Firecracker boots cladefs's guest kernel only"
        );
        ensure!(
            cfg!(not(target_os = "linux")) || self.config["memory-backend"].is_object(),
            "Firecracker boots a VM whose memory is served by a memory backend: set CLADEFSD or \
             Vm::memory_backend"
        );
        let mut boot_args = if self.xfs_dax_root {
            format!("{CMDLINE} root=/dev/vext0 rootfstype=xfs rootflags=dax=always rootwait")
        } else if self.initrd_root {
            self.add_root_initrd(root)?;
            CMDLINE.replace("init=/guest-agent", "rdinit=/guest-agent")
        } else {
            if !self.has_root_image() {
                self.add_root_image(root)?;
            }
            CMDLINE.to_owned()
        };
        for var in &self.args {
            let var = var.to_str().context("the kernel's arguments are not UTF-8")?;
            ensure!(
                !var.contains(char::is_whitespace),
                "the kernel's command line cannot pass {var:?}"
            );
            boot_args.push(' ');
            boot_args.push_str(var);
        }
        // cladefs: CLADEFS_GUEST_CMDLINE, the kernel's arguments to measure, such as
        // `cpuidle_haltpoll.force=1` (TASK-41).
        if let Ok(extra) = std::env::var("CLADEFS_GUEST_CMDLINE")
            && !extra.trim().is_empty()
        {
            boot_args.push(' ');
            boot_args.push_str(extra.trim());
        }
        let deadline = std::env::var_os(crate::TEST_DEADLINE);
        if let Some(secs) = watchdog_secs(deadline.as_deref(), SystemTime::now())? {
            boot_args.push_str(&format!(" {}={secs}", crate::GUEST_WATCHDOG));
        }
        boot_args.push_str(" -- ");
        boot_args.push_str(test_case);
        self.config["boot-source"]["boot_args"] = boot_args.into();
        if !self.config["cladefs"].as_array().expect("an array").is_empty() {
            self.stream_extents();
        }
        Ok(self.config)
    }

    /// cladefs: `overrides`, a snapshot load's `cladefs_overrides`, with each of the extent-store
    /// devices `ids` (in the order the VM added them) given its stream (boards 14663, 15014): a
    /// snapshot holds none, the restored VM's vsock device, at `uds`, connecting them where its
    /// own path says.
    pub fn stream_overrides(
        overrides: serde_json::Value,
        ids: &[&str],
        uds: &Path,
    ) -> anyhow::Result<serde_json::Value> {
        Self::streamed_overrides(overrides, ids, uds)
    }

    /// cladefs: `overrides`, as [`Vm::stream_overrides`] has them, each of `ids` given its stream.
    pub fn streamed_overrides(
        mut overrides: serde_json::Value,
        ids: &[&str],
        uds: &Path,
    ) -> anyhow::Result<serde_json::Value> {
        let entries = overrides.as_array_mut().context("overrides are an array")?;
        for (port, id) in (STREAM_PORT..).zip(ids) {
            let at = match entries.iter().position(|entry| entry["id"] == *id) {
                Some(at) => at,
                None => {
                    entries.push(serde_json::json!({ "id": id }));
                    entries.len() - 1
                }
            };
            let listener = format!("{}_{port}", uds.display());
            entries[at]["stream"] = serde_json::json!({ "port": port, "listener": listener });
        }
        Ok(overrides)
    }

    /// cladefs: gives each extent-store device its vsock stream (boards 14663, 15014): the VM's
    /// vsock device, given one if it has none, connects them to `<uds_path>_<port>`, where the
    /// device binds the listener the extent daemon accepts them on.
    fn stream_extents(&mut self) {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static STREAMED: AtomicUsize = AtomicUsize::new(0);
        if !self.config["vsock"].is_object() {
            let n = STREAMED.fetch_add(1, Ordering::Relaxed);
            let uds =
                std::env::temp_dir().join(format!("cladefs-{}-{n}.vsock", std::process::id()));
            self.vsock(&uds);
        }
        let uds = self.config["vsock"]["uds_path"].as_str().expect("a path").to_owned();
        let devices = self.config["cladefs"].as_array_mut().expect("an array");
        for (port, device) in (STREAM_PORT..).zip(devices.iter_mut()) {
            let listener = format!("{uds}_{port}");
            device["stream"] = serde_json::json!({ "port": port, "listener": listener });
        }
    }

    /// Makes the ext4 image of `root` it boots from now, not as it boots: a test timing its boot
    /// times no image's making.
    pub fn make_root_image(&mut self, root: &Path) -> anyhow::Result<()> {
        ensure!(!self.has_root_image(), "its root's image is made");
        self.add_root_image(root)
    }

    /// Whether its root's image is made, its first disk.
    fn has_root_image(&self) -> bool {
        let drives = self.config["drives"].as_array().expect("an array");
        drives.iter().any(|drive| drive["drive_id"] == "rootfs")
    }

    /// Packs `root` into an uncompressed `newc` cpio initramfs and configures
    /// `boot-source.initrd_path` with zero virtio-blk drives.
    fn add_root_initrd(&mut self, root: &Path) -> anyhow::Result<()> {
        let dir = root.parent().context("the root has no parent")?;
        for mount_point in ["dev", "proc", "sys", "tmp", "mnt"] {
            std::fs::create_dir_all(root.join(mount_point))?;
        }
        let initrd = dir.join("initrd.cpio");
        Self::write_newc_cpio(root, &initrd)?;
        self.config["boot-source"]["initrd_path"] =
            initrd.to_str().context("initrd path is not UTF-8")?.into();
        Ok(())
    }

    fn write_newc_cpio(root: &Path, out_path: &Path) -> anyhow::Result<()> {
        use std::io::{BufWriter, Write};
        use std::os::unix::ffi::OsStrExt as _;
        use std::os::unix::fs::MetadataExt as _;

        fn pad4(w: &mut impl Write, n: usize) -> std::io::Result<()> {
            let rem = n % 4;
            if rem != 0 {
                w.write_all(&[0u8; 4][..4 - rem])?;
            }
            Ok(())
        }

        fn write_entry(
            w: &mut impl Write,
            ino: u32,
            mode: u32,
            nlink: u32,
            name: &[u8],
            data: &[u8],
        ) -> std::io::Result<()> {
            let namesize = name.len() + 1;
            let header = format!(
                "070701{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}",
                ino,
                mode,
                0u32,
                0u32,
                nlink,
                0u32,
                data.len(),
                0u32,
                0u32,
                0u32,
                0u32,
                namesize,
                0u32
            );
            w.write_all(header.as_bytes())?;
            w.write_all(name)?;
            w.write_all(&[0])?;
            pad4(w, 110 + namesize)?;
            w.write_all(data)?;
            pad4(w, data.len())
        }

        fn walk(
            w: &mut impl Write,
            root: &Path,
            dir: &Path,
            next_ino: &mut u32,
        ) -> anyhow::Result<()> {
            let mut entries: Vec<_> = std::fs::read_dir(dir)?.collect::<Result<Vec<_>, _>>()?;
            entries.sort_by_key(|e| e.file_name());
            for entry in entries {
                let path = entry.path();
                let rel = path.strip_prefix(root)?;
                let meta = std::fs::symlink_metadata(&path)?;
                let ft = meta.file_type();
                let ino = *next_ino;
                *next_ino += 1;
                let name = rel.as_os_str().as_bytes();
                if ft.is_dir() {
                    write_entry(w, ino, 0o040000 | (meta.mode() & 0o7777), 2, name, &[])?;
                    walk(w, root, &path, next_ino)?;
                } else if ft.is_symlink() {
                    let target = std::fs::read_link(&path)?;
                    write_entry(w, ino, 0o120777, 1, name, target.as_os_str().as_bytes())?;
                } else if ft.is_file() {
                    let data = std::fs::read(&path)?;
                    write_entry(w, ino, 0o100000 | (meta.mode() & 0o7777), 1, name, &data)?;
                }
            }
            Ok(())
        }

        let file = std::fs::File::create(out_path)
            .with_context(|| format!("creating initrd {}", out_path.display()))?;
        let mut w = BufWriter::new(file);
        let mut next_ino = 1u32;
        walk(&mut w, root, root, &mut next_ino)?;
        write_entry(&mut w, 0, 0, 1, b"TRAILER!!!", &[])?;
        w.flush()?;
        Ok(())
    }

    /// Makes an ext4 image of `root`, and boots from it, its first disk.
    fn add_root_image(&mut self, root: &Path) -> anyhow::Result<()> {
        let dir = root.parent().context("the root has no parent")?;
        // What init mounts on.
        for mount_point in ["dev", "proc", "sys", "tmp"] {
            std::fs::create_dir_all(root.join(mount_point))?;
        }
        let image = dir.join(&self.root_image);
        // Room for the files, and some for the guest's own.
        let size = (tree_size(root)? * 5 / 4 + (256 << 20)).next_multiple_of(1 << 20);
        std::fs::File::create(&image)?.set_len(size)?;
        let status = std::process::Command::new("mkfs.ext4")
            .args(["-q", "-F", "-d"])
            .arg(root)
            .arg(&image)
            .status()
            .context("running mkfs.ext4")?;
        ensure!(status.success(), "mkfs.ext4 of {} failed: {status}", root.display());
        self.config["drives"].as_array_mut().expect("an array").insert(
            0,
            serde_json::json!({
                "drive_id": "rootfs",
                "path_on_host": image,
                "is_root_device": true,
                "is_read_only": self.read_only_root,
            }),
        );
        Ok(())
    }
}

/// A Firecracker process a test drives through its API (TASK-39.1): its console in
/// `<name>.console.txt` and its log in `<name>.log`, in the test's directory.
/// Exclusive in-process reservation of a Firecracker API socket pathname so two concurrent spawns
/// on the same caller-supplied path cannot both pass stale-socket cleanup or adopt each other's
/// socket (board 14649, review 439 #2800).
struct ApiSocketGuard(PathBuf);

impl ApiSocketGuard {
    fn acquire(api: &Path) -> anyhow::Result<Self> {
        let key = api.to_path_buf();
        let mut guard =
            active_api_sockets().lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        ensure!(
            guard.insert(key.clone()),
            "Firecracker API socket {} is already reserved by an active handle in this process",
            api.display()
        );
        Ok(Self(key))
    }
}

impl Drop for ApiSocketGuard {
    fn drop(&mut self) {
        active_api_sockets()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&self.0);
    }
}

fn active_api_sockets() -> &'static std::sync::Mutex<std::collections::HashSet<PathBuf>> {
    use std::collections::HashSet;
    use std::sync::{Mutex, OnceLock};
    static ACTIVE: OnceLock<Mutex<HashSet<PathBuf>>> = OnceLock::new();
    ACTIVE.get_or_init(|| Mutex::new(HashSet::new()))
}

pub struct Firecracker {
    child: std::process::Child,
    api: PathBuf,
    /// `(dev, ino)` of the Unix domain socket confirmed bound by this Firecracker instance once
    /// `UnixStream::connect(api)` succeeds while `self.child` is still alive, so teardown unlinks
    /// only the socket we owned and never a replacement path or an unbound path after spawn
    /// failure (board 14649, review 437 #2769, review 439 #2800).
    api_inode: Option<(u64, u64)>,
    /// Held until after `remove_owned_api_socket` completes in `wait`/`kill`/`Drop`.
    api_guard: Option<ApiSocketGuard>,
    console: PathBuf,
    /// cladefs: its jail's nodes of the block devices it writes, removed before `loops` go.
    jail_devices: JailDevices,
    /// cladefs: the loop devices its disks are on, held as long as it is ([`Vm::loop_disk`]).
    loops: Vec<LoopDevice>,
    /// cladefs: the memory cell its memory backend serves, if it boots on one
    /// ([`Vm::memory_backend`]).
    pub memory: Option<cladefs::CellId>,
}

impl Firecracker {
    /// Path of the serial console log for VM `name` in `dir`.
    pub fn console_path(dir: &Path, name: &str) -> PathBuf {
        dir.join(format!("{name}.console.txt"))
    }

    /// A Firecracker with its API at `api`, booting the VM `config` names, if any: otherwise none
    /// yet, as one that loads a snapshot is; on the host's CPUs `cpus`, or any if none.
    pub fn spawn(
        dir: &Path,
        name: &str,
        api: &Path,
        config: Option<&Path>,
        cpus: &[usize],
    ) -> anyhow::Result<Self> {
        Self::spawn_with_memory_max(dir, name, api, config, cpus, None)
    }

    /// Like [`Firecracker::spawn`], optionally capping the Firecracker cgroup to `memory_max`
    /// bytes of RAM (with swap disabled) on Linux.
    pub fn spawn_with_memory_max(
        dir: &Path,
        name: &str,
        api: &Path,
        config: Option<&Path>,
        cpus: &[usize],
        memory_max: Option<u64>,
    ) -> anyhow::Result<Self> {
        Self::spawn_with_cgroup_memory(
            dir,
            name,
            api,
            config,
            cpus,
            CgroupMemory { high: None, max: memory_max, disable_swap: memory_max.is_some() },
        )
    }

    fn spawn_with_cgroup_memory(
        dir: &Path,
        name: &str,
        api: &Path,
        config: Option<&Path>,
        cpus: &[usize],
        cgroup_memory: CgroupMemory,
    ) -> anyhow::Result<Self> {
        let api_guard = ApiSocketGuard::acquire(api)?;
        clean_stale_api_socket(api)?;
        let mut args: Vec<std::ffi::OsString> = vec!["--api-sock".into(), api.into()];
        let mut written = Vec::new();
        if let Some(config) = config {
            args.extend(["--config-file".into(), config.into()]);
            let read =
                std::fs::read(config).with_context(|| format!("reading {}", config.display()))?;
            written = written_by(&serde_json::from_slice(&read)?);
        }
        args.extend(log_args(&dir.join(format!("{name}.log"))));
        let console = Self::console_path(dir, name);
        let (child, jail_devices) = spawn(&args, &console, cpus, &written, cgroup_memory)?;
        let mut this = Self {
            child,
            api: api.to_owned(),
            api_inode: None,
            api_guard: Some(api_guard),
            console,
            jail_devices,
            loops: Vec::new(),
            memory: None,
        };
        // Once it listens.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while std::os::unix::net::UnixStream::connect(api).is_err() {
            if let Some(status) = this.child.try_wait()? {
                anyhow::bail!(
                    "Firecracker exited {status} before its API at {} came up",
                    api.display()
                );
            }
            ensure!(
                std::time::Instant::now() < deadline,
                "Firecracker's API at {} never came up",
                api.display()
            );
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        // Verify our child is still running before adopting `api`'s inode so a child that failed
        // to bind never adopts a competing external listener's socket (review 439 #2800).
        if let Some(status) = this.child.try_wait()? {
            anyhow::bail!(
                "Firecracker exited {status} while another listener answered at {}",
                api.display()
            );
        }
        this.api_inode = socket_inode(api)?;
        Ok(this)
    }

    /// cladefs: snapshots the VM, paused, to `snapshot`, its memory persisted by its memory
    /// backend (board 14698), no memory file written: what the backend made, its version.
    pub fn persist_memory(
        &self,
        snapshot: &Path,
    ) -> anyhow::Result<crate::common::PersistedMemory> {
        let body = serde_json::json!({ "snapshot_type": "Full", "snapshot_path": snapshot });
        let answer: serde_json::Value = self.request_json("PUT", "/snapshot/create", &body)?;
        ensure!(answer.get("error").is_none(), "the memory backend's persist failed: {answer}");
        serde_json::from_value(answer.clone())
            .with_context(|| format!("the memory backend's persist answered {answer}"))
    }

    /// cladefs: live-migration snapshot (`for_migration: true`, no `mem_file_path`): skips extent
    /// device versioning while persisting guest RAM through the `Mappings` memory backend into a
    /// memory cell version.
    pub fn persist_memory_for_migration(
        &self,
        snapshot: &Path,
    ) -> anyhow::Result<crate::common::PersistedMemory> {
        let body = serde_json::json!({
            "snapshot_type": "Full",
            "snapshot_path": snapshot,
            "for_migration": true,
        });
        let answer: serde_json::Value = self.request_json("PUT", "/snapshot/create", &body)?;
        ensure!(answer.get("error").is_none(), "the memory backend's persist failed: {answer}");
        serde_json::from_value(answer.clone())
            .with_context(|| format!("the memory backend's persist answered {answer}"))
    }

    /// The process ID of the VM's process, whose threads' times a test may sample.
    pub fn pid(&self) -> u32 {
        self.child.id()
    }

    /// Sends Firecracker's API a `method` request of `path`, with `body`, and fails unless it
    /// succeeds.
    pub fn request(
        &self,
        method: &str,
        path: &str,
        body: &serde_json::Value,
    ) -> anyhow::Result<()> {
        let _ = self.request_raw(method, path, body)?;
        Ok(())
    }

    /// Sends Firecracker's API a `method` request of `path`, with `body`, and decodes the JSON
    /// response body.
    pub fn request_json<T: serde::de::DeserializeOwned>(
        &self,
        method: &str,
        path: &str,
        body: &serde_json::Value,
    ) -> anyhow::Result<T> {
        let content = self.request_raw(method, path, body)?;
        serde_json::from_slice(&content).with_context(|| {
            format!("decoding {method} {path} JSON reply: {}", String::from_utf8_lossy(&content))
        })
    }

    fn request_raw(
        &self,
        method: &str,
        path: &str,
        body: &serde_json::Value,
    ) -> anyhow::Result<Vec<u8>> {
        use std::io::{BufRead, BufReader, Read, Write};

        let body = serde_json::to_vec(body)?;
        let mut stream = std::os::unix::net::UnixStream::connect(&self.api)
            .with_context(|| format!("connecting to {}", self.api.display()))?;
        write!(
            stream,
            "{method} {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\n\
             Content-Length: {}\r\n\r\n",
            body.len()
        )?;
        stream.write_all(&body)?;
        let mut reply = BufReader::new(stream);
        let mut status = String::new();
        reply.read_line(&mut status)?;
        let mut len = 0;
        loop {
            let mut header = String::new();
            reply.read_line(&mut header)?;
            let header = header.trim_end();
            if header.is_empty() {
                break;
            }
            if let Some((name, value)) = header.split_once(':')
                && name.eq_ignore_ascii_case("content-length")
            {
                len = value.trim().parse()?;
            }
        }
        let mut content = vec![0; len];
        reply.read_exact(&mut content)?;
        let code = status.split_whitespace().nth(1).unwrap_or_default();
        ensure!(
            code.starts_with('2'),
            "{method} {path}: {} {}",
            status.trim_end(),
            String::from_utf8_lossy(&content)
        );
        Ok(content)
    }

    /// cladefs: its console's file, which a test may read as the VM runs (TASK-665).
    pub fn console(&self) -> &Path {
        &self.console
    }

    /// Whether the VM is running still.
    pub fn running(&mut self) -> anyhow::Result<bool> {
        Ok(self.child.try_wait()?.is_none())
    }

    /// The connection the VM's guest makes to `listener`: an error, rather than a wait for ever,
    /// once the VM exits without making it, as one whose guest panics, resetting it, does, which
    /// Firecracker exits from well (TASK-79.59). Its guest's console, which says why, goes to this
    /// process's output then. It waits for the one or the other, the listener's connection or the
    /// VM process's exit, which [`exit_watch`] says.
    pub fn accept(
        &mut self,
        listener: &std::os::unix::net::UnixListener,
    ) -> anyhow::Result<std::os::unix::net::UnixStream> {
        self.accept_within(listener, None)
    }

    /// cladefs: as [`Firecracker::accept`], but an error too once `within` passes, if given, with
    /// neither the connection nor the exit: a guest that hangs as it boots, among hundreds booting
    /// at once (board 5583).
    pub fn accept_within(
        &mut self,
        listener: &std::os::unix::net::UnixListener,
        within: Option<std::time::Duration>,
    ) -> anyhow::Result<std::os::unix::net::UnixStream> {
        use nix::libc;
        use std::os::fd::AsRawFd;
        let deadline = within.map(|within| std::time::Instant::now() + within);
        // None if it exited already: told of at once, but for a connection its guest made first.
        let exit = exit_watch(self.child.id())?;
        let ready = |fd: libc::c_int| libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
        // poll() leaves a negative descriptor out.
        let exit_fd = exit.as_ref().map_or(-1, |fd| fd.as_raw_fd());
        let mut polled = [ready(listener.as_raw_fd()), ready(exit_fd)];
        loop {
            // The time left, rounded up, so as not to spin on a last part of a millisecond; none
            // once the deadline passed, the connection taken still if its guest made it by then, as
            // a VM's started long before its turn to be accepted came (board 7084).
            let (timeout, passed) = match deadline {
                _ if exit.is_none() => (0, false),
                None => (-1, false),
                Some(deadline) => {
                    let left = deadline.saturating_duration_since(std::time::Instant::now());
                    let ms = left.as_millis().saturating_add(1).min(libc::c_int::MAX as u128);
                    if left.is_zero() { (0, true) } else { (ms as libc::c_int, false) }
                }
            };
            // SAFETY: Polls the two descriptors, which outlive the call.
            let ready = unsafe { libc::poll(polled.as_mut_ptr(), 2, timeout) };
            if ready < 0 {
                let err = std::io::Error::last_os_error();
                ensure!(err.kind() == std::io::ErrorKind::Interrupted, "polling: {err}");
                continue;
            }
            if ready == 0 && exit.is_some() {
                ensure!(
                    !passed,
                    "the guest didn't connect within {:?}: see {}",
                    within.unwrap_or_default(),
                    self.console.display()
                );
                continue;
            }
            // A guest that connected, then its VM exited, is told of with the exit: it is first.
            if polled[0].revents != 0 {
                return Ok(listener.accept()?.0);
            }
            if exit.is_none() || polled[1].revents != 0 {
                let status = self.child.wait()?;
                split_console(std::fs::File::open(&self.console)?)?;
                anyhow::bail!(
                    "the VM exited {status} before its guest connected: see {}",
                    self.console.display()
                );
            }
        }
    }

    /// Removes `self.api` at most once and ONLY if it still refers to the same `(dev, ino)` Unix
    /// domain socket confirmed owned by this `Firecracker` instance, then releases any in-process
    /// path reservation guard (board 14649, review 437 #2769, review 439 #2800).
    fn remove_owned_api_socket(&mut self) -> std::io::Result<()> {
        let _guard = self.api_guard.take();
        let Some(owned) = self.api_inode.take() else {
            return Ok(());
        };
        if socket_inode(&self.api)? != Some(owned) {
            return Ok(());
        }
        // `self.child` has already exited, so any live listener at `self.api` belongs to another
        // process (even if the original socket was unlinked and its inode recycled); non-blocking
        // probe avoids hanging on a full backlog, and inconclusive errors (e.g. `EMFILE`)
        // propagate without unlinking (board 16810, review 959 #5486, review 960 #5489/#5490).
        if api_socket_has_live_listener(&self.api)? {
            return Ok(());
        }
        match std::fs::remove_file(&self.api) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(err),
        }
    }

    /// Waits for the VM to end, removes its owned API socket, and returns its exit status and
    /// console.
    pub fn wait(mut self) -> anyhow::Result<(std::process::ExitStatus, PathBuf)> {
        let status = self.child.wait()?;
        self.remove_owned_api_socket()
            .with_context(|| format!("removing API socket {}", self.api.display()))?;
        Ok((status, std::mem::take(&mut self.console)))
    }

    /// Ends the VM at once, removes its owned API socket, and returns its console.
    pub fn kill(mut self) -> anyhow::Result<PathBuf> {
        self.child.kill()?;
        self.child.wait()?;
        self.remove_owned_api_socket()
            .with_context(|| format!("removing API socket {}", self.api.display()))?;
        Ok(std::mem::take(&mut self.console))
    }

    /// Kills Firecracker with `SIGKILL` and verifies it was actually terminated by `SIGKILL`
    /// rather than having exited or panicked earlier on its own.
    pub fn kill_expect_sigkill(mut self) -> anyhow::Result<PathBuf> {
        use std::os::unix::process::ExitStatusExt as _;

        self.child.kill()?;
        let status = self.child.wait()?;
        anyhow::ensure!(
            status.signal() == Some(nix::sys::signal::Signal::SIGKILL as i32),
            "expected Firecracker SIGKILL termination, got {status:?}"
        );
        self.remove_owned_api_socket()
            .with_context(|| format!("removing API socket {}", self.api.display()))?;
        Ok(std::mem::take(&mut self.console))
    }
}

impl Drop for Firecracker {
    fn drop(&mut self) {
        if matches!(self.child.try_wait(), Ok(None)) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
        let _ = self.remove_owned_api_socket();
    }
}

/// Non-blocking probe of whether a Unix domain socket path currently has a live listener.
/// Returns `Ok(true)` if active (including a full listen backlog reporting `EAGAIN`/`EINPROGRESS`),
/// `Ok(false)` only when confirmed dead (`ECONNREFUSED`) or absent (`ENOENT`), and `Err(err)` for
/// inconclusive errors (such as `EMFILE`/`EACCES`) so teardown never unlinks an unverified socket
/// (board 16810, review 960 #5489/#5490).
fn api_socket_has_live_listener(path: &Path) -> std::io::Result<bool> {
    use nix::errno::Errno;
    use nix::fcntl::{FcntlArg, FdFlag, OFlag, fcntl};
    use nix::sys::socket::{AddressFamily, SockFlag, SockType, UnixAddr, connect, socket};
    use std::os::fd::AsRawFd as _;

    let addr = UnixAddr::new(path).map_err(std::io::Error::from)?;
    let sock = socket(AddressFamily::Unix, SockType::Stream, SockFlag::empty(), None)
        .map_err(std::io::Error::from)?;
    fcntl(sock.as_raw_fd(), FcntlArg::F_SETFD(FdFlag::FD_CLOEXEC)).map_err(std::io::Error::from)?;
    fcntl(sock.as_raw_fd(), FcntlArg::F_SETFL(OFlag::O_NONBLOCK)).map_err(std::io::Error::from)?;
    match connect(sock.as_raw_fd(), &addr) {
        Ok(()) | Err(Errno::EAGAIN) | Err(Errno::EINPROGRESS) => Ok(true),
        Err(Errno::ECONNREFUSED) | Err(Errno::ENOENT) => Ok(false),
        Err(err) => Err(std::io::Error::from(err)),
    }
}

/// Returns `Ok(Some((dev, ino)))` if `path` currently refers (without following symlinks) to a
/// Unix domain socket, or `Ok(None)` if absent or not a socket.
fn socket_inode(path: &Path) -> std::io::Result<Option<(u64, u64)>> {
    use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _};
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_socket() => Ok(Some((meta.dev(), meta.ino()))),
        Ok(_) => Ok(None),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err),
    }
}

/// Removes a stale (non-listening) Unix domain socket at `api` before spawning Firecracker so a
/// leftover socket from a crashed run cannot trigger `FailedToBindSocket`, while refusing to
/// unlink an active listener or non-socket file (board 14649).
fn clean_stale_api_socket(api: &Path) -> anyhow::Result<()> {
    use std::os::unix::fs::FileTypeExt as _;
    let meta = match std::fs::symlink_metadata(api) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => {
            return Err(err).with_context(|| format!("inspecting API socket {}", api.display()));
        }
    };
    ensure!(
        meta.file_type().is_socket(),
        "refusing to remove non-socket path at Firecracker API {}",
        api.display()
    );
    match std::os::unix::net::UnixStream::connect(api) {
        Ok(_) => anyhow::bail!("Firecracker API socket {} is already in use", api.display()),
        Err(err)
            if matches!(
                err.kind(),
                std::io::ErrorKind::ConnectionRefused | std::io::ErrorKind::NotFound
            ) =>
        {
            match std::fs::remove_file(api) {
                Ok(()) => Ok(()),
                Err(rm) if rm.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(rm) => {
                    Err(rm).with_context(|| format!("removing stale API socket {}", api.display()))
                }
            }
        }
        Err(err) => Err(err).with_context(|| format!("probing API socket {}", api.display())),
    }
}

/// cladefs: a descriptor that polls readable once the process `pid` exits, a child of this one not
/// yet waited for: its pidfd on Linux; on macOS, a kqueue watching it (EVFILT_PROC's NOTE_EXIT),
/// which poll() takes as a pidfd. None if it exited already, which macOS says of a child exited but
/// not waited for, a zombie, which it doesn't watch.
fn exit_watch(pid: u32) -> anyhow::Result<Option<std::os::fd::OwnedFd>> {
    use nix::libc;
    use std::os::fd::{FromRawFd, OwnedFd};
    #[cfg(target_os = "linux")]
    {
        // SAFETY: Opens a pidfd of the process, this one's child, which it hasn't waited for.
        let pidfd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
        ensure!(pidfd >= 0, "the VM process's pidfd: {}", std::io::Error::last_os_error());
        // SAFETY: Just opened, and owned here.
        Ok(Some(unsafe { OwnedFd::from_raw_fd(pidfd as libc::c_int) }))
    }
    #[cfg(target_os = "macos")]
    {
        use std::os::fd::AsRawFd;
        // SAFETY: A plain system call.
        let kqueue = unsafe { libc::kqueue() };
        ensure!(kqueue >= 0, "a kqueue: {}", std::io::Error::last_os_error());
        // SAFETY: Just made, and owned here.
        let kqueue = unsafe { OwnedFd::from_raw_fd(kqueue) };
        let watch = libc::kevent {
            ident: pid as libc::uintptr_t,
            filter: libc::EVFILT_PROC,
            flags: libc::EV_ADD,
            fflags: libc::NOTE_EXIT,
            data: 0,
            udata: std::ptr::null_mut(),
        };
        // SAFETY: Registers the one change, which outlives the call, and asks for no events back.
        let added = unsafe {
            libc::kevent(kqueue.as_raw_fd(), &watch, 1, std::ptr::null_mut(), 0, std::ptr::null())
        };
        if added < 0 {
            let err = std::io::Error::last_os_error();
            ensure!(err.raw_os_error() == Some(libc::ESRCH), "watching the VM process: {err}");
            return Ok(None);
        }
        Ok(Some(kqueue))
    }
}

/// Firecracker's arguments that have it log to `log`.
fn log_args(log: &Path) -> Vec<std::ffi::OsString> {
    let level = std::env::var("CLADEFS_FIRECRACKER_LOG_LEVEL")
        .ok()
        .filter(|l| !l.is_empty())
        .unwrap_or_else(|| "Warning".into());
    vec!["--log-path".into(), log.into(), "--level".into(), level.into()]
}

/// The exit code a VM process's exit `status` is said with.
fn exit_code(status: std::process::ExitStatus) -> i32 {
    status.code().unwrap_or(1)
}

/// cladefs: waits for the VM process `child` to exit, killing it (SIGKILL) at once if `line`, a
/// line of the guest agent's output, comes on its console at `console` first ([`Vm::kill_on`]): or,
/// with `daemon`, killing that, and waiting for the VM process to exit, as it does once its daemon
/// goes ([`Vm::kill_daemon_on`]). Returns its exit status, if it exited of itself.
fn kill_on_line(
    child: &mut std::process::Child,
    console: &Path,
    line: &str,
    daemon: Option<u32>,
) -> anyhow::Result<Option<std::process::ExitStatus>> {
    use std::io::Read;
    let line = format!("{line}\n").into_bytes();
    let mut file = std::fs::File::open(console)?;
    let mut seen = Vec::new();
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(Some(status));
        }
        let from = seen.len().saturating_sub(line.len());
        if file.read_to_end(&mut seen)? == 0 {
            // Its console grows as the VM runs: looked at again soon.
            std::thread::sleep(std::time::Duration::from_millis(2));
            continue;
        }
        if seen[from..].windows(line.len()).any(|window| window == line) {
            let Some(daemon) = daemon else {
                child.kill()?;
                child.wait()?;
                return Ok(None);
            };
            // SAFETY: A plain system call, of a process of this test's.
            anyhow::ensure!(unsafe { nix::libc::kill(daemon as i32, nix::libc::SIGKILL) } == 0);
            let status = child.wait()?;
            anyhow::ensure!(
                matches!(status.code(), Some(158 | 160)),
                "the VM exited {status}, not CladefsdLost (158) or MemoryBackendLost (160)"
            );
            return Ok(None);
        }
    }
}

/// cladefs: what a VM's Firecracker writes of what its configuration, `config`, names: its drives'
/// and its pmem devices' images. Its cells it opens through the extent daemon, which writes them.
fn written_by(config: &serde_json::Value) -> Vec<PathBuf> {
    (["drives", "pmem"].iter())
        .filter_map(|kind| config[kind].as_array())
        .flatten()
        .filter_map(|device| device["path_on_host"].as_str())
        .map(PathBuf::from)
        .collect()
}

/// Starts cladefs's Firecracker with `args`, its console, its serial port, going to `console`, on
/// the host's CPUs `cpus`, or any if none; in a jail, as production runs it, with
/// CLADEFS_FIRECRACKER_JAILER set ([`Jail`]), which gives its user the files of the test's it
/// writes, `written` ([`written_by`]), and makes its jail the nodes of those that are block
/// devices, which go with what it returns besides the process ([`JailDevices`]).
fn spawn(
    args: &[std::ffi::OsString],
    console: &Path,
    cpus: &[usize],
    written: &[PathBuf],
    cgroup_memory: CgroupMemory,
) -> anyhow::Result<(std::process::Child, JailDevices)> {
    let firecracker =
        std::env::var_os("CLADEFS_FIRECRACKER").context("CLADEFS_FIRECRACKER not set")?;
    let mut jail = Jail::from_env()?;
    let mut command = match &mut jail {
        Some(jail) => jail.command(&firecracker, console, written)?,
        None => std::process::Command::new(&firecracker),
    };
    // A seccomp filter of its own, compiled (scripts/test-e2e.sh's
    // CLADEFS_FIRECRACKER_SECCOMP=log).
    if let Some(filter) = std::env::var_os("CLADEFS_FIRECRACKER_SECCOMP_FILTER") {
        command.arg("--seccomp-filter").arg(filter);
    }
    // Every device on virtio-PCI, on every architecture: the extent device attaches over PCI
    // alone, its DAX window a BAR of its own, and MSI-X costs the guest no exits to read and
    // acknowledge an interrupt's status, which MMIO's do (TASK-91.15, TASK-267, TASK-273).
    command.arg("--enable-pci");
    command
        .args(args)
        .stdin(std::process::Stdio::null())
        // A file, not a pipe: Firecracker drops what its serial port says when its standard
        // output would block.
        .stdout(std::fs::File::create(console)?);
    let (binds, devices) = jail.map(|jail| (jail.binds, jail.devices)).unwrap_or_default();
    confine(&mut command, cpus, binds)?;
    // cladefs: in a cgroup of its own, as a production host runs each VM process, whose memory the
    // extent daemon's governor reclaims; never the daemon's (board 14529, board 14533).
    #[cfg(target_os = "linux")]
    {
        let cg = crate::cgroups::Cgroup::new("vm", cgroup_memory.max)?;
        if let Some(high) = cgroup_memory.high {
            cg.set_memory_high(high)?;
        }
        if cgroup_memory.disable_swap {
            cg.disable_swap()?;
        }
        cg.enter_on_exec(&mut command);
    }
    #[cfg(not(target_os = "linux"))]
    let _ = cgroup_memory;
    let child = command
        .spawn()
        .with_context(|| format!("executing {}", PathBuf::from(&firecracker).display()))?;
    Ok((child, devices))
}

/// cladefs: the nodes of block devices made in a Firecracker's jail ([`Jail::command`]), removed
/// once it's done with them: left, a node would reach, as the jail's user, whatever image its
/// device is attached to next (review 818).
#[derive(Default)]
struct JailDevices(Vec<PathBuf>);

impl Drop for JailDevices {
    fn drop(&mut self) {
        for node in &self.0 {
            match std::fs::remove_file(node) {
                Err(err) if err.kind() != std::io::ErrorKind::NotFound => {
                    eprintln!("cladefs: removing the jail's {}: {err}", node.display())
                }
                _ => {}
            }
        }
    }
}

/// Has the VMM `command` starts go when this process does, as when the runner times the test out
/// (PR_SET_PDEATHSIG; but for a jailed one, which the jailer's change of user makes forget it); its
/// threads, all made after it starts, run on the host's CPUs `cpus`, or any if none; and binds the
/// jail's directories, `binds` ([`Jail`]).
#[cfg(target_os = "linux")]
fn confine(
    command: &mut std::process::Command,
    cpus: &[usize],
    binds: Vec<(CString, CString)>,
) -> anyhow::Result<()> {
    use std::os::unix::process::CommandExt;
    // SAFETY: a cpu_set_t is plain data, which CPU_ZERO and CPU_SET only write to.
    let mut set: nix::libc::cpu_set_t = unsafe { std::mem::zeroed() };
    for &cpu in cpus {
        ensure!(cpu < nix::libc::CPU_SETSIZE as usize, "no CPU {cpu}");
        // SAFETY: as above, cpu within the set.
        unsafe { nix::libc::CPU_SET(cpu, &mut set) };
    }
    let pinned = !cpus.is_empty();
    // SAFETY: prctl, sched_setaffinity, unshare and mount are async-signal-safe, and the binds'
    // paths were made before.
    unsafe {
        command.pre_exec(move || {
            if nix::libc::prctl(nix::libc::PR_SET_PDEATHSIG, nix::libc::SIGKILL) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            if pinned && nix::libc::sched_setaffinity(0, std::mem::size_of_val(&set), &set) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            if !binds.is_empty() {
                Jail::mount(&binds)?;
            }
            Ok(())
        })
    };
    Ok(())
}

/// As Linux's [`confine`], where macOS can: it has no parent-death signal, the runner ending the
/// case's process group, its VMMs among them, when the case ends (`runner`'s `run_single_test`);
/// nor CPU affinity, nor the jailer's mount namespaces.
#[cfg(not(target_os = "linux"))]
fn confine(
    _command: &mut std::process::Command,
    cpus: &[usize],
    binds: Vec<(CString, CString)>,
) -> anyhow::Result<()> {
    ensure!(cpus.is_empty(), "only Linux pins a VMM to host CPUs (sched_setaffinity)");
    ensure!(binds.is_empty(), "only Linux jails a VMM");
    Ok(())
}

/// cladefs: names Firecracker's jailer, which jails each VM's Firecracker if set ([`Jail`]).
const JAILER: &str = "CLADEFS_FIRECRACKER_JAILER";

/// cladefs: the user and group a jailed Firecracker runs as, CLADEFS_JAIL_UID's and
/// CLADEFS_JAIL_GID's; none if it runs unjailed, as root. What it opens itself, the memory
/// backend's socket, a tap, must be theirs.
pub fn jail_user() -> anyhow::Result<Option<(u32, u32)>> {
    match std::env::var_os(JAILER) {
        Some(_) => jail_ids().map(Some),
        None => Ok(None),
    }
}

fn jail_ids() -> anyhow::Result<(u32, u32)> {
    let id = |name: &str| -> anyhow::Result<u32> {
        let value = std::env::var(name).with_context(|| format!("{name} not set"))?;
        value.parse().with_context(|| format!("{name} is not a number"))
    };
    Ok((id("CLADEFS_JAIL_UID")?, id("CLADEFS_JAIL_GID")?))
}

/// cladefs: a jail for Firecracker, as production runs it (TASK-50.1, TASK-50.4): Firecracker's
/// jailer, which CLADEFS_FIRECRACKER_JAILER names, chroots it, makes its /dev/kvm and
/// /dev/userfaultfd, owned by the user it runs it as, CLADEFS_JAIL_UID and CLADEFS_JAIL_GID, and
/// drops every privilege. The directories Firecracker's paths are in, the test's, the guest
/// kernel's, the extent daemon's socket's and the temporary one, are bound into the jail at their
/// own paths, in a mount namespace of its own, so that its configuration's paths, and those its API
/// is told, are the same in it, and go with it; the test's directory, and the images Firecracker
/// writes, are given to its user (board 5588), but for the block devices it writes, whose nodes
/// are made in the jail, its user's (board 16478).
struct Jail {
    jailer: std::ffi::OsString,
    uid: u32,
    gid: u32,
    /// The directories bound into the jail, from where, to where.
    binds: Vec<(CString, CString)>,
    /// The block devices' nodes made in the jail, removed with it if it never runs.
    devices: JailDevices,
}

impl Jail {
    fn from_env() -> anyhow::Result<Option<Self>> {
        let Some(jailer) = std::env::var_os(JAILER) else { return Ok(None) };
        ensure!(cfg!(target_os = "linux"), "Firecracker's jailer is Linux's");
        let (uid, gid) = jail_ids()?;
        Ok(Some(Self { jailer, uid, gid, binds: Vec::new(), devices: JailDevices::default() }))
    }

    /// The jailer's command running `firecracker`, whose console is `console`, in the test's
    /// directory, `console`'s, which writes the files `written`.
    fn command(
        &mut self,
        firecracker: &std::ffi::OsStr,
        console: &Path,
        written: &[PathBuf],
    ) -> anyhow::Result<std::process::Command> {
        use std::os::unix::fs::FileTypeExt;
        use std::sync::atomic::{AtomicUsize, Ordering};
        static JAILED: AtomicUsize = AtomicUsize::new(0);

        let dir = console.parent().context("the console is in no directory")?;
        let id = format!("{}-{}", std::process::id(), JAILED.fetch_add(1, Ordering::Relaxed));
        let base = dir.join("jail");
        let name = Path::new(firecracker).file_name().context("Firecracker has no file name")?;
        let root = base.join(name).join(&id).join("root");
        let mut dirs = vec![dir.to_owned(), std::env::temp_dir()];
        for var in ["CLADEFS_GUEST_KERNEL", "CLADEFSD", "CLADEFS_FIRECRACKER_SECCOMP_FILTER"] {
            if let Some(path) = std::env::var_os(var) {
                dirs.extend(Path::new(&path).parent().map(Path::to_owned));
            }
        }
        // Each once, and none in another, which binds it already.
        dirs.sort();
        let mut bound: Vec<PathBuf> = Vec::new();
        for dir in dirs {
            if bound.iter().any(|outer| dir.starts_with(outer)) {
                continue;
            }
            let at = root.join(dir.strip_prefix("/").context("a relative path")?);
            std::fs::create_dir_all(&at)?;
            let path = |path: &Path| CString::new(path.as_os_str().as_encoded_bytes());
            self.binds.push((path(&dir)?, path(&at)?));
            bound.push(dir);
        }
        // Firecracker makes its files in the test's directory as the jail's user, its log and its
        // snapshots', and writes the images it is given: those alone are the jail user's, not
        // what else is there, the cells, the daemon's bucket and cache, the root's tree, which
        // every spawn walked, ever more of them, a step of 16 VMs' spawns taking 48 s at 145 VMs
        // (board 5588). A block device it writes, a loop device's, is in no directory bound into
        // the jail: its node is made in the jail, at its own path, the jail user's, as the jailer
        // makes /dev/kvm's, the host's left as it is (board 16478).
        own_one(dir, self.uid, self.gid)?;
        for path in written {
            match std::fs::metadata(path) {
                Ok(device) if device.file_type().is_block_device() => {
                    jail_device(&mut self.devices, &root, path, &device, self.uid, self.gid)?
                }
                _ => own(path, self.uid, self.gid)?,
            }
        }
        let mut command = std::process::Command::new(&self.jailer);
        command
            .args(["--id", &id, "--uid", &self.uid.to_string(), "--gid", &self.gid.to_string()])
            .arg("--exec-file")
            .arg(firecracker)
            .arg("--chroot-base-dir")
            .arg(&base)
            .arg("--");
        Ok(command)
    }

    /// In a mount namespace of the child's own, binds `binds`' directories into the jail.
    #[cfg(target_os = "linux")]
    fn mount(binds: &[(CString, CString)]) -> std::io::Result<()> {
        use nix::libc::{CLONE_NEWNS, MS_BIND, MS_PRIVATE, MS_REC, mount, unshare};
        let check = |ret: i32| if ret < 0 { Err(std::io::Error::last_os_error()) } else { Ok(()) };
        // SAFETY: plain system calls on paths that live as long as the child.
        unsafe {
            check(unshare(CLONE_NEWNS))?;
            let none = std::ptr::null();
            check(mount(none, c"/".as_ptr(), none, MS_REC | MS_PRIVATE, none.cast()))?;
            for (from, to) in binds {
                check(mount(from.as_ptr(), to.as_ptr(), none, MS_BIND | MS_REC, none.cast()))?;
            }
        }
        Ok(())
    }
}

/// Gives `path` alone to `uid` and `gid`: but if it went meanwhile, as the test's other VMs and
/// daemons remove their files.
fn own_one(path: &Path, uid: u32, gid: u32) -> anyhow::Result<()> {
    match std::os::unix::fs::lchown(path, Some(uid), Some(gid)) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        given => given.with_context(|| format!("giving {} to the jail's user", path.display())),
    }
}

/// Makes the block device `path`, whose metadata is `device`, in the jail rooted at `root`, at its
/// own path, `uid`'s and `gid`'s alone, one of `devices`.
fn jail_device(
    devices: &mut JailDevices,
    root: &Path,
    path: &Path,
    device: &std::fs::Metadata,
    uid: u32,
    gid: u32,
) -> anyhow::Result<()> {
    use nix::sys::stat::{Mode, SFlag, mknod};
    use std::os::unix::fs::MetadataExt;
    let at = root.join(path.strip_prefix("/").context("a relative path")?);
    std::fs::create_dir_all(at.parent().context("a device in no directory")?)?;
    mknod(&at, SFlag::S_IFBLK, Mode::S_IRUSR | Mode::S_IWUSR, device.rdev() as nix::libc::dev_t)
        .with_context(|| format!("making {} in the jail", path.display()))?;
    devices.0.push(at.clone());
    std::os::unix::fs::chown(&at, Some(uid), Some(gid))
        .with_context(|| format!("giving the jail's {} to its user", path.display()))
}

/// Gives `path`, and what is under it, to `uid` and `gid`, as [`own_one`] does.
fn own(path: &Path, uid: u32, gid: u32) -> anyhow::Result<()> {
    let gone = |err: &std::io::Error| err.kind() == std::io::ErrorKind::NotFound;
    own_one(path, uid, gid)?;
    let entries = match std::fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_dir() => std::fs::read_dir(path),
        Err(err) if !gone(&err) => return Err(err.into()),
        _ => return Ok(()),
    };
    let entries = match entries {
        Err(err) if gone(&err) => return Ok(()),
        entries => entries?,
    };
    for entry in entries {
        match entry {
            Ok(entry) => own(&entry.path(), uid, gid)?,
            Err(err) if gone(&err) => {}
            Err(err) => return Err(err.into()),
        }
    }
    Ok(())
}

/// The letter of the virtio-blk disk at `index`: the guest names them vda, vdb, and so on.
fn disk_letter(index: usize) -> char {
    char::from(b'a' + u8::try_from(index).expect("few disks"))
}

/// How long before the runner's deadline a guest still running dumps its stacks: time enough for
/// them to cross the console.
const WATCHDOG_MARGIN: Duration = Duration::from_secs(15);

/// cladefs: the seconds a guest booting at `now` has before it dumps its stacks, if the runner set
/// a deadline, `deadline` ([`crate::TEST_DEADLINE`]): a guest hung in the kernel can't say where
/// otherwise. None too close to the deadline.
fn watchdog_secs(deadline: Option<&OsStr>, now: SystemTime) -> anyhow::Result<Option<u64>> {
    let Some(var) = deadline else { return Ok(None) };
    let secs: u64 = var
        .to_str()
        .and_then(|secs| secs.parse().ok())
        .with_context(|| format!("{} is {var:?}, not seconds", crate::TEST_DEADLINE))?;
    let deadline = UNIX_EPOCH + Duration::from_secs(secs);
    Ok(deadline
        .duration_since(now)
        .ok()
        .and_then(|left| left.checked_sub(WATCHDOG_MARGIN))
        .map(|secs| secs.as_secs())
        .filter(|&secs| secs > 0))
}

fn push(array: &mut serde_json::Value, value: serde_json::Value) {
    array.as_array_mut().expect("an array").push(value);
}

/// Copies the guest agent's standard output, which `guest_init` frames on the guest's console,
/// `console`, to standard output, and the rest, its standard error and what the kernel says, to
/// standard error.
pub fn split_console(mut console: impl std::io::Read) -> anyhow::Result<()> {
    use std::io::Write;

    let (mut stdout, mut stderr) = (std::io::stdout().lock(), std::io::stderr().lock());
    let mut framing = Framing::default();
    let mut buffer = vec![0; 4096];
    loop {
        let n = match console.read(&mut buffer) {
            Ok(0) => return Ok(()),
            Ok(n) => n,
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err.into()),
        };
        framing.split(&buffer[..n], &mut stdout, &mut stderr)?;
        stdout.flush()?;
        stderr.flush()?;
    }
}

/// cladefs: the guest agent's standard output, of what its console holds, `console`, as
/// [`split_console`] passes it on: for a test that reads what each of several VMs said
/// (fxfs-guest-soak, TASK-67).
pub fn guest_stdout(console: &[u8]) -> String {
    let (mut stdout, mut rest) = (Vec::new(), Vec::new());
    Framing::default().split(console, &mut stdout, &mut rest).expect("writes to memory");
    String::from_utf8_lossy(&stdout).into_owned()
}

/// cladefs: the guest's non-stdout console stream (guest stderr and kernel lines) with all
/// `guest_init` stdout/stderr frame markers stripped (hotbed review 307 #1794).
pub fn guest_stderr(console: &[u8]) -> String {
    let (mut stdout, mut rest) = (Vec::new(), Vec::new());
    Framing::default().split(console, &mut stdout, &mut rest).expect("writes to memory");
    String::from_utf8_lossy(&rest).into_owned()
}

/// Where a console's bytes go, as `guest_init` frames the agent's standard output on it: between
/// STDOUT_START and STDOUT_END to the agent's, all else to the rest.
#[derive(Default)]
struct Framing {
    in_stdout: bool,
}

impl Framing {
    /// Passes `bytes`, the console's next, to `stdout` and `rest`.
    fn split(
        &mut self,
        bytes: &[u8],
        stdout: &mut impl std::io::Write,
        rest: &mut impl std::io::Write,
    ) -> std::io::Result<()> {
        use crate::{STDERR_END, STDERR_START, STDOUT_END, STDOUT_START};
        let is_marker =
            |b: &u8| matches!(*b, STDOUT_START | STDOUT_END | STDERR_START | STDERR_END);
        for run in bytes.split_inclusive(is_marker) {
            let (bytes, marker) = match run.split_last() {
                Some((b, bytes)) if is_marker(b) => (bytes, Some(*b)),
                _ => (run, None),
            };
            if self.in_stdout {
                stdout.write_all(bytes)?;
            } else {
                rest.write_all(bytes)?;
            }
            if let Some(marker) = marker {
                self.in_stdout = marker == STDOUT_START;
            }
        }
        Ok(())
    }
}

/// cladefs: `output`, the guest agent's standard output, without the kernel's lines that came out
/// in the midst of it: the console carries the kernel's lines as it says them, between the bytes of
/// output it is still passing on, so that one, a stop's, went into the middle of an output line
/// (GCE r215, r221, r248). The kernel's begin with its timestamp, `[` seconds `.` microseconds `]`,
/// and end with "\r\n", which the agent's output, passed on as written, never has.
pub fn without_kernel_lines(output: &str) -> String {
    let mut kept = String::with_capacity(output.len());
    let mut rest = output;
    while let Some(at) = rest.find('[') {
        let (before, from) = rest.split_at(at);
        kept.push_str(before);
        match kernel_line(from) {
            Some(len) => rest = &from[len..],
            None => {
                kept.push('[');
                rest = &from[1..];
            }
        }
    }
    kept.push_str(rest);
    kept
}

/// The length of the kernel's line `text` begins with, if it does ([`without_kernel_lines`]).
fn kernel_line(text: &str) -> Option<usize> {
    let stamp = text.strip_prefix('[')?.trim_start_matches(' ');
    let (seconds, rest) = stamp.split_once('.')?;
    let (micros, _) = rest.split_once(']')?;
    let digits = |part: &str| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit());
    if !digits(seconds) || micros.len() != 6 || !digits(micros) {
        return None;
    }
    Some(text.find("\r\n")? + 2)
}

/// The bytes the files under `dir` hold.
fn tree_size(dir: &Path) -> anyhow::Result<u64> {
    let mut size = 0;
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let metadata = entry.metadata()?;
        size += metadata.len();
        if metadata.is_dir() {
            size += tree_size(&entry.path())?;
        }
    }
    Ok(size)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A guest dumps its stacks the margin before the runner's deadline, if it has time to.
    #[test]
    fn watchdog_secs_leave_the_margin() {
        let now = UNIX_EPOCH + Duration::from_secs(1_000);
        let at = |secs: &str| watchdog_secs(Some(OsStr::new(secs)), now);
        assert_eq!(at("1180").unwrap(), Some(165));
        assert_eq!(at("1016").unwrap(), Some(1));
        assert_eq!(at("1015").unwrap(), None);
        assert_eq!(at("900").unwrap(), None);
        assert_eq!(watchdog_secs(None, now).unwrap(), None);
        assert_eq!(
            at("soon").unwrap_err().to_string(),
            "CLADEFS_TEST_DEADLINE is \"soon\", not seconds"
        );
    }

    /// cladefs: the agent's output, framed on the console among the kernel's lines and the agent's
    /// standard error, read back alone, across frames (TASK-67).
    #[test]
    fn guest_stdout_is_what_its_frames_hold() {
        use crate::{STDERR_END, STDERR_START, STDOUT_END, STDOUT_START};
        let mut console = b"[    0.1] booting\n".to_vec();
        console.extend([STDOUT_START]);
        console.extend(b"synced 0 1\nsyn");
        console.extend([STDOUT_END, STDERR_START]);
        console.extend(b"an error\n");
        console.extend([STDERR_END]);
        console.extend(b"[    0.2] the kernel\n");
        console.extend([STDOUT_START]);
        console.extend(b"ced 0 2\n");
        console.extend([STDOUT_END]);
        assert_eq!(guest_stdout(&console), "synced 0 1\nsynced 0 2\n");
        assert_eq!(guest_stdout(b"nothing framed\n"), "");
    }
    use std::io::{Read, Write};
    use std::os::unix::net::{UnixListener, UnixStream};

    /// A Firecracker of the test's: `program`, as its process, with a console of its own.
    fn firecracker(dir: &Path, program: &[&str]) -> Firecracker {
        let console = dir.join(format!("{}.console.txt", program[0]));
        std::fs::write(&console, "the guest's panic\n").unwrap();
        let child = std::process::Command::new(program[0]).args(&program[1..]).spawn().unwrap();
        Firecracker {
            child,
            api: dir.join("api"),
            api_inode: None,
            api_guard: None,
            console,
            jail_devices: JailDevices::default(),
            loops: Vec::new(),
            memory: None,
        }
    }

    /// TASK-79.59: a VM that exits before its guest connects is an error at once, which names its
    /// console, not a wait for ever; one whose guest connects, its connection.
    #[test]
    fn accepts_end_once_their_vms_do() {
        let dir = tempfile::Builder::new().prefix("accept").tempdir().unwrap();
        let path = dir.path().join("vsock");
        let listener = UnixListener::bind(&path).unwrap();
        let mut gone = firecracker(dir.path(), &["true"]);
        let refused = gone.accept(&listener).map(drop).map_err(|err| err.to_string());
        let console = dir.path().join("true.console.txt");
        let said = format!(
            "the VM exited exit status: 0 before its guest connected: see {}",
            console.display()
        );
        assert_eq!(refused, Err(said));
        // One that exits as it is waited on, not before: its exit is what wakes the wait.
        let mut exiting = firecracker(dir.path(), &["sleep", "0.5"]);
        let refused = exiting.accept(&listener).map(drop).map_err(|err| err.to_string());
        let console = dir.path().join("sleep.console.txt");
        let said = format!(
            "the VM exited exit status: 0 before its guest connected: see {}",
            console.display()
        );
        assert_eq!(refused, Err(said));

        let mut running = firecracker(dir.path(), &["sleep", "60"]);
        let mut connecting = UnixStream::connect(&path).unwrap();
        let mut accepted = running.accept(&listener).unwrap();
        connecting.write_all(b"ready\n").unwrap();
        let mut said = [0; 6];
        accepted.read_exact(&mut said).unwrap();
        assert_eq!(&said, b"ready\n");
        running.kill().unwrap();
    }

    // A sibling test can fork between bind and close. Shut down the shared socket so even
    // a child that hasn't reached exec yet can't keep it listening (boards 15814, 17143).
    fn leave_stale_socket(listener: UnixListener) {
        use nix::sys::socket::{Shutdown, shutdown};
        use std::os::fd::AsRawFd;

        match shutdown(listener.as_raw_fd(), Shutdown::Both) {
            Ok(()) => {}
            // Darwin can reject shutdown on an unconnected listening socket.
            #[cfg(target_os = "macos")]
            Err(nix::errno::Errno::ENOTCONN) => {}
            Err(err) => panic!("shutting down test API listener: {err}"),
        }
    }

    /// Board 14649: `Vm::api_socket` produces distinct paths per call that fit `SUN_LEN`,
    /// `clean_stale_api_socket` removes dead sockets while refusing live listeners, and dropping
    /// or waiting on `Firecracker` removes its API socket file.
    #[test]
    fn api_sockets_are_unique_and_cleaned_up() {
        let first = Vm::api_socket("vm");
        let second = Vm::api_socket("vm");
        assert_ne!(first, second, "repeated Vm::api_socket calls must produce distinct paths");
        assert!(
            first.as_os_str().len() < 100 && second.as_os_str().len() < 100,
            "API socket paths must stay comfortably under SUN_LEN: {}, {}",
            first.display(),
            second.display()
        );

        let dir = tempfile::Builder::new().prefix("fc-api").tempdir().unwrap();
        let live_path = dir.path().join("live.api");
        let listener = UnixListener::bind(&live_path).unwrap();
        assert!(
            clean_stale_api_socket(&live_path).is_err(),
            "clean_stale_api_socket must refuse an active listening socket"
        );
        assert!(live_path.exists(), "live socket must not be unlinked");

        leave_stale_socket(listener);
        assert!(live_path.exists());
        clean_stale_api_socket(&live_path).unwrap();
        assert!(!live_path.exists(), "stale socket must be removed before spawning Firecracker");

        // Regular files must not be removed by `clean_stale_api_socket`.
        let regular = dir.path().join("not-a-socket");
        std::fs::write(&regular, b"keep").unwrap();
        assert!(clean_stale_api_socket(&regular).is_err());
        assert!(regular.exists());

        // Dropping a `Firecracker` handle kills any live child and removes its owned API socket.
        let mut dropped = firecracker(dir.path(), &["sleep", "60"]);
        let drop_api = dir.path().join("drop.api");
        // Hold duplicates through teardown to model inherited descriptors without racing fork.
        let listener = UnixListener::bind(&drop_api).unwrap();
        #[cfg(target_os = "linux")]
        let _inherited_drop = listener.try_clone().unwrap();
        leave_stale_socket(listener);
        dropped.api = drop_api.clone();
        dropped.api_inode = socket_inode(&drop_api).unwrap();
        assert!(drop_api.exists());
        drop(dropped);
        assert!(!drop_api.exists(), "Drop for Firecracker must remove its owned API socket");

        // `Firecracker::wait` also removes its owned API socket.
        let mut waited = firecracker(dir.path(), &["true"]);
        let wait_api = dir.path().join("wait.api");
        let listener = UnixListener::bind(&wait_api).unwrap();
        #[cfg(target_os = "linux")]
        let _inherited_wait = listener.try_clone().unwrap();
        leave_stale_socket(listener);
        waited.api = wait_api.clone();
        waited.api_inode = socket_inode(&wait_api).unwrap();
        let (status, _) = waited.wait().unwrap();
        assert!(status.success());
        assert!(!wait_api.exists(), "Firecracker::wait must remove its owned API socket");

        // Review 437 #2769, board 16810: if the socket path is replaced by another socket
        // (different inode, even if not listening) before teardown, teardown must NOT unlink it.
        // Bind the replacement at a sibling path while `replaced_api` still exists and rename it
        // over `replaced_api` so Linux ext4/tmpfs cannot recycle the freed inode.
        let mut replaced = firecracker(dir.path(), &["true"]);
        let replaced_api = dir.path().join("replaced.api");
        leave_stale_socket(UnixListener::bind(&replaced_api).unwrap());
        replaced.api = replaced_api.clone();
        replaced.api_inode = socket_inode(&replaced_api).unwrap();
        let replacement_stage = dir.path().join("replaced.api.new");
        leave_stale_socket(UnixListener::bind(&replacement_stage).unwrap());
        let replacement_inode = socket_inode(&replacement_stage).unwrap();
        assert_ne!(
            replacement_inode, replaced.api_inode,
            "staged replacement socket must have a distinct inode"
        );
        std::fs::rename(&replacement_stage, &replaced_api).unwrap();
        let _ = replaced.wait().unwrap();
        assert!(
            replaced_api.exists(),
            "teardown must not unlink a replacement socket with a different inode"
        );
        let _ = std::fs::remove_file(&replaced_api);

        // Board 16810 / review 959 #5486: even if the original socket is unlinked and a live
        // replacement listener is bound in place (potentially recycling the same inode), teardown
        // after child exit must NOT unlink the active replacement listener.
        let mut recycled = firecracker(dir.path(), &["true"]);
        let recycled_api = dir.path().join("recycled.api");
        leave_stale_socket(UnixListener::bind(&recycled_api).unwrap());
        recycled.api = recycled_api.clone();
        recycled.api_inode = socket_inode(&recycled_api).unwrap();
        std::fs::remove_file(&recycled_api).unwrap();
        let recycled_listener = UnixListener::bind(&recycled_api).unwrap();
        let _ = recycled.wait().unwrap();
        assert!(
            recycled_api.exists(),
            "teardown must not unlink a live replacement listener even if its inode was recycled"
        );
        drop(recycled_listener);
        let _ = std::fs::remove_file(&recycled_api);
    }
    /// cladefs: the kernel's lines that came out in the midst of the agent's output go, the output
    /// whole again around them; brackets of the output's own stay.
    #[test]
    fn output_loses_the_kernels_lines_in_its_midst() {
        let output = "resized 904 27009\nresized 905 240[    3.814723] cladefs: Terminating journal\r\n08\n\
                      resizing 906 [    3.816289] cladefs: flush failed\r\n[    3.816289] \r\n21007\n\
                      [not the kernel's]\n[1.5] neither\r\n";
        assert_eq!(
            without_kernel_lines(output),
            "resized 904 27009\nresized 905 24008\nresizing 906 21007\n[not the kernel's]\n\
             [1.5] neither\r\n"
        );
    }

    /// TASK-311: a console's first report is its first complaint's, from the lines before it to
    /// its trace's end, however many soft lockups follow; an oops without "BUG:" a complaint.
    #[test]
    fn a_consoles_first_report_is_kept_whole() {
        let boot: String = (0..20).map(|at| format!("[    0.{at:02}] booting\n")).collect();
        let oops = "[   27.90] list_del corruption. prev->next should be ffff8880049e5a28, but was ffff8880049e5a00\n\
                    [   27.90] ------------[ cut here ]------------\n\
                    [   27.90] kernel BUG at lib/list_debug.c:62!\n\
                    [   27.90] Oops: invalid opcode: 0000 [#1] SMP NOPTI\n\
                    [   27.90] CPU: 3 UID: 0 PID: 812 Comm: docker-buildx Not tainted 6.18.54+ #1\n\
                    [   27.90] RIP: 0010:__list_del_entry_valid_or_report+0xb2/0xc0\n\
                    [   27.90] Call Trace:\n\
                    [   27.90]  list_lru_del+0x6a/0x110\n\
                    [   27.90]  workingset_update_node+0x5c/0x90\n\
                    [   27.90] ---[ end trace 0000000000000000 ]---\n";
        let lockups: String = (0..2000)
            .map(|at| {
                format!(
                    "[   {}.00] watchdog: BUG: soft lockup - CPU#{} stuck for 22s! [dockerd:{at}]\n\
                     [   {}.00]  smp_call_function_many_cond+0x11e/0x4b0\n",
                    50 + at,
                    at % 8,
                    50 + at
                )
            })
            .collect();
        let console = format!("{boot}{oops}{lockups}");
        // REPORT_BEFORE lines before the oops' own: the corruption's, BUG()'s and boot's.
        let before: String = (15..20).map(|at| format!("[    0.{at:02}] booting\n")).collect();
        assert_eq!(
            first_report(&console),
            Some(Report {
                title: "Oops: invalid opcode: 0000 [#1] SMP NOPTI".to_owned(),
                text: format!("{before}{oops}"),
            })
        );
        assert_eq!(first_report(&boot), None);
        // A report with no end, as a panic cuts one off, kept to REPORT_BYTES.
        let endless = format!("[ 1.0] BUG: unable to handle page fault\n{lockups}");
        let kept = first_report(&endless).unwrap().text;
        assert!(kept.len() <= REPORT_BYTES, "{} bytes kept", kept.len());
        assert!(kept.starts_with("[ 1.0] BUG: unable to handle page fault\n"), "{kept}");
        assert!(kept.ends_with("(the rest of the report, past 16 KiB, is in the console)\n"));
        // Board 17469: a KASAN report ends at its closing ruler, as it began, not at a trace's end,
        // which it doesn't print.
        let ruler = "[ 5.1] ==================================================================\n";
        let kasan = format!(
            "{ruler}[ 5.1] BUG: KASAN: slab-use-after-free in cladefs_dax_seal+0x1/0x2\n\
             [ 5.1] Read of size 8 at addr ffff888004a1e2c8 by task kworker/0:1/7\n{ruler}"
        );
        assert_eq!(
            first_report(&format!("{kasan}{lockups}")),
            Some(Report {
                title: "BUG: KASAN: slab-use-after-free in cladefs_dax_seal+0x1/0x2".to_owned(),
                text: kasan,
            })
        );
        let dir = tempfile::Builder::new().prefix("console").tempdir().unwrap();
        let path = dir.path().join("gpf.console.txt");
        let gpf = "[ 3.0] Oops: general protection fault, probably for non-canonical address 0xdead000000000122: 0000 [#1] SMP NOPTI";
        std::fs::write(&path, format!("{gpf}\n")).unwrap();
        assert_eq!(
            complaints(&path).map_err(|err| err.to_string()),
            Err(format!("a kernel complained: {:#?}", vec![gpf]))
        );
    }

    /// TASK-44.8: a console's complaints fail its test: a WARN_ON's, lockdep's, a KCSAN report of
    /// a race in cladefs's code; not KCSAN's of a race of the rest of the kernel's, nor of the race
    /// looked into (KCSAN_REVIEWED_CHANGE, KCSAN_REVIEWED_PEERS).
    #[test]
    fn consoles_fail_on_their_kernels_complaints() {
        let dir = tempfile::Builder::new().prefix("console").tempdir().unwrap();
        let checked = |name: &str, console: &str| {
            let path = dir.path().join(name);
            std::fs::write(&path, console).unwrap();
            complaints(&path).map_err(|err| err.to_string())
        };
        // A report of `functions`, with each access of `accesses`, "read (marked)" or the like,
        // and the function at its stack's top.
        let kcsan_of = |functions: &str, accesses: &[(&str, &str)], change: &str| {
            let accesses: String = (accesses.iter())
                .map(|(access, function)| {
                    format!(
                        "[ 1.0] {access} to 0xffffea0000306840 of 8 bytes by task 7 on cpu 0:\n\
                         [ 1.0]  {function}+0x10/0x20\n\
                         [ 1.0]  worker_thread+0x413/0x730\n\
                         [ 1.0] \n"
                    )
                })
                .collect();
            format!(
                "[ 1.0] ==================================================================\n\
                 [ 1.0] BUG: KCSAN: data-race in {functions}\n\
                 [ 1.0] \n\
                 {accesses}\
                 [ 1.0] value changed: {change}\n\
                 [ 1.0] ==================================================================\n"
            )
        };
        let kcsan = |functions: &str, change: &str| kcsan_of(functions, &[], change);
        assert_eq!(checked("quiet.console.txt", "[ 0.1] Linux version 6.18\n"), Ok(()));
        let warned =
            "[ 2.0] WARNING: CPU: 1 PID: 7 at fs/cladefs/dax.c:120 cladefs_dax_seal+0x1/0x2\n";
        assert_eq!(
            checked("warned.console.txt", warned),
            Err(format!("a kernel complained: {:#?}", vec![warned.trim_end()]))
        );
        // TASK-335: x86's CPU-vulnerability advisories, of the host's CPU, are none, on GitHub's
        // AMD runners as anywhere; a WARN_ON's report, the caller's id printed, and the
        // watchdog's soft lockup, behind its prefix, are.
        let advisories = "[    0.033593] Speculative Return Stack Overflow: WARNING: See \
                          https://kernel.org/doc/html/latest/admin-guide/hw-vuln/srso.html for \
                          mitigation options.\n\
                          [    0.033601] RETBleed: WARNING: Spectre v2 mitigation leaves CPU \
                          vulnerable to RETBleed attacks, data leaks possible!\n";
        assert_eq!(checked("advisories.console.txt", advisories), Ok(()));
        let caller = "[    3.5][    T1] WARNING: CPU: 0 PID: 1 at fs/cladefs/super.c:9 cladefs_fill+0x1/0x2\n";
        assert_eq!(
            checked("caller.console.txt", caller),
            Err(format!("a kernel complained: {:#?}", vec![caller.trim_end()]))
        );
        let lockup = "[   52.1] watchdog: BUG: soft lockup - CPU#3 stuck for 26s! [dockerd:812]\n";
        assert_eq!(
            checked("lockup.console.txt", lockup),
            Err(format!("a kernel complained: {:#?}", vec![lockup.trim_end()]))
        );
        // Board 17469: the KASAN kernel's reports, KASAN's own and UBSAN's, which says no "BUG:".
        let kasan = "[    5.1] BUG: KASAN: slab-use-after-free in cladefs_dax_seal+0x1/0x2\n";
        assert_eq!(
            checked("kasan.console.txt", kasan),
            Err(format!("a kernel complained: {:#?}", vec![kasan.trim_end()]))
        );
        let ubsan = "[    5.1] UBSAN: shift-out-of-bounds in fs/cladefs/dax.c:120:9\n";
        assert_eq!(
            checked("ubsan.console.txt", ubsan),
            Err(format!("a kernel complained: {:#?}", vec![ubsan.trim_end()]))
        );
        assert_eq!(
            first_report(ubsan).map(|report| report.title),
            Some("UBSAN: shift-out-of-bounds in fs/cladefs/dax.c:120:9".to_owned())
        );
        let theirs = kcsan("alloc_pid / copy_process", "0x1 -> 0x2");
        assert_eq!(checked("theirs.console.txt", &theirs), Ok(()));
        let reviewed = kcsan("cladefs_dax_seal+0x10/0x20 / kthread_is_per_cpu", "0x40000 -> 0x0");
        assert_eq!(checked("reviewed.console.txt", &reviewed), Ok(()));
        // A folio's flags, which a reviewed peer reads plainly as cladefs's code changes them,
        // marked: its reads finishing (r565, r611), or a page_mkwrite's lock as writeback holds it
        // (r611), each changing the bits its peer's review allows.
        let peer = kcsan_of(
            "folio_batch_move_lru / cladefs_vfs_read_folios+0x1b3/0x1f0",
            &[("write (marked)", "cladefs_vfs_read_folios"), ("read", "folio_batch_move_lru")],
            "0x1 -> 0x8",
        );
        assert_eq!(checked("peer.console.txt", &peer), Ok(()));
        // The same race, as KCSAN named it for lru_add inlined into folio_batch_move_lru (r565).
        let inlined = kcsan_of(
            "cladefs_vfs_read_folios / lru_add",
            &[("write (marked)", "cladefs_vfs_read_folios"), ("read", "lru_add")],
            "0x000fffe000000001 -> 0x000fffe000000008",
        );
        assert_eq!(checked("inlined-peer.console.txt", &inlined), Ok(()));
        let generations = kcsan_of(
            "cladefs_vfs_read_folios / lru_gen_add_folio",
            &[("write (marked)", "cladefs_vfs_read_folios"), ("read", "lru_gen_add_folio")],
            "0x000fffe000000001 -> 0x000fffe000000008",
        );
        assert_eq!(checked("generations-peer.console.txt", &generations), Ok(()));
        let put = kcsan_of(
            "folios_put_refs / cladefs_vfs_read_folios",
            &[("write (marked)", "cladefs_vfs_read_folios"), ("read", "folios_put_refs")],
            "0x000fffe000000021 -> 0x000fffe000000028",
        );
        assert_eq!(checked("put-peer.console.txt", &put), Ok(()));
        let mkwrite = kcsan_of(
            "__lruvec_stat_mod_folio / cladefs_vfs_page_mkwrite",
            &[
                ("read-write (marked)", "cladefs_vfs_page_mkwrite"),
                ("read", "__lruvec_stat_mod_folio"),
            ],
            "0x000fffe00000412d -> 0x000fffe0000041ad",
        );
        assert_eq!(checked("mkwrite-peer.console.txt", &mkwrite), Ok(()));
        // The same, KCSAN naming zone_stat_mod_folio's read, inlined (TASK-286).
        let writeback = |change: &str| {
            kcsan_of(
                "folio_clear_dirty_for_io / cladefs_vfs_page_mkwrite",
                &[
                    ("read-write (marked)", "cladefs_vfs_page_mkwrite"),
                    ("read", "folio_clear_dirty_for_io"),
                ],
                change,
            )
        };
        let waits = writeback("0x000fffe00000412d -> 0x000fffe0000041ad");
        assert_eq!(checked("writeback-peer.console.txt", &waits), Ok(()));
        // A page_mkwrite dirtying a folio that writeback holds locked, cleaning it: a race of
        // cladefs's, whatever its side's marking.
        let dirties = writeback("0x000fffe00000412d -> 0x000fffe00000413d");
        assert_eq!(
            checked("writeback-dirtied.console.txt", &dirties),
            Err(format!(
                "a kernel complained: {:#?}",
                vec![
                    "[ 1.0] BUG: KCSAN: data-race in folio_clear_dirty_for_io / cladefs_vfs_page_mkwrite"
                ]
            ))
        );
        // cladefs's side plain, or not in the report: a race of its own, whatever its peer.
        let plain = kcsan_of(
            "cladefs_vfs_read_folios / lru_gen_add_folio",
            &[("write", "cladefs_vfs_read_folios"), ("read", "lru_gen_add_folio")],
            "0x1 -> 0x8",
        );
        let unsaid = kcsan("cladefs_vfs_read_folios / lru_gen_add_folio", "0x1 -> 0x8");
        for (name, console) in [("plain-peer.console.txt", plain), ("unsaid.console.txt", unsaid)] {
            assert_eq!(
                checked(name, &console),
                Err(format!(
                    "a kernel complained: {:#?}",
                    vec![
                        "[ 1.0] BUG: KCSAN: data-race in cladefs_vfs_read_folios / lru_gen_add_folio"
                    ]
                ))
            );
        }
        let ours =
            kcsan("cladefs_dax_region_open+0x10/0x20 / cladefs_dax_map_to+0x30/0x40", "0x0 -> 0x1");
        assert_eq!(
            checked("ours.console.txt", &ours),
            Err(format!(
                "a kernel complained: {:#?}",
                vec![
                    "[ 1.0] BUG: KCSAN: data-race in cladefs_dax_region_open+0x10/0x20 / cladefs_dax_map_to+0x30/0x40"
                ]
            ))
        );
    }
}

// cladefs: what a guest's kernel says of itself on its console (TASK-44.8).

/// The change of a word in a race of cladefs's code that KCSAN reports, looked into: a task's
/// flags, its PF_MEMALLOC_NOFS set or cleared, as fs/cladefs's NOFS scopes around its calls into
/// its Rust do (memalloc_nofs_save and restore, inlined), which other tasks read for other bits of
/// the word, read whole (the scheduler's kthread_is_per_cpu, for PF_KTHREAD; mem_cgroup_from_task).
const KCSAN_REVIEWED_CHANGE: u64 = 0x0004_0000;

/// A folio's flag bits (include/linux/page-flags.h's enum pageflags): its lock, which a holder
/// releases, and which a task that would take it marks waited for, waiting; and its contents' being
/// read in.
const PG_LOCKED: u64 = 1 << 0;
const PG_UPTODATE: u64 = 1 << 3;
const PG_WAITERS: u64 = 1 << 7;

/// The functions of the kernel's whose races with cladefs's code KCSAN reports, looked into, each
/// with the bits of the word that the race may change: each reads a folio's flags plainly, for a
/// field of the word that doesn't change while the folio is in the page cache (its zone, its
/// node), as cladefs's code changes the folio's flag bits through the folio API, atomically, as any
/// filesystem's does.
///
/// folio_batch_move_lru reads a folio new to the LRU as the worker that read it
/// (cladefs_vfs_read_folios) marks it uptodate and unlocks it, waking its waiters, as the reads of
/// any filesystem finishing on another thread race it; KCSAN names lru_add for the same race where
/// it's inlined into folio_batch_move_lru (GCE r565, TASK-168), and lru_gen_add_folio, the
/// multi-gen LRU's, for its folio_zonenum (r611, r613), and folios_put_refs, where
/// folio_batch_move_lru puts its batch, for its folio_is_zone_device (r617).
///
/// Writeback cleans a folio holding its lock (writeback_get_folio; folio_clear_dirty_for_io
/// asserts it) and, the folio clean, counts it so: __lruvec_stat_mod_folio reads its node
/// (folio_pgdat, r611), and zone_stat_mod_folio, inlined into folio_clear_dirty_for_io, its zone
/// (folio_zone, TASK-286). A write's page_mkwrite (cladefs_vfs_page_mkwrite) meanwhile takes the
/// lock, as filemap_page_mkwrite does, to dirty the folio under it (the exclusion
/// folio_clear_dirty_for_io's comment asks of a fault handler): its folio_trylock fails, marked,
/// and it waits, setting PG_waiters. Only the lock's bits change: a dirtying, or any change of the
/// folio's bits but its lock's, while writeback holds the lock, would be a race of cladefs's.
///
/// Reviewed only while cladefs's side of the race is marked: a plain access of its own to a folio's
/// flags would be a race of cladefs's, whichever of the kernel's functions met it (TASK-44.8.1).
const KCSAN_REVIEWED_PEERS: [(&str, u64); 6] = [
    ("folio_batch_move_lru", PG_LOCKED | PG_UPTODATE | PG_WAITERS),
    ("lru_add", PG_LOCKED | PG_UPTODATE | PG_WAITERS),
    ("lru_gen_add_folio", PG_LOCKED | PG_UPTODATE | PG_WAITERS),
    ("folios_put_refs", PG_LOCKED | PG_UPTODATE | PG_WAITERS),
    ("__lruvec_stat_mod_folio", PG_LOCKED | PG_WAITERS),
    ("folio_clear_dirty_for_io", PG_LOCKED | PG_WAITERS),
];

/// Whether the kernel's function `function` is cladefs's code's: fs/cladefs's, its Rust's
/// (whose mangled names name its crates, fxfs and cladefs_linux), or virtio_extent's.
///
/// A debug kernel's KCSAN reports races in all of the kernel; a test fails on those of cladefs's
/// code: a report naming a function of fs/cladefs's, virtio_extent's or their Rust's, whether both
/// of its accesses are, or one is at unknown origin (one KCSAN doesn't see: uninstrumented, as the
/// Rust and the scheduler are, or the host's, writing shared memory). But for its races whose
/// change is KCSAN_REVIEWED_CHANGE's, looked into. The others are the kernel's, which the tests
/// leave to it. Those seen, each looked into: two of the kernel's accesses, alloc_pid /
/// copy_process (a PID namespace's flags), _find_next_bit / gen_pool_alloc_algo_owner (genalloc's
/// lockless bitmap, of fs/cladefs's DAX window), folio_batch_move_lru / folios_put_refs (a folio's
/// flags); at unknown origin, kthread_is_per_cpu, wq_worker_running and kick_pool (a task's flags,
/// CPU time and wake CPU, which the scheduler writes), process_one_work (a work item of
/// fs/cladefs's Rust runtime, rt.c, as the Rust writes it), virtqueue_enable_cb, virtqueue_get_buf_ctx_split and vring_interrupt (the used
/// ring's index, which the device, the host, writes as virtio has it).
fn ours(function: &str) -> bool {
    function.contains("cladefs")
        || function.contains("cladefs")
        || function.starts_with("vext_")
        || function.starts_with("virtio_extent")
}

/// The function of a frame or of a KCSAN report's title, "FUNCTION[+OFFSET/LENGTH]".
fn function_of(frame: &str) -> &str {
    frame.trim().split('+').next().unwrap_or_default()
}

/// One of the accesses a KCSAN report says raced: the function at the top of its stack, and
/// whether the access was marked (an atomic, a bit operation, READ_ONCE) or plain.
struct KcsanAccess<'a> {
    function: &'a str,
    marked: bool,
}

/// The accesses of a KCSAN report, its lines after its title: each a line "read-write (marked) to
/// 0xADDRESS of 8 bytes by task 1 on cpu 0:", or "race at unknown origin, with read to ...", and
/// its stack on the lines after.
fn kcsan_accesses<'a>(report: &[&'a str]) -> Vec<KcsanAccess<'a>> {
    let text = |line: &'a str| line.split_once("] ").map_or(line, |(_, text)| text).trim();
    report
        .windows(2)
        .filter(|pair| text(pair[0]).contains(" to 0x") && text(pair[0]).ends_with(':'))
        .map(|pair| KcsanAccess {
            function: function_of(text(pair[1])),
            marked: text(pair[0]).contains("(marked)"),
        })
        .collect()
}

/// What a kernel says as it finds itself wrong, anywhere in a line: a BUG's, after a prefix too
/// (the watchdog's "watchdog: BUG: soft lockup"), an oops' (a BUG()'s, "kernel BUG at FILE:LINE!"
/// then "Oops: invalid opcode", or a general protection fault's, neither of which says "BUG:"),
/// lockdep's, KCSAN's, and a sleep in atomic context; and [`WARNING`], at a message's start. KASAN's
/// and KFENCE's say "BUG:" too ("BUG: KASAN: slab-use-after-free in ..."); UBSAN's don't ("UBSAN:
/// shift-out-of-bounds in ...", the KASAN kernel's, board 17469).
const COMPLAINTS: [&str; 8] = [
    "BUG:",
    "Oops:",
    "UBSAN:",
    "possible circular locking",
    "possible recursive locking",
    "inconsistent lock state",
    "suspicious RCU usage",
    "sleeping function called from invalid context",
];

/// cladefs: what a WARN_ON's report ("WARNING: CPU: N PID: N at FILE:LINE") and lockdep's begin
/// their message with: a complaint there alone. x86's CPU-vulnerability advisories say it behind
/// their subsystem's prefix, of the host's CPU, not of the guest's code ("Speculative Return
/// Stack Overflow: WARNING: See ...", on GitHub's AMD runners), and failed every case there
/// (TASK-335).
const WARNING: &str = "WARNING:";

/// cladefs: whether a console's `line` complains ([`COMPLAINTS`], [`WARNING`]).
fn complains(line: &str) -> bool {
    message(line).starts_with(WARNING)
        || COMPLAINTS.iter().any(|complaint| line.contains(complaint))
}

/// cladefs: the kernel's message on a console's `line`: past its time, "[    1.234] ", and its
/// caller's, "[    T1] ", if printed.
fn message(line: &str) -> &str {
    let mut text = line.trim_start();
    while let Some((_, rest)) = text.strip_prefix('[').and_then(|rest| rest.split_once(']')) {
        text = rest.trim_start();
    }
    text
}

/// Fails with the lines of the console at `console` in which its kernel complains, but for KCSAN's
/// reports of races that aren't cladefs's code's, or were reviewed (see [`ours`]). The runner
/// checks every test's consoles so (TASK-44.8): a release kernel's WARN_ON in fs/cladefs, which
/// once hid a bug a stress test alone found (TASK-44.2), fails its test as a debug kernel's
/// lockdep, KCSAN and atomic-sleep reports do.
pub fn complaints(console: &Path) -> anyhow::Result<()> {
    let console = String::from_utf8_lossy(&std::fs::read(console)?).into_owned();
    let lines: Vec<&str> = console.lines().collect();
    let complained: Vec<&str> = complained(&lines).map(|at| lines[at]).collect();
    anyhow::ensure!(complained.is_empty(), "a kernel complained: {complained:#?}");
    Ok(())
}

/// How many of a console's lines before its first complaint [`first_report`] keeps: what a report
/// says before the line that names it, as a list's corruption does ("list_del corruption. ..."
/// then BUG()'s "cut here" and "kernel BUG at", before its "Oops:"), or lockdep its ruler.
const REPORT_BEFORE: usize = 8;

/// The most of a report [`first_report`] keeps, as LangSmith's host keeps of a guest's first fault
/// report: an oops' registers, its stack and the modules linked, with room to spare.
const REPORT_BYTES: usize = 16 << 10;

/// cladefs: a kernel's first report ([`first_report`]).
#[derive(Clone, Debug, PartialEq)]
pub struct Report {
    /// The message of the line that complains, which names the report: "BUG: KASAN:
    /// slab-use-after-free in cladefs_dax_seal+0x1/0x2", what a run's summary lists (board 17469).
    pub title: String,
    /// The report, as [`first_report`] keeps it.
    pub text: String,
}

/// cladefs: the first report of a console's kernel, of its first complaint (as [`complaints`] finds
/// them): from REPORT_BEFORE lines before it to the end of its trace ("---[ end trace ...]---"),
/// REPORT_BYTES at most. A guest whose task died holding a lock prints its oops once, then soft
/// lockups for minutes, every CPU's, till a console's tail holds them alone: what went wrong
/// first is the one report to keep (TASK-311). None if its kernel didn't complain.
pub fn first_report(console: &str) -> Option<Report> {
    let lines: Vec<&str> = console.lines().collect();
    let first = complained(&lines).next()?;
    let title = message(lines[first]).to_owned();
    let cut =
        format!("(the rest of the report, past {} KiB, is in the console)\n", REPORT_BYTES >> 10);
    let mut report = String::new();
    let start = first.saturating_sub(REPORT_BEFORE);
    for (at, line) in lines.iter().enumerate().skip(start) {
        if report.len() + line.len() + 1 + cut.len() > REPORT_BYTES {
            report.push_str(&cut);
            break;
        }
        report.push_str(line);
        report.push('\n');
        // A trace's end, or the ruler KASAN's, KFENCE's and KCSAN's reports end with, as they
        // begin (board 17469).
        if line.contains("---[ end ") || (at > first && ruler(line)) {
            break;
        }
    }
    Some(Report { title, text: report })
}

/// cladefs: whether a console's `line` is a ruler, a message of '='s alone, which brackets a
/// KASAN, KFENCE or KCSAN report.
fn ruler(line: &str) -> bool {
    let text = message(line);
    text.len() >= 16 && text.bytes().all(|byte| byte == b'=')
}

/// The indices of the lines of a console, `lines`, in which its kernel complains, but for KCSAN's
/// reports of races that aren't cladefs's code's, or were reviewed (see [`ours`]).
fn complained<'a>(lines: &'a [&'a str]) -> impl Iterator<Item = usize> + 'a {
    lines.iter().enumerate().filter_map(|(at, line)| {
        if !complains(line) {
            return None;
        }
        // "BUG: KCSAN: data-race in FUNCTION[+OFFSET/LENGTH][ / FUNCTION[+...]]", then the
        // report, to a line of '='s: its accesses, each with its stack, and "value changed:
        // 0xOLD -> 0xNEW".
        if let Some((_, functions)) = line.split_once("BUG: KCSAN: data-race in ") {
            let names: Vec<&str> = functions.split(" / ").map(function_of).collect();
            let of_ours = names.iter().any(|function| ours(function));
            let rest = &lines[at + 1..];
            let report = &rest
                [..rest.iter().position(|line| line.contains("==========")).unwrap_or(rest.len())];
            let accesses = kcsan_accesses(report);
            let ours_marked = accesses.iter().any(|access| ours(access.function))
                && accesses.iter().all(|access| access.marked || !ours(access.function));
            // The bits that changed, if KCSAN saw the word change.
            let changed = report
                .iter()
                .filter_map(|line| line.split_once("value changed: "))
                .find_map(|(_, change)| {
                    let (old, new) = change.split_once(" -> ")?;
                    let word =
                        |hex: &str| u64::from_str_radix(hex.trim().strip_prefix("0x")?, 16).ok();
                    Some(word(old)? ^ word(new)?)
                });
            let reviewed = ours_marked
                && KCSAN_REVIEWED_PEERS
                    .iter()
                    .any(|(peer, bits)| names.contains(peer) && changed.unwrap_or(0) & !bits == 0);
            if !of_ours || reviewed || changed == Some(KCSAN_REVIEWED_CHANGE) {
                return None;
            }
        }
        Some(at)
    })
}
