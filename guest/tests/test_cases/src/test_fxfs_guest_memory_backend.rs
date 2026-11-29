// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! VMs whose memory the extent daemon serves as Firecracker's `Mappings` memory backend (board
//! 14698), bound to it through the control API (`ServeMemory`), with no memory cell code in the
//! VMM:
//!
//! 1. **Boot.** A VM boots on a new memory cell, which the daemon serves lazily. Its guest fills a
//!    buffer of `BUF_PAGES` pages, freezes its Fxfs, and the host snapshots it: its private pages
//!    persisted into the memory cell, a version made of it (`/snapshot/create`, no memory file).
//! 2. **Restore, shared.** Two VMs restore from the version, each from a fork of its own; each
//!    guest finds its buffer as it was. The pages they read are the daemon's arena's, the same for
//!    both: each VM process holds the buffer's worth of pages shared (`Shared_Clean` and
//!    `Shared_Dirty`: the arena's pages are shared memory's, which counts them dirty), and less
//!    than the buffer's worth private, as it would hold its buffer copied, or of arena pages of
//!    its own (`Private_Clean` and `Private_Dirty`). On macOS, where libmachine-firecracker is
//!    the VMM, its memory listed whole as it starts (board 15017), what it shares is its resident
//!    pages less its footprint, and what it holds its own its footprint.
//! 3. **Balloon.** The first fills `SCRATCH_PAGES` more pages, private to it, then frees them:
//!    free page reporting (the balloon's) hands them back, and the VM process's private memory
//!    drops by most of them.

use macros::{guest, host};

pub struct TestFxfsGuestMemoryBackend;

#[cfg_attr(feature = "guest", allow(dead_code))]
const CAPACITY: u64 = 128 << 20;
#[cfg_attr(feature = "guest", allow(dead_code))]
const RAM_MIB: u32 = 1024;
const PORT: u32 = 5061;
const PAGE: usize = 4096;
/// The buffer the boot fills: 64 MiB.
const BUF_PAGES: usize = 16384;
/// What the first restored guest fills, then frees: 256 MiB.
#[cfg_attr(feature = "host", allow(dead_code))]
const SCRATCH_PAGES: usize = 65536;

#[cfg_attr(feature = "host", allow(dead_code))]
const MAGIC_BOOT: u64 = 0x434c_4144_4500_0011;

#[cfg_attr(feature = "host", allow(dead_code))]
fn fill_page(page: &mut [u8], magic: u64, index: usize) {
    page[0..8].copy_from_slice(&magic.to_le_bytes());
    page[8..16].copy_from_slice(&(index as u64).to_le_bytes());
    let seed = (magic as u8).wrapping_add((index & 0xff) as u8);
    for (i, byte) in page[16..].iter_mut().enumerate() {
        *byte = seed ^ (i % 251) as u8;
    }
}

#[cfg_attr(feature = "host", allow(dead_code))]
fn check_page(page: &[u8], magic: u64, index: usize) -> bool {
    let seed = (magic as u8).wrapping_add((index & 0xff) as u8);
    u64::from_le_bytes(page[0..8].try_into().unwrap()) == magic
        && u64::from_le_bytes(page[8..16].try_into().unwrap()) == index as u64
        && page[16..].iter().enumerate().all(|(i, byte)| *byte == (seed ^ (i % 251) as u8))
}

#[host]
mod host {
    use super::*;
    use crate::common::{PersistedMemory, cladefs_guest_should_run, setup_rootfs};
    use crate::vm::{Firecracker, Vm};
    use crate::{ShouldRun, Test, TestOutcome, TestSetup};
    use anyhow::{Context, ensure};
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::{Path, PathBuf};
    use std::time::{Duration, Instant};

    fn uds(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!("cladefs-mback-{}-{name}.vsock", std::process::id()))
    }

    fn listen(uds: &Path) -> anyhow::Result<UnixListener> {
        let path = format!("{}_{PORT}", uds.display());
        // A socket an earlier attempt left.
        let _ = std::fs::remove_file(&path);
        UnixListener::bind(&path).with_context(|| format!("binding {path}"))
    }

    /// How much of the VM process `pid`'s memory is shared with other processes, and how much is
    /// its own, in bytes: on Linux, its memory totals' (`/proc/<pid>/smaps_rollup`: the arena's
    /// pages are shared memory's, dirty as it counts them); on macOS, its resident pages less its
    /// footprint, and its footprint (`proc_pid_rusage`: what it wrote, its own, resident or
    /// compressed), as a file's pages it maps and never wrote are resident and no footprint's
    /// (board 15017).
    fn shared_and_private(pid: u32) -> anyhow::Result<(u64, u64)> {
        #[cfg(target_os = "linux")]
        {
            let shared = rollup(pid, "Shared_Clean")? + rollup(pid, "Shared_Dirty")?;
            Ok((shared, rollup(pid, "Private_Clean")? + rollup(pid, "Private_Dirty")?))
        }
        #[cfg(target_os = "macos")]
        {
            let usage = rusage(pid)?;
            Ok((usage.ri_resident_size.saturating_sub(usage.ri_phys_footprint), usage.ri_phys_footprint))
        }
    }

    /// How much the VM process `pid` wrote of its memory, its own: on Linux, its dirty private
    /// pages; on macOS, its footprint.
    fn written(pid: u32) -> anyhow::Result<u64> {
        #[cfg(target_os = "linux")]
        return rollup(pid, "Private_Dirty");
        #[cfg(target_os = "macos")]
        return Ok(rusage(pid)?.ri_phys_footprint);
    }

    /// The VM process `pid`'s resource usage (`proc_pid_rusage`, `RUSAGE_INFO_V2`).
    #[cfg(target_os = "macos")]
    fn rusage(pid: u32) -> anyhow::Result<nix::libc::rusage_info_v2> {
        use nix::libc;
        // SAFETY: A plain C struct, all zeros valid, filled below.
        let mut usage: libc::rusage_info_v2 = unsafe { std::mem::zeroed() };
        // SAFETY: Fills `usage`, of the flavor's size, which outlives the call.
        let got = unsafe {
            libc::proc_pid_rusage(
                pid as libc::c_int,
                libc::RUSAGE_INFO_V2,
                (&raw mut usage).cast::<libc::rusage_info_t>(),
            )
        };
        ensure!(got == 0, "proc_pid_rusage of {pid}: {}", std::io::Error::last_os_error());
        Ok(usage)
    }

    /// A field of the VM process `pid`'s memory totals (`/proc/<pid>/smaps_rollup`), in bytes.
    #[cfg(target_os = "linux")]
    fn rollup(pid: u32, field: &str) -> anyhow::Result<u64> {
        let rollup = std::fs::read_to_string(format!("/proc/{pid}/smaps_rollup"))?;
        let line = (rollup.lines())
            .find(|line| line.starts_with(&format!("{field}:")))
            .with_context(|| format!("no {field} in {pid}'s smaps_rollup"))?;
        let kib: u64 = line.split_whitespace().nth(1).context("no number")?.parse()?;
        Ok(kib << 10)
    }

    /// The VM process `pid`'s mappings holding a MiB or more (`/proc/<pid>/smaps`): each one's
    /// header and its memory totals, for a failure to say what it held; nothing on macOS.
    #[cfg(target_os = "macos")]
    fn mappings(_pid: u32) -> anyhow::Result<String> {
        Ok(String::new())
    }

    /// The VM process `pid`'s mappings holding a MiB or more (`/proc/<pid>/smaps`): each one's
    /// header and its memory totals, for a failure to say what it held.
    #[cfg(target_os = "linux")]
    fn mappings(pid: u32) -> anyhow::Result<String> {
        let smaps = std::fs::read_to_string(format!("/proc/{pid}/smaps"))?;
        let mut out = String::new();
        let mut mapping: Vec<&str> = Vec::new();
        let mut flush = |mapping: &mut Vec<&str>| {
            let rss = (mapping.iter())
                .find_map(|line| line.strip_prefix("Rss:"))
                .and_then(|kib| kib.split_whitespace().next()?.parse::<u64>().ok());
            if rss.is_some_and(|kib| kib >= 1024) {
                out.push_str(mapping[0]);
                out.push('\n');
                for line in &mapping[1..] {
                    let field = line.split(':').next().unwrap_or_default();
                    if [
                        "Rss",
                        "Shared_Clean",
                        "Shared_Dirty",
                        "Private_Clean",
                        "Private_Dirty",
                        "Anonymous",
                    ]
                    .contains(&field)
                    {
                        out.push_str(&format!(
                            "  {}\n",
                            line.split_whitespace().collect::<Vec<_>>().join(" ")
                        ));
                    }
                }
            }
            mapping.clear();
        };
        for line in smaps.lines() {
            // A mapping's header: its address range first, as "start-end".
            let header = line.split_whitespace().next().is_some_and(|range| {
                range.split_once('-').is_some_and(|(start, end)| {
                    u64::from_str_radix(start, 16).is_ok() && u64::from_str_radix(end, 16).is_ok()
                })
            });
            if header && !mapping.is_empty() {
                flush(&mut mapping);
            }
            mapping.push(line);
        }
        if !mapping.is_empty() {
            flush(&mut mapping);
        }
        Ok(out)
    }

    /// A VM restored from `persisted`, as `name`, its memory a fork of the version, served: and
    /// its guest's connection, told its role, `name`.
    fn restore(
        dir: &Path,
        cladefsd: &Path,
        snapshot: &Path,
        persisted: PersistedMemory,
        name: &str,
    ) -> anyhow::Result<(Firecracker, BufReader<UnixStream>)> {
        let uds = uds(name);
        let listener = listen(&uds)?;
        let socket = crate::common::memory_socket(name);
        let fork = crate::common::serve_forked_memory(cladefsd, persisted, &socket)?;
        let overrides = serde_json::json!([{ "id": "extents", "path_on_host": "0/0" }]);
        let overrides = Vm::stream_overrides(overrides, &["extents"], &uds)?;
        let mut fc = Firecracker::spawn(dir, name, &Vm::api_socket(name), None, &[])?;
        fc.memory = Some(fork);
        fc.request(
            "PUT",
            "/snapshot/load",
            &serde_json::json!({
                "snapshot_path": snapshot,
                "mem_backend": { "backend_type": "Mappings", "backend_path": socket },
                "resume_vm": true,
                "vsock_override": { "uds_path": uds },
                "cladefs_overrides": overrides,
            }),
        )?;
        let mut stream = fc.accept_within(&listener, Some(Duration::from_secs(120)))?;
        writeln!(stream, "{name}")?;
        Ok((fc, BufReader::new(stream)))
    }

    /// The next line `guest` says, which must be `expected`.
    fn hear(guest: &mut BufReader<UnixStream>, expected: &str) -> anyhow::Result<()> {
        let mut line = String::new();
        guest.read_line(&mut line)?;
        ensure!(line.trim() == expected, "the guest said {line:?}, not {expected:?}");
        Ok(())
    }

    impl TestFxfsGuestMemoryBackend {
        fn run(&self, test_setup: &TestSetup) -> anyhow::Result<()> {
            let root = setup_rootfs(test_setup)?;
            std::fs::create_dir_all(root.join("mnt/fxfs"))?;
            let dir = &test_setup.tmp_dir;
            let cladefsd: PathBuf =
                std::env::var_os("CLADEFSD").context("CLADEFSD not set")?.into();

            // 1. Boot on a new memory cell, served; snapshot it into a version.
            let uds_boot = uds("boot");
            let listen_boot = listen(&uds_boot)?;
            let mut vm = Vm::new(2, RAM_MIB)?;
            vm.memory_backend(&cladefsd);
            // Step 3's free page reporting, whatever CLADEFS_GUEST_BALLOON says.
            vm.balloon(true);
            vm.guest_kernel()?;
            let window = crate::common::dax_window(crate::common::Window::Large)?;
            vm.new_cell_served("extents", CAPACITY, window, &cladefsd);
            vm.read_only_root();
            vm.vsock(&uds_boot);
            let mut boot =
                vm.spawn_api(&root, &test_setup.test_case, "boot", &Vm::api_socket("boot"))?;
            let booted_cell = boot.memory.context("the boot's memory cell")?;
            let stream = boot.accept_within(&listen_boot, Some(Duration::from_secs(120)))?;
            hear(&mut BufReader::new(stream.try_clone()?), "frozen-boot")?;
            boot.request("PATCH", "/vm", &serde_json::json!({ "state": "Paused" }))?;
            let snapshot = dir.join("boot.state");
            let persisted = boot.persist_memory(&snapshot)?;
            ensure!(
                (persisted.tenant, persisted.cell) == (booted_cell.tenant, booted_cell.id)
                    && persisted.version != 0,
                "the persist made {persisted:?}, not a version of {booted_cell:?}"
            );
            drop(stream);
            boot.kill()?;

            // 2. Two restores, each reading its buffer, sharing its pages with the other.
            let (one, mut one_guest) = restore(dir, &cladefsd, &snapshot, persisted, "one")?;
            let (two, mut two_guest) = restore(dir, &cladefsd, &snapshot, persisted, "two")?;
            hear(&mut one_guest, "checked")?;
            hear(&mut two_guest, "checked")?;
            let buffer = (BUF_PAGES * PAGE) as u64;
            for (name, fc) in [("one", &one), ("two", &two)] {
                let (shared, private) = shared_and_private(fc.pid())?;
                eprintln!("VM {name}: {shared} bytes shared");
                ensure!(
                    shared >= buffer,
                    "VM {name} shares {shared} bytes, not its buffer's; its mappings:\n{}",
                    mappings(fc.pid())?
                );
                // What it shares might be all else (its kernel, its page cache, Firecracker's
                // code), its buffer copied or of arena pages its own: then held private.
                eprintln!("VM {name}: {private} bytes private");
                ensure!(
                    private < buffer,
                    "VM {name} holds {private} bytes private, its buffer's worth; its mappings:\n{}",
                    mappings(fc.pid())?
                );
            }

            // 3. The first fills scratch pages, private, and frees them: given back.
            writeln!(one_guest.get_mut(), "scratch")?;
            hear(&mut one_guest, "scratch-filled")?;
            let filled = written(one.pid())?;
            writeln!(one_guest.get_mut(), "free")?;
            hear(&mut one_guest, "freed")?;
            let scratch = (SCRATCH_PAGES * PAGE) as u64;
            let deadline = Instant::now() + Duration::from_secs(60);
            loop {
                let now = written(one.pid())?;
                if filled.saturating_sub(now) >= scratch * 3 / 4 {
                    eprintln!("VM one: {filled} bytes private filled, {now} freed");
                    break;
                }
                ensure!(
                    Instant::now() < deadline,
                    "VM one holds {now} bytes private, of {filled} filled: the scratch not given \
                     back"
                );
                std::thread::sleep(Duration::from_millis(500));
            }
            one.kill()?;
            two.kill()?;
            println!("OK memory-backend");
            Ok(())
        }
    }

    impl Test for TestFxfsGuestMemoryBackend {
        fn should_run(&self) -> ShouldRun {
            cladefs_guest_should_run()
        }

        fn timeout_secs(&self) -> u64 {
            240
        }

        fn start_vm(self: Box<Self>, test_setup: TestSetup) -> anyhow::Result<()> {
            if let Err(err) = self.run(&test_setup) {
                eprintln!("{err:#}");
                std::process::exit(1);
            }
            std::process::exit(0);
        }

        fn check(self: Box<Self>, stdout: Vec<u8>, _test_setup: TestSetup) -> TestOutcome {
            let output = String::from_utf8(stdout).unwrap();
            if !output.contains("OK memory-backend") {
                return TestOutcome::Fail(format!("missing OK memory-backend\n{output}"));
            }
            TestOutcome::Pass
        }
    }
}

#[guest]
mod guest {
    use super::*;
    use crate::Test;
    use crate::guest_fxfs::{
        FIFREEZE, FITHAW, alloc_anon_buf, freeze_mnt as freeze, mount_extents as mount,
        role_from_host, try_vsock_connect,
    };
    use std::io::{BufRead, BufReader, Write};

    /// The next line the host says.
    fn told(host: &mut BufReader<std::fs::File>) -> String {
        let mut line = String::new();
        host.read_line(&mut line).unwrap();
        line.trim().to_owned()
    }

    impl Test for TestFxfsGuestMemoryBackend {
        fn in_guest(self: Box<Self>) {
            mount();
            let buf = alloc_anon_buf(BUF_PAGES * PAGE);
            for i in 0..BUF_PAGES {
                fill_page(&mut buf[i * PAGE..(i + 1) * PAGE], MAGIC_BOOT, i);
            }
            freeze(FIFREEZE);
            {
                let mut host = try_vsock_connect(PORT).expect("connecting to the host");
                writeln!(host, "frozen-boot").unwrap();
                let mut wait = String::new();
                // Until the snapshot and the restore reset the connection.
                let _ = BufReader::new(host).read_line(&mut wait);
            }

            // Restored, as `one` or `two`.
            let (role, host) = role_from_host(PORT);
            freeze(FITHAW);
            for i in 0..BUF_PAGES {
                assert!(
                    check_page(&buf[i * PAGE..(i + 1) * PAGE], MAGIC_BOOT, i),
                    "{role}: page {i} of the buffer isn't as the boot filled it"
                );
            }
            let mut writer = host.try_clone().unwrap();
            let mut host = BufReader::new(host);
            writeln!(writer, "checked").unwrap();
            if role == "one" {
                assert_eq!(told(&mut host), "scratch");
                let len = SCRATCH_PAGES * PAGE;
                let scratch = alloc_anon_buf(len);
                for i in 0..SCRATCH_PAGES {
                    fill_page(&mut scratch[i * PAGE..(i + 1) * PAGE], MAGIC_BOOT, i);
                }
                writeln!(writer, "scratch-filled").unwrap();
                assert_eq!(told(&mut host), "free");
                // SAFETY: Unmaps the scratch, which nothing refers to after.
                let unmapped = unsafe { nix::libc::munmap(scratch.as_mut_ptr().cast(), len) };
                assert_eq!(unmapped, 0, "munmap: {}", std::io::Error::last_os_error());
                writeln!(writer, "freed").unwrap();
            }
            // Until the host kills it.
            loop {
                std::thread::park();
            }
        }
    }
}
