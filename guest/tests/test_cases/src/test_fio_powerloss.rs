// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! `fio` power-loss verification (`--verify=xxhash --verify_state_save=1`) + `SIGKILL`
//! cold-restore KVM E2E test for `F_DISK` (`/dev/vext0`) on XFS (`dax=always`) and ext4 (`dax`).
//!
//! 1. **Write phase (`role=write`)**: formats `/dev/vext0` (768 MiB), mounts with DAX, verifies
//!    `STATX_ATTR_DAX`, and launches a 5-job `fio` suite mixing `ioengine=mmap`, `psync`, and
//!    `io_uring`, `direct=0` and `direct=1`, `fallocate=native`, `verify=xxhash`, `fsync=1`,
//!    `end_fsync=1`, and block sizes from 4 KiB to 8 MiB (crossing 2 MiB DAX PMD and 4 MiB
//!    `BlockDevice::stage()` boundaries). Meanwhile, a separate background thread continuously
//!    dirties an unsynced noise file through `MAP_SHARED` and `pwrite` so the filesystem holds
//!    live uncommitted DAX pages when power loss strikes.
//! 2. **Mid-run state save + `SIGKILL`**: mid-run, the guest signals `fio` with `SIGTERM` so `fio`
//!    halts I/O, flushes `end_fsync=1`, and writes its `local-*-verify.state` files to `/tmp` (off
//!    `/dev/vext0`). The guest syncs directory entries, streams all `verify.state` files to the
//!    host over `AF_VSOCK`, and keeps the unsynced noise writer active while `/mnt/disk` stays
//!    mounted. As soon as the host receives the state archive, it immediately sends `SIGKILL` to
//!    the Firecracker VM process.
//! 3. **Cold restore + verify phase (`role=verify`)**: the host syncs committed WAL state to the
//!    shared bucket, stops the daemon, starts a fresh `cladefsd` on an empty disk root and empty
//!    part cache (tight `disk_private_bytes`, 25 ms bucket latency), and places the cell cold from
//!    the bucket. A fresh Firecracker VM boots, replays the journal, runs `xfs_repair -n` /
//!    `e2fsck -f -n`, remounts with DAX, loads the saved `verify.state` files from the host over
//!    `AF_VSOCK`, and runs `fio --verify_only --verify_state_load=1`, asserting zero corruption
//!    and zero lost acknowledged writes.

use crate::crash_harness::FsKind;
use macros::{guest, host};

pub struct TestFioPowerloss {
    pub fs: FsKind,
}

const MIB: u64 = 1 << 20;
const DISK_BYTES: u64 = 768 * MIB;
const VSOCK_PORT: u32 = 5081;
const ROLE_ENV: &str = "CLADEFS_FIO_PL_ROLE";
const KILL_SECS_ENV: &str = "CLADEFS_FIO_PL_KILL_SECS";

const JOBS: &[&str] = &["mmap_dax", "psync_buf", "psync_direct", "uring_buf", "uring_direct"];

#[host]
mod host {
    use super::*;
    use crate::common::{cladefs_guest_should_run, setup_rootfs};
    use crate::crash_harness::host::{ColdDaemon, boot_disk_vm, vsock_listen, vsock_uds, wait_vm};
    use crate::{ShouldRun, Test, TestOutcome, TestSetup};
    use anyhow::{Context, ensure};
    use std::io::{Read, Write};
    use std::time::Duration;

    const CONTAINERFILE: &str = "\
FROM alpine:3.22
RUN apk add --no-cache fio xfsprogs e2fsprogs util-linux
";

    fn recv_state_files(stream: &mut impl Read) -> anyhow::Result<Vec<(String, Vec<u8>)>> {
        let mut count_buf = [0u8; 4];
        stream.read_exact(&mut count_buf).context("reading verify.state file count")?;
        let count = u32::from_le_bytes(count_buf) as usize;
        ensure!(
            count == JOBS.len(),
            "expected {} verify.state files from guest, got {count}",
            JOBS.len()
        );
        let mut files = Vec::with_capacity(count);
        for _ in 0..count {
            let mut len_buf = [0u8; 4];
            stream.read_exact(&mut len_buf)?;
            let name_len = u32::from_le_bytes(len_buf) as usize;
            ensure!(
                name_len > 0 && name_len <= 256,
                "invalid verify.state filename len {name_len}"
            );
            let mut name_bytes = vec![0u8; name_len];
            stream.read_exact(&mut name_bytes)?;
            let name = String::from_utf8(name_bytes).context("verify.state filename utf-8")?;

            let mut data_len_buf = [0u8; 8];
            stream.read_exact(&mut data_len_buf)?;
            let data_len = u64::from_le_bytes(data_len_buf) as usize;
            ensure!(
                data_len > 0 && data_len <= 64 * 1024 * 1024,
                "invalid verify.state payload len {data_len} for {name}"
            );
            let mut data = vec![0u8; data_len];
            stream.read_exact(&mut data)?;
            files.push((name, data));
        }
        Ok(files)
    }

    fn send_state_files(
        stream: &mut impl Write,
        files: &[(String, Vec<u8>)],
    ) -> anyhow::Result<()> {
        let count = u32::try_from(files.len()).context("file count overflow")?;
        stream.write_all(&count.to_le_bytes())?;
        for (name, data) in files {
            let name_len = u32::try_from(name.len()).context("name len overflow")?;
            let data_len = u64::try_from(data.len()).context("data len overflow")?;
            stream.write_all(&name_len.to_le_bytes())?;
            stream.write_all(name.as_bytes())?;
            stream.write_all(&data_len.to_le_bytes())?;
            stream.write_all(data)?;
        }
        stream.flush()?;
        Ok(())
    }

    impl TestFioPowerloss {
        fn run(&self, test_setup: &TestSetup) -> anyhow::Result<()> {
            let root = setup_rootfs(test_setup)?;
            let tag = format!("fio-pl-{}", self.fs.name());
            let mut daemon = ColdDaemon::start(test_setup, &tag, None, None)?;
            let cell = daemon.create_disk_cell(DISK_BYTES)?;

            let kill_secs = std::env::var(KILL_SECS_ENV)
                .ok()
                .filter(|v| !v.is_empty())
                .unwrap_or_else(|| "5".into());

            // 1. Write phase: run fio mid-run, collect verify.state over vsock, then SIGKILL VM.
            let uds_write = vsock_uds(&tag, "write");
            let listen_write = vsock_listen(&uds_write, VSOCK_PORT)?;
            let mut write_vm = boot_disk_vm(
                test_setup,
                &root,
                "write",
                daemon.socket(),
                cell,
                DISK_BYTES,
                DISK_BYTES,
                2,
                1024,
                &uds_write,
                &[(ROLE_ENV, "write"), (KILL_SECS_ENV, &kill_secs)],
            )?;
            let mut write_stream =
                write_vm.accept_within(&listen_write, Some(Duration::from_secs(240)))?;
            let state_files = recv_state_files(&mut write_stream)?;
            eprintln!(
                "fio-powerloss ({}): received {} verify.state files ({} bytes total); sending SIGKILL",
                self.fs.name(),
                state_files.len(),
                state_files.iter().map(|(_, d)| d.len()).sum::<usize>(),
            );
            drop(write_stream);
            write_vm.kill()?;

            // 2. Cold restore: sync committed WAL to bucket, stop daemon, boot fresh empty daemon.
            daemon.cold_restore(cell, DISK_BYTES)?;

            // 3. Verify phase: boot fresh VM on cold-restored disk, replay+fsck, fio --verify_only.
            let uds_verify = vsock_uds(&tag, "verify");
            let listen_verify = vsock_listen(&uds_verify, VSOCK_PORT)?;
            let mut verify_vm = boot_disk_vm(
                test_setup,
                &root,
                "verify",
                daemon.socket(),
                cell,
                DISK_BYTES,
                DISK_BYTES,
                2,
                1024,
                &uds_verify,
                &[(ROLE_ENV, "verify")],
            )?;
            let mut verify_stream =
                verify_vm.accept_within(&listen_verify, Some(Duration::from_secs(240)))?;
            send_state_files(&mut verify_stream, &state_files)?;
            drop(verify_stream);
            wait_vm(verify_vm, "verify")?;
            daemon.shutdown()?;
            Ok(())
        }
    }

    impl Test for TestFioPowerloss {
        fn should_run(&self) -> ShouldRun {
            cladefs_guest_should_run()
        }

        fn rootfs_image(&self) -> Option<crate::rootfs::Image> {
            Some(crate::rootfs::Image::new(CONTAINERFILE))
        }

        fn timeout_secs(&self) -> u64 {
            360
        }

        fn start_vm(self: Box<Self>, test_setup: TestSetup) -> anyhow::Result<()> {
            self.run(&test_setup)
        }

        fn check(self: Box<Self>, stdout: Vec<u8>, _test_setup: TestSetup) -> TestOutcome {
            let output = String::from_utf8_lossy(&stdout);
            if output == "OK\n" {
                TestOutcome::Pass
            } else {
                TestOutcome::Fail(format!("expected \"OK\\n\", got {output:?}"))
            }
        }
    }
}

#[guest]
mod guest {
    use super::*;
    use crate::Test;
    use crate::crash_harness::guest::{
        MNT, mkfs, mount_dax, replay_and_fsck, umount, wait_for_disk,
    };
    use crate::guest_dax::{SharedMapping, is_dax, try_vsock_connect};
    use nix::libc;
    use std::fs;
    use std::io::{Read, Write};
    use std::os::unix::fs::FileExt;
    use std::path::Path;
    use std::process::{Command, Stdio};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};

    const FIO_DIR: &str = "/mnt/disk/fio";
    const STATE_DIR: &str = "/tmp/fio-state";
    const NOISE_FILE: &str = "/mnt/disk/uncommitted-noise.bin";

    fn fio_jobfile(verify_only: bool) -> String {
        let mode_opts = if verify_only {
            "verify_only=1\nverify_state_load=1\n"
        } else {
            "do_verify=0\nverify_state_save=1\n"
        };
        format!(
            "\
[global]
directory={FIO_DIR}
verify=xxhash
verify_fatal=1
verify_dump=1
{mode_opts}fallocate=native
fsync=1
end_fsync=1
norandommap=0
randrepeat=1
allrandrepeat=1
serialize_overlap=1
group_reporting=1
time_based=0

[mmap_dax]
ioengine=mmap
direct=0
rw=randwrite
bssplit=4k/30:64k/25:2m/20:4m/15:8m/10
ba=4k
size=64m
iodepth=1

[psync_buf]
ioengine=psync
direct=0
rw=randwrite
bssplit=4k/30:64k/25:2m/20:4m/15:8m/10
ba=4k
size=64m
iodepth=1

[psync_direct]
ioengine=psync
direct=1
rw=randwrite
bssplit=4k/25:512k/20:2m/20:4m/20:8m/15
ba=4k
size=64m
iodepth=1

[uring_buf]
ioengine=io_uring
direct=0
rw=randwrite
bssplit=4k/30:64k/25:2m/20:4m/15:8m/10
ba=4k
size=64m
iodepth=4

[uring_direct]
ioengine=io_uring
direct=1
rw=randwrite
bssplit=4k/25:1m/25:4m/25:8m/25
ba=4k
size=64m
iodepth=4
"
        )
    }

    /// Spawns a background thread that continuously dirties an unsynced 16 MiB file through both
    /// `MAP_SHARED` DAX pages and `pwrite` so `/mnt/disk` holds active uncommitted dirty pages at
    /// the instant the host `SIGKILL`s the VM.
    fn spawn_uncommitted_noise() -> Arc<AtomicBool> {
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(NOISE_FILE)
            .expect("create uncommitted noise file");
        let len = 16usize << 20;
        file.set_len(len as u64).expect("size noise file");
        std::thread::spawn(move || {
            let mut mapping = SharedMapping::new(&file, 0, len / 2);
            let mut iter: u64 = 0;
            let page = [0xa5u8; 4096];
            while !stop_bg.load(Ordering::Relaxed) {
                let off = ((iter as usize) * 4096) % (len / 2);
                mapping.write(off, &page);
                let pwrite_off = (len / 2) + off;
                let _ = file.write_all_at(&page, pwrite_off as u64);
                iter = iter.wrapping_add(1);
                if iter % 64 == 0 {
                    std::thread::sleep(Duration::from_millis(5));
                }
            }
        });
        stop
    }

    /// What `report`, fio's JSON output, says each of its reports' jobs failed with: 0 if none
    /// did. Its jobs report as one (`group_reporting`), with the first error any of them had.
    fn fio_errors(report: &str) -> Vec<i64> {
        // fio may say something before the JSON or after it (a warning, the signal it stopped
        // on, as it came before or after the report): the report is the first JSON value.
        let json = &report[report.find('{').expect("fio's report holds JSON")..];
        let report: serde_json::Value = serde_json::Deserializer::from_str(json)
            .into_iter()
            .next()
            .expect("fio's report holds JSON")
            .expect("fio's report parses");
        report["jobs"]
            .as_array()
            .expect("fio's report lists its jobs")
            .iter()
            .map(|job| job["error"].as_i64().expect("a job's report says its error"))
            .collect()
    }

    fn connect_host() -> fs::File {
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            match try_vsock_connect(VSOCK_PORT) {
                Ok(f) => return f,
                Err(err) => {
                    assert!(Instant::now() < deadline, "vsock connect port {VSOCK_PORT}: {err}");
                    std::thread::sleep(Duration::from_millis(20));
                }
            }
        }
    }

    fn sync_dir_and_files(dir: &str) {
        for entry in fs::read_dir(dir).expect("list fio files") {
            let path = entry.expect("read fio directory entry").path();
            fs::File::open(&path)
                .and_then(|file| file.sync_all())
                .unwrap_or_else(|err| panic!("sync {}: {err}", path.display()));
        }
        fs::File::open(dir).expect("open dir to fsync").sync_all().expect("fsync dir");
    }

    fn run_write(fs_kind: FsKind) {
        mkfs(fs_kind);
        mount_dax(fs_kind);
        fs::create_dir_all(FIO_DIR).expect("create fio dir");
        fs::create_dir_all(STATE_DIR).expect("create state dir");

        let probe = format!("{FIO_DIR}/.dax-probe");
        fs::write(&probe, b"dax").expect("write probe");
        assert!(is_dax(&probe), "{probe} is not DAX");
        fs::remove_file(&probe).expect("remove probe");
        fs::File::open(MNT).unwrap().sync_all().unwrap();
        fs::File::open(FIO_DIR).unwrap().sync_all().unwrap();

        let job_path = format!("{STATE_DIR}/powerloss.fio");
        fs::write(&job_path, fio_jobfile(false)).expect("write fio jobfile");

        let _noise = spawn_uncommitted_noise();
        let kill_secs: u64 =
            std::env::var(KILL_SECS_ENV).ok().and_then(|v| v.parse().ok()).unwrap_or(5);

        // fio saves a job's verify.state only once the job is writing: one stopped while it lays
        // its file out saves none. Laid out first, apart, so that the time before the SIGTERM
        // below is the jobs' writing alone, however slow the guest (a KASAN kernel's, on a busy
        // host, was still laying out at 5 s: board 17614).
        let laid_out = Command::new("fio")
            .arg("--create_only=1")
            .arg(&job_path)
            .current_dir(STATE_DIR)
            .stdout(Stdio::from(std::io::stderr()))
            .status()
            .expect("spawn fio layout");
        assert!(laid_out.success(), "fio --create_only=1 failed: {laid_out}");
        let job_files: Vec<String> =
            JOBS.iter().map(|job| format!("{FIO_DIR}/{job}.0.0")).collect();
        let modified = |path: &str| {
            fs::metadata(path)
                .and_then(|meta| meta.modified())
                .unwrap_or_else(|err| panic!("{path} after fio's layout: {err}"))
        };
        let laid_out_at: Vec<_> = job_files.iter().map(|path| modified(path)).collect();

        // Its report as JSON, which says each job's error: its exit can't, below.
        let report = "/tmp/fio-write.json";
        let mut child = Command::new("fio")
            .arg("--output-format=json")
            .arg(format!("--output={report}"))
            .arg(&job_path)
            .current_dir(STATE_DIR)
            .spawn()
            .expect("spawn fio write");

        // Every job writing (its file's mtime past its layout's), or fio done: only then the
        // `kill_secs` of writing before the SIGTERM.
        while child.try_wait().expect("poll fio").is_none()
            && job_files.iter().zip(&laid_out_at).any(|(path, at)| modified(path) <= *at)
        {
            std::thread::sleep(Duration::from_millis(20));
        }

        // Let fio run across all 5 jobs for `kill_secs`, then signal SIGTERM mid-run so fio
        // flushes end_fsync=1 and saves its exact verify.state files to STATE_DIR (off /dev/vext0).
        let kill_at = Instant::now() + Duration::from_secs(kill_secs);
        while Instant::now() < kill_at {
            if child.try_wait().expect("poll fio").is_some() {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        let stopped = child.try_wait().expect("poll fio").is_none();
        if stopped {
            // fio handles SIGTERM by finishing its jobs, end_fsync included, and saving their
            // verification state.
            // SAFETY: the child is ours and has not been reaped.
            let rc = unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGTERM) };
            assert_eq!(rc, 0, "stopping fio: {}", std::io::Error::last_os_error());
        }
        // fio exits 128 once a signal stopped it (backend.c's `sig_int`), or 0 if it was done
        // first: its exit says a run stopped by the SIGTERM went cleanly no further, as the signal
        // sets 128 over the count of the jobs failed before it (review 1342 #6163). Each job's
        // error is in the report.
        let status = child.wait().expect("wait fio");
        let said = fs::read_to_string(report).expect("read fio's report");
        eprintln!("{said}");
        let clean: &[i32] = if stopped { &[0, 128] } else { &[0] };
        assert!(
            status.code().is_some_and(|code| clean.contains(&code)),
            "fio write failed: {status}"
        );
        let errors = fio_errors(&said);
        assert!(
            !errors.is_empty() && errors.iter().all(|&error| error == 0),
            "fio write's jobs failed, errors {errors:?}: {status}"
        );

        // Ensure directory entries for newly created fio files are durable before SIGKILL.
        sync_dir_and_files(FIO_DIR);
        fs::File::open(MNT).unwrap().sync_all().unwrap();

        let mut collected = Vec::with_capacity(JOBS.len());
        for (idx, job) in JOBS.iter().enumerate() {
            let state_name = format!("local-{job}-{idx}-verify.state");
            let state_path = Path::new(STATE_DIR).join(&state_name);
            let data = fs::read(&state_path).unwrap_or_else(|err| {
                let present: Vec<_> = fs::read_dir(STATE_DIR)
                    .into_iter()
                    .flatten()
                    .flatten()
                    .map(|e| e.file_name().to_string_lossy().into_owned())
                    .collect();
                panic!(
                    "missing verify.state {}: {err} (state dir holds: {present:?})",
                    state_path.display()
                )
            });
            assert!(!data.is_empty(), "empty verify.state {state_name}");
            collected.push((state_name, data));
        }

        // Stream all verify.state files to the host over AF_VSOCK. Keep /mnt/disk mounted and the
        // uncommitted noise writer running until the host sends SIGKILL to Firecracker.
        let mut host = connect_host();
        let count = u32::try_from(collected.len()).unwrap();
        host.write_all(&count.to_le_bytes()).expect("send state count");
        for (name, data) in &collected {
            let name_len = u32::try_from(name.len()).unwrap();
            let data_len = u64::try_from(data.len()).unwrap();
            host.write_all(&name_len.to_le_bytes()).expect("send name len");
            host.write_all(name.as_bytes()).expect("send name");
            host.write_all(&data_len.to_le_bytes()).expect("send data len");
            host.write_all(data).expect("send data");
        }
        host.flush().expect("flush state stream");

        // Wait for the host's SIGKILL (do NOT unmount /mnt/disk or cleanly shut down).
        loop {
            std::thread::sleep(Duration::from_secs(60));
        }
    }

    fn run_verify(fs_kind: FsKind) {
        replay_and_fsck(fs_kind);
        mount_dax(fs_kind);

        let sample_file = format!("{FIO_DIR}/mmap_dax.0.0");
        assert!(is_dax(&sample_file), "{sample_file} is not DAX after cold restore");

        fs::create_dir_all(STATE_DIR).expect("create state dir");
        let mut host = connect_host();
        let mut count_buf = [0u8; 4];
        host.read_exact(&mut count_buf).expect("read state count");
        let count = u32::from_le_bytes(count_buf) as usize;
        assert_eq!(count, JOBS.len(), "verify.state file count mismatch");
        for _ in 0..count {
            let mut len_buf = [0u8; 4];
            host.read_exact(&mut len_buf).expect("read name len");
            let name_len = u32::from_le_bytes(len_buf) as usize;
            let mut name_bytes = vec![0u8; name_len];
            host.read_exact(&mut name_bytes).expect("read name");
            let name = String::from_utf8(name_bytes).expect("name utf-8");

            let mut data_len_buf = [0u8; 8];
            host.read_exact(&mut data_len_buf).expect("read data len");
            let data_len = u64::from_le_bytes(data_len_buf) as usize;
            let mut data = vec![0u8; data_len];
            host.read_exact(&mut data).expect("read data");
            fs::write(Path::new(STATE_DIR).join(&name), &data).expect("write verify.state");
        }
        drop(host);

        let job_path = format!("{STATE_DIR}/verify.fio");
        fs::write(&job_path, fio_jobfile(true)).expect("write verify fio jobfile");
        let status = Command::new("fio")
            .arg(&job_path)
            .current_dir(STATE_DIR)
            .stdout(Stdio::from(std::io::stderr()))
            .status()
            .expect("spawn fio verify_only");
        assert!(status.success(), "fio --verify_only --verify_state_load=1 failed: {status}");

        umount();
        println!("OK");
    }

    impl Test for TestFioPowerloss {
        fn in_guest(self: Box<Self>) {
            wait_for_disk(DISK_BYTES);
            let role = std::env::var(ROLE_ENV).expect("CLADEFS_FIO_PL_ROLE");
            match role.as_str() {
                "write" => run_write(self.fs),
                "verify" => run_verify(self.fs),
                other => panic!("unknown fio powerloss role {other:?}"),
            }
        }
    }
}
