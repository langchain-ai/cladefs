// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Cross-platform (Linux + arm64 macOS) regression test for board 14083: a separate `machined`
//! process embedding `libcladefs` that serves `Cladefsd::ImportImage` must drain and exit promptly
//! on `SIGTERM` instead of hanging past its drain bound.
#![cfg(all(
    any(target_os = "linux", all(target_os = "macos", target_arch = "aarch64")),
    not(madsim)
))]

use cladefsd::control::proto::{
    ImportFilesystem, ImportImageRequest, cladefsd_client::CladefsdClient,
};
use std::io::Write as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

/// Ensures the spawned `machined` child is killed and reaped on any early return, assertion
/// failure, or timeout so tests never leak background daemon processes (review 487 #3080).
struct ChildGuard {
    child: Option<Child>,
}

impl ChildGuard {
    fn new(child: Child) -> Self {
        Self { child: Some(child) }
    }

    fn as_mut(&mut self) -> &mut Child {
        self.child.as_mut().expect("child still running")
    }

    /// Disarms the drop guard once `try_wait()` has already reaped the child (board 15937).
    fn mark_reaped(&mut self) {
        self.child = None;
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

/// Board 14083 (reviews 487 #3079, #3080): a separate `machined` process (embedding `libcladefs`)
/// that served `ImportImage` (raw disk image on Linux + arm64 macOS, plus ext4 tar import on
/// Linux) drains and exits promptly on `SIGTERM`.
#[tokio::test(flavor = "multi_thread")]
async fn separate_machined_process_drains_promptly_after_import_image() {
    let machined_bin = std::env::var_os("MACHINED_BIN")
        .or_else(|| option_env!("CARGO_BIN_EXE_machined").map(std::ffi::OsString::from))
        .map(PathBuf::from)
        .expect("MACHINED_BIN or CARGO_BIN_EXE_machined must be set");
    assert!(machined_bin.is_file(), "machined binary missing at {}", machined_bin.display());

    let dir = tempfile::tempdir().unwrap();
    let images = dir.path().join("images");
    let state = dir.path().join("state");
    let socket = dir.path().join("machined.sock");
    let helper = dir.path().join("fake-helper");
    let log_path = dir.path().join("machined.log");
    std::fs::create_dir_all(&images).unwrap();
    std::fs::create_dir_all(&state).unwrap();
    std::fs::write(&helper, b"#!/bin/sh\nexit 0\n").unwrap();

    // Provide an explicit cladefs config with a fixed memory budget so the child process does not
    // require privileged cgroup2 host governing inside unprivileged test sandboxes.
    let cladefs_dir = state.join("cladefs");
    std::fs::create_dir_all(&cladefs_dir).unwrap();
    let master_key = cladefs_dir.join("master.key");
    {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&master_key)
            .unwrap();
        f.write_all(&[0x42u8; 32]).unwrap();
    }
    let cladefs_config = dir.path().join("cladefs.toml");
    let bucket_url = format!("file://{}", cladefs_dir.join("bucket").display());
    std::fs::write(
        &cladefs_config,
        format!(
            "[daemon]\ntoken = 1\ntenants_dir = {:?}\n\n[bucket]\nurl = {:?}\n\n[disk]\npart_cache = true\n\n[[disks]]\npath = {:?}\n\n[kms]\nmaster_key_file = {:?}\n\n[memory]\nbytes = \"512MiB\"\n",
            cladefs_dir.join("tenants"),
            bucket_url,
            cladefs_dir.join("disk"),
            master_key
        ),
    )
    .unwrap();

    // Create a 16 MiB raw disk image (supported on both Linux and arm64 macOS) with non-zero data
    // so `ImportImage` exercises the detached control-API import + blocking I/O path.
    let raw_path = dir.path().join("disk.raw");
    {
        let mut f = std::fs::File::create(&raw_path).unwrap();
        f.write_all(&[0xABu8; 4096]).unwrap();
        f.set_len(16 << 20).unwrap();
    }

    // Redirect stdout/stderr to a file so child output can never block on a full pipe buffer and
    // stays available for diagnostics on any failure (review 487 #3080).
    let log_out = std::fs::File::create(&log_path).unwrap();
    let log_err = log_out.try_clone().unwrap();

    let mut cmd = Command::new(&machined_bin);
    cmd.args([
        "--socket",
        socket.to_str().unwrap(),
        "--images",
        images.to_str().unwrap(),
        "--state",
        state.to_str().unwrap(),
        "--helper",
        helper.to_str().unwrap(),
        "--cladefs-config",
        cladefs_config.to_str().unwrap(),
    ]);
    #[cfg(target_os = "linux")]
    cmd.arg("--allow-ungoverned-cgroup");
    cmd.env("RUST_LOG", "info").stdout(Stdio::from(log_out)).stderr(Stdio::from(log_err));

    let mut child = ChildGuard::new(cmd.spawn().expect("spawning machined child process"));
    let read_log = || std::fs::read_to_string(&log_path).unwrap_or_default();

    // Wait for machined's Unix socket to become connectable within one strict deadline covering
    // both socket readiness and the connection attempt itself (review 488 #3085).
    let wait_deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    let channel = tokio::time::timeout_at(wait_deadline, async {
        loop {
            if let Some(status) = child.as_mut().try_wait().unwrap() {
                panic!("machined exited prematurely ({status}):\n{}", read_log());
            }
            if socket.exists()
                && let Ok(ch) = machined::client::channel_unix(&socket).await
            {
                break ch;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("timed out waiting for machined socket:\n{}", read_log()));

    let mut cladefs = CladefsdClient::new(channel);
    let imported_raw = tokio::time::timeout(
        Duration::from_secs(30),
        cladefs.import_image(ImportImageRequest {
            capacity: 16 << 20,
            image: raw_path.to_str().unwrap().to_owned(),
            reference: String::new(),
            tenant: 0,
            filesystem: ImportFilesystem::Raw.into(),
            make_version: true,
            ephemeral: false,
        }),
    )
    .await
    .unwrap_or_else(|_| panic!("raw ImportImage timed out:\n{}", read_log()))
    .unwrap_or_else(|err| panic!("raw ImportImage failed ({err}):\n{}", read_log()))
    .into_inner();
    assert_ne!(imported_raw.cell, 0);
    assert_ne!(imported_raw.version, 0);

    // On Linux, also exercise the tar -> ext4 materializer path through the same detached RPC.
    #[cfg(target_os = "linux")]
    {
        let tar_path = dir.path().join("layer.tar");
        {
            let file = std::fs::File::create(&tar_path).unwrap();
            let mut builder = tar::Builder::new(file);
            let data = b"hello machined drain\n";
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(tar::EntryType::Regular);
            header.set_mode(0o644);
            header.set_uid(0);
            header.set_gid(0);
            header.set_mtime(1_700_000_000);
            header.set_size(data.len() as u64);
            header.set_cksum();
            builder.append_data(&mut header, "etc/hello", &data[..]).unwrap();
            builder.finish().unwrap();
        }
        let imported_ext4 = tokio::time::timeout(
            Duration::from_secs(30),
            cladefs.import_image(ImportImageRequest {
                capacity: 16 << 20,
                image: tar_path.to_str().unwrap().to_owned(),
                reference: String::new(),
                tenant: 0,
                filesystem: ImportFilesystem::Ext4.into(),
                make_version: true,
                ephemeral: false,
            }),
        )
        .await
        .unwrap_or_else(|_| panic!("ext4 ImportImage timed out:\n{}", read_log()))
        .unwrap_or_else(|err| panic!("ext4 ImportImage failed ({err}):\n{}", read_log()))
        .into_inner();
        assert_ne!(imported_ext4.cell, 0);
        assert_ne!(imported_ext4.version, 0);
    }
    drop(cladefs);

    // Send SIGTERM and assert machined drains embedded cladefsd and exits promptly (within 20 s).
    let pid = libc::pid_t::try_from(child.as_mut().id()).unwrap();
    // SAFETY: `pid` is the live child spawned above and not yet waited on.
    assert_eq!(unsafe { libc::kill(pid, libc::SIGTERM) }, 0);

    let drain_deadline = Instant::now() + Duration::from_secs(20);
    let status = loop {
        if let Some(status) = child.as_mut().try_wait().unwrap() {
            child.mark_reaped();
            break status;
        }
        assert!(
            Instant::now() < drain_deadline,
            "machined hung past 20 s on SIGTERM after ImportImage:\n{}",
            read_log()
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    let logs = read_log();
    assert!(status.success(), "machined failed to exit cleanly on SIGTERM ({status}):\n{logs}");
    assert!(
        logs.contains("machined: draining cladefs's daemon") && !logs.contains("timed out"),
        "machined drain log missing expected drain marker:\n{logs}"
    );
}
