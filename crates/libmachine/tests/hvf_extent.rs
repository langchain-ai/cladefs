// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs's extent store device on Hypervisor.framework (board 13553): cladefs's arm64 kernel
//! with the test initramfs and its agent mounts Fxfs from the device, its cell served by cladefs's
//! extent daemon embedded in the test's process (libcladefs), connected in memory, and its writes,
//! fsyncs and reads hold across a remount: without a DAX window, and with one (board 13069).
//!
//! The guest is where `hvf_linux` finds it (`crates/libmachine/scripts/arm64-guest.sh`); the test
//! returns early with a note when it is missing. A process has one daemon and one VM: one test.
#![cfg(all(target_os = "macos", target_arch = "aarch64"))]

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use libmachine::agent::Command;
use libmachine::{
    ExitReason, ExtentCell, ExtentDaemon, ExtentDaemonConfig, ExtentStore, LinuxBoot, Machine,
    MachineConfig,
};
use virtio_extent::protocol::{VIRTIO_EXTENT_F_DAX, VIRTIO_EXTENT_F_DISK};

fn guest_dir() -> PathBuf {
    std::env::var_os("LIBMACHINE_GUEST_DIR").map_or_else(
        || PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/arm64-guest"),
        PathBuf::from,
    )
}

/// The embedded daemon's, its disk at `dir`: a 256 MiB budget, and 1 GiB of the disk kept free,
/// not max(5%, 4 GiB), which a developer's nearly full Mac doesn't have (92 GiB of 1.8 TiB): its
/// cells' opening failed with ENOSPC there.
fn daemon_config(dir: &std::path::Path) -> ExtentDaemonConfig {
    ExtentDaemonConfig::local(dir).memory(256 << 20).disk_headroom(1 << 30)
}

/// cladefs's arm64 kernel and the test initramfs, if both are there.
fn guest() -> Option<(PathBuf, PathBuf)> {
    let kernel = std::env::var_os("CLADEFS_GUEST_KERNEL")
        .map_or_else(|| guest_dir().join("Image"), PathBuf::from);
    let initrd = guest_dir().join("initramfs.cpio");
    if !kernel.is_file() || !initrd.is_file() {
        eprintln!(
            "skipping: no arm64 guest at {} and {} (run crates/libmachine/scripts/arm64-guest.sh)",
            kernel.display(),
            initrd.display()
        );
        return None;
    }
    Some((kernel, initrd))
}

/// A machine running on a thread of its own, its agent at hand, for the snapshot test.
struct Running {
    agent: libmachine::agent::Agent,
    stop: libmachine::StopHandle,
    runner: Option<std::thread::JoinHandle<(libmachine::Result<ExitReason>, Machine)>>,
}

impl Running {
    fn start(mut m: Machine) -> Self {
        let agent = m.agent().expect("a board has an agent").timeout(Some(Duration::from_secs(60)));
        let stop = m.stop_handle();
        let runner = std::thread::spawn(move || (m.run_for(Duration::from_secs(300)), m));
        agent.wait_ready(Duration::from_secs(60)).expect("the agent");
        Self { agent, stop, runner: Some(runner) }
    }

    /// Runs `script`: its standard output, or what went wrong, with the console.
    fn sh(&self, script: &str) -> Result<String, String> {
        let mut cmd = Command::new("sh");
        cmd.args(["-c", script]);
        match self.agent.exec(&cmd) {
            Ok(out) if out.status.success() => Ok(String::from_utf8_lossy(&out.stdout).into()),
            Ok(out) => Err(format!("{script}: {out:?}")),
            Err(e) => Err(format!("{script}: {e}")),
        }
    }

    fn must(&self, script: &str) -> String {
        self.sh(script).unwrap_or_else(|e| panic!("{e}"))
    }

    fn stop(mut self) -> Machine {
        self.stop.stop();
        let (exit, m) = self.runner.take().unwrap().join().expect("the run thread");
        let console = String::from_utf8_lossy(&m.serial_output()).into_owned();
        assert!(matches!(exit, Ok(ExitReason::Stopped)), "{exit:?}; console:\n{console}");
        m
    }
}

/// Wakes the waiting shell with `line`, and waits for what it heard.
const WAKE: &str = "echo {line} > /tmp/fifo
     while [ ! -s /tmp/heard ]; do sleep 0.1; done
     cat /tmp/heard";

/// `VIRTIO_EXTENT_F_DISK` (`/dev/vext0`) on macOS Hypervisor.framework (`F_DAX` + `F_DISK`):
/// boots an arm64 Linux guest with a DAX block-device cell, formats ext2 (mounted via ext4 with
/// `-o dax=always`), writes synced and unsynced files, snapshots without `fsfreeze`, verifies the
/// original VM continues writing cleanly, and forks two independent VMs from the snapshot checking
/// pre-snapshot data, DAX, remount persistence, and isolation between forks.
#[test]
fn a_guest_mounts_a_dax_disk_and_snapshots_it() {
    let Some((kernel, initrd)) = guest() else {
        return;
    };
    let _ = cladefs::cladefsd::logging::to_stderr();
    let dir = tempfile::tempdir().unwrap();
    let daemon =
        Arc::new(ExtentDaemon::start(daemon_config(dir.path())).expect("the embedded daemon"));
    let store = ExtentStore {
        dax_window_size: Some(64 << 20),
        disk: true,
        ..ExtentStore::new("disk", ExtentCell::New { tenant: 1 }, 32 << 20)
    };
    let config = MachineConfig {
        mem_size: 512 << 20,
        vcpus: 2,
        extent_daemon: Some(daemon.clone()),
        extent_stores: vec![store],
        ..Default::default()
    };
    let boot =
        LinuxBoot { kernel, initrd: Some(initrd), cmdline: "quiet libmachine_action=agent".into() };
    let running = Running::start(Machine::boot_linux(config, &boot).expect("boot"));

    let features = running
        .must("cat /sys/bus/virtio/drivers/virtio_extent/virtio*/features")
        .trim_end()
        .to_owned();
    assert_eq!(&features[VIRTIO_EXTENT_F_DAX as usize..][..1], "1", "{features}");
    assert_eq!(&features[VIRTIO_EXTENT_F_DISK as usize..][..1], "1", "{features}");

    // Wait for /dev/vext0 to appear, format ext2 (4 KiB blocks), mount as ext4 with -o dax=always,
    // verify remount persistence, then write an unsynced file before snapshotting without fsfreeze.
    running.must(
        "set -e
         i=0
         while [ ! -b /dev/vext0 ]; do
             i=$((i + 1))
             [ $i -lt 200 ] || { echo 'no /dev/vext0' >&2; exit 1; }
             sleep 0.05
         done
         sectors=$(cat /sys/block/vext0/size)
         [ \"$sectors\" = \"$((32 * 2048))\" ] || { echo \"bad size $sectors\" >&2; exit 1; }
         mke2fs -b 4096 /dev/vext0 >/dev/null
         mkdir -p /mnt
         mount -t ext4 -o dax=always /dev/vext0 /mnt
         dd if=/dev/urandom of=/mnt/synced bs=64k count=16 conv=fsync 2>/dev/null
         sha256sum /mnt/synced > /tmp/synced.sum
         dd if=/dev/urandom of=/mnt/trimmed bs=64k count=8 conv=fsync 2>/dev/null
         rm /mnt/trimmed
         sync
         fstrim /mnt
         umount /mnt
         mount -t ext4 -o dax=always /dev/vext0 /mnt
         sha256sum -c /tmp/synced.sum >/dev/null
         dd if=/dev/urandom of=/mnt/dirty bs=64k count=4 2>/dev/null
         sha256sum /mnt/dirty > /tmp/dirty.sum",
    );

    let snapshots = tempfile::tempdir().unwrap();
    let path = snapshots.path().join("dax-disk.snap");
    let mut m = running.stop();
    m.snapshot(&path).expect("snapshot of F_DISK VM without fsfreeze");

    // Original VM resumes and keeps writing cleanly.
    let running = Running::start(m);
    running.must(
        "set -e
         sha256sum -c /tmp/synced.sum >/dev/null
         sha256sum -c /tmp/dirty.sum >/dev/null
         echo original > /mnt/original
         sync
         umount /mnt",
    );
    drop(running.stop());

    let snapshot = libmachine::Snapshot::open(&path).unwrap();
    let saved = snapshot.config();
    assert!(saved.extent_stores[0].disk, "snapshot config must preserve disk: true");
    assert_eq!(saved.extent_stores[0].dax_window_size, Some(64 << 20));
    assert_eq!(saved.extent_stores[0].capacity, 32 << 20);

    for clone in 0..2 {
        let config = MachineConfig { extent_daemon: Some(daemon.clone()), ..snapshot.config() };
        let running = Running::start(Machine::restore(&snapshot, config).expect("restore"));
        let out = running.must(&format!(
            "set -e
             [ ! -e /mnt/original ]
             [ ! -e /mnt/clone-0 ]
             [ ! -e /mnt/clone-1 ]
             sha256sum -c /tmp/synced.sum
             sha256sum -c /tmp/dirty.sum
             echo clone-{clone} > /mnt/clone-{clone}
             sync
             umount /mnt
             mount -t ext4 -o dax=always /dev/vext0 /mnt
             sha256sum -c /tmp/synced.sum
             sha256sum -c /tmp/dirty.sum
             cat /mnt/clone-{clone}
             umount /mnt"
        ));
        assert_eq!(
            out,
            format!(
                "/mnt/synced: OK\n/mnt/dirty: OK\n/mnt/synced: OK\n/mnt/dirty: OK\nclone-{clone}\n"
            ),
            "clone {clone}"
        );
        drop(running.stop());
    }
}
