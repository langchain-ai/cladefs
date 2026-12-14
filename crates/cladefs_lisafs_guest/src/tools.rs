// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Optional PID 1 tools. Only the host's initramfs selects a formatter. Nothing on the
//! device supplies an executable, an argument or a request to format it.

use std::io::{self, Error};
use std::path::Path;
use std::process::{Child, Command};

pub(super) fn prepare(
    dev: &Path,
    target: &Path,
    read_only: bool,
    (uid, gid): (u32, u32),
) -> io::Result<Option<Child>> {
    std::fs::create_dir_all("/tmp")?;
    std::os::unix::fs::symlink("/proc/mounts", "/etc/mtab")?;
    let request = std::fs::read_to_string("/tools/request")?;
    let operation = request.as_str();
    if operation != "ntfs-3g" {
        if read_only {
            return Err(Error::from_raw_os_error(libc::EROFS));
        }
        let mut cmd = match operation {
            "mke2fs" => {
                let mut cmd = Command::new("/tools/mke2fs");
                let owner = format!("nodiscard,assume_storage_prezeroed=1,root_owner={uid}:{gid}");
                cmd.args(["-q", "-t", "ext4", "-F", "-b", "4096", "-m", "0", "-E", &owner]);
                cmd
            }
            "mkfs.xfs" => {
                let mut cmd = Command::new("/tools/mkfs.xfs");
                cmd.args(["-q", "-K", "-m", "metadir=0"]);
                cmd
            }
            "mkfs.exfat" => Command::new("/tools/mkfs.exfat"),
            "mkntfs" => {
                let mut cmd = Command::new("/tools/mkntfs");
                cmd.args(["-F", "-Q"]);
                cmd
            }
            _ => return Err(Error::other("unsupported guest tool")),
        };
        let status = cmd.arg(dev).status()?;
        if !status.success() {
            return Err(Error::other(format!("{operation:?} failed: {status}")));
        }
        if operation != "mkntfs" {
            return Ok(None);
        }
    }

    let mode = if read_only { "ro" } else { "rw" };
    let options = format!("{mode},no_detach,nodev,nosuid,uid={uid},gid={gid}");
    let mut child =
        Command::new("/tools/ntfs-3g").args(["-o", &options]).arg(dev).arg(target).spawn()?;
    // Never export the empty directory while the FUSE daemon is starting.
    loop {
        if let Some(status) = child.try_wait()? {
            return Err(Error::other(format!("ntfs-3g exited before mount: {status}")));
        }
        if std::fs::read_to_string("/proc/self/mounts")?.lines().any(|line| {
            let mut fields = line.split_whitespace().skip(1);
            fields.next() == target.to_str() && matches!(fields.next(), Some("fuseblk" | "fuse"))
        }) {
            return Ok(Some(child));
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
}

/// Unmount disconnects FUSE. Let the driver finish flushing before the host stops
/// the VM, but never let a stuck driver hold the shutdown reply indefinitely.
pub(super) fn finish(driver: Option<Child>) -> Result<(), i32> {
    let Some(mut child) = driver else { return Ok(()) };
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        match child.try_wait() {
            Ok(Some(status)) if status.success() => return Ok(()),
            Ok(None) if std::time::Instant::now() < deadline => {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            Ok(None) => return Err(libc::ETIMEDOUT),
            result => {
                eprintln!("guest filesystem driver shutdown: {result:?}");
                return Err(libc::EIO);
            }
        }
    }
}
