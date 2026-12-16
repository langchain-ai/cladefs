// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Spawning an extent daemon, waiting for its sockets and reaping its process.

use cladefs::config::{DiskEntryConfig, PlacementSpec};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus};
use std::time::{Duration, Instant};

pub fn disk_entry(path: PathBuf) -> DiskEntryConfig {
    DiskEntryConfig {
        id: None,
        path,
        cap: None,
        headroom: None,
        cache_cap: None,
        dirty_budget: None,
        placement: PlacementSpec::ReadWrite,
        durable: false,
        wal_dir: None,
    }
}

pub fn disk0(path: PathBuf) -> DiskEntryConfig {
    DiskEntryConfig { id: Some("disk0".to_owned()), ..disk_entry(path) }
}

/// Owns the child until a test takes it for graceful shutdown.
pub struct SpawnedDaemon(Option<Child>);

impl SpawnedDaemon {
    pub fn new(child: Child) -> Self {
        Self(Some(child))
    }

    pub fn take(&mut self) -> Option<Child> {
        self.0.take()
    }

    pub fn id(&self) -> u32 {
        self.0.as_ref().unwrap().id()
    }

    /// How the daemon exited, if it has.
    pub fn exited(&mut self) -> Option<ExitStatus> {
        self.0.as_mut().unwrap().try_wait().unwrap()
    }

    pub fn crash(&mut self) {
        let child = self.0.as_mut().unwrap();
        child.kill().unwrap();
        child.wait().unwrap();
    }

    pub fn reap(&mut self) {
        if let Some(child) = &mut self.0 {
            kill_and_wait(child);
        }
    }

    pub fn start(command: &mut Command, socket: &Path) -> Self {
        let daemon = Self::new(command.spawn().unwrap());
        wait_for_sockets(&[socket], |_| "the daemon never served".to_owned());
        daemon
    }
}

impl Drop for SpawnedDaemon {
    fn drop(&mut self) {
        self.reap();
    }
}

/// Best effort on panic or after a test has already killed the daemon.
pub fn kill_and_wait(child: &mut Child) {
    let _ = child.kill();
    let _ = child.wait();
}

/// All sockets share the same deadline, including the VM socket on macOS.
pub fn wait_for_sockets(sockets: &[&Path], timeout: impl Fn(&Path) -> String) {
    let deadline = Instant::now() + Duration::from_secs(30);
    for socket in sockets {
        while UnixStream::connect(socket).is_err() {
            assert!(Instant::now() < deadline, "{}", timeout(socket));
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}
