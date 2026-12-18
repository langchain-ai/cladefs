// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Run a machine between commands from a helper or Firecracker's API.

use std::sync::{Arc, Mutex, mpsc};
use std::time::Duration;

use crate::{ExitReason, Machine, MemoryBackend, StopHandle};

/// What stops the machine's run, for a request to be served: the running machine's.
#[derive(Clone, Default)]
pub struct Interrupt(Arc<Mutex<Option<StopHandle>>>);

impl Interrupt {
    pub fn set(&self, stop: StopHandle) {
        *self.0.lock().unwrap_or_else(|e| e.into_inner()) = Some(stop);
    }

    pub fn interrupt(&self) {
        if let Some(stop) = &*self.0.lock().unwrap_or_else(|e| e.into_inner()) {
            stop.stop();
        }
    }
}

/// The next command or the reason the machine stopped serving commands.
pub enum Served<T> {
    Command(T),
    Exit(crate::Result<ExitReason>),
    BackendLost,
    Disconnected { paused: bool },
}

impl<T> Served<T> {
    /// A stopped run can be a leftover interrupt from a command served while paused.
    pub fn next(
        machine: &mut Machine,
        backend: Option<&MemoryBackend>,
        commands: &mpsc::Receiver<T>,
    ) -> Self {
        loop {
            if backend.is_some_and(MemoryBackend::is_lost) {
                return Self::BackendLost;
            }
            if !machine.is_paused() {
                match machine.run() {
                    Ok(ExitReason::Stopped) => {}
                    exit => return Self::Exit(exit),
                }
                if backend.is_some_and(MemoryBackend::is_lost) {
                    return Self::BackendLost;
                }
            }
            let paused = machine.is_paused();
            let command = match paused {
                true if backend.is_some() => {
                    match commands.recv_timeout(Duration::from_millis(100)) {
                        Ok(cmd) => cmd,
                        Err(mpsc::RecvTimeoutError::Timeout) => continue,
                        Err(mpsc::RecvTimeoutError::Disconnected) => {
                            return Self::Disconnected { paused };
                        }
                    }
                }
                true => match commands.recv() {
                    Ok(cmd) => cmd,
                    Err(mpsc::RecvError) => return Self::Disconnected { paused },
                },
                false => match commands.try_recv() {
                    Ok(cmd) => cmd,
                    Err(mpsc::TryRecvError::Empty) => continue,
                    Err(mpsc::TryRecvError::Disconnected) => return Self::Disconnected { paused },
                },
            };
            return Self::Command(command);
        }
    }
}

impl Machine {
    /// Close host connections and signal a transport reset on resume, as on restore.
    pub fn reset_vsock_connections(&self) {
        if let Some(vsock) = self.vsock() {
            vsock.reset_connections();
        }
    }
}
