// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! The device thread: one per machine, it waits on every queue's
//! notification event (which the HVF backend signals when the guest writes a
//! queue's notify address) and has the device process the queue. A
//! notification therefore never makes the vCPU thread process a queue, and
//! the interrupt that answers it goes out through the HVF backend's irqfd
//! thread.

use std::os::fd::{AsRawFd, RawFd};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;

use super::pci::VirtioPci;
use crate::error::{Error, Result};
use crate::sys::{EFD_NONBLOCK, EventFd, wait_readable};

fn io_err(op: &'static str) -> impl FnOnce(std::io::Error) -> Error {
    move |source| Error::Hypervisor { op, source }
}

struct PauseState {
    pause_requested: bool,
    paused: bool,
    stopped: bool,
}

struct PauseGate {
    state: Mutex<PauseState>,
    cvar: Condvar,
    wake: EventFd,
}

/// The running device thread; dropping it stops and joins the thread.
pub(crate) struct DeviceThread {
    stop: EventFd,
    gate: Arc<PauseGate>,
    handle: Option<JoinHandle<()>>,
}

impl DeviceThread {
    pub(crate) fn spawn(devices: Vec<Arc<Mutex<VirtioPci>>>) -> Result<Self> {
        let stop =
            EventFd::new(EFD_NONBLOCK).map_err(io_err("create the device thread's stop event"))?;
        let pause_wake =
            EventFd::new(EFD_NONBLOCK).map_err(io_err("create the device thread's pause event"))?;
        // Each source: its event, its device and its queue (None for the
        // device's wake event).
        let mut sources = Vec::new();
        for (d, device) in devices.iter().enumerate() {
            let device = device.lock().unwrap_or_else(|e| e.into_inner());
            for (q, evt) in device.notify_fds()?.into_iter().enumerate() {
                sources.push((evt, d, Some(q)));
            }
            if let Some(evt) = device.wake_fd()? {
                sources.push((evt, d, None));
            }
        }
        let theirs = stop.try_clone().map_err(io_err("clone the device thread's stop event"))?;
        let gate = Arc::new(PauseGate {
            state: Mutex::new(PauseState { pause_requested: false, paused: false, stopped: false }),
            cvar: Condvar::new(),
            wake: pause_wake,
        });
        let thread_gate = Arc::clone(&gate);
        let handle = std::thread::Builder::new()
            .name("libmachine-devices".into())
            .spawn(move || run(&theirs, &thread_gate, &sources, &devices))
            .map_err(io_err("start the device thread"))?;
        Ok(Self { stop, gate, handle: Some(handle) })
    }

    /// Parks the device thread so no host network/vsock wakeups or queue notifications mutate
    /// device state or guest RAM while the machine is suspended (review 541 #3507). Idempotent.
    /// Does not hold any `VirtioPci` lock while parked, so `Pci::quiesce()` never deadlocks.
    pub(crate) fn pause(&self) {
        let mut state = self.gate.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.stopped {
            return;
        }
        state.pause_requested = true;
        // Wakeups coalesce. The consumer rechecks the shared state.
        let _ = self.gate.wake.write(1);
        while !state.paused && !state.stopped {
            state = self.gate.cvar.wait(state).unwrap_or_else(|e| e.into_inner());
        }
    }

    /// Resumes the device thread after [`DeviceThread::pause`]. Idempotent.
    pub(crate) fn resume(&self) {
        let mut state = self.gate.state.lock().unwrap_or_else(|e| e.into_inner());
        if !state.pause_requested {
            return;
        }
        state.pause_requested = false;
        self.gate.cvar.notify_all();
        while state.paused && !state.stopped {
            state = self.gate.cvar.wait(state).unwrap_or_else(|e| e.into_inner());
        }
    }
}

/// An event the device thread waits on: its device, and its queue (None
/// for the device's wake event).
type Source = (EventFd, usize, Option<usize>);

fn park_if_paused(gate: &PauseGate) -> bool {
    let mut state = gate.state.lock().unwrap_or_else(|e| e.into_inner());
    if !state.pause_requested {
        return state.stopped;
    }
    state.paused = true;
    gate.cvar.notify_all();
    while state.pause_requested && !state.stopped {
        state = gate.cvar.wait(state).unwrap_or_else(|e| e.into_inner());
    }
    state.paused = false;
    gate.cvar.notify_all();
    state.stopped
}

fn run(stop: &EventFd, gate: &PauseGate, sources: &[Source], devices: &[Arc<Mutex<VirtioPci>>]) {
    // Control events last: pause wake at `sources.len()`, stop at `sources.len() + 1`.
    let pause_idx = sources.len();
    let fds: Vec<RawFd> = sources
        .iter()
        .map(|(evt, _, _)| evt.as_raw_fd())
        .chain([gate.wake.as_raw_fd(), stop.as_raw_fd()])
        .collect();
    loop {
        if park_if_paused(gate) {
            break;
        }
        let ready = match wait_readable(&fds, -1) {
            Ok(ready) => ready,
            // The loop ends when the channel no longer supplies work.
            Err(_) => break,
        };
        // Check control events first so a pending pause or stop takes effect before servicing
        // further device wakeups (review 541 #3507).
        if ready.contains(&(pause_idx + 1)) {
            break;
        }
        if ready.contains(&pause_idx) {
            // Wakeups coalesce. The consumer rechecks the shared state.
            let _ = gate.wake.read();
            if park_if_paused(gate) {
                break;
            }
            continue;
        }
        for i in ready {
            if gate.state.lock().unwrap_or_else(|e| e.into_inner()).pause_requested {
                break;
            }
            let Some((evt, d, q)) = sources.get(i) else {
                continue;
            };
            // Several notifications coalesce into one read: the device
            // takes everything available each time.
            if evt.read().is_ok() {
                let mut device = devices[*d].lock().unwrap_or_else(|e| e.into_inner());
                match q {
                    Some(q) => device.notified(*q),
                    None => device.woken(),
                }
            }
        }
    }
    let mut state = gate.state.lock().unwrap_or_else(|e| e.into_inner());
    state.stopped = true;
    state.paused = false;
    gate.cvar.notify_all();
}

impl Drop for DeviceThread {
    fn drop(&mut self) {
        {
            let mut state = self.gate.state.lock().unwrap_or_else(|e| e.into_inner());
            state.stopped = true;
            state.pause_requested = false;
            self.gate.cvar.notify_all();
        }
        // Wakeups coalesce. The consumer rechecks the shared state.
        let _ = self.stop.write(1);
        // Wakeups coalesce. The consumer rechecks the shared state.
        let _ = self.gate.wake.write(1);
        if let Some(handle) = self.handle.take() {
            // Joining for teardown. A panicked worker has already stopped.
            let _ = handle.join();
        }
    }
}
