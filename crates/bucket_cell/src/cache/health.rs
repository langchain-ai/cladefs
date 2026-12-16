// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Part cache shard health transitions and probe timing.

use super::*;

/// Runtime health state of a JBOD part-cache shard, modelled on RustFS's
/// `RuntimeDriveHealthState` and JuiceFS's `dcState`: a failing disk stops receiving new bucket
/// fetches and is isolated while surviving disks keep serving, and background probes restore it
/// once I/O succeeds again.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum ShardHealth {
    /// Healthy and accepting reads, fills, and adoptions.
    Online = 0,
    /// Saw repeated I/O errors recently; excluded from new bucket fills while probed.
    Suspect = 1,
    /// Persistently failing I/O; skipped on reads and fills until probes succeed.
    Offline = 2,
    /// Probes succeeded after failure; verifying stability before returning to `Online`.
    Returning = 3,
}

impl ShardHealth {
    /// Metric value for `cladefsd_part_cache_shard_state`.
    pub const fn as_u64(self) -> u64 {
        self as u64
    }

    pub(super) fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::Suspect,
            2 => Self::Offline,
            3 => Self::Returning,
            _ => Self::Online,
        }
    }
}

/// Errors within [`HEALTH_WINDOW`] that move an `Online` shard to `Suspect`.
pub(super) const SUSPECT_ERRORS: u32 = 3;
/// Consecutive errors while `Suspect` (or time spent `Suspect`) that move a shard to `Offline`.
pub(super) const OFFLINE_ERRORS: u32 = 10;
pub(super) const OFFLINE_AFTER: Duration = Duration::from_secs(30 * 60);
/// Consecutive probe successes that promote `Offline` -> `Returning` -> `Online`.
pub(super) const RETURNING_SUCCESSES: u32 = 3;
pub(super) const HEALTH_WINDOW: Duration = Duration::from_secs(60);
/// Minimum interval between health probes on the same unhealthy shard so probes neither false-recover
/// in milliseconds nor burn through `OFFLINE_ERRORS` before `OFFLINE_AFTER`.
pub(super) const PROBE_INTERVAL: Duration = Duration::from_secs(5);

#[derive(Debug)]
pub(super) struct HealthInner {
    pub(super) window_start: Instant,
    pub(super) window_errors: u32,
    pub(super) suspect_since: Option<Instant>,
    pub(super) consecutive_errors: u32,
    pub(super) probe_successes: u32,
    pub(super) last_probe: Option<Instant>,
}

#[derive(Debug)]
pub(super) struct ShardHealthState {
    pub(super) state: AtomicU8,
    pub(super) probe_in_flight: AtomicBool,
    pub(super) inner: Mutex<HealthInner>,
}

impl ShardHealthState {
    pub(super) fn new() -> Self {
        Self::with_state(ShardHealth::Online)
    }

    /// Starts offline from boot when a JBOD shard's disk is dead at daemon startup (board 15027).
    pub(super) fn offline() -> Self {
        Self::with_state(ShardHealth::Offline)
    }

    pub(super) fn with_state(initial: ShardHealth) -> Self {
        Self {
            state: AtomicU8::new(initial as u8),
            probe_in_flight: AtomicBool::new(false),
            inner: Mutex::new(HealthInner {
                window_start: Instant::now(),
                window_errors: 0,
                suspect_since: None,
                consecutive_errors: 0,
                probe_successes: 0,
                last_probe: None,
            }),
        }
    }

    pub(super) fn get(&self) -> ShardHealth {
        ShardHealth::from_u8(self.state.load(Ordering::Acquire))
    }

    pub(super) fn is_online(&self) -> bool {
        self.get() == ShardHealth::Online
    }

    pub(super) fn is_offline(&self) -> bool {
        self.get() == ShardHealth::Offline
    }

    /// Reserves a rate-limited health probe slot for this shard if it is unhealthy and not already
    /// being probed.
    pub(super) fn try_begin_probe(&self, now: Instant) -> bool {
        if self.is_online() {
            return false;
        }
        if self.probe_in_flight.swap(true, Ordering::AcqRel) {
            return false;
        }
        let mut inner = self.inner.lock().unwrap();
        if inner.last_probe.is_some_and(|last| now.duration_since(last) < PROBE_INTERVAL) {
            self.probe_in_flight.store(false, Ordering::Release);
            return false;
        }
        inner.last_probe = Some(now);
        true
    }

    pub(super) fn finish_probe(&self) {
        self.probe_in_flight.store(false, Ordering::Release);
    }

    pub(super) fn on_io_success(&self) {
        if self.is_online() {
            return;
        }
        let mut inner = self.inner.lock().unwrap();
        inner.consecutive_errors = 0;
        let current = self.get();
        match current {
            ShardHealth::Online => {}
            ShardHealth::Suspect => {
                inner.probe_successes += 1;
                if inner.probe_successes >= RETURNING_SUCCESSES {
                    inner.probe_successes = 0;
                    inner.suspect_since = None;
                    inner.window_errors = 0;
                    self.state.store(ShardHealth::Online as u8, Ordering::Release);
                }
            }
            ShardHealth::Offline => {
                inner.probe_successes = 1;
                self.state.store(ShardHealth::Returning as u8, Ordering::Release);
            }
            ShardHealth::Returning => {
                inner.probe_successes += 1;
                if inner.probe_successes >= RETURNING_SUCCESSES {
                    inner.probe_successes = 0;
                    inner.suspect_since = None;
                    inner.window_errors = 0;
                    self.state.store(ShardHealth::Online as u8, Ordering::Release);
                }
            }
        }
    }

    pub(super) fn on_io_error(&self, dir: &Path, err: &io::Error) {
        if !is_disk_io_error(err) {
            return;
        }
        self.record_error(dir, err);
    }

    /// Records any failure of an explicit health probe (including `InvalidData` read-back mismatch).
    pub(super) fn on_probe_error(&self, dir: &Path, err: &io::Error) {
        self.record_error(dir, err);
    }

    pub(super) fn record_error(&self, dir: &Path, err: &io::Error) {
        let mut inner = self.inner.lock().unwrap();
        let now = Instant::now();
        if now.duration_since(inner.window_start) >= HEALTH_WINDOW {
            inner.window_start = now;
            inner.window_errors = 0;
        }
        inner.window_errors = inner.window_errors.saturating_add(1);
        inner.consecutive_errors = inner.consecutive_errors.saturating_add(1);
        inner.probe_successes = 0;
        let current = self.get();
        let next = match current {
            ShardHealth::Online if inner.window_errors >= SUSPECT_ERRORS => {
                inner.suspect_since = Some(now);
                ShardHealth::Suspect
            }
            ShardHealth::Suspect
                if inner.consecutive_errors >= OFFLINE_ERRORS
                    || inner
                        .suspect_since
                        .is_some_and(|s| now.duration_since(s) >= OFFLINE_AFTER) =>
            {
                ShardHealth::Offline
            }
            ShardHealth::Returning => ShardHealth::Offline,
            other => other,
        };
        if next != current {
            self.state.store(next as u8, Ordering::Release);
            log::error!(
                "cladefs: part cache shard {} health {current:?} -> {next:?} after I/O error: {err}",
                dir.display()
            );
        }
    }
}

/// Whether `err` indicates a failing storage device (rather than missing/corrupt entry).
pub(crate) fn is_disk_io_error(err: &io::Error) -> bool {
    matches!(
        err.raw_os_error(),
        Some(libc::EIO | libc::ENODEV | libc::ENXIO | libc::EROFS | libc::ESTALE)
    ) || matches!(err.kind(), io::ErrorKind::TimedOut | io::ErrorKind::BrokenPipe)
}

/// Keeps in `last_err` what a read across shards answers: a non-disk error over disk I/O errors,
/// so that a failing secondary shard cannot mask an unexpected error like `EISDIR` on another
/// shard (review 319 #1854).
pub(crate) fn keep_worse(last_err: &mut Option<io::Error>, err: io::Error) {
    if last_err.as_ref().is_none_or(is_disk_io_error) || !is_disk_io_error(&err) {
        *last_err = Some(err);
    }
}
