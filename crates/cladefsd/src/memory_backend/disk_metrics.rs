// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! F_DISK diagnostics. Sample the bounded queue at scrape time, keeping formatting,
//! allotment locks and scans out of the commit path. Never pin an open cell for metrics.

use super::*;
use cladefs_core::CellId;
use local_cell::footprint::Footprint;
use std::fmt::Write as _;
use std::sync::Weak;

pub(super) struct Diagnostics<B = CellBlocks> {
    pub counters: Arc<Counters>,
    workers: Mutex<Vec<Weak<FlushShared<B>>>>,
}

#[derive(Default)]
pub(super) struct Counters {
    pub lookahead_protocol: AtomicU64,
    pub lookahead_errors: AtomicU64,
    pub mapping_conflicts: AtomicU64,
    pub reclaim_modified: AtomicU64,
    pub reclaim_errors: AtomicU64,
    pub reclaim_retries: AtomicU64,
    failures: [AtomicU64; 3],
}

const ERRORS: [&str; 3] = ["ENOSPC", "EIO", "other"];

pub(super) struct Monitor {
    pub vm: u64,
    pub cell: CellId,
    pub footprint: Weak<Footprint>,
    pub counters: Arc<Counters>,
    pub failures: [AtomicU64; 3],
}

impl Monitor {
    pub fn failed(&self, disk: u64, error: anyhow::Error) -> String {
        // Use the cell's mapping for allotment, pressure-share and filesystem
        // refusals. A raw OS EIO can also arrive directly from BlockDevice.
        let io_error = error.chain().any(|cause| {
            cause.downcast_ref::<std::io::Error>().and_then(std::io::Error::raw_os_error)
                == Some(libc::EIO)
        });
        let error = cladefs_core::Error::new(error);
        let index = match error.errno() {
            Some(Errno::ENOSPC) => 0,
            Some(Errno::EIO) => 1,
            None if io_error => 1,
            _ => 2,
        };
        self.failures[index].fetch_add(1, Ordering::Relaxed);
        self.counters.failures[index].fetch_add(1, Ordering::Relaxed);
        let message = format!("{error:#}");
        log::error!(
            "disk commit failed vm={} disk={disk} cell={} class={} error={message}",
            self.vm,
            self.cell,
            ERRORS[index]
        );
        message
    }

    // Same charges as Footprint::admit_bytes, including reservations and pledges.
    // Pressure shares are local to a filesystem, even for a multi-disk tenant.
    fn headroom(&self) -> Option<u64> {
        let allotment = self.footprint.upgrade()?.allotment()?;
        let charged = allotment.charged();
        let local = allotment
            .limit()
            .into_iter()
            .chain(allotment.share())
            .map(|limit| limit.saturating_sub(charged));
        let group = allotment
            .group()
            .and_then(|g| g.limit().map(|limit| limit.saturating_sub(g.charged())));
        local.chain(group).min()
    }

    pub fn violation(&self, disk: u64, detail: String) -> String {
        let message =
            format!("F_DISK invariant vm={} disk={disk} cell={} {detail}", self.vm, self.cell);
        log::error!("{message}");
        bucket_cell::buggify::violated(|| message.clone());
        message
    }

    pub fn conflict(&self, disk: u64, detail: String) -> String {
        self.counters.mapping_conflicts.fetch_add(1, Ordering::Relaxed);
        self.violation(disk, detail)
    }
}

#[derive(Default)]
pub(super) struct Backlog {
    pub queued: usize,
    pub inflight: usize,
    pub oldest: Option<Instant>,
}

impl<B> FlushState<B> {
    pub(super) fn backlog(&self, disk: u64) -> Backlog {
        let mut result = Backlog::default();
        if self.in_flight == Some(disk) {
            result.inflight = self.in_flight_bytes;
            result.oldest = Some(self.in_flight_since);
        }
        if let Some(group) = self.unflushed_group.get(&disk) {
            result.oldest = Some(group.since);
        }
        for (item, since, _, _) in &self.queue {
            if item.disk_id == disk && !item.abort_staged {
                result.queued += item.bytes.len();
                result.oldest = Some(result.oldest.map_or(*since, |t| t.min(*since)));
            }
        }
        result
    }
}

impl<B> Default for Diagnostics<B> {
    fn default() -> Self {
        Self { counters: Arc::default(), workers: Mutex::default() }
    }
}

impl<B> Diagnostics<B> {
    pub fn track(&self, worker: &Arc<FlushShared<B>>) {
        let mut workers = self.workers.lock().unwrap_or_else(PoisonError::into_inner);
        workers.retain(|w| w.strong_count() != 0);
        workers.push(Arc::downgrade(worker));
    }

    pub fn render(&self, out: &mut String) {
        use std::sync::atomic::Ordering::Relaxed;
        let c = &self.counters;
        for (key, help, count) in [
            (
                "lookahead_protocol_errors",
                "Invalid committed extent lookups during lookahead.",
                &c.lookahead_protocol,
            ),
            (
                "lookahead_errors",
                "Other failed speculative disk reads, excluding cache misses and retirement.",
                &c.lookahead_errors,
            ),
            (
                "mapping_conflicts",
                "Disk mappings refused to protect live or pending data.",
                &c.mapping_conflicts,
            ),
            (
                "reclaim_modified_nodes",
                "Write-protected nodes skipped because guest bytes differ.",
                &c.reclaim_modified,
            ),
            (
                "reclaim_errors",
                "Failed reclaim verifications or write protection cleanup.",
                &c.reclaim_errors,
            ),
            (
                "reclaim_retries",
                "Candidate nodes deferred for conflicting commits.",
                &c.reclaim_retries,
            ),
        ] {
            let name = format!("cladefsd_disk_{key}_total");
            writeln!(
                out,
                "# HELP {name} {help}\n# TYPE {name} counter\n{name} {}",
                count.load(Relaxed)
            )
            .unwrap();
        }
        let name = "cladefsd_disk_commit_failures_total";
        writeln!(
            out,
            "# HELP {name} Failed disk batches including detached disks.\n# TYPE {name} counter"
        )
        .unwrap();
        for (class, count) in ERRORS.iter().zip(&c.failures) {
            writeln!(out, "{name}{{error=\"{class}\"}} {}", count.load(Relaxed)).unwrap();
        }
        let workers = self.workers.lock().unwrap_or_else(PoisonError::into_inner).clone();
        let mut rows = Vec::new();
        for worker in workers.iter().filter_map(Weak::upgrade) {
            let s = worker.state.lock().unwrap_or_else(PoisonError::into_inner);
            for (&disk, monitor) in &s.monitors {
                rows.push((disk, monitor.clone(), s.backlog(disk)));
            }
        }
        let now = Instant::now();
        for (key, kind, help) in [
            ("commit_queued_bytes", "gauge", "Captured payload bytes waiting for staging."),
            ("commit_inflight_bytes", "gauge", "Payload bytes being staged or flushed."),
            (
                "commit_lag_seconds",
                "gauge",
                "Seconds since the oldest queued, in-flight or partially staged commit was enqueued, zero when idle.",
            ),
            (
                "allotment_headroom_bytes",
                "gauge",
                "Bytes left under this disk's shared local allotment, group limit and pressure share, omitted if unlimited.",
            ),
            (
                "attached_commit_failures_total",
                "counter",
                "Failed staging or flush batches for this attachment.",
            ),
        ] {
            let name = format!("cladefsd_disk_{key}");
            writeln!(out, "# HELP {name} {help}\n# TYPE {name} {kind}").unwrap();
            for (disk, m, b) in &rows {
                let labels = format!(
                    "vm=\"{}\",disk=\"{disk}\",cell=\"{}\",tenant=\"{}\"",
                    m.vm,
                    m.cell,
                    base32_id::Short(m.cell.tenant)
                );
                let value = match key {
                    "commit_queued_bytes" => b.queued.to_string(),
                    "commit_inflight_bytes" => b.inflight.to_string(),
                    "commit_lag_seconds" => b
                        .oldest
                        .map_or(0.0, |t| now.saturating_duration_since(t).as_secs_f64())
                        .to_string(),
                    "allotment_headroom_bytes" => {
                        let Some(bytes) = m.headroom() else { continue };
                        bytes.to_string()
                    }
                    _ => {
                        for (class, count) in ERRORS.iter().zip(&m.failures) {
                            writeln!(
                                out,
                                "{name}{{{labels},error=\"{class}\"}} {}",
                                count.load(Relaxed)
                            )
                            .unwrap();
                        }
                        continue;
                    }
                };
                writeln!(out, "{name}{{{labels}}} {value}").unwrap();
            }
        }
    }
}

impl LiveBackends {
    pub(crate) fn render_disk_metrics(&self, out: &mut String) {
        self.diagnostics.render(out);
    }
}
