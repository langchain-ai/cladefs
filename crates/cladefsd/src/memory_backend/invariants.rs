// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Checks at the last point before a disk mapping can replace live guest data.

use super::*;

/// A speculative read may lose the race with retirement after runs_async_with
/// releases its snapshot. An open extent in that snapshot is never a cache miss.
pub(super) struct LookaheadRead {
    pub monitor: Arc<disk_metrics::Monitor>,
    pub disk: u64,
    pub window: Range<u64>,
}

impl LookaheadRead {
    pub(super) fn new(disk: &Disk, window: Range<u64>) -> Self {
        Self { monitor: disk.monitor.clone(), disk: disk.id, window }
    }

    pub(super) fn probe<T>(
        &self,
        result: Result<T, Errno>,
        extent: ExtentId,
        at: u64,
        len: u64,
    ) -> Option<T> {
        match result {
            Ok(value) => Some(value),
            // Unpinned data can retire and the cache may be busy.
            Err(Errno::ENOENT | Errno::EAGAIN) => None,
            Err(errno) => {
                let detail = format!(
                    "lookahead extent={extent:?} offset={at:#x} len={len:#x} window={:#x?} errno={errno:?}",
                    self.window
                );
                if matches!(errno, Errno::EPERM | Errno::EINVAL) {
                    self.monitor.counters.lookahead_protocol.fetch_add(1, Ordering::Relaxed);
                    let message = self.monitor.violation(self.disk, detail);
                    debug_assert!(false, "{message}");
                } else {
                    self.error(&detail);
                }
                None
            }
        }
    }

    pub(super) fn error(&self, err: &dyn std::fmt::Display) {
        self.monitor.counters.lookahead_errors.fetch_add(1, Ordering::Relaxed);
        log::warn!(
            "disk lookahead stopped disk={} cell={} window={:#x?} error={err:#}",
            self.disk,
            self.monitor.cell,
            self.window
        );
    }
}

pub(super) struct ReclaimGuard<'a> {
    pub monitor: &'a disk_metrics::Monitor,
    pub id: u64,
    pub scan_gen: u64,
    pub protected: &'a [Range<u64>],
    pub dirty: &'a BTreeSet<u64>,
    pub node_last_gen: &'a HashMap<u64, u64>,
    pub lazy_ranges: &'a [Range<u64>],
}

impl ReclaimGuard<'_> {
    pub fn check(&self, clean: &[(u64, u64, u64, u64)]) -> Result<(), Error> {
        // Disjoint commits can advance the disk generation. Only a change to
        // the protected victim itself invalidates verification.
        for &(node, start, end, _) in clean {
            let dirty = self.dirty.range(start..end).next().is_some();
            let node_gen = self.node_last_gen.get(&node).copied().unwrap_or(0);
            let lazy = ranges_overlap(self.lazy_ranges, start..end);
            let protected = covers(self.protected, start..end);
            if dirty || node_gen > self.scan_gen || lazy || !protected {
                self.monitor.counters.reclaim_errors.fetch_add(1, Ordering::Relaxed);
                return Err(Error::conflict(self.monitor.conflict(self.id, format!(
                    "reclaim node={node} offset={start:#x} end={end:#x} dirty={dirty} lazy={lazy} wp={protected} node_gen={node_gen} scan_gen={}", self.scan_gen))));
            }
        }
        Ok(())
    }
}

/// Each commit has sorted, disjoint slices and sorted discards. A batch can
/// go backwards between the two or across commits. Remember those boundaries
/// so faults can binary search each sorted run without sorting on enqueue.
#[derive(Default)]
pub(super) struct PendingRanges {
    ranges: Vec<Range<u64>>,
    splits: Vec<usize>,
}

impl PendingRanges {
    pub(super) fn clear(&mut self) {
        self.ranges.clear();
        self.splits.clear();
    }

    pub(super) fn push(&mut self, range: Range<u64>) {
        if let Some(last) = self.ranges.last_mut() {
            if range.start < last.start {
                self.splits.push(self.ranges.len());
            } else if range.start <= last.end {
                last.end = last.end.max(range.end);
                return;
            }
        }
        self.ranges.push(range);
    }

    pub(super) fn append(&mut self, other: Self) {
        if self.ranges.is_empty() {
            *self = other;
        } else {
            for range in other.ranges {
                self.push(range);
            }
        }
    }

    fn overlapping(&self, window: Range<u64>) -> impl Iterator<Item = Range<u64>> + '_ {
        let mut start = 0;
        self.splits.iter().copied().chain(std::iter::once(self.ranges.len())).flat_map(move |end| {
            let run = &self.ranges[start..end];
            start = end;
            intersecting(run, window.clone(), Clone::clone).iter().cloned()
        })
    }
}

/// Limit a sorted, disjoint run to the potentially overlapping entries.
fn intersecting<T>(run: &[T], window: Range<u64>, range: fn(&T) -> Range<u64>) -> &[T] {
    let start = run.partition_point(|item| range(item).end <= window.start);
    let rest = &run[start..];
    &rest[..rest.partition_point(|item| range(item).start < window.end)]
}

impl<B> FlushState<B> {
    /// Reclaim and VMA publication use the same set of writes and discards.
    pub(super) fn pending_ranges(
        &self,
        disk: u64,
        window: Range<u64>,
    ) -> impl Iterator<Item = Range<u64>> + '_ {
        let staged = self.unflushed_group.get(&disk).map(|group| &group.ranges);
        let active = (self.in_flight == Some(disk)).then_some(&self.in_flight_ranges);
        let queued_window = window.clone();
        let queued = self.queue.iter().filter(move |(item, ..)| item.disk_id == disk).flat_map(
            move |(item, ..)| {
                let slice = |&(at, len): &(u64, usize)| at..at.saturating_add(len as u64);
                let discards = intersecting(&item.discards, queued_window.clone(), Clone::clone);
                let writes = intersecting(&item.slices, queued_window.clone(), slice);
                discards.iter().cloned().chain(writes.iter().map(slice))
            },
        );
        staged
            .into_iter()
            .chain(active)
            .flat_map(move |ranges| ranges.overlapping(window.clone()))
            .chain(queued)
            .filter(|r| !r.is_empty())
    }
}

impl<B> FlushShared<B> {
    /// All disk maps are ordered by offset. Search them from the pending side
    /// without building/sorting a copy of every outstanding write on each fault.
    pub(super) fn check_map(
        &self,
        monitor: &disk_metrics::Monitor,
        disk: u64,
        entries: &[Entry],
    ) -> Result<(), Error> {
        let range = |entry: &Entry| {
            let (Entry::Zeros { offset, len }
            | Entry::Lazy { offset, len }
            | Entry::File { offset, len, .. }
            | Entry::None { offset, len }) = *entry;
            offset..offset.saturating_add(len)
        };
        if entries.windows(2).any(|pair| range(&pair[0]).end > range(&pair[1]).start) {
            return Err(Error::conflict(
                monitor.conflict(disk, "overlapping or unsorted map entries".into()),
            ));
        }
        let (Some(first), Some(last)) = (entries.first(), entries.last()) else {
            return Ok(());
        };
        let window = range(first).start..range(last).end;
        let conflict = {
            let s = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            let discards = s.cached_pending_discards.get(&disk);
            let check = |pending: Range<u64>| {
                let start = entries.partition_point(|entry| range(entry).end <= pending.start);
                for entry in &entries[start..] {
                    let mapped = range(entry);
                    if mapped.start >= pending.end {
                        break;
                    }
                    if matches!(entry, Entry::None { .. }) {
                        continue;
                    }
                    // A queued discard on an untouched lazy node is deliberately
                    // overlaid as zeros. A subsequent write removes that coverage.
                    if matches!(entry, Entry::Zeros { .. })
                        && discards.is_some_and(|rs| {
                            covers(rs, mapped.start.max(pending.start)..mapped.end.min(pending.end))
                        })
                    {
                        continue;
                    }
                    return Some((entry, pending));
                }
                None
            };
            let mut pending = s.pending_ranges(disk, window);
            pending.find_map(check)
        };
        if let Some((entry, pending)) = conflict {
            return Err(Error::conflict(
                monitor.conflict(disk, format!("map={entry:#x?} pending={pending:#x?}")),
            ));
        }
        Ok(())
    }
}
