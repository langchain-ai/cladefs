// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Dirty tracking for a memory64 DAX disk. PFNs start at the end of RAM, not
//! at the disk. V8 rearms pages *before* returning them, so the host must keep
//! the report until the backend has acknowledged the whole commit.

use super::{
    DAX_MAX_LINEAR_BYTES, DAX_PAGE_SIZE, DaxFaultCb, DaxMemory, DaxMemoryLayout, DaxOptions,
};
use anyhow::{Result, ensure};
use std::ffi::c_void;
use std::ops::Range;
use std::sync::atomic::{AtomicU8, AtomicU32, Ordering};

/// Keep the fast list large enough for 4 GiB of writes or twice the reclaim
/// budget. Without reclaim, allow a burst across the whole window (board 17016).
fn list_capacity(window: u64, private_bytes: u64) -> usize {
    let pages = (window / DAX_PAGE_SIZE).max(1024);
    let budget = (private_bytes / DAX_PAGE_SIZE).saturating_mul(2).max(1 << 20);
    (if private_bytes == 0 { pages } else { pages.min(budget) }) as usize
}

/// V8 borrows the three boxed allocations until the owning device detaches.
/// Zeroed allocations leave untouched regions of sparse disks unpopulated.
pub struct DirtyPages {
    layout: DaxMemoryLayout,
    disk_pfns: Range<u32>,
    shared: bool,
    fatal_err: std::sync::OnceLock<String>,
    pub state_table: Box<[AtomicU8]>,
    list: Box<[AtomicU32]>,
    count: Box<AtomicU32>,
}

impl DirtyPages {
    pub fn new(
        layout: DaxMemoryLayout,
        disk_size: u64,
        private_bytes: u64,
        shared: bool,
    ) -> Result<Self> {
        ensure!(
            layout.total_bytes <= DAX_MAX_LINEAR_BYTES
                && layout.ram_limit == layout.ram_bytes
                && layout.ram_limit <= layout.phys_base
                && layout
                    .phys_base
                    .checked_add(layout.window_len)
                    .is_some_and(|end| end <= layout.total_bytes)
                && disk_size > 0
                && disk_size <= layout.window_len
                && [layout.ram_limit, layout.phys_base, layout.total_bytes, disk_size]
                    .into_iter()
                    .all(|n| n.is_multiple_of(DAX_PAGE_SIZE)),
            "invalid memory64 DAX layout {layout:?} for {disk_size} bytes"
        );
        // The 1 TiB linear ceiling bounds every page index to 28 bits.
        let first = ((layout.phys_base - layout.ram_limit) / DAX_PAGE_SIZE) as u32;
        let end = first + (disk_size / DAX_PAGE_SIZE) as u32;
        let slots = ((layout.total_bytes - layout.ram_limit) / DAX_PAGE_SIZE) as usize;
        let cap = list_capacity(layout.window_len, private_bytes);
        // SAFETY: all-zero bits are a valid AtomicU8 and AtomicU32.
        let (state_table, list) = unsafe {
            (
                Box::<[AtomicU8]>::new_zeroed_slice(slots).assume_init(),
                Box::<[AtomicU32]>::new_zeroed_slice(cap).assume_init(),
            )
        };
        Ok(Self {
            fatal_err: Default::default(),
            layout,
            disk_pfns: first..end,
            shared,
            state_table,
            list,
            count: Box::default(),
        })
    }

    /// Only a demand fault that could not populate memory or a lost report
    /// invalidates the image. A transient storage error enters this latch only
    /// once its fault has waited it out for [`super::FAULT_RETRY_BUDGET`], or
    /// was told to stop waiting (board 17375); a commit's never does.
    pub fn fault_failed(&self, message: String) {
        self.fatal_err.get_or_init(|| message);
    }

    pub fn failed(&self) -> bool {
        self.fatal_err.get().is_some()
    }

    pub fn options(
        &self,
        fault_cb: DaxFaultCb,
        fault_ctx: *mut c_void,
        read_only: bool,
    ) -> DaxOptions {
        DaxOptions {
            ram_limit: self.layout.ram_limit,
            dax_total_size: self.layout.total_bytes,
            state_table: self.state_table.as_ptr().cast_mut().cast(),
            state_table_len: self.state_table.len(),
            dirty_list: self.list.as_ptr().cast_mut().cast(),
            dirty_count: self.count.as_ref() as *const AtomicU32,
            dirty_cap: self.list.len() as u32,
            fault_cb,
            fault_ctx,
            fast_wp_dirty_list: true,
            read_only,
        }
    }

    pub fn count(&self) -> u32 {
        self.count.load(Ordering::Acquire)
    }

    pub fn pfn(&self, disk_off: u64) -> Option<usize> {
        let page = disk_off / DAX_PAGE_SIZE;
        (page < self.disk_pfns.len() as u64).then(|| self.disk_pfns.start as usize + page as usize)
    }

    /// A host page may cover several independently dirtied guest pages.
    pub fn is_mapped(&self, offset: u64, len: u64) -> bool {
        self.slots(offset, len)
            .is_some_and(|slots| slots.iter().all(|slot| slot.load(Ordering::Acquire) != 0))
    }

    /// Publish a newly populated mapping only after all its bytes are readable.
    pub fn mark_clean(&self, offset: u64, len: u64) {
        for slot in self.slots(offset, len).expect("whole host page on disk") {
            slot.store(1, Ordering::Release);
        }
    }

    fn slots(&self, offset: u64, len: u64) -> Option<&[AtomicU8]> {
        let first = self.pfn(offset)?;
        let end = self.pfn(offset.checked_add(len.checked_sub(1)?)?)?;
        self.state_table.get(first..=end)
    }

    #[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
    fn disk_offset(&self, pfn: u32) -> Option<u64> {
        if pfn >= self.disk_pfns.end {
            return None;
        }
        u64::from(pfn.checked_sub(self.disk_pfns.start)?).checked_mul(DAX_PAGE_SIZE)
    }

    fn report_capacity(&self) -> usize {
        let observed = self.count() as usize;
        // A shared writer can promote more pages before BeginDaxCommit takes
        // its mutex. Overflow makes V8 scan the entire table. In both cases
        // reserve lazy VA for all unique disk pages before destructive rearm.
        if self.shared || observed > self.list.len() { self.disk_pfns.len() } else { observed }
    }
}

/// The VM thread is stopped in the host. Shared memory also needs V8's
/// promotion freeze and quiescence of accesses already in flight.
pub trait DirtyReport {
    fn begin(&self, pfns: &mut [u32]) -> usize;
    fn end(&self);
}

impl DirtyReport for DaxMemory {
    fn begin(&self, pfns: &mut [u32]) -> usize {
        self.begin_dax_commit(pfns)
    }
    fn end(&self) {
        self.end_dax_commit();
    }
}

/// Dropping the guard resumes writers, including on error or unwind.
pub struct WritersPaused<'a>(&'a dyn DirtyReport);

impl Drop for WritersPaused<'_> {
    fn drop(&mut self) {
        self.0.end();
    }
}

/// Held under the backend's fault lock, excluding discard, faults and reclaim.
/// The sorted offsets double as the retry set. Only the reported pages and
/// one run of at most 2 MiB need physical scratch memory.
#[derive(Default)]
pub struct DirtyCommit {
    pfns: Vec<u32>,
    pending: Vec<u64>,
    // A staged hole needs a barrier even if it erased the last dirty page.
    pending_discard: bool,
    buffer: Vec<u8>,
}

impl DirtyCommit {
    pub fn contains(&self, offset: u64) -> bool {
        self.pending.binary_search(&offset).is_ok()
    }

    pub fn has_pending_discard(&self) -> bool {
        self.pending_discard
    }

    pub fn discard(&mut self, range: Range<u64>) {
        self.pending_discard |= !range.is_empty();
        let start = self.pending.partition_point(|&off| off < range.start);
        let end = self.pending.partition_point(|&off| off < range.end);
        if start < end {
            self.pending.drain(start..end);
        }
    }

    /// The owner keeps each mapping readable until it has copied the run.
    /// Only owned bytes may cross a blocking call if revocation can race it.
    /// Finish chooses when to resume writers and what barrier to wait for,
    /// even for an empty report. An error retains *all* pages for retry.
    pub fn commit(
        &mut self,
        pages: &DirtyPages,
        report: &impl DirtyReport,
        mut capture: impl FnMut(u64, &mut [u8]) -> Result<()>,
        finish: impl FnOnce(&[u64], WritersPaused<'_>) -> Result<()>,
    ) -> Result<()> {
        if let Some(err) = pages.fatal_err.get() {
            anyhow::bail!("refusing commit after DAX fault failure: {err}");
        }
        let cap = pages.report_capacity();
        if self.pfns.len() < cap {
            self.pfns = vec![0; cap];
        }
        let total = report.begin(&mut self.pfns[..cap]);
        let paused = WritersPaused(report);
        // A short report cannot be retried. V8 already rearmed the missing pages.
        if total > cap {
            let message =
                format!("DAX commit dirty count ({total}) exceeded buffer capacity ({cap})");
            pages.fault_failed(message.clone());
            anyhow::bail!(message);
        }
        self.pending.extend(self.pfns.iter().take(total).filter_map(|&pfn| pages.disk_offset(pfn)));
        self.pending.sort_unstable();
        self.pending.dedup();

        let mut rest = self.pending.as_slice();
        while let Some(&start) = rest.first() {
            let mut n = 1;
            while n < 512 && rest.get(n) == Some(&(start + n as u64 * DAX_PAGE_SIZE)) {
                n += 1;
            }
            let len = n * DAX_PAGE_SIZE as usize;
            if self.buffer.len() < len {
                self.buffer.resize(len, 0);
            }
            capture(start, &mut self.buffer[..len])?;
            rest = &rest[n..];
        }
        finish(&self.pending, paused)?;
        self.pending.clear();
        self.pending_discard = false;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    const WINDOW: u64 = 512 << 30;
    const LAYOUT: DaxMemoryLayout = DaxMemoryLayout {
        ram_limit: 65536,
        ram_bytes: 65536,
        phys_base: 4 << 30,
        window_len: WINDOW,
        total_bytes: (4 << 30) + WINDOW,
    };

    #[test]
    fn sparse_window_covers_overflow_and_writers_racing_the_count() {
        let unique = (WINDOW / DAX_PAGE_SIZE) as usize;
        assert_eq!(list_capacity(WINDOW, 8 << 30), (16 << 30) / DAX_PAGE_SIZE as usize);
        assert_eq!(list_capacity(WINDOW, 0), unique);
        for shared in [false, true] {
            let pages = DirtyPages::new(LAYOUT, WINDOW, 64 << 20, shared).unwrap();
            let cap = pages.list.len();
            assert_eq!(cap, 1 << 20);
            for n in [0, 1, cap - 1, cap, cap + 1, u32::MAX as usize] {
                pages.count.store(n as u32, Ordering::Release);
                let expected = if shared || n > cap { unique } else { n };
                assert_eq!(pages.report_capacity(), expected);
            }
        }
        for bad in [
            DaxMemoryLayout { phys_base: u64::MAX, ..LAYOUT },
            DaxMemoryLayout { total_bytes: LAYOUT.total_bytes - 1, ..LAYOUT },
            DaxMemoryLayout { ram_limit: LAYOUT.phys_base + DAX_PAGE_SIZE, ..LAYOUT },
        ] {
            assert!(DirtyPages::new(bad, WINDOW, 0, false).is_err());
        }
    }

    struct Report(Vec<u32>, Cell<bool>);

    impl DirtyReport for Report {
        fn begin(&self, out: &mut [u32]) -> usize {
            assert!(!self.1.replace(true));
            for (slot, &page) in out.iter_mut().zip(&self.0) {
                *slot = page;
            }
            self.0.len()
        }
        fn end(&self) {
            assert!(self.1.replace(false));
        }
    }

    #[test]
    fn bounds_runs_retry_discard_and_truncated_report() {
        let size = WINDOW - DAX_PAGE_SIZE;
        let pages = DirtyPages::new(LAYOUT, size, 0, false).unwrap();
        let first = ((LAYOUT.phys_base - LAYOUT.ram_limit) / DAX_PAGE_SIZE) as u32;
        let past = first + (size / DAX_PAGE_SIZE) as u32;
        let mut pfns = vec![0, first - 1, first, past - 1, past, u32::MAX];
        pfns.extend((first..=first + 512).rev());
        pages.count.store(pfns.len() as u32, Ordering::Release);
        let report = Report(pfns, Cell::new(false));
        let mut commit = DirtyCommit::default();
        let mut runs = vec![];
        let result = commit.commit(
            &pages,
            &report,
            |off, bytes| {
                assert!(report.1.get());
                runs.push((off, bytes.len()));
                Ok(())
            },
            |_, _| anyhow::bail!("barrier failed"),
        );
        assert!(result.is_err());
        assert!(!report.1.get());
        assert_eq!(runs, [(0, 2 << 20), (2 << 20, 4096), (size - DAX_PAGE_SIZE, 4096)]);
        commit.discard(DAX_PAGE_SIZE..size - DAX_PAGE_SIZE);
        pages.count.store(0, Ordering::Release);
        let empty = Report(vec![], Cell::new(false));
        commit
            .commit(
                &pages,
                &empty,
                |_, _| Ok(()),
                |pending, _| {
                    assert_eq!(pending, [0, size - DAX_PAGE_SIZE]);
                    Ok(())
                },
            )
            .unwrap();
        assert!(!commit.contains(0));
        // A producer violating the output bound already rearmed the missing
        // pages. Even an empty retry must fail, with the freeze released.
        for source in [&report, &empty] {
            assert!(commit.commit(&pages, source, |_, _| panic!(), |_, _| panic!()).is_err());
            assert!(!source.1.get());
        }
    }
}
