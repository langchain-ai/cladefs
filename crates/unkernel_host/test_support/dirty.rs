// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

// Compiled into both backend suites. Only the guest is synthetic. Demand
// faults, mapping owners, block devices and their commit barriers are real.
use std::cell::Cell;
use std::collections::BTreeMap;
use std::ptr;
use std::sync::atomic::{AtomicU32, Ordering};
use unkernel_host::dax::dirty::{DirtyPages, DirtyReport};
use unkernel_host::{DAX_PAGE_SIZE as PAGE, DaxDevice, DaxMemoryLayout};

pub const SIZE: u64 = (8 << 30) - 65536;
const LAST: u64 = SIZE - PAGE;

pub struct Report<'a> {
    pages: &'a DirtyPages,
    pfns: Vec<u32>,
    paused: Cell<bool>,
}

impl<'a> Report<'a> {
    pub fn new(pages: &'a DirtyPages, offsets: &[u64], overflow: bool) -> Self {
        let opts = pages.options(None, ptr::null_mut(), false);
        let pfns: Vec<_> = offsets.iter().map(|&off| pages.pfn(off).unwrap() as u32).collect();
        for (i, &pfn) in pfns.iter().enumerate() {
            assert_ne!(pages.state_table[pfn as usize].swap(2, Ordering::Release), 0);
            // SAFETY: the list lives in pages, is exclusively driven by this test,
            // and these small reports fit. An overflow leaves only a stale prefix.
            if overflow && i != 0 {
                continue;
            }
            assert!(i < opts.dirty_cap as usize);
            unsafe { AtomicU32::from_ptr(opts.dirty_list.add(i)) }.store(pfn, Ordering::Release);
        }
        let count = if overflow { opts.dirty_cap + 1 } else { pfns.len() as u32 };
        // SAFETY: the count is an AtomicU32 owned by pages.
        unsafe { AtomicU32::from_ptr(opts.dirty_count) }.store(count, Ordering::Release);
        Self { pages, pfns, paused: Cell::new(false) }
    }

    pub fn resumed(&self) {
        assert!(!self.paused.get(), "writers still paused");
    }
}

// The normal Bazel suite links without V8. Model its destructive rearm,
// deliberately allowing duplicate PFNs on the fast path.
impl DirtyReport for Report<'_> {
    fn begin(&self, out: &mut [u32]) -> usize {
        assert!(!self.paused.replace(true));
        let opts = self.pages.options(None, ptr::null_mut(), false);
        // SAFETY: same owner and lifetime as in new.
        let n = unsafe { AtomicU32::from_ptr(opts.dirty_count) }.swap(0, Ordering::AcqRel);
        if n > opts.dirty_cap {
            assert!(out.len() >= self.pfns.len());
            let mut total = 0;
            for (pfn, slot) in self.pages.state_table.iter().enumerate() {
                if slot.load(Ordering::Acquire) == 2 {
                    slot.store(1, Ordering::Release);
                    out[total] = pfn as u32;
                    total += 1;
                }
            }
            total
        } else {
            for (dst, &pfn) in out.iter_mut().zip(&self.pfns) {
                self.pages.state_table[pfn as usize].store(1, Ordering::Release);
                *dst = pfn;
            }
            self.pfns.len()
        }
    }
    fn end(&self) {
        assert!(self.paused.replace(false));
    }
}

struct Reservation(*mut u8, usize);

impl Drop for Reservation {
    fn drop(&mut self) {
        // SAFETY: the device has detached before the reservation drops.
        unsafe {
            libc::munmap(self.0.cast(), self.1);
        }
    }
}

pub fn write(state: &State, off: u64, value: u8) {
    state.handle_fault(state.phys_base + off - state.ram_limit).unwrap();
    assert!(state.is_host_page_mapped(off / state.host_ps * state.host_ps));
    // SAFETY: one VM thread, just faulted in, no concurrent revocation.
    unsafe {
        ptr::write_bytes(
            state.base_ptr.add((state.phys_base + off) as usize),
            value,
            PAGE as usize,
        );
    }
}

pub fn check(state: &State, off: u64, expected: u8) {
    let mut bytes = [0; PAGE as usize];
    assert_eq!(state.blocks.read(off, &mut bytes).unwrap(), bytes.len());
    assert!(
        bytes.iter().all(|&v| v == expected),
        "disk page {off:#x} expected {expected}, got {}",
        bytes[0]
    );
}

pub fn run(disk: Disk, inspect: impl FnOnce(&State)) {
    exercise(
        disk,
        |state| {
            inspect(state);
            for (step, errno) in [libc::ENOSPC, libc::EIO, libc::ENOSPC].into_iter().enumerate() {
                let value = 31 + step as u8;
                write(state, 0, value);
                write(state, LAST, 32);
                let report = Report::new(&state.dirty, &[LAST, 0], false);
                let fail = || anyhow::Error::from(std::io::Error::from_raw_os_error(errno));
                let result = state.commit_with(
                    &report,
                    |off, bytes| {
                        if step == 0 && off != 0 {
                            return Err(fail());
                        }
                        Ok(state.blocks.write(off, bytes)?)
                    },
                    || {
                        assert_ne!(step, 0, "partial capture must not flush");
                        if step == 2 {
                            state.blocks.flush()?;
                        }
                        Err(fail())
                    },
                );
                assert_eq!(
                    result.unwrap_err().downcast_ref::<std::io::Error>().unwrap().raw_os_error(),
                    Some(errno)
                );
                report.resumed();
                state.blocks.abort_staged().unwrap();
                if step == 0 {
                    check(state, 0, 23);
                    check(state, LAST, 21);
                }
                assert!(state.fault_lock.lock().unwrap().contains(LAST));
                if step == 1 {
                    // A new write supersedes a pending one. Keep both generations' other pages.
                    write(state, 0, 41);
                    write(state, PAGE, 42);
                    state.commit(&Report::new(&state.dirty, &[0, PAGE], false)).unwrap();
                    check(state, PAGE, 42);
                } else {
                    if step == 2 {
                        state.unmap_range(LAST, PAGE, || {}).unwrap();
                        assert!(!state.fault_lock.lock().unwrap().contains(LAST));
                    }
                    state.commit(&Report::new(&state.dirty, &[], false)).unwrap();
                }
                state.blocks.abort_staged().unwrap();
                check(state, 0, if step == 1 { 41 } else { value });
                check(state, LAST, if step == 2 { 0 } else { 32 });
            }
            // Discard can remove the only pending page. Its hole still
            // needs a barrier, even though there are no bytes to capture.
            write(state, 0, 92);
            let dirty = Report::new(&state.dirty, &[0], false);
            state
                .commit_with(
                    &dirty,
                    |_, _| Err(std::io::Error::from_raw_os_error(libc::ENOSPC).into()),
                    || panic!("failed capture flushed"),
                )
                .unwrap_err();
            dirty.resumed();
            state.unmap_range(0, PAGE, || {}).unwrap();
            state.commit(&Report::new(&state.dirty, &[], false)).unwrap();
            state.blocks.abort_staged().unwrap();
            check(state, 0, 0);
        },
        true,
    );
}

pub fn exercise(disk: Disk, inspect: impl FnOnce(&State), clean: bool) {
    // Drop the mapping owner before the reservation even on test failure.
    let reservation;
    let mem;
    let mut disk = disk;
    let layout = DaxMemoryLayout {
        ram_bytes: 65536,
        ram_limit: 65536,
        phys_base: disk.phys_base,
        window_len: disk.window_len,
        total_bytes: disk.phys_base + disk.window_len,
    };
    assert_eq!(disk.disk_size(), SIZE);
    // Fault a real sealed extent as well as holes, then overwrite both.
    let blocks = disk.blocks.as_ref().unwrap();
    blocks.write(0, &[7; 65536]).unwrap();
    blocks.flush().unwrap();

    mem = if v8_wasm::is_available() {
        let iso = v8_wasm::Isolate::new().unwrap();
        let mem =
            disk.create_memory(&iso, layout.ram_bytes, layout.total_bytes, false).unwrap().unwrap();
        disk.attach_memory(&mem, layout).unwrap();
        Some(mem)
    } else {
        let len = layout.total_bytes as usize;
        // SAFETY: reserve a sparse PROT_NONE window. Only demand faults make it accessible.
        let base = unsafe {
            libc::mmap(
                ptr::null_mut(),
                len,
                libc::PROT_NONE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        assert_ne!(base, libc::MAP_FAILED);
        reservation = Reservation(base.cast(), len);
        let span = v8_wasm::MemorySpan {
            data: reservation.0,
            byte_length: 65536,
            byte_capacity: len,
            is_memory64: true,
            is_shared: false,
        };
        disk.state = Some(disk.prepare(span, layout).unwrap());
        None
    };
    let state = disk.state.as_ref().unwrap().clone();
    let mut image = BTreeMap::from([(0, 7), (PAGE, 7), (2 * PAGE, 7), (LAST - PAGE, 0), (LAST, 0)]);
    for (writes, overflow) in [
        (&[][..], false),
        (&[(LAST, 12), (PAGE, 13), (0, 14), (PAGE, 15)][..], false),
        (&[(LAST, 21), (2 * PAGE, 22), (0, 23)][..], true),
        (&[][..], false),
    ] {
        let mut offsets = vec![];
        for &(off, value) in writes {
            write(&state, off, value);
            offsets.push(off);
            image.insert(off, value);
        }
        let report = Report::new(&state.dirty, &offsets, overflow);
        if let Some(mem) = &mem {
            disk.commit(mem, SIZE).unwrap();
        } else {
            state.commit(&report).unwrap();
        }
        report.resumed();
        assert_eq!(state.dirty.count(), 0);
        assert!(offsets.iter().all(|&off| {
            state.dirty.state_table[state.dirty.pfn(off).unwrap()].load(Ordering::Acquire) == 1
        }));
        // Discard any merely buffered writes before comparing the committed image.
        state.blocks.abort_staged().unwrap();
        for (&off, &expected) in &image {
            check(&state, off, expected);
        }
    }
    inspect(&state);
    if clean {
        // The last guest fsync failed before stop. No guest retry or new
        // dirty pages arrive. Close itself must persist the pending bytes.
        write(&state, 0, 73);
        let report = Report::new(&state.dirty, &[0], false);
        let err = state
            .commit_with(
                &report,
                |_, _| Err(std::io::Error::from_raw_os_error(libc::ENOSPC).into()),
                || panic!("failed capture flushed"),
            )
            .unwrap_err();
        assert_eq!(
            err.downcast_ref::<std::io::Error>().unwrap().raw_os_error(),
            Some(libc::ENOSPC)
        );
        report.resumed();
        assert!(state.fault_lock.lock().unwrap().contains(0));
    }
    if let Some(mem) = &mem {
        disk.detach_and_close(mem, clean).unwrap();
    } else if clean {
        let empty = Report::new(&state.dirty, &[], false);
        disk.close_with(&empty, true, || {
            empty.resumed();
            assert!(!state.fault_lock.lock().unwrap().contains(0));
            state.blocks.abort_staged().unwrap();
            check(&state, 0, 73);
        })
        .unwrap();
        assert!(disk.state.is_none());
    }
    drop(state);
    drop(disk);
}
