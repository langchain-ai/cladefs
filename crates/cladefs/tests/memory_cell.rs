// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Daemon-backed integration tests for `cladefs::memory_cell::MemoryCell`.

#![cfg(target_os = "linux")]

use cladefs::Errno;
use cladefs::Prefault;
use cladefs::memory_cell::MemoryCell;
use cladefs::pages::page_size;
use std::os::unix::fs::MetadataExt as _;
use std::ptr::NonNull;
use std::sync::{Arc, Mutex, mpsc};

/// `len` bytes of `byte` plus their offset modulo 251.
fn pattern(byte: u8, len: usize) -> Vec<u8> {
    (0..len).map(|i| byte ^ (i % 251) as u8).collect()
}

/// The bytes of host memory a window's private pages hold: its private memory's blocks, the
/// one memory object of this process named so of `size` bytes.
fn private_memory_held(size: u64) -> u64 {
    let held: Vec<u64> = (std::fs::read_dir("/proc/self/fd").unwrap())
        .filter_map(|entry| {
            let path = entry.unwrap().path();
            // A descriptor closed since it was listed: not the private memory's.
            let link = std::fs::read_link(&path).ok()?;
            let named = link.to_string_lossy().starts_with("/memfd:cladefs-private-pages");
            let metadata = std::fs::metadata(&path).ok().filter(|_| named)?;
            (metadata.len() == size).then(|| metadata.blocks() * 512)
        })
        .collect();
    assert_eq!(held.len(), 1, "a window's private memory: {held:?}");
    held[0]
}

/// Pauses the mapper after it names and installs a node's pages and before it wakes
/// the faults waiting for the node. A write fault can use an already named page meanwhile.
struct PausePrefault {
    first: Mutex<Option<(mpsc::Sender<()>, mpsc::Receiver<()>)>>,
}

impl Prefault for PausePrefault {
    fn prefault(&self, _: u64, _: u64) {
        let first = self.first.lock().unwrap().take();
        if let Some((entered, resume)) = first {
            entered.send(()).unwrap();
            resume.recv_timeout(std::time::Duration::from_secs(10)).unwrap();
        }
    }
}

// board 8497: a window's pages the guest gave back, a balloon's inflation's, reclaimed, are
// private no more, their memory emptied, the host's again: the guest reads the image there
// again, as of the cell's last commit, and its next write makes a page private anew. A node no
// fault reached is left to its first fault, which maps it whole. Discarded with madvise, as
// Firecracker's balloon discarded them, they stayed private, their memory held.
#[test]
fn reclaimed_pages_end_private_and_read_the_image() {
    // SAFETY: nextest runs each test in a process of its own, whose other threads don't read
    // the environment yet.
    unsafe {
        std::env::set_var("CLADEFSD_BUCKET", "memory:///cells");
        std::env::set_var("CLADEFSD_TOKEN", "1");
    }
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("cladefsd.sock");
    let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
    std::thread::spawn(move || cladefs::cladefsd::server::serve(listener));
    let ps = page_size();
    // Three nodes of the tree's, the last part of one.
    const PAGES: u64 = 400;
    let size = PAGES * ps;
    let memory = MemoryCell::open(&socket, &dir.path().join("memory"), size).unwrap();
    let image: Vec<u8> = (0..PAGES).flat_map(|page| pattern(page as u8, ps as usize)).collect();
    memory.write(0, &image).unwrap();
    memory.commit().unwrap();
    let version = memory.make_version().unwrap();
    let page = memory.page_size();
    memory.close().unwrap();
    let fork = dir.path().join("fork");
    let memory_cell = MemoryCell::open_forked(&socket, &fork, version, size).unwrap();
    let reclaimed = memory_cell.reclaim(0, ps);
    assert_eq!(reclaimed.unwrap_err().errno(), Some(Errno::EINVAL), "with no window");
    // SAFETY: Anonymous memory, reserving none, the test's: the window's.
    let base = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            size as usize,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_NORESERVE,
            -1,
            0,
        )
    };
    assert_ne!(base, libc::MAP_FAILED);
    let base = NonNull::new(base.cast::<u8>()).unwrap();
    let (entered, named) = mpsc::channel();
    let (finished, resume) = mpsc::channel();
    let prefault = Arc::new(PausePrefault { first: Mutex::new(Some((entered, resume))) });
    // A failure starting the mapper leaves the cell with no window and permits a retry.
    fail::cfg("memory_cell::spawn_mapper", "1*return").unwrap();
    // SAFETY: The memory is the test's and outlives the memory cell.
    let failed = unsafe { memory_cell.window(base, size, None) };
    fail::remove("memory_cell::spawn_mapper");
    assert_eq!(failed.unwrap_err().errno(), Some(Errno::EAGAIN));
    let reclaimed = memory_cell.reclaim(0, ps);
    assert_eq!(reclaimed.unwrap_err().errno(), Some(Errno::EINVAL));
    // SAFETY: The memory is the test's, and outlives the memory_cell (unmapped once it goes).
    unsafe { memory_cell.window(base, size, Some(prefault)) }.unwrap();
    let address = base.as_ptr() as usize;
    let at = |page: u64| address + (page * ps) as usize;
    // The window's bytes of pages `pages`, as the guest reads them.
    let read = |pages: std::ops::Range<u64>| -> Vec<u8> {
        // SAFETY: The window's memory, whose faults its memory_cell serves.
        (at(pages.start)..at(pages.end))
            .map(|addr| unsafe { (addr as *const u8).read_volatile() })
            .collect()
    };
    let image_of = |pages: std::ops::Range<u64>| {
        image[(pages.start * ps) as usize..(pages.end * ps) as usize].to_vec()
    };
    cladefs::guest_thread_started();
    let store = |page: u64, byte: u8| {
        // SAFETY: As above, a write of the guest's.
        unsafe { (at(page) as *mut u8).write_volatile(byte) }
    };
    std::thread::scope(|threads| {
        let first = threads.spawn(|| read(0..1));
        named.recv_timeout(std::time::Duration::from_secs(10)).unwrap();
        // This store copies locally because the mapper has already named the page.
        store(5, 0xee);
        let private = memory_cell.private_runs();
        let reclaimed = memory_cell.reclaim(5 * ps, ps);
        let remaining = memory_cell.private_runs();
        finished.send(()).unwrap();
        assert_eq!(first.join().unwrap(), image_of(0..1));
        assert_eq!(private.unwrap(), vec![5 * ps..6 * ps]);
        reclaimed.unwrap();
        assert!(remaining.unwrap().is_empty(), "reclaim skipped a named page");
    });
    // The first two nodes reached, the last not.
    assert!(read(0..340) == image_of(0..340), "the window holds the image");
    for page in [5, 6, 7, 300] {
        store(page, 0xee);
    }
    assert_eq!(memory_cell.private_runs().unwrap(), vec![5 * ps..8 * ps, 300 * ps..301 * ps]);
    assert_eq!(private_memory_held(size), 4 * ps);

    memory_cell.reclaim(4 * ps, 4 * ps).unwrap();
    assert_eq!(memory_cell.private_runs().unwrap(), vec![300 * ps..301 * ps]);
    assert_eq!(private_memory_held(size), ps);
    assert!(read(4..8) == image_of(4..8), "the pages reclaimed read the image");
    store(6, 0xdd);
    assert_eq!(memory_cell.private_runs().unwrap(), vec![6 * ps..7 * ps, 300 * ps..301 * ps]);
    assert_eq!(read(6..7)[0], 0xdd);

    // Over the last node, which no fault reached, and a page of the one before it.
    memory_cell.reclaim(300 * ps, 100 * ps).unwrap();
    assert_eq!(memory_cell.private_runs().unwrap(), vec![6 * ps..7 * ps]);
    assert_eq!(private_memory_held(size), ps);
    assert!(read(300..400) == image_of(300..400), "the last node reads the image");

    // On hosts with pages larger than the cell's (e.g. 16 KiB arm64), reclaiming one cell page
    // inside a private host page restores only that cell page while preserving sibling private
    // cell pages in the same host page; a subsequent write to the reclaimed cell page re-tracks
    // COW ownership so later sibling reclaims never clobber it (review 100 finding 342).
    if ps > page {
        memory_cell.reclaim(6 * ps + page, page).unwrap();
        assert_eq!(memory_cell.private_runs().unwrap(), vec![6 * ps..7 * ps]);
        assert_eq!(read(6..7)[0], 0xdd, "sibling cell page stayed private");
        assert_eq!(
            &read(6..7)[page as usize..(2 * page) as usize],
            &image_of(6..7)[page as usize..(2 * page) as usize],
            "reclaimed cell page reads the image again"
        );
        // Write into the reclaimed cell page (slot 1), then reclaim sibling slot 2: slot 1's
        // new write must survive rather than being overwritten by old image bytes.
        // SAFETY: Within the window's live mapping, a write of the guest's.
        unsafe { ((at(6) + page as usize) as *mut u8).write_volatile(0x55) };
        if ps >= 3 * page {
            memory_cell.reclaim(6 * ps + 2 * page, page).unwrap();
            assert_eq!(read(6..7)[0], 0xdd, "slot 0 stayed private");
            assert_eq!(
                read(6..7)[page as usize],
                0x55,
                "write to previously reclaimed slot 1 survived sibling reclaim"
            );
            assert_eq!(
                &read(6..7)[(2 * page) as usize..(3 * page) as usize],
                &image_of(6..7)[(2 * page) as usize..(3 * page) as usize],
                "reclaimed slot 2 reads the image again"
            );
        }
    }

    let reclaimed = memory_cell.reclaim(page, page / 2);
    assert_eq!(reclaimed.unwrap_err().errno(), Some(Errno::EINVAL), "half a page");
    let reclaimed = memory_cell.reclaim(399 * ps, 2 * ps);
    assert_eq!(reclaimed.unwrap_err().errno(), Some(Errno::EINVAL), "past the memory");
    memory_cell.close().unwrap();
    // SAFETY: Unmaps the memory, which nothing uses any more.
    assert_eq!(unsafe { libc::munmap(base.as_ptr().cast(), size as usize) }, 0);
}
