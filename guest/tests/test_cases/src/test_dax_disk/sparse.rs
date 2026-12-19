// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Direct block I/O on a window much larger than guest RAM. No filesystem can
//! relocate these writes, and no guest page cache can satisfy the reads.

use crate::guest_dax::disk_window;
use nix::libc;
use std::fs::{self, File};
use std::os::unix::fs::{FileExt, OpenOptionsExt};

const PAGE: usize = 4096;
const SECTION: u64 = 128 << 20;

#[repr(align(4096))]
struct Page([u8; PAGE]);

fn check_page(disk: &File, at: u64, expected: u8) {
    let mut page = Page([!expected; PAGE]);
    disk.read_exact_at(&mut page.0, at).unwrap();
    if let Some(i) = page.0.iter().position(|&b| b != expected) {
        panic!("disk byte {:#x}: got {}, expected {expected}", at + i as u64, page.0[i]);
    }
}

/// Measure a fixed 64 sparse pages in separate sections, regardless of capacity.
/// The same agent runs against a baseline kernel that still builds struct pages.
pub(super) fn profile(device: &str, window: u64, role: &str) {
    // Keep both zero guards in the same section even at an aligned boundary.
    let offsets: Vec<_> = (0..64).map(|i| i * (window / 64) + PAGE as u64).collect();
    let (disk, writing) = open(device, role);
    let free_kib = || {
        let info = fs::read_to_string("/proc/meminfo").unwrap();
        let free = info.lines().find_map(|line| line.strip_prefix("MemFree:")).unwrap();
        free.split_whitespace().next().unwrap().parse::<u64>().unwrap()
    };
    let flushes = || {
        let stats = fs::read_to_string("/sys/block/vext0/flushes").unwrap();
        let (count, ns) = stats.trim().split_once(' ').unwrap();
        (count.parse::<u64>().unwrap(), ns.parse::<u64>().unwrap())
    };
    let (count, ns) = flushes();
    let before = disk_window(window);
    let free_before = free_kib();
    let start = std::time::Instant::now();
    probe(&disk, window, &offsets, writing);
    let elapsed = start.elapsed().as_nanos();
    let free_after = free_kib();
    let after = disk_window(window);
    let (after_count, after_ns) = flushes();
    crate::guest_init::complain_out(&format!(
        "dax-profile window={window} role={role} free_before_kib={free_before} free_after_kib={free_after} \
         made_before={} made_after={} make_ns={} elapsed_ns={elapsed} flushes={} flush_ns={}",
        before.made,
        after.made,
        after.made_ns - before.made_ns,
        after_count - count,
        after_ns - ns,
    ));
    finish(writing);
}

fn open(device: &str, role: &str) -> (File, bool) {
    let writing = match role {
        "write" => true,
        "read" => false,
        _ => panic!("unexpected role {role}"),
    };
    let disk = fs::OpenOptions::new()
        .read(true)
        .write(writing)
        .custom_flags(libc::O_DIRECT)
        .open(device)
        .unwrap();
    (disk, writing)
}

pub(super) fn exercise(device: &str, window: u64, role: &str) {
    let (disk, writing) = open(device, role);
    let page = PAGE as u64;
    // Give each side of every boundary a different value, including pages
    // with identical low 32 bits. Leave a zero guard on either side.
    let mut offsets = vec![0, window - page];
    for boundary in [64 * page, 2 << 20, 64 * 64 * page, SECTION, 1 << 32, window / 2] {
        offsets.extend([boundary - page, boundary]);
    }
    // Cross the old pmem limit and each KVM slot boundary (including page index 2^31).
    for boundary in [512 << 30, 4 << 40, 8 << 40] {
        if boundary < window {
            offsets.extend([boundary - page, boundary]);
        }
    }
    assert_eq!(disk_window(window).made, 0, "eager mapping at boot");
    probe(&disk, window, &offsets, writing);
    assert_eq!(disk_window(window).made, 0, "block I/O built struct pages");
    finish(writing);
}

fn probe(disk: &File, window: u64, offsets: &[u64], writing: bool) {
    let page = PAGE as u64;
    if writing {
        for (i, &at) in offsets.iter().enumerate() {
            check_page(disk, at, 0);
            disk.write_all_at(&Page([i as u8 + 1; PAGE]).0, at).unwrap();
        }
        disk.sync_all().unwrap();
    }
    for (i, &at) in offsets.iter().enumerate().rev() {
        check_page(disk, at, i as u8 + 1);
        for guard in [at.checked_sub(page), at.checked_add(page)].into_iter().flatten() {
            if guard < window && !offsets.contains(&guard) {
                check_page(disk, guard, 0);
            }
        }
    }
}

fn finish(writing: bool) {
    if writing {
        crate::guest_init::say_out("WRITTEN");
        crate::guest_init::crash();
    }
    println!("OK");
}
