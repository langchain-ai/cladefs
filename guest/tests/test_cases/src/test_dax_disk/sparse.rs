// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Direct block I/O on a window much larger than guest RAM. No filesystem can
//! relocate these writes, and no guest page cache can satisfy the reads.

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

/// Number of window bytes with struct pages, not the size of the metadata.
fn made(window: u64) -> u64 {
    let stats = fs::read_to_string("/sys/block/vext0/device/window").unwrap();
    let field = |key| {
        stats.lines().find_map(|line| line.strip_prefix(key)).unwrap().parse::<u64>().unwrap()
    };
    assert_eq!(field("len "), window);
    field("made ")
}

pub(super) fn exercise(device: &str, window: u64, role: &str) {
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
    let page = PAGE as u64;
    // Give each side of every boundary a different value, including pages
    // with identical low 32 bits. Leave a zero guard on either side.
    let mut offsets = vec![0, window - page];
    for boundary in [64 * page, 2 << 20, 64 * 64 * page, SECTION, 1 << 32, window / 2] {
        offsets.extend([boundary - page, boundary]);
    }
    let before = made(window);
    assert!(before <= 2 * SECTION, "eager mapping at boot: {before} bytes");
    if writing {
        for (i, &at) in offsets.iter().enumerate() {
            check_page(&disk, at, 0);
            disk.write_all_at(&Page([i as u8 + 1; PAGE]).0, at).unwrap();
        }
        disk.sync_all().unwrap();
    }
    for (i, &at) in offsets.iter().enumerate().rev() {
        check_page(&disk, at, i as u8 + 1);
        for guard in [at.checked_sub(page), at.checked_add(page)].into_iter().flatten() {
            if guard < window && !offsets.contains(&guard) {
                check_page(&disk, guard, 0);
            }
        }
    }
    // Aligned probes touch at most two sections per boundary, plus both ends.
    // An implementation that needs no struct pages for these copies also passes.
    let after = made(window);
    assert!(after <= before + offsets.len() as u64 * SECTION, "sparse I/O mapped {after} bytes");
    if writing {
        crate::guest_init::say_out("WRITTEN");
        crate::guest_init::crash();
    }
    println!("OK");
}
