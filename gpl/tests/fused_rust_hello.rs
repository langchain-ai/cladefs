// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
// Copyright 2026 The cladefs Authors.

//! The smallest fused Rust guest: a std program compiled for wasm64-unknown-linux-musl
//! (//tools/rust_wasm64), linked into the unkernel kernel. It checks what the guest servers lean
//! on: std's arguments, files (a round trip on the kernel's tmpfs), threads running on more than
//! one CPU at once (given the CPU count as its argument), each with its own thread-local state,
//! and libc.

use std::cell::Cell;
use std::collections::BTreeSet;
use std::io::{Read as _, Seek as _, SeekFrom, Write as _};
use std::sync::{Arc, Barrier};

const THREADS: usize = 8;

thread_local! {
    static MINE: Cell<usize> = const { Cell::new(usize::MAX) };
}

fn fail(what: &str) -> ! {
    println!("FUSED-RUST-FAIL {what}");
    std::process::exit(1);
}

fn main() {
    let cpus: usize = std::env::args()
        .nth(1)
        .map(|a| a.parse().unwrap_or_else(|_| fail("argument")))
        .unwrap_or(1);
    let msg = b"written by a fused Rust program";
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .truncate(true)
        .read(true)
        .write(true)
        .open("/tmp/fused-rust")
        .unwrap_or_else(|e| fail(&format!("open: {e}")));
    f.write_all(msg).unwrap_or_else(|e| fail(&format!("write: {e}")));
    f.seek(SeekFrom::Start(0)).unwrap_or_else(|e| fail(&format!("seek: {e}")));
    let mut back = Vec::new();
    f.read_to_end(&mut back).unwrap_or_else(|e| fail(&format!("read: {e}")));
    if back != msg {
        fail("file round trip");
    }
    // Every thread sets its own thread-local, meets the others (so that all run at once), and
    // checks the value is still its own: TLS that two CPUs shared would show here.
    let barrier = Arc::new(Barrier::new(THREADS));
    let handles: Vec<_> = (0..THREADS)
        .map(|i| {
            let barrier = Arc::clone(&barrier);
            std::thread::spawn(move || {
                MINE.with(|m| m.set(i));
                // SAFETY: sched_getcpu takes nothing and returns a CPU or -1.
                let cpu = unsafe { libc::sched_getcpu() };
                barrier.wait();
                (cpu, MINE.with(Cell::get) == i)
            })
        })
        .collect();
    let mut ran_on = BTreeSet::new();
    for h in handles {
        let (cpu, own) = h.join().unwrap_or_else(|_| fail("join"));
        if cpu < 0 || !own {
            fail(&format!("thread on CPU {cpu}, its thread-local its own: {own}"));
        }
        ran_on.insert(cpu);
    }
    if cpus > 1 && ran_on.len() < 2 {
        fail(&format!("{THREADS} threads ran on {} of {cpus} CPUs", ran_on.len()));
    }
    println!(
        "FUSED-RUST-OK pid {}, {THREADS} threads on {} of {cpus} CPUs",
        std::process::id(),
        ran_on.len()
    );
}
