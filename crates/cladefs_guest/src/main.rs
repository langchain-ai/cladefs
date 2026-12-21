// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! `cladefs-guest`: the program fused into the unkernel kernel (AGENTS.md: unkernel guests are
//! fused Wasm64), one for every in-guest server, which its first argument names:
//!
//!   `cladefs-guest lisafsd ARG...`: gVisor's LISAFS for `cladefs-gofer`
//!   (`cladefs_lisafs_guest::daemon`)
//!   `cladefs-guest 9pd ARG...`: 9P2000.L for `cladefsd`'s `Serve9p` (`cladefs_9p_guest::daemon`)
//!   `cladefs-guest nfsd ARG...`: Linux's NFS server for `cladefsd`'s `ServeNfs`
//!   (`cladefs_nfs_guest::daemon`)
//!   `cladefs-guest train --dev DEV`: what profile-guided optimization trains on (`train`)
//!
//! The host starts it with the kernel's command line, the program's arguments after its `--`.
//! One program, so that one kernel and one wasm2c build (`cladefs-unkernel-dax`) serve all three.

#[cfg(target_os = "linux")]
mod train;

const USAGE: &str = "usage: cladefs-guest (lisafsd | 9pd | nfsd | train) ARG...";

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("cladefs-guest runs in a Linux guest only");
    std::process::exit(1);
}

#[cfg(target_os = "linux")]
fn main() {
    let mut args = std::env::args().skip(1);
    match args.next().as_deref() {
        Some("lisafsd") => cladefs_lisafs_guest::daemon::run(args),
        Some("9pd") => cladefs_9p_guest::daemon::run(args),
        Some("nfsd") => cladefs_nfs_guest::daemon::run(args),
        Some("train") => train::run(args),
        _ => {
            eprintln!("{USAGE}");
            std::process::exit(2);
        }
    }
}
