// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! A VM's memory served as Firecracker's `Mappings` memory backend (board 14630,
//! docs/research/guest-ram-mapping-list.md): the daemon tells the VM process which mappings make
//! its guest memory, and serves the faults on them itself.
//!
//! Its memory cell's image is guest memory: each run of data its extent's pages, of the daemon's
//! arena, which the VM process maps private, so that every VM mapping the same pages shares them
//! until it stores to one, which the kernel copies; each hole anonymous memory. Guest memory is
//! listed lazy at first: the VM's first touch of an image node's range faults here, which reads
//! that node of the image's tree, places its extents' parts (`CachedExtent::place`: paged in at
//! one place while a list names them, kept through evictions, board 14629), maps the node's range
//! anew, and installs its pages ahead of the guest's touches. A page installed is the arena's,
//! read-only (`UFFDIO_CONTINUE`), if its part is where its entry maps it, else a copy of its bytes
//! (`UFFDIO_COPY`), decided and made under the part's lock.
//!
//! A persist, the VM paused, writes the VM's private pages (`PAGEMAP_SCAN`, `process_vm_readv`)
//! into the image, makes a version of the cell, and maps the nodes they were in anew, from the
//! image, so that they are shared again (board 14695). What reads the VM process's memory is
//! checked against its pidfd, which a PID recycled doesn't fool.
//!
//! A VM's DAX windows are its pmem devices' regions, listed nothing at first until its extent
//! device attaches a disk (`F_DISK`), whose image nodes are mapped and installed on demand as
//! guest memory's are.
//!
//! A VM's memory is served on threads of its own, which block on its faults and its socket: one
//! reading its faults and serving them, and its persists; one reading its socket. The VM process
//! going ends them, and its placements.

mod error;
#[cfg(target_os = "linux")]
mod guest_memory;
mod handler;
#[cfg(target_os = "linux")]
mod pagemap;
mod peer;
use cladefs_wire::memory_backend as protocol;
#[cfg(target_os = "linux")]
mod uffd;
mod window;

pub use error::Error;
pub use handler::{
    Budget, DiffOverlay, Limits, Listening, open_diff_files, serve, serve_with_diffs,
    serve_with_diffs_cancellable,
};
pub(crate) use handler::{DiskCommitMemory, LiveBackendHandle, LiveBackends, serve_from};
pub use window::{DaxMismatchSample, DaxVerifyReport, Window, Windows};

#[doc(hidden)]
pub mod fuzz_hooks {
    use super::{handler, window};
    use cladefs_core::Errno;
    use std::collections::BTreeSet;
    use std::ops::Range;

    pub fn parse_fdinfo_pid(fdinfo: &str) -> std::io::Result<libc::pid_t> {
        window::parse_fdinfo_pid(fdinfo)
    }

    pub fn parse_proc_stat_starttime(
        stat: &[u8],
        expected_pid: libc::pid_t,
    ) -> std::io::Result<u64> {
        window::parse_proc_stat_starttime(stat, expected_pid)
    }

    pub fn translate_ram_gpa(spans: &[(u64, u64, u64)], gpa: u64, len: u64) -> Option<u64> {
        let spans: Vec<handler::RamSpan> =
            spans.iter().map(|&(gpa, hva, len)| handler::RamSpan { gpa, hva, len }).collect();
        handler::translate_ram_gpa(&spans, gpa, len)
    }

    pub fn parse_vq_commit_chain(
        desc_bytes: &[u8],
        size: u16,
        head: u16,
    ) -> Result<(usize, usize, u64), Errno> {
        let chain = handler::parse_vq_commit_chain(desc_bytes, size, head)?;
        Ok((chain.out_descs.len(), chain.out_total, chain.resp_gpa))
    }

    pub fn parse_vq_commit_req(
        bytes: &[u8],
        disk_size: u64,
        ps: u64,
    ) -> Result<Vec<Range<u64>>, Errno> {
        let mut out = Vec::new();
        handler::parse_vq_commit_req(bytes, disk_size, ps, &mut out)?;
        Ok(out)
    }

    pub fn normalize_guest_dirty_runs(
        raw_runs: Vec<Range<u64>>,
        extra_pages: &BTreeSet<u64>,
        lazy_ranges: &[Range<u64>],
        disk_size: u64,
        ps: u64,
    ) -> Vec<Range<u64>> {
        let mut out = Vec::new();
        handler::normalize_guest_dirty_runs(
            raw_runs,
            extra_pages,
            lazy_ranges,
            disk_size,
            ps,
            &mut out,
        );
        out
    }
}
