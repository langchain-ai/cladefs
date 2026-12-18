// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! The descriptors a process was handed without being told of them.

#![deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]

use std::io;
use std::os::fd::RawFd;

/// Closes every descriptor of this process above its standard streams but those of `keep`: what
/// a launcher leaked to it (a directory, another tenant's socket) is not this process's to use.
/// A `keep` below 3 is refused (`EBADF`), before anything closes. Async-signal-safe.
///
/// Call it first thing, before the process opens anything or starts a thread: a descriptor
/// another thread is about to use would close under it.
pub fn close_inherited(keep: &[RawFd]) -> io::Result<()> {
    if keep.iter().any(|&fd| fd < 3) {
        return Err(io::Error::from_raw_os_error(libc::EBADF));
    }
    // The kept descriptors in ascending order, without allocating: each step takes the least one
    // above the last.
    let mut from: libc::c_uint = 3;
    while let Some(next) = keep
        .iter()
        // Each converts: a negative one was refused above.
        .filter_map(|&fd| libc::c_uint::try_from(fd).ok())
        .filter(|&fd| fd >= from)
        .min()
    {
        if let Some(below) = next.checked_sub(1)
            && below >= from
        {
            close_range(from, below)?;
        }
        match next.checked_add(1) {
            Some(after) => from = after,
            None => return Ok(()),
        }
    }
    close_range(from, libc::c_uint::MAX)
}

/// Closes the descriptors from `first` to `last`, both included.
fn close_range(first: libc::c_uint, last: libc::c_uint) -> io::Result<()> {
    // SAFETY: A plain system call on integers.
    if unsafe { libc::syscall(libc::SYS_close_range, first, last, 0 as libc::c_uint) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;
    use std::os::fd::{AsRawFd as _, OwnedFd};

    fn open(fd: RawFd) -> bool {
        // SAFETY: Asks after a descriptor's flags.
        unsafe { libc::fcntl(fd, libc::F_GETFD) >= 0 }
    }

    /// In a child process: the descriptors kept stay open, at the edges of each range too (the
    /// lowest, neighbours, one above several closed, given out of order and twice), and every
    /// other one above 2 closes; standard streams stay; a kept one below 3 is refused, closing
    /// nothing.
    #[test]
    fn only_the_kept_descriptors_stay_open() {
        let files: Vec<OwnedFd> =
            (0..8).map(|_| std::fs::File::open("/dev/null").unwrap().into()).collect();
        let raw: Vec<RawFd> = files.iter().map(|f| f.as_raw_fd()).collect();
        let keep = [raw[7], raw[3], raw[0], raw[4], raw[3]];
        // SAFETY: `fork` in a test; the child makes only async-signal-safe calls.
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0);
        if pid == 0 {
            let code = if close_inherited(&[raw[1], 2]).is_ok() || !raw.iter().all(|&fd| open(fd)) {
                1
            } else if close_inherited(&keep).is_err() {
                2
            } else if raw.iter().any(|&fd| open(fd) != keep.contains(&fd)) {
                3
            } else if !(0..3).all(open) {
                4
            } else {
                0
            };
            // SAFETY: Leaves the child without the test harness's exit path.
            unsafe { libc::_exit(code) };
        }
        let mut status = 0;
        // SAFETY: Waits on our own child.
        assert_eq!(unsafe { libc::waitpid(pid, &mut status, 0) }, pid);
        assert!(libc::WIFEXITED(status));
        assert_eq!(libc::WEXITSTATUS(status), 0);
    }
}
